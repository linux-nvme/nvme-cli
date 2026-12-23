// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libnvme.
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors: Keith Busch <keith.busch@wdc.com>
 *	    Chaitanya Kulkarni <chaitanya.kulkarni@wdc.com>
 */

#include <fcntl.h>
#include <libgen.h>
#include <strings.h>

#include <ccan/str/str.h>

#include <shared/compiler-attributes-util.h>

#include <libnvme.h>

#include "cleanup.h"
#include "cleanup-linux.h"
#include "private.h"
#include "private-mi.h"

/*
 * A test base directory is accepted only when it is confined to /tmp and free
 * of ".." components, so it can never redirect libnvme onto a production or
 * system path (/etc, /usr, ...).  Shared by ctx creation and the setter.
 */
static bool is_valid_test_base_dir(const char *path)
{
	return path && shr_startswith(path, "/tmp/") && !strstr(path, "..");
}

__shr_public struct libnvme_global_ctx *libnvme_create_global_ctx(void)
{
	struct libnvme_global_ctx *ctx;
	pthread_mutexattr_t attr;
	int err;

	ctx = calloc(1, sizeof(*ctx));
	if (!ctx)
		return NULL;

	err = pthread_mutexattr_init(&attr);
	if (err)
		goto fail;
	err = pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	if (!err)
		err = pthread_mutex_init(&ctx->topology_lock, &attr);
	pthread_mutexattr_destroy(&attr);
	if (err)
		goto fail;

	atomic_init(&ctx->refcount, 1);

	ctx->log.fd = STDERR_FILENO;
	ctx->log.level = LIBNVME_DEFAULT_LOGLEVEL;

	list_head_init(&ctx->hosts);
	list_head_init(&ctx->endpoints);

	ctx->ioctl_probing = true;
	ctx->mi_probe_enabled = true;

	return ctx;

fail:
	free(ctx);
	errno = err;
	return NULL;
}

__shr_public void libnvme_topology_lock(struct libnvme_global_ctx *ctx)
{
	pthread_mutex_lock(&ctx->topology_lock);
}

__shr_public void libnvme_topology_unlock(struct libnvme_global_ctx *ctx)
{
	pthread_mutex_unlock(&ctx->topology_lock);
}

void __libnvme_global_ctx_ref(struct libnvme_global_ctx *ctx)
{
	atomic_fetch_add(&ctx->refcount, 1);
}

__shr_public int libnvme_set_owner(struct libnvme_global_ctx *ctx,
				       const char *owner)
{
	char *dup;

	if (!ctx || !owner)
		return -EINVAL;
	/* "nbft" is the old name of the pre-OS environment's owner. */
	if (streq(owner, "nbft"))
		owner = "pre-os";
	dup = strdup(owner);
	if (!dup)
		return -ENOMEM;
	free(ctx->owner);
	ctx->owner = dup;
	return 0;
}

__shr_public int libnvme_set_test_base_dir(struct libnvme_global_ctx *ctx,
					       const char *path)
{
	char *dup = NULL;

	if (!ctx)
		return -EINVAL;
	if (path) {
		if (!is_valid_test_base_dir(path))
			return -EINVAL;
		dup = strdup(path);
		if (!dup)
			return -ENOMEM;
	}
	free(ctx->test_base_dir);
	ctx->test_base_dir = dup;
	_libnvmf_ctx_test_base_dir_changed(ctx);
	return 0;
}

void libnvme_free_sysfs_paths(struct libnvme_global_ctx *ctx)
{
	int i;

	for (i = 0; i < LIBNVME_SYSFS_PATH_MAX; i++) {
		free(ctx->sysfs_paths[i]);
		ctx->sysfs_paths[i] = NULL;
	}
}

__shr_public int libnvme_set_test_sysfs_dir(struct libnvme_global_ctx *ctx,
					       const char *path)
{
	char *dup = NULL;

	if (!ctx)
		return -EINVAL;
	if (path) {
		dup = strdup(path);
		if (!dup)
			return -ENOMEM;
	}
	free(ctx->test_sysfs_dir);
	ctx->test_sysfs_dir = dup;
	libnvme_free_sysfs_paths(ctx);
	return 0;
}

/* Runs the real teardown once the last reference -- the caller's own,
 * from libnvme_create_global_ctx(), or one held by a still-live host
 * (see struct libnvme_host in private.h) -- is given up. So a host
 * that outlives libnvme_free_global_ctx() keeps its ctx's memory
 * valid until that host is itself freed.
 */
void __libnvme_global_ctx_unref(struct libnvme_global_ctx *ctx)
{
#ifdef CONFIG_MI
	struct libnvme_mi_ep *ep, *tmp;
#endif

	if (atomic_fetch_sub(&ctx->refcount, 1) != 1)
		return;

	_libnvmf_ctx_free(ctx);
	free(ctx->hostnqn);
	free(ctx->hostid);

#ifdef CONFIG_MI
	libnvme_mi_for_each_endpoint_safe(ctx, ep, tmp)
		libnvme_mi_close(ep);
#endif
	free(ctx->owner);
	free(ctx->test_base_dir);
	free(ctx->test_sysfs_dir);
	libnvme_free_sysfs_paths(ctx);
	pthread_mutex_destroy(&ctx->topology_lock);
	free(ctx);
}

__shr_public void libnvme_free_global_ctx(struct libnvme_global_ctx *ctx)
{
	struct libnvme_host *h, *_h;

	if (!ctx)
		return;

	{
		libnvme_topology_guard(ctx);

		ctx->destroying = true;
		libnvme_for_each_host_safe(ctx, h, _h)
			libnvme_free_host(h);

		/* The guard's unlock must happen before the unref below:
		 * this may be the last reference, which destroys
		 * topology_lock.
		 */
	}
	__libnvme_global_ctx_unref(ctx);
}

__shr_public void libnvme_transport_handle_set_submit_entry(
		struct libnvme_transport_handle *hdl,
		void *(*submit_entry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd))
{
	hdl->submit_entry = submit_entry;
	if (!hdl->submit_entry)
		hdl->submit_entry = __libnvme_submit_entry;
}

__shr_public void libnvme_transport_handle_set_submit_exit(
		struct libnvme_transport_handle *hdl,
		void (*submit_exit)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd,
				int err, void *user_data))
{
	hdl->submit_exit = submit_exit;
	if (!hdl->submit_exit)
		hdl->submit_exit = __libnvme_submit_exit;
}

__shr_public void libnvme_transport_handle_set_decide_retry(
		struct libnvme_transport_handle *hdl,
		bool (*decide_retry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd, int err))
{
	hdl->decide_retry = decide_retry;
	if (!hdl->decide_retry)
		hdl->decide_retry = __libnvme_decide_retry;
}

__shr_public void libnvme_transport_handle_set_decide_retry2(
		struct libnvme_transport_handle *hdl,
		bool (*decide_retry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd, int err,
				void *user_data))
{
	hdl->decide_retry2 = decide_retry;
}

__shr_public void libnvme_transport_handle_set_timeout(
		struct libnvme_transport_handle *hdl, __u32 timeout_ms)
{
	hdl->timeout = timeout_ms;
}

struct libnvme_transport_handle *__libnvme_create_transport_handle(
		struct libnvme_global_ctx *ctx)
{
	struct libnvme_transport_handle *hdl;

	hdl = calloc(1, sizeof(*hdl));
	if (!hdl)
		return NULL;

	hdl->ctx = ctx;
	hdl->submit_entry = __libnvme_submit_entry;
	hdl->submit_exit = __libnvme_submit_exit;
	hdl->decide_retry = __libnvme_decide_retry;

	return hdl;
}

__shr_public libnvme_fd_t libnvme_transport_handle_get_fd(
		struct libnvme_transport_handle *hdl)
{
	if (hdl->type != LIBNVME_TRANSPORT_HANDLE_TYPE_DIRECT)
		return LIBNVME_INVALID_FD;

	return hdl->fd;
}

__shr_public const char *libnvme_transport_handle_get_name(
		struct libnvme_transport_handle *hdl)
{
	return basename(hdl->name);
}

__shr_public bool libnvme_transport_handle_is_ctrl(
		struct libnvme_transport_handle *hdl)
{
	return S_ISCHR(hdl->stat.st_mode);
}

__shr_public bool libnvme_transport_handle_is_ns(
		struct libnvme_transport_handle *hdl)
{
	return S_ISBLK(hdl->stat.st_mode);
}

__shr_public bool libnvme_transport_handle_is_direct(
		struct libnvme_transport_handle *hdl)
{
	return hdl->type == LIBNVME_TRANSPORT_HANDLE_TYPE_DIRECT ||
		hdl->type == LIBNVME_TRANSPORT_HANDLE_TYPE_PRIVSEP;
}

__shr_public bool libnvme_transport_handle_is_mi(
		struct libnvme_transport_handle *hdl)
{
	return hdl->type == LIBNVME_TRANSPORT_HANDLE_TYPE_MI;
}
