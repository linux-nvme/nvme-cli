// SPDX-License-Identifier: LGPL-2.1-or-later
/**
 * This file is part of libnvme.
 * Copyright (c) 2026 Dell Technologies Inc. or its subsidiaries.
 * Authors: Martin Belanger <Martin.Belanger@dell.com>
 *
 * Unit tests for non-fabrics tree operations in libnvme/src/nvme/tree.c:
 * host/subsystem creation, deduplication, iteration, and attribute getters.
 */

#include <shared/assert-util.h>
#include <pthread.h>
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>

#include <libnvme.h>
#include <nvme/private.h>

#define HOSTNQN_1 "nqn.2014-08.org.nvmexpress:uuid:aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
#define HOSTID_1  "aaaaaaaa-1111-1111-1111-aaaaaaaaaaaa"
#define HOSTNQN_2 "nqn.2014-08.org.nvmexpress:uuid:bbbbbbbb-2222-2222-2222-bbbbbbbbbbbb"
#define HOSTID_2  "bbbbbbbb-2222-2222-2222-bbbbbbbbbbbb"
#define HOSTNQN_3 "nqn.2014-08.org.nvmexpress:uuid:cccccccc-3333-3333-3333-cccccccccccc"
#define HOSTID_3  "cccccccc-3333-3333-3333-cccccccccccc"

#define SUBSYSNAME_1 "subsys1"
#define SUBSYSNQN_1  "nqn.2022-01.com.example:subsys1"
#define SUBSYSNAME_2 "subsys2"
#define SUBSYSNQN_2  "nqn.2022-01.com.example:subsys2"

/**
 * test_host_dedup - libnvme_get_host() must return the same pointer for
 * the same hostnqn+hostid, and a different pointer for different credentials.
 */
static bool test_host_dedup(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h1, *h2, *h3;
	bool pass = true;

	printf("test_host_dedup:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h1));
	shr_assert(h1);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h2));
	shr_assert(h2);

	if (h1 != h2) {
		printf(" - same hostnqn+hostid must return same pointer [FAIL]\n");
		pass = false;
	} else {
		printf(" - same hostnqn+hostid returns same pointer [PASS]\n");
	}

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_2, HOSTID_2, &h3));
	shr_assert(h3);

	if (h1 == h3) {
		printf(" - different hostnqn+hostid must return different pointer [FAIL]\n");
		pass = false;
	} else {
		printf(" - different hostnqn+hostid returns different pointer [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_hostid_from_hostnqn - When hostid is NULL, libnvme_create_host()
 * must derive the hostid from the UUID embedded in the hostnqn.
 */
static bool test_hostid_from_hostnqn(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	const char *hostid;
	bool pass = true;

	printf("test_hostid_from_hostnqn:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	libnvme_create_host(ctx, HOSTNQN_1, NULL, &h);
	shr_assert(h);

	hostid = libnvme_host_get_hostid(h);
	if (!hostid || strcmp(hostid, HOSTID_1)) {
		printf(" - hostid derived from hostnqn UUID [FAIL] (got: %s)\n",
		       hostid ? hostid : "(null)");
		pass = false;
	} else {
		printf(" - hostid derived from hostnqn UUID [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_host_attrs - hostnqn and hostid getters must return the values used
 * at creation time.
 */
static bool test_host_attrs(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_host_attrs:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	if (!libnvme_host_get_hostnqn(h) ||
	    strcmp(libnvme_host_get_hostnqn(h), HOSTNQN_1)) {
		printf(" - hostnqn getter [FAIL]\n");
		pass = false;
	} else {
		printf(" - hostnqn getter [PASS]\n");
	}

	if (!libnvme_host_get_hostid(h) ||
	    strcmp(libnvme_host_get_hostid(h), HOSTID_1)) {
		printf(" - hostid getter [FAIL]\n");
		pass = false;
	} else {
		printf(" - hostid getter [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_host_iteration - libnvme_for_each_host() must visit every host
 * exactly once.
 */
static bool test_host_iteration(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	unsigned int count = 0;
	bool pass = true;

	printf("test_host_iteration:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);
	shr_assert(!libnvme_get_host(ctx, HOSTNQN_2, HOSTID_2, &h));
	shr_assert(h);
	shr_assert(!libnvme_get_host(ctx, HOSTNQN_3, HOSTID_3, &h));
	shr_assert(h);

	libnvme_for_each_host(ctx, h)
		count++;

	if (count != 3) {
		printf(" - expected 3 hosts, got %u [FAIL]\n", count);
		pass = false;
	} else {
		printf(" - 3 hosts found via for_each_host [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_subsystem_dedup - libnvme_get_subsystem() must return the same
 * pointer for the same name+subsysnqn, and a different pointer for different
 * ones.
 */
static bool test_subsystem_dedup(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	struct libnvme_subsystem *s1, *s2, *s3;
	bool pass = true;

	printf("test_subsystem_dedup:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_1, SUBSYSNQN_1, &s1));
	shr_assert(s1);

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_1, SUBSYSNQN_1, &s2));
	shr_assert(s2);

	if (s1 != s2) {
		printf(" - same name+subsysnqn must return same pointer [FAIL]\n");
		pass = false;
	} else {
		printf(" - same name+subsysnqn returns same pointer [PASS]\n");
	}

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_2, SUBSYSNQN_2, &s3));
	shr_assert(s3);

	if (s1 == s3) {
		printf(" - different name+subsysnqn must return different pointer [FAIL]\n");
		pass = false;
	} else {
		printf(" - different name+subsysnqn returns different pointer [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_subsystem_attrs - subsysnqn and name getters must return the values
 * used at creation time.
 */
static bool test_subsystem_attrs(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	struct libnvme_subsystem *s;
	bool pass = true;

	printf("test_subsystem_attrs:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_1, SUBSYSNQN_1, &s));
	shr_assert(s);

	if (!libnvme_subsystem_get_name(s) ||
	    strcmp(libnvme_subsystem_get_name(s), SUBSYSNAME_1)) {
		printf(" - subsystem name getter [FAIL]\n");
		pass = false;
	} else {
		printf(" - subsystem name getter [PASS]\n");
	}

	if (!libnvme_subsystem_get_subsysnqn(s) ||
	    strcmp(libnvme_subsystem_get_subsysnqn(s), SUBSYSNQN_1)) {
		printf(" - subsysnqn getter [FAIL]\n");
		pass = false;
	} else {
		printf(" - subsysnqn getter [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_ns_attr_not_null - the namespace attribute getters must not return
 * NULL when the device does not report the attribute.
 */
static bool test_ns_attr_not_null(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	struct libnvme_subsystem *s;
	struct libnvme_ns n = {};
	const char *firmware, *serial, *model;
	bool pass = true;

	printf("test_ns_attr_not_null:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_1, SUBSYSNQN_1, &s));
	shr_assert(s);

	n.s = s;

	firmware = libnvme_ns_get_firmware(&n);
	serial = libnvme_ns_get_serial(&n);
	model = libnvme_ns_get_model(&n);

	if (!firmware) {
		printf(" - firmware getter returned NULL [FAIL]\n");
		pass = false;
	} else {
		printf(" - firmware getter returned a string [PASS]\n");
	}

	if (!serial) {
		printf(" - serial getter returned NULL [FAIL]\n");
		pass = false;
	} else {
		printf(" - serial getter returned a string [PASS]\n");
	}

	if (!model) {
		printf(" - model getter returned NULL [FAIL]\n");
		pass = false;
	} else {
		printf(" - model getter returned a string [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_subsystem_iteration - libnvme_for_each_subsystem() must visit every
 * subsystem exactly once.
 */
static bool test_subsystem_iteration(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	struct libnvme_subsystem *s;
	unsigned int count = 0;
	bool pass = true;

	printf("test_subsystem_iteration:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_1, SUBSYSNQN_1, &s));
	shr_assert(!libnvme_get_subsystem(ctx, h, SUBSYSNAME_2, SUBSYSNQN_2, &s));

	libnvme_for_each_subsystem(h, s)
		count++;

	if (count != 2) {
		printf(" - expected 2 subsystems, got %u [FAIL]\n", count);
		pass = false;
	} else {
		printf(" - 2 subsystems found via for_each_subsystem [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_host_ref_unref - libnvme_host_ref() must increment h->refcount,
 * and libnvme_host_unref() must decrement it back down. A freshly
 * created host starts at refcount 1 (the tree's own reference).
 */
static bool test_host_ref_unref(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_host_ref_unref:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	if (h->refcount != 1) {
		printf(" - new host refcount 1, got %d [FAIL]\n", h->refcount);
		pass = false;
	} else {
		printf(" - new host refcount 1 [PASS]\n");
	}

	libnvme_host_ref(h);
	if (h->refcount != 2) {
		printf(" - ref() refcount 2, got %d [FAIL]\n", h->refcount);
		pass = false;
	} else {
		printf(" - ref() refcount 2 [PASS]\n");
	}

	libnvme_host_unref(h);
	if (h->refcount != 1) {
		printf(" - unref() refcount 1, got %d [FAIL]\n", h->refcount);
		pass = false;
	} else {
		printf(" - unref() refcount 1 [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_host_ref_survives_refresh_topology - libnvme_refresh_topology()
 * must only drop the tree's own reference. The one taken here remains.
 */
static bool test_host_ref_survives_refresh_topology(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_host_ref_survives_refresh_topology:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	libnvme_host_ref(h);

	libnvme_refresh_topology(ctx);

	if (h->refcount != 1) {
		printf(" - survives refresh, got %d [FAIL]\n", h->refcount);
		pass = false;
	} else {
		printf(" - host survives refresh [PASS]\n");
	}

	libnvme_host_unref(h);

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_owned_host_lookup - libnvme_get_host_ref() and
 * libnvme_next_host_ref() must each return a new reference.
 */
static bool test_owned_host_lookup(void)
{
	struct libnvme_host *h, *first, *end, *other;
	struct libnvme_global_ctx *ctx;
	bool pass = true;

	printf("test_owned_host_lookup:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host_ref(ctx, HOSTNQN_1, HOSTID_1, &h));
	first = libnvme_next_host_ref(ctx, NULL);
	end = libnvme_next_host_ref(ctx, h);

	/* one for the tree and one for each lookup */
	if (first != h || end || h->refcount != 3) {
		printf(" - want 1 host with refcount 3, got %d [FAIL]\n",
		       h->refcount);
		pass = false;
	} else {
		printf(" - each lookup returned a reference [PASS]\n");
	}

	libnvme_free_host(h);
	shr_assert(!libnvme_get_host_ref(ctx, HOSTNQN_2, HOSTID_2, &other));
	if (libnvme_next_host_ref(ctx, h)) {
		printf(" - next of a detached host is not NULL [FAIL]\n");
		pass = false;
	} else {
		printf(" - next of a detached host is NULL [PASS]\n");
	}

	libnvme_host_unref(other);
	libnvme_host_unref(first);
	libnvme_host_unref(h);
	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_next_host_after_detach - a detached host is linked to itself, so
 * libnvme_next_host() must end the iteration, not return it forever.
 */
static bool test_next_host_after_detach(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_next_host_after_detach:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	libnvme_host_ref(h);
	libnvme_refresh_topology(ctx);

	if (libnvme_next_host(ctx, h)) {
		printf(" - next of a detached host is not NULL [FAIL]\n");
		pass = false;
	} else {
		printf(" - next of a detached host is NULL [PASS]\n");
	}

	libnvme_host_unref(h);
	libnvme_free_global_ctx(ctx);
	return pass;
}

static bool test_refresh_topology_null_ctx(void)
{
	int ret;

	printf("test_refresh_topology_null_ctx:\n");

	ret = libnvme_refresh_topology(NULL);
	if (ret != -EINVAL) {
		printf(" - NULL ctx returned %d, want %d [FAIL]\n",
		       ret, -EINVAL);
		return false;
	}

	printf(" - NULL ctx returned -EINVAL [PASS]\n");
	return true;
}

/**
 * test_host_survives_ctx_teardown - freeing the ctx must detach a host
 * that is still referenced. The last unref then frees both.
 */
static bool test_host_survives_ctx_teardown(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_host_survives_ctx_teardown:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	libnvme_host_ref(h);

	libnvme_free_global_ctx(ctx);

	if (libnvme_host_get_global_ctx(h) != NULL) {
		printf(" - host ctx not cleared after teardown [FAIL]\n");
		pass = false;
	} else {
		printf(" - host detached from torn-down ctx [PASS]\n");
	}

	libnvme_host_unref(h);

	printf(" - last unref after ctx teardown did not crash [PASS]\n");

	return pass;
}

/**
 * test_double_free_host_does_not_steal_a_ref - a second
 * libnvme_free_host() on the same host must do nothing.
 */
static bool test_double_free_host_does_not_steal_a_ref(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	bool pass = true;

	printf("test_double_free_host_does_not_steal_a_ref:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	libnvme_host_ref(h);

	libnvme_free_host(h);
	libnvme_free_host(h);

	if (h->refcount != 1) {
		printf(" - double free_host() refcount %d, want 1 [FAIL]\n",
		       h->refcount);
		pass = false;
	} else {
		printf(" - double free_host() did not steal the ref [PASS]\n");
	}

	libnvme_host_unref(h);
	libnvme_free_global_ctx(ctx);

	return pass;
}

/**
 * test_host_ref_debug_log_disabled_by_default - ref()/unref() write
 * nothing to stderr when LIBNVME_REF_DEBUG is unset or empty.
 */
static bool test_host_ref_debug_log_disabled_by_default(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	FILE *capture;
	int saved_stderr;
	char buf[256];
	size_t n;
	bool pass = true;

	printf("test_host_ref_debug_log_disabled_by_default:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	capture = tmpfile();
	shr_assert(capture);
	saved_stderr = dup(fileno(stderr));
	shr_assert(saved_stderr != -1);
	shr_assert(dup2(fileno(capture), fileno(stderr)) != -1);

	libnvme_host_ref(h);
	libnvme_host_unref(h);

	fflush(stderr);
	dup2(saved_stderr, fileno(stderr));
	close(saved_stderr);
	rewind(capture);
	n = fread(buf, 1, sizeof(buf) - 1, capture);
	buf[n] = '\0';
	fclose(capture);

	if (n != 0) {
		printf(" - no stderr, got %zu bytes: %s [FAIL]\n", n, buf);
		pass = false;
	} else {
		printf(" - no stderr output when disabled [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

/**
 * test_host_ref_debug_log_enabled - with LIBNVME_REF_DEBUG set,
 * libnvme_host_ref() logs call site and refcount to stderr.
 *
 * The variable is read once per process, so meson runs this test on its
 * own, with --ref-debug.
 */
static bool test_host_ref_debug_log_enabled(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	FILE *capture;
	int saved_stderr;
	char buf[256];
	size_t n;
	bool pass;

	printf("test_host_ref_debug_log_enabled:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	capture = tmpfile();
	shr_assert(capture);
	saved_stderr = dup(fileno(stderr));
	shr_assert(saved_stderr != -1);
	shr_assert(dup2(fileno(capture), fileno(stderr)) != -1);

	libnvme_host_ref(h);
	libnvme_host_unref(h);

	fflush(stderr);
	dup2(saved_stderr, fileno(stderr));
	close(saved_stderr);
	rewind(capture);
	n = fread(buf, 1, sizeof(buf) - 1, capture);
	buf[n] = '\0';
	fclose(capture);

	pass = n != 0 && strstr(buf, "tree.c") && strstr(buf, "ref host=") &&
	       strstr(buf, "count=2");
	if (!pass)
		printf(" - stderr shows call site, got: %s [FAIL]\n", buf);
	else
		printf(" - stderr shows call site and refcount [PASS]\n");

	libnvme_free_global_ctx(ctx);
	return pass;
}

#define STRESS_THREAD_COUNT 8
#define STRESS_ITERATIONS   50000

static void *ref_unref_thread(void *arg)
{
	struct libnvme_host *h = arg;
	int i;

	for (i = 0; i < STRESS_ITERATIONS; i++) {
		libnvme_host_ref(h);
		libnvme_host_unref(h);
	}

	return NULL;
}

/**
 * test_host_ref_unref_is_thread_safe - no ref or unref may get lost when
 * several threads use the same host.
 */
static bool test_host_ref_unref_is_thread_safe(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	pthread_t threads[STRESS_THREAD_COUNT];
	int i;
	bool pass = true;

	printf("test_host_ref_unref_is_thread_safe:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));
	shr_assert(h);

	for (i = 0; i < STRESS_THREAD_COUNT; i++)
		shr_assert(!pthread_create(&threads[i], NULL,
				ref_unref_thread, h));

	for (i = 0; i < STRESS_THREAD_COUNT; i++)
		shr_assert(!pthread_join(threads[i], NULL));

	if (h->refcount != 1) {
		printf(" - refcount 1 after %d x %d ref/unref, got %d [FAIL]\n",
			STRESS_THREAD_COUNT, STRESS_ITERATIONS, h->refcount);
		pass = false;
	} else {
		printf(" - refcount 1 after %d x %d ref/unref [PASS]\n",
			STRESS_THREAD_COUNT, STRESS_ITERATIONS);
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

#define RACE_THREAD_COUNT 4
#define RACE_ITERATIONS   5000

static void *lookup_ref_thread(void *arg)
{
	struct libnvme_global_ctx *ctx = arg;
	int i;

	for (i = 0; i < RACE_ITERATIONS; i++) {
		struct libnvme_host *h, *next;

		shr_assert(!libnvme_get_host_ref(ctx, HOSTNQN_1, HOSTID_1, &h));
		shr_assert(streq(libnvme_host_get_hostnqn(h), HOSTNQN_1));
		libnvme_host_unref(h);

		h = libnvme_next_host_ref(ctx, NULL);
		while (h) {
			shr_assert(libnvme_host_get_hostnqn(h));
			next = libnvme_next_host_ref(ctx, h);
			libnvme_host_unref(h);
			h = next;
		}
	}

	return NULL;
}

static void *churn_thread(void *arg)
{
	struct libnvme_global_ctx *ctx = arg;
	int i;

	for (i = 0; i < RACE_ITERATIONS; i++) {
		struct libnvme_host *h;

		h = libnvme_next_host_ref(ctx, NULL);
		if (!h)
			continue;
		libnvme_free_host(h);
		libnvme_host_unref(h);
	}

	return NULL;
}

/**
 * test_lookup_ref_races_with_free - libnvme_get_host_ref() and
 * libnvme_next_host_ref() must never return a host that another thread is
 * freeing.
 */
static bool test_lookup_ref_races_with_free(void)
{
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	pthread_t lookers[RACE_THREAD_COUNT], churners[RACE_THREAD_COUNT];
	int i;
	bool pass = true;

	printf("test_lookup_ref_races_with_free:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	for (i = 0; i < RACE_THREAD_COUNT; i++) {
		shr_assert(!pthread_create(&lookers[i], NULL,
				lookup_ref_thread, ctx));
		shr_assert(!pthread_create(&churners[i], NULL,
				churn_thread, ctx));
	}
	for (i = 0; i < RACE_THREAD_COUNT; i++) {
		shr_assert(!pthread_join(lookers[i], NULL));
		shr_assert(!pthread_join(churners[i], NULL));
	}

	if (libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h) ||
	    !streq(libnvme_host_get_hostnqn(h), HOSTNQN_1)) {
		printf(" - tree unusable after the race [FAIL]\n");
		pass = false;
	} else {
		printf(" - concurrent lookup/ref vs free survived [PASS]\n");
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

#define ADD_THREAD_COUNT 2
/* Few, because CCAN_LIST_DEBUG checks the whole list at every step. */
#define ADD_ITERATIONS   250

struct add_subsys_args {
	struct libnvme_global_ctx *ctx;
	struct libnvme_host *h;
	pthread_barrier_t *start;
	int id;
};

static void *add_subsystems_thread(void *arg)
{
	struct add_subsys_args *a = arg;
	int i;

	pthread_barrier_wait(a->start);

	for (i = 0; i < ADD_ITERATIONS; i++) {
		struct libnvme_subsystem *s;
		char nqn[64];

		snprintf(nqn, sizeof(nqn), "nqn.test:%d.%d", a->id, i);
		shr_assert(!libnvme_get_subsystem(a->ctx, a->h, NULL, nqn, &s));
	}

	return NULL;
}

/**
 * test_get_subsystem_is_thread_safe - subsystems added to one host by
 * several threads must all end up in its list.
 */
static bool test_get_subsystem_is_thread_safe(void)
{
	struct add_subsys_args args[ADD_THREAD_COUNT];
	pthread_t threads[ADD_THREAD_COUNT];
	int i, count = 0, want = ADD_THREAD_COUNT * ADD_ITERATIONS;
	struct libnvme_global_ctx *ctx;
	struct libnvme_subsystem *s;
	struct libnvme_host *h;
	pthread_barrier_t start;
	bool pass = true;

	printf("test_get_subsystem_is_thread_safe:\n");

	ctx = libnvme_create_global_ctx();
	shr_assert(ctx);

	libnvme_set_logging_file(ctx, stdout);
	libnvme_set_logging_level(ctx, LIBNVME_LOG_ERR, false, false);

	shr_assert(!libnvme_get_host(ctx, HOSTNQN_1, HOSTID_1, &h));

	shr_assert(!pthread_barrier_init(&start, NULL, ADD_THREAD_COUNT));
	for (i = 0; i < ADD_THREAD_COUNT; i++) {
		args[i] = (struct add_subsys_args){
			.ctx = ctx, .h = h, .start = &start, .id = i };
		shr_assert(!pthread_create(&threads[i], NULL,
				add_subsystems_thread, &args[i]));
	}
	for (i = 0; i < ADD_THREAD_COUNT; i++)
		shr_assert(!pthread_join(threads[i], NULL));

	pthread_barrier_destroy(&start);

	libnvme_for_each_subsystem(h, s)
		count++;

	if (count != want) {
		printf(" - %d subsystems, want %d [FAIL]\n", count, want);
		pass = false;
	} else {
		printf(" - all %d subsystems found [PASS]\n", want);
	}

	libnvme_free_global_ctx(ctx);
	return pass;
}

int main(int argc, char *argv[])
{
	bool pass = true;

	if (argc > 1 && !strcmp(argv[1], "--ref-debug")) {
		pass = test_host_ref_debug_log_enabled();
		fflush(stdout);
		exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
	}

	pass &= test_host_dedup();
	pass &= test_hostid_from_hostnqn();
	pass &= test_host_attrs();
	pass &= test_host_iteration();
	pass &= test_subsystem_dedup();
	pass &= test_subsystem_attrs();
	pass &= test_ns_attr_not_null();
	pass &= test_subsystem_iteration();
	pass &= test_host_ref_unref();
	pass &= test_host_ref_survives_refresh_topology();
	pass &= test_owned_host_lookup();
	pass &= test_next_host_after_detach();
	pass &= test_refresh_topology_null_ctx();
	pass &= test_host_survives_ctx_teardown();
	pass &= test_double_free_host_does_not_steal_a_ref();
	pass &= test_host_ref_debug_log_disabled_by_default();
	pass &= test_host_ref_unref_is_thread_safe();
	pass &= test_lookup_ref_races_with_free();
	pass &= test_get_subsystem_is_thread_safe();

	fflush(stdout);
	exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
}
