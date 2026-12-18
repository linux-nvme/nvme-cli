/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * This file is part of libnvme.
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors: Keith Busch <keith.busch@wdc.com>
 *	    Chaitanya Kulkarni <chaitanya.kulkarni@wdc.com>
 */
#pragma once

#include <stdbool.h>
#include <stdio.h>

#include <nvme/lib-types.h>

enum libnvme_log_level {
	LIBNVME_LOG_ERR           = 0,
	LIBNVME_LOG_WARN          = 1,
	LIBNVME_LOG_INFO          = 2,
	LIBNVME_LOG_DEBUG         = 3,
	LIBNVME_LOG_DEBUG_VERBOSE = 4,
};

#define LIBNVME_DEFAULT_LOGLEVEL LIBNVME_LOG_WARN

/**
 * libnvme_create_global_ctx() - Initialize global context object
 *
 * Creates a global context with default settings: logging to stderr at
 * LIBNVME_DEFAULT_LOGLEVEL.  Use libnvme_set_logging_file() and
 * libnvme_set_logging_level() to adjust these after creation.
 *
 * Return: Initialized &struct libnvme_global_ctx object
 */
struct libnvme_global_ctx *libnvme_create_global_ctx(void);

/**
 * libnvme_free_global_ctx() - Free global context object
 * @ctx:	&struct libnvme_global_ctx object
 *
 * Detaches and releases the tree's reference on every host in @ctx,
 * then releases the caller's own reference on @ctx. A host that is
 * still referenced elsewhere survives this call (see
 * libnvme_host_ref()), and keeps @ctx's memory valid until that
 * host's own last reference is released -- so @ctx is not necessarily
 * freed by the time this returns.
 */
void libnvme_free_global_ctx(struct libnvme_global_ctx *ctx);

/**
 * libnvme_topology_lock() - Lock a context's topology for this thread
 * @ctx:	&struct libnvme_global_ctx object
 *
 * A host from libnvme_get_host() or libnvme_first_host()/_next_host()
 * is borrowed: another thread can detach and free it right after.
 * Hold this lock across such a lookup and the libnvme_host_ref() that
 * follows, so the two are atomic with respect to libnvme_free_host(),
 * libnvme_refresh_topology() and libnvme_free_global_ctx(). Recursive:
 * safe to call again while already held.
 */
void libnvme_topology_lock(struct libnvme_global_ctx *ctx);

/**
 * libnvme_topology_unlock() - Undo libnvme_topology_lock()
 * @ctx:	&struct libnvme_global_ctx object
 */
void libnvme_topology_unlock(struct libnvme_global_ctx *ctx);

/**
 * libnvme_set_owner() - Set the orchestrator identity for the registry
 * @ctx:	&struct libnvme_global_ctx object
 * @owner:	Orchestrator identity string (e.g. "stas", "pre-os").
 *
 * Records the orchestrator identity used when claiming registry ownership of
 * connections made through @ctx.  "nbft" is the old name of "pre-os" and is
 * recorded as "pre-os".  A later call overwrites the previous value;
 * treating the identity as immutable is a policy decision left to the caller.
 * A process that does not participate in the registry simply never calls this.
 *
 * This is the supported way to record the registry owner;
 * libnvme_create_global_ctx() deliberately takes no owner parameter.
 *
 * See also: libnvmf_get_owner_from_tid() and libnvmf_get_owner_from_fctx()
 * (fabrics.h) to look up who owns a candidate connection before connecting
 * it, and libnvmf_registry_retrieve() (registry.h) to read a live
 * controller's registry entry directly.
 *
 * Return: 0 on success, -EINVAL or -ENOMEM on error.
 */
int libnvme_set_owner(struct libnvme_global_ctx *ctx, const char *owner);

/**
 * libnvme_set_test_base_dir() - Reroot libnvme's on-disk files for testing
 * @ctx:	&struct libnvme_global_ctx object
 * @path:	Sandbox directory under /tmp, or NULL to restore defaults
 *
 * Redirects the files libnvme reads and writes (the exclusion list, the
 * ownership registry, the host NQN and host ID files, ...) under @path
 * instead of their production locations, so a test can run against a
 * throwaway directory.  For safety @path must be
 * confined to /tmp and contain no ".." component; anything else is rejected.
 * Passing NULL clears a previously set override.
 *
 * Return: 0 on success, -EINVAL if @ctx is NULL or @path is not a valid
 * sandbox path, -ENOMEM on allocation failure.
 */
int libnvme_set_test_base_dir(struct libnvme_global_ctx *ctx, const char *path);

/**
 * libnvme_set_test_sysfs_dir() - Set libnvme's lookup sysfs path for testing
 * @ctx:	&struct libnvme_global_ctx object
 * @path:	Directory with sysfs or NULL to restore defaults
 *
 * Return: 0 on success, -EINVAL if @ctx is NULL, -ENOMEM on allocation
 * failure.
 */
int libnvme_set_test_sysfs_dir(struct libnvme_global_ctx *ctx, const char *path);

/**
 * libnvme_set_logging_level() - Set current logging level
 * @ctx:	struct libnvme_global_ctx object
 * @log_level:	Logging level to set
 * @log_pid:	Boolean to enable logging of the PID
 * @log_tstamp:	Boolean to enable logging of the timestamp
 *
 * Sets the current logging level for the global context.
 */
void libnvme_set_logging_level(struct libnvme_global_ctx *ctx, int log_level,
		bool log_pid, bool log_tstamp);

/**
 * libnvme_get_logging_level() - Get current logging level
 * @ctx:	struct libnvme_global_ctx object
 * @log_pid:	Pointer to store a current value of logging of
 *		the PID flag at (optional).
 * @log_tstamp:	Pointer to store a current value of logging of
 *		the timestamp flag at (optional).
 *
 * Retrieves current values of logging variables.
 *
 * Return: current log level value or LIBNVME_DEFAULT_LOGLEVEL if not initialized.
 */
int libnvme_get_logging_level(struct libnvme_global_ctx *ctx, bool *log_pid,
		bool *log_tstamp);

/**
 * libnvme_set_logging_file() - Set the log output file for the global context
 * @ctx:	struct libnvme_global_ctx object
 * @fp:		File stream to write log messages to, or NULL to use stderr
 *
 * Sets the file descriptor used for log output.  Passing NULL reverts to the
 * default (stderr).
 */
void libnvme_set_logging_file(struct libnvme_global_ctx *ctx, FILE *fp);

/**
 * libnvme_open() - Open an nvme controller or namespace device
 * @ctx:	struct libnvme_global_ctx object
 * @name:	The basename of the device to open
 * @flags:	Flags to pass to the underlying open(2) call, e.g. O_RDONLY
 *		or O_RDONLY | O_EXCL
 * @hdl:	Transport handle to return
 *
 * This will look for the handle in /dev/ and validate the name and filetype
 * match linux conventions.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int libnvme_open(struct libnvme_global_ctx *ctx, const char *name, int flags,
	      struct libnvme_transport_handle **hdl);

/**
 * libnvme_close() - Close transport handle
 * @hdl:	Transport handle
 */
void libnvme_close(struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_get_fd - Return file descriptor from
 * the transport handle
 * @hdl:	Transport handle
 *
 * If the device handle is for a ioctl based device,
 * libnvme_transport_handle_get_fd will return a valid file descriptor.
 *
 * Return: File descriptor for an IOCTL based transport handle,
 * otherwise LIBNVME_INVALID_FD.
 */
libnvme_fd_t libnvme_transport_handle_get_fd(
		struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_get_mi_ep() - get the MI endpoint from a
 * transport handle
 * @hdl: transport handle
 *
 * Retrieve the MI endpoint associated with this transport handle. Only valid
 * for MI-type transport handles (check with libnvme_transport_handle_is_mi
 * first).
 *
 * Return: the MI endpoint, or NULL if the handle is not an MI handle.
 */
struct libnvme_mi_ep *libnvme_transport_handle_get_mi_ep(
		struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_get_name - Return name of the device
 * transport handle
 * @hdl:	Transport handle
 *
 * Return: Device file name, otherwise NULL.
 */
const char *libnvme_transport_handle_get_name(
		struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_is_ctrl - Check if transport handle is a
 * controller device
 * @hdl:	Transport handle
 *
 * Return: Return true if transport handle is a controller device,
 * otherwise false.
 */
bool libnvme_transport_handle_is_ctrl(struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_is_direct - Check if transport handle is using IOCTL
 * interface
 * @hdl:	Transport handle
 *
 * Handles opened through the privilege separation helper use the IOCTL
 * interface as well, in the helper; they have no file descriptor.
 *
 * Return: Return true if transport handle is using IOCTL interface,
 * otherwise false.
 */
bool libnvme_transport_handle_is_direct(struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_is_mi - Check if transport handle is a using MI
 * interface
 * @hdl:	Transport handle
 *
 * Return: Return true if transport handle is using MI interface,
 * otherwise false.
 */
bool libnvme_transport_handle_is_mi(struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_is_ns - Check if transport handle is a
 * namespace device
 * @hdl:	Transport handle
 *
 * Return: Return true if transport handle is a namespace device,
 * otherwise false.
 */
bool libnvme_transport_handle_is_ns(struct libnvme_transport_handle *hdl);

/**
 * libnvme_transport_handle_set_submit_entry() - Install a submit-entry callback
 * @hdl:	Transport handle to configure
 * @submit_entry: Callback invoked immediately before a passthrough command is
 *		submitted. The function receives the command about to be issued
 *		and may return an opaque pointer representing per-command
 *		context. This pointer is later passed unmodified to the
 *		submit-exit callback. Implementations typically use this hook
 *		for logging, tracing, or allocating per-command state.
 *
 * Installs a user-defined callback that is invoked at the moment a passthrough
 * command enters the NVMe submission path. Passing NULL removes any previously
 * installed callback.
 *
 * Return: None.
 */
void libnvme_transport_handle_set_submit_entry(
		struct libnvme_transport_handle *hdl,
		void *(*submit_entry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd));

/**
 * libnvme_transport_handle_set_submit_exit() - Install a submit-exit callback
 * @hdl:	Transport handle to configure
 * @submit_exit: Callback invoked after a passthrough command completes. The
 *		function receives the command, the completion status @err
 *		(0 for success, a negative errno, or an NVMe status value), and
 *		the @user_data pointer returned earlier by the submit-entry
 *		callback. Implementations typically use this hook for logging,
 *		tracing, or freeing per-command state.
 *
 * Installs a callback that is invoked when a passthrough command leaves the
 * NVMe submission path. Passing NULL removes any previously installed callback.
 *
 * Return: None.
 */
void libnvme_transport_handle_set_submit_exit(
		struct libnvme_transport_handle *hdl,
		void (*submit_exit)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd,
				int err, void *user_data));

/**
 * libnvme_transport_handle_set_decide_retry() - Install a retry-decision
 * callback
 * @hdl:	Transport handle to configure
 * @decide_retry: Callback used to determine whether a passthrough command
 *		should be retried after an error. The function is called with
 *		the command that failed and the error code returned by the
 *		kernel or device. The callback should return true if the
 *		submission path should retry the command, or false if the
 *		error is final.
 *
 * Installs a user-provided callback to control retry behavior for
 * passthrough commands issued through @hdl. This allows transports or
 * higher-level logic to implement custom retry policies, such as retrying on
 * transient conditions like -EAGAIN or device-specific status codes.
 *
 * Passing NULL clears any previously installed callback and reverts to the
 * default behavior (no retries).
 *
 * Return: None.
 */
void libnvme_transport_handle_set_decide_retry(
		struct libnvme_transport_handle *hdl,
		bool (*decide_retry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd, int err));

/**
 * libnvme_transport_handle_set_decide_retry2() - Install a retry-decision
 * callback with per-command user data
 * @hdl:	Transport handle to configure
 * @decide_retry: Callback used to determine whether a passthrough command
 *		should be retried after an error. The function is called with
 *		the command that failed, the error code returned by the kernel
 *		or device, and the @user_data pointer returned earlier by the
 *		submit-entry callback for this command. The callback should
 *		return true if the submission path should retry the command,
 *		or false if the error is final.
 *
 * Like libnvme_transport_handle_set_decide_retry(), but the callback also
 * receives the per-command user data, allowing retry state (for example a
 * retry budget) to be tracked per command rather than globally. When both
 * callbacks are installed, this one takes precedence.
 *
 * Passing NULL removes the callback and reverts to the callback installed
 * with libnvme_transport_handle_set_decide_retry(), if any.
 *
 * Return: None.
 */
void libnvme_transport_handle_set_decide_retry2(
		struct libnvme_transport_handle *hdl,
		bool (*decide_retry)(struct libnvme_transport_handle *hdl,
				struct libnvme_passthru_cmd *cmd, int err,
				void *user_data));

/**
 * libnvme_transport_handle_set_timeout() - Set the default command timeout
 * @hdl:	Transport handle to configure
 * @timeout_ms:	Timeout in milliseconds. A value of 0 means use the kernel
 *		default (NVME_DEFAULT_IOCTL_TIMEOUT).
 *
 * Sets a default timeout that is applied to every passthrough command
 * submitted through @hdl when the command's own timeout_ms field is 0.
 * Commands that set a non-zero timeout_ms override this default.
 */
void libnvme_transport_handle_set_timeout(struct libnvme_transport_handle *hdl,
		__u32 timeout_ms);
