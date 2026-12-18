// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of libnvme.
 * Copyright (c) 2021 SUSE Software Solutions
 *
 * Authors: Hannes Reinecke <hare@suse.de>
 */
#pragma once

#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <string.h>

#ifdef CONFIG_FABRICS
#include <ifaddrs.h>
#endif

#include <ccan/list/list.h>

#include <shared/compiler-attributes-util.h>
#include <shared/string-util.h>

#include "nvme/nvme-types.h"
#include "nvme/lib-types.h"

#include <nvme/lib.h>
#include <nvme/tree.h>

#include "cleanup.h"

struct libnvme_passthru_completion;
struct libnvme_async_req;
struct libnvme_loopback_cmd;

/* Opaque: each is defined only in its own generated .c file -- see
 * generate_attr_accessors.py. No other file may see their layout.
 */
struct libnvme_ctrl_attrs;
struct libnvme_path_attrs;
struct libnvme_ns_attrs;
struct libnvme_subsystem_attrs;

/* The paths of libnvme_sysfs_path(), cached in the global context */
enum libnvme_sysfs_path {
	LIBNVME_SYSFS_SUBSYS,
	LIBNVME_SYSFS_CTRL,
	LIBNVME_SYSFS_NS,
	LIBNVME_SYSFS_SLOTS,
	LIBNVME_SYSFS_UUID_IBM,
	LIBNVME_SYSFS_DMI_ENTRIES,
	LIBNVME_SYSFS_DMI_PROD_UUID,
	LIBNVME_SYSFS_MACHINE_ID,
	LIBNVME_SYSFS_PATH_MAX,
};

const char *libnvme_subsys_sysfs_dir(struct libnvme_global_ctx *ctx);
const char *libnvme_ctrl_sysfs_dir(struct libnvme_global_ctx *ctx);
const char *libnvme_ns_sysfs_dir(struct libnvme_global_ctx *ctx);
const char *libnvme_slots_sysfs_dir(struct libnvme_global_ctx *ctx);
const char *libnvme_uuid_ibm_filename(struct libnvme_global_ctx *ctx);
const char *libnvme_dmi_entries_dir(struct libnvme_global_ctx *ctx);
const char *libnvme_dmi_product_uuid_filename(struct libnvme_global_ctx *ctx);
const char *libnvme_machine_id_filename(struct libnvme_global_ctx *ctx);
void libnvme_free_sysfs_paths(struct libnvme_global_ctx *ctx);

struct linux_passthru_cmd32 {
	__u8    opcode;
	__u8    flags;
	__u16   rsvd1;
	__u32   nsid;
	__u32   cdw2;
	__u32   cdw3;
	__u64   metadata;
	__u64   addr;
	__u32   metadata_len;
	__u32   data_len;
	__u32   cdw10;
	__u32   cdw11;
	__u32   cdw12;
	__u32   cdw13;
	__u32   cdw14;
	__u32   cdw15;
	__u32   timeout_ms;
	__u32   result;
};

struct linux_passthru_cmd64 {
	__u8    opcode;
	__u8    flags;
	__u16   rsvd1;
	__u32   nsid;
	__u32   cdw2;
	__u32   cdw3;
	__u64   metadata;
	__u64   addr;
	__u32   metadata_len;
	__u32   data_len;
	__u32   cdw10;
	__u32   cdw11;
	__u32   cdw12;
	__u32   cdw13;
	__u32   cdw14;
	__u32   cdw15;
	__u32   timeout_ms;
	__u32   rsvd2;
	__u64   result;
};

#define LIBNVME_IOCTL_ID		_IO('N', 0x40)
#define LIBNVME_IOCTL_RESET		_IO('N', 0x44)
#define LIBNVME_IOCTL_SUBSYS_RESET	_IO('N', 0x45)
#define LIBNVME_IOCTL_RESCAN		_IO('N', 0x46)

#define LIBNVME_IOCTL_ADMIN_CMD		_IOWR('N', 0x41, struct linux_passthru_cmd32)
#define LIBNVME_IOCTL_IO_CMD		_IOWR('N', 0x43, struct linux_passthru_cmd32)
#define LIBNVME_IOCTL_ADMIN64_CMD	_IOWR('N', 0x47, struct linux_passthru_cmd64)
#define LIBNVME_IOCTL_IO64_CMD		_IOWR('N', 0x48, struct linux_passthru_cmd64)

/* io_uring async commands: */
#define LIBNVME_URING_CMD_IO		_IOWR('N', 0x80, struct libnvme_uring_cmd)
#define LIBNVME_URING_CMD_IO_VEC	_IOWR('N', 0x81, struct libnvme_uring_cmd)
#define LIBNVME_URING_CMD_ADMIN		_IOWR('N', 0x82, struct libnvme_uring_cmd)
#define LIBNVME_URING_CMD_ADMIN_VEC	_IOWR('N', 0x83, struct libnvme_uring_cmd)

/**
 * struct libnvme_fabrics_config - Defines all linux nvme fabrics initiator options
 * @queue_size:		Number of IO queue entries
 * @nr_io_queues:	Number of controller IO queues to establish
 * @reconnect_delay:	Time between two consecutive reconnect attempts.
 * @ctrl_loss_tmo:	Override the default controller reconnect attempt timeout in seconds
 * @fast_io_fail_tmo:	Set the fast I/O fail timeout in seconds.
 * @keep_alive_tmo:	Override the default keep-alive-timeout to this value in seconds
 * @nr_write_queues:	Number of queues to use for exclusively for writing
 * @nr_poll_queues:	Number of queues to reserve for polling completions
 * @tos:		Type of service
 * @keyring_id:		Keyring to store and lookup keys
 * @tls_key_id:		TLS PSK for the connection
 * @tls_configured_key_id: TLS PSK for connect command for the connection
 * @duplicate_connect:	Allow multiple connections to the same target
 * @disable_sqflow:	Disable controller sq flow control
 * @hdr_digest:		Generate/verify header digest (TCP)
 * @data_digest:	Generate/verify data digest (TCP)
 * @tls:		Start TLS on the connection (TCP)
 * @concat:		Enable secure concatenation (TCP)
 */
struct libnvme_fabrics_config { // !generate-dict-table !nested-accessors
	int queue_size;
	int nr_io_queues;
	int reconnect_delay;
	int ctrl_loss_tmo;
	int fast_io_fail_tmo;
	int keep_alive_tmo;
	int nr_write_queues;
	int nr_poll_queues;
	int tos;
	long keyring_id;
	long tls_key_id;
	long tls_configured_key_id;

	bool duplicate_connect;
	bool disable_sqflow;
	bool hdr_digest;
	bool data_digest;
	bool tls;
	bool concat;
};

/**
 * struct libnvme_ctrl_params - Parameters for creating a controller instance
 * @transport:		Transport type: loop, fc, rdma, tcp, pcie, apple-nvme
 * @traddr:		Transport address (destination address)
 * @host_traddr:	Host transport address (source address)
 * @host_iface:		Host interface for connection (tcp only)
 * @trsvcid:		Transport service ID
 * @subsysnqn:		Subsystem NQN
 * @cfg:		Fabrics tuning parameters
 */
struct libnvme_ctrl_params { // !nested-accessors
	const char *transport;
	const char *traddr;
	const char *host_traddr;
	const char *host_iface;
	const char *trsvcid;
	const char *subsysnqn;
	struct libnvme_fabrics_config cfg; // !access:nested
};

void libnvme_fabrics_config_copy(struct libnvme_fabrics_config *dst,
		const struct libnvme_fabrics_config *src);

struct libnvme_log {
	int fd;
	int level;
	bool pid;
	bool timestamp;
};

enum libnvme_transport_handle_type {
	LIBNVME_TRANSPORT_HANDLE_TYPE_UNKNOWN = 0,
	LIBNVME_TRANSPORT_HANDLE_TYPE_DIRECT,
	LIBNVME_TRANSPORT_HANDLE_TYPE_MI,
	LIBNVME_TRANSPORT_HANDLE_TYPE_LOOPBACK,
	LIBNVME_TRANSPORT_HANDLE_TYPE_PRIVSEP,
};

enum ioctl_state {
	IOCTL_STATE_UNKNOWN = 0,
	IOCTL_STATE_IOCTL32 = 1,
	IOCTL_STATE_IOCTL64 = 2,
};

enum libnvme_io_uring_state {
	LIBNVME_IO_URING_STATE_UNKNOWN = 0,
	LIBNVME_IO_URING_STATE_NOT_AVAILABLE,
	LIBNVME_IO_URING_STATE_AVAILABLE,
};

struct libnvme_transport_handle {
	struct libnvme_global_ctx *ctx;
	enum libnvme_transport_handle_type type;
	char *name;

	void *(*submit_entry)(struct libnvme_transport_handle *hdl,
			struct libnvme_passthru_cmd *cmd);
	void (*submit_exit)(struct libnvme_transport_handle *hdl,
			struct libnvme_passthru_cmd *cmd,
			int err, void *user_data);
	bool (*decide_retry)(struct libnvme_transport_handle *hdl,
			struct libnvme_passthru_cmd *cmd, int err);
	bool (*decide_retry2)(struct libnvme_transport_handle *hdl,
			struct libnvme_passthru_cmd *cmd, int err,
			void *user_data);

	/* global command timeout */
	__u32 timeout;

	/* direct */
	libnvme_fd_t fd;
	struct stat stat;
	enum ioctl_state ioctl_admin_state;
	enum ioctl_state ioctl_io_state;
	enum libnvme_io_uring_state uring_state;
	bool ns_chardev;	/* ngXnY: the char device of a namespace */
#ifdef CONFIG_LIBURING
	unsigned int uring_pending;
	struct io_uring *ring;
	struct libnvme_async_req *dry_run_head;
	struct libnvme_async_req *dry_run_tail;
#endif

#ifdef CONFIG_MI
	/* mi */
	struct libnvme_mi_ep *ep;
	__u16 id;
	struct list_node ep_entry;
#endif

#ifdef CONFIG_LOOPBACK
	/* loopback: borrowed pointers into caller-owned command sequences */
	const struct libnvme_loopback_cmd *loopback_admin_cmds;
	size_t loopback_admin_remaining;
	const struct libnvme_loopback_cmd *loopback_io_cmds;
	size_t loopback_io_remaining;
#endif

	/* privsep */
	struct libnvme_privsep *privsep;
	__u32 privsep_id;

	struct libnvme_log *log;
};

/*
 * Invoke the retry-decision callback. The decide_retry2 variant also
 * receives the per-command user_data returned by submit_entry(), so
 * callers can track retry state per command instead of globally.
 */
static inline bool __libnvme_decide_retry_call(
		struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd, int err, void *user_data)
{
	if (hdl->decide_retry2)
		return hdl->decide_retry2(hdl, cmd, err, user_data);
	return hdl->decide_retry(hdl, cmd, err);
}

enum libnvme_stat_group {
	READ = 0,
	WRITE,
	DISCARD,
	FLUSH,

	NR_STAT_GROUPS
};

struct libnvme_stat {
	struct {
		unsigned long ios;
		unsigned long merges;
		unsigned long long sectors;
		unsigned int ticks;	/* in milliseconds */
	} group[NR_STAT_GROUPS];

	unsigned int inflights;
	unsigned int io_ticks;		/* in milliseconds */
	unsigned int tot_ticks;		/* in milliseconds */

	double ts_ms;			/* timestamp when the stat is updated */
};

struct libnvme_path {		// !generate-accessors:read=generated,write=none !generate-python:alias=Path
	struct list_node entry;
	struct list_node nentry;

	/* Double-buffered gendisk I/O stats: stat[curr_idx] is the latest
	 * snapshot, stat[!curr_idx] the previous one. curr_idx toggles on
	 * each update_stat() call; diffstat selects raw vs. delta for getters.
	 * Managed exclusively by the stat subsystem — do not access directly.
	 */
	struct libnvme_stat stat[2];
	unsigned int curr_idx;	       // !access:read=none
	bool diffstat;		       // !access:read=none

	struct libnvme_ctrl *c;
	struct libnvme_ns *n;

	char *name;		       // !access:write=generated
	char *sysfs_dir;	       // !access:write=generated

	/* Opaque: field list is PATH_ATTRS in attr_accessors_specs.py. */
	struct libnvme_path_attrs *attrs;	// !access:read=none
};

struct libnvme_ns_head {
	struct list_head paths;
	struct libnvme_ns *n;

	char *sysfs_dir;
};

struct libnvme_ns {  // !generate-accessors:read=generated,write=none !generate-python:alias=Namespace
	struct list_node entry;

	struct libnvme_subsystem *s;
	struct libnvme_ctrl *c;
	struct libnvme_ns_head *head;

	struct libnvme_global_ctx *ctx;

	/* Double-buffered gendisk I/O stats: stat[curr_idx] is the latest
	 * snapshot, stat[!curr_idx] the previous one. curr_idx toggles on
	 * each update_stat() call; diffstat selects raw vs. delta for getters.
	 * Managed exclusively by the stat subsystem — do not access directly.
	 */
	struct libnvme_stat stat[2];
	unsigned int curr_idx;		     // !access:read=none
	bool diffstat;			     // !access:read=none

	struct libnvme_transport_handle *hdl;
	__u32 nsid;			     // !access:write=generated
	char *name;
	char *generic_name;
	char *sysfs_dir;		     // !access:write=generated

	/* Opaque: field list is NS_ATTRS in attr_accessors_specs.py. */
	struct libnvme_ns_attrs *attrs;	// !access:read=none
};

struct libnvme_ctrl {  // !generate-accessors:read=generated,write=none !generate-python:alias=Ctrl
	struct list_node entry;
	struct list_head paths;
	struct list_head namespaces;
	struct libnvme_subsystem *s;

	struct libnvme_global_ctx *ctx;
	struct libnvme_transport_handle *hdl;
	char *name;
	char *sysfs_dir;
	char *address;
	char *state;			// !access:read=custom
	char *transport;
	char *subsysnqn;
	char *traddr;
	char *trsvcid;
	char *tls_key_identity;		// !access:write=generated
	char *tls_key;			// !access:write=generated
	char *host_traddr;
	char *host_iface;
	bool discovery_ctrl;		// !access:write=generated
	bool unique_discovery_ctrl;	// !access:write=generated
	bool discovered;		// !access:write=generated
	bool persistent;		// !access:write=generated
	struct libnvme_fabrics_config cfg; // !access:nested:write=none

	/* Opaque: field list is CTRL_ATTRS in attr_accessors_specs.py. */
	struct libnvme_ctrl_attrs *attrs;	// !access:read=none
};

struct libnvme_subsystem {  // !generate-accessors:read=generated,write=none !generate-python:alias=Subsystem
	struct list_node entry;
	struct list_head ctrls;
	struct list_head namespaces;
	struct libnvme_host *h;

	char *name;
	char *sysfs_dir;
	char *subsysnqn;
	char *subsystype;

	/* Opaque: field list is SUBSYS_ATTRS in attr_accessors_specs.py. */
	struct libnvme_subsystem_attrs *attrs;	// !access:read=none
};

struct libnvme_host {  // !generate-accessors:read=generated,write=none !generate-python:alias=Host
	struct list_node entry;
	struct list_head subsystems;

	/* Always valid for as long as @h is: a host holds a reference on
	 * its ctx (see __libnvme_global_ctx_ref()/_unref() in lib.c), so
	 * ctx can't be freed out from under a still-referenced host. Use
	 * libnvme_host_get_global_ctx() to check @attached instead of
	 * reading this directly.
	 */
	struct libnvme_global_ctx *ctx;
	bool attached;			// !access:read=none

	char *hostnqn;
	char *hostid;
	char *kxchap_host_key;		// !access:write=generated
	char *hostsymname;		// !access:write=generated
	atomic_int refcount;		// !access:read=none
};

struct libnvme_fabric_options { // !generate-accessors
	bool cntlid;
	bool concat;
	bool ctrl_loss_tmo;
	bool data_digest;
	bool dhchap_ctrl_secret;
	bool dhchap_secret;
	bool disable_sqflow;
	bool discovery;
	bool duplicate_connect;
	bool fast_io_fail_tmo;
	bool hdr_digest;
	bool host_iface;
	bool host_traddr;
	bool hostid;
	bool hostnqn;
	bool instance;
	bool keep_alive_tmo;
	bool keyring;
	bool nqn;
	bool nr_io_queues;
	bool nr_poll_queues;
	bool nr_write_queues;
	bool queue_size;
	bool reconnect_delay;
	bool tls;
	bool tls_key;
	bool tos;
	bool traddr;
	bool transport;
	bool trsvcid;
};

struct libnvme_global_ctx { // !generate-accessors:read=none,write=none,prefix=libnvme !generate-python:alias=GlobalCtx
	/* The caller's own hold from libnvme_create_global_ctx(), plus one
	 * per host still referencing this ctx (see struct libnvme_host
	 * above). Actual teardown is deferred to the last __unref() of
	 * either kind, in __libnvme_global_ctx_unref().
	 */
	atomic_int refcount;

	/* Serializes ctx->hosts lookup/iteration against create/detach.
	 * Recursive, so a function that already holds it (or a caller
	 * using libnvme_topology_lock() around a lookup+ref) can call
	 * into another locking function without deadlocking itself.
	 */
	pthread_mutex_t topology_lock;
	/* Set under topology_lock by libnvme_free_global_ctx(), so a
	 * concurrent libnvme_create_host() can reject new hosts instead
	 * of racing the teardown.
	 */
	bool destroying;
	/*
	 * Orchestrator identity. Tri-state: NULL means --owner was never
	 * given, "" means an explicit disown, and a name means a claim.
	 * On a reuse the NULL case leaves the registry entry alone.
	 */
	char *owner;
	struct list_head endpoints; /* MI endpoints */
	struct list_head hosts;
	struct libnvme_log log;
	bool create_only;
	bool dry_run;		// !access:read=generated,write=generated
	struct libnvme_privsep *privsep;

	/* global options to steer libnvme behavior or overwrite defaults */
	bool force_4k;		// !access:read=generated,write=generated
	bool mi_probe_enabled;	// !access:read=generated,write=generated
	bool ioctl_probing;	// !access:read=generated,write=generated
	char *test_base_dir;
	char *test_sysfs_dir;
	/* the paths below test_sysfs_dir, see libnvme_sysfs_path() */
	char *sysfs_paths[LIBNVME_SYSFS_PATH_MAX];

#ifdef CONFIG_FABRICS
	struct libnvme_fabric_options *options;
	char **kernel_options; /* NULL-terminated, from /dev/nvme-fabrics */
	struct ifaddrs *ifaddrs_cache; /* init with libnvmf_getifaddrs() */
	struct libnvmf_vendor_defaults *vendor; /* vendor.c, on first use */
#endif
	char *hostnqn;		// !access:read=none,write=generated
	char *hostid;		// !access:read=none,write=generated
};
int libnvme_set_attr(const char *dir, const char *attr, const char *value);

void __libnvme_global_ctx_ref(struct libnvme_global_ctx *ctx);
void __libnvme_global_ctx_unref(struct libnvme_global_ctx *ctx);

/* RAII-style guard for ctx->topology_lock: libnvme_topology_guard(ctx)
 * locks @ctx and declares a variable that unlocks it on every exit
 * from the enclosing scope (return, break, goto), so an error path
 * can't forget to undo the lock.
 *
 * Don't let the guard's scope outlive a call that may be the last
 * unref of @ctx (e.g. libnvme_host_unref()): that can destroy
 * topology_lock while this guard still expects to unlock it. Close
 * the scope first, then make that call.
 */
struct libnvme_topology_guard {
	struct libnvme_global_ctx *ctx;
};

static inline void __libnvme_topology_guard_release(
		struct libnvme_topology_guard *g)
{
	libnvme_topology_unlock(g->ctx);
}

static inline struct libnvme_topology_guard __libnvme_topology_guard_acquire(
		struct libnvme_global_ctx *ctx)
{
	libnvme_topology_lock(ctx);
	return (struct libnvme_topology_guard){ .ctx = ctx };
}

#define __LIBNVME_CONCAT_(a, b) a##b
#define __LIBNVME_CONCAT(a, b) __LIBNVME_CONCAT_(a, b)

#define libnvme_topology_guard(ctx) \
	struct libnvme_topology_guard \
		__cleanup(__libnvme_topology_guard_release) __shr_unused \
		__LIBNVME_CONCAT(__libnvme_topology_guard_, __LINE__) = \
			__libnvme_topology_guard_acquire(ctx)

void *__libnvme_submit_entry(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd);
void __libnvme_submit_exit(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd, int err, void *user_data);
bool __libnvme_decide_retry(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd, int err);
int __libnvme_exec_dry_run(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd);
bool __libnvme_dry_run(struct libnvme_transport_handle *hdl, const char *op);

/* The steps of a /dev/nvme-fabrics transfer. */
enum libnvmf_dev_step {
	LIBNVMF_DEV_OPEN	= 0,
	LIBNVMF_DEV_WRITE	= 1,
	LIBNVMF_DEV_READ	= 2,
};

int __libnvme_transport_handle_open_privsep(
		struct libnvme_transport_handle *hdl, const char *name,
		int flags);
void __libnvme_transport_handle_close_privsep(
		struct libnvme_transport_handle *hdl);
int __libnvme_privsep_admin_passthru(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd);
int __libnvme_privsep_io_passthru(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd);
int __libnvme_privsep_op(struct libnvme_transport_handle *hdl, __u32 op,
		const void *arg, size_t arg_len, void *out, size_t out_len,
		__u64 *result);
int __libnvme_privsep_sed_ioctl(struct libnvme_transport_handle *hdl,
		__u32 request, const void *arg, size_t size);
ssize_t __libnvme_privsep_fabrics(struct libnvme_privsep *ps,
		const char *args, char *buf, size_t size,
		enum libnvmf_dev_step *step);
int __libnvme_privsep_delete_ctrl(struct libnvme_privsep *ps,
		const char *name);
/* Write @attr of @dev, see LIBNVME_PRIVSEP_OP_SET_ATTR. */
int __libnvme_privsep_set_attr(struct libnvme_privsep *ps, const char *dev,
		const char *attr, const char *value);

#ifdef CONFIG_MI
struct nvme_mi_msg_hdr;

void *__libnvme_mi_submit_entry(struct libnvme_mi_ep *ep,
		__u8 type, const struct nvme_mi_msg_hdr *hdr,
		size_t hdr_len, const void *data, size_t data_len);
void __libnvme_mi_submit_exit(struct libnvme_mi_ep *ep,
		__u8 type, const struct nvme_mi_msg_hdr *hdr,
		size_t hdr_len, const void *data, size_t data_len,
		void *user_data);
#endif

struct libnvme_transport_handle *__libnvme_open(struct libnvme_global_ctx *ctx,
		const char *name);
struct libnvme_transport_handle *__libnvme_create_transport_handle(
		struct libnvme_global_ctx *ctx);

int libnvme_create_ctrl(struct libnvme_global_ctx *ctx,
		const struct libnvme_ctrl_params *params,
		struct libnvme_ctrl **cp);
void libnvme_deconfigure_ctrl(struct libnvme_ctrl *c);

int libnvme_create_host(struct libnvme_global_ctx *ctx,
		const char *hostnqn, const char *hostid,
		struct libnvme_host **host);
struct libnvme_host *libnvme_lookup_host(struct libnvme_global_ctx *ctx,
		const char *hostnqn, const char *hostid);
struct libnvme_subsystem *libnvme_lookup_subsystem(struct libnvme_host *h,
		const char *name, const char *subsysnqn);
struct libnvme_ctrl *libnvme_lookup_ctrl(struct libnvme_subsystem *s,
		const struct libnvme_ctrl_params *params,
		struct libnvme_ctrl *p);
int libnvme_create_subsystem(struct libnvme_host *h,
		const char *name, const char *subsysnqn,
		struct libnvme_subsystem **s);
int libnvme_subsystem_create_ctrl(struct libnvme_subsystem *s,
		const struct libnvme_ctrl_params *in,
		struct libnvme_ctrl **p);
bool traddr_is_hostname(struct libnvme_global_ctx *ctx,
		const char *transport, const char *traddr);
void libnvmf_default_config(struct libnvme_fabrics_config *cfg);
struct libnvme_ctrl *libnvme_ctrl_find(struct libnvme_subsystem *s,
		const struct libnvme_ctrl_params *params, struct libnvme_ctrl *p);
void libnvmf_read_sysfs_fabrics_attrs(struct libnvme_global_ctx *ctx,
		struct libnvme_ctrl *c);

void __libnvme_free_host(struct libnvme_host * h);
void __libnvme_detach_host(struct libnvme_host *h);

#if (LOG_FUNCNAME == 1)
#define __libnvme_log_func __func__
#else
#define __libnvme_log_func NULL
#endif

#if (defined(__MINGW32__) || defined(__MINGW64__)) && defined(__GNUC__)
/* MinGW GCC requires gnu_printf to correctly validates C99 formats like %zu. */
#define __libnvme_printf_format(f, a) __attribute__((format(gnu_printf, f, a)))
#else
#define __libnvme_printf_format(f, a) __attribute__((format(printf, f, a)))
#endif

void __libnvme_printf_format(4, 5)
__libnvme_msg(struct libnvme_global_ctx *ctx, int level,
		const char *func, const char *format, ...);

#define libnvme_msg(ctx, level, format, ...)	\
	__libnvme_msg(ctx, level, __libnvme_log_func, format, ##__VA_ARGS__)

#define SECTOR_SIZE	512
#define SECTOR_SHIFT	9

int __libnvmf_import_keys_from_config(struct libnvme_host *h,
		struct libnvme_ctrl *c, long *keyring_id, long *key_id);

/*
 * A KX-HMAC-CHAP secret that is not key data ("DHHC-1:...") is the
 * description of a "dhchap" key. Check that the key is in the keyring
 * of @c (default .nvme). Returns 0 or -ENVME_CONNECT_NOKEY.
 */
int __libnvmf_check_kxchap_key(struct libnvme_host *h,
		struct libnvme_ctrl *c, const char *secret);

/**
 * libnvme_ipaddrs_eq - Check if 2 IP addresses are equal.
 * @addr1: IP address (can be IPv4 or IPv6)
 * @addr2: IP address (can be IPv4 or IPv6)
 *
 * Return: true if addr1 == addr2. false otherwise.
 */
bool libnvme_ipaddrs_eq(const char *addr1, const char *addr2);

/*
 * The fabrics part of the global context (lib-fabrics.c, empty without
 * fabrics): free it, and drop what was read from the old test base
 * directory when it changes.
 */
void _libnvmf_ctx_free(struct libnvme_global_ctx *ctx);
void _libnvmf_ctx_test_base_dir_changed(struct libnvme_global_ctx *ctx);

#ifdef CONFIG_FABRICS
void _libnvmf_free_kernel_options(struct libnvme_global_ctx *ctx);

/**
 * libnvme_iface_matching_addr - Get interface matching @addr
 * @iface_list: Interface list returned by getifaddrs()
 * @addr: Address to match
 *
 * Parse the interface list pointed to by @iface_list looking
 * for the interface that has @addr as one of its assigned
 * addresses.
 *
 * Return: The name of the interface that owns @addr or NULL.
 */
const char *libnvme_iface_matching_addr(const struct ifaddrs *iface_list,
		const char *addr);

/**
 * libnvme_iface_primary_addr_matches - Check that interface's primary
 * address matches
 * @iface_list: Interface list returned by getifaddrs()
 * @iface: Interface to match
 * @addr: Address to match
 *
 * Parse the interface list pointed to by @iface_list and looking for
 * interface @iface. The get its primary address and check if it matches
 * @addr.
 *
 * Return: true if a match is found, false otherwise.
 */
bool libnvme_iface_primary_addr_matches(const struct ifaddrs *iface_list,
		const char *iface, const char *addr);
#endif /* CONFIG_FABRICS */

#define __round_mask(val, mult) ((__typeof__(val))((mult)-1))

/**
 * round_up - Round a value @val to the next multiple specified by @mult.
 * @val:  Value to round
 * @mult: Multiple to round to.
 *
 * usage: int x = round_up(13, sizeof(__u32)); // 13 -> 16
 */
#define round_up(val, mult)     ((((val)-1) | __round_mask((val), (mult)))+1)

/**
 * libnvme_ns_get_transport_handle() - Get associated transport handle
 * @n:	Namespace instance
 * @hdl: Transport handle
 *
 * libnvme will open() the file (if not already opened) and keep
 * an internal copy of the link handle. Following calls to
 * this API retrieve the internal cached copy of the link
 * handle. The file will remain opened and the device handle will
 * remain cached until the ns object is deleted or
 * libnvme_ns_release_transport_handle() is called.
 *
 * Return: 0 on success, negative error code otherwise.
 */
int libnvme_ns_get_transport_handle(struct libnvme_ns *n,
		struct libnvme_transport_handle **hdl);

/**
 * libnvme_ns_release_transport_handle() - Free transport handle from ns object
 * @n:	Namespace instance
 *
 */
void libnvme_ns_release_transport_handle(struct libnvme_ns *n);

/**
 * libnvme_mi_admin_admin_passthru() - Submit an nvme admin passthrough command
 * @hdl:	Transport handle to send command to
 * @cmd:	The nvme admin command to send
 *
 * Send a customized NVMe Admin command request message and get the
 * corresponding response message.
 *
 * This interface supports no data, host to controller and controller to
 * host but it doesn't support bidirectional data transfer.
 * Also this interface only supports data transfer size range [0, 4096] (bytes)
 * so the & data_len parameter must be less than 4097.
 *
 * Return: The nvme command status if a response was received (see
 * &enum nvme_status_field) or negative error code otherwise.
 */
int libnvme_mi_admin_admin_passthru(struct libnvme_transport_handle *hdl,
		struct libnvme_passthru_cmd *cmd);

int libnvme_open_uring(struct libnvme_transport_handle *hdl);
void libnvme_close_uring(struct libnvme_transport_handle *hdl);
int __libnvme_transport_handle_open_uring(struct libnvme_transport_handle *hdl);

char *libnvme_hostid_from_hostnqn(const char *hostnqn);
