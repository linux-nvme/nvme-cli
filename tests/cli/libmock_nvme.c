// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This file is part of nvme-cli.
 *
 * Copyright (c) 2026 SUSE LLC
 *
 * Authors: Daniel Wagner <dwagner@suse.com>
 */

/*
 * LD_PRELOAD shim for the CLI-driven, hardware-free tests under tests/cli/.
 *
 * Intercepts open()/write()/ioctl()/close() on /dev/nvme-fabrics,
 * /dev/nvme<N> (controller char device), and /dev/nvme<N>n<M> (namespace
 * char device). This lets any nvme-cli command run against a fake target,
 * with no kernel nvme-fabrics module, no real hardware, and no root.
 *
 * Also intercepts the host network queries the default --nr-io-queues
 * computation makes: the NETLINK_ROUTE egress route lookup, the
 * ETHTOOL_GCHANNELS ioctl() and get_nprocs(). So the test, not the host
 * running it, decides the NIC and CPU setup.
 *
 * Every intercepted write() (fabrics connect args) or ioctl() goes over a
 * Unix socket to a Python IPC server. Admin and I/O passthru commands are
 * decoded here, so the server sees the command fields. Any other ioctl()
 * is forwarded raw: its decoded request number and argument bytes. So is
 * getpass(), so a test can answer password prompts. The server sends back
 * the response. This way, the Python test file controls the whole
 * scenario, not this shim.
 */

/*
 * This file defines open()/open64()/openat()/openat64()/fstat()/fstat64()
 * as distinct, separately-interposed symbols, so _FILE_OFFSET_BITS must
 * stay undefined here: otherwise glibc's LFS headers would "#define open
 * open64" etc. and silently rename this file's own open() definition into
 * a second open64(), colliding with the explicit one. On the 32-bit
 * architectures Debian/Ubuntu have migrated to 64-bit time_t (e.g. armhf),
 * the cross-gcc implicitly sets _TIME_BITS=64, which glibc's headers
 * refuse to pair with an unset/non-64 _FILE_OFFSET_BITS -- so that has to
 * come undefined too, for the same "let this TU pick its own copy of these
 * macros, independent of the project-wide -D_FILE_OFFSET_BITS=64" reason.
 */
#undef _FILE_OFFSET_BITS
#undef _TIME_BITS
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <linux/types.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <shared/cleanup-util.h>
#include <shared/compiler-attributes-util.h>

struct linux_passthru_cmd32 {
	__u8	opcode;
	__u8	flags;
	__u16	rsvd1;
	__u32	nsid;
	__u32	cdw2;
	__u32	cdw3;
	__u64	metadata;
	__u64	addr;
	__u32	metadata_len;
	__u32	data_len;
	__u32	cdw10;
	__u32	cdw11;
	__u32	cdw12;
	__u32	cdw13;
	__u32	cdw14;
	__u32	cdw15;
	__u32	timeout_ms;
	__u32	result;
};

struct linux_passthru_cmd64 {
	__u8	opcode;
	__u8	flags;
	__u16	rsvd1;
	__u32	nsid;
	__u32	cdw2;
	__u32	cdw3;
	__u64	metadata;
	__u64	addr;
	__u32	metadata_len;
	__u32	data_len;
	__u32	cdw10;
	__u32	cdw11;
	__u32	cdw12;
	__u32	cdw13;
	__u32	cdw14;
	__u32	cdw15;
	__u32	timeout_ms;
	__u32	rsvd2;
	__u64	result;
};

#define LIBNVME_IOCTL_ADMIN_CMD		_IOWR('N', 0x41, struct linux_passthru_cmd32)
#define LIBNVME_IOCTL_IO_CMD		_IOWR('N', 0x43, struct linux_passthru_cmd32)
#define LIBNVME_IOCTL_ADMIN64_CMD	_IOWR('N', 0x47, struct linux_passthru_cmd64)
#define LIBNVME_IOCTL_IO64_CMD		_IOWR('N', 0x48, struct linux_passthru_cmd64)

enum ipc_type {
	IPC_TYPE_WRITE		= 1,	/* write() on /dev/nvme-fabrics */
	IPC_TYPE_IOCTL		= 2,	/* admin or I/O passthru ioctl() */
	IPC_TYPE_RAW_IOCTL	= 3,	/* other ioctl() on a mocked device */
	IPC_TYPE_GETPASS	= 4,	/* getpass(), payload is the prompt */
	IPC_TYPE_ROUTE		= 5,	/* route lookup, "daddr\0saddr" */
	IPC_TYPE_NIC_QUEUES	= 6,	/* ETHTOOL_GCHANNELS, the ifname */
	IPC_TYPE_NPROCS		= 7,	/* get_nprocs() */
	IPC_TYPE_DELETE		= 8,	/* write() on nvmeN/delete_controller */
};

/* Direction of a raw ioctl, independent of the arch's _IOC_* values. */
enum ipc_ioc_dir {
	IPC_IOC_WRITE		= 1 << 0,	/* the caller passes data in */
	IPC_IOC_READ		= 1 << 1,	/* the caller gets data back */
};

/*
 * What a passthru request carries. A command which transfers data to the
 * controller sends its data, then its metadata, as the payload.
 */
enum ipc_cmd_flags {
	IPC_CMD_ADMIN		= 1 << 0,	/* admin, not I/O, queue */
	IPC_CMD_DATA		= 1 << 1,	/* payload has the data */
	IPC_CMD_METADATA	= 1 << 2,	/* payload has the metadata */
};

/* Wire format shared with the Python IPC server -- keep both sides in sync. */
struct __attribute__((packed)) ipc_request {
	uint32_t type;		/* enum ipc_type */
	uint32_t fd;		/* instance number for IOCTL */
	uint32_t data_len;	/* payload length (follows immediately) */
	uint32_t request;	/* ioctl request code */
	uint8_t  opcode;	/* nvme opcode */
	uint8_t  rsvd[3];
	uint32_t nsid;
	uint32_t cdw10;
	uint32_t cdw11;
	uint32_t cdw12;
	uint32_t cdw13;
	uint32_t cdw14;
	uint32_t cdw15;
	uint32_t req_len;	/* command data length */
	/* raw ioctl only: the decoded request number */
	uint8_t  ioc_dir;	/* enum ipc_ioc_dir */
	uint8_t  ioc_type;
	uint8_t  ioc_nr;
	uint8_t  big_endian;	/* byte order of the payload */
	uint32_t ioc_size;
	/* passthru only: the rest of the command */
	uint8_t  flags;
	uint8_t  cmd_flags;	/* enum ipc_cmd_flags */
	uint8_t  rsvd2[2];
	uint32_t cdw2;
	uint32_t cdw3;
	uint32_t metadata_len;
	uint32_t timeout_ms;
};

struct __attribute__((packed)) ipc_response {
	int32_t  status;	/* 0 for success, -1 for a real syscall/errno failure */
	int32_t  errno_val;	/* errno to return on error (status == -1 only) */
	int32_t  sc_status;	/* NVMe completion status */
	uint64_t result;	/* cmd->result */
	uint32_t data_len;	/* payload length (follows immediately) */
};

#ifndef MOCK_FUZZ
/*
 * This process may be running as real target-arch code (a cross build
 * under qemu-user), while nvme_mock_ipc.py on the other end of the socket
 * is always native host-arch Python. Those are only the same "native" byte
 * order on a non-cross run, so the wire format is explicit little-endian
 * (matching nvme_mock_ipc.py's "<" struct formats) rather than whatever
 * this process's native order happens to be.
 */
static void ipc_request_encode(struct ipc_request *r)
{
	r->type     = htole32(r->type);
	r->fd       = htole32(r->fd);
	r->data_len = htole32(r->data_len);
	r->request  = htole32(r->request);
	r->nsid     = htole32(r->nsid);
	r->cdw10    = htole32(r->cdw10);
	r->cdw11    = htole32(r->cdw11);
	r->cdw12    = htole32(r->cdw12);
	r->cdw13    = htole32(r->cdw13);
	r->cdw14    = htole32(r->cdw14);
	r->cdw15    = htole32(r->cdw15);
	r->req_len  = htole32(r->req_len);
	r->ioc_size = htole32(r->ioc_size);
	r->cdw2     = htole32(r->cdw2);
	r->cdw3     = htole32(r->cdw3);
	r->metadata_len = htole32(r->metadata_len);
	r->timeout_ms = htole32(r->timeout_ms);
}

static void ipc_response_decode(struct ipc_response *r)
{
	r->status    = (int32_t)le32toh((uint32_t)r->status);
	r->errno_val = (int32_t)le32toh((uint32_t)r->errno_val);
	r->sc_status = (int32_t)le32toh((uint32_t)r->sc_status);
	r->result    = le64toh(r->result);
	r->data_len  = le32toh(r->data_len);
}
#endif

typedef int (*orig_open_t)(const char *pathname, int flags, ...);
typedef int (*orig_open64_t)(const char *pathname, int flags, ...);
typedef int (*orig_openat_t)(int dirfd, const char *pathname, int flags, ...);
typedef int (*orig_openat64_t)(int dirfd, const char *pathname, int flags, ...);
typedef ssize_t (*orig_write_t)(int fd, const void *buf, size_t count);
typedef ssize_t (*orig_read_t)(int fd, void *buf, size_t count);
typedef int (*orig_ioctl_t)(int fd, unsigned long request, ...);
typedef int (*orig_close_t)(int fd);
typedef int (*orig_stat_t)(const char *pathname, struct stat *buf);
typedef int (*orig_stat64_t)(const char *pathname, struct stat64 *buf);
typedef int (*orig_stat64_time64_t)(const char *pathname, void *buf);
typedef int (*orig_fstat_t)(int fd, struct stat *buf);
typedef int (*orig_fstat64_t)(int fd, struct stat64 *buf);
typedef int (*orig_fstat64_time64_t)(int fd, void *buf);
typedef char *(*orig_getpass_t)(const char *prompt);
typedef int (*orig_socket_t)(int domain, int type, int protocol);
typedef ssize_t (*orig_sendmsg_t)(int fd, const struct msghdr *msg, int flags);
typedef ssize_t (*orig_recvmsg_t)(int fd, struct msghdr *msg, int flags);
typedef char *(*orig_if_indextoname_t)(unsigned int ifindex, char *ifname);
typedef int (*orig_get_nprocs_t)(void);

static orig_open_t orig_open;
static orig_open64_t orig_open64;
static orig_openat_t orig_openat;
static orig_openat64_t orig_openat64;
static orig_write_t orig_write;
#ifndef MOCK_FUZZ
static orig_read_t orig_read;
#endif
static orig_ioctl_t orig_ioctl;
static orig_ioctl_t orig_ioctl_time64;
static orig_close_t orig_close;
static orig_stat_t orig_stat;
static orig_stat64_t orig_stat64;
static orig_stat64_time64_t orig_stat64_time64;
static orig_fstat_t orig_fstat;
static orig_fstat64_t orig_fstat64;
static orig_fstat64_time64_t orig_fstat64_time64;
static orig_getpass_t orig_getpass;
static orig_socket_t orig_socket;
static orig_sendmsg_t orig_sendmsg;
static orig_sendmsg_t orig_sendmsg64;
static orig_recvmsg_t orig_recvmsg;
static orig_recvmsg_t orig_recvmsg64;
static orig_if_indextoname_t orig_if_indextoname;
static orig_get_nprocs_t orig_get_nprocs;

static int mock_fabrics_fd = -1;
static int mock_fabrics_manager_fd = -1;
static bool mock_debug;

#define MAX_MOCK_CTRLS 16
static struct {
	int fd;
	int instance;
	bool is_block;
} mock_ctrl_fds[MAX_MOCK_CTRLS];
static int num_mock_ctrls;

/*
 * The open delete_controller files of the controllers, by instance. The
 * kernel deletes the controller before the write returns: tell the IPC
 * server at the write, not later, so that a connect right after the
 * disconnect (a unit restart) finds the controller gone.
 */
#define MAX_DELETE_FDS 16
static struct {
	int fd;
	int instance;
} mock_delete_fds[MAX_DELETE_FDS];
static int num_mock_delete_fds;

/* The instance N of a ".../nvmeN/delete_controller" path, or -1. */
static int delete_controller_instance(const char *pathname)
{
	static const char suffix[] = "/delete_controller";
	size_t len, slen = sizeof(suffix) - 1;
	const char *p;
	int instance;

	if (!pathname)
		return -1;
	len = strlen(pathname);
	if (len <= slen || strcmp(pathname + len - slen, suffix))
		return -1;
	for (p = pathname + len - slen; p > pathname && p[-1] != '/'; p--)
		;
	if (sscanf(p, "nvme%d/delete_controller", &instance) != 1)
		return -1;
	return instance;
}

static void track_delete_fd(int fd, const char *pathname)
{
	int instance = delete_controller_instance(pathname);

	if (fd < 0 || instance < 0 || num_mock_delete_fds >= MAX_DELETE_FDS)
		return;
	mock_delete_fds[num_mock_delete_fds].fd = fd;
	mock_delete_fds[num_mock_delete_fds].instance = instance;
	num_mock_delete_fds++;
}

/*
 * The route lookup reply: the egress interface the IPC server picked,
 * or the errno it failed with. The interface gets a made-up ifindex,
 * which if_indextoname() maps back to the name.
 */
#define MOCK_IFINDEX 0x4d4f434b
static int mock_netlink_fd = -1;
static struct {
	bool pending;
	struct nlmsghdr req;
	unsigned char family;
	int error;
} mock_route_reply;
static char mock_ifname[IF_NAMESIZE];

#define mock_dbg(fmt, ...) \
	do { \
		if (mock_debug) \
			fprintf(stderr, "[MOCK_DEBUG] " fmt, ##__VA_ARGS__); \
	} while (0)

static void __shr_constructor mock_init(void)
{
	mock_debug = !!getenv("MOCK_DEBUG");
	mock_dbg("libmock_nvme loaded, sizeof(ipc_request)=%zu, sizeof(ipc_response)=%zu\n",
		 sizeof(struct ipc_request), sizeof(struct ipc_response));
}

static void init_orig_functions(void)
{
	if (orig_open)
		return;

	orig_open = (orig_open_t)dlsym(RTLD_NEXT, "open");
	orig_open64 = (orig_open64_t)dlsym(RTLD_NEXT, "open64");
	orig_openat = (orig_openat_t)dlsym(RTLD_NEXT, "openat");
	orig_openat64 = (orig_openat64_t)dlsym(RTLD_NEXT, "openat64");
	orig_write = (orig_write_t)dlsym(RTLD_NEXT, "write");
#ifndef MOCK_FUZZ
	orig_read = (orig_read_t)dlsym(RTLD_NEXT, "read");
#endif
	orig_ioctl = (orig_ioctl_t)dlsym(RTLD_NEXT, "ioctl");
	orig_ioctl_time64 = (orig_ioctl_t)dlsym(RTLD_NEXT, "__ioctl_time64");
	orig_close = (orig_close_t)dlsym(RTLD_NEXT, "close");
	orig_stat = (orig_stat_t)dlsym(RTLD_NEXT, "stat");
	orig_stat64 = (orig_stat64_t)dlsym(RTLD_NEXT, "stat64");
	orig_stat64_time64 = (orig_stat64_time64_t)dlsym(RTLD_NEXT,
							  "__stat64_time64");
	orig_fstat = (orig_fstat_t)dlsym(RTLD_NEXT, "fstat");
	orig_fstat64 = (orig_fstat64_t)dlsym(RTLD_NEXT, "fstat64");
	orig_fstat64_time64 = (orig_fstat64_time64_t)dlsym(RTLD_NEXT, "__fstat64_time64");
	orig_getpass = (orig_getpass_t)dlsym(RTLD_NEXT, "getpass");
	orig_socket = (orig_socket_t)dlsym(RTLD_NEXT, "socket");
	orig_sendmsg = (orig_sendmsg_t)dlsym(RTLD_NEXT, "sendmsg");
	orig_sendmsg64 = (orig_sendmsg_t)dlsym(RTLD_NEXT, "__sendmsg64");
	orig_recvmsg = (orig_recvmsg_t)dlsym(RTLD_NEXT, "recvmsg");
	orig_recvmsg64 = (orig_recvmsg_t)dlsym(RTLD_NEXT, "__recvmsg64");
	orig_if_indextoname = (orig_if_indextoname_t)dlsym(RTLD_NEXT,
							   "if_indextoname");
	orig_get_nprocs = (orig_get_nprocs_t)dlsym(RTLD_NEXT, "get_nprocs");
}

/*
 * Built into a fuzz target (tests/fuzz/fuzz-device.c), the shim has no
 * IPC server: the fuzz input answers every command instead. A "socket"
 * is a /dev/null fd, so the callers can close it as usual.
 *
 * Both builds define each function once, at the same line, and keep
 * MOCK_FUZZ inside the body: gcovr merges the coverage of both and
 * fails on a function it finds on two lines.
 */
static int connect_ipc_socket(void)
{
#ifdef MOCK_FUZZ
	return orig_open("/dev/null", O_RDWR);
#else
	const char *sock_path = getenv("MOCK_IPC_SOCK");
	struct sockaddr_un addr;
	int fd;

	if (!sock_path) {
		mock_dbg("MOCK_IPC_SOCK env var not set!\n");
		return -1;
	}

	fd = orig_socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		mock_dbg("failed to create socket: %s\n", strerror(errno));
		return -1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
	if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
		mock_dbg("connect failed to '%s': %s\n",
			sock_path, strerror(errno));
		orig_close(fd);
		return -1;
	}

	return fd;
#endif
}

const char *default_opts =
	"instance,cntlid,concat,ctrl_loss_tmo,data_digest,"
	"dhchap_ctrl_secret,dhchap_secret,disable_sqflow,"
	"discovery,duplicate_connect,fast_io_fail_tmo,"
	"hdr_digest,host_iface,host_traddr,hostid,hostnqn,"
	"keep_alive_tmo,keyring,nqn,nr_io_queues,"
	"nr_poll_queues,nr_write_queues,queue_size,"
	"reconnect_delay,tls,tls_key,tos,traddr,transport,"
	"trsvcid\n";

/*
 * With MOCK_OPEN_EROFS=<path> or MOCK_OPEN_EACCES=<path>, fail every open()
 * of the file at <path> for writing with that errno, as a read-only sysfs
 * mount or a denying security policy does.
 */
static bool open_refused(const char *var, const char *pathname, int flags)
{
	const char *fail = getenv(var);
	char path[PATH_MAX];

	if (!fail || !*fail || (flags & O_ACCMODE) == O_RDONLY)
		return false;
	if (!realpath(pathname, path))
		return false;

	return !strcmp(path, fail);
}

static int handle_open_intercept(const char *pathname, int flags)
{
	int instance, real_fd, sv[2];
	bool is_block;
	char *endp;

	if (!pathname)
		return -2;

	if (open_refused("MOCK_OPEN_EROFS", pathname, flags)) {
		errno = EROFS;
		return -1;
	}
	if (open_refused("MOCK_OPEN_EACCES", pathname, flags)) {
		errno = EACCES;
		return -1;
	}

	if (!strcmp(pathname, "/dev/nvme-fabrics")) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) < 0)
			return -1;

		mock_fabrics_manager_fd = sv[0];
		mock_fabrics_fd = sv[1];

		mock_dbg("intercepted /dev/nvme-fabrics open\n");

		if ((flags & O_ACCMODE) == O_RDONLY) {
			const char *opts = getenv("MOCK_SUPPORTED_OPTIONS");

			if (!opts)
				opts = default_opts;
			orig_write(mock_fabrics_manager_fd, opts, strlen(opts));
			orig_close(mock_fabrics_manager_fd);
			mock_fabrics_manager_fd = -1;
		}

		return mock_fabrics_fd;
	}

	if (strncmp(pathname, "/dev/nvme", 9) ||
			pathname[9] < '0' ||
			pathname[9] > '9')
		return -2;

	instance = strtol(pathname + 9, &endp, 10);
	is_block = (*endp == 'n');
	if (is_block) {
		char *nsp;

		strtol(endp + 1, &nsp, 10);
		if (nsp == endp + 1 || *nsp != '\0')
			return -2;
	} else if (*endp != '\0') {
		return -2;
	}

	real_fd = orig_open("/dev/null", flags);
	if (real_fd >= 0) {
		if (num_mock_ctrls < MAX_MOCK_CTRLS) {
			mock_ctrl_fds[num_mock_ctrls].fd = real_fd;
			mock_ctrl_fds[num_mock_ctrls].instance = instance;
			mock_ctrl_fds[num_mock_ctrls].is_block = is_block;
			num_mock_ctrls++;
		}
		mock_dbg("intercepted /dev/nvme%d open (mapped to fd %d)\n",
			 instance, real_fd);
	}

	return real_fd;
}

static mode_t open_mode_arg(int flags, va_list args)
{
	if (flags & (O_CREAT | O_TMPFILE))
		return va_arg(args, mode_t);

	return 0;
}

int open(const char *pathname, int flags, ...)
{
	va_list args;
	mode_t mode;
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	va_start(args, flags);
	mode = open_mode_arg(flags, args);
	va_end(args);

	fd = orig_open(pathname, flags, mode);
	track_delete_fd(fd, pathname);
	return fd;
}

int open64(const char *pathname, int flags, ...)
{
	va_list args;
	mode_t mode;
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	va_start(args, flags);
	mode = open_mode_arg(flags, args);
	va_end(args);

	fd = orig_open64(pathname, flags, mode);
	track_delete_fd(fd, pathname);
	return fd;
}

int openat(int dirfd, const char *pathname, int flags, ...)
{
	va_list args;
	mode_t mode;
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	va_start(args, flags);
	mode = open_mode_arg(flags, args);
	va_end(args);

	fd = orig_openat(dirfd, pathname, flags, mode);
	track_delete_fd(fd, pathname);
	return fd;
}

int openat64(int dirfd, const char *pathname, int flags, ...)
{
	va_list args;
	mode_t mode;
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	va_start(args, flags);
	mode = open_mode_arg(flags, args);
	va_end(args);

	fd = orig_openat64(dirfd, pathname, flags, mode);
	track_delete_fd(fd, pathname);
	return fd;
}

int __open_2(const char *pathname, int flags)
{
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	fd = orig_open(pathname, flags, 0);
	track_delete_fd(fd, pathname);
	return fd;
}

int __open64_2(const char *pathname, int flags)
{
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	return orig_open64(pathname, flags, 0);
}

int __openat_2(int dirfd, const char *pathname, int flags)
{
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	return orig_openat(dirfd, pathname, flags, 0);
}

int __openat64_2(int dirfd, const char *pathname, int flags)
{
	int fd;

	init_orig_functions();
	fd = handle_open_intercept(pathname, flags);
	if (fd != -2)
		return fd;

	return orig_openat64(dirfd, pathname, flags, 0);
}

/*
 * Bits 1:0 of an opcode give the direction of its data transfer. Like
 * the kernel, treat a bidirectional command as a write.
 */
static bool opcode_is_write(uint8_t opcode)
{
	return opcode & 1;
}

/*
 * A device can return data in the buffer of a bidirectional vendor
 * command too, and some plugins read their answer from it. With
 * MOCK_BIDIR_READ set, the answer to such a command is copied back
 * to the caller as well.
 */
static bool opcode_reads_back(uint8_t opcode)
{
	return !opcode_is_write(opcode) ||
		((opcode & 3) == 3 && getenv("MOCK_BIDIR_READ"));
}

#ifdef MOCK_FUZZ
/*
 * The kernel rejects a transfer larger than the controller takes. And a
 * fuzzed log length must not have the mock serve, and nvme-cli print,
 * gigabytes: the data of all commands of a run is limited too. A
 * megabyte of log entries already prints as tens of megabytes of text,
 * which takes seconds with the sanitizers. FUZZ_DATA_LIMIT sets another
 * limit in bytes: most of the data structures fit a page, and with less
 * data an input runs faster.
 */
#define FUZZ_MAX_TRANSFER	(2 * 1024 * 1024)
#define FUZZ_MAX_TOTAL		(1 * 1024 * 1024)

static const uint8_t *fuzz_data;
static size_t fuzz_size;
static size_t fuzz_total;
static size_t fuzz_limit;

static size_t fuzz_data_limit(void)
{
	unsigned long long limit;
	const char *env;
	char *end;

	if (fuzz_limit)
		return fuzz_limit;
	fuzz_limit = FUZZ_MAX_TOTAL;
	env = getenv("FUZZ_DATA_LIMIT");
	if (!env)
		return fuzz_limit;
	errno = 0;
	limit = strtoull(env, &end, 10);
	if (errno || end == env || *end || !limit ||
	    (size_t)limit != limit) {
		fprintf(stderr, "FUZZ_DATA_LIMIT=%s: not a size in bytes\n",
			env);
		exit(EXIT_FAILURE);
	}
	fuzz_limit = limit;
	return fuzz_limit;
}

/* The bytes the following commands get their answers from */
void mock_fuzz_input(const uint8_t *data, size_t size)
{
	fuzz_data = data;
	fuzz_size = size;
	fuzz_total = 0;
}

/* The next bytes of the input, zeros once it is used up */
static void fuzz_read(void *buf, size_t len)
{
	size_t n = len < fuzz_size ? len : fuzz_size;

	memcpy(buf, fuzz_data, n);
	memset((uint8_t *)buf + n, 0, len - n);
	fuzz_data += n;
	fuzz_size -= n;
}

/*
 * Answer a command from the fuzz input: a control byte, the result
 * dword, and then the data the command reads, none for a write. Most
 * control bytes mean success, the rest an NVMe status (from the next two
 * bytes, 0 is a success) or a failed ioctl(). Everything that is no
 * device command fails, so the real function takes over where there is
 * one.
 */
static void *fuzz_ipc_call(struct ipc_request *req,
			   struct ipc_response *resp)
{
	uint32_t result;
	uint8_t ctl;
	uint16_t sc;
	void *buf;

	memset(resp, 0, sizeof(*resp));

	switch (req->type) {
	case IPC_TYPE_IOCTL:
		if (!opcode_is_write(req->opcode))
			resp->data_len = req->req_len;
		break;
	case IPC_TYPE_RAW_IOCTL:
		if (req->ioc_dir & IPC_IOC_READ)
			resp->data_len = req->ioc_size;
		break;
	default:
		resp->status = -1;
		resp->errno_val = EOPNOTSUPP;
		return NULL;
	}

	if (resp->data_len > FUZZ_MAX_TRANSFER) {
		resp->status = -1;
		resp->errno_val = EINVAL;
		return NULL;
	}
	if (resp->data_len > fuzz_data_limit() - fuzz_total) {
		resp->status = -1;
		resp->errno_val = EIO;
		return NULL;
	}
	fuzz_total += resp->data_len;

	fuzz_read(&ctl, sizeof(ctl));
	/* The fuzz input keeps a 32 bit result. */
	fuzz_read(&result, sizeof(result));
	resp->result = le32toh(result);
	if (ctl >= 0xf8) {
		resp->status = -1;
		resp->errno_val = EIO;
		return NULL;
	}
	if (ctl >= 0xe0) {
		fuzz_read(&sc, sizeof(sc));
		resp->sc_status = le16toh(sc) & 0x7fff;
		/* Status 0 is a success, which transfers the data */
		if (resp->sc_status)
			return NULL;
	}

	if (!resp->data_len)
		return NULL;
	buf = malloc(resp->data_len);
	if (!buf) {
		resp->status = -1;
		resp->errno_val = ENOMEM;
		return NULL;
	}
	fuzz_read(buf, resp->data_len);

	return buf;
}
#else
static bool read_full(int fd, void *buf, size_t len)
{
	size_t total_read = 0;

	while (total_read < len) {
		ssize_t n = orig_read(fd, (char *)buf + total_read,
				       len - total_read);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		total_read += n;
	}

	return true;
}

static bool write_full(int fd, const void *buf, size_t len)
{
	size_t total_written = 0;

	while (total_written < len) {
		ssize_t n = orig_write(fd, (const char *)buf + total_written,
					len - total_written);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return false;
		total_written += n;
	}

	return true;
}

static void *read_ipc_response(int ipc_fd, struct ipc_response *resp)
{
	char *payload;

	memset(resp, 0, sizeof(*resp));
	if (!read_full(ipc_fd, resp, sizeof(*resp))) {
		mock_dbg("failed to read full IPC response header\n");
		resp->status = -1;
		resp->errno_val = EIO;
		return NULL;
	}
	ipc_response_decode(resp);

	if (!resp->data_len)
		return NULL;

	payload = malloc(resp->data_len);
	if (!payload)
		return NULL;

	if (!read_full(ipc_fd, payload, resp->data_len)) {
		mock_dbg("failed to read full IPC response payload\n");
		free(payload);
		resp->status = -1;
		resp->errno_val = EIO;
		return NULL;
	}

	return payload;
}

#endif

/*
 * Send a request and its data_len bytes of data, and read the response.
 * A failed send is reported like a failed read.
 */
static void *ipc_call(int ipc_fd, struct ipc_request *req, const void *data,
		      struct ipc_response *resp)
{
#ifdef MOCK_FUZZ
	return fuzz_ipc_call(req, resp);
#else
	size_t len = req->data_len;

	ipc_request_encode(req);
	if (!write_full(ipc_fd, req, sizeof(*req)) ||
	    (len && !write_full(ipc_fd, data, len))) {
		mock_dbg("failed to send IPC request\n");
		memset(resp, 0, sizeof(*resp));
		resp->status = -1;
		resp->errno_val = EIO;
		return NULL;
	}

	return read_ipc_response(ipc_fd, resp);
#endif
}

/*
 * A write to delete_controller: write the file, as the tests that read
 * it expect, then let the IPC server delete the controller.
 */
static ssize_t mock_delete_write(int fd, int instance, const void *buf,
				 size_t count)
{
	struct ipc_response resp;
	char payload[16];
	char *resp_data;
	ssize_t n;
	int ipc_fd;

	n = orig_write(fd, buf, count);
	if (n < 0)
		return n;

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0)
		return n;

	snprintf(payload, sizeof(payload), "%d", instance);
	struct ipc_request req = {
		.type = IPC_TYPE_DELETE,
		.fd = instance,
		.data_len = strlen(payload),
	};

	resp_data = ipc_call(ipc_fd, &req, payload, &resp);
	free(resp_data);
	orig_close(ipc_fd);

	return n;
}

ssize_t write(int fd, const void *buf, size_t count)
{
	struct ipc_response resp;
	char *resp_data;
	int ipc_fd;

	init_orig_functions();

	for (int i = 0; i < num_mock_delete_fds; i++) {
		int instance = mock_delete_fds[i].instance;

		if (mock_delete_fds[i].fd == fd)
			return mock_delete_write(fd, instance, buf, count);
	}

	if (fd != mock_fabrics_fd)
		return orig_write(fd, buf, count);

	mock_dbg("intercepted connect args on fabrics fd %d\n", fd);

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0) {
		mock_dbg("could not connect to IPC socket\n");
		return orig_write(fd, buf, count);
	}

	struct ipc_request req = {
		.type = IPC_TYPE_WRITE,
		.fd = fd,
		.data_len = count,
	};

	resp_data = ipc_call(ipc_fd, &req, buf, &resp);
	mock_dbg("connect IPC response status %d, data_len %u\n",
		 resp.status, resp.data_len);

	if (resp.status == -1) {
		free(resp_data);
		orig_close(ipc_fd);
		errno = resp.errno_val;
		return -1;
	}

	if (resp_data && mock_fabrics_manager_fd >= 0)
		orig_write(mock_fabrics_manager_fd, resp_data, resp.data_len);
	free(resp_data);
	orig_close(ipc_fd);

	return count;
}

static int mock_ctrl_instance(int fd)
{
	for (int i = 0; i < num_mock_ctrls; i++)
		if (mock_ctrl_fds[i].fd == fd)
			return mock_ctrl_fds[i].instance;

	return -1;
}

static bool mock_ctrl_is_block(int fd, bool *is_block)
{
	for (int i = 0; i < num_mock_ctrls; i++) {
		if (mock_ctrl_fds[i].fd == fd) {
			*is_block = mock_ctrl_fds[i].is_block;
			return true;
		}
	}

	return false;
}

static int handle_passthru_ioctl(int instance, unsigned long request,
				  struct linux_passthru_cmd64 *cmd)
{
	bool admin = request == LIBNVME_IOCTL_ADMIN_CMD ||
		request == LIBNVME_IOCTL_ADMIN64_CMD;
	bool write = opcode_is_write(cmd->opcode);
	uint32_t data_len = 0, metadata_len = 0;
	__cleanup_free void *payload = NULL;
	struct ipc_response resp;
	void *resp_data;
	int ipc_fd;

	mock_dbg("ioctl intercepted on instance %d (request 0x%lx)\n",
		instance, request);


	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0) {
		mock_dbg("ioctl could not connect to IPC socket\n");
		return -2;
	}

	if (write && cmd->addr)
		data_len = cmd->data_len;
	if (write && cmd->metadata)
		metadata_len = cmd->metadata_len;
	if (data_len + metadata_len) {
		payload = malloc(data_len + metadata_len);
		if (!payload) {
			orig_close(ipc_fd);
			errno = ENOMEM;
			return -1;
		}
		if (data_len)
			memcpy(payload, (void *)(uintptr_t)cmd->addr, data_len);
		if (metadata_len)
			memcpy((uint8_t *)payload + data_len,
			       (void *)(uintptr_t)cmd->metadata, metadata_len);
	}

	struct ipc_request req = {
		.type = IPC_TYPE_IOCTL,
		.fd = instance, /* controller instance, not a real fd */
		.data_len = data_len + metadata_len,
		.request = request,
		.opcode = cmd->opcode,
		.nsid = cmd->nsid,
		.cdw10 = cmd->cdw10,
		.cdw11 = cmd->cdw11,
		.cdw12 = cmd->cdw12,
		.cdw13 = cmd->cdw13,
		.cdw14 = cmd->cdw14,
		.cdw15 = cmd->cdw15,
		.req_len = cmd->data_len,
		.flags = cmd->flags,
		.cmd_flags = (admin ? IPC_CMD_ADMIN : 0) |
			(data_len ? IPC_CMD_DATA : 0) |
			(metadata_len ? IPC_CMD_METADATA : 0),
		.cdw2 = cmd->cdw2,
		.cdw3 = cmd->cdw3,
		.metadata_len = cmd->metadata_len,
		.timeout_ms = cmd->timeout_ms,
	};

	resp_data = ipc_call(ipc_fd, &req, payload, &resp);
	mock_dbg("ioctl received IPC response status %d, sc_status %d, result %llu, data_len %u\n",
		 resp.status, resp.sc_status,
		 (unsigned long long)resp.result, resp.data_len);

	if (resp.status == -1) {
		free(resp_data);
		orig_close(ipc_fd);
		errno = resp.errno_val;
		return -1;
	}

	if (request == LIBNVME_IOCTL_ADMIN_CMD ||
			request == LIBNVME_IOCTL_IO_CMD) {
		struct linux_passthru_cmd32 *cmd32 =
			(struct linux_passthru_cmd32 *)cmd;

		cmd32->result = resp.result;
	} else {
		cmd->result = resp.result;
	}

	/*
	 * like the kernel, which transfers no data without a buffer, and
	 * none back to the caller for a write
	 */
	if (resp_data && cmd->addr && opcode_reads_back(cmd->opcode)) {
		if (resp.data_len > cmd->data_len) {
			mock_dbg("ioctl response data_len %u exceeds caller buffer %u, truncating\n",
				 resp.data_len, cmd->data_len);
			resp.data_len = cmd->data_len;
		}
		memcpy((void *)(uintptr_t)cmd->addr, resp_data, resp.data_len);
	}
	free(resp_data);
	orig_close(ipc_fd);

	return resp.sc_status;
}

/*
 * Forward an ioctl() the shim doesn't decode itself. The argument bytes
 * are sent as they are, in this process's byte order, and are copied
 * back for an ioctl that returns data. The server answers an ioctl it
 * doesn't handle with ENOTTY, like the /dev/null fallback used to.
 */
static int handle_raw_ioctl(int instance, unsigned long request, void *argp)
{
	uint32_t size = _IOC_SIZE(request);
	struct ipc_response resp;
	void *resp_data;
	uint8_t dir = 0;
	int ipc_fd;

	if (_IOC_DIR(request) & _IOC_WRITE)
		dir |= IPC_IOC_WRITE;
	if (_IOC_DIR(request) & _IOC_READ)
		dir |= IPC_IOC_READ;
	if (!dir || !argp)
		size = 0;

	mock_dbg("raw ioctl intercepted on instance %d (request 0x%lx)\n",
		instance, request);

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0) {
		mock_dbg("raw ioctl could not connect to IPC socket\n");
		return -2;
	}

	struct ipc_request req = {
		.type = IPC_TYPE_RAW_IOCTL,
		.fd = instance, /* controller instance, not a real fd */
		.data_len = (dir & IPC_IOC_WRITE) ? size : 0,
		.request = request,
		.ioc_dir = dir,
		.ioc_type = _IOC_TYPE(request),
		.ioc_nr = _IOC_NR(request),
		.big_endian = __BYTE_ORDER == __BIG_ENDIAN,
		.ioc_size = size,
	};

	resp_data = ipc_call(ipc_fd, &req, argp, &resp);
	mock_dbg("raw ioctl received IPC response status %d, errno %d, sc_status %d, data_len %u\n",
		 resp.status, resp.errno_val, resp.sc_status, resp.data_len);
	orig_close(ipc_fd);

	if (resp.status == -1) {
		free(resp_data);
		errno = resp.errno_val;
		return -1;
	}

	if (resp_data && dir & IPC_IOC_READ)
		memcpy(argp, resp_data, resp.data_len < size ?
		       resp.data_len : size);
	free(resp_data);

	return resp.sc_status;
}

/*
 * Ask the IPC server for the h/w queues of the interface in an
 * ETHTOOL_GCHANNELS request. Any other ethtool command goes to the real
 * ioctl().
 */
static int handle_ethtool_ioctl(struct ifreq *ifr)
{
	struct ethtool_channels *chan = (void *)ifr->ifr_data;
	struct ipc_response resp;
	uint32_t *counts;
	int ipc_fd;

	if (!chan || chan->cmd != ETHTOOL_GCHANNELS)
		return -2;

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0)
		return -2;

	mock_dbg("ETHTOOL_GCHANNELS intercepted on %s\n", ifr->ifr_name);

	struct ipc_request req = {
		.type = IPC_TYPE_NIC_QUEUES,
		.data_len = strnlen(ifr->ifr_name, sizeof(ifr->ifr_name)),
	};

	counts = ipc_call(ipc_fd, &req, ifr->ifr_name, &resp);
	orig_close(ipc_fd);

	if (resp.status == -1) {
		free(counts);
		errno = resp.errno_val;
		return -1;
	}

	if (!counts || resp.data_len < 3 * sizeof(*counts)) {
		free(counts);
		errno = EIO;
		return -1;
	}

	chan->combined_count = le32toh(counts[0]);
	chan->tx_count = le32toh(counts[1]);
	chan->rx_count = le32toh(counts[2]);
	free(counts);

	return 0;
}

static int mock_ioctl(int fd, unsigned long request, void *argp, orig_ioctl_t fallback)
{
	int instance = mock_ctrl_instance(fd);
	int ret;

	if (request == SIOCETHTOOL && argp) {
		ret = handle_ethtool_ioctl(argp);
		if (ret != -2)
			return ret;
	}

	if (instance < 0)
		return fallback(fd, request, argp);

	if (request == LIBNVME_IOCTL_ADMIN_CMD ||
			request == LIBNVME_IOCTL_ADMIN64_CMD ||
			request == LIBNVME_IOCTL_IO_CMD ||
			request == LIBNVME_IOCTL_IO64_CMD)
		ret = handle_passthru_ioctl(instance, request, argp);
	else
		ret = handle_raw_ioctl(instance, request, argp);
	if (ret != -2)
		return ret;

	return fallback(fd, request, argp);
}

int ioctl(int fd, unsigned long request, ...)
{
	va_list args;
	void *argp;

	init_orig_functions();

	va_start(args, request);
	argp = va_arg(args, void *);
	va_end(args);

	return mock_ioctl(fd, request, argp, orig_ioctl);
}

int __ioctl(int fd, unsigned long request, ...)
{
	va_list args;
	void *argp;

	va_start(args, request);
	argp = va_arg(args, void *);
	va_end(args);

	return ioctl(fd, request, argp);
}

int __ioctl_time64(int fd, unsigned long request, ...)
{
	va_list args;
	void *argp;

	init_orig_functions();

	va_start(args, request);
	argp = va_arg(args, void *);
	va_end(args);

	return mock_ioctl(fd, request, argp, orig_ioctl_time64);
}

int close(int fd)
{
	init_orig_functions();

	for (int i = 0; i < num_mock_delete_fds; i++) {
		if (mock_delete_fds[i].fd != fd)
			continue;
		mock_delete_fds[i] = mock_delete_fds[--num_mock_delete_fds];
		break;
	}

	if (fd == mock_fabrics_fd)
		mock_fabrics_fd = -1;
	if (fd == mock_fabrics_manager_fd)
		mock_fabrics_manager_fd = -1;
	if (fd == mock_netlink_fd) {
		mock_netlink_fd = -1;
		mock_route_reply.pending = false;
	}

	for (int i = 0; i < num_mock_ctrls; i++) {
		if (mock_ctrl_fds[i].fd != fd)
			continue;
		for (int j = i; j < num_mock_ctrls - 1; j++)
			mock_ctrl_fds[j] = mock_ctrl_fds[j + 1];
		num_mock_ctrls--;
		break;
	}

	return orig_close(fd);
}

static bool mock_nvme_stat_path(const char *pathname)
{
	const char *mock_path = getenv("MOCK_NVME_STAT_PATH");

	return mock_path && pathname && !strcmp(pathname, mock_path);
}

int stat(const char *pathname, struct stat *buf)
{
	init_orig_functions();

	if (mock_nvme_stat_path(pathname)) {
		memset(buf, 0, sizeof(*buf));
		buf->st_mode = S_IFBLK | 0600;
		return 0;
	}

	return orig_stat(pathname, buf);
}

int stat64(const char *pathname, struct stat64 *buf)
{
	init_orig_functions();

	if (mock_nvme_stat_path(pathname)) {
		memset(buf, 0, sizeof(*buf));
		buf->st_mode = S_IFBLK | 0600;
		return 0;
	}

	return orig_stat64(pathname, buf);
}

int __stat64_time64(const char *pathname, void *buf)
{
	int ret;

	init_orig_functions();

	if (!mock_nvme_stat_path(pathname))
		return orig_stat64_time64(pathname, buf);

	ret = orig_stat64_time64("/dev/null", buf);
	if (ret == 0)
		((struct stat *)buf)->st_mode = S_IFBLK | 0600;

	return ret;
}

int fstat(int fd, struct stat *buf)
{
	bool is_block;

	init_orig_functions();

	if (mock_ctrl_is_block(fd, &is_block)) {
		memset(buf, 0, sizeof(*buf));
		buf->st_mode = (is_block ? S_IFBLK : S_IFCHR) | 0600;
		return 0;
	}

	return orig_fstat(fd, buf);
}

int fstat64(int fd, struct stat64 *buf)
{
	bool is_block;

	init_orig_functions();

	if (mock_ctrl_is_block(fd, &is_block)) {
		memset(buf, 0, sizeof(*buf));
		buf->st_mode = (is_block ? S_IFBLK : S_IFCHR) | 0600;
		return 0;
	}

	return orig_fstat64(fd, buf);
}

int __fstat64_time64(int fd, void *buf)
{
	bool is_block;
	int ret;

	init_orig_functions();

	/*
	 * buf's real layout is unknown here, so unlike fstat()/fstat64() this
	 * can't memset() the whole thing and fabricate it from scratch. Let the
	 * real call fill in a correctly-sized, correctly-shaped struct, then
	 * only patch st_mode -- its offset is unaffected by the time64
	 * transition.
	 */
	ret = orig_fstat64_time64(fd, buf);
	if (ret == 0 && mock_ctrl_is_block(fd, &is_block))
		((struct stat *)buf)->st_mode = (is_block ? S_IFBLK : S_IFCHR) | 0600;

	return ret;
}

/*
 * Ask the IPC server for the answer to a password prompt, instead of
 * reading the terminal. Without an IPC server, fall back to the real
 * getpass().
 */
char *getpass(const char *prompt)
{
	static char pass[128];
	struct ipc_response resp;
	char *resp_data;
	size_t len;
	int ipc_fd;

	init_orig_functions();

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0)
		return orig_getpass(prompt);

	struct ipc_request req = {
		.type = IPC_TYPE_GETPASS,
		.data_len = strlen(prompt),
	};

	resp_data = ipc_call(ipc_fd, &req, prompt, &resp);
	orig_close(ipc_fd);

	if (resp.status == -1) {
		free(resp_data);
		errno = resp.errno_val;
		return NULL;
	}

	len = resp.data_len < sizeof(pass) - 1 ?
		resp.data_len : sizeof(pass) - 1;
	if (resp_data)
		memcpy(pass, resp_data, len);
	pass[len] = '\0';
	free(resp_data);

	return pass;
}

/*
 * Fake the NETLINK_ROUTE socket the egress route lookup uses. The fd is
 * a real (unconnected) socket, so close() and friends still work, but
 * sendmsg()/recvmsg() on it never reach the kernel.
 */
int socket(int domain, int type, int protocol)
{
	int fd;

	init_orig_functions();

	if (domain != AF_NETLINK || protocol != NETLINK_ROUTE ||
	    !getenv("MOCK_IPC_SOCK"))
		return orig_socket(domain, type, protocol);

	fd = orig_socket(AF_UNIX, SOCK_DGRAM, 0);
	if (fd < 0)
		return fd;

	mock_netlink_fd = fd;
	mock_route_reply.pending = false;
	mock_dbg("intercepted NETLINK_ROUTE socket (mapped to fd %d)\n", fd);

	return fd;
}

static void rtattr_addr_to_str(struct rtattr *rta, unsigned char family,
			       char *buf, size_t len)
{
	size_t alen = family == AF_INET ? sizeof(struct in_addr) :
					  sizeof(struct in6_addr);

	if (RTA_PAYLOAD(rta) < alen ||
	    !inet_ntop(family, RTA_DATA(rta), buf, len))
		buf[0] = '\0';
}

/*
 * Decode an RTM_GETROUTE request and ask the IPC server for the egress
 * interface. Its answer is returned by the next recvmsg().
 */
static ssize_t mock_route_sendmsg(const struct msghdr *msg)
{
	char daddr[INET6_ADDRSTRLEN] = "", saddr[INET6_ADDRSTRLEN] = "";
	char payload[2 * INET6_ADDRSTRLEN];
	struct ipc_response resp;
	struct nlmsghdr *nlh;
	struct rtmsg *rtm;
	struct rtattr *rta;
	char *ifname;
	int attrlen, ipc_fd;
	size_t len;

	if (!msg->msg_iovlen ||
	    msg->msg_iov[0].iov_len < NLMSG_LENGTH(sizeof(*rtm))) {
		errno = EINVAL;
		return -1;
	}

	nlh = msg->msg_iov[0].iov_base;
	if (nlh->nlmsg_type != RTM_GETROUTE ||
	    nlh->nlmsg_len > msg->msg_iov[0].iov_len) {
		errno = EOPNOTSUPP;
		return -1;
	}

	rtm = NLMSG_DATA(nlh);
	rta = RTM_RTA(rtm);
	attrlen = RTM_PAYLOAD(nlh);
	for (; RTA_OK(rta, attrlen); rta = RTA_NEXT(rta, attrlen)) {
		if (rta->rta_type == RTA_DST)
			rtattr_addr_to_str(rta, rtm->rtm_family, daddr,
					   sizeof(daddr));
		else if (rta->rta_type == RTA_SRC)
			rtattr_addr_to_str(rta, rtm->rtm_family, saddr,
					   sizeof(saddr));
	}

	mock_dbg("route lookup intercepted, daddr '%s', saddr '%s'\n",
		 daddr, saddr);

	mock_route_reply.req = *nlh;
	mock_route_reply.family = rtm->rtm_family;
	mock_route_reply.error = 0;
	mock_route_reply.pending = true;

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0) {
		mock_route_reply.error = EIO;
		return nlh->nlmsg_len;
	}

	len = strlen(daddr) + 1;
	memcpy(payload, daddr, len);
	memcpy(payload + len, saddr, strlen(saddr));
	len += strlen(saddr);

	struct ipc_request req = {
		.type = IPC_TYPE_ROUTE,
		.data_len = len,
	};

	ifname = ipc_call(ipc_fd, &req, payload, &resp);
	orig_close(ipc_fd);

	if (resp.status == -1) {
		mock_route_reply.error = resp.errno_val;
	} else if (!ifname || !resp.data_len ||
		   resp.data_len >= sizeof(mock_ifname)) {
		mock_route_reply.error = EIO;
	} else {
		memcpy(mock_ifname, ifname, resp.data_len);
		mock_ifname[resp.data_len] = '\0';
	}
	free(ifname);

	return nlh->nlmsg_len;
}

/*
 * Build the kernel's answer to the pending RTM_GETROUTE request: an
 * RTM_NEWROUTE with the egress interface in RTA_OIF, or an NLMSG_ERROR.
 */
static ssize_t mock_route_recvmsg(struct msghdr *msg)
{
	struct nlmsghdr *nlh;
	size_t len;

	if (!mock_route_reply.pending) {
		errno = EAGAIN;
		return -1;
	}
	mock_route_reply.pending = false;

	if (mock_route_reply.error)
		len = NLMSG_LENGTH(sizeof(struct nlmsgerr));
	else
		len = NLMSG_LENGTH(sizeof(struct rtmsg)) +
		      RTA_SPACE(sizeof(int));

	if (!msg->msg_iovlen || msg->msg_iov[0].iov_len < len) {
		errno = ENOBUFS;
		return -1;
	}

	nlh = msg->msg_iov[0].iov_base;
	memset(nlh, 0, len);
	nlh->nlmsg_len = len;
	nlh->nlmsg_seq = mock_route_reply.req.nlmsg_seq;

	if (mock_route_reply.error) {
		struct nlmsgerr *err = NLMSG_DATA(nlh);

		nlh->nlmsg_type = NLMSG_ERROR;
		err->error = -mock_route_reply.error;
		err->msg = mock_route_reply.req;
	} else {
		struct rtmsg *rtm = NLMSG_DATA(nlh);
		struct rtattr *rta = RTM_RTA(rtm);
		int ifindex = MOCK_IFINDEX;

		nlh->nlmsg_type = RTM_NEWROUTE;
		rtm->rtm_family = mock_route_reply.family;
		rta->rta_type = RTA_OIF;
		rta->rta_len = RTA_LENGTH(sizeof(ifindex));
		memcpy(RTA_DATA(rta), &ifindex, sizeof(ifindex));
	}

	return len;
}

ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
	init_orig_functions();

	if (fd == mock_netlink_fd)
		return mock_route_sendmsg(msg);

	return orig_sendmsg(fd, msg, flags);
}

ssize_t __sendmsg64(int fd, const struct msghdr *msg, int flags)
{
	init_orig_functions();

	if (fd == mock_netlink_fd)
		return mock_route_sendmsg(msg);

	return orig_sendmsg64(fd, msg, flags);
}

ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
	init_orig_functions();

	if (fd == mock_netlink_fd)
		return mock_route_recvmsg(msg);

	return orig_recvmsg(fd, msg, flags);
}

ssize_t __recvmsg64(int fd, struct msghdr *msg, int flags)
{
	init_orig_functions();

	if (fd == mock_netlink_fd)
		return mock_route_recvmsg(msg);

	return orig_recvmsg64(fd, msg, flags);
}

char *if_indextoname(unsigned int ifindex, char ifname[IF_NAMESIZE])
{
	init_orig_functions();

	if (ifindex != MOCK_IFINDEX || !mock_ifname[0])
		return orig_if_indextoname(ifindex, ifname);

	memcpy(ifname, mock_ifname, sizeof(mock_ifname));

	return ifname;
}

/*
 * Ask the IPC server for the number of online CPUs. Without an IPC
 * server, or if it doesn't set one, fall back to the real get_nprocs().
 */
int get_nprocs(void)
{
	struct ipc_response resp;
	void *resp_data;
	int ipc_fd;

	init_orig_functions();

	ipc_fd = connect_ipc_socket();
	if (ipc_fd < 0)
		return orig_get_nprocs();

	struct ipc_request req = {
		.type = IPC_TYPE_NPROCS,
	};

	resp_data = ipc_call(ipc_fd, &req, NULL, &resp);
	orig_close(ipc_fd);
	free(resp_data);

	if (resp.status == -1)
		return orig_get_nprocs();

	return resp.result;
}

/*
 * With MOCK_DLOPEN_FAIL=<name>, fail every dlopen() of a library whose name
 * contains <name>, as if it were not installed. Tests use it for the libraries
 * nvme loads at runtime, such as libarchive.
 */
void *dlopen(const char *file, int mode)
{
	static void *(*orig_dlopen)(const char *file, int mode);
	const char *fail = getenv("MOCK_DLOPEN_FAIL");

	if (fail && *fail && file && strstr(file, fail))
		return NULL;

	if (!orig_dlopen)
		orig_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT,
								  "dlopen");
	return orig_dlopen(file, mode);
}

/*
 * With MOCK_DEV_DIR=<dir>, scandir() of /dev lists <dir> instead, so a
 * test decides which device nodes the plugins that look for the
 * namespaces in /dev find there.
 */
static const char *mock_dev_dir(const char *dir)
{
	const char *dev = getenv("MOCK_DEV_DIR");

	if (dev && *dev && dir && !strcmp(dir, "/dev"))
		return dev;
	return dir;
}

typedef int (*orig_scandir_t)(const char *dir, struct dirent ***namelist,
			      int (*filter)(const struct dirent *),
			      int (*compar)(const struct dirent **,
					    const struct dirent **));
typedef int (*orig_scandir64_t)(const char *dir,
				struct dirent64 ***namelist,
				int (*filter)(const struct dirent64 *),
				int (*compar)(const struct dirent64 **,
					      const struct dirent64 **));

int scandir(const char *dir, struct dirent ***namelist,
	    int (*filter)(const struct dirent *),
	    int (*compar)(const struct dirent **, const struct dirent **))
{
	static orig_scandir_t orig_scandir;

	if (!orig_scandir)
		orig_scandir = (orig_scandir_t)dlsym(RTLD_NEXT, "scandir");
	return orig_scandir(mock_dev_dir(dir), namelist, filter, compar);
}

int scandir64(const char *dir, struct dirent64 ***namelist,
	      int (*filter)(const struct dirent64 *),
	      int (*compar)(const struct dirent64 **,
			    const struct dirent64 **))
{
	static orig_scandir64_t orig_scandir64;

	if (!orig_scandir64)
		orig_scandir64 = (orig_scandir64_t)dlsym(RTLD_NEXT,
							 "scandir64");
	return orig_scandir64(mock_dev_dir(dir), namelist, filter, compar);
}

/*
 * With MOCK_PWRITE_EPERM=<path> or MOCK_PWRITE_EIO=<path>, fail every
 * pwrite() to the file at <path> with that errno.
 */
static bool pwrite_refused(const char *var, int fd)
{
	const char *fail = getenv(var);
	char link[64], path[4096];
	ssize_t n;

	if (!fail || !*fail)
		return false;

	snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
	n = readlink(link, path, sizeof(path) - 1);
	if (n < 0)
		return false;
	path[n] = '\0';

	return !strcmp(path, fail);
}

typedef ssize_t (*orig_pwrite_t)(int fd, const void *buf, size_t count,
				 off_t offset);
typedef ssize_t (*orig_pwrite64_t)(int fd, const void *buf, size_t count,
				   off64_t offset);

ssize_t pwrite(int fd, const void *buf, size_t count, off_t offset)
{
	static orig_pwrite_t orig_pwrite;

	if (pwrite_refused("MOCK_PWRITE_EPERM", fd)) {
		errno = EPERM;
		return -1;
	}
	if (pwrite_refused("MOCK_PWRITE_EIO", fd)) {
		errno = EIO;
		return -1;
	}

	if (!orig_pwrite)
		orig_pwrite = (orig_pwrite_t)dlsym(RTLD_NEXT, "pwrite");
	return orig_pwrite(fd, buf, count, offset);
}

ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset)
{
	static orig_pwrite64_t orig_pwrite64;

	if (pwrite_refused("MOCK_PWRITE_EPERM", fd)) {
		errno = EPERM;
		return -1;
	}
	if (pwrite_refused("MOCK_PWRITE_EIO", fd)) {
		errno = EIO;
		return -1;
	}

	if (!orig_pwrite64)
		orig_pwrite64 = (orig_pwrite64_t)dlsym(RTLD_NEXT, "pwrite64");
	return orig_pwrite64(fd, buf, count, offset);
}
