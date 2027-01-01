// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 SUSE Software Solutions
 *
 * Authors: Daniel Wagner <dwagner@suse.de>
 */
#include <signal.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#if NVME_HAVE_BACKTRACE
#include <execinfo.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/utsname.h>
#include <unistd.h>
#endif

#include <ccan/array_size/array_size.h>

#include "compiler-attributes-util.h"
#include "sig-util.h"

volatile sig_atomic_t shr_sigint_received;
volatile sig_atomic_t shr_sigwinch_received;

static void shr_sigint_handler(int signum)
{
	shr_sigint_received = true;
}

static void shr_sigwinch_handler(int signum)
{
	shr_sigwinch_received = true;
}

int shr_install_sigint_handler(void)
{
	struct sigaction act = {0};

	sigemptyset(&act.sa_mask);
	act.sa_handler = shr_sigint_handler;
	act.sa_flags = 0;

	shr_sigint_received = false;
	if (sigaction(SIGINT, &act, NULL) == -1)
		return -errno;

	return 0;
}

int shr_install_sigwinch_handler(void)
{
	struct sigaction act = {0};

	sigemptyset(&act.sa_mask);
	act.sa_handler = shr_sigwinch_handler;
	act.sa_flags = 0;

	shr_sigwinch_received = false;
	if (sigaction(SIGWINCH, &act, NULL) == -1)
		return -errno;

	return 0;
}

#if NVME_HAVE_BACKTRACE
#define CRASH_MAX_FRAMES 64
#define CRASH_TIMEOUT_SEC 5

#define CRASH_REPORT_URL "https://github.com/linux-nvme/nvme-cli/issues"

static const struct {
	int signum;
	const char *name;
} crash_signals[] = {
	{ SIGSEGV, "SIGSEGV" },
	{ SIGABRT, "SIGABRT" },
	{ SIGBUS, "SIGBUS" },
	{ SIGFPE, "SIGFPE" },
	{ SIGILL, "SIGILL" },
};

struct crash_msg {
	char buf[1024];
	size_t len;
};

/* For a stack overflow. SIGSTKSZ is not a constant in glibc. */
static char crash_stack[64 * 1024] __shr_align(16);

static atomic_flag crash_in_progress = ATOMIC_FLAG_INIT;
static atomic_int crash_signum;
static atomic_int crash_fd = STDERR_FILENO;

static char crash_program[128];
static char crash_system[256];
static char crash_distro[128];
static const char *_Atomic crash_command;

/* SA_RESETHAND restored the default action. */
static void crash_raise(int signum)
{
	sigset_t set;

	sigemptyset(&set);
	sigaddset(&set, signum);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
	raise(signum);
	_exit(128 + signum);
}

static void crash_timeout(int signum)
{
	crash_raise(crash_signum);
}

/*
 * The trace blocks forever if stderr is a full pipe, or after a crash in
 * malloc(): backtrace_symbols_fd() of libexecinfo allocates memory.
 */
static void crash_start_timeout(int signum)
{
	struct sigaction act = { .sa_handler = crash_timeout };
	sigset_t set;

	crash_signum = signum;

	sigemptyset(&act.sa_mask);
	if (sigaction(SIGALRM, &act, NULL))
		return;

	sigemptyset(&set);
	sigaddset(&set, SIGALRM);
	sigprocmask(SIG_UNBLOCK, &set, NULL);
	alarm(CRASH_TIMEOUT_SEC);
}

/* stdio is not async-signal-safe */
static void crash_add(struct crash_msg *msg, const char *s)
{
	while (*s && msg->len < sizeof(msg->buf))
		msg->buf[msg->len++] = *s++;
}

static void crash_add_num(struct crash_msg *msg, uintptr_t n,
			  unsigned int base)
{
	char digits[3 * sizeof(n) + 1];
	size_t i = sizeof(digits) - 1;

	digits[i] = '\0';
	do {
		digits[--i] = "0123456789abcdef"[n % base];
		n /= base;
	} while (n);

	crash_add(msg, digits + i);
}

/*
 * Whether the fault happens again when the handler returns. SI_KERNEL is
 * 0x80 on Linux and can be a trap, which does not. The codes of signals
 * sent by a process are <= 0 on Linux and > 0x10000 on FreeBSD.
 */
static bool crash_is_fault(const siginfo_t *info)
{
	return info->si_code > 0 && info->si_code < 0x80;
}

static void crash_add_signal(struct crash_msg *msg, const siginfo_t *info)
{
	int code = info->si_code;
	size_t i;

	for (i = 0; i < ARRAY_SIZE(crash_signals); i++) {
		if (crash_signals[i].signum == info->si_signo)
			crash_add(msg, crash_signals[i].name);
	}

	crash_add(msg, code < 0 ? ", code -" : ", code ");
	crash_add_num(msg, code < 0 ? -code : code, 10);

	if (crash_is_fault(info)) {
		crash_add(msg, ", address 0x");
		crash_add_num(msg, (uintptr_t)info->si_addr, 16);
	}
}

static bool crash_write(const struct crash_msg *msg)
{
	return write(crash_fd, msg->buf, msg->len) >= 0;
}

static void crash_print_trace(const siginfo_t *info)
{
	const char *command = crash_command;
	struct crash_msg head = { .len = 0 };
	struct crash_msg tail = { .len = 0 };
	void *frames[CRASH_MAX_FRAMES];

	crash_add(&head, "\n*** ");
	crash_add(&head, crash_program);
	crash_add(&head, " crashed: ");
	crash_add_signal(&head, info);
	if (command) {
		crash_add(&head, "\ncommand: ");
		crash_add(&head, command);
	}
	crash_add(&head, "\nbuild: " NVME_BUILD_ORIGIN "\nsystem: ");
	crash_add(&head, crash_system);
	crash_add(&head, crash_distro);
	crash_add(&head, "\nstack trace:\n");
	if (!crash_write(&head))
		return;

	backtrace_symbols_fd(frames, backtrace(frames, ARRAY_SIZE(frames)),
			     crash_fd);

	crash_add(&tail, "Please report this at " CRASH_REPORT_URL "\n");
	crash_write(&tail);
}

static void shr_crash_handler(int signum, siginfo_t *info, void *context)
{
	/* A blocked SIGPIPE would be pending when the handler returns. */
	signal(SIGPIPE, SIG_IGN);

	if (!atomic_flag_test_and_set(&crash_in_progress)) {
		crash_start_timeout(signum);
		crash_print_trace(info);
	}

	/* The fault happens again, so a core dump has its address. */
	if (crash_is_fault(info))
		return;

	crash_raise(signum);
}

static bool crash_setup_stack(void)
{
	stack_t stack = {
		.ss_sp = crash_stack,
		.ss_size = sizeof(crash_stack),
	};
	stack_t old;

	if (sigaltstack(NULL, &old))
		return false;
	if (!(old.ss_flags & SS_DISABLE))
		return true;

	return !sigaltstack(&stack, NULL);
}

static void crash_read_distro(void)
{
	char line[256], name[sizeof(crash_distro) - 2];
	FILE *f;

	f = fopen("/etc/os-release", "re");
	if (!f)
		return;

	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "PRETTY_NAME=%*[\"']%125[^\"'\n]", name) < 1 &&
		    sscanf(line, "PRETTY_NAME=%125[^\"'\n]", name) < 1)
			continue;
		snprintf(crash_distro, sizeof(crash_distro), ", %s", name);
		break;
	}

	fclose(f);
}

const char *shr_crash_set_command(const char *command)
{
	return atomic_exchange(&crash_command, command);
}

void shr_crash_set_fd(int fd)
{
	crash_fd = fd;
}

int shr_install_crash_handler(const char *program, const char *version)
{
	struct sigaction act = {
		.sa_sigaction = shr_crash_handler,
		.sa_flags = SA_RESETHAND | SA_SIGINFO,
	};
	struct sigaction old;
	struct utsname uts;
	void *frame;
	int err = 0;
	size_t i;

	snprintf(crash_program, sizeof(crash_program), "%s %s", program,
		 version);
	if (!uname(&uts))
		snprintf(crash_system, sizeof(crash_system), "%s %s %s",
			 uts.sysname, uts.release, uts.machine);

	crash_read_distro();

	/* The first call allocates memory, do not leave it to the handler. */
	backtrace(&frame, 1);

	if (crash_setup_stack())
		act.sa_flags |= SA_ONSTACK;

	sigemptyset(&act.sa_mask);
	for (i = 0; i < ARRAY_SIZE(crash_signals); i++)
		sigaddset(&act.sa_mask, crash_signals[i].signum);

	for (i = 0; i < ARRAY_SIZE(crash_signals); i++) {
		int signum = crash_signals[i].signum;

		if (sigaction(signum, NULL, &old)) {
			err = -errno;
			continue;
		}
		if (old.sa_handler != SIG_DFL)
			continue;
		if (sigaction(signum, &act, NULL))
			err = -errno;
	}

	return err;
}
#else
const char *shr_crash_set_command(const char *command)
{
	return NULL;
}

void shr_crash_set_fd(int fd)
{
}

int shr_install_crash_handler(const char *program, const char *version)
{
	return -ENOTSUP;
}
#endif
