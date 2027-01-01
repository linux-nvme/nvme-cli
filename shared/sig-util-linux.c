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

struct crash_signal {
	int signum;
	const char *msg;
	size_t len;
};

#define CRASH_MSG(name) "\n*** fatal signal " name ", stack trace:\n"
#define CRASH_SIGNAL(sig) \
	{ sig, CRASH_MSG(#sig), sizeof(CRASH_MSG(#sig)) - 1 }

static const struct crash_signal crash_signals[] = {
	CRASH_SIGNAL(SIGSEGV),
	CRASH_SIGNAL(SIGABRT),
	CRASH_SIGNAL(SIGBUS),
	CRASH_SIGNAL(SIGFPE),
	CRASH_SIGNAL(SIGILL),
};

/* For a stack overflow. SIGSTKSZ is not a constant in glibc. */
static char crash_stack[64 * 1024] __shr_align(16);

static atomic_flag crash_in_progress = ATOMIC_FLAG_INIT;
static atomic_int crash_signum;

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

static void crash_print_trace(int signum)
{
	void *frames[CRASH_MAX_FRAMES];
	size_t i;

	for (i = 0; i < ARRAY_SIZE(crash_signals); i++) {
		if (crash_signals[i].signum != signum)
			continue;
		if (write(STDERR_FILENO, crash_signals[i].msg,
			  crash_signals[i].len) < 0)
			return;
	}

	backtrace_symbols_fd(frames, backtrace(frames, ARRAY_SIZE(frames)),
			     STDERR_FILENO);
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

static void shr_crash_handler(int signum, siginfo_t *info, void *context)
{
	/* A blocked SIGPIPE would be pending when the handler returns. */
	signal(SIGPIPE, SIG_IGN);

	if (!atomic_flag_test_and_set(&crash_in_progress)) {
		crash_start_timeout(signum);
		crash_print_trace(signum);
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

int shr_install_crash_handler(void)
{
	struct sigaction act = {
		.sa_sigaction = shr_crash_handler,
		.sa_flags = SA_RESETHAND | SA_SIGINFO,
	};
	struct sigaction old;
	void *frame;
	int err = 0;
	size_t i;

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
int shr_install_crash_handler(void)
{
	return -ENOTSUP;
}
#endif
