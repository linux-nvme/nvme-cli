// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 SUSE Software Solutions
 *
 * Authors: Daniel Wagner <dwagner@suse.de>
 */
#include <signal.h>
#include <errno.h>
#include <stddef.h>
#if NVME_HAVE_BACKTRACE
#include <execinfo.h>
#include <stdatomic.h>
#include <unistd.h>
#endif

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
/*
 * The fatal signals worth a stack trace. SIGTRAP is not one of them:
 * it belongs to the debugger.
 */
static const int shr_crash_signals[] = {
	SIGSEGV,
	SIGABRT,
	SIGBUS,
	SIGFPE,
	SIGILL,
};

#define SHR_CRASH_MAX_FRAMES 64

/*
 * Alternate signal stack for the thread which installs the handler, so
 * the handler still runs when the crash is a stack overflow. Other
 * threads have no alternate stack and run the handler on their own
 * stack. 64 KiB is far more than backtrace() needs and covers the
 * raised SIGSTKSZ of current glibc.
 */
static char shr_crash_alt_stack[64 * 1024] __shr_align(16);

/*
 * Claimed by the first thread to crash; a second fault (in the
 * handler, or in another thread at the same time) must not print a
 * second trace. atomic_flag is the one atomic type C11 guarantees is
 * lock-free, and lock-free atomic operations may be used from a
 * signal handler, so the test-and-set is a race-free claim between
 * threads where a volatile sig_atomic_t read-then-write would not be.
 */
static atomic_flag shr_crash_in_progress = ATOMIC_FLAG_INIT;

/*
 * Everything in the handler is async-signal-safe (write(),
 * sigprocmask(), raise(), _exit(), the lock-free atomic_flag claim)
 * with one deliberate exception:
 * backtrace() and backtrace_symbols_fd() are not on the POSIX list.
 * The _fd() variant is the one glibc provides for signal handlers --
 * unlike backtrace_symbols() it does not allocate -- and the install
 * function calls backtrace() once up front, so the unwinder is loaded
 * and initialised before any crash instead of inside the handler.
 * No stdio, no malloc, no strlen() on anything but string literals
 * measured by hand.
 */
static void shr_crash_write(const char *s)
{
	size_t len = 0;

	while (s[len])
		len++;
	while (len) {
		ssize_t ret = write(STDERR_FILENO, s, len);

		if (ret <= 0)
			return;
		s += ret;
		len -= ret;
	}
}

static void shr_crash_write_uint(unsigned int n)
{
	char buf[11];	/* enough for any 32-bit unsigned int */
	int i = sizeof(buf) - 1;

	buf[i] = '\0';
	do {
		buf[--i] = '0' + (n % 10);
		n /= 10;
	} while (n && i);
	shr_crash_write(buf + i);
}

static const char *shr_crash_signal_name(int signum)
{
	switch (signum) {
	case SIGSEGV:
		return "SIGSEGV";
	case SIGABRT:
		return "SIGABRT";
	case SIGBUS:
		return "SIGBUS";
	case SIGFPE:
		return "SIGFPE";
	case SIGILL:
		return "SIGILL";
	default:
		return "unknown";
	}
}

/* Die from @signum as if the handler had never been installed. */
static void shr_crash_reraise(int signum)
{
	sigset_t set;

	/*
	 * SA_RESETHAND already reset the disposition to SIG_DFL when
	 * the handler was entered, so no sigaction() is needed here --
	 * and in the sandboxed decoder children it would fail anyway,
	 * since the seccomp allowlist has no rt_sigaction. Re-raising
	 * keeps the death a signal death (WIFSIGNALED, core dump)
	 * instead of a plain exit with status 128 + signum.
	 *
	 * The signal is blocked while its handler runs; unblock it.
	 */
	sigemptyset(&set);
	sigaddset(&set, signum);
	sigprocmask(SIG_UNBLOCK, &set, NULL);

	raise(signum);
	/* raise() only returns if the signal is somehow still blocked. */
	_exit(128 + signum);
}

static void shr_crash_handler(int signum)
{
	void *frames[SHR_CRASH_MAX_FRAMES];
	int saved_errno = errno;
	int n;

	/* A fault inside the handler: do not try to print a trace again. */
	if (atomic_flag_test_and_set(&shr_crash_in_progress))
		shr_crash_reraise(signum);

	shr_crash_write("\n*** fatal signal ");
	shr_crash_write_uint(signum);
	shr_crash_write(" (");
	shr_crash_write(shr_crash_signal_name(signum));
	shr_crash_write("), stack trace:\n");

	n = backtrace(frames, SHR_CRASH_MAX_FRAMES);
	if (n > 0)
		backtrace_symbols_fd(frames, n, STDERR_FILENO);
	else
		shr_crash_write("(no frames)\n");

	errno = saved_errno;
	shr_crash_reraise(signum);
}

int shr_install_crash_handler(void)
{
	struct sigaction act = { .sa_handler = shr_crash_handler };
	stack_t old_stack;
	size_t i;
	int err = 0;

	/*
	 * Warm up the unwinder now, in normal context, so the handler
	 * does not have to load or initialise it after a crash.
	 */
	{
		void *frames[1];

		backtrace(frames, 1);
	}

	/* Keep an alternate stack the program already set up. */
	if (sigaltstack(NULL, &old_stack) == 0) {
		if (old_stack.ss_flags & SS_DISABLE) {
			stack_t stack = {
				.ss_sp = shr_crash_alt_stack,
				.ss_size = sizeof(shr_crash_alt_stack),
			};

			if (sigaltstack(&stack, NULL) == 0)
				act.sa_flags |= SA_ONSTACK;
		} else {
			act.sa_flags |= SA_ONSTACK;
		}
	}

	/*
	 * SA_RESETHAND: the kernel resets the disposition to SIG_DFL
	 * when the handler is entered, so dying from the signal does
	 * not depend on sigaction() being callable from the handler
	 * (the sandbox seccomp allowlist forbids rt_sigaction).
	 */
	act.sa_flags |= SA_RESETHAND;

	/* No other fatal signal may interrupt the trace halfway. */
	sigemptyset(&act.sa_mask);
	for (i = 0; i < sizeof(shr_crash_signals) /
			sizeof(shr_crash_signals[0]); i++)
		sigaddset(&act.sa_mask, shr_crash_signals[i]);
	/*
	 * Writing the trace to a closed pipe must not kill the process
	 * with SIGPIPE instead of the original signal; write() then
	 * just returns EPIPE and the write loop stops.
	 */
	sigaddset(&act.sa_mask, SIGPIPE);

	for (i = 0; i < sizeof(shr_crash_signals) /
			sizeof(shr_crash_signals[0]); i++) {
		struct sigaction old;

		if (sigaction(shr_crash_signals[i], NULL, &old) == -1) {
			if (!err)
				err = -errno;
			continue;
		}
		/*
		 * Already ours (a second call), ignored, or owned by
		 * somebody else -- a sanitizer, libFuzzer, the program
		 * itself. Their crash reporting wins.
		 */
		if (old.sa_handler != SIG_DFL)
			continue;
		if (sigaction(shr_crash_signals[i], &act, NULL) == -1 &&
		    !err)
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
