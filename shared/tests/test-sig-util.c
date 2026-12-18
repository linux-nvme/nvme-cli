// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 SUSE Software Solutions
 *
 * Authors: Daniel Wagner <dwagner@suse.de>
 */
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/wait.h>
#include <unistd.h>
#endif

#include <shared/sig-util.h>
#include <shared/string-util.h>

static bool check_bool(const char *name, bool got)
{
	printf(" - %s [%s]\n", name, got ? "PASS" : "FAIL");
	return got;
}

static bool test_sigint(void)
{
	bool pass = true;
	int ret;

	printf("test_sigint:\n");

	ret = shr_install_sigint_handler();
	pass &= check_bool("handler installs successfully", ret == 0);
	pass &= check_bool("flag starts clear", !shr_sigint_received);

	raise(SIGINT);
	pass &= check_bool("flag set after SIGINT is raised", shr_sigint_received);

	signal(SIGINT, SIG_DFL);

	return pass;
}

static bool test_sigwinch(void)
{
	int ret;

	printf("test_sigwinch:\n");

	ret = shr_install_sigwinch_handler();
#if defined(_WIN32)
	/* No SIGWINCH on Windows; the handler is a documented no-op. */
	return check_bool("handler reports unsupported", ret == -ENOTSUP);
#else
	bool pass = true;

	pass &= check_bool("handler installs successfully", ret == 0);
	pass &= check_bool("flag starts clear", !shr_sigwinch_received);

	raise(SIGWINCH);
	pass &= check_bool("flag set after SIGWINCH is raised", shr_sigwinch_received);

	signal(SIGWINCH, SIG_DFL);

	return pass;
#endif
}

#if !defined(_WIN32) && NVME_HAVE_BACKTRACE
/*
 * Named so the test can look for it in the printed stack trace. Not
 * static: backtrace_symbols_fd() only resolves dynamic symbols, which
 * is why the executables are linked with export_dynamic.
 */
__attribute__((noinline)) void crash_now(void)
{
	raise(SIGSEGV);
	_exit(1);
}

static void foreign_handler(int signum)
{
	_exit(42);
}

/*
 * Run @child in a forked process with its stderr captured. Returns the
 * wait status, and the captured output in @out (NUL-terminated).
 */
static int run_child(void (*child)(void), char *out, size_t out_size)
{
	int pipefd[2];
	pid_t pid;
	size_t len = 0;
	int status;

	out[0] = '\0';
	if (pipe(pipefd) == -1)
		return -1;
	fflush(stdout);
	pid = fork();
	if (pid == -1)
		return -1;
	if (pid == 0) {
		dup2(pipefd[1], STDERR_FILENO);
		close(pipefd[0]);
		close(pipefd[1]);
		child();
		_exit(1);
	}
	close(pipefd[1]);
	while (len + 1 < out_size) {
		ssize_t ret = read(pipefd[0], out + len, out_size - 1 - len);

		if (ret <= 0)
			break;
		len += ret;
	}
	out[len] = '\0';
	close(pipefd[0]);
	if (waitpid(pid, &status, 0) == -1)
		return -1;
	return status;
}

static void child_crash(void)
{
	struct sigaction old;

	/*
	 * A sanitizer runtime installs its own SIGSEGV handler before
	 * main(); the crash handler must not steal it, so there is no
	 * trace to check. 77 tells the parent to skip.
	 */
	if (sigaction(SIGSEGV, NULL, &old) == 0 &&
	    old.sa_handler != SIG_DFL)
		_exit(77);
	if (shr_install_crash_handler() != 0)
		_exit(2);
	/* Installing twice must be harmless. */
	if (shr_install_crash_handler() != 0)
		_exit(3);
	crash_now();
}

static void child_foreign_handler(void)
{
	signal(SIGSEGV, foreign_handler);
	if (shr_install_crash_handler() != 0)
		_exit(2);
	raise(SIGSEGV);
	_exit(1);
}
#endif

static bool test_crash_handler(bool skip_crash_trace)
{
	printf("test_crash_handler:\n");
#if defined(_WIN32) || !NVME_HAVE_BACKTRACE
	(void)skip_crash_trace;
	return check_bool("handler reports unsupported",
			  shr_install_crash_handler() == -ENOTSUP);
#else
	bool pass = true;
	char out[8192];
	int status;

	/*
	 * Cross builds run the test under qemu-user, where the
	 * backtrace cannot unwind across the signal frame, so the
	 * trace checks are skipped there (meson passes the flag).
	 * The foreign-handler check below does not use backtrace()
	 * and still runs.
	 */
	if (skip_crash_trace) {
		printf(" - crash trace check skipped (cross build) [SKIP]\n");
		status = -1;
	} else {
		status = run_child(child_crash, out, sizeof(out));
	}
	if (skip_crash_trace) {
		/* Already reported above. */
	} else if (status != -1 && WIFEXITED(status) &&
		   WEXITSTATUS(status) == 77) {
		printf(" - SIGSEGV already handled, skipping [SKIP]\n");
	} else {
		pass &= check_bool("child still dies from SIGSEGV",
				   status != -1 && WIFSIGNALED(status) &&
				   WTERMSIG(status) == SIGSEGV);
		pass &= check_bool("trace names the signal",
				   strstr(out, "fatal signal") != NULL &&
				   strstr(out, "SIGSEGV") != NULL);
#ifndef SIG_UTIL_TEST_STATIC
		pass &= check_bool("trace names the crashing frame",
				   strstr(out, "crash_now") != NULL);
#endif
	}

	/* A handler somebody else installed (ASan, libFuzzer) wins. */
	status = run_child(child_foreign_handler, out, sizeof(out));
	pass &= check_bool("foreign handler is not stolen",
			   status != -1 && WIFEXITED(status) &&
			   WEXITSTATUS(status) == 42);
	pass &= check_bool("no trace from the stolen signal",
			   strstr(out, "stack trace") == NULL);

	return pass;
#endif
}

int main(int argc, char *argv[])
{
	bool skip_crash_trace = false;
	bool pass = true;

	if (argc > 1 && shr_streq0(argv[1], "--skip-crash-trace"))
		skip_crash_trace = true;

	pass &= test_sigint();
	pass &= test_sigwinch();
	pass &= test_crash_handler(skip_crash_trace);

	fflush(stdout);
	exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
}
