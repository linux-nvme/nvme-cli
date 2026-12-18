// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 kyleckc
 *
 * Authors: kyleckc <59220915+kyleckc@users.noreply.github.com>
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

#include <shared/compiler-attributes-util.h>
#include <shared/sig-util.h>

static bool check_bool(const char *name, bool got)
{
	printf(" - %s [%s]\n", name, got ? "PASS" : "FAIL");
	return got;
}

#if !defined(_WIN32) && NVME_HAVE_BACKTRACE
/*
 * Named so the test can look for it in the printed stack trace. Not
 * static: backtrace_symbols_fd() only resolves dynamic symbols, which
 * is why the executables are linked with export_dynamic.
 */
__shr_noinline void crash_now(void)
{
	raise(SIGSEGV);
	_exit(1);
}

static void foreign_handler(int signum __shr_unused)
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

#if !defined(_WIN32) && NVME_HAVE_BACKTRACE && \
	!defined(SIG_UTIL_TEST_STATIC)
static bool check_trace_names_frame(const char *out)
{
	return check_bool("trace names the crashing frame",
			  strstr(out, "crash_now") != NULL);
}
#elif !defined(_WIN32) && NVME_HAVE_BACKTRACE
/*
 * A static binary has no dynamic symbols, so the trace cannot name
 * the crashing frame; there is nothing to check.
 */
static bool check_trace_names_frame(const char *out __shr_unused)
{
	return true;
}
#endif

#if defined(_WIN32) || !NVME_HAVE_BACKTRACE
static bool test_crash_handler(void)
{
	printf("test_crash_handler:\n");

	return check_bool("handler reports unsupported",
			  shr_install_crash_handler() == -ENOTSUP);
}
#else
static bool test_crash_handler(void)
{
	bool pass = true;
	char out[8192];
	int status;

	printf("test_crash_handler:\n");

	status = run_child(child_crash, out, sizeof(out));
	if (status != -1 && WIFEXITED(status) &&
		   WEXITSTATUS(status) == 77) {
		printf(" - SIGSEGV already handled, skipping [SKIP]\n");
	} else {
		pass &= check_bool("child still dies from SIGSEGV",
				   status != -1 && WIFSIGNALED(status) &&
				   WTERMSIG(status) == SIGSEGV);
		pass &= check_bool("trace names the signal",
				   strstr(out, "fatal signal") != NULL &&
				   strstr(out, "SIGSEGV") != NULL);
		pass &= check_trace_names_frame(out);
	}

	/* A handler somebody else installed (ASan, libFuzzer) wins. */
	status = run_child(child_foreign_handler, out, sizeof(out));
	pass &= check_bool("foreign handler is not stolen",
			   status != -1 && WIFEXITED(status) &&
			   WEXITSTATUS(status) == 42);
	pass &= check_bool("no trace from the stolen signal",
			   strstr(out, "stack trace") == NULL);

	return pass;
}
#endif

int main(void)
{
	bool pass = test_crash_handler();

	fflush(stdout);
	exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
}
