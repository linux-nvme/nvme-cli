// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 kyleckc
 *
 * Authors: kyleckc <59220915+kyleckc@users.noreply.github.com>
 */
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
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
/* Aligned to a page, s390x reports only the page */
uintptr_t crash_address = 0x1000;

/* Not static, backtrace_symbols_fd() prints only the names of exported ones. */
__shr_noinline void crash_now(void)
{
	*(int *)crash_address = 1;
	_exit(1);
}

static void foreign_handler(int signum)
{
	_exit(42);
}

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

	/* A sanitizer has its own handler, 77 tells the parent to skip. */
	if (sigaction(SIGSEGV, NULL, &old) == 0 &&
	    old.sa_handler != SIG_DFL)
		_exit(77);

	if (shr_install_crash_handler("prog", "1.2") != 0)
		_exit(2);

	if (shr_install_crash_handler("prog", "1.2") != 0)
		_exit(3);

	shr_crash_set_command("plugin cmd");
	crash_now();
}

static void child_foreign_handler(void)
{
	signal(SIGSEGV, foreign_handler);

	if (shr_install_crash_handler("prog", "1.2") != 0)
		_exit(2);

	raise(SIGSEGV);
	_exit(1);
}

static void child_other_signal(void)
{
	signal(SIGABRT, SIG_DFL);
	signal(SIGSEGV, foreign_handler);

	if (shr_install_crash_handler("prog", "1.2") != 0)
		_exit(2);

	abort();
}

static void child_closed_pipe(void)
{
	int pipefd[2];

	signal(SIGSEGV, SIG_DFL);

	if (shr_install_crash_handler("prog", "1.2") != 0 || pipe(pipefd) == -1)
		_exit(2);

	dup2(pipefd[1], STDERR_FILENO);
	close(pipefd[0]);
	close(pipefd[1]);

	crash_now();
}

static void child_full_pipe(void)
{
	char buf[4096] = { 0 };
	int pipefd[2];

	signal(SIGABRT, SIG_DFL);

	if (shr_install_crash_handler("prog", "1.2") != 0 || pipe(pipefd) == -1)
		_exit(2);

	fcntl(pipefd[1], F_SETFL, O_NONBLOCK);
	while (write(pipefd[1], buf, sizeof(buf)) > 0)
		;
	fcntl(pipefd[1], F_SETFL, 0);
	dup2(pipefd[1], STDERR_FILENO);

	abort();
}

static bool died_from(int status, int signum)
{
	return status != -1 && WIFSIGNALED(status) &&
		WTERMSIG(status) == signum;
}

static bool exited_with(int status, int code)
{
	return status != -1 && WIFEXITED(status) &&
		WEXITSTATUS(status) == code;
}

static bool test_crash(void)
{
	bool pass = true;
	char out[8192];
	int status;

	printf("test_crash:\n");

	status = run_child(child_crash, out, sizeof(out));
	if (exited_with(status, 77)) {
		printf(" - SIGSEGV already handled [SKIP]\n");
		return true;
	}

	pass &= check_bool("child dies from SIGSEGV",
			   died_from(status, SIGSEGV));
	pass &= check_bool("report names the program and the signal",
			   strstr(out, "prog 1.2 crashed: SIGSEGV") != NULL);
	pass &= check_bool("report has the fault address",
			   strstr(out, ", address 0x1000\n") != NULL);
	pass &= check_bool("report has the origin of the build",
			   strstr(out, "build: " NVME_BUILD_ORIGIN) != NULL);
	pass &= check_bool("report names the command",
			   strstr(out, "command: plugin cmd\n") != NULL);
#ifndef SIG_UTIL_TEST_STATIC
	pass &= check_bool("trace names the crashing function",
			   strstr(out, "crash_now") != NULL);
#endif

	return pass;
}

static bool test_existing_handler(void)
{
	bool pass = true;
	char out[8192];
	int status;

	printf("test_existing_handler:\n");

	status = run_child(child_foreign_handler, out, sizeof(out));
	pass &= check_bool("existing handler is called",
			   exited_with(status, 42));
	pass &= check_bool("no trace is printed",
			   strstr(out, "stack trace") == NULL);

	status = run_child(child_other_signal, out, sizeof(out));
	pass &= check_bool("child dies from SIGABRT",
			   died_from(status, SIGABRT));
	pass &= check_bool("trace names the other signal",
			   strstr(out, "crashed: SIGABRT") != NULL);
	pass &= check_bool("no command and no fault address",
			   strstr(out, "command:") == NULL &&
			   strstr(out, ", address 0x") == NULL);

	return pass;
}

static bool test_closed_pipe(void)
{
	char out[8192];

	printf("test_closed_pipe:\n");

	return check_bool("child dies from SIGSEGV",
			  died_from(run_child(child_closed_pipe, out,
					      sizeof(out)), SIGSEGV));
}

static bool test_full_pipe(void)
{
	char out[8192];

	printf("test_full_pipe:\n");

	return check_bool("child dies from SIGABRT",
			  died_from(run_child(child_full_pipe, out,
					      sizeof(out)), SIGABRT));
}

static bool test_crash_handler(void)
{
	bool pass = true;

	pass &= test_crash();
	pass &= test_existing_handler();
	pass &= test_closed_pipe();
	pass &= test_full_pipe();

	return pass;
}
#else
static bool test_crash_handler(void)
{
	printf("test_crash_handler:\n");

	return check_bool("handler reports unsupported",
			  shr_install_crash_handler("prog", "1.2") == -ENOTSUP);
}
#endif

int main(void)
{
	bool pass = test_crash_handler();

	fflush(stdout);
	exit(pass ? EXIT_SUCCESS : EXIT_FAILURE);
}
