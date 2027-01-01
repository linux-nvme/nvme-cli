/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 SUSE Software Solutions
 *
 * Authors: Daniel Wagner <dwagner@suse.de>
 */
#pragma once

#include <stdbool.h>
#include <signal.h>

extern volatile sig_atomic_t shr_sigint_received;
extern volatile sig_atomic_t shr_sigwinch_received;

int shr_install_sigint_handler(void);
int shr_install_sigwinch_handler(void);

/*
 * Print a stack trace to stderr when the process gets SIGSEGV, SIGABRT,
 * SIGBUS, SIGFPE or SIGILL. The process still terminates with the signal.
 * @program and @version are printed with it.
 *
 * A signal which already has a handler or is ignored is not changed.
 * Only programs may call this, not a library.
 *
 * Return: 0 on success, -ENOTSUP if the platform has no backtrace(),
 * another negative errno on failure.
 */
int shr_install_crash_handler(const char *program, const char *version);

/*
 * Set the command which a crash report names, or NULL. @command must stay
 * valid. Do not pass arguments of the user, they can contain secrets.
 *
 * Return: the command which was set before.
 */
const char *shr_crash_set_command(const char *command);

/* Print a crash report to @fd instead of stderr. */
void shr_crash_set_fd(int fd);
