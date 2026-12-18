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
 * Print a stack trace to stderr when the process dies from a fatal
 * signal (SIGSEGV, SIGABRT, SIGBUS, SIGFPE or SIGILL), then re-raise
 * the signal with the default disposition so the exit status and any
 * core dump are the same as without the handler.
 *
 * Only executables should call this: a library must not take over the
 * signal dispositions of the program linking it. Signals which already
 * have a handler (or are ignored) are left alone, so a sanitizer or
 * fuzzer runtime keeps its own crash reporting. Calling it more than
 * once is harmless.
 *
 * Returns 0 on success (including "nothing to install") and a negative
 * errno on failure; -ENOTSUP where backtrace() is not available, e.g.
 * on Windows. A failure is not fatal: the program just crashes the
 * usual way, without a trace.
 */
int shr_install_crash_handler(void);
