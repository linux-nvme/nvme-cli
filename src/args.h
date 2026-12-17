// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 SUSE Software Solutions
 *
 * Authors: Daniel Wagner <dwagner@suse.de>
 */

#pragma once

#include <inttypes.h>
#include <stdbool.h>

#include "argconfig.h"

typedef uint32_t nvme_print_flags_t;

/* Upper limit of retries for a single passthru command */
#define NVME_DEFAULT_RETRY_COUNT 10

struct nvme_args {
	char *output_format;
	int verbose;
	bool quiet;
	uint32_t timeout;
	bool dry_run;
	bool no_retries;
	uint32_t retry_count;
	bool no_ioctl_probing;
	unsigned int output_format_ver;
	nvme_print_flags_t supported_output_formats;
	/* --output-format of the current command, set by parse_args() */
	nvme_print_flags_t output_flags;
	const char *set_options;
	/* the operand of the current command, enum command_device */
	int device_operand;
	/* the device it was given, set by parse_args(), or NULL */
	char *device;
};
extern struct nvme_args nvme_args;

enum nvme_print_flags {
	NORMAL		= 0,
	VERBOSE		= 1 << 0,	/* verbosely decode complex values for humans */
	JSON		= 1 << 1,	/* display in json format */
	VS		= 1 << 2,	/* hex dump vendor specific data areas */
	BINARY		= 1 << 3,	/* binary dump raw bytes */
	TABULAR		= 1 << 4,	/* prints aligned columns for easy reading */
};

/*
 * The command parses --output-format itself, for names other than the
 * ones above. parse_args() does not check it then.
 */
#define OUTPUT_FORMATS_CUSTOM	(1U << 31)
/*
 * Only the normal output. NORMAL is 0 and a struct command without output
 * formats gets the default ones.
 */
#define OUTPUT_FORMATS_NORMAL	(1U << 30)

#ifdef CONFIG_JSONC
#define DEFAULT_OUTPUT_FORMATS (NORMAL | JSON | BINARY)
#define DEFAULT_OUTPUT_FORMAT_DESC "Output format: normal|json|binary"
#else /* CONFIG_JSONC */
#define DEFAULT_OUTPUT_FORMATS (NORMAL | BINARY)
#define DEFAULT_OUTPUT_FORMAT_DESC "Output format: normal|binary"
#endif /* CONFIG_JSONC */

/*
 * The global options are registered once with argconfig
 * (nvme_args_register()) and accepted by every command. They take
 * precedence over a command's own option of the same short or long name,
 * so a command must not use their names. The output formats a command
 * supports are declared in its struct command.
 */
extern struct argconfig_opt_val nvme_nsid_values[];
extern struct argconfig_opt_val nvme_timeout_values[];
extern struct argconfig_opt_val nvme_sel_values[];
/* The largest value of the Select field, nvme_sel_values names them */
#define NVME_SEL_MAX	NVME_GET_FEATURES_SEL_SUPPORTED
extern const char *uuid_index;
extern const char *namespace_id_desired;

void nvme_args_register(void);
void nvme_args_set_output_formats(nvme_print_flags_t formats,
				  const char *custom_desc);
/*
 * The options and the operand of a command. parse_args() also applies
 * the output format, parse_cmdline() is for a command which passes its
 * arguments on to another one.
 */
int parse_cmdline(int argc, char *argv[], const char *desc,
		  struct argconfig_commandline_options *opts);
int parse_args(int argc, char *argv[], const char *desc,
	       struct argconfig_commandline_options *opts);
int validate_output_format(const char *format, nvme_print_flags_t *flags);
bool nvme_is_output_format_normal(void);
bool nvme_is_output_format_json(void);
