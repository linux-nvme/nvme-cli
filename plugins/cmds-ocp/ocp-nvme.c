// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) 2023 Meta Platforms, Inc.
 *
 * Authors: Arthur Shau <arthurshau@meta.com>,
 *          Wei Zhang <wzhang@meta.com>,
 *          Venkat Ramesh <venkatraghavan@meta.com>
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <libnvme.h>

#include <ccan/array_size/array_size.h>
#include <ccan/endian/endian.h>
#include <shared/compiler-attributes-util.h>
#include <shared/fs-util.h>
#include <shared/io-util.h>

#include "cleanup.h"
#include "global-ctx.h"
#include "nvme-cmds.h"
#include "nvme-print.h"
#include "plugins/cmds-feat/feat-print.h"
#include "plugin.h"

#define OCP_PLUGIN_VERSION   "3.3.2"

#include "ocp-clear-features.h"
#include "ocp-fw-activation-history.h"
#include "ocp-hardware-component-log.h"
#include "ocp-nvme.h"
#include "ocp-print.h"
#include "ocp-smart-extended-log.h"
#include "ocp-telemetry-decode.h"
#include "ocp-types.h"
#include "ocp-utils.h"

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Latency Monitor Log

/* OCP 2.8 makes the log 4096 bytes, but bytes 4095:512 are reserved. */
#define C3_LATENCY_MON_LOG_BUF_LEN		0x200

static const __u8 lat_mon_guid[GUID_LEN] = {
	0x92, 0x7a, 0xc0, 0x8c,
	0xd0, 0x84, 0x6c, 0x9c,
	0x70, 0x43, 0xe6, 0xd4,
	0x58, 0x5e, 0xd4, 0x85
};

#define RESERVED	0

struct __packed feature_latency_monitor {
	__le16 active_bucket_timer_threshold;
	__u8 active_threshold_a;
	__u8 active_threshold_b;
	__u8 active_threshold_c;
	__u8 active_threshold_d;
	__le16 active_latency_config;
	__u8 active_latency_minimum_window;
	__le16 debug_log_trigger_enable;
	__u8 discard_debug_log;
	__u8 latency_monitor_feature_enable;
	__u8 lm_config_extended;
	__u8 reserved[4082];
};

_Static_assert(sizeof(struct feature_latency_monitor) == 4096,
	"feature_latency_monitor is not 4096 bytes");
_Static_assert(offsetof(struct feature_latency_monitor,
			lm_config_extended) == 13,
	"lm_config_extended is not at byte 13");

/* Latency Monitoring Configuration Extended (LMDS-12) */
#define C5_LMCONFIGE_FHRC	(1 << 0)
#define C5_LMCONFIGE_PHRC	(1 << 1)

struct erri_entry {
	__u8 flags;
	__u8 rsvd1;
	__le16 type;
	union {
		__u8 specific[28];
		struct {
			__le16 nrtdp;
			__u8 rsvd4[26];
		};
	};
};

#define ERRI_ENTRIES_MAX 127
#define ERRI_DATA_LEN 4096

enum erri_type {
	ERRI_TYPE_CPU_CTRL_HANG = 1,
	ERRI_TYPE_NAND_HANG,
	ERRI_TYPE_PLP_DEFECT,
	ERRI_TYPE_LOGICAL_FIRMWARE_ERROR,
	ERRI_TYPE_DRAM_CORRUPT_CRIT,
	ERRI_TYPE_DRAM_CORRUPT_NON_CRIT,
	ERRI_TYPE_NAND_CORRUPT,
	ERRI_TYPE_SRAM_CORRUPT,
	ERRI_TYPE_HW_MALFUNCTION,
	ERRI_TYPE_NO_MORE_NAND_SPARES,
	ERRI_TYPE_INCOMPLETE_SHUTDOWN,
	ERRI_TYPE_METADATA_CORRUPTION,
	ERRI_TYPE_CRITICAL_GC,
	ERRI_TYPE_LATENCY_SPIKE,
	ERRI_TYPE_IO_CMD_FAILURE,
	ERRI_TYPE_IO_CMD_TIMEOUT,
	ERRI_TYPE_ADMIN_CMD_FAILURE,
	ERRI_TYPE_ADMIN_CMD_TIMEOUT,
	ERRI_TYPE_THERMAL_THROTTLE_ENGAGED,
	ERRI_TYPE_THERMAL_THROTTLE_DISENGAGED,
	ERRI_TYPE_CRITICAL_TEMPERATURE_EVENT,
	ERRI_TYPE_DIE_OFFLINE,
};

const char *erri_type_to_string(__le16 type)
{
	switch (type) {
	case ERRI_TYPE_CPU_CTRL_HANG:
		return "CPU/controller hang";
	case ERRI_TYPE_NAND_HANG:
		return "NAND hang";
	case ERRI_TYPE_PLP_DEFECT:
		return "PLP defect";
	case ERRI_TYPE_LOGICAL_FIRMWARE_ERROR:
		return "logical firmware error";
	case ERRI_TYPE_DRAM_CORRUPT_CRIT:
		return "DRAM corruption critical path";
	case ERRI_TYPE_DRAM_CORRUPT_NON_CRIT:
		return "DRAM corruption non-critical path";
	case ERRI_TYPE_NAND_CORRUPT:
		return "NAND corruption";
	case ERRI_TYPE_SRAM_CORRUPT:
		return "SRAM corruption";
	case ERRI_TYPE_HW_MALFUNCTION:
		return "HW malfunction";
	case ERRI_TYPE_NO_MORE_NAND_SPARES:
		return "no more NAND spares available";
	case ERRI_TYPE_INCOMPLETE_SHUTDOWN:
		return "incomplete shutdown";
	case ERRI_TYPE_METADATA_CORRUPTION:
		return "Metadata Corruption";
	case ERRI_TYPE_CRITICAL_GC:
		return "Critical Garbage Collection";
	case ERRI_TYPE_LATENCY_SPIKE:
		return "Latency Spike";
	case ERRI_TYPE_IO_CMD_FAILURE:
		return "I/O command failure";
	case ERRI_TYPE_IO_CMD_TIMEOUT:
		return "I/O command timeout";
	case ERRI_TYPE_ADMIN_CMD_FAILURE:
		return "Admin command failure";
	case ERRI_TYPE_ADMIN_CMD_TIMEOUT:
		return "Admin command timeout";
	case ERRI_TYPE_THERMAL_THROTTLE_ENGAGED:
		return "Thermal Throttle Engaged";
	case ERRI_TYPE_THERMAL_THROTTLE_DISENGAGED:
		return "Thermal Throttle Disengaged";
	case ERRI_TYPE_CRITICAL_TEMPERATURE_EVENT:
		return "Critical Temperature Event";
	case ERRI_TYPE_DIE_OFFLINE:
		return "Die Offline";
	default:
		break;
	}

	return "unknown";
}

struct erri_get_cq_entry {
	__u32 nume:7;
	__u32 rsvd7:25;
};

struct erri_config {
	char *file;
	__u8 number;
	__u16 type;
	__u16 nrtdp;
};

struct ieee1667_get_cq_entry {
	__u32 enabled:3;
	__u32 rsvd3:29;
};

static const char *sel = "[0-3]: current/default/saved/supported";
static const char *no_uuid = "Skip UUID index search (UUID index not required for OCP 1.0)";
static const char *all_ns = "Apply to all namespaces";
static const char *data = "Error injection data structure entries";
static const char *number = "Number of valid error injection data entries";
static const char *type = "Error injection type";
static const char *nrtdp = "Number of reads to trigger device panic";
static const char *save = "Specifies that the controller shall save the attribute";
static const char *enable_ieee1667_silo = "enable IEEE1667 silo";
static const char *raw_use = "use binary output";

/* Read the C3h log into @data and check its GUID. */
static int ocp_read_c3_log(struct libnvme_transport_handle *hdl, __u8 *data,
			   bool uuid)
{
	struct ssd_latency_monitor_log *log_data;
	int ret;

	ret = ocp_get_log_simple(hdl, OCP_LID_LMLOG, C3_LATENCY_MON_LOG_BUF_LEN,
				 data, uuid);
	if (ret) {
		if (ret > 0)
			nvme_show_status(ret);
		nvme_show_error("ERROR : OCP : Unable to read C3 data from buffer");
		return ret;
	}

	log_data = (struct ssd_latency_monitor_log *)data;
	if (memcmp(lat_mon_guid, log_data->log_page_guid, GUID_LEN)) {
		ocp_show_guid_error("C3", lat_mon_guid,
				    log_data->log_page_guid);
		return -1;
	}

	return 0;
}

static int get_c3_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid)
{
	nvme_print_flags_t fmt;
	int ret;
	__u8 *data;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	data = libnvme_alloc(C3_LATENCY_MON_LOG_BUF_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_read_c3_log(hdl, data, uuid);
	if (!ret)
		ocp_c3_log(hdl, (struct ssd_latency_monitor_log *)data, fmt);

	libnvme_free(data);
	return ret;
}

static int ocp_latency_monitor_log(int argc, char **argv,
				   struct command *command,
				   struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve latency monitor log data.";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	ret = get_c3_log_page(hdl, nvme_args.output_format,
			      !no_uuid_flag);
	if (ret)
		nvme_show_error(
			"ERROR : OCP : Failure reading the C3 Log Page, ret = %d",
			ret);

	return ret;
}

static int ocp_dclp15_support(struct libnvme_transport_handle *hdl, bool uuid,
			      __u16 *bits);

/*
 * LMDS-12: the device ignores PHRC or FHRC unless DCLP-15 reports the
 * matching LMDPHRS or LMDFHRS bit, so warn rather than refuse.
 */
static void ocp_check_lmconfige(struct libnvme_transport_handle *hdl,
				__u8 lmconfige)
{
	__u16 dclp15;

	if (ocp_dclp15_support(hdl, true, &dclp15))
		return;
	if ((lmconfige & C5_LMCONFIGE_PHRC) && !(dclp15 & C4_DCLP15_LMDPHRS))
		fprintf(stderr,
			"WARNING: the device does not support Latency Monitor Debug Part Human Readable and ignores part_human_readable_config\n");
	if ((lmconfige & C5_LMCONFIGE_FHRC) && !(dclp15 & C4_DCLP15_LMDFHRS))
		fprintf(stderr,
			"WARNING: the device does not support Latency Monitor Debug Full Human Readable and ignores full_human_readable_config\n");
}

int ocp_set_latency_monitor_feature(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	int err = -1;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u64 result;
	struct feature_latency_monitor buf = { 0 };
	__u32  nsid = NVME_NSID_ALL;
	struct nvme_id_ctrl ctrl;
	struct libnvme_passthru_cmd cmd;
	__u8 lmconfige;

	const char *desc = "Set Latency Monitor feature.";
	const char *active_bucket_timer_threshold = "This is the value that loads the Active Bucket Timer Threshold.";
	const char *active_threshold_a = "This is the value that loads into the Active Threshold A.";
	const char *active_threshold_b = "This is the value that loads into the Active Threshold B.";
	const char *active_threshold_c = "This is the value that loads into the Active Threshold C.";
	const char *active_threshold_d = "This is the value that loads into the Active Threshold D.";
	const char *active_latency_config = "This is the value that loads into the Active Latency Configuration.";
	const char *active_latency_minimum_window = "This is the value that loads into the Active Latency Minimum Window.";
	const char *debug_log_trigger_enable = "This is the value that loads into the Debug Log Trigger Enable.";
	const char *discard_debug_log = "Discard Debug Log.";
	const char *latency_monitor_feature_enable = "Latency Monitor Feature Enable.";
	const char *part_hr = "1 makes the Latency Monitor Debug log (CAh) part human readable.";
	const char *full_hr = "1 makes the Latency Monitor Debug log (CAh) fully human readable.";

	struct config {
		__u16 active_bucket_timer_threshold;
		__u8 active_threshold_a;
		__u8 active_threshold_b;
		__u8 active_threshold_c;
		__u8 active_threshold_d;
		__u16 active_latency_config;
		__u8 active_latency_minimum_window;
		__u16 debug_log_trigger_enable;
		__u8 discard_debug_log;
		__u8 latency_monitor_feature_enable;
		__u8 part_hr;
		__u8 full_hr;
	};

	struct config cfg = {
		.active_bucket_timer_threshold = 0x7E0,
		.active_threshold_a = 0x5,
		.active_threshold_b = 0x13,
		.active_threshold_c = 0x1E,
		.active_threshold_d = 0x2E,
		.active_latency_config = 0xFFF,
		.active_latency_minimum_window = 0xA,
		.debug_log_trigger_enable = 0,
		.discard_debug_log = 0,
		.latency_monitor_feature_enable = 0x1,
		.part_hr = 0,
		.full_hr = 0,
	};

	OPT_ARGS(opts) = {
		OPT_SHRT("active_bucket_timer_threshold", 't',
			 &cfg.active_bucket_timer_threshold,
			 active_bucket_timer_threshold),
		OPT_BYTE("active_threshold_a", 'a', &cfg.active_threshold_a,
			 active_threshold_a),
		OPT_BYTE("active_threshold_b", 'b', &cfg.active_threshold_b,
			 active_threshold_b),
		OPT_BYTE("active_threshold_c", 'c', &cfg.active_threshold_c,
			 active_threshold_c),
		OPT_BYTE("active_threshold_d", 'd', &cfg.active_threshold_d,
			 active_threshold_d),
		OPT_SHRT("active_latency_config", 'f',
			 &cfg.active_latency_config, active_latency_config),
		OPT_BYTE("active_latency_minimum_window", 'w',
			 &cfg.active_latency_minimum_window,
			 active_latency_minimum_window),
		OPT_SHRT("debug_log_trigger_enable", 'r',
			 &cfg.debug_log_trigger_enable,
			 debug_log_trigger_enable),
		OPT_BYTE("discard_debug_log", 'l', &cfg.discard_debug_log,
			 discard_debug_log),
		OPT_BYTE("latency_monitor_feature_enable", 'e',
			 &cfg.latency_monitor_feature_enable,
			 latency_monitor_feature_enable),
		OPT_BYTE("part_human_readable_config", 'p', &cfg.part_hr,
			 part_hr),
		OPT_BYTE("full_human_readable_config", 'F', &cfg.full_hr,
			 full_hr),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (cfg.part_hr > 1 || cfg.full_hr > 1) {
		nvme_show_error("part_human_readable_config and full_human_readable_config must be 0 or 1");
		return -EINVAL;
	}
	/* LMDATA-1: the device shall not set both LMDPHRE and LMDFHRE. */
	if (cfg.part_hr && cfg.full_hr) {
		nvme_show_error("part_human_readable_config and full_human_readable_config cannot both be 1");
		return -EINVAL;
	}
	lmconfige = (cfg.part_hr ? C5_LMCONFIGE_PHRC : 0) |
		    (cfg.full_hr ? C5_LMCONFIGE_FHRC : 0);

	if (libnvme_transport_handle_is_ns(hdl)) {
		err = libnvme_get_nsid(hdl, &nsid);
		if (err < 0) {
			nvme_show_err(err, "invalid-namespace-id");
			return err;
		}
	}

	nvme_init_identify_ctrl(&cmd, &ctrl);
	err = libnvme_exec_admin_passthru(hdl, &cmd);
	if (err)
		return err;

	buf.active_bucket_timer_threshold = cpu_to_le16(cfg.active_bucket_timer_threshold);
	buf.active_threshold_a = cfg.active_threshold_a;
	buf.active_threshold_b = cfg.active_threshold_b;
	buf.active_threshold_c = cfg.active_threshold_c;
	buf.active_threshold_d = cfg.active_threshold_d;
	buf.active_latency_config = cpu_to_le16(cfg.active_latency_config);
	buf.active_latency_minimum_window = cfg.active_latency_minimum_window;
	buf.debug_log_trigger_enable = cpu_to_le16(cfg.debug_log_trigger_enable);
	buf.discard_debug_log = cfg.discard_debug_log;
	buf.latency_monitor_feature_enable = cfg.latency_monitor_feature_enable;
	buf.lm_config_extended = lmconfige;

	if (lmconfige)
		ocp_check_lmconfige(hdl, lmconfige);

	err = nvme_set_features(hdl, 0, OCP_FID_LM, 1, 0, 0, 0, 0, 0, (void *)&buf,
			sizeof(struct feature_latency_monitor), &result);
	if (err) {
		nvme_show_err(err, "set-feature");
	} else {
		printf("NVME_FEAT_OCP_LATENCY_MONITOR: 0x%02x\n", OCP_FID_LM);
		printf("active bucket timer threshold: 0x%x\n",
		       le16_to_cpu(buf.active_bucket_timer_threshold));
		printf("active threshold a: 0x%x\n", buf.active_threshold_a);
		printf("active threshold b: 0x%x\n", buf.active_threshold_b);
		printf("active threshold c: 0x%x\n", buf.active_threshold_c);
		printf("active threshold d: 0x%x\n", buf.active_threshold_d);
		printf("active latency config: 0x%x\n", le16_to_cpu(buf.active_latency_config));
		printf("active latency minimum window: 0x%x\n", buf.active_latency_minimum_window);
		printf("debug log trigger enable: 0x%x\n",
		       le16_to_cpu(buf.debug_log_trigger_enable));
		printf("discard debug log: 0x%x\n", buf.discard_debug_log);
		printf("latency monitor feature enable: 0x%x\n", buf.latency_monitor_feature_enable);
		printf("latency monitor configuration extended: 0x%x\n", buf.lm_config_extended);
	}

	return err;
}

static int ocp_get_latency_monitor_feature(int argc, char **argv, struct command *acmd,
					   struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Issue Get Feature command (FID: 0xC5) Latency Monitor";
	const char *sel = "[0-3]: current/default/saved/supported/";
	const char *nsid = "Byte[04-07]: Namespace Identifier Valid/Invalid/Inactive";

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;

	__u64 result;
	int err;
	bool uuid;
	__u8 uuid_index = 0;

	struct config {
		__u8 sel;
		__u32 nsid;
	};

	struct config cfg = {
		.sel = 0,
		.nsid = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel",          's', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_UINT("namespace-id", 'n', &cfg.nsid, nsid,
			 nvme_nsid_values),
		OPT_FLAG("no-uuid",      'u', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	uuid = !no_uuid_flag;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uuid_index);
		if (err || !uuid_index) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, cfg.nsid, OCP_FID_LM, cfg.sel, 0,
			uuid_index, NULL, 0, &result);
	if (!err) {
		printf("get-feature:0xC5 %s value: %#016"PRIx64"\n",
		nvme_select_to_string(cfg.sel), (uint64_t)result);

		if (cfg.sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(0xC5, result);
	} else {
		nvme_show_error("Could not get feature: 0xC5");
	}

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// EOL/PLP Failure Mode

static const char *eol_plp_failure_mode_to_string(__u8 mode)
{
	switch (mode) {
	case 1:
		return "Read only mode (ROM)";
	case 2:
		return "Write through mode (WTM)";
	case 3:
		return "Normal mode";
	default:
		break;
	}

	return "Reserved";
}

static int eol_plp_failure_mode_get(struct libnvme_transport_handle *hdl, const __u32 nsid, const __u8 fid,
				    __u8 sel, bool uuid)
{
	__u8 uidx = 0;
	__u64 result;
	int err;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, nsid, fid, sel, 0, uidx, NULL, 0, &result);
	if (!err) {
		nvme_show_result("End of Life Behavior (feature: %#0*x): %#0*x (%s: %s)",
				 fid ? 4 : 2, fid, result ? 10 : 8,
				 (__u32)result, nvme_select_to_string(sel),
				 eol_plp_failure_mode_to_string(result));
		if (sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
	} else {
		nvme_show_error("Could not get feature: %#0*x.", fid ? 4 : 2, fid);
	}

	return err;
}

static int eol_plp_failure_mode_set(struct libnvme_transport_handle *hdl, const __u32 nsid,
				    const __u8 fid, __u8 mode, bool sv,
				    bool uuid)
{
	__u64 result;
	int err;
	__u8 uidx = 0;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_set_features(hdl, nsid, fid, sv, (__u32)mode << 30, 0, 0,
			uidx, 0, NULL, 0, &result);
	if (err) {
		nvme_show_err(err, "Define EOL/PLP failure mode");
	} else {
		nvme_show_result("Successfully set mode (feature: %#0*x): %#0*x (%s: %s).",
				 fid ? 4 : 2, fid, mode ? 10 : 8, mode,
				 sv ? "Save" : "Not save",
				 eol_plp_failure_mode_to_string(mode));
	}

	return err;
}

static int eol_plp_failure_mode(int argc, char **argv, struct command *acmd,
				struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Define EOL or PLP circuitry failure mode.\n"
			   "No argument prints current mode.";
	const char *mode = "[1-3]: rom/wtm/normal";
	const __u32 nsid = 0;
	const __u8 fid = OCP_FID_ROWTM;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err;

	struct config {
		__u8 mode;
		bool save;
		__u8 sel;
	};

	struct config cfg = {
		.mode = 0,
		.save = false,
		.sel = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("mode",    'm', &cfg.mode,     mode,
			 .min = 1, .max = 3),
		OPT_FLAG("save",    's', &cfg.save,     save),
		OPT_BYTE("sel",     'S', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (argconfig_given(opts, &cfg.mode))
		err = eol_plp_failure_mode_set(hdl, nsid, fid, cfg.mode,
					       cfg.save,
					       !no_uuid_flag);
	else
		err = eol_plp_failure_mode_get(hdl, nsid, fid, cfg.sel,
					       !no_uuid_flag);

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Telemetry Log

/* Set up a read of @len bytes at @offset of the @tele_type log page. */
static int init_telemetry_log_cmd(struct libnvme_passthru_cmd *cmd,
				  int tele_type, __u64 offset, void *buf,
				  __u32 len, __u8 uidx)
{
	switch (tele_type) {
	case TELEMETRY_TYPE_HOST:
		nvme_init_get_log_telemetry_host(cmd, offset, buf, len);
		break;
	case TELEMETRY_TYPE_CONTROLLER:
		nvme_init_get_log_telemetry_ctrl(cmd, offset, buf, len);
		break;
	case TELEMETRY_TYPE_LM_DEBUG:
		nvme_init_get_log(cmd, NVME_NSID_ALL,
			(enum nvme_cmd_get_log_lid)OCP_LID_LMLOG_DEBUG,
			NVME_CSI_NVM, buf, len);
		nvme_init_get_log_lpo(cmd, offset);
		cmd->cdw14 |= NVME_SET(uidx, LOG_CDW14_UUID);
		break;
	default:
		nvme_show_error("Unknown telemetry type %d", tele_type);
		return -EINVAL;
	}

	return 0;
}

/*
 * Read the telemetry header and the data areas up to @tele_area into one
 * buffer, which is handed to the caller in @log_out. With @output_file,
 * each part is also saved as it arrives, so a failed read leaves what was
 * read so far. A log too large for memory is still saved whole, through
 * a smaller buffer; then *@log_out is NULL and only the file has the log.
 */
static int get_telemetry_log_page_data(struct libnvme_transport_handle *hdl,
		int tele_type,
		bool create,
		int tele_area,
		__u8 uidx,
		const char *output_file,
		__u8 **log_out,
		size_t *log_size)
{
	const size_t bs = 512;
	const size_t max_chunk = (size_t)UINT32_MAX & ~(bs - 1);
	__cleanup_libnvme_free struct nvme_telemetry_log *hdr = NULL;
	__cleanup_libnvme_free __u8 *log = NULL;
	__cleanup_libnvme_free __u8 *chunk = NULL;
	__cleanup_fd int fd = -1;
	struct libnvme_passthru_cmd cmd;
	size_t full_size = 0, offset = bs, chunk_size = max_chunk;
	int err;

	hdr = libnvme_alloc(bs);
	if (!hdr) {
		nvme_show_error("Failed to allocate %zu bytes for log: %s",
			bs, libnvme_strerror(errno));
		return -ENOMEM;
	}

	if (output_file) {
		fd = shr_open_rawdata(output_file, O_WRONLY | O_CREAT | O_TRUNC,
				      0666);
		if (fd < 0) {
			nvme_show_error("Failed to open output file %s: %s!",
					output_file, libnvme_strerror(errno));
			return fd;
		}
	}

	if (tele_type == TELEMETRY_TYPE_HOST && create) {
		nvme_init_get_log_create_telemetry_host(&cmd, hdr);
	} else {
		err = init_telemetry_log_cmd(&cmd, tele_type, 0, hdr, bs, uidx);
		if (err)
			return err;
	}
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (err < 0) {
		nvme_show_err(err, "Failed to fetch telemetry-header.");
		return err;
	} else if (err > 0) {
		nvme_show_status(err);
		nvme_show_error("Failed to fetch telemetry-header. Error:%d.", err);
		return err;
	}

	if (fd >= 0) {
		err = shr_write_all(fd, hdr, bs);
		if (err) {
			nvme_show_error("Failed to write data to file.");
			return err;
		}
	}

	switch (tele_area) {
	case 1:
		full_size = (le16_to_cpu(hdr->dalb1) * bs) + offset;
		break;
	case 2:
		full_size = (le16_to_cpu(hdr->dalb2) * bs) + offset;
		break;
	case 3:
		full_size = (le16_to_cpu(hdr->dalb3) * bs) + offset;
		break;
	case 4:
		full_size = (le32_to_cpu(hdr->dalb4) * bs) + offset;
		break;
	default:
		full_size = offset;
		break;
	}

	log = libnvme_alloc(full_size);
	if (log) {
		memcpy(log, hdr, bs);
	} else if (fd >= 0) {
		if (full_size - offset < chunk_size)
			chunk_size = full_size - offset;
		while (!(chunk = libnvme_alloc(chunk_size)) &&
		       chunk_size > bs) {
			chunk_size = (chunk_size / 2) & ~(bs - 1);
			if (chunk_size < bs)
				chunk_size = bs;
		}
	}
	if (!log && !chunk) {
		nvme_show_error("Failed to allocate memory for log: %s",
				libnvme_strerror(errno));
		return -ENOMEM;
	}

	while (offset < full_size) {
		size_t remaining = full_size - offset;
		__u32 len = remaining < chunk_size ? remaining : chunk_size;
		__u8 *buf = log ? log + offset : chunk;

		/*
		 * nvme_get_log_telemetry methods read the log in the largest
		 * successful chunks, filling the entire specified length.
		 */
		err = init_telemetry_log_cmd(&cmd, tele_type, offset, buf, len,
					     uidx);
		if (err)
			return err;
		err = libnvme_get_log_dynamic_chunk(hdl, &cmd, false, len);
		if (err < 0) {
			nvme_show_error("Failed to fetch the log from drive.");
			return err;
		} else if (err > 0) {
			nvme_show_error("Failed to fetch telemetry-log.");
			nvme_show_status(err);
			return err;
		}

		if (fd >= 0)
			err = shr_write_all(fd, buf, len);
		if (err) {
			nvme_show_error("Failed to write data to file.");
			return err;
		}
		offset += len;
	}

	*log_size = log ? full_size : 0;
	*log_out = log;
	log = NULL;

	return 0;
}

static int get_c9_log_page_data(struct libnvme_transport_handle *hdl,
		int print_data, int save_bin, const char *output_file,
		struct telemetry_str_log_format **log_data_out,
		__u8 **string_buffer_out, size_t *total_log_page_sz, bool uuid)
{
	int ret = 0;
	__u64 stat_id_str_table_ofst = 0;
	__u64 event_str_table_ofst = 0;
	__u64 vu_event_str_table_ofst = 0;
	__u64 ascii_table_ofst = 0;
	__u64 table_sz[4];
	size_t log_page_sz = 0;
	size_t i;
	__cleanup_libnvme_free struct telemetry_str_log_format *log_data = NULL;
	__cleanup_libnvme_free __u8 *string_buffer = NULL;

	__cleanup_fd int fd = STDIN_FILENO;

	log_data = (struct telemetry_str_log_format *)libnvme_alloc(C9_TELEMETRY_STR_LOG_LEN);
	if (!log_data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_get_log_simple(hdl, OCP_LID_TELSLG, C9_TELEMETRY_STR_LOG_LEN, log_data, uuid);
	if (ret) {
		nvme_show_error("ERROR : OCP : Unable to read C9 data, ret: %d.", ret);
		return ret;
	}

	table_sz[0] = le64_to_cpu(log_data->sitsz);
	table_sz[1] = le64_to_cpu(log_data->estsz);
	table_sz[2] = le64_to_cpu(log_data->vu_eve_st_sz);
	table_sz[3] = le64_to_cpu(log_data->asctsz);

	if (print_data) {
		printf("Statistics Identifier String Table Size = %"PRIu64"\n",
		       le64_to_cpu(log_data->sitsz));
		printf("Event String Table Size = %"PRIu64"\n",
		       le64_to_cpu(log_data->estsz));
		printf("VU Event String Table Size = %"PRIu64"\n",
		       le64_to_cpu(log_data->vu_eve_st_sz));
		printf("ASCII Table Size = %"PRIu64"\n", le64_to_cpu(log_data->asctsz));
	}

	/* Calculating the offset for dynamic fields. */

	stat_id_str_table_ofst = le64_to_cpu(log_data->sits) * 4;
	event_str_table_ofst = le64_to_cpu(log_data->ests) * 4;
	vu_event_str_table_ofst = le64_to_cpu(log_data->vu_eve_sts) * 4;
	ascii_table_ofst = le64_to_cpu(log_data->ascts) * 4;
	/*
	 * The log stays within INT_MAX bytes, the most d_raw and the JSON
	 * ASCII table take.
	 */
	log_page_sz = C9_TELEMETRY_STR_LOG_LEN;
	for (i = 0; i < ARRAY_SIZE(table_sz); i++) {
		if (table_sz[i] > (INT_MAX - log_page_sz) / 4) {
			nvme_show_error("ERROR : OCP : C9 log is too large");
			return -EINVAL;
		}
		log_page_sz += table_sz[i] * 4;
	}

	if (print_data) {
		printf("stat_id_str_table_ofst = %"PRIu64"\n",
		       (uint64_t)stat_id_str_table_ofst);
		printf("event_str_table_ofst = %"PRIu64"\n",
		       (uint64_t)event_str_table_ofst);
		printf("vu_event_str_table_ofst = %"PRIu64"\n",
		       (uint64_t)vu_event_str_table_ofst);
		printf("ascii_table_ofst = %"PRIu64"\n", (uint64_t)ascii_table_ofst);
		printf("total_log_page_sz = %zu\n", log_page_sz);
	}

	string_buffer = (__u8 *)libnvme_alloc(log_page_sz);
	if (!string_buffer) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_get_log_simple(hdl, OCP_LID_TELSLG, log_page_sz, string_buffer, uuid);
	if (ret)
		return ret;

	if (save_bin) {
		fd = shr_open_rawdata(output_file, O_WRONLY | O_CREAT | O_TRUNC, 0666);
		if (fd < 0) {
			nvme_show_error("Failed to open output file %s: %s!", output_file,
				libnvme_strerror(errno));
			return fd;
		}

		ret = shr_write_all(fd, string_buffer, log_page_sz);
		if (ret) {
			nvme_show_error("Failed to flush all data to file! ret: %d", ret);
			return ret;
		}
	}

	/*
	 * Hand off the buffers the caller asked for and NULL the locals so
	 * the cleanup attributes don't free them. Anything the caller didn't
	 * request is freed on return.
	 */
	if (log_data_out) {
		*log_data_out = log_data;
		log_data = NULL;
	}
	if (string_buffer_out) {
		*string_buffer_out = string_buffer;
		string_buffer = NULL;
	}
	if (total_log_page_sz)
		*total_log_page_sz = log_page_sz;

	return 0;
}

static int read_log_file(const char *path, const char *name,
			 size_t min_size, unsigned char **buf, long *size)
{
	int err;

	err = shr_read_file(NULL, path, size, buf);
	if (err) {
		nvme_show_error("Failed to read %s.", name);
		return err;
	}

	if (*size < (long)min_size) {
		nvme_show_error("%s is smaller than its %zu-byte header.",
				name, min_size);
		free(*buf);
		*buf = NULL;
		return -EINVAL;
	}

	return 0;
}

static int load_string_log_file(const char *path, unsigned char **buf,
				size_t *size)
{
	const size_t header_size =
		sizeof(struct nvme_ocp_telemetry_string_header);
	long len;
	int err;

	err = read_log_file(path, "string-log", header_size, buf, &len);
	if (err)
		return err;

	*size = len;
	return 0;
}

static int check_telemetry_log_id(const __u8 *log)
{
	if (log[0] != NVME_LOG_LID_TELEMETRY_HOST &&
	    log[0] != NVME_LOG_LID_TELEMETRY_CTRL &&
	    log[0] != OCP_LID_LMLOG_DEBUG) {
		nvme_show_error("Invalid LogPageId [0x%02X]", log[0]);
		return -EINVAL;
	}

	return 0;
}

static int load_telemetry_log_file(const char *path, unsigned char **buf,
				   size_t *size)
{
	/* Host and controller headers are both 512 bytes. */
	const size_t header_size =
		sizeof(struct nvme_ocp_telemetry_host_initiated_header);
	long len;
	int err;

	err = read_log_file(path, "telemetry-log", header_size, buf, &len);
	if (err)
		return err;

	err = check_telemetry_log_id(*buf);
	if (err) {
		free(*buf);
		*buf = NULL;
		return err;
	}

	*size = len;
	return 0;
}

/*
 * The Latency Monitor Debug log page (CAh) has the telemetry format only
 * while LMDPHRE or LMDFHRE is set in the C3h log page (LMDLOG-1);
 * otherwise its format is vendor specific.
 */
static int ocp_lm_debug_log_decodable(struct libnvme_transport_handle *hdl,
				      bool uuid)
{
	struct ssd_latency_monitor_log *log_data;
	__u8 *data;
	int err;

	data = libnvme_alloc(C3_LATENCY_MON_LOG_BUF_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -ENOMEM;
	}

	err = ocp_read_c3_log(hdl, data, uuid);
	if (err) {
		nvme_show_error("Could not read the C3h log page for the Latency Monitor Debug log format.");
		goto out;
	}

	log_data = (struct ssd_latency_monitor_log *)data;
	if (le16_to_cpu(log_data->log_page_version) < 6 ||
	    !(log_data->feature_status & (C3_LMDPHRE | C3_LMDFHRE))) {
		nvme_show_error("The Latency Monitor Debug log page (CAh) is not human readable.\n"
				"Enable it with set-latency-monitor-feature, or read it with get-log.");
		err = -EINVAL;
	}

out:
	libnvme_free(data);
	return err;
}

static const char *telemetry_log_name(int tele_type)
{
	switch (tele_type) {
	case TELEMETRY_TYPE_HOST:
		return "Host-Initiated";
	case TELEMETRY_TYPE_CONTROLLER:
		return "Controller-Initiated";
	default:
		return "Latency Monitor Debug";
	}
}

static int ocp_telemetry_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve and parse OCP Telemetry log.";
	const char *telemetry_log = "Telemetry log binary;\n 'host.bin' or 'controller.bin'";
	const char *string_log = "String log binary; 'C9.bin'";
	const char *output_file = "Output file name with path;\n"
			"e.g. '-f ./path/name'\n'-f ./path1/path2/';\n"
			"If requested path does not exist, the directory will be newly created.";
	const char *data_area = "Telemetry Data Area; 1, 2, 3, or 4;\n"
			"e.g. '-a 1 for Data Area 1.'\n"
			"e.g. '-a 2 for Data Areas 1 and 2.'\n"
			"e.g. '-a 3 for Data Areas 1, 2, and 3.'\n"
			"e.g. '-a 4 for Data Areas 1, 2, 3, and 4.';\n";

	const char *telemetry_type = "Telemetry Type; 'host', 'controller' or 'latency-monitor'\n"
			"('host0' and 'host1' are deprecated);\n"
			"determined from the log when --telemetry-log is given";
	const char *hgen = "Have the host tell the controller to generate the report (default 1)";
	const char *ponly = "Print the report to stdout and save no files;\n"
			"incompatible with --output-file";
	struct argconfig_opt_val tele_types[] = {
		VAL_ENUM("host", TELEMETRY_TYPE_HOST),
		VAL_ENUM("controller", TELEMETRY_TYPE_CONTROLLER),
		VAL_ENUM("latency-monitor", TELEMETRY_TYPE_LM_DEBUG),
		VAL_ENUM("host0", 0),
		VAL_ENUM("host1", 1),
		VAL_END()
	};

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err = 0;
	__u32  nsid = NVME_NSID_ALL;
	struct nvme_id_ctrl ctrl;
	struct libnvme_passthru_cmd cmd;
	struct ocp_telemetry_parse_options opt = {0};
	/*
	 * logs points at the fetched logs (libnvme_alloc) or the files read
	 * (malloc); each kind is owned and freed by its own pointer below.
	 */
	struct ocp_telemetry_logs logs = { 0 };
	__cleanup_libnvme_free __u8 *telemetry_fetched = NULL;
	__cleanup_libnvme_free __u8 *string_fetched = NULL;
	__cleanup_free unsigned char *telemetry_read = NULL;
	__cleanup_free unsigned char *string_read = NULL;
	int tele_type = TELEMETRY_TYPE_HOST;
	int tele_area = 0;
	__u32 host_gen = 1;
	char file_path_telemetry[PATH_MAX], file_path_string[PATH_MAX];
	const char *string_suffix = "string.bin";
	const char *tele_log_suffix = "telemetry.bin";
	bool host_behavior_changed = false;
	bool print_only = false;
	enum nvme_print_flags fmt;
	__u8 uidx = 0;

	OPT_ARGS(opts) = {
		OPT_FILE("telemetry-log",  'l', &opt.telemetry_log,
			 telemetry_log),
		OPT_FILE("string-log",     's', &opt.string_log,  string_log),
		OPT_FILE("output-file",    'f', &opt.output_file, output_file),
		OPT_INT("data-area",       'a', &opt.data_area,   data_area),
		OPT_ENUM("telemetry-type", 't', &tele_type, telemetry_type,
			 tele_types),
		OPT_UINT("host-generate",  'g', &host_gen,        hgen),
		OPT_FLAG("no-uuid",        'n', &no_uuid_flag,    no_uuid),
		OPT_FLAG("print-only",     0,   &print_only,      ponly),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (libnvme_transport_handle_is_ns(hdl)) {
		err = libnvme_get_nsid(hdl, &nsid);
		if (err < 0)
			return err;
	}

	/*
	 * With --print-only, stdout carries the report alone, so the progress
	 * messages are left out, and output_file stays NULL for the decoder
	 * to print to stdout.
	 */
	if (print_only) {
		if (opt.output_file) {
			nvme_show_error(
				"--print-only and --output-file are mutually exclusive.");
			return -EINVAL;
		}
	} else if (opt.output_file == NULL) {
		opt.output_file = DEFAULT_TELEMETRY_LOG;
	}

	if (!opt.data_area) {
		if (!print_only)
			nvme_show_result(
				"Missing data-area. Using default data area 1.\n");
		opt.data_area = DATA_AREA_1;//Default data area 1
	} else if (opt.data_area != 1 && opt.data_area != 2 &&
			   opt.data_area != 3 && opt.data_area != 4) {
		nvme_show_result("Invalid data-area specified. Please specify 1, 2, 3, or 4.\n");
		err = -EINVAL;
		goto out;
	}

	if (argconfig_given(opts, &nvme_args.output_format))
		opt.output_format = nvme_args.output_format;

	if (!opt.output_format) {
		if (!print_only)
			nvme_show_result(
				"Missing output format. Using default format - %s.\n",
				DEFAULT_OUTPUT_FORMAT);
		opt.output_format = DEFAULT_OUTPUT_FORMAT;
	}

	err = validate_output_format(opt.output_format, &fmt);
	if (err < 0) {
		nvme_show_error("Invalid output format");
		goto out;
	}

	tele_area = opt.data_area;

	if (tele_type == 0) {
		fprintf(stderr,
			"WARNING: '--telemetry-type host0' is deprecated and will be removed in the next major version. Use '--telemetry-type host --host-generate=0' instead.\n");
		tele_type = TELEMETRY_TYPE_HOST;
		host_gen = 0;
	} else if (tele_type == 1) {
		fprintf(stderr,
			"WARNING: '--telemetry-type host1' is deprecated and will be removed in the next major version. Use '--telemetry-type host' instead.\n");
		tele_type = TELEMETRY_TYPE_HOST;
		host_gen = 1;
	}

	if (opt.telemetry_log) {
		int log_type;

		err = load_telemetry_log_file(opt.telemetry_log,
					      &telemetry_read,
					      &logs.telemetry_size);
		if (err)
			goto out;
		logs.telemetry = telemetry_read;

		/* Each TELEMETRY_TYPE value is the Log Identifier it reads. */
		log_type = logs.telemetry[0];
		if (argconfig_given(opts, &tele_type) &&
		    tele_type != log_type) {
			nvme_show_error("--telemetry-type does not match the %s log in telemetry-log.",
					telemetry_log_name(log_type));
			err = -EINVAL;
			goto out;
		}
		tele_type = log_type;
	} else {
		if (!print_only)
			nvme_show_result(
				"\nFetching telemetry-log from drive...\n");

		nvme_init_identify_ctrl(&cmd, &ctrl);
		err = libnvme_exec_admin_passthru(hdl, &cmd);
		if (err)
			goto out;

		if (tele_type == TELEMETRY_TYPE_CONTROLLER &&
		    !(ctrl.lpa & 0x8)) {
			nvme_show_error("Controller-initiated telemetry not supported by device.");
			err = -ENOTSUP;
			goto out;
		}

		if (tele_type == TELEMETRY_TYPE_LM_DEBUG) {
			tele_log_suffix = "lm-debug.bin";

			err = ocp_lm_debug_log_decodable(hdl, !no_uuid_flag);
			if (err)
				goto out;

			if (!no_uuid_flag) {
				err = ocp_get_uuid_index(hdl, &uidx);
				if (err || !uidx) {
					nvme_show_error("ERROR : OCP : No OCP UUID index found");
					err = err ? err : -ENOENT;
					goto out;
				}
			}
		}

		if (tele_area == 4) {
			if (!(ctrl.lpa & 0x40)) {
				nvme_show_error("Telemetry data area 4 not supported by device.");
				err = -ENOTSUP;
				goto out;
			}

			err = libnvme_set_etdas(hdl, &host_behavior_changed);
			if (err) {
				nvme_show_error("%s: Failed to set ETDAS bit", __func__);
				return err;
			}
		}

		/* Pull the Telemetry log */
		if (!print_only)
			snprintf(file_path_telemetry,
				 sizeof(file_path_telemetry), "%s-%s",
				 opt.output_file, tele_log_suffix);
		err = get_telemetry_log_page_data(hdl,
				tele_type,
				!!host_gen,
				tele_area,
				uidx,
				print_only ? NULL : file_path_telemetry,
				&telemetry_fetched,
				&logs.telemetry_size);

		if (host_behavior_changed) {
			host_behavior_changed = false;
			/* Not fatal; continue on failure */
			if (libnvme_clear_etdas(hdl, &host_behavior_changed))
				nvme_show_error("Failed to clear ETDAS bit.");
		}

		if (err) {
			nvme_show_error("Failed to fetch telemetry-log from the drive.");
			goto out;
		}
		if (!print_only)
			nvme_show_result(
				"%s generated. Proceeding with next steps.\n",
				tele_log_suffix);

		if (telemetry_fetched) {
			err = check_telemetry_log_id(telemetry_fetched);
			if (err)
				goto out;
			logs.telemetry = telemetry_fetched;
		} else {
			err = load_telemetry_log_file(file_path_telemetry,
						      &telemetry_read,
						      &logs.telemetry_size);
			if (err)
				goto out;
			logs.telemetry = telemetry_read;
		}
	}

	if (!opt.string_log) {
		if (!print_only) {
			nvme_show_result("Fetching string-log from drive...\n");
			snprintf(file_path_string, sizeof(file_path_string),
				 "%s-%s", opt.output_file, string_suffix);
		}

		/* Pull String log */
		err = get_c9_log_page_data(hdl, 0, !print_only,
					   print_only ? NULL : file_path_string,
					   NULL, &string_fetched,
					   &logs.string_size,
					   !no_uuid_flag);
		if (err) {
			nvme_show_error("Failed to fetch string-log from the drive.");
			goto out;
		}
		if (!print_only)
			nvme_show_result(
				"string.bin generated. Proceeding with next steps.\n");
		logs.string = string_fetched;
	} else {
		err = load_string_log_file(opt.string_log, &string_read,
					   &logs.string_size);
		if (err)
			goto out;
		logs.string = string_read;
	}

	if (!print_only) {
		if (tele_type == TELEMETRY_TYPE_LM_DEBUG)
			printf("Extracting Latency Monitor Debug Telemetry (Data Area %d)...\n",
			       tele_area);
		else
			printf("Extracting Telemetry %s Dump (Data Area %d)...\n",
			       tele_type == TELEMETRY_TYPE_HOST ? "Host" : "Controller",
			       tele_area);
	}
	ocp_show_telemetry_log(&logs, &opt, fmt);

	if (!print_only)
		printf("ocp internal-log command completed.\n");
out:
	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Unsupported Requirement Log Page (LID : C5h)

/* C5 Unsupported Requirement Log Page */
#define C5_UNSUPPORTED_REQS_LEN            4096

static const __u8 unsupported_req_guid[GUID_LEN] = {
	0x2F, 0x72, 0x9C, 0x0E,
	0x99, 0x23, 0x2C, 0xBB,
	0x63, 0x48, 0x32, 0xD0,
	0xB7, 0x98, 0xBB, 0xC7
};

/* Function declaration for unsupported requirement log page (LID:C5h) */
static int ocp_unsupported_requirements_log(int argc, char **argv, struct command *acmd,
					    struct plugin *plugin);

static int get_c5_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid)
{
	nvme_print_flags_t fmt;
	int ret;
	__u8 *data;
	struct unsupported_requirement_log *log_data;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	data = (__u8 *)libnvme_alloc(C5_UNSUPPORTED_REQS_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_get_log_simple(hdl, OCP_LID_URLP, C5_UNSUPPORTED_REQS_LEN, data, uuid);
	if (!ret) {
		log_data = (struct unsupported_requirement_log *)data;

		if (memcmp(unsupported_req_guid, log_data->log_page_guid,
			   GUID_LEN)) {
			ocp_show_guid_error("C5", unsupported_req_guid,
					    log_data->log_page_guid);
			ret = -1;
			goto out;
		}
		ocp_c5_log(hdl, log_data, fmt);
	} else {
		nvme_show_error("ERROR : OCP : Unable to read C5 data from buffer");
	}

out:
	libnvme_free(data);
	return ret;
}

static int ocp_unsupported_requirements_log(int argc, char **argv, struct command *acmd,
					    struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve unsupported requirements log data.";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	ret = get_c5_log_page(hdl, nvme_args.output_format,
			      !no_uuid_flag);
	if (ret)
		nvme_show_error("ERROR : OCP : Failure reading the C5 Log Page, ret = %d", ret);

	return ret;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Error Recovery Log Page(0xC1)

#define C1_ERROR_RECOVERY_LOG_BUF_LEN       0x200

static const __u8 error_recovery_guid[GUID_LEN] = {
	0x44, 0xd9, 0x31, 0x21,
	0xfe, 0x30, 0x34, 0xae,
	0xab, 0x4d, 0xfd, 0x3d,
	0xba, 0x83, 0x19, 0x5a
};

static int get_c1_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid);
static int ocp_error_recovery_log(int argc, char **argv, struct command *acmd, struct plugin *plugin);

static int get_c1_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid)
{
	struct ocp_error_recovery_log_page *log_data;
	nvme_print_flags_t fmt;
	int ret;
	__u8 *data;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	data = (__u8 *)libnvme_alloc(C1_ERROR_RECOVERY_LOG_BUF_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_get_log_simple(hdl, OCP_LID_EREC, C1_ERROR_RECOVERY_LOG_BUF_LEN, data, uuid);

	if (!ret) {
		log_data = (struct ocp_error_recovery_log_page *)data;

		if (memcmp(error_recovery_guid, log_data->log_page_guid,
			   GUID_LEN)) {
			ocp_show_guid_error("C1", error_recovery_guid,
					    log_data->log_page_guid);
			ret = -1;
			goto out;
		}
		ocp_c1_log(log_data, fmt);
	} else {
		nvme_show_error("ERROR : OCP : Unable to read C1 data from buffer");
	}

out:
	libnvme_free(data);
	return ret;
}

static int ocp_error_recovery_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve C1h Error Recovery Log data.";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	ret = get_c1_log_page(hdl, nvme_args.output_format,
			      !no_uuid_flag);
	if (ret)
		nvme_show_error("ERROR : OCP : Failure reading the C1h Log Page, ret = %d", ret);

	return ret;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Device Capabilities (Log Identifier C4h) Requirements

#define C4_DEV_CAP_REQ_LEN			0x1000
static const __u8 dev_cap_req_guid[GUID_LEN] = {
	0x97, 0x42, 0x05, 0x0d,
	0xd1, 0xe1, 0xc9, 0x98,
	0x5d, 0x49, 0x58, 0x4b,
	0x91, 0x3c, 0x05, 0xb7
};

static int get_c4_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid);
static int ocp_device_capabilities_log(int argc, char **argv, struct command *acmd, struct plugin *plugin);

/* Read the C4h log into @data, C4_DEV_CAP_REQ_LEN bytes, and check its GUID. */
static int ocp_read_c4_log(struct libnvme_transport_handle *hdl, __u8 *data,
			   bool uuid)
{
	struct ocp_device_capabilities_log_page *log_data =
		(struct ocp_device_capabilities_log_page *)data;
	int ret;

	ret = ocp_get_log_simple(hdl, OCP_LID_DCLP, C4_DEV_CAP_REQ_LEN, data,
				 uuid);
	if (ret) {
		nvme_show_error("ERROR : OCP : Unable to read C4 data from buffer");
		return ret;
	}

	if (memcmp(dev_cap_req_guid, log_data->log_page_guid, GUID_LEN)) {
		ocp_show_guid_error("C4", dev_cap_req_guid,
				    log_data->log_page_guid);
		return -1;
	}

	return 0;
}

static int get_c4_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid)
{
	nvme_print_flags_t fmt;
	int ret;
	__u8 *data;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	data = (__u8 *)libnvme_alloc(C4_DEV_CAP_REQ_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_read_c4_log(hdl, data, uuid);
	if (!ret)
		ocp_c4_log((struct ocp_device_capabilities_log_page *)data,
			   fmt);

	libnvme_free(data);
	return ret;
}

static int ocp_device_capabilities_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve C4h Device Capabilities Log data.";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	ret = get_c4_log_page(hdl, nvme_args.output_format,
			      !no_uuid_flag);
	if (ret)
		nvme_show_error("ERROR : OCP : Failure reading the C4h Log Page, ret = %d", ret);

	return ret;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Telemetry Profile/Management (Feature Identifier C8h) Set Feature

/*
 * Report the DCLP-15 Telemetry and Latency Monitoring Data Format Support
 * bits in @bits. A C4h log page before version 3 defines none.
 */
static int ocp_dclp15_support(struct libnvme_transport_handle *hdl, bool uuid,
			      __u16 *bits)
{
	struct ocp_device_capabilities_log_page *log_data;
	__u8 *data;
	int err;

	data = (__u8 *)libnvme_alloc(C4_DEV_CAP_REQ_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -ENOMEM;
	}

	err = ocp_read_c4_log(hdl, data, uuid);
	if (!err) {
		log_data = (struct ocp_device_capabilities_log_page *)data;
		*bits = le16_to_cpu(log_data->log_page_version) >= 3 ?
			le16_to_cpu(log_data->tel_lm_data_format_support) : 0;
	}

	libnvme_free(data);
	return err;
}

static int ocp_set_telemetry_profile(struct libnvme_transport_handle *hdl,
				     __u32 cdw11, bool uuid)
{
	__u64 result;
	int err;
	__u8 uidx = 0;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_set_features(hdl, 0xFFFFFFFF, OCP_FID_TEL_CFG, true, cdw11, 0, 0,
			uidx, 0, NULL, 0, &result);
	if (err)
		nvme_show_err(err, "Set Telemetry Profile");
	else
		nvme_show_verbose_result("Successfully Set Telemetry Profile (feature: 0xC8) to below values");

	return err;
}

static int ocp_set_telemetry_profile_feature(int argc, char **argv, struct command *acmd,
					     struct plugin *plugin)
{
	const char *desc = "Set Telemetry Profile/Management (Feature Identifier C8h) Feature.";
	const char *tps = "Telemetry Profile Select; the profile is unchanged if omitted";
	const char *hr = "Data Areas 3 and 4: 1 fully human readable, 0 partly if supported";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	bool no_uuid_flag = false;
	bool set_tps, set_hr;
	__u16 dclp15 = 0;
	__u32 cdw11;
	int err;

	struct config {
		__u8 tps;
		__u8 full_hr;
	};

	struct config cfg = {
		.tps = 0,
		.full_hr = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("telemetry-profile-select", 't', &cfg.tps, tps),
		OPT_BYTE("full-human-readable", 'F', &cfg.full_hr, hr),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	set_tps = argconfig_given(opts, &cfg.tps);
	set_hr = argconfig_given(opts, &cfg.full_hr);
	if (!set_tps && !set_hr) {
		nvme_show_error("Telemetry Profile Select or Full Human Readable is required");
		return -EINVAL;
	}
	if (cfg.full_hr > 1) {
		nvme_show_error("Full Human Readable must be 0 or 1");
		return -EINVAL;
	}

	if (set_tps)
		cdw11 = OCP_SET(cfg.tps, TEL_PROFILE_TPS);
	else
		cdw11 = OCP_SET(1, TEL_PROFILE_TPS_DISABLE);

	if (set_hr) {
		/*
		 * The device aborts TDFHRSFV without TVDFHRSPT (TEL-CFG-SF-19),
		 * and one older than OCP 2.8 would take TPS Disable as a
		 * request for profile 0.
		 */
		err = ocp_dclp15_support(hdl, !no_uuid_flag, &dclp15);
		if (err) {
			nvme_show_error("Could not read the C4h log page for Telemetry Data Format Support");
			return err;
		}
		if (!(dclp15 & C4_DCLP15_TVDFHRSPT)) {
			nvme_show_error("The device does not support Telemetry Vendor Data Full Human Readable");
			return -EINVAL;
		}
		cdw11 |= OCP_SET(1, TEL_PROFILE_TDFHRSFV) |
			 OCP_SET(cfg.full_hr, TEL_PROFILE_TDFHRSF);
	}

	err = ocp_set_telemetry_profile(hdl, cdw11, !no_uuid_flag);
	if (err)
		return err;

	if (set_tps)
		printf("Telemetry Profile Select: 0x%x\n", cfg.tps);
	else
		printf("Telemetry Profile Select: not changed\n");

	/* TEL-CFG-SF-18 */
	if (set_hr)
		printf("Telemetry Data Areas 3 and 4: %s\n",
		       cfg.full_hr ? "fully human readable" :
		       dclp15 & C4_DCLP15_TVDPHRSPT ? "partly human readable" :
		       "not human readable");

	return 0;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Telemetry Profile/Management (Feature Identifier C8h) Get Feature
static int ocp_get_telemetry_profile_feature(int argc, char **argv, struct command *acmd,
					      struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Issue Get Feature command (FID: 0xC8) Telemetry Profile/Management";
	const char *sel = "[0-3]: current/default/saved/supported/";
	const char *nsid = "Byte[04-07]: Namespace Identifier Valid/Invalid/Inactive";

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;

	nvme_print_flags_t fmt;
	__u64 result;
	int err;
	bool uuid;
	__u8 uuid_index = 0;

	struct config {
		__u8 sel;
		__u32 nsid;
	};

	struct config cfg = {
		.sel = 0,
		.nsid = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel",          's', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_UINT("namespace-id", 'n', &cfg.nsid, nsid,
			 nvme_nsid_values),
		OPT_FLAG("no-uuid",      'u', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	fmt = nvme_args.output_flags;
	uuid = !no_uuid_flag;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uuid_index);
		if (err || !uuid_index) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, cfg.nsid, OCP_FID_TEL_CFG, cfg.sel, 0,
			uuid_index, NULL, 0, &result);
	if (err) {
		nvme_show_error("Could not get feature: 0xC8");
		return err;
	}

	if (cfg.sel == NVME_GET_FEATURES_SEL_SUPPORTED) {
		if (!(fmt & JSON))
			printf("get-feature:0xC8 %s value: %#016"PRIx64"\n",
			       nvme_select_to_string(cfg.sel),
			       (uint64_t)result);
		nvme_show_select_result(0xC8, result);
	} else {
		ocp_show_telemetry_profile_feature(result, cfg.sel, fmt);
	}

	return 0;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// DSSD Power State (Feature Identifier C7h) Set Feature

static int
set_dssd_power_state(struct libnvme_transport_handle *hdl,
				const __u32 nsid,
				const __u8 fid, __u8 power_state, bool sv,
				bool uuid)
{
	__u64 result;
	int err;
	__u8 uidx = 0;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_set_features(hdl, nsid, fid, sv, power_state, 0, 0,
			uidx, 0, NULL, 0, &result);
	if (err) {
		nvme_show_err(err, "Define DSSD Power State");
	} else {
		nvme_show_verbose_result("Successfully set DSSD Power State (feature: 0xC7) to below values");
		printf("DSSD Power State: 0x%x\n", power_state);
		printf("Save bit Value: 0x%x\n", sv);
	}

	return err;
}

static int set_dssd_power_state_feature(int argc, char **argv, struct command *acmd,
										struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Define DSSD Power State (Feature Identifier C7h) Set Feature.";
	const char *power_state = "DSSD Power State to set in watts";
	const char *save = "Specifies that the controller shall save the attribute";
	const __u32 nsid = 0;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err;

	struct config {
		__u8 power_state;
		bool save;
	};

	struct config cfg = {
		.power_state = 0,
		.save = false,
	};

	OPT_ARGS(opts) = {
		/* CDW11 bits 6:0, bits 31:7 reserved (SDSSDPS-13, 14) */
		OPT_BYTE("power-state", 'p', &cfg.power_state, power_state,
			 .max = 0x7f),
		OPT_FLAG("save",        's', &cfg.save,        save),
		OPT_FLAG("no-uuid",     'n', &no_uuid_flag,    no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!argconfig_given(opts, &cfg.power_state)) {
		nvme_show_error("Power State is a required argument");
		return -EINVAL;
	}

	return set_dssd_power_state(hdl, nsid, OCP_FID_DSSDPS, cfg.power_state,
				    cfg.save, !no_uuid_flag);
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// DSSD Power State (Feature Identifier C7h) Get Feature

static int get_dssd_power_state(struct libnvme_transport_handle *hdl, const __u32 nsid,
				const __u8 fid, __u8 sel, bool uuid)
{
	__u64 result;
	int err;
	__u8 uuid_index = 0;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uuid_index);
		if (err || !uuid_index) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, nsid, fid, sel, 0, uuid_index, NULL, 0, &result);
	if (!err) {
		printf("get-feature:0xC7 %s value: %#016"PRIx64"\n",
			nvme_select_to_string(sel), (uint64_t)result);

		if (sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
	} else {
		nvme_show_error("Could not get feature: 0xC7 with sel: %d", sel);
	}

	return err;
}

static int get_dssd_power_state_feature(int argc, char **argv, struct command *acmd,
										struct plugin *plugin)
{
	bool all_flag = false;
	bool no_uuid_flag = false;
	const char *desc = "Define DSSD Power State (Feature Identifier C7h) Get Feature.";
	const char *all = "Print out all 3 values at once - Current, Default, and Saved";
	const char *sel = "[0-3]: current/default/saved/supported/";
	const __u32 nsid = 0;
	const __u8 fid = OCP_FID_DSSDPS;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int i, err;

	struct config {
		__u8 sel;
		bool all;
	};

	struct config cfg = {
		.sel = 0,
		.all = false,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel",     'S', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_FLAG("all",     'a', &all_flag,     all),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (all_flag) {
		for (i = 0; i < 3; i++) {
			err = get_dssd_power_state(hdl, nsid, fid, i,
							!no_uuid_flag);
			if (err)
				break;
		}
	} else if (argconfig_given(opts, &cfg.sel)) {
		err = get_dssd_power_state(hdl, nsid, fid, cfg.sel,
					       !no_uuid_flag);
	} else {
		nvme_show_error("Required to have --sel as an argument, or pass the --all flag.");
		err = -EINVAL;
	}

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// plp_health_check_interval

static int set_plp_health_check_interval(int argc, char **argv, struct command *acmd,
					 struct plugin *plugin)
{
	bool no_uuid_flag = false;

	const char *desc = "Issue Set Feature command (FID: 0xC6) PLP Health Check Interval";
	const char *plp_health_interval = "[31:16]:PLP Health Check Interval";
	const char *sv = "Specifies that the controller shall save the attribute";
	const __u32 nsid = 0;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err;
	__u64 result;
	__u8 uidx = 0;

	struct config {
		__u16 plp_health_interval;
		bool sv;
	};

	struct config cfg = {
		.plp_health_interval = 0,
		.sv = false,
	};

	OPT_ARGS(opts) = {
		OPT_SHRT("plp_health_interval", 'p', &cfg.plp_health_interval,
			 plp_health_interval),
		OPT_FLAG("save",                's', &cfg.sv,       sv),
		OPT_FLAG("no-uuid",             'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;


	if (!no_uuid_flag) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_set_features(hdl, nsid, OCP_FID_PLPI, cfg.sv,
			(__u32)cfg.plp_health_interval << 16, 0, 0, uidx, 0,
			NULL, 0, &result);
	if (err) {
		nvme_show_err(err, "Define PLP Health Check Interval");
	} else {
		nvme_show_verbose_result("Successfully set the PLP Health Check Interval");
		printf("PLP Health Check Interval: 0x%x\n", cfg.plp_health_interval);
		printf("Save bit Value: 0x%x\n", cfg.sv);
	}
	return err;
}

static int get_plp_health_check_interval(int argc, char **argv, struct command *acmd,
					 struct plugin *plugin)
{

	const char *desc = "Issue Get Feature command (FID: 0xC6) PLP Health Check Interval";
	const __u32 nsid = 0;
	const __u8 fid = 0xc6;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u64 result;
	int err;

	struct config {
		__u8 sel;
	};

	struct config cfg = {
		.sel = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel", 'S', &cfg.sel, sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	err = nvme_get_features(hdl, nsid, OCP_FID_PLPI, cfg.sel, 0, 0,
			NULL, 0, &result);
	if (!err) {
		printf("get-feature:0xC6 %s value: %#016"PRIx64"\n",
			nvme_select_to_string(cfg.sel), (uint64_t)result);

		if (cfg.sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
	} else {
		nvme_show_error("Could not get feature: 0xC6");
	}

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// dssd_async_event_config

static int set_dssd_async_event_config(int argc, char **argv, struct command *acmd,
				       struct plugin *plugin)
{

	const char *desc = "Issue Set Feature command (FID: 0xC9) DSSD Async Event Config";
	const char *epn = "[0]:Enable Panic Notices";
	const char *sv = "Specifies that the controller shall save the attribute";
	const __u32 nsid = 0;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err;
	__u64 result;
	__u8 uidx = 0;
	bool no_uuid_flag = false;

	struct config {
		bool epn;
		bool sv;
	};

	struct config cfg = {
		.epn = false,
		.sv = false,
	};

	OPT_ARGS(opts) = {
		OPT_FLAG("enable-panic-notices", 'e', &cfg.epn, epn),
		OPT_FLAG("save",                 's', &cfg.sv,  sv),
		OPT_FLAG("no-uuid",              'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!no_uuid_flag) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_set_features(hdl, nsid, OCP_FID_DAEC, cfg.sv, cfg.epn ? 1 : 0,
			0, 0, uidx, 0, NULL, 0, &result);
	if (err) {
		nvme_show_err(err, "Set DSSD Asynchronous Event Configuration");
	} else {
		nvme_show_verbose_result("Successfully set the DSSD Asynchronous Event Configuration");
		printf("Enable Panic Notices bit Value: 0x%x\n", cfg.epn);
		printf("Save bit Value: 0x%x\n", cfg.sv);
	}
	return err;
}

static int get_dssd_async_event_config(int argc, char **argv, struct command *acmd,
				       struct plugin *plugin)
{

	const char *desc = "Issue Get Feature command (FID: 0xC9) DSSD Async Event Config";
	const char *sel = "[0-3]: current/default/saved/supported";
	const __u32 nsid = 0;
	const __u8 fid = OCP_FID_DAEC;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u64 result;
	int err;

	struct config {
		__u8 sel;
	};

	struct config cfg = {
		.sel = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel", 'S', &cfg.sel, sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	err = nvme_get_features(hdl, nsid, fid, cfg.sel, 0, 0, NULL, 0, &result);
	if (!err) {
		printf("get-feature:0xC9 %s value: %#016"PRIx64"\n",
			nvme_select_to_string(cfg.sel), (uint64_t)result);

		if (cfg.sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
	} else {
		nvme_show_error("Could not get feature: 0xC9");
	}

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Telemetry String Log Format Log Page (LID : C9h)

/* Function declaration for Telemetry String Log Format (LID:C9h) */
static int ocp_telemetry_str_log_format(int argc, char **argv, struct command *acmd,
					struct plugin *plugin);

static int get_c9_log_page(struct libnvme_transport_handle *hdl,
		char *format,
		const char *output_file,
		bool uuid)
{
	int ret = 0;
	nvme_print_flags_t fmt;
	__cleanup_libnvme_free struct telemetry_str_log_format *log_data = NULL;
	__cleanup_libnvme_free __u8 *string_buffer = NULL;
	size_t log_page_sz = 0;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	ret = get_c9_log_page_data(hdl, 0, output_file != NULL, output_file,
				   &log_data, &string_buffer, &log_page_sz, uuid);

	if (!ret)
		ocp_c9_log(log_data, string_buffer, log_page_sz, fmt);
	else if (ret)
		nvme_show_error("ERROR : OCP : Unable to read C9 data from buffer");

	return ret;
}

static int ocp_telemetry_str_log_format(int argc, char **argv, struct command *acmd,
					struct plugin *plugin)
{
	bool no_uuid_flag = false;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;
	char file_path[PATH_MAX];
	const char *string_suffix = ".bin";
	const char *desc = "Retrieve telemetry string log format";
	const char *output_file = "Output file name with path;\n"
			"e.g. '-f ./path/name'\n'-f ./path1/path2/';\n"
			"If requested path does not exist, the directory will be newly created.";
	const char *ponly = "Print the log to stdout and save no file;\n"
			"incompatible with --output-file";
	bool print_only = false;

	struct config {
		char *output_file;
	};

	struct config cfg = {
		.output_file = NULL,
	};

	OPT_ARGS(opts) = {
		OPT_FILE("output-file", 'f', &cfg.output_file, output_file),
		OPT_FLAG("no-uuid",     'n', &no_uuid_flag,    no_uuid),
		OPT_FLAG("print-only",  0,   &print_only,      ponly),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	if (print_only) {
		if (cfg.output_file) {
			nvme_show_error(
				"--print-only and --output-file are mutually exclusive.");
			return -EINVAL;
		}
	} else if (cfg.output_file != NULL) {
		snprintf(file_path, sizeof(file_path), "%s-%s", cfg.output_file,
			 string_suffix);
	} else {
		snprintf(file_path, sizeof(file_path), "%s",
			 DEFAULT_STRING_BIN);
	}

	ret = get_c9_log_page(hdl, nvme_args.output_format,
			      print_only ? NULL : file_path, !no_uuid_flag);
	if (ret)
		nvme_show_error("ERROR : OCP : Failure reading the C9 Log Page, ret = %d", ret);

	return ret;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// TCG Configuration Log Page (LID : C7h)

/* C7 TCG Configuration Log Page */
#define C7_TCG_CONFIGURATION_LEN           512

static const __u8 tcg_configuration_guid[GUID_LEN] = {
	0x06, 0x40, 0x24, 0xBD,
	0x7E, 0xE0, 0xE6, 0x83,
	0xC0, 0x47, 0x54, 0xFA,
	0x9D, 0x2A, 0xE0, 0x54
};

/* Function declaration for TCG Configuration log page (LID:C7h) */
static int ocp_tcg_configuration_log(int argc, char **argv, struct command *acmd,
					    struct plugin *plugin);

static int get_c7_log_page(struct libnvme_transport_handle *hdl, char *format, bool uuid)
{
	nvme_print_flags_t fmt;
	int ret;
	__u8 *data;
	struct tcg_configuration_log *log_data;

	ret = validate_output_format(format, &fmt);
	if (ret < 0) {
		nvme_show_error("ERROR : OCP : invalid output format");
		return ret;
	}

	data = (__u8 *)libnvme_alloc(C7_TCG_CONFIGURATION_LEN);
	if (!data) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -1;
	}

	ret = ocp_get_log_simple(hdl, OCP_LID_TCGL, C7_TCG_CONFIGURATION_LEN, data, uuid);
	if (!ret) {
		log_data = (struct tcg_configuration_log *)data;

		if (memcmp(tcg_configuration_guid, log_data->log_page_guid,
			   GUID_LEN)) {
			ocp_show_guid_error("C7", tcg_configuration_guid,
					    log_data->log_page_guid);
			ret = -1;
			goto out;
		}
		ocp_c7_log(hdl, log_data, fmt);
	} else {
		nvme_show_error("ERROR : OCP : Unable to read C7 data from buffer");
	}

out:
	libnvme_free(data);
	return ret;
}

static int ocp_tcg_configuration_log(int argc, char **argv, struct command *acmd,
					    struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Retrieve TCG Configuration Log Page Data";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int ret = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	ret = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (ret)
		return ret;

	ret = get_c7_log_page(hdl, nvme_args.output_format,
			      !no_uuid_flag);
	if (ret)
		nvme_show_error("ERROR : OCP : Failure reading the C7 Log Page, ret = %d", ret);

	return ret;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Misc

static int clear_fw_update_history(int argc, char **argv,
				   struct command *command, struct plugin *plugin)
{
	return ocp_clear_fw_update_history(argc, argv, command, plugin);
}

static int smart_add_log(int argc, char **argv, struct command *acmd,
			 struct plugin *plugin)
{
	return ocp_smart_add_log(argc, argv, acmd, plugin);
}

static int clear_pcie_correctable_error_counters(int argc, char **argv, struct command *acmd,
						struct plugin *plugin)
{
	return ocp_clear_pcie_correctable_errors(argc, argv, acmd, plugin);
}

static int clear_pcie_uncorrectable_error_counters(int argc, char **argv,
						   struct command *acmd,
						   struct plugin *plugin)
{
	return ocp_clear_pcie_uncorrectable_errors(argc, argv, acmd, plugin);
}

static int get_clear_pcie_correctable_error_counters(int argc, char **argv, struct command *acmd,
						      struct plugin *plugin)
{
	return get_ocp_error_counters(argc, argv, acmd, plugin);
}

static int fw_activation_history_log(int argc, char **argv, struct command *acmd,
				     struct plugin *plugin)
{
	return ocp_fw_activation_history_log(argc, argv, acmd, plugin);
}

static int error_injection_get(struct libnvme_transport_handle *hdl, const __u8 sel, bool uuid, __u32 nsid)
{
	__cleanup_libnvme_free struct erri_entry *entry = NULL;
	struct erri_get_cq_entry cq_entry;
	const __u8 fid = OCP_FID_ERRI;
	__u64 result;
	__u8 uidx = 0;
	int err;
	int i;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	entry = libnvme_alloc(ERRI_DATA_LEN);
	if (!entry) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -ENOMEM;
	}

	err = nvme_get_features(hdl, nsid, fid, sel, 0, uidx, entry,
			ERRI_DATA_LEN, &result);
	if (!err) {
		cq_entry.nume = result;
		nvme_show_result("Number of Error Injections (feature: %#0*x): %#0*x (%s: %d)",
				 fid ? 4 : 2, fid, cq_entry.nume ? 10 : 8, cq_entry.nume,
				 nvme_select_to_string(sel), cq_entry.nume);
		if (sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
		for (i = 0; i < cq_entry.nume; i++) {
			__u8 flags = entry[i].flags;
			__u16 type = le16_to_cpu(entry[i].type);

			printf("Entry: %d, Flags: %x (%s%s), Type: %x (%s), NRTDP: %d\n", i,
			       flags,
			       OCP_GET(flags, ERRI_ENTRY_ENABLE) ?
					"Enabled" : "Disabled",
			       OCP_GET(flags, ERRI_ENTRY_SINGLE) ?
					", Single instance" : "",
			       type, erri_type_to_string(type),
			       le16_to_cpu(entry[i].nrtdp));
		}
	} else {
		nvme_show_error("Could not get feature: %#0*x. %d", fid ? 4 : 2, fid);
	}

	return err;
}

static int get_error_injection(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	bool no_uuid_flag = false;
	bool all_ns_flag = false;
	const char *desc = "Get Error Injection Feature";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err;
	struct config {
		__u8 sel;
	};
	__u32 nsid;
	struct config cfg = { 0 };


	OPT_ARGS(opts) = {
		OPT_BYTE("sel",     's', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_FLAG("all-ns",  'a', &all_ns_flag,  all_ns),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	/*
	 * Different spec versions ask for different nsid values
	 * OCP v1.0 - NSID: Shall be set to zero
	 * OCP v2.0r21 - NSID: Shall be set to FFFFFFFFh.
	 * OCP v2.5 - NSID: The host should either clear this to zero or set this to FFFFFFFFh
	 */
	nsid = all_ns_flag ? NVME_NSID_ALL : 0;

	return error_injection_get(hdl, cfg.sel, !no_uuid_flag, nsid);
}

static int error_injection_set(struct libnvme_transport_handle *hdl, struct erri_config *cfg, bool uuid, __u32 nsid)
{
	__cleanup_libnvme_free struct erri_entry *entry = NULL;
	__cleanup_fd int ffd = -1;
	__u32 data_len;
	__u8 uidx = 0;
	int err;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	data_len = cfg->number * sizeof(struct erri_entry);
	entry = libnvme_alloc(ERRI_DATA_LEN);
	if (!entry) {
		nvme_show_error("ERROR : OCP : libnvme_alloc : %s", libnvme_strerror(errno));
		return -ENOMEM;
	}

	if (cfg->file && strlen(cfg->file)) {
		ffd = open(cfg->file, O_RDONLY);
		if (ffd < 0) {
			nvme_show_error("Failed to open file %s: %s", cfg->file, libnvme_strerror(errno));
			return -EINVAL;
		}
		err = read(ffd, entry, data_len);
		if (err < 0) {
			nvme_show_error("failed to read data buffer from input file: %s",
					libnvme_strerror(errno));
			return -errno;
		}
	} else {
		entry->flags = OCP_SET(1, ERRI_ENTRY_ENABLE) |
			       OCP_SET(1, ERRI_ENTRY_SINGLE);
		entry->type = cpu_to_le16(cfg->type);
		entry->nrtdp = cpu_to_le16(cfg->nrtdp);
	}

	err = nvme_set_features(hdl, nsid, OCP_FID_ERRI, false, cfg->number,
			 0, 0, uidx, 0, entry, ERRI_DATA_LEN, NULL);
	if (err) {
		if (err < 0)
			nvme_show_error("set-error-injection: %s",
					libnvme_strerror(-err));
		else if (err > 0)
			nvme_show_status(err);
		return err;
	}

	nvme_show_verbose_result("set-error-injection, data: %s, number: %d, uuid: %d, type: %d, nrtdp: %d",
	       cfg->file, cfg->number, uidx, cfg->type, cfg->nrtdp);
	if (entry)
		d((unsigned char *)entry, data_len, 16, 1);

	return 0;
}

static int set_error_injection(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	bool no_uuid_flag = false;
	bool all_ns_flag = false;
	const char *desc = "Inject error conditions";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u32 nsid;
	int err;

	struct erri_config cfg = {
		.number = 1,
	};

	OPT_ARGS(opts) = {
		OPT_FILE("data",    'd', &cfg.file,     data),
		OPT_BYTE("number",  'n', &cfg.number,   number,
			 .max = ERRI_ENTRIES_MAX),
		OPT_FLAG("no-uuid", 'N', &no_uuid_flag, no_uuid),
		OPT_FLAG("all-ns",  'a', &all_ns_flag,  all_ns),
		OPT_SHRT("type",    't', &cfg.type,     type),
		OPT_SHRT("nrtdp",   'r', &cfg.nrtdp,    nrtdp),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	/*
	 * Different spec versions ask for different nsid values
	 * OCP v1.0 - NSID: Shall be set to zero
	 * OCP v2.0r21 - NSID: Shall be set to FFFFFFFFh.
	 * OCP v2.5 - NSID: The host should either clear this to zero or set this to FFFFFFFFh
	 */
	nsid = all_ns_flag ? NVME_NSID_ALL : 0;

	return error_injection_set(hdl, &cfg, !no_uuid_flag, nsid);
}

static int enable_ieee1667_silo_get(struct libnvme_transport_handle *hdl, const __u8 sel, bool uuid)
{
	struct ieee1667_get_cq_entry cq_entry = { 0 };
	const __u8 fid = OCP_FID_1667;
	__u64 result;
	__u8 uidx = 0;
	int err;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, NVME_NSID_NONE, fid, sel, 0, uidx,
		NULL, 0, &result);
	if (!err) {
		cq_entry.enabled = result;
		if (sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(fid, result);
		else
			nvme_show_result("IEEE1667 Sifo Enabled (feature: 0x%02x): 0x%0x (%s: %s)",
					 fid, cq_entry.enabled, nvme_select_to_string(sel),
					 cq_entry.enabled ? "enabled" : "disabled");
	} else {
		nvme_show_error("Could not get feature: 0x%02x.", fid);
	}

	return err;
}

static int get_enable_ieee1667_silo(int argc, char **argv, struct command *acmd,
				    struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Get Enable IEEE1667 Silo Feature";
	int err;
	struct config {
		__u8 sel;
	};
	struct config cfg = { 0 };

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;

	OPT_ARGS(opts) = {
		OPT_BYTE("sel",     's', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	return enable_ieee1667_silo_get(hdl, cfg.sel, !no_uuid_flag);
}

static int enable_ieee1667_silo_set(struct libnvme_transport_handle *hdl,
				    bool enable, bool save, bool uuid)
{
	struct ieee1667_get_cq_entry cq_entry;
	const __u8 fid = OCP_FID_1667;
	__u64 result;
	__u32 cdw11;
	__u8 uidx = 0;
	int err;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uidx);
		if (err || !uidx) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	cdw11 = OCP_SET(enable, ENABLE_IEEE1667_SILO);
	err = nvme_set_features(hdl, NVME_NSID_NONE, fid, save,
		cdw11, 0, 0, uidx, 0, NULL, 0, &result);
	memcpy(&cq_entry, &result, sizeof(cq_entry));
	if (err) {
		nvme_show_err(err, enable_ieee1667_silo);
	} else {
		nvme_show_result("Successfully set enable (feature: 0x%02x): %d (%s: %s).", fid,
				 enable, save ? "Save" : "Not save",
				 enable ? "Enabled" : "Disabled");
	}

	return err;
}

static int set_enable_ieee1667_silo(int argc, char **argv, struct command *acmd,
				    struct plugin *plugin)
{
	const char *enable = "enable the silo, disable it if not given";
	bool enable_flag = false;
	bool save_flag = false;
	bool no_uuid_flag = false;
	int err;

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;

	OPT_ARGS(opts) = {
		OPT_FLAG("enable",  'e', &enable_flag,  enable),
		OPT_FLAG("save",    's', &save_flag,    save),
		OPT_FLAG("no-uuid", 'n', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, enable_ieee1667_silo, opts);
	if (err)
		return err;

	return enable_ieee1667_silo_set(hdl, enable_flag, save_flag,
					!no_uuid_flag);
}

static int hwcomp_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	return ocp_hwcomp_log(argc, argv, acmd, plugin);
}

static int ocp_get_persistent_event_log(int argc, char **argv,
		struct command *command, struct plugin *plugin)
{
	const char *desc = "Retrieve Persistent Event log info for the given " \
		"device in either decoded format(default), json or binary.";
	const char *action = "action the controller shall take during " \
		"processing this persistent log page command: 0 read log " \
		"data, 1 establish context and read log data, 2 release " \
		"context, 3 establish context unless established and read " \
		"512 bytes of header (default; requires ECRH support).";
	const char *log_len = "number of bytes to retrieve";

	__cleanup_libnvme_free struct nvme_persistent_event_log *pevent = NULL;
	struct nvme_persistent_event_log *pevent_collected = NULL;
	__cleanup_huge struct libnvme_mem_huge mh = { 0, };
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;

	nvme_print_flags_t flags;
	void *pevent_log_info;
	__u64 tll, len, xfer_len;
	int err;

	struct config {
		__u8	action;
		__u32	log_len;
		bool	raw_binary;
	};

	struct config cfg = {
		.action		= NVME_PEVENT_LOG_EST_CTX_AND_READ_HDR,
		.log_len	= 0,
		.raw_binary	= false,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("action",     'a', &cfg.action,     action,
			 .max = NVME_PEVENT_LOG_EST_CTX_AND_READ_HDR),
		OPT_UINT("log-len",    'l', &cfg.log_len,    log_len,
			 .old_name = "log_len"),
		OPT_FLAG("raw-binary", 'b', &cfg.raw_binary, raw_use),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	flags = nvme_args.output_flags;

	if (cfg.raw_binary)
		flags = BINARY;

	pevent = libnvme_alloc(sizeof(*pevent));
	if (!pevent)
		return -ENOMEM;

	err = nvme_get_log_persistent_event(hdl, cfg.action,
					    pevent, sizeof(*pevent));
	if (err < 0) {
		nvme_show_error("persistent event log: %s", libnvme_strerror(err));
		return err;
	} else if (err) {
		nvme_show_status(err);
		return err;
	}

	if (cfg.action == NVME_PEVENT_LOG_RELEASE_CTX) {
		printf("Releasing Persistent Event Log Context\n");
		return 0;
	}

	/* ECRH returns only the header, regardless of requested length. */
	if (cfg.action == NVME_PEVENT_LOG_EST_CTX_AND_READ_HDR) {
		ocp_show_persistent_event_log(pevent, cfg.action,
			sizeof(*pevent), libnvme_transport_handle_get_name(hdl),
			flags);
		return 0;
	}

	if (!cfg.log_len && cfg.action == NVME_PEVENT_LOG_EST_CTX_AND_READ) {
		printf("Establishing Persistent Event Log Context\n");
		return 0;
	}

	tll = le64_to_cpu(pevent->tll);
	if (tll < sizeof(*pevent)) {
		nvme_show_error("persistent event log of %"PRIu64
				" bytes is shorter than its header",
				(uint64_t)tll);
		return -EINVAL;
	}

	/* Data past the end of the log is undefined */
	len = cfg.log_len && cfg.log_len < tll ? cfg.log_len : tll;

	/*
	 * Get Log Page transfer lengths are on dword boundaries.
	 * Round up the nearest whole dword.
	 */
	if (len > (UINT32_MAX & ~3U)) {
		nvme_show_error("persistent event log of %"PRIu64
				" bytes is too large", (uint64_t)len);
		return -EINVAL;
	}
	xfer_len = (len + 3) & ~3ULL;

	pevent_log_info = libnvme_alloc_huge(xfer_len, &mh);
	if (!pevent_log_info) {
		nvme_show_error("failed to allocate huge memory");
		return -ENOMEM;
	}

	/*
	 * Read the log in the context with 00b: once 01b established it,
	 * another 01b fails with Command Sequence Error until it is released.
	 */
	err = nvme_get_log_persistent_event(hdl, NVME_PEVENT_LOG_READ,
					    pevent_log_info, xfer_len);
	if (!err) {
		err = nvme_get_log_persistent_event(hdl, NVME_PEVENT_LOG_READ,
							pevent,
							sizeof(*pevent));
		if (err < 0) {
			nvme_show_error("persistent event log: %s", libnvme_strerror(err));
			return err;
		} else if (err) {
			nvme_show_status(err);
			return err;
		}
		pevent_collected = pevent_log_info;
		/* A read shorter than the header has no Generation Number */
		if (len >= sizeof(*pevent) &&
		    pevent_collected->gen_number != pevent->gen_number) {
			nvme_show_error("Collected Persistent Event Log may be invalid,\n"
			       "Re-read the log is required");
			return -EINVAL;
		}

		ocp_show_persistent_event_log(pevent_log_info, cfg.action,
			len, libnvme_transport_handle_get_name(hdl), flags);
	} else if (err > 0) {
		nvme_show_status(err);
	} else {
		nvme_show_error("persistent event log: %s", libnvme_strerror(err));
	}

	return err;
}

///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
///////////////////////////////////////////////////////////////////////////////
/// Idle Wake Up Time Configuration (Feature Identifier CAh) Get Feature
static int ocp_get_idle_wakeup_time_config_feature(int argc, char **argv,
						    struct command *acmd,
						    struct plugin *plugin)
{
	bool no_uuid_flag = false;
	const char *desc = "Issue Get Feature command (FID: 0xCA) IWUT";
	const char *sel = "[0-3]: current/default/saved/supported/";
	const char *nsid = "Byte[04-07]: NSID Valid/Invalid/Inactive";

	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;


	__u64 result;
	int err;
	bool uuid;
	__u8 uuid_index = 0;

	struct config {
		__u8 sel;
		__u32 nsid;
	};

	struct config cfg = {
		.sel = 0,
		.nsid = 0,
	};

	OPT_ARGS(opts) = {
		OPT_BYTE("sel",          's', &cfg.sel,      sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_UINT("namespace-id", 'n', &cfg.nsid, nsid,
			 nvme_nsid_values),
		OPT_FLAG("no-uuid",      'u', &no_uuid_flag, no_uuid),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	uuid = !no_uuid_flag;

	if (uuid) {
		/* OCP 2.0 requires UUID index support */
		err = ocp_get_uuid_index(hdl, &uuid_index);
		if (err || !uuid_index) {
			nvme_show_error("ERROR: No OCP UUID index found");
			return err ? err : -ENOENT;
		}
	}

	err = nvme_get_features(hdl, cfg.nsid, OCP_FID_IWTC, cfg.sel, 0,
			uuid_index, NULL, 0, &result);
	if (!err) {
		if (result == 0) {
			printf("get-feature:CAh,SEL=%s,IWUT Disabled: %#016"PRIx64"\n",
			nvme_select_to_string(cfg.sel), (uint64_t)result);
		} else {
			printf("get-feature:CAh SEL=%s,IWUT is: %#016"PRIx64"\n",
			nvme_select_to_string(cfg.sel), (uint64_t)result);
		}
		if (cfg.sel == NVME_GET_FEATURES_SEL_SUPPORTED)
			nvme_show_select_result(0xCA, result);
	} else {
		nvme_show_error("Could not get feature: 0xCA");
	}

	return err;
}

static struct command smart_add_log_cmd = {
	.name = "smart-add-log",
	.help = "Retrieve Extended SMART Information",
	.fn = smart_add_log,
};

static struct command ocp_latency_monitor_log_cmd = {
	.name = "latency-monitor-log",
	.help = "Retrieve Latency Monitor Log Page",
	.fn = ocp_latency_monitor_log,
};

static struct command ocp_set_latency_monitor_feature_cmd = {
	.name = "set-latency-monitor-feature",
	.help = "Set Latency Monitor Feature",
	.fn = ocp_set_latency_monitor_feature,
};

static struct command ocp_telemetry_log_cmd = {
	.name = "internal-log",
	.help = "Retrieve and Save Internal Device Telemetry Log",
	.fn = ocp_telemetry_log,
};

static struct command clear_fw_update_history_cmd = {
	.name = "clear-fw-activate-history",
	.help = "Clear Firmware Update History",
	.fn = clear_fw_update_history,
};

static struct command eol_plp_failure_mode_cmd = {
	.name = "eol-plp-failure-mode",
	.help = "Define EOL or PLP Circuitry Failure Mode",
	.fn = eol_plp_failure_mode,
};

static struct command clear_pcie_correctable_error_counters_cmd = {
	.name = "clear-pcie-correctable-errors",
	.help = "Clear PCIe Correctable Error Counters",
	.fn = clear_pcie_correctable_error_counters,
};

static struct command clear_pcie_uncorrectable_error_counters_cmd = {
	.name = "clear-pcie-uncorrectable-errors",
	.help = "Clear PCIe Uncorrectable Error Counters",
	.fn = clear_pcie_uncorrectable_error_counters,
};

static struct command fw_activation_history_log_cmd = {
	.name = "fw-activate-history",
	.help = "Retrieve Firmware Activation History Log Page",
	.fn = fw_activation_history_log,
};

static struct command ocp_unsupported_requirements_log_cmd = {
	.name = "unsupported-reqs-log",
	.help = "Retrieve Unsupported Requirements Log Page",
	.fn = ocp_unsupported_requirements_log,
};

static struct command ocp_error_recovery_log_cmd = {
	.name = "error-recovery-log",
	.help = "Retrieve Error Recovery Log Page",
	.fn = ocp_error_recovery_log,
};

static struct command ocp_device_capabilities_log_cmd = {
	.name = "device-capability-log",
	.help = "Retrieve Device Capabilities Log Page",
	.fn = ocp_device_capabilities_log,
};

static struct command set_dssd_power_state_feature_cmd = {
	.name = "set-dssd-power-state-feature",
	.help = "Set DSSD Power State Feature",
	.fn = set_dssd_power_state_feature,
};

static struct command get_dssd_power_state_feature_cmd = {
	.name = "get-dssd-power-state-feature",
	.help = "Get DSSD Power State Feature",
	.fn = get_dssd_power_state_feature,
};

static struct command set_plp_health_check_interval_cmd = {
	.name = "set-plp-health-check-interval",
	.help = "Set PLP Health Check Interval",
	.fn = set_plp_health_check_interval,
};

static struct command get_plp_health_check_interval_cmd = {
	.name = "get-plp-health-check-interval",
	.help = "Get PLP Health Check Interval",
	.fn = get_plp_health_check_interval,
};

static struct command ocp_telemetry_str_log_format_cmd = {
	.name = "telemetry-string-log",
	.help = "Retrieve Telemetry String Log Page",
	.fn = ocp_telemetry_str_log_format,
};

static struct command ocp_set_telemetry_profile_feature_cmd = {
	.name = "set-telemetry-profile",
	.help = "Set Telemetry Profile/Management Feature",
	.fn = ocp_set_telemetry_profile_feature,
};

static struct command set_dssd_async_event_config_cmd = {
	.name = "set-dssd-async-event-config",
	.help = "Set DSSD Asynchronous Event Configuration",
	.fn = set_dssd_async_event_config,
};

static struct command get_dssd_async_event_config_cmd = {
	.name = "get-dssd-async-event-config",
	.help = "Get DSSD Asynchronous Event Configuration",
	.fn = get_dssd_async_event_config,
};

static struct command ocp_tcg_configuration_log_cmd = {
	.name = "tcg-configuration-log",
	.help = "Retrieve TCG Configuration Log Page",
	.fn = ocp_tcg_configuration_log,
};

static struct command get_error_injection_cmd = {
	.name = "get-error-injection",
	.help = "Get Error Injection Feature",
	.fn = get_error_injection,
};

static struct command set_error_injection_cmd = {
	.name = "set-error-injection",
	.help = "Set Error Injection Feature",
	.fn = set_error_injection,
};

static struct command get_enable_ieee1667_silo_cmd = {
	.name = "get-enable-ieee1667-silo",
	.help = "Get Enable IEEE1667 Silo Feature",
	.fn = get_enable_ieee1667_silo,
};

static struct command set_enable_ieee1667_silo_cmd = {
	.name = "set-enable-ieee1667-silo",
	.help = "Set Enable IEEE1667 Silo Feature",
	.fn = set_enable_ieee1667_silo,
};

static struct command hwcomp_log_cmd = {
	.name = "hardware-component-log",
	.help = "Retrieve Hardware Component Log Page",
	.fn = hwcomp_log,
};

static struct command ocp_get_latency_monitor_feature_cmd = {
	.name = "get-latency-monitor",
	.help = "Get Latency Monitor Feature",
	.fn = ocp_get_latency_monitor_feature,
};

static struct command get_clear_pcie_correctable_error_counters_cmd = {
	.name = "get-clear-pcie-correctable-errors",
	.help = "Get Clear PCIe Correctable Error Counters Feature",
	.fn = get_clear_pcie_correctable_error_counters,
};

static struct command ocp_get_telemetry_profile_feature_cmd = {
	.name = "get-telemetry-profile",
	.help = "Get Telemetry Profile/Management Feature",
	.fn = ocp_get_telemetry_profile_feature,
	.output_formats = NORMAL | JSON,
};

static struct command ocp_get_persistent_event_log_cmd = {
	.name = "persistent-event-log",
	.help = "Retrieve Persistent Event Log with OCP Events",
	.fn = ocp_get_persistent_event_log,
};

static struct command ocp_get_idle_wakeup_time_config_feature_cmd = {
	.name = "get-idle-wakeup-time",
	.help = "Get Idle Wake Up Time Configuration",
	.fn = ocp_get_idle_wakeup_time_config_feature,
};

static struct command *commands[] = {
	&smart_add_log_cmd,
	&ocp_latency_monitor_log_cmd,
	&ocp_set_latency_monitor_feature_cmd,
	&ocp_telemetry_log_cmd,
	&clear_fw_update_history_cmd,
	&eol_plp_failure_mode_cmd,
	&clear_pcie_correctable_error_counters_cmd,
	&clear_pcie_uncorrectable_error_counters_cmd,
	&fw_activation_history_log_cmd,
	&ocp_unsupported_requirements_log_cmd,
	&ocp_error_recovery_log_cmd,
	&ocp_device_capabilities_log_cmd,
	&set_dssd_power_state_feature_cmd,
	&get_dssd_power_state_feature_cmd,
	&set_plp_health_check_interval_cmd,
	&get_plp_health_check_interval_cmd,
	&ocp_telemetry_str_log_format_cmd,
	&ocp_set_telemetry_profile_feature_cmd,
	&set_dssd_async_event_config_cmd,
	&get_dssd_async_event_config_cmd,
	&ocp_tcg_configuration_log_cmd,
	&get_error_injection_cmd,
	&set_error_injection_cmd,
	&get_enable_ieee1667_silo_cmd,
	&set_enable_ieee1667_silo_cmd,
	&hwcomp_log_cmd,
	&ocp_get_latency_monitor_feature_cmd,
	&get_clear_pcie_correctable_error_counters_cmd,
	&ocp_get_telemetry_profile_feature_cmd,
	&ocp_get_persistent_event_log_cmd,
	&ocp_get_idle_wakeup_time_config_feature_cmd,
	NULL,
};

static struct plugin plugin = {
	.name = NVME_PLUGIN_NAME,
	.desc = "OCP cloud SSD extensions",
	.version = OCP_PLUGIN_VERSION,
	.core = true,
};

NVME_PLUGIN_INIT(register_plugin)
{
	plugin_add_group(&plugin, NULL, commands);
	register_extension(&plugin);
}
