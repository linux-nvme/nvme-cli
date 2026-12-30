// SPDX-License-Identifier: GPL-2.0-or-later
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <libnvme.h>

#include <ccan/endian/endian.h>
#include <shared/compiler-attributes-util.h>

#include "cleanup.h"
#include "global-ctx.h"
#include "nvme-cmds.h"
#include "nvme-print.h"
#include "plugin.h"
#include "plugins/cmds-feat/feat-print.h"
#include "plugins/cmds-id/id.h"

enum {
	PROGRAM_FAIL_CNT,
	ERASE_FAIL_CNT,
	WEARLEVELING_COUNT,
	E2E_ERR_CNT,
	CRC_ERR_CNT,
	TIME_WORKLOAD_MEDIA_WEAR,
	TIME_WORKLOAD_HOST_READS,
	TIME_WORKLOAD_TIMER,
	THERMAL_THROTTLE,
	RETRY_BUFFER_OVERFLOW,
	PLL_LOCK_LOSS,
	NAND_WRITE,
	HOST_WRITE,
	SRAM_ERROR_CNT,
	ADD_SMART_ITEMS,
};

#pragma pack(push, 1)
struct nvme_shannon_smart_log_item {
	__u8			rsv1[3];
	__u8			norm;
	__u8			rsv2;
	union {
		__u8		item_val[6];
		struct wear_level {
			__le16	min;
			__le16	max;
			__le16	avg;
		} wear_level;
		struct thermal_throttle {
			__u8	st;
			__le32	count;
		} thermal_throttle;
	};
	__u8			_resv;
};
#pragma pack(pop)

struct nvme_shannon_smart_log {
	struct nvme_shannon_smart_log_item items[ADD_SMART_ITEMS];
	__u8  vend_spec_resv;
};

static void show_shannon_smart_log(struct nvme_shannon_smart_log *smart,
				   unsigned int nsid, const char *devname)
{
	printf("Additional Smart Log for NVME device:%s namespace-id:%x\n",
	       devname, nsid);
	printf("key                               normalized value\n");
	printf("program_fail_count              : %3d%%       %"PRIu64"\n",
	       smart->items[PROGRAM_FAIL_CNT].norm,
	       int48_to_long(smart->items[PROGRAM_FAIL_CNT].item_val));
	printf("erase_fail_count                : %3d%%       %"PRIu64"\n",
	       smart->items[ERASE_FAIL_CNT].norm,
	       int48_to_long(smart->items[ERASE_FAIL_CNT].item_val));
	printf("wear_leveling                   : %3d%%       min: %u, max: %u, avg: %u\n",
	       smart->items[WEARLEVELING_COUNT].norm,
	       le16_to_cpu(smart->items[WEARLEVELING_COUNT].wear_level.min),
	       le16_to_cpu(smart->items[WEARLEVELING_COUNT].wear_level.max),
	       le16_to_cpu(smart->items[WEARLEVELING_COUNT].wear_level.avg));
	printf("end_to_end_error_detection_count: %3d%%       %"PRIu64"\n",
	       smart->items[E2E_ERR_CNT].norm,
	       int48_to_long(smart->items[E2E_ERR_CNT].item_val));
	printf("crc_error_count                 : %3d%%       %"PRIu64"\n",
	       smart->items[CRC_ERR_CNT].norm,
	       int48_to_long(smart->items[CRC_ERR_CNT].item_val));
	printf("timed_workload_media_wear       : %3d%%       %.3f%%\n",
	       smart->items[TIME_WORKLOAD_MEDIA_WEAR].norm,
	       ((float)int48_to_long(smart->items[TIME_WORKLOAD_MEDIA_WEAR].item_val)) / 1024);
	printf("timed_workload_host_reads       : %3d%%       %"PRIu64"%%\n",
	       smart->items[TIME_WORKLOAD_HOST_READS].norm,
	       int48_to_long(smart->items[TIME_WORKLOAD_HOST_READS].item_val));
	printf("timed_workload_timer            : %3d%%       %"PRIu64" min\n",
	       smart->items[TIME_WORKLOAD_TIMER].norm,
	       int48_to_long(smart->items[TIME_WORKLOAD_TIMER].item_val));
	printf("thermal_throttle_status         : %3d%%       CurTTSta: %u%%, TTCnt: %u\n",
	       smart->items[THERMAL_THROTTLE].norm,
	       smart->items[THERMAL_THROTTLE].thermal_throttle.st,
	       le32_to_cpu(smart->items[THERMAL_THROTTLE].thermal_throttle.count));
	printf("retry_buffer_overflow_count     : %3d%%       %"PRIu64"\n",
	       smart->items[RETRY_BUFFER_OVERFLOW].norm,
	       int48_to_long(smart->items[RETRY_BUFFER_OVERFLOW].item_val));
	printf("pll_lock_loss_count             : %3d%%       %"PRIu64"\n",
	       smart->items[PLL_LOCK_LOSS].norm,
	       int48_to_long(smart->items[PLL_LOCK_LOSS].item_val));
	printf("nand_bytes_written              : %3d%%       sectors: %"PRIu64"\n",
	       smart->items[NAND_WRITE].norm,
	       int48_to_long(smart->items[NAND_WRITE].item_val));
	printf("host_bytes_written              : %3d%%       sectors: %"PRIu64"\n",
	       smart->items[HOST_WRITE].norm,
	       int48_to_long(smart->items[HOST_WRITE].item_val));
	printf("sram_error_count        : %3d%%       %"PRIu64"\n",
	       smart->items[SRAM_ERROR_CNT].norm,
	       int48_to_long(smart->items[SRAM_ERROR_CNT].item_val));
}

static int get_additional_smart_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	struct nvme_shannon_smart_log smart_log;
	char *desc =
	    "Get Shannon vendor specific additional smart log (optionally, for the specified namespace), and show it.";
	const char *namespace = "(optional) desired namespace";
	const char *raw = "dump output in binary format";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct libnvme_passthru_cmd cmd;
	struct config {
		__u32 namespace_id;
		bool  raw_binary;
	};
	int err;

	struct config cfg = {
		.namespace_id = NVME_NSID_ALL,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace,
			 nvme_nsid_values),
		OPT_FLAG("raw-binary",   'b', &cfg.raw_binary,   raw),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;
	nvme_init_get_log(&cmd, cfg.namespace_id, 0xca, NVME_CSI_NVM,
			  &smart_log, sizeof(smart_log));
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (!err) {
		if (!cfg.raw_binary)
			show_shannon_smart_log(
				&smart_log, cfg.namespace_id,
				libnvme_transport_handle_get_name(hdl));
		else
			d_raw((unsigned char *)&smart_log, sizeof(smart_log));
	} else if (err > 0) {
		nvme_show_status(err);
	}

	return err;
}

static int get_additional_feature(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	const char *desc = "Read operating parameters of the\n"
		"specified controller. Operating parameters are grouped\n"
		"and identified by Feature Identifiers; each Feature\n"
		"Identifier contains one or more attributes that may affect\n"
		"behavior of the feature. Each Feature has three possible\n"
		"settings: default, saveable, and current. If a Feature is\n"
		"saveable, it may be modified by set-feature. Default values\n"
		"are vendor-specific and not changeable. Use set-feature to\n"
		"change saveable Features.\n\n"
		"Available additional feature id:\n"
		"0x02:  Shannon power management\n";
	const char *raw = "show infos in binary format";
	const char *namespace_id = "identifier of desired namespace";
	const char *feature_id = "hexadecimal feature name";
	const char *sel = "[0-3]: curr./default/saved/supp.";
	const char *data_len = "buffer len (if) data is returned";
	const char *cdw11 = "dword 11 for interrupt vector config";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__cleanup_libnvme_free void *buf = NULL;
	__u64 result;
	int err;

	struct config {
		__u32 namespace_id;
		enum nvme_features_id feature_id;
		__u8  sel;
		__u32 cdw11;
		__u32 data_len;
		bool  raw_binary;
	};

	struct config cfg = {
		.namespace_id = 1,
		.feature_id   = 0,
		.sel		  = 0,
		.cdw11		  = 0,
		.data_len	  = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace_id,
			 nvme_nsid_values),
		OPT_UINT("feature-id",   'f', &cfg.feature_id,   feature_id),
		OPT_BYTE("sel",          's', &cfg.sel,          sel,
			 nvme_sel_values, .max = NVME_SEL_MAX),
		OPT_UINT("data-len",     'l', &cfg.data_len,     data_len),
		OPT_FLAG("raw-binary",   'b', &cfg.raw_binary,   raw),
		OPT_UINT("cdw11",        'c', &cfg.cdw11,        cdw11),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (cfg.sel > 7) {
		nvme_show_error("invalid 'select' param:%d", cfg.sel);
		return -EINVAL;
	}
	if (!cfg.feature_id) {
		nvme_show_error("feature-id required param");
		return -EINVAL;
	}
	if (cfg.data_len) {
		buf = libnvme_alloc(cfg.data_len);
		if (!buf)
			return -ENOMEM;
	}

	err = nvme_get_features(hdl, cfg.namespace_id, cfg.feature_id, cfg.sel,
			cfg.cdw11, 0, buf, cfg.data_len, &result);
	if (err) {
		nvme_show_err(err, "get-additional-feature");
		return err;
	}

	nvme_show_feature(cfg.feature_id, cfg.sel, result, buf, cfg.data_len,
			  cfg.raw_binary ? BINARY : NORMAL);

	return err;
}

static int set_additional_feature(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	const char *desc = "Modify the saveable or changeable\n"
		"current operating parameters of the controller. Operating\n"
		"parameters are grouped and identified by Feature\n"
		"Identifiers. Feature settings can be applied to the entire\n"
		"controller and all associated namespaces, or to only a few\n"
		"namespace(s) associated with the controller. Default values\n"
		"for each Feature are vendor-specific and may not be modified.\n"
		"Use get-feature to determine which Features are supported by\n"
		"the controller and are saveable/changeable.\n\n"
		"Available additional feature id:\n"
		"0x02:  Shannon power management\n";
	const char *namespace_id = "desired namespace";
	const char *feature_id = "hex feature name (required)";
	const char *data_len = "buffer length if data required";
	const char *data = "optional file for feature data (default stdin)";
	const char *value = "new value of feature (required)";
	const char *save = "specifies that the controller shall save the attribute";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__cleanup_libnvme_free void *buf = NULL;
	int ffd = STDIN_FILENO;
	__u64 result;
	int err;

	struct config {
		char *file;
		__u32 namespace_id;
		__u32 feature_id;
		__u32 value;
		__u32 data_len;
		bool  save;
	};

	struct config cfg = {
		.file	      = "",
		.namespace_id = 0,
		.feature_id   = 0,
		.value	      = 0,
		.data_len     = 0,
		.save	      = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace_id,
			 nvme_nsid_values),
		OPT_UINT("feature-id",   'f', &cfg.feature_id,   feature_id),
		OPT_UINT("value",        'V', &cfg.value,        value),
		OPT_UINT("data-len",     'l', &cfg.data_len,     data_len),
		OPT_FILE("data",         'd', &cfg.file,         data),
		OPT_FLAG("save",         's', &cfg.save,         save),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!cfg.feature_id) {
		nvme_show_error("feature-id required param");
		return -EINVAL;
	}

	if (cfg.data_len) {
		buf = libnvme_alloc(cfg.data_len);
		if (!buf) {
			nvme_show_error("can not allocate feature payload");
			return -ENOMEM;
		}
		memset(buf, 0, cfg.data_len);
	}

	if (buf) {
		if (strlen(cfg.file)) {
			ffd = open(cfg.file, O_RDONLY);
			if (ffd < 0) {
				nvme_show_error("no firmware file provided");
				return -EINVAL;
			}
		}
		err = read(ffd, (void *)buf, cfg.data_len);
		if (ffd != STDIN_FILENO)
			close(ffd);
		if (err < 0) {
			nvme_show_error("failed to read data buffer from input file");
			return -EINVAL;
		}
	}

	err = nvme_set_features(hdl, cfg.namespace_id, cfg.feature_id, cfg.save,
			cfg.value, 0, 0, 0, 0, buf, cfg.data_len, &result);
	if (err) {
		nvme_show_err(err, "set-feature");
		return err;
	}

	if (buf)
		d(buf, cfg.data_len, 16, 1);

	return err;
}

static int shannon_id_ctrl(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	return __id_ctrl(argc, argv, acmd, plugin, NULL);
}

static struct command get_additional_smart_log_cmd = {
	.name = "smart-log-add",
	.help = "Retrieve Shannon SMART Log, show it",
	.fn = get_additional_smart_log,
};

static struct command set_additional_feature_cmd = {
	.name = "set-additioal-feature",
	.help = "Set additional Shannon feature",
	.fn = set_additional_feature,
};

static struct command get_additional_feature_cmd = {
	.name = "get-additional-feature",
	.help = "Get additional Shannon feature",
	.fn = get_additional_feature,
};

static struct command shannon_id_ctrl_cmd = {
	.name = "id-ctrl",
	.help = "Retrieve Shannon ctrl id, show it",
	.fn = shannon_id_ctrl,
};

static struct command *commands[] = {
	&get_additional_smart_log_cmd,
	&set_additional_feature_cmd,
	&get_additional_feature_cmd,
	&shannon_id_ctrl_cmd,
	NULL,
};

static struct plugin plugin = {
	.name = NVME_PLUGIN_NAME,
	.desc = "Shannon vendor specific extensions",
	.version = NVME_VERSION,
};

NVME_PLUGIN_INIT(register_plugin)
{
	plugin_add_group(&plugin, NULL, commands);
	register_extension(&plugin);
}
