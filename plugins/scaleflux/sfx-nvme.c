// SPDX-License-Identifier: GPL-2.0-or-later
#include <asm/byteorder.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include <libnvme.h>

#include <ccan/array_size/array_size.h>
#include <ccan/endian/endian.h>
#include <shared/compiler-attributes-util.h>
#include <shared/int-util.h>
#include <shared/io-util.h>
#include <shared/progress-util.h>
#include <shared/string-util.h>
#include <shared/temp-util.h>
#include <shared/time-util.h>
#include <shared/uint128-util.h>

#include "global-ctx.h"
#include "nvme-cmds.h"
#include "nvme-print.h"
#include "plugin.h"
#include "sfx-types.h"
#include "src/cleanup.h"

#define SFX_PAGE_SHIFT						12
#define SECTOR_SHIFT						9

//See IDEMA LBA1-03
#define IDEMA_CAP(exp_GB)			(((__u64)exp_GB - 50ULL) * 1953504ULL + 97696368ULL)
#define IDEMA_CAP2GB(exp_sector)	(((__u64)exp_sector - 97696368ULL) / 1953504ULL + 50ULL)
#define IDEMA_CAP2GB_LDS(exp_sector)	(((__u64)exp_sector - 12212046ULL) / 244188ULL + 50ULL)

#define VANDA_MAJOR_IDX		0
#define VANDA_MINOR_IDX		0

#define MYRTLE_MAJOR_IDX        4
#define MYRTLE_MINOR_IDX        1

/* the vendor logs are little endian, convert them in place */
static void sfx_le16_buf_to_cpu(void *buf, size_t count)
{
	unsigned char *p = buf;
	__le16 le;
	__u16 v;

	for (; count; count--, p += sizeof(v)) {
		memcpy(&le, p, sizeof(le));
		v = le16_to_cpu(le);
		memcpy(p, &v, sizeof(v));
	}
}

static void sfx_le32_buf_to_cpu(void *buf, size_t count)
{
	unsigned char *p = buf;
	__le32 le;
	__u32 v;

	for (; count; count--, p += sizeof(v)) {
		memcpy(&le, p, sizeof(le));
		v = le32_to_cpu(le);
		memcpy(p, &v, sizeof(v));
	}
}

static void sfx_le64_buf_to_cpu(void *buf, size_t count)
{
	unsigned char *p = buf;
	__le64 le;
	__u64 v;

	for (; count; count--, p += sizeof(v)) {
		memcpy(&le, p, sizeof(le));
		v = le64_to_cpu(le);
		memcpy(p, &v, sizeof(v));
	}
}

static void sfx_freespace_to_cpu(struct sfx_freespace_ctx *ctx)
{
	sfx_le64_buf_to_cpu(ctx, sizeof(*ctx) / sizeof(__u64));
}

static void sfx_ext_health_to_cpu(struct extended_health_info_myrtle *h)
{
	unsigned char *p = (unsigned char *)h;

	sfx_le32_buf_to_cpu(p, offsetof(struct extended_health_info_myrtle, opn) / 4);
	p += offsetof(struct extended_health_info_myrtle, total_physical_capability);
	sfx_le64_buf_to_cpu(p, 2);
	p += 2 * sizeof(__u64);
	sfx_le32_buf_to_cpu(p, 5);
	p += 5 * sizeof(__u32);
	sfx_le64_buf_to_cpu(p, 1);
	p += sizeof(__u64);
	sfx_le32_buf_to_cpu(p, 1);
	p += sizeof(__u32);
	sfx_le64_buf_to_cpu(p, 1);
	p += sizeof(__u64);
	sfx_le32_buf_to_cpu(p, 2);
	p += 2 * sizeof(__u32);
	sfx_le64_buf_to_cpu(p, 1);
}



int nvme_query_cap(struct libnvme_transport_handle *hdl, __u32 nsid, __u32 data_len, void *data)
{
	struct libnvme_passthru_cmd cmd = {
		.opcode		= nvme_admin_query_cap_info,
		.nsid		= nsid,
		.addr		= (__u64)(uintptr_t) data,
		.data_len	= data_len,
	};

	return libnvme_exec_admin_passthru(hdl, &cmd);
}

int nvme_change_cap(struct libnvme_transport_handle *hdl, __u32 nsid, __u64 capacity)
{
	struct libnvme_passthru_cmd cmd = {
		.opcode	= nvme_admin_change_cap,
		.nsid	= nsid,
		.cdw10	= (capacity & 0xffffffff),
		.cdw11	= (capacity >> 32),
	};

	return libnvme_exec_admin_passthru(hdl, &cmd);
}

int nvme_sfx_set_features(struct libnvme_transport_handle *hdl, __u32 nsid, __u32 fid, __u32 value)
{
	struct libnvme_passthru_cmd cmd = {
		.opcode	= nvme_admin_sfx_set_features,
		.nsid	= nsid,
		.cdw10	= fid,
		.cdw11	= value,
	};

	return libnvme_exec_admin_passthru(hdl, &cmd);
}

int nvme_sfx_get_features(struct libnvme_transport_handle *hdl, __u32 nsid, __u32 fid, __u32 *result)
{
	int err = 0;
		struct libnvme_passthru_cmd cmd = {
		.opcode	= nvme_admin_sfx_get_features,
		.nsid	= nsid,
		.cdw10	= fid,
	};

	err = libnvme_exec_admin_passthru(hdl, &cmd);
	if (!err && result)
		*result = cmd.result;

	return err;
}

#ifdef CONFIG_JSONC
static void show_sfx_smart_log_jsn(struct nvme_additional_smart_log *smart,
		unsigned int nsid, const char *devname)
{
	struct json_object *root, *entry_stats, *dev_stats, *multi;

	root = json_create_object();
	json_object_add_value_string(root, "ScaleFlux Smart log", devname);

	dev_stats = json_create_object();

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->program_fail_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->program_fail_cnt.raw));
	json_object_add_value_object(dev_stats, "program_fail_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->erase_fail_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->erase_fail_cnt.raw));
	json_object_add_value_object(dev_stats, "erase_fail_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->wear_leveling_cnt.norm);
	multi = json_create_object();
	json_object_add_value_int(multi, "min", le16_to_cpu(smart->wear_leveling_cnt.wear_level.min));
	json_object_add_value_int(multi, "max", le16_to_cpu(smart->wear_leveling_cnt.wear_level.max));
	json_object_add_value_int(multi, "avg", le16_to_cpu(smart->wear_leveling_cnt.wear_level.avg));
	json_object_add_value_object(entry_stats, "raw", multi);
	json_object_add_value_object(dev_stats, "wear_leveling", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->e2e_err_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->e2e_err_cnt.raw));
	json_object_add_value_object(dev_stats, "end_to_end_error_detection_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->crc_err_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->crc_err_cnt.raw));
	json_object_add_value_object(dev_stats, "crc_error_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->timed_workload_media_wear.norm);
	json_object_add_value_float(entry_stats, "raw", ((float)int48_to_long(smart->timed_workload_media_wear.raw)) / 1024);
	json_object_add_value_object(dev_stats, "timed_workload_media_wear", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->timed_workload_host_reads.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->timed_workload_host_reads.raw));
	json_object_add_value_object(dev_stats, "timed_workload_host_reads", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->timed_workload_timer.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->timed_workload_timer.raw));
	json_object_add_value_object(dev_stats, "timed_workload_timer", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->thermal_throttle_status.norm);
	multi = json_create_object();
	json_object_add_value_int(multi, "pct", smart->thermal_throttle_status.thermal_throttle.pct);
	json_object_add_value_int(multi, "cnt", le32_to_cpu((__le32)smart->thermal_throttle_status.thermal_throttle.count));
	json_object_add_value_object(entry_stats, "raw", multi);
	json_object_add_value_object(dev_stats, "thermal_throttle_status", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->retry_buffer_overflow_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->retry_buffer_overflow_cnt.raw));
	json_object_add_value_object(dev_stats, "retry_buffer_overflow_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->pll_lock_loss_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->pll_lock_loss_cnt.raw));
	json_object_add_value_object(dev_stats, "pll_lock_loss_count", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->nand_bytes_written.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->nand_bytes_written.raw));
	json_object_add_value_object(dev_stats, "nand_bytes_written", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->host_bytes_written.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->host_bytes_written.raw));
	json_object_add_value_object(dev_stats, "host_bytes_written", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->raid_recover_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->raid_recover_cnt.raw));
	json_object_add_value_object(dev_stats, "raid_recover_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->prog_timeout_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->prog_timeout_cnt.raw));
	json_object_add_value_object(dev_stats, "prog_timeout_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->erase_timeout_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->erase_timeout_cnt.raw));
	json_object_add_value_object(dev_stats, "erase_timeout_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->read_timeout_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->read_timeout_cnt.raw));
	json_object_add_value_object(dev_stats, "read_timeout_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->read_ecc_cnt.norm);
	json_object_add_value_int(entry_stats, "raw",	  int48_to_long(smart->read_ecc_cnt.raw));
	json_object_add_value_object(dev_stats, "read_ecc_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->non_media_crc_err_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->non_media_crc_err_cnt.raw));
	json_object_add_value_object(dev_stats, "non_media_crc_err_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->compression_path_err_cnt.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->compression_path_err_cnt.raw));
	json_object_add_value_object(dev_stats, "compression_path_err_cnt", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->out_of_space_flag.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->out_of_space_flag.raw));
	json_object_add_value_object(dev_stats, "out_of_space_flag", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->physical_usage_ratio.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->physical_usage_ratio.raw));
	json_object_add_value_object(dev_stats, "physical_usage_ratio", entry_stats);

	entry_stats = json_create_object();
	json_object_add_value_int(entry_stats, "normalized", smart->grown_bb.norm);
	json_object_add_value_int(entry_stats, "raw", int48_to_long(smart->grown_bb.raw));
	json_object_add_value_object(dev_stats, "grown_bb", entry_stats);

	json_object_add_value_object(root, "Device stats", dev_stats);

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}
#else /* CONFIG_JSONC */
#define show_sfx_smart_log_jsn(smart, nsid, devname)
#endif /* CONFIG_JSONC */

static void show_sfx_smart_log(struct nvme_additional_smart_log *smart,
		unsigned int nsid, const char *devname)
{
	printf("Additional Smart Log for ScaleFlux device:%s namespace-id:%x\n",
			devname, nsid);
	printf("key                               normalized raw\n");
	printf("program_fail_count              : %3d%%       %"PRIu64"\n",
			smart->program_fail_cnt.norm,
			int48_to_long(smart->program_fail_cnt.raw));
	printf("erase_fail_count                : %3d%%       %"PRIu64"\n",
			smart->erase_fail_cnt.norm,
			int48_to_long(smart->erase_fail_cnt.raw));
	printf("wear_leveling                   : %3d%%       min: %u, max: %u, avg: %u\n",
			smart->wear_leveling_cnt.norm,
			le16_to_cpu(smart->wear_leveling_cnt.wear_level.min),
			le16_to_cpu(smart->wear_leveling_cnt.wear_level.max),
			le16_to_cpu(smart->wear_leveling_cnt.wear_level.avg));
	printf("end_to_end_error_detection_count: %3d%%       %"PRIu64"\n",
			smart->e2e_err_cnt.norm,
			int48_to_long(smart->e2e_err_cnt.raw));
	printf("crc_error_count                 : %3d%%       %"PRIu64"\n",
			smart->crc_err_cnt.norm,
			int48_to_long(smart->crc_err_cnt.raw));
	printf("timed_workload_media_wear       : %3d%%       %.3f%%\n",
			smart->timed_workload_media_wear.norm,
			((float)int48_to_long(smart->timed_workload_media_wear.raw)) / 1024);
	printf("timed_workload_host_reads       : %3d%%       %"PRIu64"%%\n",
			smart->timed_workload_host_reads.norm,
			int48_to_long(smart->timed_workload_host_reads.raw));
	printf("timed_workload_timer            : %3d%%       %"PRIu64" min\n",
			smart->timed_workload_timer.norm,
			int48_to_long(smart->timed_workload_timer.raw));
	printf("thermal_throttle_status         : %3d%%       %u%%, cnt: %u\n",
			smart->thermal_throttle_status.norm,
			smart->thermal_throttle_status.thermal_throttle.pct,
			le32_to_cpu((__le32)smart->thermal_throttle_status.thermal_throttle.count));
	printf("retry_buffer_overflow_count     : %3d%%       %"PRIu64"\n",
			smart->retry_buffer_overflow_cnt.norm,
			int48_to_long(smart->retry_buffer_overflow_cnt.raw));
	printf("pll_lock_loss_count             : %3d%%       %"PRIu64"\n",
			smart->pll_lock_loss_cnt.norm,
			int48_to_long(smart->pll_lock_loss_cnt.raw));
	printf("nand_bytes_written              : %3d%%       sectors: %"PRIu64"\n",
			smart->nand_bytes_written.norm,
			int48_to_long(smart->nand_bytes_written.raw));
	printf("host_bytes_written              : %3d%%       sectors: %"PRIu64"\n",
			smart->host_bytes_written.norm,
			int48_to_long(smart->host_bytes_written.raw));
	printf("raid_recover_cnt                : %3d%%       %"PRIu64"\n",
			smart->raid_recover_cnt.norm,
			int48_to_long(smart->raid_recover_cnt.raw));
	printf("read_ecc_cnt                    : %3d%%       %"PRIu64"\n",
			smart->read_ecc_cnt.norm,
			int48_to_long(smart->read_ecc_cnt.raw));
	printf("prog_timeout_cnt                : %3d%%       %"PRIu64"\n",
			smart->prog_timeout_cnt.norm,
			int48_to_long(smart->prog_timeout_cnt.raw));
	printf("erase_timeout_cnt               : %3d%%       %"PRIu64"\n",
			smart->erase_timeout_cnt.norm,
			int48_to_long(smart->erase_timeout_cnt.raw));
	printf("read_timeout_cnt                : %3d%%       %"PRIu64"\n",
			smart->read_timeout_cnt.norm,
			int48_to_long(smart->read_timeout_cnt.raw));
	printf("non_media_crc_err_cnt           : %3d%%       %" PRIu64 "\n",
	       smart->non_media_crc_err_cnt.norm,
	       int48_to_long(smart->non_media_crc_err_cnt.raw));
	printf("compression_path_err_cnt        : %3d%%       %" PRIu64 "\n",
	       smart->compression_path_err_cnt.norm,
	       int48_to_long(smart->compression_path_err_cnt.raw));
	printf("out_of_space_flag               : %3d%%       %" PRIu64 "\n",
	       smart->out_of_space_flag.norm,
	       int48_to_long(smart->out_of_space_flag.raw));
	printf("phy_capacity_used_ratio         : %3d%%       %" PRIu64 "\n",
	       smart->physical_usage_ratio.norm,
	       int48_to_long(smart->physical_usage_ratio.raw));
	printf("grown_bb_count                  : %3d%%       %" PRIu64 "\n",
	       smart->grown_bb.norm, int48_to_long(smart->grown_bb.raw));


}

static int get_additional_smart_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	struct nvme_additional_smart_log smart_log;
	char *desc =
	    "Get ScaleFlux vendor specific additional smart log (optionally, for the specified namespace), and show it.";
	const char *namespace = "(optional) desired namespace";
	const char *raw = "dump output in binary format";
#ifdef CONFIG_JSONC
	const char *json = "Dump output in json format";
#endif /* CONFIG_JSONC */
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct libnvme_passthru_cmd cmd;
	nvme_print_flags_t flags;
	struct config {
		__u32 namespace_id;
		bool  raw_binary;
		bool  json;
	};
	int err;

	struct config cfg = {
		.namespace_id = NVME_NSID_ALL,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace,
			 nvme_nsid_values),
		OPT_FLAG("raw-binary",   'b', &cfg.raw_binary,   raw),
		OPT_FLAG_JSON("json",    'j', &cfg.json,         json),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	flags = nvme_args.output_flags;

	nvme_init_get_log(&cmd, cfg.namespace_id, 0xca, NVME_CSI_NVM,
			  (void *)&smart_log, sizeof(smart_log));
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (!err) {
		if (flags & JSON || cfg.json)
			show_sfx_smart_log_jsn(&smart_log, cfg.namespace_id,
					       libnvme_transport_handle_get_name(hdl));
		else if (!cfg.raw_binary)
			show_sfx_smart_log(&smart_log, cfg.namespace_id,
					   libnvme_transport_handle_get_name(hdl));
		else
			d_raw((unsigned char *)&smart_log, sizeof(smart_log));
	} else if (err > 0) {
		nvme_show_status(err);
	}
	return err;
}

static void show_lat_stats_vanda(struct sfx_lat_stats_vanda *stats, int write)
{
	int i;

	printf("ScaleFlux IO %s Command Latency Statistics\n", write ? "Write" : "Read");
	printf("-------------------------------------\n");
	printf("Major Revision : %u\n", stats->maj);
	printf("Minor Revision : %u\n", stats->min);

	printf("\nGroup 1: Range is 0-1ms, step is 32us\n");
	for (i = 0; i < 32; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_1[i]);

	printf("\nGroup 2: Range is 1-32ms, step is 1ms\n");
	for (i = 0; i < 31; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_2[i]);

	printf("\nGroup 3: Range is 32ms-1s, step is 32ms:\n");
	for (i = 0; i < 31; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_3[i]);

	printf("\nGroup 4: Range is 1s-2s:\n");
	printf("Bucket %2d: %u\n", 0, stats->bucket_4[0]);

	printf("\nGroup 5: Range is 2s-4s:\n");
	printf("Bucket %2d: %u\n", 0, stats->bucket_5[0]);

	printf("\nGroup 6: Range is 4s+:\n");
	printf("Bucket %2d: %u\n", 0, stats->bucket_6[0]);
}

static void show_lat_stats_myrtle(struct sfx_lat_stats_myrtle *stats, int write)
{
	int i;

	printf("ScaleFlux IO %s Command Latency Statistics\n", write ? "Write" : "Read");
	printf("-------------------------------------\n");
	printf("Major Revision : %u\n", stats->maj);
	printf("Minor Revision : %u\n", stats->min);

	printf("\nGroup 1: Range is 0us~63us, step 1us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_1[i]);

	printf("\nGroup 2: Range is 63us~127us, step 1us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_2[i]);

	printf("\nGroup 3: Range is 127us~255us, step 2us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_3[i]);

	printf("\nGroup 4: Range is 255us~510us, step 4us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_4[i]);

	printf("\nGroup 5: Range is 510us~1.02ms step\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_5[i]);

	printf("\nGroup 6: Range is 1.02ms~2.04ms step 16us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_6[i]);

	printf("\nGroup 7: Range is 2.04ms~4.08ms step 32us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_7[i]);

	printf("\nGroup 8: Range is 4.08ms~8.16ms step 64us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_8[i]);

	printf("\nGroup 9: Range is 8.16ms~16.32ms step 128us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_9[i]);

	printf("\nGroup 10: Range is 16.32ms~32.64ms step 256us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_10[i]);

	printf("\nGroup 11: Range is 32.64ms~65.28ms step 512us\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_11[i]);

	printf("\nGroup 12: Range is 65.28ms~130.56ms step 1.024ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_12[i]);

	printf("\nGroup 13: Range is 130.56ms~261.12ms step 2.048ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_13[i]);

	printf("\nGroup 14: Range is 261.12ms~522.24ms step 4.096ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_14[i]);

	printf("\nGroup 15: Range is 522.24ms~1.04s step 8.192ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_15[i]);

	printf("\nGroup 16: Range is 1.04s~2.09s step 16.384ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_16[i]);

	printf("\nGroup 17: Range is 2.09s~4.18s step 32.768ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_17[i]);

	printf("\nGroup 18: Range is 4.18s~8.36s step 65.536ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_18[i]);

	printf("\nGroup 19: Range is 8.36s~ step 131.072ms\n");
	for (i = 0; i < 64; i++)
		printf("Bucket %2d: %u\n", i, stats->bucket_19[i]);

	printf("\nAverage latency statistics %" PRIu64 "\n",
	       (uint64_t)stats->average);
}


static int get_lat_stats_log(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	struct sfx_lat_stats stats;
	char *desc = "Get ScaleFlux Latency Statistics log and show it.";
	const char *raw = "dump output in binary format";
	const char *write = "Get write statistics (read default)";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct config {
		bool raw_binary;
		bool write;
	};
	__u16 maj, min;
	int err;

	struct config cfg = {
	};

	OPT_ARGS(opts) = {
		OPT_FLAG("write",      'w', &cfg.write,      write),
		OPT_FLAG("raw-binary", 'b', &cfg.raw_binary, raw),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	err = nvme_get_log_simple(hdl, cfg.write ? 0xc3 : 0xc1,
				  (void *)&stats, sizeof(stats));
	if (!err) {
		maj = le16_to_cpu((__le16)stats.ver.maj);
		min = le16_to_cpu((__le16)stats.ver.min);
		if (!cfg.raw_binary) {
			sfx_le16_buf_to_cpu(&stats, 2);
			if (maj == MYRTLE_MAJOR_IDX && min == MYRTLE_MINOR_IDX) {
				sfx_le32_buf_to_cpu(&stats.myrtle.bucket_1,
					(offsetof(struct sfx_lat_stats_myrtle, average) -
					 offsetof(struct sfx_lat_stats_myrtle, bucket_1)) / 4);
				sfx_le64_buf_to_cpu((unsigned char *)&stats.myrtle +
					offsetof(struct sfx_lat_stats_myrtle, average), 1);
			} else {
				sfx_le32_buf_to_cpu(&stats.vanda.bucket_1,
					(sizeof(stats.vanda) -
					 offsetof(struct sfx_lat_stats_vanda, bucket_1)) / 4);
			}
		}
		if ((maj == VANDA_MAJOR_IDX) && (min == VANDA_MINOR_IDX)) {
			if (!cfg.raw_binary)
				show_lat_stats_vanda(&stats.vanda, cfg.write);
			else
				d_raw((unsigned char *)&stats.vanda, sizeof(struct sfx_lat_stats_vanda));
		} else if ((maj == MYRTLE_MAJOR_IDX) && (min == MYRTLE_MINOR_IDX)) {
			if (!cfg.raw_binary)
				show_lat_stats_myrtle(&stats.myrtle, cfg.write);
			else
				d_raw((unsigned char *)&stats.myrtle, sizeof(struct sfx_lat_stats_myrtle));
		} else {
			nvme_show_error("ScaleFlux IO %s Command Latency Statistics Invalid Version Maj %d Min %d",
				    cfg.write ? "Write" : "Read", maj, min);
			err = -EINVAL;
		}
	} else if (err > 0) {
		nvme_show_status(err);
	}
	return err;
}

int sfx_nvme_get_log(struct libnvme_transport_handle *hdl, __u32 nsid, __u8 log_id, __u32 data_len, void *data)
{
	struct libnvme_passthru_cmd cmd = {
		.opcode		   = nvme_admin_get_log_page,
		.nsid		 = nsid,
		.addr		 = (__u64)(uintptr_t) data,
		.data_len	 = data_len,
	};
	__u32 numd = (data_len >> 2) - 1;
	__u16 numdu = numd >> 16, numdl = numd & 0xffff;

	cmd.cdw10 = log_id | NVME_SET(numdl, LOG_CDW10_NUMDL);
	cmd.cdw11 = numdu;

	return libnvme_exec_admin_passthru(hdl, &cmd);
}

/**
 * @brief	get bb table through admin_passthru
 *
 * @param fd
 * @param buf
 * @param size
 *
 * @return -1 fail ; 0 success
 */
static int get_bb_table(struct libnvme_transport_handle *hdl, __u32 nsid, unsigned char *buf, __u64 size)
{
	if (!buf || size != 256*4096*sizeof(unsigned char)) {
		nvme_show_error("Invalid Param");
		return -EINVAL;
	}

	return sfx_nvme_get_log(hdl, nsid, SFX_LOG_BBT, size, (void *)buf);
}

/**
 * @brief display bb table
 *
 * @param bd_table		buffer that contain bb table dumped from driver
 * @param table_size	buffer size (BYTES), should at least has 8 bytes for mf_bb_count and grown_bb_count
 */
static void bd_table_show(unsigned char *bd_table, __u64 table_size)
{
	__u32 mf_bb_count = 0;
	__u32 grown_bb_count = 0;
	__u32 total_bb_count = 0;
	__u32 remap_mfbb_count = 0;
	__u32 remap_gbb_count = 0;
	/* the elements follow the five counts, so are not 8 byte aligned */
	unsigned char *bb_elem;
	unsigned char *elem_end;
	__u64 elem;
	__u64 i;

	/* the buffer must at least hold the five counts */
	if (!bd_table || table_size < 5 * sizeof(__u32))
		return;

	sfx_le32_buf_to_cpu(bd_table, 5);
	memcpy(&mf_bb_count, bd_table, sizeof(__u32));
	memcpy(&grown_bb_count, bd_table + sizeof(__u32), sizeof(__u32));
	memcpy(&total_bb_count, bd_table + 2 * sizeof(__u32), sizeof(__u32));
	memcpy(&remap_mfbb_count, bd_table + 3 * sizeof(__u32), sizeof(__u32));
	memcpy(&remap_gbb_count, bd_table + 4 * sizeof(__u32), sizeof(__u32));
	bb_elem = bd_table + 5 * sizeof(__u32);
	elem_end = bd_table + table_size - (table_size - 5 * sizeof(__u32)) %
		   sizeof(elem);

	printf("Bad Block Table\n");
	printf("MF_BB_COUNT:           %u\n", mf_bb_count);
	printf("GROWN_BB_COUNT:        %u\n", grown_bb_count);
	printf("TOTAL_BB_COUNT:        %u\n", total_bb_count);
	printf("REMAP_MFBB_COUNT:      %u\n", remap_mfbb_count);
	printf("REMAP_GBB_COUNT:       %u\n", remap_gbb_count);

	printf("REMAP_MFBB_TABLE [");
	i = 0;
	while (bb_elem < elem_end && i < remap_mfbb_count) {
		memcpy(&elem, bb_elem, sizeof(elem));
		bb_elem += sizeof(elem);
		printf(" 0x%"PRIx64"", (uint64_t)le64_to_cpu((__le64)elem));
		i++;
	}
	printf(" ]\n");

	printf("REMAP_GBB_TABLE [");
	i = 0;
	while (bb_elem < elem_end && i < remap_gbb_count) {
		memcpy(&elem, bb_elem, sizeof(elem));
		bb_elem += sizeof(elem);
		printf(" 0x%"PRIx64"", (uint64_t)le64_to_cpu((__le64)elem));
		i++;
	}
	printf(" ]\n");
}

/**
 * @brief	"hooks of sfx get-bad-block"
 *
 * @param argc
 * @param argv
 * @param cmd
 * @param plugin
 *
 * @return
 */
static int sfx_get_bad_block(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	const __u64 buf_size = 256*4096*sizeof(unsigned char);
	unsigned char *data_buf;
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err = 0;

	char *desc = "Get bad block table of sfx block device.";

	OPT_ARGS(opts) = {
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	data_buf = malloc(buf_size);
	if (!data_buf) {
		nvme_show_error("malloc fail, errno %d", errno);
		return -1;
	}

	err = get_bb_table(hdl, NVME_NSID_ALL, data_buf, buf_size);
	if (err) {
		nvme_show_err(err, "get-bad-block");
	} else {
		bd_table_show(data_buf, buf_size);
		nvme_show_verbose_result("ScaleFlux get bad block table: success");
	}

	free(data_buf);
	return err;
}

static void show_cap_info(struct sfx_freespace_ctx *ctx)
{

	printf("logic            capacity:%5lluGB(0x%"PRIx64")\n",
			IDEMA_CAP2GB(ctx->user_space), (uint64_t)ctx->user_space);
	printf("provisioned      capacity:%5lluGB(0x%"PRIx64")\n",
			IDEMA_CAP2GB(ctx->phy_space), (uint64_t)ctx->phy_space);
	printf("free provisioned capacity:%5lluGB(0x%"PRIx64")\n",
			IDEMA_CAP2GB(ctx->free_space), (uint64_t)ctx->free_space);
	printf("used provisioned capacity:%5lluGB(0x%"PRIx64")\n",
			IDEMA_CAP2GB(ctx->phy_space) - IDEMA_CAP2GB(ctx->free_space),
			(uint64_t)(ctx->phy_space - ctx->free_space));
	printf("map_unit                 :0x%"PRIx64"K\n", (uint64_t)(ctx->map_unit * 4));
}

static int query_cap_info(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	struct sfx_freespace_ctx sfctx = { 0 };
	char *desc = "query current capacity info";
	const char *raw = "dump output in binary format";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct config {
		bool  raw_binary;
	};
	struct config cfg = {
		.raw_binary = false,
	};
	int err = 0;

	OPT_ARGS(opts) = {
		OPT_FLAG("raw-binary", 'b', &cfg.raw_binary, raw),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	err = nvme_query_cap(hdl, NVME_NSID_ALL, sizeof(sfctx), &sfctx);
	if (err)
		nvme_show_err(err, "sfx-query-cap");

	if (!err) {
		if (!cfg.raw_binary) {
			sfx_freespace_to_cpu(&sfctx);
			show_cap_info(&sfctx);
		} else
			d_raw((unsigned char *)&sfctx, sizeof(sfctx));
	}
	return err;
}

static int change_sanity_check(struct libnvme_transport_handle *hdl, __u64 trg_in_4k, int *shrink)
{
	struct sfx_freespace_ctx freespace_ctx = { 0 };
	struct sysinfo s_info;
	__u64 mem_need = 0;
	__u64 cur_in_4k = 0;
	__u64 provisioned_cap_4k = 0;
	int extend = 0;
	int err;

	err = nvme_query_cap(hdl, NVME_NSID_ALL, sizeof(freespace_ctx),
			     &freespace_ctx);
	if (err)
		return err;
	sfx_freespace_to_cpu(&freespace_ctx);

	/*
	 * capacity illegal check
	 */
	provisioned_cap_4k = freespace_ctx.phy_space >>
			    (SFX_PAGE_SHIFT - SECTOR_SHIFT);
	if (trg_in_4k < provisioned_cap_4k ||
	    trg_in_4k > ((__u64)provisioned_cap_4k * 4)) {
		nvme_show_error(
			"WARNING: Only support 1.0~4.0 x provisioned capacity!");
		if (trg_in_4k < provisioned_cap_4k)
			nvme_show_error(
				"WARNING: The target capacity is less than 1.0 x provisioned capacity!");
		else
			nvme_show_error(
				"WARNING: The target capacity is larger than 4.0 x provisioned capacity!");
		return -EINVAL;
	}
	if (trg_in_4k > ((__u64)provisioned_cap_4k*4)) {
		nvme_show_error("WARNING: the target capacity is too large");
		return -EINVAL;
	}

	/*
	 * check whether mem enough if extend
	 */
	cur_in_4k = freespace_ctx.user_space >> (SFX_PAGE_SHIFT - SECTOR_SHIFT);
	extend = (cur_in_4k <= trg_in_4k);
	if (extend) {
		if (sysinfo(&s_info) < 0) {
			err = -errno;
			nvme_show_error("change-cap query mem info fail");
			return err;
		}
		mem_need = (trg_in_4k - cur_in_4k) * 8;
		if (s_info.freeram <= 10 || mem_need > s_info.freeram) {
			nvme_show_error(
			    "WARNING: Free memory is not enough! Please drop cache or extend more memory and retry\n"
			    "WARNING: Memory needed is %"PRIu64", free memory is %"PRIu64"\n",
			    (uint64_t)mem_need, (uint64_t)s_info.freeram);
			return -ENOMEM;
		}
	}
	*shrink = !extend;

	return 0;
}

/**
 * @brief prompt and get user confirm input
 *
 * @param str, prompt string
 *
 * @return 0, canceled; 1 confirmed
 */
static int sfx_confirm_change(const char *str)
{
	unsigned char confirm;

	nvme_show_error("WARNING: %s."
			"Use the force [--force] option to suppress this warning.", str);

	nvme_show_error("Confirm Y/y, Others cancel:");
	confirm = (unsigned char)fgetc(stdin);
	if (confirm != 'y' && confirm != 'Y') {
		nvme_show_error("Canceled.");
		return 0;
	}
	nvme_show_error("Sending operation ...");
	return 1;
}

static int change_cap(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	char *desc = "dynamic change capacity";
	const char *cap_gb = "cap size in GB";
	const char *cap_byte = "cap size in byte";
	const char *force = "The \"I know what I'm doing\" flag, skip confirmation before sending command";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u64 cap_in_4k = 0;
	__u64 cap_in_sec = 0;
	int shrink = 0;
	int err = -1;

	struct config {
		__u64 cap_in_byte;
		__u32 capacity_in_gb;
		bool  force;
	};

	struct config cfg = {
	.cap_in_byte = 0,
	.capacity_in_gb = 0,
	.force = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("cap",        'c', &cfg.capacity_in_gb, cap_gb),
		OPT_SUFFIX("cap-byte", 'z', &cfg.cap_in_byte,    cap_byte),
		OPT_FLAG("force",      'f', &cfg.force,          force),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	cap_in_sec = IDEMA_CAP(cfg.capacity_in_gb);
	cap_in_4k = cap_in_sec >> 3;
	if (cfg.cap_in_byte)
		cap_in_4k = cfg.cap_in_byte >> 12;
	printf("%dG %"PRIu64"B %"PRIu64" 4K\n",
		cfg.capacity_in_gb, (uint64_t)cfg.cap_in_byte, (uint64_t)cap_in_4k);

	err = change_sanity_check(hdl, cap_in_4k, &shrink);
	if (err) {
		nvme_show_error("ScaleFlux change-capacity: fail");
		return err;
	}

	if (!cfg.force && shrink && !sfx_confirm_change("Changing Cap may irrevocably delete this device's data")) {
		return 0;
	}

	err = nvme_change_cap(hdl, NVME_NSID_ALL, cap_in_4k);
	if (err) {
		nvme_show_err(err, "sfx-change-cap");
	} else {
		nvme_show_verbose_result("ScaleFlux change-capacity: success");
		libnvme_rescan_ns(hdl);
	}
	return err;
}

char *sfx_feature_to_string(int feature)
{
	switch (feature) {
	case SFX_FEAT_ATOMIC:
		return "ATOMIC";
	case SFX_FEAT_UP_P_CAP:
		return "UPDATE_PROVISION_CAPACITY";
	default:
		return "Unknown";
	}
}

static int sfx_set_feature(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	char *desc = "ScaleFlux internal set features\n"
				 "feature id 1: ATOMIC\n"
				 "value 0: Disable atomic write\n"
				 "	1: Enable atomic write";
	const char *value = "new value of feature (required)";
	const char *feature_id = "hex feature name (required)";
	const char *namespace_id = "desired namespace";
	const char *force = "The \"I know what I'm doing\" flag, skip confirmation before sending command";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct nvme_id_ns ns;
	int err = 0;

	struct config {
		__u32 namespace_id;
		__u32 feature_id;
		__u32 value;
		bool  force;
	};
	struct config cfg = {
		.namespace_id = 1,
		.feature_id = 0,
		.value = 0,
		.force = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace_id,
			 nvme_nsid_values),
		OPT_UINT("feature-id",   'f', &cfg.feature_id,   feature_id),
		OPT_UINT("value",        'V', &cfg.value,        value),
		OPT_FLAG("force",        's', &cfg.force,        force),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!cfg.feature_id) {
		nvme_show_error("feature-id required param");
			return -EINVAL;
	}

	if (cfg.feature_id == SFX_FEAT_CLR_CARD) {
		nvme_show_error("clean card is not supported");
		return -EOPNOTSUPP;
	}

	if (cfg.feature_id == SFX_FEAT_ATOMIC && cfg.value) {
		if (cfg.namespace_id != NVME_NSID_ALL) {
			struct libnvme_passthru_cmd cmd;

			nvme_init_identify_ns(&cmd, cfg.namespace_id, &ns);
			err = libnvme_exec_admin_passthru(hdl, &cmd);
			if (err) {
				nvme_show_err(err, "identify-namespace");
						return err;
			}
			/*
			 * atomic only support with sector-size = 4k now
			 */
			if ((ns.flbas & 0xf) != 1) {
				printf("Please change-sector size to 4K, then retry\n");
							return -EFAULT;
			}
		}
	} else if (cfg.feature_id == SFX_FEAT_UP_P_CAP) {
		if (cfg.value <= 0) {
			nvme_show_error("Invalid Param");
					return -EINVAL;
		}

		/*Warning for change pacp by GB*/
		if (!cfg.force && !sfx_confirm_change("Changing physical capacity may irrevocably delete this device's data")) {
					return 0;
		}
	}

	err = nvme_sfx_set_features(hdl, cfg.namespace_id,
				    cfg.feature_id,
				    cfg.value);

	if (err < 0) {
		nvme_show_err(err, "ScaleFlux-set-feature");
		return err;
	} else if (!err) {
		printf("ScaleFlux set-feature:%#02x (%s), value:%d\n", cfg.feature_id,
			sfx_feature_to_string(cfg.feature_id), cfg.value);
	} else if (err > 0) {
		nvme_show_status(err);
	}

	return err;
}

static int sfx_get_feature(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	char *desc = "ScaleFlux internal set features\n"
				 "feature id 1: ATOMIC";
	const char *feature_id = "hex feature name (required)";
	const char *namespace_id = "desired namespace";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	__u32 result = 0;
	int err = 0;

	struct config {
		__u32 namespace_id;
		__u32 feature_id;
	};
	struct config cfg = {
		.namespace_id = 0,
		.feature_id = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace-id", 'n', &cfg.namespace_id, namespace_id,
			 nvme_nsid_values),
		OPT_UINT("feature-id",   'f', &cfg.feature_id,   feature_id),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!cfg.feature_id) {
		nvme_show_error("feature-id required param");
			return -EINVAL;
	}

	err = nvme_sfx_get_features(hdl, cfg.namespace_id,
				    cfg.feature_id, &result);
	if (err < 0) {
		nvme_show_err(err, "ScaleFlux-get-feature");
		return err;
	} else if (!err) {
		printf("ScaleFlux get-feature:%02x (%s), value:%d\n", cfg.feature_id,
			sfx_feature_to_string(cfg.feature_id), result);
	} else if (err > 0) {
		nvme_show_status(err);
	}

	return err;

}

static int nvme_parse_evtlog(void *pevent_log_info, __u32 log_len, char *output)
{
	__u32 offset = 0;
	__u32 length = log_len;
	__u16 fw_core;
	__u16 code;
	__u16 assert_id;
	__u64 fw_time;
	__u8  code_level;
	__u8  code_type;
	char  str_buffer[512];
	__u32 str_pos;
	FILE *fd;
	int   err = 0;

	enum sfx_evtlog_level {
		sfx_evtlog_level_warning,
		sfx_evtlog_level_error,
	};

	const char *sfx_evtlog_warning[4] = {
		"RESERVED",
		"TOO_MANY_BB",
		"LOW_SPACE",
		"HIGH_TEMPERATURE"
	};

	const char *sfx_evtlog_error[14] = {
		"RESERVED",
		"HAS_ASSERT",
		"HAS_PANIC_DUMP",
		"INVALID_FORMAT_CAPACITY",
		"MAT_FAILED",
		"FREEZE_DUE_TO_RECOVERY_FAILED",
		"RFS_BROKEN",
		"MEDIA_ERR_ON_PAGE_IN",
		"MEDIA_ERR_ON_MPAGE_HEADER",
		"CAPACITOR_BROKEN",
		"READONLY_DUE_TO_RECOVERY_FAILED",
		"RD_ERR_IN_GSD_RECOVERY",
		"RD_ERR_ON_PF_RECOVERY",
		"MEDIA_ERR_ON_FULL_RECOVERY"
	};

	struct sfx_nvme_evtlog_info {
		__u16     time_stamp[4];
		__u64     magic1;
		__u8      reverse[10];
		char      evt_name[32];
		__u64     magic2;
		char      fw_ver[24];
		char      bl2_ver[32];
		__u16     code;
		__u16     assert_id;
	} __packed;

	struct sfx_nvme_evtlog_info *info = NULL;

	fd = fopen(output, "w+");
	if (!fd) {
		nvme_show_error("Failed to open %s file to write", output);
		err = ENOENT;
		goto ret;
	}

	while (length > 0) {
		info = (struct sfx_nvme_evtlog_info *)(pevent_log_info + offset);

		if (length >= sizeof(*info) &&
		    (le64_to_cpu((__le64)info->magic1) == 0x474F4C545645) &&
		    (le64_to_cpu((__le64)info->magic2) == 0x38B0B3ABA9BA)) {

			memset(str_buffer, 0, 512);
			str_pos = 0;

			fw_core = le16_to_cpu((__le16)info->time_stamp[3]);
			snprintf(str_buffer + str_pos, 16, "[%d-", fw_core);
			str_pos = strlen(str_buffer);

			fw_time = ((__u64)le16_to_cpu((__le16)info->time_stamp[2]) << 32) +
				  ((__u64)le16_to_cpu((__le16)info->time_stamp[1]) << 16) +
				  (__u64)le16_to_cpu((__le16)info->time_stamp[0]);
			shr_format_ts(fw_time, str_buffer + str_pos);
			str_pos = strlen(str_buffer);

			shr_strscpy(str_buffer + str_pos, "]    event-log:\n",
				    sizeof(str_buffer) - str_pos);
			str_pos = strlen(str_buffer);

			snprintf(str_buffer + str_pos, 128,
				 "  > fw_version:         %.*s\n  > bl2_version:        %.*s\n",
				 (int)sizeof(info->fw_ver), info->fw_ver,
				 (int)sizeof(info->bl2_ver), info->bl2_ver);
			str_pos = strlen(str_buffer);

			code = le16_to_cpu((__le16)info->code);
			assert_id = le16_to_cpu((__le16)info->assert_id);
			code_level = (code & 0x100) >> 8;
			code_type  = (code % 0x100);
			if (code_level == sfx_evtlog_level_warning && code_type >= ARRAY_SIZE(sfx_evtlog_warning))
				code_type = 0;
			if (code_level == sfx_evtlog_level_error && code_type >= ARRAY_SIZE(sfx_evtlog_error))
				code_type = 0;
			if (code_level == sfx_evtlog_level_warning) {
				snprintf(str_buffer + str_pos, 128,
					 "  > error_str:          [WARNING][%s]\n\n",
					 sfx_evtlog_warning[code_type]);
			} else {
				if (assert_id)
					snprintf(str_buffer + str_pos, 128,
						 "  > error_str:          [ERROR][%s]\n  > assert_id:          %d\n\n",
						 sfx_evtlog_error[code_type], assert_id);
				else
					snprintf(str_buffer + str_pos, 128,
						 "  > error_str:          [ERROR][%s]\n\n",
						 sfx_evtlog_error[code_type]);
			}
			str_pos = strlen(str_buffer);

			if (fwrite(str_buffer, 1, str_pos, fd) != str_pos) {
				nvme_show_error("Failed to write parse result to output file");
				goto close_fd;
			}
		}

		offset++;
		length--;

		if ((log_len >= 100 && !(offset % (log_len / 100))) || (offset == log_len))
			shr_spinner("Parse", (float) (offset) / (float) (log_len), stdout);
	}

	nvme_show_verbose_result("Parse-evtlog: Success");

close_fd:
	fclose(fd);
ret:
	return err;
}

static int nvme_dump_evtlog(struct libnvme_transport_handle *hdl, __u32 namespace_id, __u32 storage_medium,
			    char *file, bool parse, char *output)
{
	__cleanup_huge struct libnvme_mem_huge mh = { 0, };
	struct nvme_persistent_event_log *pevent;
	void *pevent_log_info;
	__u8  lsp_base, lsp;
	__u32 offset = 0;
	__u32 length = 0;
	__u32 single_len;
	__u32 log_len;
	__u32 len;
	__u64 lpo;
	void *log;
	int  err = 0;
	FILE *fd = NULL;
	struct libnvme_passthru_cmd cmd;

	if (!storage_medium) {
		lsp_base = 0;
		single_len = 64 * 1024 - 4;
	} else {
		lsp_base = 4;
		single_len = 32 * 1024;
	}

	pevent = calloc(1, sizeof(*pevent));
	if (!pevent) {
		err = -ENOMEM;
		goto ret;
	}

	lsp = lsp_base + NVME_PEVENT_LOG_RELEASE_CTX;
	log = pevent;
	len = sizeof(*pevent);
	nvme_init_get_log(&cmd, NVME_NSID_NONE, NVME_LOG_LID_PERSISTENT_EVENT,
			  NVME_CSI_NVM, log, len);
	cmd.cdw10 |= NVME_SET(lsp, LOG_CDW10_LSP);
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (err) {
		nvme_show_error("Unable to get evtlog lsp=0x%x, ret = 0x%x",
				lsp, err);
		goto free_pevent;
	}

	lsp = lsp_base + NVME_PEVENT_LOG_EST_CTX_AND_READ;
	nvme_init_get_log(&cmd, NVME_NSID_NONE, NVME_LOG_LID_PERSISTENT_EVENT,
			  NVME_CSI_NVM, log, len);
	cmd.cdw10 |= NVME_SET(lsp, LOG_CDW10_LSP);
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (err) {
		nvme_show_error("Unable to get evtlog lsp=0x%x, ret = 0x%x",
			lsp, err);
		goto free_pevent;
	}

	log_len = le64_to_cpu(pevent->tll);
	if (log_len % 4)
		log_len = (log_len / 4 + 1) * 4;

	pevent_log_info = libnvme_alloc_huge(single_len, &mh);
	if (!pevent_log_info) {
		err = -ENOMEM;
		goto free_pevent;
	}

	fd = fopen(file, "wb+");
	if (!fd) {
		nvme_show_error("Failed to open %s file to write", file);
		err = ENOENT;
		goto free_pevent;
	}

	lsp = lsp_base + NVME_PEVENT_LOG_READ;
	log = pevent_log_info;
	length = log_len;
	while (length > 0) {
		lpo = offset;
		if (length > single_len) {
			len = single_len;
		} else {
			memset(log, 0, len);
			len = length;
		}
		nvme_init_get_log(&cmd, NVME_NSID_NONE,
				  NVME_LOG_LID_PERSISTENT_EVENT,
				  NVME_CSI_NVM, log, len);
		cmd.cdw10 |= NVME_SET(lsp, LOG_CDW10_LSP);
		nvme_init_get_log_lpo(&cmd, lpo);
		err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
		if (err) {
			nvme_show_error(
				"Unable to get evtlog offset=0x%x len 0x%x ret = 0x%x\n",
				offset, len, err);
			goto close_fd;
		}

		if (fwrite(log, 1, len, fd) != len) {
			nvme_show_error("Failed to write evtlog to file");
			err = -EIO;
			goto close_fd;
		}

		offset  += len;
		length  -= len;
		shr_spinner("Parse", (float) (offset) / (float) (log_len), stdout);
	}

	nvme_show_verbose_result("Dump-evtlog: Success");

	if (parse) {
		libnvme_free_huge(&mh);
		pevent_log_info = libnvme_alloc_huge(log_len, &mh);
		if (!pevent_log_info) {
			nvme_show_error("Failed to alloc enough memory 0x%x to parse evtlog", log_len);
			err = -ENOMEM;
			goto close_fd;
		}

		fclose(fd);
		fd = fopen(file, "rb");
		if (!fd) {
			nvme_show_error("Failed to open %s file to read", file);
			err = ENOENT;
			goto free_pevent;
		}
		if (fread(pevent_log_info, 1, log_len, fd) != log_len) {
			nvme_show_error("Failed to read evtlog to buffer");
			err = -EIO;
			goto close_fd;
		}

		err = nvme_parse_evtlog(pevent_log_info, log_len, output);
	}

close_fd:
	fclose(fd);
free_pevent:
	free(pevent);
ret:
	return err;
}

static int sfx_dump_evtlog(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	char *desc = "dump evtlog into file and parse";
	const char *file = "evtlog file(required)";
	const char *namespace_id = "desired namespace";
	const char *storage_medium = "evtlog storage medium\n"
				     "0: nand(default) 1: nor";
	const char *parse = "parse error & warning evtlog from evtlog file";
	const char *output = "parse result output file";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err = 0;

	struct config {
		char *file;
		__u32 namespace_id;
		__u32 storage_medium;
		bool  parse;
		char *output;
	};
	struct config cfg = {
		.file = NULL,
		.namespace_id = NVME_NSID_ALL,
		.storage_medium = 0,
		.parse = false,
		.output = NULL,
	};

	OPT_ARGS(opts) = {
		OPT_FILE("file",         'f', &cfg.file,         file),
		OPT_UINT("namespace_id", 'n', &cfg.namespace_id, namespace_id),
		OPT_UINT("storage_medium", 's', &cfg.storage_medium,
			 storage_medium),
		OPT_FLAG("parse",        'p', &cfg.parse,        parse),
		OPT_FILE("output",       'O', &cfg.output,       output),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (!cfg.file) {
		nvme_show_error("file required param");
		return -EINVAL;
	}

	if (cfg.parse && !cfg.output) {
		nvme_show_error("output file required if evtlog need be parsed");
		return -EINVAL;
	}

	err = nvme_dump_evtlog(hdl, cfg.namespace_id, cfg.storage_medium, cfg.file, cfg.parse, cfg.output);

	return err;
}

static int filter_namespace(const struct dirent *d)
{
	int i, n;

	if (d->d_name[0] == '.')
		return 0;

	if (strstr(d->d_name, "nvme"))
		if (sscanf(d->d_name, "nvme%dn%d", &i, &n) == 2)
			return 1;

	return 0;
}

static int nvme_expand_cap(struct libnvme_transport_handle *hdl, __u32 namespace_id, __u64 namespace_size,
			   __u64 namespace_cap, __u32 lbaf, __u32 units)
{
	struct dirent **devices = NULL;
	char dev_name[32] = "";
	int i   = 0;
	int num = 0;
	int err = 0;

	struct sfx_expand_cap_info {
		__le64 namespace_size;
		__le64 namespace_cap;
		__u8  reserve[10];
		__u8  lbaf;
		__u8  reserve1[5];
	} __packed;

	if (libnvme_transport_handle_is_ctrl(hdl))
		snprintf(dev_name, 32, "%sn%u", libnvme_transport_handle_get_name(hdl), namespace_id);
	else
		snprintf(dev_name, sizeof(dev_name), "%s",
			 libnvme_transport_handle_get_name(hdl));

	num = scandir("/dev", &devices, filter_namespace, alphasort);
	if (num < 0) {
		err = num;
		goto ret;
	}

	if (!num || strcmp(dev_name, devices[num-1]->d_name)) {
		nvme_show_error("Expand namespace not the last one");
		err = -EINVAL;
		goto free_devices;
	}

	if (!units) {
		namespace_size = IDEMA_CAP(namespace_size) / (1 << (lbaf * 3));
		namespace_cap  = IDEMA_CAP(namespace_cap) / (1 << (lbaf * 3));
	}

	struct sfx_expand_cap_info info = {
		.namespace_size = cpu_to_le64(namespace_size),
		.namespace_cap  = cpu_to_le64(namespace_cap),
		.lbaf = lbaf,
	};

	struct libnvme_passthru_cmd cmd = {
		.opcode		 = nvme_admin_ns_mgmt,
		.nsid		 = namespace_id,
		.addr		 = (__u64)(uintptr_t)&info,
		.data_len	 = sizeof(info),
		.cdw10       = 0x0e,
	};

	err = libnvme_exec_admin_passthru(hdl, &cmd);
	if (err) {
		nvme_show_error("Create ns failed");
		nvme_show_status(err);
		goto free_devices;
	}

free_devices:
	for (i = 0; i < num; i++)
		free(devices[i]);
	free(devices);
ret:
	return err;
}

static int sfx_expand_cap(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	char *desc = "expand capacity";
	const char *namespace_id = "desired namespace";
	const char *namespace_size = "namespace size(required)";
	const char *namespace_cap = "namespace capacity(required)";
	const char *lbaf = "LBA format to apply\n"
			   "0: 512(default) 1: 4096";
	const char *units = "namespace size/capacity units\n"
			    "0: GB(default) 1: LBA";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	int err = 0;

	struct config {
		__u32 namespace_id;
		__u64 namespace_size;
		__u64 namespace_cap;
		__u32 lbaf;
		__u32 units;
	};
	struct config cfg = {
		.namespace_id = NVME_NSID_ALL,
		.lbaf = 0,
		.units = 0,
	};

	OPT_ARGS(opts) = {
		OPT_UINT("namespace_id",  'n', &cfg.namespace_id, namespace_id),
		OPT_LONG("namespace_size", 's', &cfg.namespace_size,
			 namespace_size),
		OPT_LONG("namespace_cap", 'c', &cfg.namespace_cap,
			 namespace_cap),
		OPT_UINT("lbaf",          'l', &cfg.lbaf,         lbaf),
		OPT_UINT("units",         'u', &cfg.units,        units),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	if (cfg.namespace_id == NVME_NSID_ALL) {
		if (libnvme_transport_handle_is_ctrl(hdl)) {
			nvme_show_error("namespace_id or namespace device required");
			return -EINVAL;
		} else {
			err = libnvme_get_nsid(hdl, &cfg.namespace_id);
			if (err) {
				nvme_show_err(err, "get-namespace-id");
				return err;
			}
		}
	}

	if (!cfg.namespace_size) {
		nvme_show_error("namespace_size required param");
		return -EINVAL;
	}

	if (!cfg.namespace_cap) {
		nvme_show_error("namespace_cap required param");
		return -EINVAL;
	}

	err = nvme_expand_cap(hdl, cfg.namespace_id, cfg.namespace_size, cfg.namespace_cap, cfg.lbaf, cfg.units);
	if (err)
		return err;

	nvme_show_verbose_result("%s: Success, create nsid:%d", acmd->name, cfg.namespace_id);

	return 0;
}

static int sfx_status(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	const char *desc				= "Get ScaleFlux specific status information and print it";
	const char *json_desc			= "Print output in JSON format, otherwise human readable";
	__cleanup_nvme_global_ctx struct libnvme_global_ctx *ctx = NULL;
	__cleanup_nvme_transport_handle struct libnvme_transport_handle *hdl = NULL;
	struct nvme_id_ctrl id_ctrl = { 0 };
	struct libnvme_passthru_cmd cmd;
	struct extended_health_info_myrtle sfx_smart = { 0 };
	struct nvme_smart_log smart_log = { 0 };
	struct nvme_additional_smart_log additional_smart_log = { 0 };
	struct sfx_freespace_ctx sfx_freespace = { 0 };
	struct nvme_id_ns id_ns = { 0 };
	__u8 lbaf_index;
	__u32 nsid;
	unsigned int pcie_correctable, pcie_fatal, pcie_nonfatal;
	unsigned long long capacity = 0;
	bool capacity_valid = false;
	bool pcie_cor_valid, pcie_fatal_valid, pcie_nonfatal_valid;
	int err, fd, len, sector_size;
	char pci_vid[7], pci_did[7], pci_ssvid[7], link_speed[20], link_width[5], link_string[40];
	char path[512], numa_node[5], vendor[10], form_factor[15], temperature[10], io_speed[15];
	char chr_dev[32], serial_number[21], model_number[41];
	__cleanup_free char *ctrl_path = NULL;
	char firmware_revision[9], pcie_status[9];
	struct json_object *root, *dev_stats, *link_stats, *crit_stats;
	nvme_print_flags_t flags;
	__u64 get_feat_result;
	double write_amp;

	struct config {
		bool json;
	};
	struct config cfg = {
		.json = false
	};

	OPT_ARGS(opts) = {
		OPT_FLAG("json-print", 'j', &cfg.json, json_desc),
		OPT_END()
	};

	err = parse_and_open(&ctx, &hdl, argc, argv, desc, opts);
	if (err)
		return err;

	flags = nvme_args.output_flags;

	//Calculate formatted capacity, not concerned with errors, we may have a char device
	if (libnvme_transport_handle_is_ns(hdl) &&
	    !libnvme_get_nsid(hdl, &nsid)) {
		nvme_init_identify_ns(&cmd, nsid, &id_ns);
		if (!libnvme_exec_admin_passthru(hdl, &cmd)) {
			nvme_id_ns_flbas_to_lbaf_inuse(id_ns.flbas,
						       &lbaf_index);
			sector_size =
				nvme_lbaf_data_size(id_ns.lbaf[lbaf_index].ds);
			capacity = le64_to_cpu(id_ns.nsze) * sector_size;
			capacity_valid = sector_size != 0;
		}
	}

	if (capacity_valid && sector_size == 512)
		capacity = IDEMA_CAP2GB(capacity/sector_size);
	else if (capacity_valid &&  sector_size == 4096)
		capacity = IDEMA_CAP2GB_LDS(capacity/sector_size);
	else
		capacity = capacity / (1000 * 1000 * 1000); //B --> GB

	memset(&chr_dev, 0, sizeof(chr_dev));
	shr_strscpy(chr_dev, libnvme_transport_handle_get_name(hdl),
		    sizeof(chr_dev));
	for (len = 2; len < sizeof(chr_dev); len++) {
		if (chr_dev[len] == 'n')
			chr_dev[len] = '\0';
	}

	/* The controller in sysfs, in the test root of --set-options */
	err = nvme_sysfs_ctrl_path(chr_dev, &ctrl_path);
	if (err)
		return err;

	// Populate PCIe VID/DID/SS_VID, link speed/width, and NUMA node from /sys/
	snprintf(path, sizeof(path), "%s/device/vendor", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe VID in /sys/");
		return -errno;
	}
	memset(&pci_vid, 0, 7);
	len = read(fd, pci_vid, 6);
	if (len < 1) {
		nvme_show_perror("Could not read PCIe VID in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);

	snprintf(path, sizeof(path), "%s/device/device", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe DID in /sys/");
		return -errno;
	}
	memset(&pci_did, 0, 7);
	len = read(fd, pci_did, 6);
	if (len < 1) {
		nvme_show_perror("Could not read PCIe DID in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);

	if (strncmp("0xcc53", pci_vid, 6) == 0)
		shr_strscpy(vendor, "ScaleFlux", sizeof(vendor));
	else if (strncmp("0x1dfd", pci_vid, 6) == 0)
		shr_strscpy(vendor, "DIGISTOR", sizeof(vendor));
	else {
		nvme_show_error("Please use on a ScaleFlux device");
		return -1;
	}

	snprintf(path, sizeof(path), "%s/device/subsystem_vendor", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe Subsystem Vendor ID in /sys/");
		return -errno;
	}
	memset(&pci_ssvid, 0, 7);
	len = read(fd, pci_ssvid, 6);
	if (len < 1) {
		nvme_show_perror("could not read PCIe Subsystem Vendor ID in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);

	snprintf(path, sizeof(path), "%s/device/current_link_speed", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open link speed in /sys/");
		return -errno;
	}
	memset(&link_speed, 0, 20);
	len = read(fd, link_speed, 20);
	if (len < 1) {
		nvme_show_perror("Could not read link speed in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);
	// Ending string before "PCIe" and newline
	for (len = 0; (len+2) < 20 && link_speed[len+2] != '\0'; ++len) {
		if (link_speed[len] == '/' && link_speed[len+1] == 's')
			link_speed[len+2] = '\0';
	}

	snprintf(path, sizeof(path), "%s/device/current_link_width", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open link width in /sys/");
		return -errno;
	}
	memset(&link_width, 0, 5);
	len = read(fd, link_width, 5);
	if (len < 1) {
		nvme_show_perror("Could not read link width in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);
	// Ending string before newline
	for (len = 0; (len) < 5 ; ++len) {
		if (link_width[len] == '\n')
			link_width[len] = '\0';
	}

	snprintf(link_string, 40, "Speed %s, Width x%s", link_speed, link_width);

	snprintf(path, sizeof(path), "%s/device/numa_node", ctrl_path);
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open NUMA node in /sys/");
		return -errno;
	}
	memset(&numa_node, 0, 5);
	len = read(fd, numa_node, 5);
	if (len < 1) {
		nvme_show_perror("Could not read NUMA node in /sys/");
		close(fd);
		return -errno;
	}
	close(fd);

	for (len = 0; len < 5; ++len) {
		if (numa_node[len] == '\n')
			numa_node[len] =  '\0';
	}

	//Populate PCIe AER errors from /sys/
	snprintf(path, sizeof(path), "%s/device/aer_dev_correctable",
		 ctrl_path);
	pcie_cor_valid = true;
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe AER Correctable errors in /sys/");
		pcie_cor_valid = false;
	}

	if (pcie_cor_valid) {
		/* a terminated string for sscanf() */
		if (shr_read_all(fd, path, sizeof(path)) || !path[0]) {
			nvme_show_perror("Could not read PCIe AER Correctable errors in /sys/");
			pcie_cor_valid = false;
		}
		close(fd);
	}
	if (pcie_cor_valid) {
		len = sscanf(path, "%*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d TOTAL_ERR_COR %d", &pcie_correctable);
		if (len < 1 || len == EOF) {
			nvme_show_perror("Could not parse PCIe AER Correctable errors in /sys/");
			pcie_cor_valid = false;
		}
	}

	snprintf(path, sizeof(path), "%s/device/aer_dev_nonfatal", ctrl_path);
	pcie_nonfatal_valid = true;
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe AER Non-Fatal errors in /sys/");
		pcie_nonfatal_valid = false;
	}

	if (pcie_nonfatal_valid) {
		/* a terminated string for sscanf() */
		if (shr_read_all(fd, path, sizeof(path)) || !path[0]) {
			nvme_show_perror("Could not read PCIe AER Non-Fatal errors in /sys/");
			pcie_nonfatal_valid = false;
		}
		close(fd);
	}
	if (pcie_nonfatal_valid) {
		len = sscanf(path, "%*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d TOTAL_ERR_NONFATAL %d", &pcie_nonfatal);
		if (len < 1) {
			nvme_show_perror("Could not parse PCIe AER Non-Fatal errors in /sys/");
			pcie_nonfatal_valid = false;
		}
	}
	snprintf(path, sizeof(path), "%s/device/aer_dev_fatal", ctrl_path);
	pcie_fatal_valid = true;
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		nvme_show_perror("Could not open PCIe AER Fatal errors in /sys/");
		pcie_fatal_valid = false;
	}

	if (pcie_fatal_valid) {
		/* a terminated string for sscanf() */
		if (shr_read_all(fd, path, sizeof(path)) || !path[0]) {
			nvme_show_perror("Could not read PCIe AER Fatal errors in /sys/");
			pcie_fatal_valid = false;
		}
		close(fd);
	}
	if (pcie_fatal_valid) {
		len = sscanf(path, "%*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d %*s %*d TOTAL_ERR_FATAL %d", &pcie_fatal);
		if (len < 1) {
			nvme_show_perror("Could not parse PCIe AER Fatal errors in /sys/");
			pcie_fatal_valid = false;
		}
	}

	if (pcie_cor_valid && pcie_nonfatal_valid && pcie_fatal_valid)
		snprintf(pcie_status, 9, "%s", (pcie_fatal != 0 || pcie_nonfatal != 0 || pcie_correctable != 0) ? "Warning":"Good");
	else
		snprintf(pcie_status, 9, "%s", "Unknown");

	//Populate id-ctrl
	nvme_init_identify_ctrl(&cmd, &id_ctrl);
	err = libnvme_exec_admin_passthru(hdl, &cmd);
	if (err) {
		nvme_show_error("Unable to read nvme_identify_ctrl() error code:%x", err);
		return err;
	}
	//Re-format specific fields so they can be safely treated as strings later
	serial_number[20] = '\0';
	memcpy(serial_number, id_ctrl.sn, 20);
	model_number[40] = '\0';
	memcpy(model_number, id_ctrl.mn, 40);
	firmware_revision[8] = '\0';
	memcpy(firmware_revision, id_ctrl.fr, 8);

	//Populate SMART log (0x02)
	err = nvme_get_log_smart(hdl, NVME_NSID_ALL, &smart_log);
	if (err) {
		nvme_show_err(err, "Could not read SMART log (0x02)");
		return err;
	}

	snprintf(temperature, 10, "%li", shr_kelvin_to_celsius(smart_log.temperature[1]<<8 | smart_log.temperature[0]));

	//Populate SFX Extended Health log (0xC2) or if PCIe DID ==0x20 (Quince) use 0xD2
	if (strncmp("0x0020", pci_did, 6) == 0)
		err = nvme_get_log_simple(hdl, SFX_LOG_EXTENDED_HEALTH_ALT, (void *)&sfx_smart,
								  sizeof(sfx_smart));
	else
		err = nvme_get_log_simple(hdl, SFX_LOG_EXTENDED_HEALTH, (void *)&sfx_smart,
								  sizeof(sfx_smart));
	if (err) {
		nvme_show_err(err, "Could not read ScaleFlux SMART log");
		return err;
	}

	sfx_ext_health_to_cpu(&sfx_smart);

	//Make sure the OPN can be printed safely
	sfx_smart.opn[10] = '\0';

	switch (sfx_smart.opn[3]) {
	case 'P':
		snprintf(form_factor, 15, "%s", "AIC");
		break;
	case 'U':
		snprintf(form_factor, 15, "%s", (sfx_smart.opn[4] == '8')?"U.3":"U.2");
		break;
	case 'E':
		snprintf(form_factor, 15, "%s", "E1.S");
		break;
	default:
		snprintf(form_factor, 15, "%s", "Incorrect OPN");
	}

	//Populate Additional SMART log (0xCA)
	nvme_init_get_log(&cmd, NVME_NSID_ALL, 0xca, NVME_CSI_NVM, (void *)&additional_smart_log,
			  sizeof(struct nvme_additional_smart_log));
	err = libnvme_get_log(hdl, &cmd, false, NVME_LOG_PAGE_PDU_SIZE);
	if (err) {
		nvme_show_err(err, "Could not read ScaleFlux SMART log");
		return err;
	}

	//OK with the '-nan' if host_bytes_written is zero
	write_amp = int48_to_long(additional_smart_log.nand_bytes_written.raw)/(1.0 * int48_to_long(additional_smart_log.host_bytes_written.raw));

	//Get SFX freespace information
	err = nvme_query_cap(hdl, NVME_NSID_ALL, sizeof(sfx_freespace), &sfx_freespace);
	if (err) {
		nvme_show_err(err, "Could not query freespace information (0xD6)");
		return err;
	}
	sfx_freespace_to_cpu(&sfx_freespace);

	//Parse IO Speed information
	memset(&io_speed, 0, 15);
	switch (sfx_smart.io_speed) {
	case '1':
		if (strncmp("0x0020", pci_did, 6))
			shr_strscpy(io_speed, "2.5MB/s", sizeof(io_speed));
		else
			shr_strscpy(io_speed, "10MB/s", sizeof(io_speed));
		break;
	case '2':
		if (strncmp("0x0020", pci_did, 6))
			shr_strscpy(io_speed, "128KB/s", sizeof(io_speed));
		else
			shr_strscpy(io_speed, "512KB/s", sizeof(io_speed));
		break;
	case '3':
		shr_strscpy(io_speed, "Write Reject", sizeof(io_speed));
		break;
	default:
		shr_strscpy(io_speed, "Normal", sizeof(io_speed));
	}

	if (sfx_smart.comp_ratio < 100)
		sfx_smart.comp_ratio = 100;
	else if (sfx_smart.comp_ratio > 800)
		sfx_smart.comp_ratio = 800;

	//Get status of atomic write feature
	err =  nvme_get_features(hdl, 0, 0x0A, 0, 0, 0, NULL, 0, &get_feat_result);
	if (err) {
		nvme_show_err(err, "Could not get feature (0x0A)");
		return err;
	}

	if (flags & JSON || cfg.json) {
		root = json_create_object();
		json_object_add_value_string(root, "ScaleFlux Status", libnvme_transport_handle_get_name(hdl));

		dev_stats = json_create_object();
		link_stats = json_create_object();
		crit_stats = json_create_object();

		json_object_add_value_string(dev_stats, "PCIe Vendor ID", pci_vid);
		json_object_add_value_string(dev_stats, "PCIe Subsystem Vendor ID", pci_ssvid);
		json_object_add_value_string(dev_stats, "Manufacturer", vendor);
		json_object_add_value_string(dev_stats, "Model", model_number);
		json_object_add_value_string(dev_stats, "Serial Number", serial_number);
		json_object_add_value_string(dev_stats, "OPN", (char *)sfx_smart.opn);
		json_object_add_value_string(dev_stats, "Drive Type", form_factor);
		json_object_add_value_string(dev_stats, "Firmware Revision", firmware_revision);
		json_object_add_value_string(dev_stats, "Temperature [C]", temperature);
		json_object_add_value_uint(dev_stats, "Power Consumption [mW]", sfx_smart.power_mw_consumption);
		json_object_add_value_uint(dev_stats, "Atomic Write Mode", (get_feat_result));
		json_object_add_value_int(dev_stats, "Percentage Used", smart_log.percent_used);
		json_object_add_value_string(dev_stats, "Data Read", uint128_t_to_si_string(le128_to_cpu(smart_log.data_units_read), 1000 * 512));
		json_object_add_value_string(dev_stats, "Data Written", uint128_t_to_si_string(le128_to_cpu(smart_log.data_units_written), 1000 * 512));
		json_object_add_value_int(dev_stats, "Correctable Error Count", sfx_smart.pcie_rx_correct_errs);
		json_object_add_value_int(dev_stats, "Uncorrectable Error Count", sfx_smart.pcie_rx_uncorrect_errs);
		json_object_add_value_string(link_stats, "PCIe Link Width", link_width);
		json_object_add_value_string(link_stats, "PCIe Link Speed", link_speed);
		if (pcie_fatal_valid)
			json_object_add_value_int(link_stats, "PCIe Link Fatal Errors", pcie_fatal);
		if (pcie_nonfatal_valid)
			json_object_add_value_int(link_stats, "PCIe Link Non-Fatal Errors", pcie_nonfatal);
		if (pcie_cor_valid)
			json_object_add_value_int(link_stats, "PCIe Link Correctable Errors", pcie_correctable);
		json_object_add_value_string(link_stats, "PCIe Device Status", pcie_status);
		json_object_add_value_object(dev_stats, "PCIe Link Status",	link_stats);
		if (sfx_smart.friendly_changecap_support) {
			json_object_add_value_int(dev_stats, "Current Formatted Capacity [GB]", sfx_smart.cur_formatted_capability);
			json_object_add_value_int(dev_stats, "Max Formatted Capacity [GB]", sfx_smart.max_formatted_capability);
			json_object_add_value_int(dev_stats, "Extendible Capacity LBA count", sfx_smart.extendible_cap_lbacount);
		} else if (capacity_valid)
			json_object_add_value_int(dev_stats, "Formatted  Capacity [GB]",	capacity);

		json_object_add_value_int(dev_stats, "Provisioned Capacity [GB]",	IDEMA_CAP2GB(sfx_smart.total_physical_capability));
		json_object_add_value_int(dev_stats, "Compression Ratio", sfx_smart.comp_ratio);
		json_object_add_value_int(dev_stats, "Physical Used Ratio",	sfx_smart.physical_usage_ratio);
		json_object_add_value_int(dev_stats, "Free Physical Space [GB]", IDEMA_CAP2GB(sfx_smart.free_physical_capability));
		json_object_add_value_int(dev_stats, "Firmware RSA Verification",	(sfx_smart.otp_rsa_en));
		json_object_add_value_string(dev_stats, "IO Speed",	io_speed);
		json_object_add_value_string(dev_stats,	"NUMA Node", numa_node);
		json_object_add_value_int(dev_stats, "Indirection Unit [kiB]",			(4*sfx_freespace.map_unit));
		json_object_add_value_double(dev_stats, "Lifetime WAF", write_amp);

		json_object_add_value_int(crit_stats, "Thermal Throttling On", (sfx_smart.temp_throttle_info));
		json_object_add_value_int(crit_stats, "Backup Capacitor Status Bad", (smart_log.critical_warning & 0x10));
		json_object_add_value_int(crit_stats, "Bad block exceeds threshold", (smart_log.critical_warning & 0x01));
		json_object_add_value_int(crit_stats, "Media Error", (smart_log.critical_warning & 0x04));
		json_object_add_value_int(crit_stats, "Read only mode", (smart_log.critical_warning & 0x08));
		json_object_add_value_int(crit_stats, "Power Failure Data Loss", (sfx_smart.sfx_critical_warning & SFX_CRIT_PWR_FAIL_DATA_LOSS));
		json_object_add_value_int(crit_stats, "Exceed physical capacity limitation", (sfx_smart.sfx_critical_warning & SFX_CRIT_OVER_CAP));
		json_object_add_value_int(crit_stats, "Read/Write lock mode", (sfx_smart.sfx_critical_warning & SFX_CRIT_RW_LOCK));

		json_object_add_value_object(dev_stats, "Critical Warning(s)", crit_stats);

		json_object_add_value_object(root, "Device stats", dev_stats);

		json_print_object(root, NULL);
		printf("\n");
		json_free_object(root);

	} else {
		// Re-using path variable to hold critical warning text
		//    order is to match sfx-status, done here to include color
		memset(path, 0, 512);
		len = snprintf(path, 512, FMT_RED "\n%s%s%s%s%s%s%s%s" FMT_RESET, \
		(sfx_smart.temp_throttle_info)			? "\tThermal Throttling On\n"				: "", \
		(smart_log.critical_warning		& 0x10)	? "\tBackup Capacitor Status Bad\n"			: "", \
		(smart_log.critical_warning		& 0x01)	? "\tBad block exceeds threshold\n"			: "", \
		(smart_log.critical_warning		& 0x04)	? "\tMedia Error\n"							: "", \
		(smart_log.critical_warning		& 0x08)	? "\tRead only mode\n"						: "", \
		(sfx_smart.sfx_critical_warning & SFX_CRIT_PWR_FAIL_DATA_LOSS)	? "\tPower Failure Data Loss\n"				: "", \
		(sfx_smart.sfx_critical_warning & SFX_CRIT_OVER_CAP)	? "\tExceed physical capacity limitation\n" : "", \
		(sfx_smart.sfx_critical_warning & SFX_CRIT_RW_LOCK)	? "\tRead/Write lock mode\n"				: "" \
		);
		if (len < 11)
			shr_strscpy(path, "None", sizeof(path));

		printf("%-35s%s%s\n",	"ScaleFlux Drive:",					"/dev/", libnvme_transport_handle_get_name(hdl));
		printf("%-35s%s\n",		"PCIe Vendor ID:",				pci_vid);
		printf("%-35s%s\n",		"PCIe Subsystem Vendor ID:",	pci_ssvid);
		printf("%-35s%s\n",		"Manufacturer:",				vendor);
		printf("%-35s%.*s\n",	"Model:", 40,					model_number);
		printf("%-35s%.*s\n",	"Serial Number:", 20,			serial_number);
		printf("%-35s%.*s\n",	"OPN:", 32,						sfx_smart.opn);
		printf("%-35s%s\n",		"Drive Type:",					form_factor);
		printf("%-35s%.*s\n",	"Firmware Revision:", 8,		firmware_revision);
		printf("%-35s%s C\n",	"Temperature:",					temperature);
		printf("%-35s%i mW\n",	"Power Consumption:",			sfx_smart.power_mw_consumption);
		printf("%-35s%s\n",		"Atomic Write mode:",			(get_feat_result)?"Off":"On");
		printf("%-35s%u%%\n",	"Percentage Used:",				smart_log.percent_used);
		printf("%-35s%s\n",		"Host Data Read:",					uint128_t_to_si_string( le128_to_cpu( \
																	smart_log.data_units_read), 1000 * 512));
		printf("%-35s%s\n",		"Host Data Written:",				uint128_t_to_si_string(le128_to_cpu( \
																	smart_log.data_units_written), 1000 * 512));
																	write_amp = int48_to_long(additional_smart_log.nand_bytes_written.raw)/(1.0 * int48_to_long(additional_smart_log.host_bytes_written.raw));
		printf("%-35s%u\n",		"Correctable Error Cnt:",		sfx_smart.pcie_rx_correct_errs);
		printf("%-35s%u\n",		"Uncorrectable Error Cnt:",		sfx_smart.pcie_rx_uncorrect_errs);
		printf("%-35s%s\n",		"PCIe Link Status:",			link_string);
		printf("%-35s%s\n",		"PCIe Device Status:",			pcie_status);
		if (sfx_smart.friendly_changecap_support) {
			printf("%-35s%"PRIu64" GB\n", "Current Formatted Capacity:",
			       (uint64_t)sfx_smart.cur_formatted_capability);
			printf("%-35s%"PRIu64" GB\n", "Max Formatted Capacity:",
			       (uint64_t)sfx_smart.max_formatted_capability);
			printf("%-35s%"PRIu64"\n", "Extendible Capacity LBA count:",
			       (uint64_t)sfx_smart.extendible_cap_lbacount);
		} else if (capacity_valid) {
			printf("%-35s%"PRIu64" GB\n", "Formatted  Capacity:", (uint64_t)capacity);
		}
		printf("%-35s%"PRIu64" GB\n", "Provisioned Capacity:",
		       (uint64_t)IDEMA_CAP2GB(sfx_smart.total_physical_capability));
		printf("%-35s%u%%\n",	"Compression Ratio:",			sfx_smart.comp_ratio);
		printf("%-35s%u%%\n",	"Physical Used Ratio:",			sfx_smart.physical_usage_ratio);
		printf("%-35s%"PRIu64" GB\n", "Free Physical Space:",
		       (uint64_t)IDEMA_CAP2GB(sfx_smart.free_physical_capability));
		printf("%-35s%s\n",		"Firmware Verification:",					(sfx_smart.otp_rsa_en) ? "On":"Off");
		printf("%-35s%s\n",		"IO Speed:",					io_speed);
		printf("%-35s%s\n",		"NUMA Node:",					numa_node);
		printf("%-35s%"PRIu64"K\n", "Indirection Unit:",
		       (uint64_t)(4*sfx_freespace.map_unit));
		printf("%-35s%.2f\n",	"Lifetime WAF:",				write_amp);
		printf("%-35s%s\n",		"Critical Warning(s):",			path);
	}

	return 0;
}

static struct command get_additional_smart_log_cmd = {
	.name = "smart-log-add",
	.help = "Retrieve ScaleFlux SMART Log, show it",
	.fn = get_additional_smart_log,
};

static struct command get_lat_stats_log_cmd = {
	.name = "lat-stats",
	.help = "Retrieve ScaleFlux IO Latency Statistics log, show it",
	.fn = get_lat_stats_log,
};

static struct command sfx_get_bad_block_cmd = {
	.name = "get-bad-block",
	.help = "Retrieve bad block table of block device, show it",
	.fn = sfx_get_bad_block,
};

static struct command query_cap_info_cmd = {
	.name = "query-cap",
	.help = "Query current capacity info",
	.fn = query_cap_info,
};

static struct command change_cap_cmd = {
	.name = "change-cap",
	.help = "Dynamic change capacity",
	.fn = change_cap,
};

static struct command sfx_set_feature_cmd = {
	.name = "set-feature",
	.help = "Set a feature",
	.fn = sfx_set_feature,
};

static struct command sfx_get_feature_cmd = {
	.name = "get-feature",
	.help = "Get a feature",
	.fn = sfx_get_feature,
};

static struct command sfx_dump_evtlog_cmd = {
	.name = "dump-evtlog",
	.help = "dump evtlog into file and parse warning & error log",
	.fn = sfx_dump_evtlog,
};

static struct command sfx_expand_cap_cmd = {
	.name = "expand-cap",
	.help = "expand the last namespace capacity lossless",
	.fn = sfx_expand_cap,
};

static struct command sfx_status_cmd = {
	.name = "status",
	.help = "Retrieve the ScaleFlux status output, show it",
	.fn = sfx_status,
};

static struct command *commands[] = {
	&get_additional_smart_log_cmd,
	&get_lat_stats_log_cmd,
	&sfx_get_bad_block_cmd,
	&query_cap_info_cmd,
	&change_cap_cmd,
	&sfx_set_feature_cmd,
	&sfx_get_feature_cmd,
	&sfx_dump_evtlog_cmd,
	&sfx_expand_cap_cmd,
	&sfx_status_cmd,
	NULL,
};

static struct plugin plugin = {
	.name = NVME_PLUGIN_NAME,
	.desc = "ScaleFlux vendor specific extensions",
	.version = NVME_VERSION,
};

NVME_PLUGIN_INIT(register_plugin)
{
	plugin_add_group(&plugin, NULL, commands);
	register_extension(&plugin);
}
