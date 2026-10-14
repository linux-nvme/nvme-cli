// SPDX-License-Identifier: GPL-2.0-or-later
#include <libnvme.h>

#include <ccan/array_size/array_size.h>
#include <ccan/endian/endian.h>
#include <shared/hex-util.h>
#include <shared/int-util.h>
#include <shared/string-util.h>
#include <shared/uint128-util.h>
#include <shared/unaligned-util.h>
#include <shared/uuid-util.h>

#include "cleanup.h"
#include "nvme-json.h"
#include "nvme-print.h"
#include "ocp-fw-activation-history.h"
#include "ocp-hardware-component-log.h"
#include "ocp-nvme.h"
#include "ocp-print.h"
#include "ocp-smart-extended-log.h"
#include "ocp-telemetry-decode.h"
#include "ocp-types.h"
#include "ocp-utils.h"
#include "plugins/cmds-feat/feat-print.h"
#include "plugins/cmds-log/log-print.h"

#define array_add_obj json_array_add_value_object
#define array_add_str json_array_add_value_string

#define obj_add_array json_object_add_value_array
#define obj_add_int json_object_add_value_int
#define obj_add_obj json_object_add_value_object
#define obj_add_uint json_object_add_value_uint
#define obj_add_uint128 json_object_add_value_uint128
#define obj_add_uint64 json_object_add_value_uint64
#define obj_add_str json_object_add_value_string
#define obj_add_uint_02x json_object_add_uint_02x
#define obj_add_uint_0x json_object_add_uint_0x
#define obj_add_byte_array json_object_add_byte_array
#define obj_add_nprix64 json_object_add_nprix64
#define obj_add_uint_0nx json_object_add_uint_0nx
#define obj_add_0nprix64 json_object_add_0nprix64
#define obj_add_string json_object_add_string

static void d_json(unsigned char *buf, int len, int width, int group, struct json_object *array)
{
	int i;
	char ascii[32 + 1] = { 0 };

	assert(width < sizeof(ascii));

	for (i = 0; i < len; i++) {
		ascii[i % width] = (buf[i] >= '!' && buf[i] <= '~') ? buf[i] : '.';
		if (!((i + 1) % width)) {
			array_add_str(array, ascii);
			memset(ascii, 0, sizeof(ascii));
		}
	}

	if (strlen(ascii)) {
		ascii[i % width + 1] = '\0';
		array_add_str(array, ascii);
	}
}

static void obj_d(struct json_object *o, const char *k, unsigned char *buf, int len, int width,
		  int group)
{
	struct json_object *data = json_create_array();

	d_json(buf, len, width, group, data);
	obj_add_array(o, k, data);
}

static void obj_add_result(struct json_object *o, const char *v, ...)
{
	va_list ap;

	__cleanup_free char *value = NULL;

	va_start(ap, v);

	if (vasprintf(&value, v, ap) < 0)
		value = NULL;

	obj_add_str(o, "Result", value ? value : alloc_error);

	va_end(ap);
}

static void print_hwcomp_desc_json(struct hwcomp_desc_entry *e, struct json_object *r)
{
	__cleanup_free char *hw_comp_id = NULL;

	json_object_add_value_string(r, "Description",
				     hwcomp_id_to_string(le32_to_cpu(e->desc->id)));
	json_object_add_nprix64(r, "Date/Lot Size", e->date_lot_size);
	json_object_add_nprix64(r, "Additional Information Size", e->add_info_size);
	json_object_add_uint_0nx(r, "Identifier", le32_to_cpu(e->desc->id), 8);
	json_object_add_0nprix64(r, "Manufacture", le64_to_cpu(e->desc->mfg), 16);
	json_object_add_0nprix64(r, "Revision", le64_to_cpu(e->desc->rev), 16);
	json_object_add_0nprix64(r, "Manufacture Code", le64_to_cpu(e->desc->mfg_code), 16);
	json_object_add_byte_array(r, "Date/Lot Code", e->date_lot_code, e->date_lot_size);
	if (hwcomp_add_info_is_string(e)) {
		hw_comp_id = shr_buf2str((const char *)e->add_info, e->add_info_size);
		json_object_add_value_string(r,
				"Additional Information",
				hw_comp_id);
	} else {
		json_object_add_byte_array(r,
				"Additional Information",
				e->add_info,
				e->add_info_size);
	}
}

static void print_hwcomp_desc_list_json(struct json_object *r, struct hwcomp_desc_entry *e,
					bool list, int num)
{
	__cleanup_free char *k = NULL;

	if (asprintf(&k, "Component %d", num) < 0)
		return;

	if (list) {
		json_object_add_value_string(r, k,
					     hwcomp_id_to_string(le32_to_cpu(e->desc->id)));
		return;
	}

	print_hwcomp_desc_json(e, obj_create_array_obj(r, k));
}

static void print_hwcomp_descs_json(struct hwcomp_log *log, __u32 id,
				    bool list, struct json_object *r)
{
	struct hwcomp_desc_entry e;
	__u64 offset;
	int num = 1;

	for (offset = 0; hwcomp_desc_entry(log, offset, &e);
	     offset += e.desc_size) {
		if (!id || id == le32_to_cpu(e.desc->id))
			print_hwcomp_desc_list_json(r, &e, list, num++);
	}
}

static void json_hwcomp_log(struct hwcomp_log *log, __u32 id, bool list)
{
	struct json_object *r = json_create_object();

	json_object_add_uint_02x(r, "Log Identifier", OCP_LID_HWCOMP);
	json_object_add_uint_0x(r, "Log Page Version", le16_to_cpu(log->ver));
	json_object_add_byte_array(r, "Reserved2", log->rsvd2, ARRAY_SIZE(log->rsvd2));
	json_object_add_byte_array(r, "Log page GUID", log->guid, ARRAY_SIZE(log->guid));
	json_object_add_nprix64(r, "Hardware Component Log Size",
				(unsigned long long)log->desc_len);
	json_object_add_byte_array(r, "Reserved48", log->rsvd48, ARRAY_SIZE(log->rsvd48));
	print_hwcomp_descs_json(log, id, list,
				obj_create_array_obj(r, "Component Descriptions"));

	json_print(r);
}

static void json_fw_activation_history(const struct fw_activation_history *fw_history)
{
	struct json_object *root = json_create_object();

	json_object_add_value_uint(root, "log identifier", fw_history->log_id);
	json_object_add_value_uint(root, "valid entries", le32_to_cpu(fw_history->valid_entries));

	struct json_object *entries = json_create_array();

	for (int index = 0; index < le32_to_cpu(fw_history->valid_entries) &&
	     index < ARRAY_SIZE(fw_history->entries); index++) {
		const struct fw_activation_history_entry *entry = &fw_history->entries[index];
		struct json_object *entry_obj = json_create_object();

		json_object_add_value_uint(entry_obj, "version number", entry->ver_num);
		json_object_add_value_uint(entry_obj, "entry length", entry->entry_length);
		json_object_add_value_uint(entry_obj, "activation count",
					   le16_to_cpu(entry->activation_count));
		json_object_add_value_uint64(entry_obj, "timestamp",
					     int48_to_long(entry->ts.timestamp));
		json_object_add_value_uint(entry_obj, "power cycle count",
					   le64_to_cpu(entry->power_cycle_count));

		struct json_object *fw = json_object_new_string_len(entry->previous_fw,
								    sizeof(entry->previous_fw));

		json_object_add_value_object(entry_obj, "previous firmware", fw);

		fw = json_object_new_string_len(entry->new_fw, sizeof(entry->new_fw));

		json_object_add_value_object(entry_obj, "new firmware", fw);
		json_object_add_value_uint(entry_obj, "slot number", entry->slot_number);
		json_object_add_value_uint(entry_obj, "commit action type", entry->commit_action);
		json_object_add_value_uint(entry_obj, "result", le16_to_cpu(entry->result));

		json_array_add_value_object(entries, entry_obj);
	}

	json_object_add_value_array(root, "entries", entries);

	json_object_add_value_uint(root, "log page version",
				   le16_to_cpu(fw_history->log_page_version));

	char guid[2 * sizeof(fw_history->log_page_guid) + 3] = { 0 };

	snprintf(guid, sizeof(guid), "0x%016"PRIx64"%016"PRIx64"",
		 le64_to_cpu(fw_history->log_page_guid[1]),
		 le64_to_cpu(fw_history->log_page_guid[0]));
	json_object_add_value_string(root, "log page guid", guid);

	json_print_object(root, NULL);
	json_free_object(root);

	printf("\n");
}

static void json_smart_extended_log_v1(struct ocp_smart_extended_log *log)
{
	struct json_object *root;
	struct json_object *pmuw;
	struct json_object *pmur;
	uint16_t smart_log_ver = 0;
	uint16_t dssd_version = 0;
	char guid[40];
	char ascii_arr[65];

	root = json_create_object();
	pmuw = json_create_object();
	pmur = json_create_object();

	json_object_add_value_uint64(pmuw, "hi",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_written[8]));
	json_object_add_value_uint64(pmuw, "lo",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_written));
	json_object_add_value_object(root, "Physical media units written", pmuw);
	json_object_add_value_uint64(pmur, "hi",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_read[8]));
	json_object_add_value_uint64(pmur, "lo",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_read));
	json_object_add_value_object(root, "Physical media units read", pmur);
	json_object_add_value_uint64(root, "Bad user nand blocks - Raw",
		int48_to_long(log->bad_user_nand_blocks_raw));
	json_object_add_value_uint(root, "Bad user nand blocks - Normalized",
		le16_to_cpu(log->bad_user_nand_blocks_normalized));
	json_object_add_value_uint64(root, "Bad system nand blocks - Raw",
		int48_to_long(log->bad_system_nand_blocks_raw));
	json_object_add_value_uint(root, "Bad system nand blocks - Normalized",
		le16_to_cpu(log->bad_system_nand_blocks_normalized));
	json_object_add_value_uint64(root, "XOR recovery count",
		le64_to_cpu(log->xor_recovery_count));
	json_object_add_value_uint64(root, "Uncorrectable read error count",
		le64_to_cpu(log->uncorrectable_read_err_count));
	json_object_add_value_uint64(root, "Soft ecc error count",
		le64_to_cpu(log->soft_ecc_err_count));
	json_object_add_value_uint(root, "End to end detected errors",
		le32_to_cpu(log->end_to_end_detected_err));
	json_object_add_value_uint(root, "End to end corrected errors",
		le32_to_cpu(log->end_to_end_corrected_err));
	json_object_add_value_uint(root, "System data percent used",
		log->system_data_used_percent);
	json_object_add_value_uint64(root, "Refresh counts",
		int56_to_long(log->refresh_counts));
	json_object_add_value_uint(root, "Max User data erase counts",
		le32_to_cpu(log->user_data_erase_count_max));
	json_object_add_value_uint(root, "Min User data erase counts",
		le32_to_cpu(log->user_data_erase_count_min));
	json_object_add_value_uint(root, "Number of Thermal throttling events",
		log->thermal_throttling_event_count);
	json_object_add_value_uint(root, "Current throttling status",
		log->thermal_throttling_current_status);
	json_object_add_value_uint64(root, "PCIe correctable error count",
		le64_to_cpu(log->pcie_correctable_err_count));
	json_object_add_value_uint(root, "Incomplete shutdowns",
		le32_to_cpu(log->incomplete_shoutdowns));
	json_object_add_value_uint(root, "Percent free blocks",
		log->percent_free_blocks);
	json_object_add_value_uint(root, "Capacitor health",
		le16_to_cpu(log->capacitor_health));
	json_object_add_value_uint64(root, "Unaligned I/O",
		le64_to_cpu(log->unaligned_io));
	json_object_add_value_uint64(root, "Security Version Number",
		le64_to_cpu(log->security_version));
	json_object_add_value_uint64(root, "NUSE - Namespace utilization",
		le64_to_cpu(log->total_nuse));
	json_object_add_value_uint128(root, "PLP start count",
		le128_to_cpu(log->plp_start_count));
	json_object_add_value_uint128(root, "Endurance estimate",
		le128_to_cpu(log->endurance_estimate));
	smart_log_ver = le16_to_cpu(log->log_page_version);

	json_object_add_value_uint(root, "Log page version", smart_log_ver);

	memset((void *)guid, 0, 40);
	snprintf((char *)guid, sizeof(guid), "0x%016"PRIx64"%016"PRIx64"",
		 le64_to_cpu(*(uint64_t *)&log->log_page_guid[8]),
		 le64_to_cpu(*(uint64_t *)&log->log_page_guid));
	json_object_add_value_string(root, "Log page GUID", guid);

	switch (smart_log_ver) {
	case 0 ... 1:
		break;
	default:
	case 7:
		json_object_add_value_uint64(root,
			"PCIe uncorrectable error count",
			le64_to_cpu(log->pcie_uncorrectable_err_count));
		fallthrough;
	case 6:
		json_object_add_value_uint(root, "Form factor",
						log->form_factor);
		json_object_add_value_uint64(root, "Die use badnandblock raw",
			int48_to_long(log->die_in_use_bad_nand_block_raw));
		json_object_add_value_uint(root, "Die use badnandblock normal",
			le16_to_cpu(log->die_in_use_bad_nand_block_normalized));
		fallthrough;
	case 5:
		json_object_add_value_uint(root, "NVMe Over Pcie Errata Version",
						log->nvme_over_pcie_errate_version);
		json_object_add_value_uint(root, "NVMe Mi Errata Version",
						log->nvme_mi_errata_version);
		json_object_add_value_uint(root, "Total media dies",
						le16_to_cpu(log->total_media_dies));
		json_object_add_value_uint(root, "Total die failure tolerance",
						le16_to_cpu(log->total_die_failure_tolerance));
		json_object_add_value_uint(root, "Media dies offline",
						le16_to_cpu(log->media_dies_offline));
		json_object_add_value_uint(root, "Max temperature recorded",
						log->max_temperature_recorded);
		json_object_add_value_uint64(root, "Nand avg erase count",
						le64_to_cpu(log->nand_avg_erase_count));
		json_object_add_value_uint(root, "Command timeouts",
						le32_to_cpu(log->command_timeouts));
		json_object_add_value_uint(root, "Sys area program fail count raw",
						le32_to_cpu(log->sys_area_program_fail_count_raw));
		json_object_add_value_uint(root, "Sys area program fail count noralized",
						log->sys_area_program_fail_count_normalized);
		json_object_add_value_uint(root, "Sys area uncorrectable read count raw",
						le32_to_cpu(log->sys_area_uncorr_read_count_raw));
		json_object_add_value_uint(root, "Sys area uncorrectable read count noralized",
						log->sys_area_uncorr_read_count_normalized);
		json_object_add_value_uint(root, "Sys area erase fail count raw",
						le32_to_cpu(log->sys_area_erase_fail_count_raw));
		json_object_add_value_uint(root, "Sys area erase fail count noralized",
						log->sys_area_erase_fail_count_normalized);
		json_object_add_value_uint(root, "Max peak power capability",
						le16_to_cpu(log->max_peak_power_capability));
		json_object_add_value_uint(root, "Current max avg power",
						le16_to_cpu(log->current_max_avg_power));
		json_object_add_value_uint64(root, "Lifetime power consumed",
						int48_to_long(log->lifetime_power_consumed));
		snprintf(ascii_arr, sizeof(ascii_arr), "%.*s",
			 (int)sizeof(log->dssd_firmware_revision),
			 (char *)log->dssd_firmware_revision);
		json_object_add_value_string(root, "Dssd firmware revision", ascii_arr);
		json_object_add_value_string(root, "Dssd firmware build UUID",
						shr_uuid_to_string(log->dssd_firmware_build_uuid));
		snprintf(ascii_arr, sizeof(ascii_arr), "%.*s",
			 (int)sizeof(log->dssd_firmware_build_label),
			 (char *)log->dssd_firmware_build_label);
		json_object_add_value_string(root, "Dssd firmware build label", ascii_arr);
		fallthrough;
	case 4:
		json_object_add_value_uint(root, "NVMe Command Set Errata Version",
						log->nvme_cmdset_errata_version);
		json_object_add_value_uint(root, "Lowest Permitted Firmware Revision",
						le64_to_cpu(log->lowest_permitted_fw_rev));
		fallthrough;
	case 2 ... 3:
		json_object_add_value_uint(root, "Errata Version Field",
						log->dssd_errata_version);
		memcpy(&dssd_version, log->dssd_point_version, sizeof(dssd_version));
		json_object_add_value_uint(root, "Point Version Field",
						le16_to_cpu(dssd_version));
		memcpy(&dssd_version, log->dssd_minor_version, sizeof(dssd_version));
		json_object_add_value_uint(root, "Minor Version Field",
						le16_to_cpu(dssd_version));
		json_object_add_value_uint(root, "Major Version Field",
						log->dssd_major_version);
		json_object_add_value_uint(root, "NVMe Base Errata Version",
						log->nvme_base_errata_version);
		json_object_add_value_uint(root, "PCIe Link Retraining Count",
						le64_to_cpu(log->pcie_link_retaining_count));
		json_object_add_value_uint(root, "Power State Change Count",
						le64_to_cpu(log->power_state_change_count));
	}
	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static void json_smart_extended_log_v2(struct ocp_smart_extended_log *log)
{
	struct json_object *root;
	struct json_object *pmuw;
	struct json_object *pmur;
	uint16_t smart_log_ver = 0;
	uint16_t dssd_version = 0;
	char guid[40];
	char ascii_arr[65];

	root = json_create_object();
	pmuw = json_create_object();
	pmur = json_create_object();

	json_object_add_value_uint64(pmuw, "hi",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_written[8]));
	json_object_add_value_uint64(pmuw, "lo",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_written));
	json_object_add_value_object(root, "physical_media_units_written", pmuw);
	json_object_add_value_uint64(pmur, "hi",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_read[8]));
	json_object_add_value_uint64(pmur, "lo",
		le64_to_cpu(*(uint64_t *)&log->physical_media_units_read));
	json_object_add_value_object(root, "physical_media_units_read", pmur);
	json_object_add_value_uint64(root, "bad_user_nand_blocks_raw",
		int48_to_long(log->bad_user_nand_blocks_raw));
	json_object_add_value_uint(root, "bad_user_nand_blocks_normalized",
		le16_to_cpu(log->bad_user_nand_blocks_normalized));
	json_object_add_value_uint64(root, "bad_system_nand_blocks_raw",
		int48_to_long(log->bad_system_nand_blocks_raw));
	json_object_add_value_uint(root, "bad_system_nand_blocks_normalized",
		le16_to_cpu(log->bad_system_nand_blocks_normalized));
	json_object_add_value_uint64(root, "xor_recovery_count",
		le64_to_cpu(log->xor_recovery_count));
	json_object_add_value_uint64(root, "uncorrectable_read_errors",
		le64_to_cpu(log->uncorrectable_read_err_count));
	json_object_add_value_uint64(root, "soft_ecc_error_count",
		le64_to_cpu(log->soft_ecc_err_count));
	json_object_add_value_uint(root, "end_to_end_detected_errors",
		le32_to_cpu(log->end_to_end_detected_err));
	json_object_add_value_uint(root, "end_to_end_corrected_errors",
		le32_to_cpu(log->end_to_end_corrected_err));
	json_object_add_value_uint(root, "system_data_percent_used",
		log->system_data_used_percent);
	json_object_add_value_uint64(root, "refresh_count",
		int56_to_long(log->refresh_counts));
	json_object_add_value_uint(root, "max_user_data_erase_count",
		le32_to_cpu(log->user_data_erase_count_max));
	json_object_add_value_uint(root, "min_user_data_erase_count",
		le32_to_cpu(log->user_data_erase_count_min));
	json_object_add_value_uint(root, "thermal_throttling_events",
		log->thermal_throttling_event_count);
	json_object_add_value_uint(root, "current_throttling_status",
		log->thermal_throttling_current_status);
	json_object_add_value_uint64(root, "pcie_correctable_errors",
		le64_to_cpu(log->pcie_correctable_err_count));
	json_object_add_value_uint(root, "incomplete_shutdowns",
		le32_to_cpu(log->incomplete_shoutdowns));
	json_object_add_value_uint(root, "percent_free_blocks",
		log->percent_free_blocks);
	json_object_add_value_uint(root, "capacitor_health",
		le16_to_cpu(log->capacitor_health));
	json_object_add_value_uint64(root, "unaligned_io",
		le64_to_cpu(log->unaligned_io));
	json_object_add_value_uint64(root, "security_version_number",
		le64_to_cpu(log->security_version));
	json_object_add_value_uint64(root, "nuse_namespace_utilization",
		le64_to_cpu(log->total_nuse));
	json_object_add_value_uint128(root, "plp_start_count",
		le128_to_cpu(log->plp_start_count));
	json_object_add_value_uint128(root, "endurance_estimate",
		le128_to_cpu(log->endurance_estimate));
	smart_log_ver = le16_to_cpu(log->log_page_version);

	json_object_add_value_uint(root, "log_page_version", smart_log_ver);

	memset((void *)guid, 0, 40);
	snprintf((char *)guid, sizeof(guid), "0x%016"PRIx64"%016"PRIx64"",
		 le64_to_cpu(*(uint64_t *)&log->log_page_guid[8]),
		 le64_to_cpu(*(uint64_t *)&log->log_page_guid));
	json_object_add_value_string(root, "log_page_guid", guid);

	switch (smart_log_ver) {
	case 0 ... 1:
		break;
	default:
	case 7:
		json_object_add_value_uint64(root, "pcie_uncorrectable_errors",
			le64_to_cpu(log->pcie_uncorrectable_err_count));
		fallthrough;
	case 6:
		json_object_add_value_uint(root, "form_factor",
			log->form_factor);
		json_object_add_value_uint64(root, "die_in_use_bad_nand_block_raw",
			int48_to_long(log->die_in_use_bad_nand_block_raw));
		json_object_add_value_uint(root, "die_in_use_bad_nand_block_normalized",
			le16_to_cpu(log->die_in_use_bad_nand_block_normalized));
		fallthrough;
	case 5:
		json_object_add_value_uint(root, "nvme_over_pcie_errata_version",
						log->nvme_over_pcie_errate_version);
		json_object_add_value_uint(root, "nvme_mi_errata_version",
						log->nvme_mi_errata_version);
		json_object_add_value_uint(root, "total_media_dies",
						le16_to_cpu(log->total_media_dies));
		json_object_add_value_uint(root, "total_die_failure_tolerance",
						le16_to_cpu(log->total_die_failure_tolerance));
		json_object_add_value_uint(root, "media_dies_offline",
						le16_to_cpu(log->media_dies_offline));
		json_object_add_value_uint(root, "max_temperature_recorded",
						log->max_temperature_recorded);
		json_object_add_value_uint64(root, "nand_avg_erase_count",
						le64_to_cpu(log->nand_avg_erase_count));
		json_object_add_value_uint(root, "command_timeouts",
						le32_to_cpu(log->command_timeouts));
		json_object_add_value_uint(root, "sys_area_program_fail_count_raw",
						le32_to_cpu(log->sys_area_program_fail_count_raw));
		json_object_add_value_uint(root, "sys_area_program_fail_count_noralized",
						log->sys_area_program_fail_count_normalized);
		json_object_add_value_uint(root, "sys_area_uncorrectable_read_count_raw",
						le32_to_cpu(log->sys_area_uncorr_read_count_raw));
		json_object_add_value_uint(root, "sys_area_uncorrectable_read_count_noralized",
						log->sys_area_uncorr_read_count_normalized);
		json_object_add_value_uint(root, "sys_area_erase_fail_count_raw",
						le32_to_cpu(log->sys_area_erase_fail_count_raw));
		json_object_add_value_uint(root, "sys_area_erase_fail_count_noralized",
						log->sys_area_erase_fail_count_normalized);
		json_object_add_value_uint(root, "max_peak_power_capability",
						le16_to_cpu(log->max_peak_power_capability));
		json_object_add_value_uint(root, "current_max_avg_power",
						le16_to_cpu(log->current_max_avg_power));
		json_object_add_value_uint64(root, "lifetime_power_consumed",
						int48_to_long(log->lifetime_power_consumed));
		snprintf(ascii_arr, sizeof(ascii_arr), "%.*s",
			 (int)sizeof(log->dssd_firmware_revision),
			 (char *)log->dssd_firmware_revision);
		json_object_add_value_string(root, "dssd_firmware_revision", ascii_arr);
		json_object_add_value_string(root, "dssd_firmware_build_uuid",
						shr_uuid_to_string(log->dssd_firmware_build_uuid));
		snprintf(ascii_arr, sizeof(ascii_arr), "%.*s",
			 (int)sizeof(log->dssd_firmware_build_label),
			 (char *)log->dssd_firmware_build_label);
		json_object_add_value_string(root, "dssd_firmware_build_label", ascii_arr);
		fallthrough;
	case 4:
		json_object_add_value_uint(root, "nvme_command_set_errata_version",
						log->nvme_cmdset_errata_version);
		json_object_add_value_uint(root, "lowest_permitted_firmware_revision",
						le64_to_cpu(log->lowest_permitted_fw_rev));
		fallthrough;
	case 2 ... 3:
		json_object_add_value_uint(root, "errata_version_field",
						log->dssd_errata_version);
		memcpy(&dssd_version, log->dssd_point_version, sizeof(dssd_version));
		json_object_add_value_uint(root, "point_version_field",
						le16_to_cpu(dssd_version));
		memcpy(&dssd_version, log->dssd_minor_version, sizeof(dssd_version));
		json_object_add_value_uint(root, "minor_version_field",
						le16_to_cpu(dssd_version));
		json_object_add_value_uint(root, "major_version_field",
						log->dssd_major_version);
		json_object_add_value_uint(root, "nvme_base_errata_version",
						log->nvme_base_errata_version);
		json_object_add_value_uint(root, "pcie_link_retraining_count",
						le64_to_cpu(log->pcie_link_retaining_count));
		json_object_add_value_uint(root, "power_state_change_count",
						le64_to_cpu(log->power_state_change_count));
	}
	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static void json_smart_extended_log(struct ocp_smart_extended_log *log, unsigned int version)
{
	switch (version) {
	default:
	case 1:
		json_smart_extended_log_v1(log);
		break;
	case 2:
		json_smart_extended_log_v2(log);
	}
}
static void json_telemetry_log(const struct ocp_telemetry_logs *logs,
			       struct ocp_telemetry_parse_options *options)
{
	print_ocp_telemetry_json(logs, options);
}

static void json_c3_log(struct libnvme_transport_handle *hdl, struct ssd_latency_monitor_log *log_data)
{
	struct json_object *root;
	char ts_buf[128];
	char buf[128];
	int i, j;
	char *operation[3] = {"Trim", "Write", "Read"};
	__u16 log_page_version = le16_to_cpu(log_data->log_page_version);

	root = json_create_object();

	json_object_add_value_uint(root, "Feature Status",
		log_data->feature_status);
	json_object_add_value_string(root, "Latency Monitoring Feature",
		log_data->feature_status & C3_LMFE ? "Enabled" : "Disabled");
	json_object_add_value_string(root, "Active Latency Mode 1",
		log_data->feature_status & C3_ALCALM1S ?
		"Supported" : "Not Supported");
	json_object_add_value_string(root, "Active Measured Latency",
		log_data->feature_status & C3_AMLS ?
		"Supported" : "Not Supported");
	if (log_page_version == 0x5) {
		json_object_add_value_string(root,
			"Host Initiated Telemetry Format",
			log_data->feature_status & C3_HITFS ?
			"Supported" : "Not Supported");
	} else if (log_page_version >= 0x6) {
		json_object_add_value_string(root,
			"Latency Monitor Debug Part Human Readable",
			log_data->feature_status & C3_LMDPHRE ?
			"Enabled" : "Disabled");
		json_object_add_value_string(root,
			"Latency Monitor Debug Full Human Readable",
			log_data->feature_status & C3_LMDFHRE ?
			"Enabled" : "Disabled");
	}
	json_object_add_value_uint(root, "Active Bucket Timer",
		C3_ACTIVE_BUCKET_TIMER_INCREMENT *
		le16_to_cpu(log_data->active_bucket_timer));
	json_object_add_value_uint(root, "Active Bucket Timer Threshold",
		C3_ACTIVE_BUCKET_TIMER_INCREMENT *
		le16_to_cpu(log_data->active_bucket_timer_threshold));
	json_object_add_value_uint(root, "Active Threshold A",
		C3_ACTIVE_THRESHOLD_INCREMENT *
		(log_data->active_threshold_a + 1));
	json_object_add_value_uint(root, "Active Threshold B",
		C3_ACTIVE_THRESHOLD_INCREMENT *
		(log_data->active_threshold_b + 1));
	json_object_add_value_uint(root, "Active Threshold C",
		C3_ACTIVE_THRESHOLD_INCREMENT *
		(log_data->active_threshold_c + 1));
	json_object_add_value_uint(root, "Active Threshold D",
		C3_ACTIVE_THRESHOLD_INCREMENT *
		(log_data->active_threshold_d + 1));
	json_object_add_value_uint(root, "Active Latency Configuration",
		le16_to_cpu(log_data->active_latency_config));
	json_object_add_value_uint(root, "Active Latency Minimum Window",
		C3_MINIMUM_WINDOW_INCREMENT *
		log_data->active_latency_min_window);

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf), "Active Bucket Counter: Bucket %d",
			 i);
		for (j = 2; j >= 0; j--) {
			json_object_add_value_uint(bucket, operation[j],
				le32_to_cpu(log_data->active_bucket_counter[i][j+1]));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf),
			 "Active Latency Time Stamp: Bucket %d", i);
		for (j = 2; j >= 0; j--) {
			const struct nvme_timestamp *stamp =
				&log_data->active_latency_timestamp[3 - i][j];

			json_object_add_value_string(bucket, operation[j],
				ocp_c3_stamp_str(stamp, ts_buf, "NA"));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf), "Active Measured Latency: Bucket %d",
			 i);
		for (j = 2; j >= 0; j--) {
			json_object_add_value_uint(bucket, operation[j],
				le16_to_cpu(log_data->active_measured_latency[3-i][j]));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	json_object_add_value_uint(root, "Active Latency Stamp Units",
		le16_to_cpu(log_data->active_latency_stamp_units));

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf), "Static Bucket Counter: Bucket %d",
			 i);
		for (j = 2; j >= 0; j--) {
			json_object_add_value_uint(bucket, operation[j],
				le32_to_cpu(log_data->static_bucket_counter[i][j+1]));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf),
			 "Static Latency Time Stamp: Bucket %d", i);
		for (j = 2; j >= 0; j--) {
			const struct nvme_timestamp *stamp =
				&log_data->static_latency_timestamp[3 - i][j];

			json_object_add_value_string(bucket, operation[j],
				ocp_c3_stamp_str(stamp, ts_buf, "NA"));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	for (i = 0; i < C3_BUCKET_NUM; i++) {
		struct json_object *bucket;

		bucket = json_create_object();
		snprintf(buf, sizeof(buf), "Static Measured Latency: Bucket %d",
			 i);
		for (j = 2; j >= 0; j--) {
			json_object_add_value_uint(bucket, operation[j],
				le16_to_cpu(log_data->static_measured_latency[3-i][j]));
		}
		json_object_add_value_object(root, buf, bucket);
	}

	json_object_add_value_uint(root, "Static Latency Stamp Units",
		le16_to_cpu(log_data->static_latency_stamp_units));

	if (log_page_version >= 0x4) {
		for (i = ARRAY_SIZE(log_data->latency_monitor_debug_log_size) - 1;
			i > 0 && (log_data->latency_monitor_debug_log_size[i] == 0); i--)
			;
		shr_strscpy(buf, "0x", sizeof(buf));
		shr_bin_to_hex(buf + 2, sizeof(buf) - 2,
			       log_data->latency_monitor_debug_log_size, i + 1,
			       SHR_HEX_REVERSE);
		json_object_add_value_string(root, "Debug Telemetry Log Size", buf);
	}

	json_object_add_value_uint(root, "Debug Log Trigger Enable",
		le16_to_cpu(log_data->debug_log_trigger_enable));
	json_object_add_value_uint(root, "Debug Log Measured Latency",
		le16_to_cpu(log_data->debug_log_measured_latency));
	json_object_add_value_string(root, "Debug Log Latency Time Stamp",
		ocp_c3_stamp_str(&log_data->debug_log_latency_stamp, ts_buf,
				 "NA"));
	json_object_add_value_uint(root, "Debug Log Pointer",
		le16_to_cpu(log_data->debug_log_ptr));
	json_object_add_value_uint(root, "Debug Counter Trigger Source",
		le16_to_cpu(log_data->debug_log_counter_trigger));
	json_object_add_value_uint(root, "Debug Log Stamp Units",
		log_data->debug_log_stamp_units);
	json_object_add_value_uint(root, "Log Page Version", log_page_version);

	char guid[(GUID_LEN * 2) + 1];

	shr_bin_to_hex(guid, sizeof(guid), log_data->log_page_guid, GUID_LEN,
		       SHR_HEX_UPPER | SHR_HEX_REVERSE);

	json_object_add_value_string(root, "Log Page GUID", guid);

	json_print_object(root, NULL);
	printf("\n");

	json_free_object(root);
}

static void json_c5_log(struct libnvme_transport_handle *hdl, struct unsupported_requirement_log *log_data)
{
	int j;
	struct json_object *root;
	char unsup_req_list_str[40];
	char guid_buf[(GUID_LEN * 2) + 1];

	root = json_create_object();

	json_object_add_value_int(root, "Number Unsupported Req IDs",
				  le16_to_cpu(log_data->unsupported_count));

	memset((void *)unsup_req_list_str, 0, 40);
	for (j = 0; j < le16_to_cpu(log_data->unsupported_count) &&
		    j < ARRAY_SIZE(log_data->unsupported_req_list); j++) {
		char req[sizeof(log_data->unsupported_req_list[j]) + 1] = {};

		memcpy(req, log_data->unsupported_req_list[j],
		       sizeof(log_data->unsupported_req_list[j]));
		snprintf(unsup_req_list_str, sizeof(unsup_req_list_str),
			 "Unsupported Requirement List %d", j);
		json_object_add_value_string(root, unsup_req_list_str, req);
	}

	json_object_add_value_int(root, "Log Page Version",
				  le16_to_cpu(log_data->log_page_version));

	shr_bin_to_hex(guid_buf, sizeof(guid_buf), log_data->log_page_guid,
		       GUID_LEN, SHR_HEX_REVERSE);
	json_object_add_value_string(root, "Log page GUID", guid_buf);

	json_print_object(root, NULL);
	printf("\n");

	json_free_object(root);
}

static void json_c1_log(struct ocp_error_recovery_log_page *log_data)
{
	struct json_object *root;
	struct json_object *prev_ids;
	char key[32];
	int i;

	root = json_create_object();
	char guid[64];

	json_object_add_value_int(root, "Panic Reset Wait Time",
				  le16_to_cpu(log_data->panic_reset_wait_time));
	json_object_add_value_int(root, "Panic Reset Action", log_data->panic_reset_action);
	json_object_add_value_int(root, "Device Recovery Action 1",
				  log_data->device_recover_action_1);
	json_object_add_value_uint64(root, "Panic ID",
				     le64_to_cpu(log_data->panic_id));
	json_object_add_value_uint(root, "Device Capabilities",
				   le32_to_cpu(log_data->device_capabilities));
	json_object_add_value_int(root, "Vendor Specific Recovery Opcode",
				  log_data->vendor_specific_recovery_opcode);
	json_object_add_value_uint(root, "Vendor Specific Command CDW12",
				   le32_to_cpu(log_data->vendor_specific_command_cdw12));
	json_object_add_value_uint(root, "Vendor Specific Command CDW13",
				   le32_to_cpu(log_data->vendor_specific_command_cdw13));
	json_object_add_value_int(root, "Vendor Specific Command Timeout",
				  log_data->vendor_specific_command_timeout);
	json_object_add_value_int(root, "Device Recovery Action 2",
				  log_data->device_recover_action_2);
	json_object_add_value_int(root, "Device Recovery Action 2 Timeout",
				  log_data->device_recover_action_2_timeout);
	json_object_add_value_uint(root, "Panic Count", log_data->panic_count);
	prev_ids = json_create_object();
	for (i = 0; i < C1_PREV_PANIC_IDS_LENGTH; i++) {
		snprintf(key, sizeof(key), "Panic ID N-%d", i + 1);
		json_object_add_value_uint64(prev_ids, key,
			le64_to_cpu(log_data->prev_panic_id[i]));
	}
	json_object_add_value_object(root, "Previous Panic IDs", prev_ids);
	json_object_add_value_int(root, "Log Page Version",
				  le16_to_cpu(log_data->log_page_version));

	memset((void *)guid, 0, 64);
	snprintf((char *)guid, sizeof(guid), "0x%016"PRIx64"%016"PRIx64"",
		 shr_get_unaligned_le64(&log_data->log_page_guid[8]),
		 shr_get_unaligned_le64(&log_data->log_page_guid[0]));
	json_object_add_value_string(root, "Log page GUID", guid);

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static void json_c4_log(struct ocp_device_capabilities_log_page *log_data)
{
	struct json_object *root = json_create_object();
	__u16 log_page_version = le16_to_cpu(log_data->log_page_version);
	char guid[64];
	int i;

	json_object_add_value_int(root, "PCI Express Ports", le16_to_cpu(log_data->pcie_exp_port));
	json_object_add_value_int(root, "OOB Management Support",
				  le16_to_cpu(log_data->oob_management_support));
	json_object_add_value_int(root, "Write Zeroes Command Support",
				  le16_to_cpu(log_data->wz_cmd_support));
	json_object_add_value_int(root, "Sanitize Command Support",
				  le16_to_cpu(log_data->sanitize_cmd_support));
	json_object_add_value_int(root, "Dataset Management Command Support",
				  le16_to_cpu(log_data->dsm_cmd_support));
	json_object_add_value_int(root, "Write Uncorrectable Command Support",
				  le16_to_cpu(log_data->wu_cmd_support));
	json_object_add_value_int(root, "Fused Operation Support",
				  le16_to_cpu(log_data->fused_operation_support));
	json_object_add_value_int(root, "Minimum Valid DSSD Power State",
				  le16_to_cpu(log_data->min_valid_dssd_pwr_state));
	for (i = 0; i <= 127; i++)
		json_object_add_value_int(root, "DSSD Power State Descriptors",
					  log_data->dssd_pwr_state_desc[i]);
	if (log_page_version >= 0x2) {
		__u16 fips = le16_to_cpu(log_data->fips_140_validation);

		json_object_add_value_int(root, "FIPS 140 Validation", fips);
		json_object_add_value_string(root, "FIPS 140 Validation Status",
					     ocp_c4_fips_140_status(fips));
	}
	if (log_page_version >= 0x3) {
		char events[C4_INJECTABLE_EVENTS_STR_LEN];
		__u16 format = le16_to_cpu(log_data->tel_lm_data_format_support);

		ocp_c4_injectable_events_str(log_data, events, sizeof(events));
		json_object_add_value_string(root, "Injectable Event Support Bitmap", events);
		json_object_add_value_int(root,
					  "Telemetry and Latency Monitoring Data Format Support",
					  format);
		json_object_add_value_string(root, "Latency Monitor Debug Full Human Readable",
					     format & C4_DCLP15_LMDFHRS ?
					     "Supported" : "Not Supported");
		json_object_add_value_string(root, "Latency Monitor Debug Part Human Readable",
					     format & C4_DCLP15_LMDPHRS ?
					     "Supported" : "Not Supported");
		json_object_add_value_string(root, "Telemetry Vendor Data Full Human Readable",
					     format & C4_DCLP15_TVDFHRSPT ?
					     "Supported" : "Not Supported");
		json_object_add_value_string(root, "Telemetry Vendor Data Part Human Readable",
					     format & C4_DCLP15_TVDPHRSPT ?
					     "Supported" : "Not Supported");
	}
	json_object_add_value_int(root, "Log Page Version", log_page_version);

	memset((void *)guid, 0, 64);
	snprintf((char *)guid, sizeof(guid), "0x%016"PRIx64"%016"PRIx64"",
		 shr_get_unaligned_le64(&log_data->log_page_guid[8]),
		 shr_get_unaligned_le64(&log_data->log_page_guid[0]));
	json_object_add_value_string(root, "Log page GUID", guid);

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

/*
 * Append the @n bytes at @data to the string in @buf, each as a hex or
 * decimal number without padding, as the reserved fields were printed.
 */
static void concat_bytes(char *buf, size_t size, const __u8 *data, int n,
			 bool hex)
{
	size_t len = strnlen(buf, size);
	int i;

	for (i = 0; i < n; i++)
		shr_snprintf_append(buf, size, &len, hex ? "%x" : "%d",
				    data[i]);
}

/* Array lengths need to be doubled + 2 to handle
 * conversion to null terminated strings
 */
#define RESERVED_ARRAY_LEN 98   /* (2*48) + 2       */
#define GUID_BUFFER_LEN 34      /* (2*GUID_LEN) + 2 */
/* Add one additional space for the null terminating char */
#define FIFO_ARRAY_LEN 17

static void json_c9_log(struct telemetry_str_log_format *log_data, __u8 *log_data_buf,
			size_t total_log_page_size)
{
	struct json_object *root = json_create_object();
	char res_arr[RESERVED_ARRAY_LEN];
	char guid_buf[GUID_BUFFER_LEN];
	char fifo_arr[FIFO_ARRAY_LEN];
	char buf[128];
	__u64 sits = le64_to_cpu(log_data->sits);
	__u64 sitsz = le64_to_cpu(log_data->sitsz);
	__u64 ests = le64_to_cpu(log_data->ests);
	__u64 estsz = le64_to_cpu(log_data->estsz);
	__u64 vu_eve_sts = le64_to_cpu(log_data->vu_eve_sts);
	__u64 vu_eve_st_sz = le64_to_cpu(log_data->vu_eve_st_sz);
	__u64 ascts = le64_to_cpu(log_data->ascts);
	__u64 asctsz = le64_to_cpu(log_data->asctsz);
	struct statistics_id_str_table_entry stat_entry;
	struct event_id_str_table_entry eve_entry;
	struct vu_event_id_str_table_entry vu_eve_entry;
	/* nvme_show_error() would emit a second JSON document, so errors go in this one */
	struct json_object *errors = json_create_array();
	__u64 entries = 0, i;
	__u8 *table;

	json_object_add_value_int(root, "Log Page Version",
				  le16_to_cpu(log_data->log_page_version));

	res_arr[0] = '\0';
	concat_bytes(res_arr, sizeof(res_arr), log_data->reserved1, 15, true);
	json_object_add_value_string(root, "Reserved 1", res_arr);

	shr_bin_to_hex(guid_buf, sizeof(guid_buf), log_data->log_page_guid,
		       GUID_LEN, SHR_HEX_REVERSE);
	json_object_add_value_string(root, "Log page GUID", guid_buf);

	json_object_add_value_int(root, "Telemetry String Log Size", le64_to_cpu(log_data->sls));

	res_arr[0] = '\0';
	concat_bytes(res_arr, sizeof(res_arr), log_data->reserved2, 24, true);
	json_object_add_value_string(root, "Reserved 2", res_arr);

	json_object_add_value_int(root, "Statistics Identifier String Table Start",
				  le64_to_cpu(log_data->sits));
	json_object_add_value_int(root, "Statistics Identifier String Table Size",
				  le64_to_cpu(log_data->sitsz));
	json_object_add_value_int(root, "Event String Table Start", le64_to_cpu(log_data->ests));
	json_object_add_value_int(root, "Event String Table Size", le64_to_cpu(log_data->estsz));
	json_object_add_value_int(root, "VU Event String Table Start",
				  le64_to_cpu(log_data->vu_eve_sts));
	json_object_add_value_int(root, "VU Event String Table Size",
				  le64_to_cpu(log_data->vu_eve_st_sz));
	json_object_add_value_int(root, "ASCII Table Start",
				  le64_to_cpu(log_data->ascts));
	json_object_add_value_int(root, "ASCII Table Size",
				  le64_to_cpu(log_data->asctsz));

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo1, sizeof(log_data->fifo1));
	json_object_add_value_string(root, "FIFO 1 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo2, sizeof(log_data->fifo2));
	json_object_add_value_string(root, "FIFO 2 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo3, sizeof(log_data->fifo3));
	json_object_add_value_string(root, "FIFO 3 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo4, sizeof(log_data->fifo4));
	json_object_add_value_string(root, "FIFO 4 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo5, sizeof(log_data->fifo5));
	json_object_add_value_string(root, "FIFO 5 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo6, sizeof(log_data->fifo6));
	json_object_add_value_string(root, "FIFO 6 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo7, sizeof(log_data->fifo7));
	json_object_add_value_string(root, "FIFO 7 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo8, sizeof(log_data->fifo8));
	json_object_add_value_string(root, "FIFO 8 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo9, sizeof(log_data->fifo9));
	json_object_add_value_string(root, "FIFO 9 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo10, sizeof(log_data->fifo10));
	json_object_add_value_string(root, "FIFO 10 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo11, sizeof(log_data->fifo11));
	json_object_add_value_string(root, "FIFO 11 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo12, sizeof(log_data->fifo12));
	json_object_add_value_string(root, "FIFO 12 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo13, sizeof(log_data->fifo13));
	json_object_add_value_string(root, "FIFO 13 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo14, sizeof(log_data->fifo14));
	json_object_add_value_string(root, "FIFO 14 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo15, sizeof(log_data->fifo15));
	json_object_add_value_string(root, "FIFO 15 ASCII String", fifo_arr);

	memset(fifo_arr, 0, sizeof(fifo_arr));
	memcpy(fifo_arr, log_data->fifo16, sizeof(log_data->fifo16));
	json_object_add_value_string(root, "FIFO 16 ASCII String", fifo_arr);

	res_arr[0] = '\0';
	concat_bytes(res_arr, sizeof(res_arr), log_data->reserved3, 48, true);
	json_object_add_value_string(root, "Reserved 3", res_arr);

	table = ocp_string_table(log_data_buf, total_log_page_size, sits, sitsz,
				 sizeof(stat_entry), &entries);
	if (sitsz && !table) {
		array_add_str(errors, "Statistics Identifier String Table exceeds the log page");
	} else if (sitsz) {
		struct json_object *stat_table = json_create_object();

		for (i = 0; i < entries; i++) {
			struct json_object *entry = json_create_object();

			memcpy(&stat_entry, table + i * sizeof(stat_entry), sizeof(stat_entry));
			json_object_add_value_uint(entry, "Vendor Specific Statistic Identifier",
						   le16_to_cpu(stat_entry.vs_si));
			json_object_add_value_uint(entry, "Reserved", stat_entry.reserved1);
			json_object_add_value_uint(entry, "ASCII ID Length",
						   stat_entry.ascii_id_len);
			json_object_add_value_uint(entry, "ASCII ID offset",
						   le64_to_cpu(stat_entry.ascii_id_ofst));
			json_object_add_value_uint(entry, "Reserved2",
						   le32_to_cpu(stat_entry.reserved2));
			snprintf(buf, sizeof(buf),
				 "Statistics Identifier String Table %"PRIu64,
				 (uint64_t)i);
			json_object_add_value_object(stat_table, buf, entry);
		}

		json_object_add_value_object(root, "Statistics Identifier String Table",
					     stat_table);
	}

	table = ocp_string_table(log_data_buf, total_log_page_size, ests, estsz,
				 sizeof(eve_entry), &entries);
	if (estsz && !table) {
		array_add_str(errors, "Event String Table exceeds the log page");
	} else if (estsz) {
		struct json_object *eve_table = json_create_object();

		for (i = 0; i < entries; i++) {
			struct json_object *entry = json_create_object();

			memcpy(&eve_entry, table + i * sizeof(eve_entry), sizeof(eve_entry));
			json_object_add_value_int(entry, "Debug Event Class",
						  eve_entry.deb_eve_class);
			json_object_add_value_int(entry, "Event Identifier",
						  le16_to_cpu(eve_entry.ei));
			json_object_add_value_int(entry, "ASCII ID Length",
						  eve_entry.ascii_id_len);
			json_object_add_value_int(entry, "ASCII ID offset",
						  le64_to_cpu(eve_entry.ascii_id_ofst));
			json_object_add_value_int(entry, "Reserved",
						  le32_to_cpu(eve_entry.reserved2));
			snprintf(buf, sizeof(buf),
				 "Event Identifier String Table Entry %"PRIu64,
				 (uint64_t)i);
			json_object_add_value_object(eve_table, buf, entry);
		}
		json_object_add_value_object(root, "Event Identifier String Table Entry",
					     eve_table);
	}

	table = ocp_string_table(log_data_buf, total_log_page_size, vu_eve_sts, vu_eve_st_sz,
				 sizeof(vu_eve_entry), &entries);
	if (vu_eve_st_sz && !table) {
		array_add_str(errors, "VU Event String Table exceeds the log page");
	} else if (vu_eve_st_sz) {
		struct json_object *vu_eve_table = json_create_object();

		for (i = 0; i < entries; i++) {
			struct json_object *entry = json_create_object();

			memcpy(&vu_eve_entry, table + i * sizeof(vu_eve_entry),
			       sizeof(vu_eve_entry));
			json_object_add_value_int(entry, "Debug Event Class",
						  vu_eve_entry.deb_eve_class);
			json_object_add_value_int(entry, "VU Event Identifier",
						  le16_to_cpu(vu_eve_entry.vu_ei));
			json_object_add_value_int(entry, "ASCII ID Length",
						  vu_eve_entry.ascii_id_len);
			json_object_add_value_int(entry, "ASCII ID offset",
						  le64_to_cpu(vu_eve_entry.ascii_id_ofst));
			json_object_add_value_int(entry, "Reserved",
						  le32_to_cpu(vu_eve_entry.reserved));
			snprintf(buf, sizeof(buf),
				 "VU Event Identifier String Table Entry %llu",
				 (unsigned long long)i);
			json_object_add_value_object(vu_eve_table, buf, entry);
		}
		json_object_add_value_object(root, "VU Event Identifier String Table Entry",
					     vu_eve_table);
	}

	if (asctsz && !ocp_c9_table_fits(ascts, asctsz, total_log_page_size)) {
		array_add_str(errors, "ASCII Table exceeds the log page");
	} else if (asctsz) {
		/* Sized, not NUL-terminated: padding between strings is part of the table. */
		json_object_add_value_object(root, "ASCII Table",
			json_object_new_string_len((const char *)log_data_buf + ascts * 4,
						   (int)(asctsz * 4)));
	}

	if (json_object_array_length(errors))
		json_object_add_value_array(root, "Errors", errors);
	else
		json_free_object(errors);

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static void json_c7_log_v3(const void *page)
{
	const struct tcg_configuration_log_v3 *log_data = page;
	struct json_object *root = json_create_object();
	char guid_buf[(GUID_LEN * 2) + 1];

	json_object_add_value_int(root, "State", log_data->state);
	json_object_add_value_uint(root, "Locking SP Activation Count",
				   le16_to_cpu(log_data->locking_sp_act_count));
	json_object_add_value_uint(root, "Tper Revert Count",
				   le16_to_cpu(log_data->type_rev_count));
	json_object_add_value_uint(root, "Locking SP Revert Count",
				   le16_to_cpu(log_data->locking_sp_rev_count));
	json_object_add_value_uint(root, "Number of Locking Objects",
				   le16_to_cpu(log_data->no_of_locking_obj));
	json_object_add_value_uint(root, "Number of Single User Mode Locking Objects",
				   le16_to_cpu(log_data->no_of_single_um_locking_obj));
	json_object_add_value_uint(root, "Number of Range Provisioned Locking Objects",
				   le16_to_cpu(log_data->no_of_range_prov_locking_obj));
	json_object_add_value_uint(root, "Number of Namespace Provisioned Locking Objects",
				   le16_to_cpu(log_data->no_of_ns_prov_locking_obj));
	json_object_add_value_uint(root, "Number of Read Locked Locking Objects",
				   le16_to_cpu(log_data->no_of_read_lock_locking_obj));
	json_object_add_value_uint(root, "Number of Write Locked Locking Objects",
				   le16_to_cpu(log_data->no_of_write_lock_locking_obj));
	json_object_add_value_uint(root, "Number of Read Unlocked Locking Objects",
				   le16_to_cpu(log_data->no_of_read_unlock_locking_obj));
	json_object_add_value_uint(root, "Number of Write Unlocked Locking Objects",
				   le16_to_cpu(log_data->no_of_write_unlock_locking_obj));
	json_object_add_value_uint(root, "SID Authentication Try Count",
				   le32_to_cpu(log_data->sid_auth_try_count));
	json_object_add_value_uint(root, "SID Authentication Try Limit",
				   le32_to_cpu(log_data->sid_auth_try_limit));
	json_object_add_value_uint(root, "Programmatic TCG Reset Count",
				   le32_to_cpu(log_data->pro_tcg_rc));
	json_object_add_value_uint(root, "Programmatic Reset Lock Count",
				   le32_to_cpu(log_data->pro_rlc));
	json_object_add_value_uint(root, "TCG Error Count", le32_to_cpu(log_data->tcg_ec));
	json_object_add_value_uint(root,
		"Number of Namespace Provisioned Locking Objects Extended",
		le16_to_cpu(log_data->no_of_ns_prov_locking_obj_ext));
	json_object_add_value_int(root, "Log Page Version",
				  le16_to_cpu(log_data->log_page_version));

	shr_bin_to_hex(guid_buf, sizeof(guid_buf), log_data->log_page_guid,
		       GUID_LEN, SHR_HEX_REVERSE);
	json_object_add_value_string(root, "Log page GUID", guid_buf);

	json_print_object(root, NULL);
	printf("\n");

	json_free_object(root);
}

static void json_c7_log(struct libnvme_transport_handle *hdl, struct tcg_configuration_log *log_data)
{
	struct json_object *root;
	char guid_buf[(GUID_LEN * 2) + 1];
	/*
	 * rsvd38 holds 456 __u8 values printed as decimal (up to 3 digits
	 * each), preceded on log_page_version == 1 by two more __u8 values
	 * (up to 3 digits each) from no_of_ns_prov_locking_obj_ext, plus NUL.
	 */
	char res_arr[456 * 3 + 2 * 3 + 1];
	__u16 log_page_version = le16_to_cpu(log_data->log_page_version);

	if (log_page_version >= 3) {
		json_c7_log_v3(log_data);
		return;
	}

	root = json_create_object();

	json_object_add_value_int(root, "State", log_data->state);
	res_arr[0] = '\0';
	concat_bytes(res_arr, sizeof(res_arr), log_data->rsvd1, 3, false);
	json_object_add_value_string(root, "Reserved1", res_arr);
	json_object_add_value_int(root, "Locking SP Activation Count",
				  log_data->locking_sp_act_count);
	json_object_add_value_int(root, "Tper Revert Count",
				  log_data->type_rev_count);
	json_object_add_value_int(root, "Locking SP Revert Count",
				  log_data->locking_sp_rev_count);
	json_object_add_value_int(root, "Number of Locking Objects",
				  log_data->no_of_locking_obj);
	json_object_add_value_int(root, "Number of Single User Mode Locking Objects",
				  log_data->no_of_single_um_locking_obj);
	json_object_add_value_int(root, "Number of Range Provisioned Locking Objects",
				  log_data->no_of_range_prov_locking_obj);
	json_object_add_value_int(root, "Number of Namespace Provisioned Locking Objects",
				  log_data->no_of_ns_prov_locking_obj);
	json_object_add_value_int(root, "Number of Read Locked Locking Objects",
				  log_data->no_of_read_lock_locking_obj);
	json_object_add_value_int(root, "Number of Write Locked Locking Objects",
				  log_data->no_of_write_lock_locking_obj);
	json_object_add_value_int(root, "Number of Read Unlocked Locking Objects",
				  log_data->no_of_read_unlock_locking_obj);
	json_object_add_value_int(root, "Number of Write Unlocked Locking Objects",
				  log_data->no_of_write_unlock_locking_obj);
	json_object_add_value_int(root, "Reserved2", log_data->rsvd15);

	json_object_add_value_uint(root, "SID Authentication Try Count",
				   le32_to_cpu(log_data->sid_auth_try_count));
	json_object_add_value_uint(root, "SID Authentication Try Limit",
				   le32_to_cpu(log_data->sid_auth_try_limit));
	json_object_add_value_uint(root, "Programmatic TCG Reset Count",
				   le32_to_cpu(log_data->pro_tcg_rc));
	json_object_add_value_uint(root, "Programmatic Reset Lock Count",
				   le32_to_cpu(log_data->pro_rlc));
	json_object_add_value_uint(root, "TCG Error Count",
				   le32_to_cpu(log_data->tcg_ec));

	res_arr[0] = '\0';
	if (log_page_version == 1) {
		concat_bytes(res_arr, sizeof(res_arr),
			     (__u8 *)&log_data->no_of_ns_prov_locking_obj_ext,
			     2, false);
	} else {
		json_object_add_value_uint(root,
			"Number of Namespace Provisioned Locking Objects Extended",
			le16_to_cpu(log_data->no_of_ns_prov_locking_obj_ext));
	}

	concat_bytes(res_arr, sizeof(res_arr), log_data->rsvd38, 456, false);
	json_object_add_value_string(root, "Reserved3", res_arr);

	json_object_add_value_int(root, "Log Page Version", log_page_version);

	shr_bin_to_hex(guid_buf, sizeof(guid_buf), log_data->log_page_guid,
		       GUID_LEN, SHR_HEX_REVERSE);
	json_object_add_value_string(root, "Log page GUID", guid_buf);

	json_print_object(root, NULL);
	printf("\n");

	json_free_object(root);
}

static void pel_tcg_activity_event(void *pevent_log_info, __u32 offset,
				   struct json_object *valid_attrs)
{
	__u16 vsedl;
	struct nvme_vs_event_desc *vs_desc;
	struct tcg_activity_event_data *tcg_event_data;
	struct json_object *tcg_event_obj = json_create_object();

	vs_desc = pevent_log_info + offset;
	tcg_event_data = (struct tcg_activity_event_data *)(vs_desc + 1);
	vsedl = le16_to_cpu(vs_desc->vsedl);

	/* Only one descriptor (0) defined for the TCG Activity Event */
	json_object_add_value_uint(tcg_event_obj, "vendor_specific_event_descriptor",
				   0);
	json_object_add_value_uint(tcg_event_obj, "vendor_specific_event_code",
				   le16_to_cpu(vs_desc->vsec));
	json_object_add_value_uint(tcg_event_obj, "vendor_specific_event_data_type",
				   vs_desc->vsedt);
	json_object_add_value_uint(tcg_event_obj, "vendor_specific_event_uindex",
				   vs_desc->uidx);
	json_object_add_value_uint(tcg_event_obj, "vendor_specific_event_data_length",
				   vsedl);
	json_object_add_value_uint(tcg_event_obj, "tcg_command_count",
				   le32_to_cpu(tcg_event_data->tcg_command_count));
	json_object_add_value_uint64(tcg_event_obj, "invoking_id",
				     le64_to_cpu(tcg_event_data->invoking_id));
	json_object_add_value_uint64(tcg_event_obj, "method_id",
				     le64_to_cpu(tcg_event_data->method_id));
	json_object_add_value_uint(tcg_event_obj, "com_id",
				   le16_to_cpu(tcg_event_data->com_id));
	json_object_add_value_uint(tcg_event_obj, "protocol_id",
				   tcg_event_data->protocol_id);
	json_object_add_value_uint(tcg_event_obj, "status",
				   tcg_event_data->status);
	json_object_add_value_uint(tcg_event_obj, "process_time",
				   le16_to_cpu(tcg_event_data->process_time));
	obj_d(tcg_event_obj, "tcg_activity_specific_context",
	      (void *)tcg_event_data->tcg_activity_specific_context, 10, 16, 1);

	json_object_add_value_object(valid_attrs, "tcg_activity_event_data",
				     tcg_event_obj);
}

static void json_pevent_entry(void *pevent_log_info, __u8 action, __u32 size, const char *devname,
			      __u32 offset, struct json_object *valid)
{
	int i;
	__u16 vsil, el;
	__u32 data_len;
	struct nvme_persistent_event_log *pevent_log_head = pevent_log_info;
	struct nvme_persistent_event_entry *pevent_entry_head;
	struct json_object *valid_attrs;

	for (i = 0; i < le32_to_cpu(pevent_log_head->tnev); i++) {
		pevent_entry_head = nvme_pel_event(pevent_log_info, size,
						   offset);
		if (!pevent_entry_head)
			break;

		vsil = le16_to_cpu(pevent_entry_head->vsil);
		el = le16_to_cpu(pevent_entry_head->el);

		valid_attrs = json_create_object();

		obj_add_uint(valid_attrs, "event_number", i);
		obj_add_str(valid_attrs, "event_type",
			    nvme_pel_event_to_string(pevent_entry_head->etype));
		obj_add_uint(valid_attrs, "event_type_rev", pevent_entry_head->etype_rev);
		obj_add_uint(valid_attrs, "event_header_len", pevent_entry_head->ehl);
		obj_add_uint(valid_attrs, "event_header_additional_info", pevent_entry_head->ehai);
		obj_add_uint(valid_attrs, "ctrl_id", le16_to_cpu(pevent_entry_head->cntlid));
		obj_add_uint64(valid_attrs, "event_time_stamp",
			       le64_to_cpu(pevent_entry_head->ets));
		obj_add_uint(valid_attrs, "port_id", le16_to_cpu(pevent_entry_head->pelpid));
		obj_add_uint(valid_attrs, "vu_info_len", vsil);
		obj_add_uint(valid_attrs, "event_len", el);

		if (vsil)
			obj_d(valid_attrs, "vs_info_bin",
			      (void *)pevent_entry_head +
			      pevent_entry_head->ehl + 3, vsil, 16, 1);

		offset += pevent_entry_head->ehl + vsil + 3;

		__cleanup_free void *data =
			nvme_pel_event_data(pevent_log_info, offset,
					    el - vsil, &data_len);

		if (!data) {
			array_add_obj(valid, valid_attrs);
			break;
		}

		switch (pevent_entry_head->etype) {
		case NVME_PEL_SMART_HEALTH_EVENT:
			nvme_json_pel_smart_health(data, 0,
						   valid_attrs);
			break;
		case NVME_PEL_FW_COMMIT_EVENT:
			nvme_json_pel_fw_commit(data, 0,
						valid_attrs);
			break;
		case NVME_PEL_TIMESTAMP_EVENT:
			nvme_json_pel_timestamp(data, 0,
						valid_attrs);
			break;
		case NVME_PEL_POWER_ON_RESET_EVENT:
			nvme_json_pel_power_on_reset(data, 0, valid_attrs,
						     pevent_entry_head->vsil,
						     pevent_entry_head->el,
						     data_len);
			break;
		case NVME_PEL_NSS_HW_ERROR_EVENT:
			nvme_json_pel_nss_hw_error(data, 0,
						   valid_attrs);
			break;
		case NVME_PEL_CHANGE_NS_EVENT:
			nvme_json_pel_change_ns(data, 0, valid_attrs);
			break;
		case NVME_PEL_FORMAT_START_EVENT:
			nvme_json_pel_format_start(data, 0, valid_attrs);
			break;
		case NVME_PEL_FORMAT_COMPLETION_EVENT:
			nvme_json_pel_format_completion(data, 0, valid_attrs);
			break;
		case NVME_PEL_SANITIZE_START_EVENT:
			nvme_json_pel_sanitize_start(data, 0, valid_attrs);
			break;
		case NVME_PEL_SANITIZE_COMPLETION_EVENT:
			nvme_json_pel_sanitize_completion(data, 0, valid_attrs);
			break;
		case NVME_PEL_SET_FEATURE_EVENT:
			nvme_json_pel_set_feature(data, el - vsil,
						  valid_attrs);
			break;
		case NVME_PEL_TELEMETRY_CRT:
			nvme_json_pel_telemetry_crt(data, 0, valid_attrs,
						    el - vsil, data_len);
			break;
		case NVME_PEL_THERMAL_EXCURSION_EVENT:
			nvme_json_pel_thermal_excursion(data, 0, valid_attrs);
			break;
		case NVME_PEL_VENDOR_SPECIFIC_EVENT:
			if (ocp_is_tcg_activity_event(pevent_entry_head, el,
						      vsil))
				pel_tcg_activity_event(data, 0,
						       valid_attrs);
			else
				nvme_json_pel_vendor_specific_event(data,
							    0, el - vsil,
							    valid_attrs);
			break;
		default:
			break;
		}

		array_add_obj(valid, valid_attrs);
		offset += el - vsil;
	}
}

static void json_persistent_event_log(void *pevent_log_info, __u8 action,
				      __u32 size, const char *devname)
{
	struct json_object *r = json_create_object();
	struct json_object *valid;
	__u32 offset = sizeof(struct nvme_persistent_event_log);

	if (size >= offset) {
		valid = json_create_array();
		nvme_json_pevent_log_head(pevent_log_info, r);
		json_pevent_entry(pevent_log_info, action, size, devname, offset, valid);
		obj_add_array(r, "list_of_event_entries", valid);
	} else {
		obj_add_result(r, "No log data can be shown with this log len at least " \
			       "512 bytes is required or can be 0 to read the complete " \
			       "log page after context established");
	}

	json_print(r);
}

static void json_telemetry_profile_feature(__u64 result, __u8 sel)
{
	struct json_object *root = json_create_object();
	__u32 dw0 = (__u32)result;

	json_object_add_value_string(root, "Select",
				     nvme_select_to_string(sel));
	obj_add_uint64(root, "Value", result);
	obj_add_uint(root, "Telemetry Profile Selected",
		     OCP_GET(dw0, TEL_PROFILE_TPS));
	obj_add_uint(root, "Telemetry Vendor Data Full Human Readable",
		     OCP_GET(dw0, TEL_PROFILE_TVDFHRSS));

	json_print_object(root, NULL);
	printf("\n");
	json_free_object(root);
}

static struct ocp_print_ops json_print_ops = {
	.hwcomp_log = json_hwcomp_log,
	.fw_act_history = json_fw_activation_history,
	.persistent_event_log = json_persistent_event_log,
	.smart_extended_log = json_smart_extended_log,
	.telemetry_log = json_telemetry_log,
	.c3_log = json_c3_log,
	.c5_log = json_c5_log,
	.c1_log = json_c1_log,
	.c4_log = json_c4_log,
	.c9_log = json_c9_log,
	.c7_log = json_c7_log,
	.telemetry_profile_feature = json_telemetry_profile_feature,
};

struct ocp_print_ops *ocp_get_json_print_ops(nvme_print_flags_t flags)
{
	json_print_ops.flags = flags;
	return &json_print_ops;
}
