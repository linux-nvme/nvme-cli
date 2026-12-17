// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * Compile-time layout checks for packed NVMe structures.
 */

#include <stddef.h>
#include <libnvme.h>

_Static_assert(sizeof(struct nvme_id_ctrl) == 4096,
	       "nvme_id_ctrl size");
_Static_assert(offsetof(struct nvme_id_ctrl, vsen1) == 406,
	       "nvme_id_ctrl.vsen1");
_Static_assert(offsetof(struct nvme_id_ctrl, vsen2) == 410,
	       "nvme_id_ctrl.vsen2");
_Static_assert(offsetof(struct nvme_id_ctrl, vsen3) == 414,
	       "nvme_id_ctrl.vsen3");
_Static_assert(offsetof(struct nvme_id_ctrl, vsen4) == 418,
	       "nvme_id_ctrl.vsen4");
_Static_assert(offsetof(struct nvme_id_ctrl, msvmt) == 422,
	       "nvme_id_ctrl.msvmt");

_Static_assert(sizeof(struct nvme_st_result) == 28,
	       "nvme_st_result size");
_Static_assert(offsetof(struct nvme_st_result, poh) == 4,
	       "nvme_st_result.poh");
_Static_assert(sizeof(struct nvme_self_test_log) == 564,
	       "nvme_self_test_log size");

_Static_assert(sizeof(struct nvme_persistent_event_log) == 512,
	       "nvme_persistent_event_log size");
_Static_assert(offsetof(struct nvme_persistent_event_log, ts) == 20,
	       "nvme_persistent_event_log.ts");
_Static_assert(offsetof(struct nvme_persistent_event_log, pcc) == 44,
	       "nvme_persistent_event_log.pcc");
_Static_assert(offsetof(struct nvme_persistent_event_log, rci) == 374,
	       "nvme_persistent_event_log.rci");

_Static_assert(sizeof(struct nvme_persistent_event_entry) == 24,
	       "nvme_persistent_event_entry size");
_Static_assert(offsetof(struct nvme_persistent_event_entry, ets) == 6,
	       "nvme_persistent_event_entry.ets");

_Static_assert(sizeof(struct nvme_power_on_reset_info_list) == 36,
	       "nvme_power_on_reset_info_list size");
_Static_assert(
	offsetof(struct nvme_power_on_reset_info_list, power_on_ml_seconds)
	== 20,
	"nvme_power_on_reset_info_list.power_on_ml_seconds");
_Static_assert(
	offsetof(struct nvme_power_on_reset_info_list, ctrl_time_stamp) == 28,
	"nvme_power_on_reset_info_list.ctrl_time_stamp");

_Static_assert(sizeof(struct nvme_fw_commit_event) == 22,
	       "nvme_fw_commit_event size");

_Static_assert(sizeof(struct nvme_voltage_measurement_log) == 64,
	       "nvme_voltage_measurement_log size");
_Static_assert(offsetof(struct nvme_voltage_measurement_log, uvol) == 47,
	       "nvme_voltage_measurement_log.uvol");
_Static_assert(offsetof(struct nvme_voltage_measurement_log, uvc) == 49,
	       "nvme_voltage_measurement_log.uvc");
_Static_assert(offsetof(struct nvme_voltage_measurement_log, uvlt) == 51,
	       "nvme_voltage_measurement_log.uvlt");

_Static_assert(sizeof(struct nvme_fdp_event_realloc) == 16,
	       "nvme_fdp_event_realloc size");
_Static_assert(offsetof(struct nvme_fdp_event_realloc, lba) == 4,
	       "nvme_fdp_event_realloc.lba");

_Static_assert(sizeof(struct nvme_ns_mgmt_host_sw_specified) == 4096,
	       "nvme_ns_mgmt_host_sw_specified size");
_Static_assert(
	offsetof(struct nvme_ns_mgmt_host_sw_specified, zns.znsco) == 499,
	"nvme_ns_mgmt_host_sw_specified.zns.znsco");
_Static_assert(
	offsetof(struct nvme_ns_mgmt_host_sw_specified, zns.rar) == 500,
	"nvme_ns_mgmt_host_sw_specified.zns.rar");
_Static_assert(
	offsetof(struct nvme_ns_mgmt_host_sw_specified, zns.ror) == 504,
	"nvme_ns_mgmt_host_sw_specified.zns.ror");
_Static_assert(
	offsetof(struct nvme_ns_mgmt_host_sw_specified, zns.rnumzrwa) == 508,
	"nvme_ns_mgmt_host_sw_specified.zns.rnumzrwa");

_Static_assert(sizeof(struct nvme_ns_id_desc) == 4,
	       "nvme_ns_id_desc size");
_Static_assert(_Alignof(struct nvme_ns_id_desc) == 1,
	       "nvme_ns_id_desc alignment");

_Static_assert(offsetof(struct nvme_eom_lane_desc, edlen) == 16,
	       "nvme_eom_lane_desc.edlen");

_Static_assert(sizeof(struct nvme_lm_ctrl_data_queue_fid_data) == 512,
	       "nvme_lm_ctrl_data_queue_fid_data size");

_Static_assert(
	sizeof(struct nvme_lm_nvme_controller_state_data_header_v1) == 60,
	"nvme_lm_nvme_controller_state_data_header_v1 size");
_Static_assert(
	offsetof(struct nvme_lm_nvme_controller_state_data_header_v1,
		 asq) == 16,
	"nvme_lm_nvme_controller_state_data_header_v1.asq");
_Static_assert(
	offsetof(struct nvme_lm_nvme_controller_state_data_header_v1,
		 acq) == 32,
	"nvme_lm_nvme_controller_state_data_header_v1.acq");
_Static_assert(sizeof(struct nvme_lm_pending_event_data) == 8,
	       "nvme_lm_pending_event_data size");

int main(void)
{
	return 0;
}
