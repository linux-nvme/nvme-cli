// SPDX-License-Identifier: GPL-2.0-or-later
#include <libnvme.h>
#include <shared/int-util.h>
#include <shared/time-util.h>

#include "nvme-print.h"
#include "ocp-hardware-component-log.h"
#include "ocp-print.h"

/*
 * Run the printers in the sandbox, except for the telemetry printer, which
 * writes its report to a file.
 */
#define ocp_print(name, flags, ...) \
	nvme_print_decoder(ocp_print_ops(flags), name, true, flags, \
			   ##__VA_ARGS__)

#define ocp_print_in_process(name, flags, ...) \
	nvme_print_decoder(ocp_print_ops(flags), name, false, flags, \
			   ##__VA_ARGS__)

static struct ocp_print_ops *ocp_print_ops(nvme_print_flags_t flags)
{
	struct ocp_print_ops *ops = NULL;

	if (flags & JSON || nvme_is_output_format_json())
		ops = ocp_get_json_print_ops(flags);
	else if (flags & BINARY)
		ops = ocp_get_binary_print_ops(flags);
	else
		ops = ocp_get_stdout_print_ops(flags);

	return ops;
}

void ocp_show_hwcomp_log(struct hwcomp_log *log, __u32 id, bool list, nvme_print_flags_t flags)
{
	ocp_print(hwcomp_log, flags, log, id, list);
}

void ocp_fw_act_history(const struct fw_activation_history *fw_history, nvme_print_flags_t flags)
{
	ocp_print(fw_act_history, flags, fw_history);
}

void ocp_show_persistent_event_log(void *pevent_log_info,
	__u8 action, __u32 size, const char *devname,
	nvme_print_flags_t flags)
{
	ocp_print(persistent_event_log, flags,
		  pevent_log_info, action, size, devname);
}

void ocp_smart_extended_log(struct ocp_smart_extended_log *log, unsigned int version,
		nvme_print_flags_t flags)
{
	ocp_print(smart_extended_log, flags, log, version);
}

void ocp_show_telemetry_log(const struct ocp_telemetry_logs *logs,
			    struct ocp_telemetry_parse_options *options,
			    nvme_print_flags_t flags)
{
	ocp_print_in_process(telemetry_log, flags, logs, options);
}

void ocp_c3_log(struct libnvme_transport_handle *hdl,
		struct ssd_latency_monitor_log *log_data,
		nvme_print_flags_t flags)
{
	ocp_print(c3_log, flags, hdl, log_data);
}

static bool ocp_c3_stamp_is_invalid(const struct nvme_timestamp *stamp)
{
	return int48_to_long(stamp->timestamp) == 0xffffffffffffULL &&
	       stamp->attr == 0xff && stamp->rsvd == 0xff;
}

const char *ocp_c3_stamp_str(const struct nvme_timestamp *stamp, char *buf,
			     const char *invalid)
{
	if (ocp_c3_stamp_is_invalid(stamp))
		return invalid;

	shr_format_ts(int48_to_long(stamp->timestamp), buf);
	return buf;
}

void ocp_c5_log(struct libnvme_transport_handle *hdl,
		struct unsupported_requirement_log *log_data,
		nvme_print_flags_t flags)
{
	ocp_print(c5_log, flags, hdl, log_data);
}

void ocp_c1_log(struct ocp_error_recovery_log_page *log_data, nvme_print_flags_t flags)
{
	ocp_print(c1_log, flags, log_data);
}

void ocp_c4_log(struct ocp_device_capabilities_log_page *log_data, nvme_print_flags_t flags)
{
	ocp_print(c4_log, flags, log_data);
}

const char *ocp_c4_fips_140_status(__u16 fips_140_validation)
{
	switch (fips_140_validation & C4_FIPS_140_STATUS_MASK) {
	case 0x0:
		return "Not FIPS 140 validated and not intended to be";
	case 0x1:
		return "Intended to be FIPS 140 validated, not yet submitted";
	case 0x2:
		return "Submitted for FIPS 140 validation, not yet validated";
	case 0x3:
		return "Interim FIPS 140 validation";
	case 0x4:
		return "Full FIPS 140 validation";
	default:
		return "Reserved";
	}
}

void ocp_c4_injectable_events_str(const struct ocp_device_capabilities_log_page *log_data,
				  char *buf, size_t len)
{
	const __u8 *bitmap = log_data->injectable_event_support;
	int i = C4_INJECTABLE_EVENT_SUPPORT_LEN - 1;
	size_t off;

	/* Bit 0 is bit 0 of byte 146: print most significant byte first */
	while (i > 0 && !bitmap[i])
		i--;
	off = snprintf(buf, len, "0x");
	while (i >= 0 && off < len)
		off += snprintf(buf + off, len - off, "%02x", bitmap[i--]);
}

void ocp_c9_log(struct telemetry_str_log_format *log_data, __u8 *log_data_buf,
		size_t total_log_page_size, nvme_print_flags_t flags)
{
	ocp_print(c9_log, flags, log_data, log_data_buf, total_log_page_size);
}

void ocp_c7_log(struct libnvme_transport_handle *hdl,
		struct tcg_configuration_log *log_data,
		nvme_print_flags_t flags)
{
	ocp_print(c7_log, flags, hdl, log_data);
}

void ocp_show_telemetry_profile_feature(__u64 result, __u8 sel,
					nvme_print_flags_t flags)
{
	ocp_print(telemetry_profile_feature, flags, result, sel);
}
