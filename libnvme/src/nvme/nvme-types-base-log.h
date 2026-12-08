/* SPDX-License-Identifier: LGPL-2.1-or-later */
/*
 * This file is part of libnvme.
 * Copyright (c) 2020 Western Digital Corporation or its affiliates.
 *
 * Authors: Keith Busch <keith.busch@wdc.com>
 *          Chaitanya Kulkarni <chaitanya.kulkarni@wdc.com>
 *          Daniel Wagner <dwagner@suse.de>
 *
 * NVMe Base Specification type definitions
 */
#pragma once

#include <limits.h>
#include <stdbool.h>
#include <nvme/types.h>
#include <nvme/nvme-types-base-common.h>
#include <nvme/nvme-types-base-feat.h>

/**
 * DOC: nvme-types-base-log.h
 *
 * NVMe Base Specification type log page definitions
 *
 * Based on NVM Express Base Specification,
 * Revision 2.4, July 31, 2026 (Ratified)
 *
 * This file contains core NVMe types organized by functional area:
 * - Log Pages: SMART, Error, Firmware, and other log structures
 */

/**
 * struct nvme_supported_log_pages - Supported Log Pages - Log
 * @lid_support: Log Page Identifier Supported
 *
 * Supported Log Pages (Log Identifier 00h)
 */
struct nvme_supported_log_pages {
	__le32	lid_support[NVME_LOG_SUPPORTED_LOG_PAGES_MAX];
};

/**
 * enum nvme_log_lids - LID supported and effects data structure
 * @NVME_LOG_LIDS_LSUPP_SHIFT:	LSUPP shift
 * @NVME_LOG_LIDS_IOS_SHIFT:	IOS shift
 * @NVME_LOG_LIDS_LIDSP_SHIFT:	LIDSP shift
 * @NVME_LOG_LIDS_LSUPP_MASK:	LSUPP mask
 * @NVME_LOG_LIDS_IOS_MASK:	IOS mask
 * @NVME_LOG_LIDS_LIDSP_MASK:	LIDSP mask
 */
enum nvme_log_lids {
	NVME_LOG_LIDS_LSUPP_SHIFT	= 0,
	NVME_LOG_LIDS_IOS_SHIFT		= 1,
	NVME_LOG_LIDS_LIDSP_SHIFT	= 16,
	NVME_LOG_LIDS_LSUPP_MASK	= 0x1,
	NVME_LOG_LIDS_IOS_MASK		= 0x1,
	NVME_LOG_LIDS_LIDSP_MASK	= 0xffff,
};

#define NVME_LOG_LIDS_LSUPP(lids)	NVME_GET(lids, LOG_LIDS_LSUPP)
#define NVME_LOG_LIDS_IOS(lids)		NVME_GET(lids, LOG_LIDS_IOS)
#define NVME_LOG_LIDS_LIDSP(lids)	NVME_GET(lids, LOG_LIDS_LIDSP)

/**
 * enum nvme_log_lids_lidsp - LID specific parameter
 * @NVME_LOG_LIDS_LIDSP_MCDAS_SHIFT:		MCDAS shift
 * @NVME_LOG_LIDS_LIDSP_ECRH_SHIFT:		ECRH shift
 * @NVME_LOG_LIDS_LIDSP_EXTDLPES_SHIFT:		EXTDLPES shift
 * @NVME_LOG_LIDS_LIDSP_PLEOS_SHIFT:		PLEOS shift
 * @NVME_LOG_LIDS_LIDSP_ALLSUBES_SHIFT:		ALLSUBES shift
 * @NVME_LOG_LIDS_LIDSP_ALLHOSTES_SHIFT:	ALLHOSTES shift
 * @NVME_LOG_LIDS_LIDSP_MCDAS_MASK:		MCDAS mask
 * @NVME_LOG_LIDS_LIDSP_ECRH_MASK:		ECRH mask
 * @NVME_LOG_LIDS_LIDSP_EXTDLPES_MASK:		EXTDLPES mask
 * @NVME_LOG_LIDS_LIDSP_PLEOS_MASK:		PLEOS mask
 * @NVME_LOG_LIDS_LIDSP_ALLSUBES_MASK:		ALLSUBES mask
 * @NVME_LOG_LIDS_LIDSP_ALLHOSTES_MASK:		ALLHOSTES mask
 */
enum nvme_log_lids_lidsp {
	NVME_LOG_LIDS_LIDSP_MCDAS_SHIFT		= 0,
	NVME_LOG_LIDS_LIDSP_ECRH_SHIFT		= 0,
	NVME_LOG_LIDS_LIDSP_EXTDLPES_SHIFT	= 0,
	NVME_LOG_LIDS_LIDSP_PLEOS_SHIFT		= 1,
	NVME_LOG_LIDS_LIDSP_ALLSUBES_SHIFT	= 2,
	NVME_LOG_LIDS_LIDSP_ALLHOSTES_SHIFT	= 0,
	NVME_LOG_LIDS_LIDSP_MCDAS_MASK		= 0x1,
	NVME_LOG_LIDS_LIDSP_ECRH_MASK		= 0x1,
	NVME_LOG_LIDS_LIDSP_EXTDLPES_MASK	= 0x1,
	NVME_LOG_LIDS_LIDSP_PLEOS_MASK		= 0x1,
	NVME_LOG_LIDS_LIDSP_ALLSUBES_MASK	= 0x1,
	NVME_LOG_LIDS_LIDSP_ALLHOSTES_MASK	= 0x1,
};

#define NVME_LOG_LIDS_LIDSP_MCDAS(lidsp) NVME_GET(lidsp, LOG_LIDS_LIDSP_MCDAS)
#define NVME_LOG_LIDS_LIDSP_ECRH(lidsp)  NVME_GET(lidsp, LOG_LIDS_LIDSP_ECRH)
#define NVME_LOG_LIDS_LIDSP_EXTDLPES(lidsp) \
	NVME_GET(lidsp, LOG_LIDS_LIDSP_EXTDLPES)
#define NVME_LOG_LIDS_LIDSP_PLEOS(lidsp) NVME_GET(lidsp, LOG_LIDS_LIDSP_PLEOS)
#define NVME_LOG_LIDS_LIDSP_ALLSUBES(lidsp) \
	NVME_GET(lidsp, LOG_LIDS_LIDSP_ALLSUBES)
#define NVME_LOG_LIDS_LIDSP_ALLHOSTES(lidsp) \
	NVME_GET(lidsp, LOG_LIDS_LIDSP_ALLHOSTES)

/**
 * struct nvme_error_log_page - Error Information Log Entry (Log Identifier 01h)
 * @error_count:	 Error Count: a 64-bit incrementing error count,
 *			 indicating a unique identifier for this error. The
 *			 error count starts at %1h, is incremented for each
 *			 unique error log entry, and is retained across power
 *			 off conditions. A value of %0h indicates an invalid
 *			 entry; this value is used when there are lost entries
 *			 or when there are fewer errors than the maximum number
 *			 of entries the controller supports. If the value of
 *			 this field is %FFFFFFFFh, then the field shall be set
 *			 to 1h when incremented (i.e., rolls over to %1h).
 *			 Prior to NVMe 1.4, processing of incrementing beyond
 *			 %FFFFFFFFh is unspecified.
 * @sqid:		 Submission Queue ID: indicates the Submission Queue
 *			 Identifier of the command that the error information is
 *			 associated with. If the error is not specific to
 *			 a particular command, then this field shall be set to
 *			 %FFFFh.
 * @cmdid:		 Command ID: indicates the Command Identifier of the
 *			 command that the error is associated with. If the error
 *			 is not specific to a particular command, then this
 *			 field shall be set to %FFFFh.
 * @status_field:	 Bits 15-1: Status Field: indicates the Status Field for
 *			 the command that completed. If the error is not
 *			 specific to a particular command, then this field
 *			 reports the most applicable status value.
 *			 Bit 0: Phase Tag: may indicate the Phase Tag posted for
 *			 the command.
 * @parm_error_location: Parameter Error Location: indicates the byte and bit of
 *			 the command parameter that the error is associated
 *			 with, if applicable. If the parameter spans multiple
 *			 bytes or bits, then the location indicates the first
 *			 byte and bit of the parameter.
 *			 Bits 10-8: Bit in command that contained the error.
 *			 Valid values are 0 to 7.
 *			 Bits 7-0: Byte in command that contained the error.
 *			 Valid values are 0 to 63.
 * @lba:		 LBA: This field indicates the first LBA that
 *			 experienced the error condition, if applicable.
 * @nsid:		 Namespace: This field indicates the NSID of the
 *			 namespace that the error is associated with, if
 *			 applicable.
 * @vs:			 Vendor Specific Information Available: If there is
 *			 additional vendor specific error information available,
 *			 this field provides the log page identifier associated
 *			 with that page. A value of %0h indicates that no
 *			 additional information is available. Valid values are
 *			 in the range of %80h to %FFh.
 * @trtype:		 Transport Type (TRTYPE): indicates the Transport Type
 *			 of the transport associated with the error. The values
 *			 in this field are the same as the TRTYPE values in the
 *			 Discovery Log Page Entry. If the error is not transport
 *			 related, this field shall be cleared to %0h. If the
 *			 error is transport related, this field shall be set to
 *			 the type of the transport - see &enum nvme_trtype.
 * @csi:		 Command Set Indicator: This field contains command set
 *			 indicator for the command that the error is associated
 *			 with.
 * @opcode:		 Opcode: This field contains opcode for the command that
 *			 the error is associated with.
 * @cs:			 Command Specific Information: This field contains
 *			 command specific information. If used, the command
 *			 definition specifies the information returned.
 * @trtype_spec_info:	 Transport Type Specific Information
 * @rsvd:		 Reserved: [62:42]
 * @log_page_version:	 This field shall be set to 1h. If set, @csi and @opcode
 *			 will have valid values.
 */
struct nvme_error_log_page {
	__le64	error_count;
	__le16	sqid;
	__le16	cmdid;
	__le16	status_field;
	__le16	parm_error_location;
	__le64	lba;
	__le32	nsid;
	__u8	vs;
	__u8	trtype;
	__u8	csi;
	__u8	opcode;
	__le64	cs;
	__le16	trtype_spec_info;
	__u8	rsvd[21];
	__u8	log_page_version;
};

/**
 * enum nvme_err_pel - Parameter error location field
 * @NVME_ERR_PEL_BYTE_SHIFT: Byte location shift
 * @NVME_ERR_PEL_BYTE_MASK:	Byte mask for error location
 * @NVME_ERR_PEL_BIT_SHIFT: Bit location shift
 * @NVME_ERR_PEL_BIT_MASK:	Bit mask for error location
 */
enum nvme_err_pel {
	NVME_ERR_PEL_BYTE_SHIFT	= 0,
	NVME_ERR_PEL_BYTE_MASK	= 0xff,
	NVME_ERR_PEL_BIT_SHIFT	= 8,
	NVME_ERR_PEL_BIT_MASK	= 0x7,
};

/**
 * enum nvme_err_status_field - This field indicates the error information log
 *				entry status field
 * @NVME_ERR_SF_PHASE_TAG_SHIFT:	Shift amount to get the phase tag
 * @NVME_ERR_SF_STATUS_FIELD_SHIFT:	Shift amount to get the status field
 * @NVME_ERR_SF_PHASE_TAG_MASK:		Mask to get the phase tag
 * @NVME_ERR_SF_STATUS_FIELD_MASK:	Mask to get the status field
 */
enum nvme_err_status_field {
	NVME_ERR_SF_PHASE_TAG_SHIFT	= 0,
	NVME_ERR_SF_STATUS_FIELD_SHIFT	= 1,
	NVME_ERR_SF_PHASE_TAG_MASK	= 1,
	NVME_ERR_SF_STATUS_FIELD_MASK	= 0x7fff,
};

#define NVME_ERR_SF_PHASE_TAG(status_field) \
	NVME_GET(status_field, ERR_SF_PHASE_TAG)
#define NVME_ERR_SF_STATUS_FIELD(status_field) \
	NVME_GET(status_field, ERR_SF_STATUS_FIELD)

/**
 * struct nvme_smart_log - SMART / Health Information Log (Log Identifier 02h)
 * @critical_warning:	   This field indicates critical warnings for the state
 *			   of the controller. Critical warnings may result in an
 *			   asynchronous event notification to the host. Bits in
 *			   this field represent the current associated state and
 *			   are not persistent (see &enum nvme_smart_crit).
 * @temperature:	   Composite Temperature: Contains a value corresponding
 *			   to a temperature in Kelvins that represents the
 *			   current composite temperature of the controller and
 *			   namespace(s) associated with that controller. The
 *			   manner in which this value is computed is
 *			   implementation specific and may not represent the
 *			   actual temperature of any physical point in the NVM
 *			   subsystem. Warning and critical overheating composite
 *			   temperature threshold values are reported by the
 *			   WCTEMP and CCTEMP fields in the Identify Controller
 *			   data structure.
 * @avail_spare:	   Available Spare: Contains a normalized percentage (0%
 *			   to 100%) of the remaining spare capacity available.
 * @spare_thresh:	   Available Spare Threshold: When the Available Spare
 *			   falls below the threshold indicated in this field, an
 *			   asynchronous event completion may occur. The value is
 *			   indicated as a normalized percentage (0% to 100%).
 *			   The values 101 to 255 are reserved.
 * @percent_used:	   Percentage Used: Contains a vendor specific estimate
 *			   of the percentage of NVM subsystem life used based on
 *			   the actual usage and the manufacturer's prediction of
 *			   NVM life. A value of 100 indicates that the estimated
 *			   endurance of the NVM in the NVM subsystem has been
 *			   consumed, but may not indicate an NVM subsystem
 *			   failure. The value is allowed to exceed 100.
 *			   Percentages greater than 254 shall be represented as
 *			   255. This value shall be updated once per power-on
 *			   hour (when the controller is not in a sleep state).
 * @endu_grp_crit_warn_sumry: Endurance Group Critical Warning Summary: This
 *			   field indicates critical warnings for the state of
 *			   Endurance Groups. Bits in this field represent the
 *			   current associated state and are not persistent (see
 *			   &enum nvme_smart_egcw).
 * @informative_warning: Informative Warning: This field indicates warnings
 *			   that the host may choose to act upon. Bits in this
 *			   field are not persistent, see &enum
 *			   nvme_smart_infw.
 * @rsvd8:		   Reserved
 * @data_units_read:	   Data Units Read: Contains the number of 512 byte data
 *			   units the host has read from the controller; this
 *			   value does not include metadata. This value is
 *			   reported in thousands (i.e., a value of 1 corresponds
 *			   to 1000 units of 512 bytes read) and is rounded up
 *			   (e.g., one indicates the that number of 512 byte data
 *			   units read is from 1 to 1000, three indicates that
 *			   the number of 512 byte data units read is from 2001
 *			   to 3000). When the LBA size is a value other than 512
 *			   bytes, the controller shall convert the amount of
 *			   data read to 512 byte units. For the NVM command set,
 *			   logical blocks read as part of Compare, Read, and
 *			   Verify operations shall be included in this value. A
 *			   value of %0h in this field indicates that the number
 *			   of Data Units Read is not reported.
 * @data_units_written:	   Data Units Written: Contains the number of 512 byte
 *			   data units the host has written to the controller;
 *			   this value does not include metadata. This value is
 *			   reported in thousands (i.e., a value of 1 corresponds
 *			   to 1000 units of 512 bytes written) and is rounded up
 *			   (e.g., one indicates that the number of 512 byte data
 *			   units written is from 1 to 1,000, three indicates
 *			   that the number of 512 byte data units written is
 *			   from 2001 to 3000). When the LBA size is a value
 *			   other than 512 bytes, the controller shall convert
 *			   the amount of data written to 512 byte units. For the
 *			   NVM command set, logical blocks written as part of
 *			   Write operations shall be included in this value.
 *			   Write Uncorrectable commands and Write Zeroes
 *			   commands shall not impact this value. A value of %0h
 *			   in this field indicates that the number of Data Units
 *			   Written is not reported.
 * @host_reads:		   Host Read Commands: Contains the number of read
 *			   commands completed by the controller. For the NVM
 *			   command set, this value is the sum of the number of
 *			   Compare commands and the number of Read commands.
 * @host_writes:	   Host Write Commands: Contains the number of write
 *			   commands completed by the controller. For the NVM
 *			   command set, this is the number of Write commands.
 * @ctrl_busy_time:	   Controller Busy Time: Contains the amount of time the
 *			   controller is busy with I/O commands. The controller
 *			   is busy when there is a command outstanding to an I/O
 *			   Queue (specifically, a command was issued via an I/O
 *			   Submission Queue Tail doorbell write and the
 *			   corresponding completion queue entry has not been
 *			   posted yet to the associated I/O Completion Queue).
 *			   This value is reported in minutes.
 * @power_cycles:	   Power Cycles: Contains the number of power cycles.
 * @power_on_hours:	   Power On Hours: Contains the number of power-on
 *			   hours. This may not include time that the controller
 *			   was powered and in a non-operational power state.
 * @unsafe_shutdowns:	   Unsafe Shutdowns: Contains the number of unsafe
 *			   shutdowns. This count is incremented when a Shutdown
 *			   Notification (CC.SHN) is not received prior to loss
 *			   of power.
 * @media_errors:	   Media and Data Integrity Errors: Contains the number
 *			   of occurrences where the controller detected an
 *			   unrecovered data integrity error. Errors such as
 *			   uncorrectable ECC, CRC checksum failure, or LBA tag
 *			   mismatch are included in this field. Errors
 *			   introduced as a result of a Write Uncorrectable
 *			   command may or may not be included in this field.
 * @num_err_log_entries:   Number of Error Information Log Entries: Contains the
 *			   number of Error Information log entries over the life
 *			   of the controller.
 * @warning_temp_time:	   Warning Composite Temperature Time: Contains the
 *			   amount of time in minutes that the controller is
 *			   operational and the Composite Temperature is greater
 *			   than or equal to the Warning Composite Temperature
 *			   Threshold (WCTEMP) field and less than the Critical
 *			   Composite Temperature Threshold (CCTEMP) field in the
 *			   Identify Controller data structure. If the value of
 *			   the WCTEMP or CCTEMP field is %0h, then this field is
 *			   always cleared to %0h regardless of the Composite
 *			   Temperature value.
 * @critical_comp_time:	   Critical Composite Temperature Time: Contains the
 *			   amount of time in minutes that the controller is
 *			   operational and the Composite Temperature is greater
 *			   than or equal to the Critical Composite Temperature
 *			   Threshold (CCTEMP) field in the Identify Controller
 *			   the value of the CCTEMP field is %0h, then this field
 *			   data structure. If is always cleared to 0h regardless
 *			   of the Composite Temperature value.
 * @temp_sensor:	   Temperature Sensor 1-8: Contains the current
 *			   temperature in degrees Kelvin reported by temperature
 *			   sensors 1-8. The physical point in the NVM subsystem
 *			   whose temperature is reported by the temperature
 *			   sensor and the temperature accuracy is implementation
 *			   specific. An implementation that does not implement
 *			   the temperature sensor reports a value of %0h.
 * @thm_temp1_trans_count: Thermal Management Temperature 1 Transition Count:
 *			   Contains the number of times the controller
 *			   transitioned to lower power active power states or
 *			   performed vendor specific thermal management actions
 *			   while minimizing the impact on performance in order
 *			   to attempt to reduce the Composite Temperature
 *			   because of the host controlled thermal management
 *			   feature (i.e., the Composite Temperature rose above
 *			   the Thermal Management Temperature 1). This counter
 *			   shall not wrap once the value %FFFFFFFFh is reached.
 *			   A value of %0h, indicates that this transition has
 *			   never occurred or this field is not implemented.
 * @thm_temp2_trans_count: Thermal Management Temperature 2 Transition Count
 * @thm_temp1_total_time:  Total Time For Thermal Management Temperature 1:
 *			   Contains the number of seconds that the controller
 *			   had transitioned to lower power active power states
 *			   or performed vendor specific thermal management
 *			   actions while minimizing the impact on performance in
 *			   order to attempt to reduce the Composite Temperature
 *			   because of the host controlled thermal management
 *			   feature. This counter shall not wrap once the value
 *			   %FFFFFFFFh is reached. A value of %0h, indicates that
 *			   this transition has never occurred or this field is
 *			   not implemented.
 * @thm_temp2_total_time:  Total Time For Thermal Management Temperature 2
 * @op_lifetime_energy_consumed: Operational Lifetime Energy Consumed: Contains
 *			   the cumulative operational energy consumed by the NVM
 *			   subsystem in watt-hours calculated from all interval
 *			   power measurements collected from the time of
 *			   manufacture to the point that this log page is read.
 *			   This value is rounded up (e.g., two indicates the
 *			   number of watt-hours consumed is greater than 1 and
 *			   less than or equal to 2). This field shall not wrap
 *			   once the value %FFFFFFFFFFFFFFFFh is reached. A value
 *			   of %0h indicates that the cumulative operational
 *			   energy consumed is not reported.
 * @interval_power_measurement: Interval Power Measurement: Contains the average
 *			   of power measurement samples over the most recent one
 *			   second interval at the time of processing the Get Log
 *			   Page command. The power in Watts is equal to the
 *			   Interval Power Measurement Value (bits 15:0)
 *			   multiplied by the scale indicated in the Interval
 *			   Power Measurement Scale field (bits 17:16). A value
 *			   of %0h indicates that the interval power measurement
 *			   is not reported.
 * @rsvd244:		   Reserved
 */
struct nvme_smart_log {
	__u8			critical_warning;
	__u8			temperature[2];
	__u8			avail_spare;
	__u8			spare_thresh;
	__u8			percent_used;
	__u8			endu_grp_crit_warn_sumry;
	__u8			informative_warning;
	__u8			rsvd8[24];
	__u8			data_units_read[16];
	__u8			data_units_written[16];
	__u8			host_reads[16];
	__u8			host_writes[16];
	__u8			ctrl_busy_time[16];
	__u8			power_cycles[16];
	__u8			power_on_hours[16];
	__u8			unsafe_shutdowns[16];
	__u8			media_errors[16];
	__u8			num_err_log_entries[16];
	__le32			warning_temp_time;
	__le32			critical_comp_time;
	__le16			temp_sensor[8];
	__le32			thm_temp1_trans_count;
	__le32			thm_temp2_trans_count;
	__le32			thm_temp1_total_time;
	__le32			thm_temp2_total_time;
	__le64			op_lifetime_energy_consumed;
	__le32			interval_power_measurement;
	__u8			rsvd244[268];
};

/**
 * enum nvme_smart_egcw - Endurance Group Critical Warning Summary
 * @NVME_SMART_EGCW_SPARE:    If set, then the available spare capacity of one
 *			      or more Endurance Groups has fallen below the
 *			      threshold.
 * @NVME_SMART_EGCW_DEGRADED: If set, then the reliability of one or more
 *			      Endurance Groups has been degraded due to
 *			      significant media related errors or any internal
 *			      error that degrades NVM subsystem reliability.
 * @NVME_SMART_EGCW_RO:	      If set, then the namespaces in one or more
 *			      Endurance Groups have been placed in read only
 *			      mode not as a result of a change in the write
 *			      protection state of a namespace.
 */
enum nvme_smart_egcw {
	NVME_SMART_EGCW_SPARE		= 1 << 0,
	NVME_SMART_EGCW_DEGRADED	= 1 << 2,
	NVME_SMART_EGCW_RO		= 1 << 3,
};

/**
 * enum nvme_smart_infw - Informative Warning
 * @NVME_SMART_INFW_VLTHW_SHIFT: VLTHW shift
 * @NVME_SMART_INFW_VLTHW_MASK: VLTHW mask
 * @NVME_SMART_INFW_VLTHW: Voltage Log Threshold Warning: if set, then the
 *			   Overvoltage Valid (OVV) bit or the Undervoltage
 *			   Valid (UVV) bit in the Voltage Measurement log
 *			   page is set to '1'.
 */
enum nvme_smart_infw {
	NVME_SMART_INFW_VLTHW_SHIFT	= 0,
	NVME_SMART_INFW_VLTHW_MASK	= 0x1,
	NVME_SMART_INFW_VLTHW		= NVME_VAL(SMART_INFW_VLTHW),
};

#define NVME_SMART_INFW_VLTHW(infw)	NVME_GET(infw, SMART_INFW_VLTHW)

/**
 * enum nvme_smart_ipm - Interval power measurement
 * @NVME_SMART_IPM_IPMV_SHIFT:	IPMV shift
 * @NVME_SMART_IPM_IPMS_SHIFT:	IPMS shift
 * @NVME_SMART_IPM_PMT_SHIFT:	PMT shift
 * @NVME_SMART_IPM_IPMV_MASK:	IPMV mask
 * @NVME_SMART_IPM_IPMS_MASK:	IPMS mask
 * @NVME_SMART_IPM_PMT_MASK:	PMT mask
 */
enum nvme_smart_ipm {
	NVME_SMART_IPM_IPMV_SHIFT	= 0,
	NVME_SMART_IPM_IPMS_SHIFT	= 16,
	NVME_SMART_IPM_PMT_SHIFT	= 20,
	NVME_SMART_IPM_IPMV_MASK	= 0xffff,
	NVME_SMART_IPM_IPMS_MASK	= 0x3,
	NVME_SMART_IPM_PMT_MASK		= 0xf,
};

#define NVME_SMART_IPM_IPMV(ipm)	NVME_GET(ipm, SMART_IPM_IPMV)
#define NVME_SMART_IPM_IPMS(ipm)	NVME_GET(ipm, SMART_IPM_IPMS)
#define NVME_SMART_IPM_PMT(ipm)		NVME_GET(ipm, SMART_IPM_PMT)

/**
 * enum nvme_voltage_sensor - Voltage Sensors
 * @NVME_VOLTAGE_SENSOR_1: Voltage Sensor 1 (VSEN1)
 * @NVME_VOLTAGE_SENSOR_2: Voltage Sensor 2 (VSEN2)
 * @NVME_VOLTAGE_SENSOR_3: Voltage Sensor 3 (VSEN3)
 * @NVME_VOLTAGE_SENSOR_4: Voltage Sensor 4 (VSEN4)
 */
enum nvme_voltage_sensor {
	NVME_VOLTAGE_SENSOR_1	= 0x00,
	NVME_VOLTAGE_SENSOR_2	= 0x01,
	NVME_VOLTAGE_SENSOR_3	= 0x02,
	NVME_VOLTAGE_SENSOR_4	= 0x03,
};

/**
 * enum nvme_voltage_threshold_type - Voltage Threshold Type
 * @NVME_VOLTAGE_THRESHOLD_TYPE_OVERVOLTAGE: Overvoltage Threshold
 * @NVME_VOLTAGE_THRESHOLD_TYPE_UNDERVOLTAGE: Undervoltage Threshold
 */
enum nvme_voltage_threshold_type {
	NVME_VOLTAGE_THRESHOLD_TYPE_OVERVOLTAGE		= 0x00,
	NVME_VOLTAGE_THRESHOLD_TYPE_UNDERVOLTAGE		= 0x01,
};

/**
 * enum nvme_voltage_measurement_vma - Voltage Measurement log page -
 *					Voltage Measurement Attributes (VMA)
 * @NVME_VOLTAGE_MEASUREMENT_VMA_VME:		Voltage Measurement Enable
 * @NVME_VOLTAGE_MEASUREMENT_VMA_IVOLTS:	Interval Voltage Timestamp
 *						Support
 * @NVME_VOLTAGE_MEASUREMENT_VMA_VSM_SHIFT:	Shift amount to get the
 *						Voltage Sensor Measured (VSM),
 *						see &enum nvme_voltage_sensor
 * @NVME_VOLTAGE_MEASUREMENT_VMA_VSM_MASK:	Mask to get VSM
 * @NVME_VOLTAGE_MEASUREMENT_VMA_VMC:		Voltage Measurement Counted
 */
enum nvme_voltage_measurement_vma {
	NVME_VOLTAGE_MEASUREMENT_VMA_VME		= 1 << 0,
	NVME_VOLTAGE_MEASUREMENT_VMA_IVOLTS		= 1 << 1,
	NVME_VOLTAGE_MEASUREMENT_VMA_VSM_SHIFT		= 2,
	NVME_VOLTAGE_MEASUREMENT_VMA_VSM_MASK		= 0x3,
	NVME_VOLTAGE_MEASUREMENT_VMA_VMC		= 1 << 4,
};

#define NVME_VOLTAGE_MEASUREMENT_VMA_VSM(vma) \
	NVME_GET(vma, VOLTAGE_MEASUREMENT_VMA_VSM)

/**
 * enum nvme_voltage_measurement_vsi - Voltage Measurement log page -
 *					Voltage Sensor Info (VSI)
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSV_SHIFT: Shift amount to get the Voltage
 *					      Sensor Supply Value (VSSV), in
 *					      units of 0.05 V
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSV_MASK:  Mask to get VSSV
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSL_SHIFT: Shift amount to get the Voltage
 *					      Sensor Supply Label (VSSL)
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSL_MASK:  Mask to get VSSL
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSS_SHIFT: Shift amount to get the Voltage
 *					      Sensor Sample Scale (VSSS)
 * @NVME_VOLTAGE_MEASUREMENT_VSI_VSSS_MASK:  Mask to get VSSS
 */
enum nvme_voltage_measurement_vsi {
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSV_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSV_MASK		= 0xfff,
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSL_SHIFT	= 12,
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSL_MASK		= 0x3,
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSS_SHIFT	= 14,
	NVME_VOLTAGE_MEASUREMENT_VSI_VSSS_MASK		= 0x3,
};

#define NVME_VOLTAGE_MEASUREMENT_VSI_VSSV(vsi) \
	NVME_GET(vsi, VOLTAGE_MEASUREMENT_VSI_VSSV)
#define NVME_VOLTAGE_MEASUREMENT_VSI_VSSL(vsi) \
	NVME_GET(vsi, VOLTAGE_MEASUREMENT_VSI_VSSL)
#define NVME_VOLTAGE_MEASUREMENT_VSI_VSSS(vsi) \
	NVME_GET(vsi, VOLTAGE_MEASUREMENT_VSI_VSSS)

/**
 * enum nvme_voltage_measurement_ovol - Voltage Measurement log page -
 *					 Overvoltage (OVOL)
 * @NVME_VOLTAGE_MEASUREMENT_OVOL_MOVV_SHIFT: Shift amount to get the
 *					       Maximum Overvoltage Value (MOVV)
 * @NVME_VOLTAGE_MEASUREMENT_OVOL_MOVV_MASK:  Mask to get MOVV
 * @NVME_VOLTAGE_MEASUREMENT_OVOL_OVV:	       Overvoltage Valid
 */
enum nvme_voltage_measurement_ovol {
	NVME_VOLTAGE_MEASUREMENT_OVOL_MOVV_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_OVOL_MOVV_MASK	= 0x3fff,
	NVME_VOLTAGE_MEASUREMENT_OVOL_OVV		= 1 << 14,
};

#define NVME_VOLTAGE_MEASUREMENT_OVOL_MOVV(ovol) \
	NVME_GET(ovol, VOLTAGE_MEASUREMENT_OVOL_MOVV)

/**
 * enum nvme_voltage_measurement_uvol - Voltage Measurement log page -
 *					 Undervoltage (UVOL)
 * @NVME_VOLTAGE_MEASUREMENT_UVOL_MUVV_SHIFT: Shift amount to get the
 *					       Minimum Undervoltage Value
 *					       (MUVV)
 * @NVME_VOLTAGE_MEASUREMENT_UVOL_MUVV_MASK:  Mask to get MUVV
 * @NVME_VOLTAGE_MEASUREMENT_UVOL_UVV:	       Undervoltage Valid
 */
enum nvme_voltage_measurement_uvol {
	NVME_VOLTAGE_MEASUREMENT_UVOL_MUVV_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_UVOL_MUVV_MASK	= 0x3fff,
	NVME_VOLTAGE_MEASUREMENT_UVOL_UVV		= 1 << 14,
};

#define NVME_VOLTAGE_MEASUREMENT_UVOL_MUVV(uvol) \
	NVME_GET(uvol, VOLTAGE_MEASUREMENT_UVOL_MUVV)

/**
 * enum nvme_voltage_measurement_ivmd - Voltage Measurement log page -
 *					 Interval Voltage Measurement
 *					 Descriptor (IVMD)
 * @NVME_VOLTAGE_MEASUREMENT_IVMD_VOLV_SHIFT: Shift amount to get the Voltage
 *					       Value (VOLV)
 * @NVME_VOLTAGE_MEASUREMENT_IVMD_VOLV_MASK:  Mask to get VOLV
 * @NVME_VOLTAGE_MEASUREMENT_IVMD_NCVM:	       Non Contiguous Voltage
 *					       Measurement
 */
enum nvme_voltage_measurement_ivmd {
	NVME_VOLTAGE_MEASUREMENT_IVMD_VOLV_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_IVMD_VOLV_MASK	= 0x3fff,
	NVME_VOLTAGE_MEASUREMENT_IVMD_NCVM		= 1 << 14,
};

#define NVME_VOLTAGE_MEASUREMENT_IVMD_VOLV(ivmd) \
	NVME_GET(ivmd, VOLTAGE_MEASUREMENT_IVMD_VOLV)

/**
 * enum nvme_voltage_measurement_lvolta - Start Voltage Measurements Data
 *					   Structure - Log Voltage Threshold
 *					   Attributes (LVOLTA)
 * @NVME_VOLTAGE_MEASUREMENT_LVOLTA_VSSEL_SHIFT: Shift amount to get the
 *						  Voltage Sensor Selected
 *						  (VSSEL), see &enum
 *						  nvme_voltage_sensor
 * @NVME_VOLTAGE_MEASUREMENT_LVOLTA_VSSEL_MASK:  Mask to get VSSEL
 * @NVME_VOLTAGE_MEASUREMENT_LVOLTA_VMLT:	  Voltage Measurement Log
 *						  Threshold
 */
enum nvme_voltage_measurement_lvolta {
	NVME_VOLTAGE_MEASUREMENT_LVOLTA_VSSEL_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_LVOLTA_VSSEL_MASK	= 0x3,
	NVME_VOLTAGE_MEASUREMENT_LVOLTA_VMLT		= 1 << 2,
};

#define NVME_VOLTAGE_MEASUREMENT_LVOLTA_VSSEL(lvolta) \
	NVME_GET(lvolta, VOLTAGE_MEASUREMENT_LVOLTA_VSSEL)

/**
 * enum nvme_voltage_measurement_lvolt - Start Voltage Measurements Data
 *					  Structure - Log Voltage Threshold
 *					  (LVOLT)
 * @NVME_VOLTAGE_MEASUREMENT_LVOLT_LUVT_SHIFT: Shift amount to get the Log
 *						Undervoltage Threshold (LUVT)
 * @NVME_VOLTAGE_MEASUREMENT_LVOLT_LUVT_MASK:  Mask to get LUVT
 * @NVME_VOLTAGE_MEASUREMENT_LVOLT_LOVT_SHIFT: Shift amount to get the Log
 *						Overvoltage Threshold (LOVT)
 * @NVME_VOLTAGE_MEASUREMENT_LVOLT_LOVT_MASK:  Mask to get LOVT
 */
enum nvme_voltage_measurement_lvolt {
	NVME_VOLTAGE_MEASUREMENT_LVOLT_LUVT_SHIFT	= 0,
	NVME_VOLTAGE_MEASUREMENT_LVOLT_LUVT_MASK	= 0x3fff,
	NVME_VOLTAGE_MEASUREMENT_LVOLT_LOVT_SHIFT	= 16,
	NVME_VOLTAGE_MEASUREMENT_LVOLT_LOVT_MASK	= 0x3fff,
};

#define NVME_VOLTAGE_MEASUREMENT_LVOLT_LUVT(lvolt) \
	NVME_GET(lvolt, VOLTAGE_MEASUREMENT_LVOLT_LUVT)
#define NVME_VOLTAGE_MEASUREMENT_LVOLT_LOVT(lvolt) \
	NVME_GET(lvolt, VOLTAGE_MEASUREMENT_LVOLT_LOVT)

/**
 * struct nvme_voltage_measurement_start_data - Start Voltage Measurements
 *						 Data Structure
 * @lvolta: Log Voltage Threshold Attributes, see &enum
 *	    nvme_voltage_measurement_lvolta.
 * @svmt:   Stop Voltage Measurement Time, in minutes. A value of 0h
 *	    specifies no stop measurement time value.
 * @lvolt:  Log Voltage Threshold, see &enum nvme_voltage_measurement_lvolt.
 *	    Ignored if the VMLT bit is cleared to '0' in @lvolta.
 * @rsvd8:  Reserved
 */
struct nvme_voltage_measurement_start_data {
	__le16	lvolta;
	__le16	svmt;
	__le32	lvolt;
	__u8	rsvd8[4088];
};

/**
 * enum nvme_aer_one_shot - Asynchronous Event Information - One Shot
 * @NVME_AER_ONE_SHOT_VOLTAGE_THRESHOLD_EVENT: Voltage Threshold Event: the
 *	interval voltage measurement crossed one of the voltage thresholds
 *	configured by the Voltage Threshold feature, see &enum
 *	nvme_aer_voltage_threshold_event for the Event Specific Parameter
 *	field format.
 */
enum nvme_aer_one_shot {
	NVME_AER_ONE_SHOT_VOLTAGE_THRESHOLD_EVENT	= 0x03,
};

/**
 * enum nvme_aer_voltage_threshold_event - Voltage Threshold Event - Event
 *					    Specific Parameter
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_IVM_SHIFT:   Shift amount to get the
 *						   Interval Voltage
 *						   Measurement (IVM)
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_IVM_MASK:	   Mask to get IVM
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_VTHT_SHIFT:  Shift amount to get the
 *						   Voltage Threshold Type
 *						   (VTHT), see &enum
 *						   nvme_voltage_threshold_type
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_VTHT_MASK:   Mask to get VTHT
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_VSENT_SHIFT: Shift amount to get the
 *						   Voltage Sensor Triggered
 *						   (VSENT), see &enum
 *						   nvme_voltage_sensor
 * @NVME_AER_VOLTAGE_THRESHOLD_EVENT_VSENT_MASK:  Mask to get VSENT
 */
enum nvme_aer_voltage_threshold_event {
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_IVM_SHIFT	= 0,
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_IVM_MASK	= 0x3fff,
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_VTHT_SHIFT	= 14,
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_VTHT_MASK	= 0x3,
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_VSENT_SHIFT	= 16,
	NVME_AER_VOLTAGE_THRESHOLD_EVENT_VSENT_MASK	= 0x3,
};

#define NVME_AER_VOLTAGE_THRESHOLD_EVENT_IVM(esp) \
	NVME_GET(esp, AER_VOLTAGE_THRESHOLD_EVENT_IVM)
#define NVME_AER_VOLTAGE_THRESHOLD_EVENT_VTHT(esp) \
	NVME_GET(esp, AER_VOLTAGE_THRESHOLD_EVENT_VTHT)
#define NVME_AER_VOLTAGE_THRESHOLD_EVENT_VSENT(esp) \
	NVME_GET(esp, AER_VOLTAGE_THRESHOLD_EVENT_VSENT)

/**
 * struct nvme_firmware_slot - Firmware Slot Information Log
 * @afi:	Active Firmware Info
 * @rsvd1:	Reserved
 * @frs:	Firmware Revision for Slot
 * @rsvd2:	Reserved
 */
struct nvme_firmware_slot {
	__u8	afi;
	__u8	rsvd1[7];
	char	frs[7][8];
	__u8	rsvd2[448];
};

/**
 * struct nvme_cmd_effects_log - Commands Supported and Effects Log
 * @acs:	Admin Command Supported
 * @iocs:	I/O Command Supported
 * @rsvd:	Reserved
 */
struct nvme_cmd_effects_log {
	__le32 acs[256];
	__le32 iocs[256];
	__u8   rsvd[2048];
};

/**
 * enum nvme_cmd_effects - Commands Supported and Effects
 * @NVME_CMD_EFFECTS_CSUPP:	Command Supported
 * @NVME_CMD_EFFECTS_LBCC:	Logical Block Content Change
 * @NVME_CMD_EFFECTS_NCC:	Namespace Capability Change
 * @NVME_CMD_EFFECTS_NIC:	Namespace Inventory Change
 * @NVME_CMD_EFFECTS_CCC:	Controller Capability Change
 * @NVME_CMD_EFFECTS_CSER_SHIFT: Command submission and execution relaxations
 *				 shift
 * @NVME_CMD_EFFECTS_CSER_MASK:	Command Submission and Execution Relaxations
 * @NVME_CMD_EFFECTS_CSE_SHIFT: Command submission and execution shift
 * @NVME_CMD_EFFECTS_CSE_MASK:	Command Submission and Execution
 * @NVME_CMD_EFFECTS_UUID_SEL:	UUID Selection Supported
 */
enum nvme_cmd_effects {
	NVME_CMD_EFFECTS_CSUPP			= 1 << 0,
	NVME_CMD_EFFECTS_LBCC			= 1 << 1,
	NVME_CMD_EFFECTS_NCC			= 1 << 2,
	NVME_CMD_EFFECTS_NIC			= 1 << 3,
	NVME_CMD_EFFECTS_CCC			= 1 << 4,
	NVME_CMD_EFFECTS_CSER_SHIFT		= 14,
	NVME_CMD_EFFECTS_CSER_MASK		= 0x3,
	NVME_CMD_EFFECTS_CSE_SHIFT		= 16,
	NVME_CMD_EFFECTS_CSE_MASK		= 0x7,
	NVME_CMD_EFFECTS_UUID_SEL		= 1 << 19,
};

#define NVME_CMD_EFFECTS_CSER(effects)	NVME_GET(effects, CMD_EFFECTS_CSER)
#define NVME_CMD_EFFECTS_CSE(effects)	NVME_GET(effects, CMD_EFFECTS_CSE)

/**
 * struct nvme_st_result - Self-test Result
 * @dsts:  Device Self-test Status: Indicates the device self-test code and the
 *	   status of the operation (see &enum nvme_status_result and
 *	   &enum nvme_st_code).
 * @seg:   Segment Number: Iindicates the segment number where the first
 *	   self-test failure occurred. If Device Self-test Status (@dsts) is not
 *	   set to #NVME_ST_RESULT_KNOWN_SEG_FAIL, then this field should be
 *	   ignored.
 * @vdi:   Valid Diagnostic Information: Indicates the diagnostic failure
 *	   information that is reported. See &enum nvme_st_valid_diag_info.
 * @rsvd:  Reserved
 * @poh:   Power On Hours (POH): Indicates the number of power-on hours at the
 *	   time the device self-test operation was completed or aborted. This
 *	   does not include time that the controller was powered and in a low
 *	   power state condition.
 * @nsid:  Namespace Identifier (NSID): Indicates the namespace that the Failing
 *	   LBA occurred on. Valid only when the NSID Valid bit
 *	   (#NVME_ST_VALID_DIAG_INFO_NSID) is set in the Valid Diagnostic
 *	   Information (@vdi) field.
 * @flba:  Failing LBA: indicates the LBA of the logical block that caused the
 *	   test to fail. If the device encountered more than one failed logical
 *	   block during the test, then this field only indicates one of those
 *	   failed logical blocks. Valid only when the NSID Valid bit
 *	   (#NVME_ST_VALID_DIAG_INFO_FLBA) is set in the Valid Diagnostic
 *	   Information (@vdi) field.
 * @sct:   Status Code Type: This field may contain additional information
 *	   related to errors or conditions. Bits 2:0 may contain additional
 *	   information relating to errors or conditions that occurred during the
 *	   device self-test operation represented in the same format used in the
 *	   Status Code Type field of the completion queue entry (refer to &enum
 *	   nvme_status_field). Valid only when the NSID Valid bit
 *	   (#NVME_ST_VALID_DIAG_INFO_SCT) is set in the Valid Diagnostic
 *	   Information (@vdi) field.
 * @sc:	   Status Code: This field may contain additional information relating
 *	   to errors or conditions that occurred during the device self-test
 *	   operation represented in the same format used in the Status Code
 *	   field of the completion queue entry. Valid only when the SCT Valid
 *	   bit (#NVME_ST_VALID_DIAG_INFO_SC) is set in the Valid Diagnostic
 *	   Information (@vdi) field.
 * @vs:	   Vendor Specific.
 */
struct nvme_st_result {
	__u8			dsts;
	__u8			seg;
	__u8			vdi;
	__u8			rsvd;
	__le64			poh;
	__le32			nsid;
	__le64			flba;
	__u8			sct;
	__u8			sc;
	__u8			vs[2];
} __attribute__((packed));

/**
 * enum nvme_status_result - Result of the device self-test operation
 * @NVME_ST_RESULT_NO_ERR:	     Operation completed without error.
 * @NVME_ST_RESULT_ABORTED:	     Operation was aborted by a Device Self-test
 *				     command.
 * @NVME_ST_RESULT_CLR:		     Operation was aborted by a Controller Level
 *				     Reset.
 * @NVME_ST_RESULT_NS_REMOVED:	     Operation was aborted due to a removal of
 *				     a namespace from the namespace inventory.
 * @NVME_ST_RESULT_ABORTED_FORMAT:   Operation was aborted due to the processing
 *				     of a Format NVM command.
 * @NVME_ST_RESULT_FATAL_ERR:	     A fatal error or unknown test error
 *				     occurred while the controller was executing
 *				     the device self-test operation and the
 *				     operation did not complete.
 * @NVME_ST_RESULT_UNKNOWN_SEG_FAIL: Operation completed with a segment that
 *				     failed and the segment that failed is not
 *				     known.
 * @NVME_ST_RESULT_KNOWN_SEG_FAIL:   Operation completed with one or more failed
 *				     segments and the first segment that failed
 *				     is indicated in the Segment Number field.
 * @NVME_ST_RESULT_ABORTED_UNKNOWN:  Operation was aborted for unknown reason.
 * @NVME_ST_RESULT_ABORTED_SANITIZE: Operation was aborted due to a sanitize
 *				     operation.
 * @NVME_ST_RESULT_NOT_USED:	     Entry not used (does not contain a test
 *				     result).
 * @NVME_ST_RESULT_SHIFT:	     Device self-test result shift
 * @NVME_ST_RESULT_MASK:	     Mask to get the status result value from
 *				     the &struct nvme_st_result.dsts field.
 */
enum nvme_status_result {
	NVME_ST_RESULT_NO_ERR		= 0x0,
	NVME_ST_RESULT_ABORTED		= 0x1,
	NVME_ST_RESULT_CLR		= 0x2,
	NVME_ST_RESULT_NS_REMOVED	= 0x3,
	NVME_ST_RESULT_ABORTED_FORMAT	= 0x4,
	NVME_ST_RESULT_FATAL_ERR	= 0x5,
	NVME_ST_RESULT_UNKNOWN_SEG_FAIL	= 0x6,
	NVME_ST_RESULT_KNOWN_SEG_FAIL	= 0x7,
	NVME_ST_RESULT_ABORTED_UNKNOWN	= 0x8,
	NVME_ST_RESULT_ABORTED_SANITIZE	= 0x9,
	NVME_ST_RESULT_NOT_USED		= 0xf,
	NVME_ST_RESULT_SHIFT		= 0,
	NVME_ST_RESULT_MASK		= 0xf,
};

#define NVME_ST_RESULT(result)	NVME_GET(result, ST_RESULT)

/**
 * enum nvme_st_code - Self-test Code value
 * @NVME_ST_CODE_RESERVED: Reserved.
 * @NVME_ST_CODE_SHORT:	   Short device self-test operation.
 * @NVME_ST_CODE_EXTENDED: Extended device self-test operation.
 * @NVME_ST_CODE_HOST_INIT:Host-Initiated Refresh operation.
 * @NVME_ST_CODE_VS:	   Vendor specific.
 * @NVME_ST_CODE_ABORT:	   Abort device self-test operation.
 * @NVME_ST_CODE_SHIFT:	   Shift amount to get the code value from the
 *			   &struct nvme_st_result.dsts field.
 * @NVME_ST_CODE_MASK: Self-test code mask
 */
enum nvme_st_code {
	NVME_ST_CODE_RESERVED		= 0x0,
	NVME_ST_CODE_SHORT		= 0x1,
	NVME_ST_CODE_EXTENDED		= 0x2,
	NVME_ST_CODE_HOST_INIT		= 0x3,
	NVME_ST_CODE_VS			= 0xe,
	NVME_ST_CODE_ABORT		= 0xf,
	NVME_ST_CODE_SHIFT		= 4,
	NVME_ST_CODE_MASK		= 0xf,
};

#define NVME_ST_CODE(code)	NVME_GET(code, ST_CODE)

/**
 * enum nvme_st_curr_op - Current Device Self-Test Operation
 * @NVME_ST_CURR_OP_NOT_RUNNING: No device self-test operation in progress.
 * @NVME_ST_CURR_OP_SHORT:	 Short device self-test operation in progress.
 * @NVME_ST_CURR_OP_EXTENDED:	 Extended device self-test operation in
 *				 progress.
 * @NVME_ST_CURR_OP_VS:		 Vendor specific.
 * @NVME_ST_CURR_OP_RESERVED:	 Reserved.
 * @NVME_ST_CURR_OP_SHIFT: Device self-test operation status shift
 * @NVME_ST_CURR_OP_MASK:	 Mask to get the current operation value from
 *				 the &struct
 *				 nvme_self_test_log.current_operation field.
 * @NVME_ST_CURR_OP_CMPL_SHIFT: Current device self-test completion shift
 * @NVME_ST_CURR_OP_CMPL_MASK:	 Mask to get the current operation completion
 *				 value from the &struct
 *				 nvme_self_test_log.completion field.
 */
enum nvme_st_curr_op {
	NVME_ST_CURR_OP_NOT_RUNNING	= 0x0,
	NVME_ST_CURR_OP_SHORT		= 0x1,
	NVME_ST_CURR_OP_EXTENDED	= 0x2,
	NVME_ST_CURR_OP_VS		= 0xe,
	NVME_ST_CURR_OP_RESERVED	= 0xf,
	NVME_ST_CURR_OP_SHIFT		= 0,
	NVME_ST_CURR_OP_MASK		= 0xf,
	NVME_ST_CURR_OP_CMPL_SHIFT	= 0,
	NVME_ST_CURR_OP_CMPL_MASK	= 0x7f,
};

#define NVME_ST_CURR_OP(op)		NVME_GET(op, ST_CURR_OP)
#define NVME_ST_CURR_OP_CMPL(op)	NVME_GET(op, ST_CURR_OP_CMPL)

/**
 * enum nvme_st_valid_diag_info - Valid Diagnostic Information
 * @NVME_ST_VALID_DIAG_INFO_NSID:  NSID Valid: if set, then the contents of
 *				   the Namespace Identifier field are valid.
 * @NVME_ST_VALID_DIAG_INFO_FLBA:  FLBA Valid: if set, then the contents of
 *				   the Failing LBA field are valid.
 * @NVME_ST_VALID_DIAG_INFO_SCT:   SCT Valid: if set, then the contents of
 *				   the Status Code Type field are valid.
 * @NVME_ST_VALID_DIAG_INFO_SC:	   SC Valid: if set, then the contents of
 *				   the Status Code field are valid.
 */
enum nvme_st_valid_diag_info {
	NVME_ST_VALID_DIAG_INFO_NSID		= 1 << 0,
	NVME_ST_VALID_DIAG_INFO_FLBA		= 1 << 1,
	NVME_ST_VALID_DIAG_INFO_SCT		= 1 << 2,
	NVME_ST_VALID_DIAG_INFO_SC		= 1 << 3,
};

/**
 * enum nvme_st_result_stct - Status code type
 * @NVME_ST_RESULT_STCT_ASTCI_SHIFT:	ASTCI shift
 * @NVME_ST_RESULT_STCT_ASTCI_MASK:	ASTCI mask
 */
enum nvme_st_result_stct {
	NVME_ST_RESULT_STCT_ASTCI_SHIFT	= 0,
	NVME_ST_RESULT_STCT_ASTCI_MASK	= 0x7,
};

#define NVME_ST_RESULT_STCT_ASTCI(stct)	NVME_GET(stct, ST_RESULT_STCT_ASTCI)

/**
 * struct nvme_self_test_log - Device Self-test (Log Identifier 06h)
 * @current_operation: Current Device Self-Test Operation: indicates the status
 *		       of the current device self-test operation. If a device
 *		       self-test operation is in process (i.e., this field is
 *		       set to #NVME_ST_CURR_OP_SHORT or
 *		       #NVME_ST_CURR_OP_EXTENDED), then the controller shall not
 *		       set this field to #NVME_ST_CURR_OP_NOT_RUNNING until a
 *		       new Self-test Result Data Structure is created (i.e., if
 *		       a device self-test operation completes or is aborted,
 *		       then the controller shall create a Self-test Result Data
 *		       Structure prior to setting this field to
 *		       #NVME_ST_CURR_OP_NOT_RUNNING). See &enum nvme_st_curr_op.
 * @completion:	       Current Device Self-Test Completion: indicates the
 *		       percentage of the device self-test operation that is
 *		       complete (e.g., a value of 25 indicates that 25% of the
 *		       device self-test operation is complete and 75% remains to
 *		       be tested). If the @current_operation field is cleared to
 *		       #NVME_ST_CURR_OP_NOT_RUNNING (indicating there is no
 *		       device self-test operation in progress), then this field
 *		       is ignored.
 * @rsvd:	       Reserved
 * @result:	       Self-test Result Data Structures, see
 *		       &struct nvme_st_result.
 */
struct nvme_self_test_log {
	__u8			current_operation;
	__u8			completion;
	__u8			rsvd[2];
	struct nvme_st_result	result[NVME_LOG_ST_MAX_RESULTS];
} __attribute__((packed));

/**
 * enum nvme_log_telemetry_host_lsp - Telemetry Host-Initiated log specific
 *				      field
 * @NVME_LOG_TELEM_HOST_LSP_RETAIN:	Get Telemetry Data Blocks
 * @NVME_LOG_TELEM_HOST_LSP_CREATE:	Create Telemetry Data Blocks
 */
enum nvme_log_telemetry_host_lsp {
	NVME_LOG_TELEM_HOST_LSP_RETAIN			= 0,
	NVME_LOG_TELEM_HOST_LSP_CREATE			= 1,
};

/**
 * enum nvme_telemetry_da - Telemetry Log Data Area
 * @NVME_TELEMETRY_DA_CTRL_DETERMINE:	The controller determines the data areas
 *					to be created
 * @NVME_TELEMETRY_DA_1:		Data Area 1
 * @NVME_TELEMETRY_DA_2:		Data Area 2
 * @NVME_TELEMETRY_DA_3:		Data Area 3
 * @NVME_TELEMETRY_DA_4:		Data Area 4
 */
enum nvme_telemetry_da {
	NVME_TELEMETRY_DA_CTRL_DETERMINE	= 0,
	NVME_TELEMETRY_DA_1			= 1,
	NVME_TELEMETRY_DA_2			= 2,
	NVME_TELEMETRY_DA_3			= 3,
	NVME_TELEMETRY_DA_4			= 4,
};

/**
 * struct nvme_telemetry_log - Retrieve internal data specific to the
 *			       manufacturer.
 * @lpi:       Log Identifier, either %NVME_LOG_LID_TELEMETRY_HOST or
 *	       %NVME_LOG_LID_TELEMETRY_CTRL
 * @rsvd1:     Reserved
 * @ieee:      IEEE OUI Identifier is the Organization Unique Identifier (OUI)
 *	       for the controller vendor that is able to interpret the data.
 * @dalb1:     Telemetry Host/Controller Initiated Data Area 1 Last Block is
 *	       the value of the last block in this area.
 * @dalb2:     Telemetry Host/Controller Initiated Data Area 1 Last Block is
 *	       the value of the last block in this area.
 * @dalb3:     Telemetry Host/ControllerInitiated Data Area 1 Last Block is
 *	       the value of the last block in this area.
 * @rsvd14:    Reserved
 * @dalb4:     Telemetry Host/Controller Initiated Data Area 4 Last Block is
 *	       the value of the last block in this area.
 * @rsvd20:    Reserved
 * @ths:       Telemetry Host-Initiated Scope
 * @hostdgn:   Telemetry Host-Initiated Data Generation Number is a
 *	       value that is incremented each time the host initiates a
 *	       capture of its internal controller state in the controller.
 * @tcs:       Telemetry Controller-Initiated Scope
 * @ctrlavail: Telemetry Controller-Initiated Data Available, if cleared,
 *	       then the controller telemetry log does not contain saved
 *	       internal controller state. If this field is set to 1h, the
 *	       controller log contains saved internal controller state. If
 *	       this field is set to 1h, the data will be latched until the
 *	       host releases it by reading the log with RAE cleared.
 * @ctrldgn:   Telemetry Controller-Initiated Data Generation Number is
 *	       a value that is incremented each time the controller initiates a
 *	       capture of its internal controller state in the controller .
 * @rsnident:  Reason Identifiers a vendor specific identifier that describes
 *	       the operating conditions of the controller at the time of
 *	       capture.
 * @data_area: Telemetry data blocks, vendor specific information data.
 *
 * This log consists of a header describing the log and zero or more Telemetry
 * Data Blocks. All Telemetry Data Blocks are %NVME_LOG_TELEM_BLOCK_SIZE, 512
 * bytes, in size. This log captures the controller’s internal state.
 */
struct nvme_telemetry_log {
	__u8	lpi;
	__u8	rsvd1[4];
	__u8	ieee[3];
	__le16	dalb1;
	__le16	dalb2;
	__le16	dalb3;
	__u8	rsvd14[2];
	__le32	dalb4;
	__u8	rsvd20[360];
	__u8	ths;
	union { // [381]
		__u8	hostdgn;
		__u8	tcs;
	};
	__u8	ctrlavail;
	__u8	ctrldgn;
	__u8	rsnident[128];
	__u8	data_area[];
};

/**
 * struct nvme_endurance_group_log -  Endurance Group Information Log
 * @critical_warning:		Critical Warning
 * @endurance_group_features:	Endurance Group Features
 * @rsvd2:			Reserved
 * @avl_spare:			Available Spare
 * @avl_spare_threshold:	Available Spare Threshold
 * @percent_used:		Percentage Used
 * @domain_identifier:		Domain Identifier
 * @rsvd8:			Reserved
 * @endurance_estimate:		Endurance Estimate
 * @data_units_read:		Data Units Read
 * @data_units_written:		Data Units Written
 * @media_units_written:	Media Units Written
 * @host_read_cmds:		Host Read Commands
 * @host_write_cmds:		Host Write Commands
 * @media_data_integrity_err:	Media and Data Integrity Errors
 * @num_err_info_log_entries:	Number of Error Information Log Entries
 * @total_end_grp_cap:		Total Endurance Group Capacity
 * @unalloc_end_grp_cap:	Unallocated Endurance Group Capacity
 * @rsvd192:			Reserved
 */
struct nvme_endurance_group_log {
	__u8	critical_warning;
	__u8	endurance_group_features;
	__u8	rsvd2;
	__u8	avl_spare;
	__u8	avl_spare_threshold;
	__u8	percent_used;
	__le16	domain_identifier;
	__u8	rsvd8[24];
	__u8	endurance_estimate[16];
	__u8	data_units_read[16];
	__u8	data_units_written[16];
	__u8	media_units_written[16];
	__u8	host_read_cmds[16];
	__u8	host_write_cmds[16];
	__u8	media_data_integrity_err[16];
	__u8	num_err_info_log_entries[16];
	__u8	total_end_grp_cap[16];
	__u8	unalloc_end_grp_cap[16];
	__u8	rsvd192[320];
};

/**
 * enum nvme_eg_critical_warning_flags - Endurance Group Information Log -
 *					 Critical Warning
 * @NVME_EG_CRITICAL_WARNING_SPARE:	Available spare capacity of the
 *					Endurance Group has fallen below the
 *					threshold
 * @NVME_EG_CRITICAL_WARNING_DEGRADED:	Endurance Group reliability has been
 *					degraded
 * @NVME_EG_CRITICAL_WARNING_READ_ONLY:	Endurance Group have been placed in read
 *					only mode
 */
enum nvme_eg_critical_warning_flags {
	NVME_EG_CRITICAL_WARNING_SPARE		= 1 << 0,
	NVME_EG_CRITICAL_WARNING_DEGRADED	= 1 << 2,
	NVME_EG_CRITICAL_WARNING_READ_ONLY	= 1 << 3,
};

/**
 * struct nvme_aggregate_endurance_group_event - Endurance Group Event Aggregate
 * @num_entries:	Number or entries
 * @entries:		List of entries
 */
struct nvme_aggregate_endurance_group_event {
	__le64	num_entries;
	__le16	entries[];
};

/**
 * struct nvme_nvmset_predictable_lat_log - Predictable Latency Mode -
 *					    Deterministic Threshold
 *					    Configuration Data
 * @status:		Status
 * @rsvd1:		Reserved
 * @event_type:		Event Type
 * @rsvd4:		Reserved
 * @dtwin_rt:		DTWIN Reads Typical
 * @dtwin_wt:		DTWIN Writes Typical
 * @dtwin_tmax:		DTWIN Time Maximum
 * @ndwin_tmin_hi:	NDWIN Time Minimum High
 * @ndwin_tmin_lo:	NDWIN Time Minimum Low
 * @rsvd72:		Reserved
 * @dtwin_re:		DTWIN Reads Estimate
 * @dtwin_we:		DTWIN Writes Estimate
 * @dtwin_te:		DTWIN Time Estimate
 * @rsvd152:		Reserved
 */
struct nvme_nvmset_predictable_lat_log {
	__u8	status;
	__u8	rsvd1;
	__le16	event_type;
	__u8	rsvd4[28];
	__le64	dtwin_rt;
	__le64	dtwin_wt;
	__le64	dtwin_tmax;
	__le64	ndwin_tmin_hi;
	__le64	ndwin_tmin_lo;
	__u8	rsvd72[56];
	__le64	dtwin_re;
	__le64	dtwin_we;
	__le64	dtwin_te;
	__u8	rsvd152[360];
};

/**
 * enum nvme_nvmeset_pl_status -  Predictable Latency Per NVM Set Log - Status
 * @NVME_NVMSET_PL_STATUS_DISABLED:	Not used (Predictable Latency Mode not
 *					enabled)
 * @NVME_NVMSET_PL_STATUS_DTWIN:	Deterministic Window (DTWIN)
 * @NVME_NVMSET_PL_STATUS_NDWIN:	Non-Deterministic Window (NDWIN)
 */
enum nvme_nvmeset_pl_status {
	NVME_NVMSET_PL_STATUS_DISABLED	= 0,
	NVME_NVMSET_PL_STATUS_DTWIN	= 1,
	NVME_NVMSET_PL_STATUS_NDWIN	= 2,
};

/**
 * enum nvme_nvmset_pl_events - Predictable Latency Per NVM Set Log - Event Type
 * @NVME_NVMSET_PL_EVENT_DTWIN_READ_WARN:	DTWIN Reads Warning
 * @NVME_NVMSET_PL_EVENT_DTWIN_WRITE_WARN:	DTWIN Writes Warning
 * @NVME_NVMSET_PL_EVENT_DTWIN_TIME_WARN:	DTWIN Time Warning
 * @NVME_NVMSET_PL_EVENT_DTWIN_EXCEEDED:	Autonomous transition from DTWIN
 *						to NDWIN due to typical or
 *						maximum value exceeded
 * @NVME_NVMSET_PL_EVENT_DTWIN_EXCURSION:	Autonomous transition from DTWIN
 *						to NDWIN due to Deterministic
 *						Excursion
 */
enum nvme_nvmset_pl_events {
	NVME_NVMSET_PL_EVENT_DTWIN_READ_WARN	= 1 << 0,
	NVME_NVMSET_PL_EVENT_DTWIN_WRITE_WARN	= 1 << 1,
	NVME_NVMSET_PL_EVENT_DTWIN_TIME_WARN	= 1 << 2,
	NVME_NVMSET_PL_EVENT_DTWIN_EXCEEDED	= 1 << 14,
	NVME_NVMSET_PL_EVENT_DTWIN_EXCURSION	= 1 << 15,
};

/**
 * struct nvme_aggregate_predictable_lat_event - Predictable Latency Event
 *						 Aggregate Log Page
 * @num_entries:	Number of entries
 * @entries:		Entry list
 */
struct nvme_aggregate_predictable_lat_event {
	__le64	num_entries;
	__le16	entries[];
};

/**
 * struct nvme_ana_group_desc - ANA Group Descriptor
 * @grpid:	ANA group id
 * @nnsids:	Number of namespaces in @nsids
 * @chgcnt:	Change counter
 * @state:	ANA state
 * @rsvd17:	Reserved
 * @nsids:	List of namespaces
 */
struct nvme_ana_group_desc {
	__le32	grpid;
	__le32	nnsids;
	__le64	chgcnt;
	__u8	state;
	__u8	rsvd17[15];
	__le32	nsids[];
};

/**
 * enum nvme_ana_state - ANA Group Descriptor - Asymmetric Namespace Access
 *			 State
 * @NVME_ANA_STATE_OPTIMIZED:		ANA Optimized state
 * @NVME_ANA_STATE_NONOPTIMIZED:	ANA Non-Optimized state
 * @NVME_ANA_STATE_INACCESSIBLE:	ANA Inaccessible state
 * @NVME_ANA_STATE_PERSISTENT_LOSS:	ANA Persistent Loss state
 * @NVME_ANA_STATE_CHANGE:		ANA Change state
 */
enum nvme_ana_state {
	NVME_ANA_STATE_OPTIMIZED	= 0x1,
	NVME_ANA_STATE_NONOPTIMIZED	= 0x2,
	NVME_ANA_STATE_INACCESSIBLE	= 0x3,
	NVME_ANA_STATE_PERSISTENT_LOSS	= 0x4,
	NVME_ANA_STATE_CHANGE		= 0xf,
};

/**
 * struct nvme_ana_log -  Asymmetric Namespace Access Log
 * @chgcnt:	Change Count
 * @ngrps:	Number of ANA Group Descriptors
 * @rsvd10:	Reserved
 * @descs:	ANA Group Descriptor
 */
struct nvme_ana_log {
	__le64	chgcnt;
	__le16	ngrps;
	__u8	rsvd10[6];
	struct nvme_ana_group_desc descs[];
};

/**
 * struct nvme_persistent_event_log - Persistent Event Log
 * @lid:	Log Identifier
 * @rsvd1:	Reserved
 * @tnev:	Total Number of Events
 * @tll:	Total Log Length
 * @rv:		Log Revision
 * @rsvd17:	Reserved
 * @lhl:	Log Header Length
 * @ts:		Timestamp
 * @poh:	Power on Hours
 * @pcc:	Power Cycle Count
 * @vid:	PCI Vendor ID
 * @ssvid:	PCI Subsystem Vendor ID
 * @sn:		Serial Number
 * @mn:		Model Number
 * @subnqn:	NVM Subsystem NVMe Qualified Name
 * @gen_number: Generation Number
 * @rci:	Reporting Context Information
 * @rsvd378:	Reserved
 * @seb:	Supported Events Bitmap
 */
struct nvme_persistent_event_log {
	__u8	lid;
	__u8	rsvd1[3];
	__le32	tnev;
	__le64	tll;
	__u8	rv;
	__u8	rsvd17;
	__le16	lhl;
	__le64	ts;
	__u8	poh[16];
	__le64	pcc;
	__le16	vid;
	__le16	ssvid;
	char	sn[20];
	char	mn[40];
	char	subnqn[NVME_NQN_LENGTH];
	__le16	gen_number;
	__le32	rci;
	__u8	rsvd378[102];
	__u8	seb[32];
} __attribute__((packed));

/**
 * enum nvme_pel_rci - This field indicates the persistent event log reporting
 *		       context
 * @NVME_PEL_RCI_RCPID_SHIFT:	Shift amount to get the reporting context port
 *				identifier from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RCPIT_SHIFT:	Shift amount to get the reporting context port
 *				identifier type from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RCE_SHIFT:	Shift amount to get the reporting context exists
 *				from the &struct nvme_persistent_event_log.rci
 *				field.
 * @NVME_PEL_RCI_RSVD_SHIFT:	Shift amount to get the reserved reporting
 *				context from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RCPID_MASK:	Mask to get the reporting context port
 *				identifier from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RCPIT_MASK:	Mask to get the reporting context port
 *				identifier type from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RCE_MASK:	Mask to get the reporting context exists from
 *				the &struct nvme_persistent_event_log.rci field.
 * @NVME_PEL_RCI_RSVD_MASK:	Mask to get the reserved reporting context from
 *				the &struct nvme_persistent_event_log.rci field.
 */
enum nvme_pel_rci {
	NVME_PEL_RCI_RCPID_SHIFT	= 0,
	NVME_PEL_RCI_RCPIT_SHIFT	= 16,
	NVME_PEL_RCI_RCE_SHIFT		= 18,
	NVME_PEL_RCI_RSVD_SHIFT		= 19,
	NVME_PEL_RCI_RCPID_MASK		= 0xffff,
	NVME_PEL_RCI_RCPIT_MASK		= 0x3,
	NVME_PEL_RCI_RCE_MASK		= 0x1,
	NVME_PEL_RCI_RSVD_MASK		= 0x1fff,
};

#define NVME_PEL_RCI_RCPID(rci)	NVME_GET(rci, PEL_RCI_RCPID)
#define NVME_PEL_RCI_RCPIT(rci)	NVME_GET(rci, PEL_RCI_RCPIT)
#define NVME_PEL_RCI_RCE(rci)	NVME_GET(rci, PEL_RCI_RCE)
#define NVME_PEL_RCI_RSVD(rci)	NVME_GET(rci, PEL_RCI_RSVD)

/**
 * enum nvme_pel_rci_rcpit - Persistent Event Log Reporting Context - Port
 *			     Identifier Type
 * @NVME_PEL_RCI_RCPIT_NOT_EXIST:	Does not already exist
 * @NVME_PEL_RCI_RCPIT_EST_PORT:	Established by an NVM subsystem port
 * @NVME_PEL_RCI_RCPIT_EST_ME:		Established by a Management Endpoint
 */
enum nvme_pel_rci_rcpit {
	NVME_PEL_RCI_RCPIT_NOT_EXIST	= 0,
	NVME_PEL_RCI_RCPIT_EST_PORT	= 1,
	NVME_PEL_RCI_RCPIT_EST_ME	= 2,
};

/**
 * struct nvme_persistent_event_entry - Persistent Event
 * @etype:	Event Type
 * @etype_rev:	Event Type Revision
 * @ehl:	Event Header Length
 * @ehai:	Event Header Additional Info
 * @cntlid:	Controller Identifier
 * @ets:	Event Timestamp
 * @pelpid:	Port Identifier
 * @rsvd16:	Reserved
 * @vsil:	Vendor Specific Information Length
 * @el:		Event Length
 */
struct nvme_persistent_event_entry {
	__u8	etype;
	__u8	etype_rev;
	__u8	ehl;
	__u8	ehai;
	__le16	cntlid;
	__le64	ets;
	__le16	pelpid;
	__u8	rsvd16[4];
	__le16	vsil;
	__le16	el;
} __attribute__((packed));

/**
 * enum nvme_persistent_event_types - Persistent event log events
 * @NVME_PEL_SMART_HEALTH_EVENT:	SMART / Health Log Snapshot Event
 * @NVME_PEL_FW_COMMIT_EVENT:		Firmware Commit Event
 * @NVME_PEL_TIMESTAMP_EVENT:		Timestamp Change Event
 * @NVME_PEL_POWER_ON_RESET_EVENT:	Power-on or Reset Event
 * @NVME_PEL_NSS_HW_ERROR_EVENT:	NVM Subsystem Hardware Error Event
 * @NVME_PEL_CHANGE_NS_EVENT:		Change Namespace Event
 * @NVME_PEL_FORMAT_START_EVENT:	Format NVM Start Event
 * @NVME_PEL_FORMAT_COMPLETION_EVENT:	Format NVM Completion Event
 * @NVME_PEL_SANITIZE_START_EVENT:	Sanitize Start Event
 * @NVME_PEL_SANITIZE_COMPLETION_EVENT:	Sanitize Completion Event
 * @NVME_PEL_SET_FEATURE_EVENT:		Set Feature Event
 * @NVME_PEL_TELEMETRY_CRT:		Telemetry Log Create Event
 * @NVME_PEL_THERMAL_EXCURSION_EVENT:	Thermal Excursion Event
 * @NVME_PEL_SANITIZE_MEDIA_VERIF_EVENT:Sanitize Media Verification Event
 * @NVME_PEL_CONF_DEV_PERSONALITY_CHG_EVENT: Configurable Device Personality
 *					Change Event
 * @NVME_PEL_EXPORT_NVMS_CHG_EVENT:	Exported NVM Subsystem Change Event
 * @NVME_PEL_VENDOR_SPECIFIC_EVENT:	Vendor Specific Event
 * @NVME_PEL_TCG_DEFINED_EVENT:		TCG Defined Event
 */
enum nvme_persistent_event_types {
	NVME_PEL_SMART_HEALTH_EVENT		= 0x01,
	NVME_PEL_FW_COMMIT_EVENT		= 0x02,
	NVME_PEL_TIMESTAMP_EVENT		= 0x03,
	NVME_PEL_POWER_ON_RESET_EVENT		= 0x04,
	NVME_PEL_NSS_HW_ERROR_EVENT		= 0x05,
	NVME_PEL_CHANGE_NS_EVENT		= 0x06,
	NVME_PEL_FORMAT_START_EVENT		= 0x07,
	NVME_PEL_FORMAT_COMPLETION_EVENT	= 0x08,
	NVME_PEL_SANITIZE_START_EVENT		= 0x09,
	NVME_PEL_SANITIZE_COMPLETION_EVENT	= 0x0a,
	NVME_PEL_SET_FEATURE_EVENT		= 0x0b,
	NVME_PEL_TELEMETRY_CRT			= 0x0c,
	NVME_PEL_THERMAL_EXCURSION_EVENT	= 0x0d,
	NVME_PEL_SANITIZE_MEDIA_VERIF_EVENT	= 0x0e,
	NVME_PEL_CONF_DEV_PERSONALITY_CHG_EVENT	= 0x0f,
	NVME_PEL_EXPORT_NVMS_CHG_EVENT		= 0x10,
	NVME_PEL_VENDOR_SPECIFIC_EVENT		= 0xde,
	NVME_PEL_TCG_DEFINED_EVENT		= 0xdf,
};

/**
 * enum nvme_pel_ehai - This field indicates the persistent event header
 *			additional information
 * @NVME_PEL_EHAI_PIT_SHIFT:	Shift amount to get the reporting context port
 *				identifier from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_EHAI_RSVD_SHIFT:	Shift amount to get the reserved reporting
 *				context from the &struct
 *				nvme_persistent_event_log.rci field.
 * @NVME_PEL_EHAI_PIT_MASK:	Mask to get the reporting context port
 *				identifier from the &struct nvme_st_result.dsts
 *				field.
 * @NVME_PEL_EHAI_RSVD_MASK:	Mask to get the reserved reporting context from
 *				the &struct nvme_st_result.dsts field.
 */
enum nvme_pel_ehai {
	NVME_PEL_EHAI_PIT_SHIFT		= 0,
	NVME_PEL_EHAI_RSVD_SHIFT	= 2,
	NVME_PEL_EHAI_PIT_MASK		= 0x3,
	NVME_PEL_EHAI_RSVD_MASK		= 0x3f,
};

#define NVME_PEL_EHAI_PIT(ehai)		NVME_GET(ehai, PEL_EHAI_PIT)
#define NVME_PEL_EHAI_RSVD(ehai)	NVME_GET(ehai, PEL_EHAI_RSVD)

/**
 * enum nvme_pel_ehai_pit - Persistent Event Header Additional Information -
 *			    Port Identifier Type
 * @NVME_PEL_EHAI_PIT_NOT_REPORTED:	PIT not reported and PELPID does not
 *					apply
 * @NVME_PEL_EHAI_PIT_NSS_PORT:		NVM subsystem port
 * @NVME_PEL_EHAI_PIT_NMI_PORT:		NVMe-MI port
 * @NVME_PEL_EHAI_PIT_NOT_ASSOCIATED:	Event not associated with any port and
 *					PELPID does not apply
 */
enum nvme_pel_ehai_pit {
	NVME_PEL_EHAI_PIT_NOT_REPORTED		= 0,
	NVME_PEL_EHAI_PIT_NSS_PORT		= 1,
	NVME_PEL_EHAI_PIT_NMI_PORT		= 2,
	NVME_PEL_EHAI_PIT_NOT_ASSOCIATED	= 3,
};

/**
 * enum nvme_pel_vsedt_code - Persistent Event Log - Vendor Specific Event Data
 *			      Type Code
 * @NVME_PEL_VSEDT_RSVD:		Reserved
 * @NVME_PEL_VSEDT_EVENT_NAME:		Event Name
 * @NVME_PEL_VSEDT_ASCII_STRING:	ASCII String
 * @NVME_PEL_VSEDT_BINARY:		Binary
 * @NVME_PEL_VSEDT_SIGNED_INT:		Signed Integer
 */
enum nvme_pel_vsedt_code {
	NVME_PEL_VSEDT_RSVD		= 0,
	NVME_PEL_VSEDT_EVENT_NAME	= 1,
	NVME_PEL_VSEDT_ASCII_STRING	= 2,
	NVME_PEL_VSEDT_BINARY		= 3,
	NVME_PEL_VSEDT_SIGNED_INT	= 4,
};

/**
 * struct nvme_vs_event_desc -  Vendor Specific Event Descriptor
 * @vsec:	Vendor Specific Event Code
 * @vsedt:	Vendor Specific Event Data Type
 * @uidx:	UUID Index
 * @vsedl:	Vendor Specific Event Data Length
 */
struct nvme_vs_event_desc {
	__le16	vsec;
	__u8	vsedt;
	__u8	uidx;
	__le16	vsedl;
};

/**
 * struct nvme_fw_commit_event - Firmware Commit Event Data
 * @old_fw_rev:			Old Firmware Revision
 * @new_fw_rev:			New Firmware Revision
 * @fw_commit_action:		Firmware Commit Action
 * @fw_slot:			Firmware Slot
 * @sct_fw:			Status Code Type for Firmware Commit Command
 * @sc_fw:			Status Returned for Firmware Commit Command
 * @vndr_assign_fw_commit_rc:	Vendor Assigned Firmware Commit Result Code
 */
struct nvme_fw_commit_event {
	__le64	old_fw_rev;
	__le64	new_fw_rev;
	__u8	fw_commit_action;
	__u8	fw_slot;
	__u8	sct_fw;
	__u8	sc_fw;
	__le16	vndr_assign_fw_commit_rc;
} __attribute__((packed));

#define NVME_TIMESTAMP_ATTR_SYNC(attr)	NVME_GET(attr, TIMESTAMP_ATTR_SYNC)
#define NVME_TIMESTAMP_ATTR_TO(attr)	NVME_GET(attr, TIMESTAMP_ATTR_TO)

/**
 * struct nvme_time_stamp_change_event - Timestamp Change Event
 * @previous_timestamp:		Previous Timestamp
 * @ml_secs_since_reset:	Milliseconds Since Reset
 */
struct nvme_time_stamp_change_event {
	__le64	previous_timestamp;
	__le64	ml_secs_since_reset;
};

/**
 * struct nvme_power_on_reset_info_list - Controller Reset Information
 * @cid:			Controller ID
 * @fw_act:			Firmware Activation
 * @op_in_prog:			Operation in Progress
 * @rsvd4:			Reserved
 * @ctrl_power_cycle:		Controller Power Cycle
 * @power_on_ml_seconds:	Power on milliseconds
 * @ctrl_time_stamp:		Controller Timestamp
 */
struct nvme_power_on_reset_info_list {
	__le16	 cid;
	__u8	 fw_act;
	__u8	 op_in_prog;
	__u8	 rsvd4[12];
	__le32	 ctrl_power_cycle;
	__le64	 power_on_ml_seconds;
	__le64	 ctrl_time_stamp;
} __attribute__((packed));

/**
 * struct nvme_nss_hw_err_event -  NVM Subsystem Hardware Error Event
 * @nss_hw_err_event_code:	NVM Subsystem Hardware Error Event Code
 * @rsvd2:			Reserved
 * @add_hw_err_info:		Additional Hardware Error Information
 */
struct nvme_nss_hw_err_event {
	__le16	nss_hw_err_event_code;
	__u8	rsvd2[2];
	__u8	*add_hw_err_info;
};

/**
 * struct nvme_change_ns_event - Change Namespace Event Data
 * @nsmgt_cdw10:	Namespace Management CDW10
 * @rsvd4:		Reserved
 * @nsze:		Namespace Size
 * @rsvd16:		Reserved
 * @nscap:		Namespace Capacity
 * @flbas:		Formatted LBA Size
 * @dps:		End-to-end Data Protection Type Settings
 * @nmic:		Namespace Multi-path I/O and Namespace Sharing
 *			Capabilities
 * @rsvd35:		Reserved
 * @ana_grp_id:		ANA Group Identifier
 * @nvmset_id:		NVM Set Identifier
 * @rsvd42:		Reserved
 * @nsid:		Namespace ID
 */
struct nvme_change_ns_event {
	__le32	nsmgt_cdw10;
	__u8	rsvd4[4];
	__le64	nsze;
	__u8	rsvd16[8];
	__le64	nscap;
	__u8	flbas;
	__u8	dps;
	__u8	nmic;
	__u8	rsvd35;
	__le32	ana_grp_id;
	__le16	nvmset_id;
	__le16	rsvd42;
	__le32	nsid;
};

/**
 * struct nvme_format_nvm_start_event - Format NVM Start Event Data
 * @nsid:		Namespace Identifier
 * @fna:		Format NVM Attributes
 * @rsvd5:		Reserved
 * @format_nvm_cdw10:	Format NVM CDW10
 */
struct nvme_format_nvm_start_event {
	__le32	nsid;
	__u8	fna;
	__u8	rsvd5[3];
	__le32	format_nvm_cdw10;
};

/**
 * struct nvme_format_nvm_compln_event - Format NVM Completion Event Data
 * @nsid:		Namespace Identifier
 * @smallest_fpi:	Smallest Format Progress Indicator
 * @format_nvm_status:	Format NVM Status
 * @compln_info:	Completion Information
 * @status_field:	Status Field
 */
struct nvme_format_nvm_compln_event {
	__le32	nsid;
	__u8	smallest_fpi;
	__u8	format_nvm_status;
	__le16	compln_info;
	__le32	status_field;
};

/**
 * struct nvme_sanitize_start_event - Sanitize Start Event Data
 * @sani_cap:	SANICAP
 * @sani_cdw10:	Sanitize CDW10
 * @sani_cdw11:	Sanitize CDW11
 */
struct nvme_sanitize_start_event {
	__le32	sani_cap;
	__le32	sani_cdw10;
	__le32	sani_cdw11;
};

/**
 * struct nvme_sanitize_compln_event - Sanitize Completion Event Data
 * @sani_prog:		Sanitize Progress
 * @sani_status:	Sanitize Status
 * @cmpln_info:		Completion Information
 * @rsvd6:		Reserved
 */
struct nvme_sanitize_compln_event {
	__le16	sani_prog;
	__le16	sani_status;
	__le16	cmpln_info;
	__u8	rsvd6[2];
};

/**
 * struct nvme_set_feature_event - Set Feature Event Data
 * @layout:	Set Feature Event Layout
 * @cdw_mem:	Command Dwords Memory buffer
 */
struct nvme_set_feature_event {
	__le32	layout;
	__le32	cdw_mem[];
};

/**
 * enum nvme_set_feat_event_layout - This field indicates the set feature event
 *				     layout
 * @NVME_SET_FEAT_EVENT_DW_COUNT_SHIFT:	Shift amount to get the Dword count from
 *					the &struct
 *					nvme_set_feature_event.layout field.
 * @NVME_SET_FEAT_EVENT_CC_DW0_SHIFT:	Shift amount to get the logged command
 *					completion Dword 0 from the &struct
 *					nvme_set_feature_event.layout field.
 * @NVME_SET_FEAT_EVENT_MB_COUNT_SHIFT:	Shift amount to get the memory buffer
 *					count from the &struct
 *					nvme_set_feature_event.layout field.
 * @NVME_SET_FEAT_EVENT_DW_COUNT_MASK:	Mask to get the Dword count from the
 *					&struct nvme_set_feature_event.layout
 *					field.
 * @NVME_SET_FEAT_EVENT_CC_DW0_MASK:	Mask to get the logged command
 *					completion Dword 0 from the &struct
 *					nvme_set_feature_event.layout field.
 * @NVME_SET_FEAT_EVENT_MB_COUNT_MASK:	Mask to get the memory buffer count from
 *					the &struct
 *					nvme_set_feature_event.layout field.
 */
enum nvme_set_feat_event_layout {
	NVME_SET_FEAT_EVENT_DW_COUNT_SHIFT	= 0,
	NVME_SET_FEAT_EVENT_CC_DW0_SHIFT	= 3,
	NVME_SET_FEAT_EVENT_MB_COUNT_SHIFT	= 16,
	NVME_SET_FEAT_EVENT_DW_COUNT_MASK	= 0x7,
	NVME_SET_FEAT_EVENT_CC_DW0_MASK		= 0x1,
	NVME_SET_FEAT_EVENT_MB_COUNT_MASK	= 0xffff,
};

#define NVME_SET_FEAT_EVENT_DW_COUNT(layout) \
	NVME_GET(layout, SET_FEAT_EVENT_DW_COUNT)
#define NVME_SET_FEAT_EVENT_CC_DW0(layout) \
	NVME_GET(layout, SET_FEAT_EVENT_CC_DW0)
#define NVME_SET_FEAT_EVENT_MB_COUNT(layout) \
	NVME_GET(layout, SET_FEAT_EVENT_MB_COUNT)

/**
 * struct nvme_thermal_exc_event -  Thermal Excursion Event Data
 * @over_temp:	Over Temperature
 * @threshold:	temperature threshold
 */
struct nvme_thermal_exc_event {
	__u8	over_temp;
	__u8	threshold;
};

/**
 * struct nvme_personality_properties - Personality Properties data structure
 * @pps:	Personality Properties Size: size in bytes of this data
 *		structure.
 * @perid:	Personality Identifier, see &enum nvme_personality_identifier.
 * @mrstt:	Minimum Required Reset Type, see &enum nvme_personality_mrstt.
 * @aus:	Authenticated Unfreeze Support, see &enum
 *		nvme_personality_aus. Cleared to 0h if this personality does
 *		not support an authenticated unfreeze method, in which case a
 *		frozen instance of this personality is permanently frozen.
 * @attrs:	Personality Attributes, see &enum nvme_personality_attrs.
 */
struct nvme_personality_properties {
	__u8	pps;
	__u8	perid;
	__u8	mrstt;
	__u8	aus;
	__u8	attrs;
};

/**
 * struct nvme_dev_personalities_log - Device Personalities Log Page
 *					(Log Identifier 1Dh)
 * @nump:	Number of Personalities: number of &struct
 *		nvme_personality_properties entries in @perprops. This is a
 *		0's based value.
 * @cdplpv:	CDP Log Page Version
 * @dplphl:	Device Personalities Log Page Header Length
 * @cdplps:	Device Personalities Log Page Size: size of this log page in
 *		bytes.
 * @perprops:	CDP Personality list, listed in ascending order of
 *		Personality Identifier.
 */
struct nvme_dev_personalities_log {
	__le16	nump;
	__u8	cdplpv;
	__u8	dplphl;
	__le16	cdplps;
	struct nvme_personality_properties perprops[];
};

/**
 * enum nvme_mfg_default_config_status_mdcs - Manufacturer Default
 *		Configuration Status log page - Manufacturer Default
 *		Configuration Status (MDCS)
 * @NVME_MDCS_DSCS_SHIFT:	Shift amount to get the Default NVM Subsystem
 *				Configuration Status (DSCS)
 * @NVME_MDCS_DSCS_MASK:	Mask to get DSCS
 * @NVME_MDCS_DNCS_SHIFT:	Shift amount to get the Default Namespace
 *				Configuration Status (DNCS)
 * @NVME_MDCS_DNCS_MASK:	Mask to get DNCS
 * @NVME_MDCS_DCCS_SHIFT:	Shift amount to get the Default Capacity
 *				Configuration Status (DCCS)
 * @NVME_MDCS_DCCS_MASK:	Mask to get DCCS
 */
enum nvme_mfg_default_config_status_mdcs {
	NVME_MDCS_DSCS_SHIFT	= 0,
	NVME_MDCS_DSCS_MASK	= 0x1,
	NVME_MDCS_DNCS_SHIFT	= 1,
	NVME_MDCS_DNCS_MASK	= 0x1,
	NVME_MDCS_DCCS_SHIFT	= 2,
	NVME_MDCS_DCCS_MASK	= 0x1,
};

#define NVME_MDCS_DSCS(mdcs)	NVME_GET(mdcs, MDCS_DSCS)
#define NVME_MDCS_DNCS(mdcs)	NVME_GET(mdcs, MDCS_DNCS)
#define NVME_MDCS_DCCS(mdcs)	NVME_GET(mdcs, MDCS_DCCS)

/**
 * struct nvme_mfg_default_config_status_log - Manufacturer Default
 *		Configuration Status log page (Log Page Identifier 24h)
 * @mdcsv:	Manufacturer Default Configuration Status Version: version of
 *		this data structure, shall be cleared to 0h
 * @mdcs:	Manufacturer Default Configuration Status, see &enum
 *		nvme_mfg_default_config_status_mdcs
 */
struct nvme_mfg_default_config_status_log {
	__u8	mdcsv;
	__u8	mdcs;
};

/**
 * enum nvme_security_personality_attrs - Security Personality Attributes
 *					   data structure
 * @NVME_SEC_PERSONALITY_ASP:      Allow Security Protocol: If set, then the
 *				    security protocols specified by this data
 *				    structure shall be allowed; if cleared,
 *				    then they shall be prohibited.
 * @NVME_SEC_PERSONALITY_TCGP:	    TCG Security Protocol: specifies the
 *				    security protocol range 01h to 06h.
 * @NVME_SEC_PERSONALITY_AHATSDP:  Authentication in Host Attachments of
 *				    Transient Storage Devices Protocol:
 *				    specifies the security protocol value EEh.
 * @NVME_SEC_PERSONALITY_VSP_SHIFT: Shift amount to get the Vendor Specific
 *				    Protocol Fx bitmap (security protocols F0h
 *				    to FFh) field.
 * @NVME_SEC_PERSONALITY_VSP_MASK: Mask to get the Vendor Specific Protocol
 *				    Fx bitmap field.
 */
enum nvme_security_personality_attrs {
	NVME_SEC_PERSONALITY_ASP	= 1 << 0,
	NVME_SEC_PERSONALITY_TCGP	= 1 << 1,
	NVME_SEC_PERSONALITY_AHATSDP	= 1 << 2,
	NVME_SEC_PERSONALITY_VSP_SHIFT	= 16,
	NVME_SEC_PERSONALITY_VSP_MASK	= 0xffff,
};

#define NVME_SEC_PERSONALITY_VSP(attrs)	NVME_GET(attrs, SEC_PERSONALITY_VSP)

/**
 * struct nvme_lba_rd - LBA Range Descriptor
 * @rslba:	Range Starting LBA
 * @rnlb:	Range Number of Logical Blocks
 * @rsvd12:	Reserved
 */
struct nvme_lba_rd {
	__le64	rslba;
	__le32	rnlb;
	__u8	rsvd12[4];
};

/**
 * struct nvme_lbas_ns_element - LBA Status Log Namespace Element
 * @neid:	Namespace Element Identifier
 * @nlrd:	Number of LBA Range Descriptors
 * @ratype:	Recommended Action Type. see @enum nvme_lba_status_atype
 * @rsvd8:	Reserved
 * @lba_rd:	LBA Range Descriptor
 */
struct nvme_lbas_ns_element {
	__le32	neid;
	__le32	nlrd;
	__u8	ratype;
	__u8	rsvd8[7];
	struct	nvme_lba_rd lba_rd[];
};

/**
 * enum nvme_lba_status_atype - Action type the controller uses to return LBA
 *				status
 * @NVME_LBA_STATUS_ATYPE_ALLOCATED:		Return tracked allocated LBAs
 *						status
 * @NVME_LBA_STATUS_ATYPE_SCAN_UNTRACKED:	Perform scan and return
 *						Untracked and Tracked
 *						Potentially Unrecoverable LBAs
 *						status
 * @NVME_LBA_STATUS_ATYPE_TRACKED:		Return Tracked Potentially
 *						Unrecoverable LBAs associated
 *						with physical storage
 */
enum nvme_lba_status_atype {
	NVME_LBA_STATUS_ATYPE_ALLOCATED		= 0x2,
	NVME_LBA_STATUS_ATYPE_SCAN_UNTRACKED	= 0x10,
	NVME_LBA_STATUS_ATYPE_TRACKED		= 0x11,
};

/**
 * struct nvme_lba_status_log - LBA Status Information Log
 * @lslplen:	LBA Status Log Page Length
 * @nlslne:	Number of LBA Status Log Namespace Elements
 * @estulb:	Estimate of Unrecoverable Logical Blocks
 * @rsvd12:	Reserved
 * @lsgc:	LBA Status Generation Counter
 * @elements:	LBA Status Log Namespace Element List
 */
struct nvme_lba_status_log {
	__le32	lslplen;
	__le32	nlslne;
	__le32	estulb;
	__u8	rsvd12[2];
	__le16	lsgc;
	struct nvme_lbas_ns_element elements[];
};

/**
 * struct nvme_eg_event_aggregate_log - Endurance Group Event Aggregate
 * @nr_entries:	Number of Entries
 * @egids:	Endurance Group Identifier
 */
struct nvme_eg_event_aggregate_log {
	__le64	nr_entries;
	__le16	egids[];
};

/**
 * enum nvme_fid_supported_effects - FID Supported and Effects Data Structure
 *				     definitions
 * @NVME_FID_SUPPORTED_EFFECTS_FSUPP:		FID Supported
 * @NVME_FID_SUPPORTED_EFFECTS_UDCC:		User Data Content Change
 * @NVME_FID_SUPPORTED_EFFECTS_NCC:		Namespace Capability Change
 * @NVME_FID_SUPPORTED_EFFECTS_NIC:		Namespace Inventory Change
 * @NVME_FID_SUPPORTED_EFFECTS_CCC:		Controller Capability Change
 * @NVME_FID_SUPPORTED_EFFECTS_UUID_SEL:	UUID Selection Supported
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_SHIFT:	FID Scope Shift
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_MASK:	FID Scope Mask
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_NS:	Namespace Scope
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_CTRL:	Controller Scope
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_NVM_SET:	NVM Set Scope
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_ENDGRP:	Endurance Group Scope
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_DOMAIN:	Domain Scope
 * @NVME_FID_SUPPORTED_EFFECTS_SCOPE_NSS:	NVM Subsystem Scope
 * @NVME_FID_SUPPORTED_EFFECTS_CDQSCP:		Controller Data Queue
 * @NVME_FID_SUPPORTED_EFFECTS_RUHS:		Reclaim Unit Handle Scope: if
 *						set, then modifying the
 *						attributes of the feature may
 *						impact Reclaim Unit Handles
 */
enum nvme_fid_supported_effects {
	NVME_FID_SUPPORTED_EFFECTS_FSUPP		= 1 << 0,
	NVME_FID_SUPPORTED_EFFECTS_UDCC			= 1 << 1,
	NVME_FID_SUPPORTED_EFFECTS_NCC			= 1 << 2,
	NVME_FID_SUPPORTED_EFFECTS_NIC			= 1 << 3,
	NVME_FID_SUPPORTED_EFFECTS_CCC			= 1 << 4,
	NVME_FID_SUPPORTED_EFFECTS_UUID_SEL		= 1 << 19,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_SHIFT		= 20,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_MASK		= 0xfff,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_NS		= 1 << 0,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_CTRL		= 1 << 1,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_NVM_SET	= 1 << 2,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_ENDGRP		= 1 << 3,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_DOMAIN		= 1 << 4,
	NVME_FID_SUPPORTED_EFFECTS_SCOPE_NSS		= 1 << 5,
	NVME_FID_SUPPORTED_EFFECTS_CDQSCP		= 1 << 6,
	NVME_FID_SUPPORTED_EFFECTS_RUHS			= 1 << 7,
};

#define NVME_FID_SUPPORTED_EFFECTS_SCOPE(effects) \
	NVME_GET(effects, FID_SUPPORTED_EFFECTS_SCOPE)

/**
 * struct nvme_fid_supported_effects_log - Feature Identifiers Supported and
 *					   Effects
 * @fid_support: Feature Identifier Supported
 *
 */
struct nvme_fid_supported_effects_log {
	__le32	fid_support[NVME_LOG_FID_SUPPORTED_EFFECTS_MAX];
};


/**
 * struct nvme_boot_partition - Boot Partition Log
 * @lid:			Boot Partition Identifier
 * @rsvd1:			Reserved
 * @bpinfo:			Boot Partition Information
 * @rsvd8:			Reserved
 * @boot_partition_data:	Contains the contents of the
 *				specified Boot Partition
 */
struct nvme_boot_partition {
	__u8	lid;
	__u8	rsvd1[3];
	__le32	bpinfo;
	__u8	rsvd8[8];
	__u8	boot_partition_data[];
};

/**
 * enum nvme_boot_partition_info - This field indicates the boot partition
 *				   information
 * @NVME_BOOT_PARTITION_INFO_BPSZ_SHIFT:	Shift amount to get the boot
 *						partition size from the &struct
 *						nvme_boot_partition.bpinfo
 *						field.
 * @NVME_BOOT_PARTITION_INFO_ABPID_SHIFT:	Shift amount to get the active
 *						boot partition ID from the
 *						&struct
 *						nvme_boot_partition.bpinfo
 *						field.
 * @NVME_BOOT_PARTITION_INFO_BPSZ_MASK:		Mask to get the boot partition
 *						size from the &struct
 *						nvme_boot_partition.bpinfo
 *						field.
 * @NVME_BOOT_PARTITION_INFO_ABPID_MASK:	Mask to get the active boot
 *						partition ID from the &struct
 *						nvme_boot_partition.bpinfo
 *						field.
 */
enum nvme_boot_partition_info {
	NVME_BOOT_PARTITION_INFO_BPSZ_SHIFT	= 0,
	NVME_BOOT_PARTITION_INFO_ABPID_SHIFT	= 31,
	NVME_BOOT_PARTITION_INFO_BPSZ_MASK	= 0x7fff,
	NVME_BOOT_PARTITION_INFO_ABPID_MASK	= 0x1,
};

#define NVME_BOOT_PARTITION_INFO_BPSZ(bpinfo) \
	NVME_GET(bpinfo, BOOT_PARTITION_INFO_BPSZ)
#define NVME_BOOT_PARTITION_INFO_ABPID(bpinfo) \
	NVME_GET(bpinfo, BOOT_PARTITION_INFO_ABPID)

/**
 * struct nvme_rotational_media_info_log - Rotational Media Information Log
 * @endgid:	Endurance Group Identifier
 * @numa:	Number of Actuators
 * @nrs:	Nominal Rotational Speed
 * @rsvd6:	Reserved
 * @spinc:	Spinup Count
 * @fspinc:	Failed Spinup Count
 * @ldc:	Load Count
 * @fldc:	Failed Load Count
 * @rsvd24:	Reserved
 */
struct nvme_rotational_media_info_log {
	__le16	endgid;
	__le16	numa;
	__le16	nrs;
	__u8	rsvd6[2];
	__le32	spinc;
	__le32	fspinc;
	__le32	ldc;
	__le32	fldc;
	__u8	rsvd24[488];
};

/**
 * struct nvme_dispersed_ns_participating_nss_log - Dispersed Namespace
 *						    Participating NVM Subsystems
 * Log
 * @genctr:		Generation Counter
 * @numpsub:		Number of Participating NVM Subsystems
 * @rsvd16:		Reserved
 * @participating_nss:	Participating NVM Subsystem Entry
 */
struct nvme_dispersed_ns_participating_nss_log {
	__le64	genctr;
	__le64	numpsub;
	__u8	rsvd16[240];
	__u8	participating_nss[];
};

/**
 * struct nvme_mgmt_addr_desc - Management Address Descriptor
 * @mat:	Management Address Type
 * @rsvd1:	Reserved
 * @madrs:	Management Address
 */
struct nvme_mgmt_addr_desc {
	__u8	mat;
	__u8	rsvd1[3];
	__u8	madrs[508];
};

/**
 * struct nvme_mgmt_addr_list_log - Management Address List Log
 * @mad:	Management Address Descriptor
 */
struct nvme_mgmt_addr_list_log {
	struct nvme_mgmt_addr_desc	mad[8];
};

/**
 * struct nvme_eom_lane_desc - EOM Lane Descriptor
 * @rsvd0:	Reserved
 * @mstatus:	Measurement Status
 * @lane:	Lane number
 * @eye:	Eye number
 * @top:	Absolute number of rows from center to top edge of eye
 * @bottom:	Absolute number of rows from center to bottom edge of eye
 * @left:	Absolute number of rows from center to left edge of eye
 * @right:	Absolute number of rows from center to right edge of eye
 * @nrows:	Number of Rows
 * @ncols:	Number of Columns
 * @edlen:	Eye Data Length
 * @rsvd20:	Reserved
 * @eye_desc:	Printable Eye, Eye Data, and any Padding
 */
struct nvme_eom_lane_desc {
	__u8	rsvd0;
	__u8	mstatus;
	__u8	lane;
	__u8	eye;
	__le16	top;
	__le16	bottom;
	__le16	left;
	__le16	right;
	__le16	nrows;
	__le16	ncols;
	__le32	edlen;
	__u8	rsvd20[12];
	__u8	eye_desc[];
};

/**
 * struct nvme_phy_rx_eom_log - Physical Interface Receiver Eye Opening
 *				Measurement Log
 * @lid:	Log Identifier
 * @eomip:	EOM In Progress
 * @hsize:	Header Size
 * @rsize:	Result Size
 * @eomdgn:	EOM Data Generation Number
 * @lr:		Log Revision
 * @odp:	Optional Data Present
 * @lanes:	Number of lanes configured for this port
 * @epl:	Eyes Per Lane
 * @lspfc:	Log Specific Parameter Field Copy
 * @li:		Link Information
 * @rsvd15:	Reserved
 * @lsic:	Log Specific Identifier Copy
 * @dsize:	Descriptor Size
 * @nd:		Number of Descriptors
 * @maxtb:	Maximum Top Bottom
 * @maxlr:	Maximum Left Right
 * @etgood:	Estimated Time for Good Quality
 * @etbetter:	Estimated Time for Better Quality
 * @etbest:	Estimated Time for Best Quality
 * @rsvd36:	Reserved
 * @descs:	EOM Lane Descriptors
 */
struct nvme_phy_rx_eom_log {
	__u8	lid;
	__u8	eomip;
	__le16	hsize;
	__le32	rsize;
	__u8	eomdgn;
	__u8	lr;
	__u8	odp;
	__u8	lanes;
	__u8	epl;
	__u8	lspfc;
	__u8	li;
	__u8	rsvd15[3];
	__le16	lsic;
	__le32	dsize;
	__le16	nd;
	__le16	maxtb;
	__le16	maxlr;
	__le16	etgood;
	__le16	etbetter;
	__le16	etbest;
	__u8	rsvd36[28];
	struct nvme_eom_lane_desc descs[];
};

/**
 * enum nvme_eom_optional_data_present - EOM Optional Data Present Fields
 * @NVME_EOM_ODP_PEFP_SHIFT:	Shift amount to get the printable eye field
 *				present from the &struct nvme_phy_rx_eom_log.odp
 *				field.
 * @NVME_EOM_ODP_EDFP_SHIFT:	Shift amount to get the eye data field present
 *				from the &struct nvme_phy_rx_eom_log.odp field.
 * @NVME_EOM_ODP_RSVD_SHIFT:	Shift amount to get the reserved optional data
 *				present from the &struct nvme_phy_rx_eom_log.odp
 *				field.
 * @NVME_EOM_ODP_PEFP_MASK:	Mask to get the printable eye field present
 *				from the &struct nvme_phy_rx_eom_log.odp field.
 * @NVME_EOM_ODP_EDFP_MASK:	Mask to get the eye data field present
 *				from the &struct nvme_phy_rx_eom_log.odp field.
 * @NVME_EOM_ODP_RSVD_MASK:	Mask to get the reserved data present
 *				from the &struct nvme_phy_rx_eom_log.odp field.
 */
enum nvme_eom_optional_data_present {
	NVME_EOM_ODP_PEFP_SHIFT	= 0,
	NVME_EOM_ODP_EDFP_SHIFT	= 1,
	NVME_EOM_ODP_RSVD_SHIFT	= 2,
	NVME_EOM_ODP_PEFP_MASK	= 0x1,
	NVME_EOM_ODP_EDFP_MASK	= 0x1,
	NVME_EOM_ODP_RSVD_MASK	= 0x3f,
};

#define NVME_EOM_ODP_PEFP(odp)	NVME_GET(odp, EOM_ODP_PEFP)
#define NVME_EOM_ODP_EDFP(odp)	NVME_GET(odp, EOM_ODP_EDFP)
#define NVME_EOM_ODP_RSVD(odp)	NVME_GET(odp, EOM_ODP_RSVD)

/**
 * enum nvme_eom_optional_data - EOM Optional Data Present Fields (Deprecated)
 * @NVME_EOM_PRINTABLE_EYE_PRESENT:	Printable Eye Present
 * @NVME_EOM_EYE_DATA_PRESENT:		Eye Data Present
 */
enum nvme_eom_optional_data {
	NVME_EOM_PRINTABLE_EYE_PRESENT	=
	    NVME_EOM_ODP_PEFP_MASK << NVME_EOM_ODP_PEFP_SHIFT,
	NVME_EOM_EYE_DATA_PRESENT	=
	    NVME_EOM_ODP_EDFP_MASK << NVME_EOM_ODP_EDFP_SHIFT,
};

/**
 * enum nvme_phy_rx_eom_progress - EOM In Progress Values
 * @NVME_PHY_RX_EOM_NOT_STARTED:	EOM Not Started
 * @NVME_PHY_RX_EOM_IN_PROGRESS:	EOM In Progress
 * @NVME_PHY_RX_EOM_COMPLETED:		EOM Completed
 */
enum nvme_phy_rx_eom_progress {
	NVME_PHY_RX_EOM_NOT_STARTED	= 0,
	NVME_PHY_RX_EOM_IN_PROGRESS	= 1,
	NVME_PHY_RX_EOM_COMPLETED	= 2,
};

/**
 * struct nvme_reachability_group_desc - Reachability Group Descriptor
 * @rgid:	Reachability Group ID
 * @nnid:	Number of NSID Values
 * @chngc:	Change Count
 * @rsvd16:	Reserved
 * @nsid:	Namespace Identifier List
 */
struct nvme_reachability_group_desc {
	__le32	rgid;
	__le32	nnid;
	__le64	chngc;
	__u8	rsvd16[16];
	__le32	nsid[];
};

/**
 * struct nvme_reachability_groups_log - Reachability Groups Log
 * @chngc:	Change Count
 * @nrgd:	Number of Reachability Group Descriptors
 * @rsvd10:	Reserved
 * @rgd:	Reachability Group Descriptor List
 */
struct nvme_reachability_groups_log {
	__le64					chngc;
	__le16					nrgd;
	__u8					rsvd10[6];
	struct nvme_reachability_group_desc	rgd[];
};

/**
 * struct nvme_reachability_association_desc - Reachability Association
 *					       Descriptor
 * @rasid:	Reachability Association ID
 * @nrid:	Number of RGID Values
 * @chngc:	Change Count
 * @rac:	Reachability Association Characteristics
 * @rsvd17:	Reserved
 * @rgid:	Reachability Group Identifier List
 */
struct nvme_reachability_association_desc {
	__le32	rasid;
	__le32	nrid;
	__le64	chngc;
	__u8	rac;
	__u8	rsvd17[15];
	__le32	rgid[];
};

/**
 * struct nvme_reachability_associations_log - Reachability Associations Log
 * @chngc:	Change Count
 * @nrad:	Number of Reachability Association Descriptors
 * @rsvd10:	Reserved
 * @rad:	Reachability Association Descriptor List
 */
struct nvme_reachability_associations_log {
	__le64						chngc;
	__le16						nrad;
	__u8						rsvd10[6];
	struct nvme_reachability_association_desc	rad[];
};

/**
 * struct nvme_media_unit_stat_desc - Media Unit Status Descriptor
 * @muid:	  Media Unit Identifier
 * @domainid:	  Domain Identifier
 * @endgid:	  Endurance Group Identifier
 * @nvmsetid:	  NVM Set Identifier
 * @cap_adj_fctr: Capacity Adjustment Factor
 * @avl_spare:	  Available Spare
 * @percent_used: Percentage Used
 * @mucs:	  Number of Channels attached to media units
 * @cio:	  Channel Identifiers Offset
 */
struct nvme_media_unit_stat_desc {
	__le16	muid;
	__le16	domainid;
	__le16	endgid;
	__le16	nvmsetid;
	__le16	cap_adj_fctr;
	__u8	avl_spare;
	__u8	percent_used;
	__u8	mucs;
	__u8	cio;
};

/**
 * struct nvme_media_unit_stat_log - Media Unit Status
 * @nmu:	Number unit status descriptor
 * @cchans:	Number of Channels
 * @sel_config: Selected Configuration
 * @rsvd6:	Reserved
 * @mus_desc:	Media unit statistic descriptors
 */
struct nvme_media_unit_stat_log {
	__le16	nmu;
	__le16	cchans;
	__le16	sel_config;
	__u8	rsvd6[10];
	struct nvme_media_unit_stat_desc mus_desc[];
};

/**
 * struct nvme_media_unit_config_desc - Media Unit Configuration Descriptor
 * @muid:	Media Unit Identifier
 * @rsvd2:	Reserved
 * @mudl:	Media Unit Descriptor Length
 */
struct nvme_media_unit_config_desc {
	__le16	muid;
	__u8	rsvd2[4];
	__le16	mudl;
};

/**
 * struct nvme_channel_config_desc - Channel Configuration Descriptor
 * @chanid:		Channel Identifier
 * @chmus:		Number Channel Media Units
 * @mu_config_desc:	Channel Unit config descriptors.
 *			See @struct nvme_media_unit_config_desc
 */
struct nvme_channel_config_desc {
	__le16	chanid;
	__le16	chmus;
	struct nvme_media_unit_config_desc mu_config_desc[];
};

/**
 * struct nvme_end_grp_chan_desc - Endurance Group Channel Configuration
 *				   Descriptor
 * @egchans:		Number of Channels
 * @chan_config_desc:	Channel config descriptors.
 *			See @struct nvme_channel_config_desc
 */
struct nvme_end_grp_chan_desc {
	__le16	egchans;
	struct nvme_channel_config_desc chan_config_desc[];
};

/**
 * struct nvme_end_grp_config_desc -  Endurance Group Configuration Descriptor
 * @endgid:		Endurance Group Identifier
 * @cap_adj_factor:	Capacity Adjustment Factor
 * @rsvd4:		Reserved
 * @tegcap:		Total Endurance Group Capacity
 * @segcap:		Spare Endurance Group Capacity
 * @end_est:		Endurance Estimate
 * @egsets:		Number of NVM Sets
 * @rsvd64:		Reserved
 * @nvmsetid:		NVM Set Identifier
 */
struct nvme_end_grp_config_desc {
	__le16	endgid;
	__le16	cap_adj_factor;
	__u8	rsvd4[12];
	__u8	tegcap[16];
	__u8	segcap[16];
	__u8	end_est[16];
	__u8	rsvd64[16];
	__le16	egsets;
	__le16	nvmsetid[];
};

/**
 * struct nvme_capacity_config_desc - Capacity Configuration structure
 *				      definitions
 * @cap_config_id:	Capacity Configuration Identifier
 * @domainid:		Domain Identifier
 * @egcn:		Number Endurance Group Configuration
 *			Descriptors
 * @rsvd6:		Reserved
 * @egcd:		Endurance Group Config descriptors.
 *			See @struct nvme_end_grp_config_desc
 */
struct nvme_capacity_config_desc {
	__le16	cap_config_id;
	__le16	domainid;
	__le16	egcn;
	__u8	rsvd6[26];
	struct nvme_end_grp_config_desc egcd[];
};

/**
 * struct nvme_supported_cap_config_list_log - Supported Capacity Configuration
 *					       list log page
 * @sccn:		Number of capacity configuration
 * @rsvd1:		Reserved
 * @cap_config_desc:	Capacity configuration descriptor.
 *			See @struct nvme_capacity_config_desc
 */
struct nvme_supported_cap_config_list_log {
	__u8	sccn;
	__u8	rsvd1[15];
	struct nvme_capacity_config_desc cap_config_desc[];
};

/**
 * struct nvme_lockdown_log - Command and Feature Lockdown Log
 * @cfila:	Contents of the Command and Feature Identifier List field in the
 *		log page.
 * @rsvd1:	Reserved
 * @lngth:	Length of Command and Feature Identifier List field
 * @cfil:	Command and Feature Identifier List
 */
struct nvme_lockdown_log {
	__u8	cfila;
	__u8	rsvd1[2];
	__u8	lngth;
	__u8	cfil[508];
};

/**
 * enum nvme_lockdown_csel - Lockdown Command Dword 10 - Controller Select
 *			     (CSEL)
 * @NVME_LOCKDOWN_CSEL_NVM_SUBSYSTEM:	NVM Subsystem: this command affects
 *					all controllers in the NVM subsystem.
 * @NVME_LOCKDOWN_CSEL_SPECIFIC_CTRL:	Specific Controller: this command
 *					affects the controller specified in
 *					the Controller Select Specific (CSS)
 *					field of Command Dword 14.
 * @NVME_LOCKDOWN_CSEL_SECONDARY_CTRLS: Secondary Controllers for a Specific
 *					 Primary Controller: this command
 *					 affects all secondary controllers
 *					 associated with the primary
 *					 controller specified in the CSS
 *					 field of Command Dword 14.
 * @NVME_LOCKDOWN_CSEL_VENDOR_SPECIFIC: Vendor Specific
 */
enum nvme_lockdown_csel {
	NVME_LOCKDOWN_CSEL_NVM_SUBSYSTEM	= 0x0,
	NVME_LOCKDOWN_CSEL_SPECIFIC_CTRL	= 0x1,
	NVME_LOCKDOWN_CSEL_SECONDARY_CTRLS	= 0x2,
	NVME_LOCKDOWN_CSEL_VENDOR_SPECIFIC	= 0xf,
};

/**
 * enum nvme_lockdown_log_lsp - Command and Feature Lockdown Log Specific
 *				 Parameter field (Get Log Page Command Dword
 *				 10 LSP field)
 * @NVME_LOCKDOWN_LOG_LSP_SCP_SHIFT:	Shift amount to get the Scope (SCP)
 * @NVME_LOCKDOWN_LOG_LSP_SCP_MASK:	Mask to get SCP
 * @NVME_LOCKDOWN_LOG_LSP_CNTTS_SHIFT:	Shift amount to get the Contents
 *					(CNTTS)
 * @NVME_LOCKDOWN_LOG_LSP_CNTTS_MASK:	Mask to get CNTTS
 * @NVME_LOCKDOWN_LOG_LSP_ELPF:		Enhanced Log Page Format: if set,
 *					then the Controller-scoped Enhanced
 *					log page format (see &struct
 *					nvme_lockdown_log_enhanced) is
 *					requested instead of &struct
 *					nvme_lockdown_log. The Controller
 *					Identifier is specified via the Log
 *					Specific Identifier field of Command
 *					Dword 11 (%NVME_LOG_CDW11_LSI_SHIFT).
 */
enum nvme_lockdown_log_lsp {
	NVME_LOCKDOWN_LOG_LSP_SCP_SHIFT		= 0,
	NVME_LOCKDOWN_LOG_LSP_SCP_MASK		= 0xf,
	NVME_LOCKDOWN_LOG_LSP_CNTTS_SHIFT	= 4,
	NVME_LOCKDOWN_LOG_LSP_CNTTS_MASK	= 0x3,
	NVME_LOCKDOWN_LOG_LSP_ELPF		= 1 << 6,
};

#define NVME_LOCKDOWN_LOG_LSP_SCP(lsp)	 NVME_GET(lsp, LOCKDOWN_LOG_LSP_SCP)
#define NVME_LOCKDOWN_LOG_LSP_CNTTS(lsp) NVME_GET(lsp, LOCKDOWN_LOG_LSP_CNTTS)

/**
 * struct nvme_lockdown_cfi_desc - Command and Feature Identifier Descriptor
 * @cfi:   Command and Feature Identifier: contents depend on the Contents
 *	   Selected (CS) and Scope Selected (SS) fields of @struct
 *	   nvme_lockdown_log_enhanced.cfia.
 * @cfia:  Command and Feature Identifier Attributes, see &enum
 *	   nvme_lockdown_cfi_desc_cfia.
 */
struct nvme_lockdown_cfi_desc {
	__u8	cfi;
	__u8	cfia;
};

/**
 * enum nvme_lockdown_cfi_desc_cfia - Command and Feature Identifier
 *				       Descriptor - Command and Feature
 *				       Identifier Attributes (CFIA)
 * @NVME_LOCKDOWN_CFI_DESC_CFIA_ACNTL: All Controllers: if set, then @cfi is
 *				       reported by all controllers in the NVM
 *				       subsystem; if cleared, then @cfi is
 *				       reported by at least one but not all
 *				       controllers in the NVM subsystem.
 */
enum nvme_lockdown_cfi_desc_cfia {
	NVME_LOCKDOWN_CFI_DESC_CFIA_ACNTL	= 1 << 0,
};

/**
 * enum nvme_lockdown_log_enhanced_cfia - Command and Feature Lockdown Log
 *					   Page - Enhanced - Command and
 *					   Feature Identifier Attributes
 *					   (CFIA)
 * @NVME_LOCKDOWN_LOG_ENHANCED_CFIA_SS_SHIFT:    Shift amount to get the
 *						  Scope Selected (SS)
 * @NVME_LOCKDOWN_LOG_ENHANCED_CFIA_SS_MASK:	  Mask to get SS
 * @NVME_LOCKDOWN_LOG_ENHANCED_CFIA_CS_SHIFT:    Shift amount to get the
 *						  Contents Selected (CS)
 * @NVME_LOCKDOWN_LOG_ENHANCED_CFIA_CS_MASK:	  Mask to get CS
 */
enum nvme_lockdown_log_enhanced_cfia {
	NVME_LOCKDOWN_LOG_ENHANCED_CFIA_SS_SHIFT	= 0,
	NVME_LOCKDOWN_LOG_ENHANCED_CFIA_SS_MASK	= 0xf,
	NVME_LOCKDOWN_LOG_ENHANCED_CFIA_CS_SHIFT	= 4,
	NVME_LOCKDOWN_LOG_ENHANCED_CFIA_CS_MASK	= 0x3,
};

#define NVME_LOCKDOWN_LOG_ENHANCED_CFIA_SS(cfia) \
	NVME_GET(cfia, LOCKDOWN_LOG_ENHANCED_CFIA_SS)
#define NVME_LOCKDOWN_LOG_ENHANCED_CFIA_CS(cfia) \
	NVME_GET(cfia, LOCKDOWN_LOG_ENHANCED_CFIA_CS)

/**
 * struct nvme_lockdown_log_enhanced - Command and Feature Lockdown Log Page
 *					- Enhanced
 * @ver:    Version: cleared to 0h.
 * @cfia:   Command and Feature Identifier Attributes, see &enum
 *	    nvme_lockdown_log_enhanced_cfia.
 * @cntlid: Controller Identifier this log page applies to. FFFFh indicates
 *	    the descriptor list entries are each reported by one or more
 *	    controllers in the NVM subsystem, rather than a single
 *	    controller.
 * @sze:    Size of this log page in bytes.
 * @ncfid:  Number of Command and Feature Identifier Descriptors in @cfid.
 * @cfids:  Command and Feature Identifier Descriptors Size: size in bytes
 *	    of each entry in @cfid.
 * @rsvd12: Reserved
 * @cfid:   Command and Feature Identifier Descriptor list, see &struct
 *	    nvme_lockdown_cfi_desc.
 */
struct nvme_lockdown_log_enhanced {
	__u8				ver;
	__u8				cfia;
	__le16				cntlid;
	__le32				sze;
	__le16				ncfid;
	__le16				cfids;
	__u8				rsvd12[4];
	struct nvme_lockdown_cfi_desc	cfid[];
};

/**
 * struct nvme_sanitize_log_page - Sanitize Status (Log Identifier 81h)
 * @sprog:	Sanitize Progress (SPROG): indicates the fraction complete of
 *		the sanitize operation. The value is a numerator of the fraction
 *		complete that has 65,536 (10000h) as its denominator. This value
 *		shall be set to FFFFh if the @sstat field is not set to
 *		%NVME_SANITIZE_SSTAT_STATUS_IN_PROGRESS.
 * @sstat:	Sanitize Status (SSTAT): indicates the status associated with
 *		the most recent sanitize operation. See
 *		&enum nvme_sanitize_sstat.
 * @scdw10:	Sanitize Command Dword 10 Information (SCDW10): contains the
 *		value of the Command Dword 10 field of the Sanitize command that
 *		started the sanitize operation.
 * @eto:	Estimated Time For Overwrite: indicates the number of seconds
 *		required to complete an Overwrite sanitize operation with 16
 *		passes in the background when the No-Deallocate Modifies Media
 *		After Sanitize field is not set to 10b. A value of 0h indicates
 *		that the sanitize operation is expected to be completed in the
 *		background when the Sanitize command that started that operation
 *		is completed. A value of FFFFFFFFh indicates that no time period
 *		is reported.
 * @etbe:	Estimated Time For Block Erase: indicates the number of seconds
 *		required to complete a Block Erase sanitize operation in the
 *		background when the No-Deallocate Modifies Media After Sanitize
 *		field is not set to 10b. A value of 0h indicates that the
 *		sanitize operation is expected to be completed in the background
 *		when the Sanitize command that started that operation is
 *		completed. A value of FFFFFFFFh indicates that no time period is
 *		reported.
 * @etce:	Estimated Time For Crypto Erase: indicates the number of seconds
 *		required to complete a Crypto Erase sanitize operation in the
 *		background when the No-Deallocate Modifies Media After Sanitize
 *		field is not set to 10b. A value of 0h indicates that the
 *		sanitize operation is expected to be completed in the background
 *		when the Sanitize command that started that operation is
 *		completed. A value of FFFFFFFFh indicates that no time period is
 *		reported.
 * @etond:	Estimated Time For Overwrite With No-Deallocate Media
 *		Modification: indicates the number of seconds required to
 *		complete an Overwrite sanitize operation and the associated
 *		additional media modification after the Overwrite sanitize
 *		operation in the background when the No-Deallocate After
 *		Sanitize bit was set to 1 in the Sanitize command that requested
 *		the Overwrite sanitize operation; and the No-Deallocate Modifies
 *		Media After Sanitize field is set to 10b. A value of 0h
 *		indicates that the sanitize operation is expected to be
 *		completed in the background when the Sanitize command that
 *		started that operation is completed. A value of FFFFFFFFh
 *		indicates that no time period is reported.
 * @etbend:	Estimated Time For Block Erase With No-Deallocate Media
 *		Modification: indicates the number of seconds required to
 *		complete a Block Erase sanitize operation and the associated
 *		additional media modification after the Block Erase sanitize
 *		operation in the background when the No-Deallocate After
 *		Sanitize bit was set to 1 in the Sanitize command that requested
 *		the Overwrite sanitize operation; and the No-Deallocate Modifies
 *		Media After Sanitize field is set to 10b. A value of 0h
 *		indicates that the sanitize operation is expected to be
 *		completed in the background when the Sanitize command that
 *		started that operation is completed. A value of FFFFFFFFh
 *		indicates that no time period is reported.
 * @etcend:	Estimated Time For Crypto Erase With No-Deallocate Media
 *		Modification: indicates the number of seconds required to
 *		complete a Crypto Erase sanitize operation and the associated
 *		additional media modification after the Crypto Erase sanitize
 *		operation in the background when the No-Deallocate After
 *		Sanitize bit was set to 1 in the Sanitize command that requested
 *		the Overwrite sanitize operation; and the No-Deallocate Modifies
 *		Media After Sanitize field is set to 10b. A value of 0h
 *		indicates that the sanitize operation is expected to be
 *		completed in the background when the Sanitize command that
 *		started that operation is completed. A value of FFFFFFFFh
 *		indicates that no time period is reported.
 * @etpvds:	Estimated Time For Post-Verification Deallocation State:
 *		indicates the number of seconds required to deallocate all media
 *		allocated for user data after exiting the Media Verification
 *		state (i.e., the time difference between entering and exiting
 *		the Post-Verification Deallocation state), if that state is
 *		entered as part of the sanitize operation. A value of FFFFFFFFh
 *		indicates that no time period is reported.
 * @ssi:	Sanitize State Information: indicate the state of the Sanitize
 *		Operation State Machine.
 * @rsvd37:	Reserved
 */
struct nvme_sanitize_log_page {
	__le16	sprog;
	__le16	sstat;
	__le32	scdw10;
	__le32	eto;
	__le32	etbe;
	__le32	etce;
	__le32	etond;
	__le32	etbend;
	__le32	etcend;
	__le32	etpvds;
	__u8	ssi;
	__u8	rsvd37[475];
};

/**
 * enum nvme_sanitize_sstat - Sanitize Status (SSTAT)
 * @NVME_SANITIZE_SSTAT_STATUS_SHIFT:	 Shift amount to get the status value of
 *					 the most recent sanitize operation from
 *					 the &struct
 *					 nvme_sanitize_log_page.sstat field.
 * @NVME_SANITIZE_SSTAT_STATUS_MASK:	 Mask to get the status value of the
 *					 most recent sanitize operation.
 * @NVME_SANITIZE_SSTAT_STATUS_NEVER_SANITIZED: The NVM subsystem has never been
 *					 sanitized.
 * @NVME_SANITIZE_SSTAT_STATUS_COMPLETE_SUCCESS: The most recent sanitize
 *					 operation completed successfully
 *					 including any additional media
 *					 modification.
 * @NVME_SANITIZE_SSTAT_STATUS_IN_PROGRESS: A sanitize operation is currently in
 *					 progress.
 * @NVME_SANITIZE_SSTAT_STATUS_COMPLETED_FAILED: The most recent sanitize
 *					 operation failed.
 * @NVME_SANITIZE_SSTAT_STATUS_ND_COMPLETE_SUCCESS: The most recent sanitize
 *					 operation for which No-Deallocate After
 *					 Sanitize was requested has completed
 *					 successfully with deallocation of all
 *					 user data.
 * @NVME_SANITIZE_SSTAT_COMPLETED_PASSES_SHIFT: Shift amount to get the number
 *					 of completed passes if the most recent
 *					 sanitize operation was an Overwrite.
 *					 This value shall be cleared to 0h if
 *					 the most recent sanitize operation was
 *					 not an Overwrite.
 * @NVME_SANITIZE_SSTAT_COMPLETED_PASSES_MASK: Mask to get the number of
 *					 completed passes.
 * @NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED_SHIFT: Shift amount to get the Global
 *					 Data Erased value from the
 *					 &struct nvme_sanitize_log_page.sstat
 *					 field.
 * @NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED_MASK: Mask to get the Global Data
 *					 Erased value.
 * @NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED: Global Data Erased: if set, then no
 *					 namespace user data in the NVM
 *					 subsystem has been written to and no
 *					 Persistent Memory Region in the NVM
 *					 subsystem has been enabled since being
 *					 manufactured and the NVM subsystem has
 *					 never been sanitized; or since the most
 *					 recent successful sanitize operation.
 * @NVME_SANITIZE_SSTAT_MVCNCLD_SHIFT:	Shift amount to get the value of Media
 *					Verification Canceled bit of Sanitize
 *					status field.
 * @NVME_SANITIZE_SSTAT_MVCNCLD_MASK:	Mask to get the value of Media
 *					Verification Canceled
 *					bit of Sanitize status field.
 * @NVME_SANITIZE_SSTAT_PRGD_SHIFT:	Shift amount to get the Purged (PRGD)
 *					bit of Sanitize status field.
 * @NVME_SANITIZE_SSTAT_PRGD_MASK:	Mask to get the Purged (PRGD) bit of
 *					Sanitize status field.
 * @NVME_SANITIZE_SSTAT_PRGD:		Purged: if set, then the most recent
 *					sanitize operation purged user data, as
 *					defined by IEEE Std 2883, because the
 *					Purge Required (PREQ) bit was set to
 *					'1' in the command that started that
 *					sanitize operation.
 */
enum nvme_sanitize_sstat {
	NVME_SANITIZE_SSTAT_STATUS_SHIFT		= 0,
	NVME_SANITIZE_SSTAT_STATUS_MASK			= 0x7,
	NVME_SANITIZE_SSTAT_STATUS_NEVER_SANITIZED	= 0,
	NVME_SANITIZE_SSTAT_STATUS_COMPLETE_SUCCESS	= 1,
	NVME_SANITIZE_SSTAT_STATUS_IN_PROGRESS		= 2,
	NVME_SANITIZE_SSTAT_STATUS_COMPLETED_FAILED	= 3,
	NVME_SANITIZE_SSTAT_STATUS_ND_COMPLETE_SUCCESS	= 4,
	NVME_SANITIZE_SSTAT_COMPLETED_PASSES_SHIFT	= 3,
	NVME_SANITIZE_SSTAT_COMPLETED_PASSES_MASK	= 0x1f,
	NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED_SHIFT	= 8,
	NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED_MASK	= 0x1,
	NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED		=
	    1 << NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED_SHIFT,
	NVME_SANITIZE_SSTAT_MVCNCLD_SHIFT		= 9,
	NVME_SANITIZE_SSTAT_MVCNCLD_MASK		= 0x1,
	NVME_SANITIZE_SSTAT_PRGD_SHIFT			= 11,
	NVME_SANITIZE_SSTAT_PRGD_MASK			= 0x1,
	NVME_SANITIZE_SSTAT_PRGD			=
	    1 << NVME_SANITIZE_SSTAT_PRGD_SHIFT,
};

#define NVME_SANITIZE_SSTAT_STATUS(sstat) \
	NVME_GET(sstat, SANITIZE_SSTAT_STATUS)
#define NVME_SANITIZE_SSTAT_COMPLETED_PASSES(sstat) \
	NVME_GET(sstat, SANITIZE_SSTAT_COMPLETED_PASSES)
#define NVME_SANITIZE_SSTAT_GLOBAL_DATA_ERASED(sstat) \
	NVME_GET(sstat, SANITIZE_SSTAT_GLOBAL_DATA_ERASED)
#define NVME_SANITIZE_SSTAT_MVCNCLD(sstat) \
	NVME_GET(sstat, SANITIZE_SSTAT_MVCNCLD)

/**
 * enum nvme_sanitize_ssi - Sanitize State Information (SSI)
 * @NVME_SANITIZE_SSI_SANS_SHIFT:
 *			Shift amount to get the value of Sanitize State from
 *			Sanitize State Information (SSI) field.
 * @NVME_SANITIZE_SSI_SANS_MASK:
 *			Mask to get the value of Sanitize State from Sanitize
 *			State Information (SSI) field.
 * @NVME_SANITIZE_SSI_FAILS_SHIFT:
 *			Shift amount to get the value of Failure State from
 *			Sanitize State Information (SSI) field.
 * @NVME_SANITIZE_SSI_FAILS_MASK:
 *			Mask to get the value of Failure State from Sanitize
 *			State Information (SSI) field.
 * @NVME_SANITIZE_SSI_IDLE:
 *			No sanitize operation is in process.
 * @NVME_SANITIZE_SSI_RESTRICT_PROCESSING:
 *			The Sanitize operation is in Restricted Processing
 *			State.
 * @NVME_SANITIZE_SSI_RESTRICT_FAILURE:
 *			The Sanitize operation is in Restricted Failure State.
 *			This state is entered if sanitize processing was
 *			performed in the Restricted Processing state and
 *			sanitize processing failed or a failure occurred during
 *			deallocation of media allocated for user data in the
 *			Post-Verification Deallocation state.
 * @NVME_SANITIZE_SSI_UNRESTRICT_PROCESSING:
 *			The Sanitize operation is in Unrestricted Processing
 *			State.
 * @NVME_SANITIZE_SSI_UNRESTRICT_FAILURE:
 *			The Sanitize operation is in Unrestricted Failure State.
 *			This state is entered if sanitize processing was
 *			performed in the Unrestricted Processing state and
 *			sanitize processing failed or a failure occurred during
 *			deallocation of media allocated for user data in the
 *			Post-Verification.
 * @NVME_SANITIZE_SSI_MEDIA_VERIFICATION:
 *			The Sanitize operation is in Media Verification State.
 *			In this state, the sanitize processing completed
 *			successfully, and all media allocated for user data in
 *			the sanitization target is readable by the host for
 *			purposes of verifying sanitization.
 * @NVME_SANITIZE_SSI_POST_VERIF_DEALLOC:
 *			The Sanitize operation is in Post-Verification
 *			Deallocation State. In this state, the controller shall
 *			deallocate all media allocated for user data in the
 *			sanitization target.
 */
enum nvme_sanitize_ssi {
	NVME_SANITIZE_SSI_SANS_SHIFT		= 0,
	NVME_SANITIZE_SSI_SANS_MASK		= 0xf,
	NVME_SANITIZE_SSI_FAILS_SHIFT		= 4,
	NVME_SANITIZE_SSI_FAILS_MASK		= 0xf,
	NVME_SANITIZE_SSI_IDLE			= 0,
	NVME_SANITIZE_SSI_RESTRICT_PROCESSING	= 1,
	NVME_SANITIZE_SSI_RESTRICT_FAILURE	= 2,
	NVME_SANITIZE_SSI_UNRESTRICT_PROCESSING	= 3,
	NVME_SANITIZE_SSI_UNRESTRICT_FAILURE	= 4,
	NVME_SANITIZE_SSI_MEDIA_VERIFICATION	= 5,
	NVME_SANITIZE_SSI_POST_VERIF_DEALLOC	= 6,
};

#define NVME_SANITIZE_SSI_SANS(ssi)	NVME_GET(ssi, SANITIZE_SSI_SANS)
#define NVME_SANITIZE_SSI_FAILS(ssi)	NVME_GET(ssi, SANITIZE_SSI_FAILS)

/**
 * enum nvme_lockdown_log_scope - lockdown log page scope attributes
 * @NVME_LOCKDOWN_ADMIN_CMD:		Scope value for Admin commandS
 * @NVME_LOCKDOWN_FEATURE_ID:		Scope value for Feature ID
 * @NVME_LOCKDOWN_MI_CMD_SET:		Scope value for Management Interface
 *					commands
 * @NVME_LOCKDOWN_PCI_CMD_SET:		Scope value for PCI commands
 */
enum nvme_lockdown_log_scope {
	NVME_LOCKDOWN_ADMIN_CMD		= 0x0,
	NVME_LOCKDOWN_FEATURE_ID	= 0x2,
	NVME_LOCKDOWN_MI_CMD_SET	= 0x3,
	NVME_LOCKDOWN_PCI_CMD_SET	= 0x4,
};

/**
 * enum nvme_lockdown_log_contents - lockdown log page content attributes
 * @NVME_LOCKDOWN_SUPPORTED_CMD:
 *			Content value for Supported commands
 * @NVME_LOCKDOWN_PROHIBITED_CMD:
 *			Content value for prohibited commands
 * @NVME_LOCKDOWN_PROHIBITED_OUTOFBAND_CMD:
 *			Content value for prohibited side band commands
 */
enum nvme_lockdown_log_contents {
	NVME_LOCKDOWN_SUPPORTED_CMD		= 0x0,
	NVME_LOCKDOWN_PROHIBITED_CMD		= 0x1,
	NVME_LOCKDOWN_PROHIBITED_OUTOFBAND_CMD	= 0x2,
};

/**
 * enum nvme_lockdown_scope_contents - Lockdown Log shift and mask
 * @NVME_LOCKDOWN_SS_SHIFT:	Lockdown log scope select Shift
 * @NVME_LOCKDOWN_SS_MASK:	Lockdown log scope select Mask
 * @NVME_LOCKDOWN_CS_SHIFT:	Lockdown log contents Shift
 * @NVME_LOCKDOWN_CS_MASK:	Lockdown log contents Mask
 */
enum nvme_lockdown_scope_contents {
	NVME_LOCKDOWN_SS_SHIFT	= 0,
	NVME_LOCKDOWN_SS_MASK	= 0xf,
	NVME_LOCKDOWN_CS_SHIFT	= 4,
	NVME_LOCKDOWN_CS_MASK	= 0x3,
};

/**
 * enum nvme_pma - Power Measurement Attributes (PMA) field
 * @NVME_PMA_PME_SHIFT:		Shift amount to get the power measurement enable
 * @NVME_PMA_NCPDF_SHIFT:	Shift amount to get the non-contiguous power
 *				data flag
 * @NVME_PMA_EPF_SHIFT:		Shift amount to get the estimated power flag
 * @NVME_PMA_MIPWRTS_SHIFT:	Shift amount to get the maximum interval power
 *				timestamp support
 * @NVME_PMA_PHDO_SHIFT:	Shift amount to get the power histogram
 *				descriptor overflow
 * @NVME_PMA_PMT_SHIFT:		Shift amount to get the power measurement type
 * @NVME_PMA_PME_MASK:		Mask to get the power measurement enable
 * @NVME_PMA_NCPDF_MASK:	Mask to get the non-contiguous power data flag
 * @NVME_PMA_EPF_MASK:		Mask to get the estimated power flag
 * @NVME_PMA_MIPWRTS_MASK:	Mask to get the maximum interval power timestamp
 *				support
 * @NVME_PMA_PHDO_MASK:		Mask to get the power histogram descriptor
 *				overflow
 * @NVME_PMA_PMT_MASK:		Mask to get the power measurement type
 */
enum nvme_pma {
	NVME_PMA_PME_SHIFT	= 0,
	NVME_PMA_NCPDF_SHIFT	= 1,
	NVME_PMA_EPF_SHIFT	= 2,
	NVME_PMA_MIPWRTS_SHIFT	= 3,
	NVME_PMA_PHDO_SHIFT	= 4,
	NVME_PMA_PMT_SHIFT	= 12,
	NVME_PMA_PME_MASK	= 0x1,
	NVME_PMA_NCPDF_MASK	= 0x1,
	NVME_PMA_EPF_MASK	= 0x1,
	NVME_PMA_MIPWRTS_MASK	= 0x1,
	NVME_PMA_PHDO_MASK	= 0x1,
	NVME_PMA_PMT_MASK	= 0xf,
};

#define NVME_PMA_PME(pma)	NVME_GET(pma, PMA_PME)
#define NVME_PMA_NCPDF(pma)	NVME_GET(pma, PMA_NCPDF)
#define NVME_PMA_EPF(pma)	NVME_GET(pma, PMA_EPF)
#define NVME_PMA_MIPWRTS(pma)	NVME_GET(pma, PMA_MIPWRTS)
#define NVME_PMA_PHDO(pma)	NVME_GET(pma, PMA_PHDO)
#define NVME_PMA_PMT(pma)	NVME_GET(pma, PMA_PMT)

/**
 * struct nvme_power_histogram_desc - Power Histogram Descriptor
 * @phbc:	Power Histogram Bin Count. Does not wrap after %FFFFFFFFh.
 *		Cleared to %0h if PMC is %0h.
 * @phblt:	Power Histogram Bin Lower Threshold. Bits 17:16 are PWRS
 *		(see &enum nvme_psd_ps), bits 15:0 are PWRV.
 */
struct nvme_power_histogram_desc {
	__le32	phbc;
	__le32	phblt;
};

/**
 * enum nvme_power_phd_phblt - Power histogram bin lower threshold
 * @NVME_POWER_PHD_PHBLT_PWRV_SHIFT:	PWRV shift
 * @NVME_POWER_PHD_PHBLT_PWRS_SHIFT:	PWRS shift
 * @NVME_POWER_PHD_PHBLT_PWRV_MASK:	PWRV mask
 * @NVME_POWER_PHD_PHBLT_PWRS_MASK:	PWRS mask
 */
enum nvme_power_phd_phblt {
	NVME_POWER_PHD_PHBLT_PWRV_SHIFT	= 0,
	NVME_POWER_PHD_PHBLT_PWRS_SHIFT	= 16,
	NVME_POWER_PHD_PHBLT_PWRV_MASK	= 0xffff,
	NVME_POWER_PHD_PHBLT_PWRS_MASK	= 0x3,
};

#define NVME_POWER_PHD_PHBLT_PWRV(phblt) NVME_GET(phblt, POWER_PHD_PHBLT_PWRV)
#define NVME_POWER_PHD_PHBLT_PWRS(phblt) NVME_GET(phblt, POWER_PHD_PHBLT_PWRS)

/**
 * struct nvme_voltage_measurement_log - Voltage Measurement Log Page
 *					  (Log Identifier 27h)
 * @vmgn:   Voltage Measurement Generation Number: incremented each time a
 *	    Set Features command starts Voltage Measurements.
 * @vma:    Voltage Measurement Attributes, see &enum
 *	    nvme_voltage_measurement_vma.
 * @vsi:    Voltage Sensor Info, see &enum nvme_voltage_measurement_vsi.
 *	    Meaningless if the VMC bit is cleared to '0' in @vma.
 * @vmlsz:  Voltage Measurement Log Size: size of this log page in bytes.
 * @nvmds:  Number of Voltage Measurement Descriptors Supported: maximum
 *	    number of entries in the Interval Voltage Measurement Descriptor
 *	    list.
 * @nvmde:  Number of Voltage Measurement Descriptors Entries: number of
 *	    entries in @ivmd.
 * @svmtr:  Stop Voltage Measurement Time Remaining, in minutes rounded up.
 * @svmts:  Stop Voltage Measurement Timestamp: time at which interval
 *	    voltage measurements stopped being collected. See &struct
 *	    nvme_timestamp.
 * @cntlid: Controller Identifier associated with @vsi, @svmts, @ovts, and
 *	    @uvts.
 * @vlvss:  Voltage Log Vendor Specific Size: size in bytes of the Vendor
 *	    Specific field following @ivmd.
 * @rsvd26: Reserved
 * @ovol:   Overvoltage, see &enum nvme_voltage_measurement_ovol.
 * @ovc:    Overvoltage Count.
 * @ovlt:   Overvoltage Log Threshold, in units of the Voltage Sensor Sample
 *	    Scale.
 * @ovts:   Overvoltage Timestamp. See &struct nvme_timestamp.
 * @iovpe:  Interval Overvoltage Percent Error (0 to 100). 255 indicates a
 *	    value is not reported.
 * @uvol:   Undervoltage, see &enum nvme_voltage_measurement_uvol.
 * @uvc:    Undervoltage Count.
 * @uvlt:   Undervoltage Log Threshold, in units of the Voltage Sensor
 *	    Sample Scale.
 * @uvts:   Undervoltage Timestamp. See &struct nvme_timestamp.
 * @iuvpe:  Interval Undervoltage Percent Error (0 to 100). 255 indicates a
 *	    value is not reported.
 * @rsvd62: Reserved
 * @ivmd:   Interval Voltage Measurement Descriptor list, see &enum
 *	    nvme_voltage_measurement_ivmd. Followed by a Vendor Specific
 *	    field of @vlvss bytes, if non-zero.
 */
struct nvme_voltage_measurement_log {
	__u8			vmgn;
	__u8			vma;
	__le16			vsi;
	__le32			vmlsz;
	__le16			nvmds;
	__le16			nvmde;
	__le16			svmtr;
	struct nvme_timestamp	svmts;
	__le16			cntlid;
	__le16			vlvss;
	__u8			rsvd26[6];
	__le16			ovol;
	__le16			ovc;
	__le16			ovlt;
	struct nvme_timestamp	ovts;
	__u8			iovpe;
	__le16			uvol;
	__le16			uvc;
	__le16			uvlt;
	struct nvme_timestamp	uvts;
	__u8			iuvpe;
	__u8			rsvd62[2];
	__le16			ivmd[];
} __attribute__((packed));

/**
 * struct nvme_power_meas_log - Power Measurement Log Page (Log Identifier 25h)
 * @ver:	Version. Shall be cleared to %0h.
 * @pmgn:	Power Measurement Generation Number. Incremented each time a
 *		Set Features command with Action = %1h (Start Power
 *		Measurements) is successfully completed. Rolls over from %FFh to
 *		%0h.
 * @pma:	Power Measurement Attributes. See &enum nvme_pma.
 * @sze:	Size. Indicates the size of this log page in bytes.
 * @pmc:	Power Measurement Count. Number of interval power measurements
 *		collected. Does not wrap after %FFFFFFFFh. Cleared to %0h when
 *		Start Power Measurements succeeds or if no measurement has
 *		occurred.
 * @nphd:	Number of Power Histogram Descriptors in this log page.
 * @smtr:	Stop Measurement Time Remaining. Time remaining in minutes until
 *		controller stops collecting interval power measurements.
 *		%0h means not specified.
 * @smts:	Stop Measurement Timestamp. Timestamp of when interval power
 *		measurements stopped being collected. See
 *		&struct nvme_timestamp.
 * @phds:	Power Histogram Descriptor Size. Size in bytes of each
 *		descriptor.
 * @phbs:	Power Histogram Bin Size. Size in milliwatts of each bin.
 *		Shall be set to 250 milliwatts.
 * @nphds:	Number of Power Histogram Descriptors Supported. Maximum number
 *		of descriptors that can be reported. If %0h, NPHD shall be
 *		cleared to %0h and no descriptors are reported.
 * @vss:	Vendor Specific Size. Size in bytes of the Vendor Specific
 *		field.
 * @phdoc:	Power Histogram Descriptor Overflow Count. Number of interval
 *		power measurements greater than the maximum power indicated by
 *		the last Power Histogram Descriptor. Does not wrap after
 *		%FFFFFFFFh.
 * @rsvd36:	Reserved.
 * @aipwr:	Average Interval Power. Bits 31:18 are reserved. Bits 17:16
 *		contain the Power Scale (PWRS); see &enum nvme_psd_ps. Bits 15:0
 *		contain the Power Value (PWRV).
 * @mipwr:	Maximum Interval Power. Bits 31:18 are reserved. Bits 17:16
 *		contain the Power Scale (PWRS); see &enum nvme_psd_ps. Bits 15:0
 *		contain the Power Value (PWRV).
 * @mipwrt:	Maximum Interval Power Timestamp. Timestamp of when the maximum
 *		interval power was collected. See &struct nvme_timestamp.
 * @ipwrpe:	Interval Power Percent Error. Maximum percent error (0-100%).
 *		Values 101-254 reserved. 255 indicates not reported.
 * @rsvd57:	Reserved.
 * @descs:	Power Histogram Descriptors (&struct nvme_power_histogram_desc).
 */
struct nvme_power_meas_log {
	__u8	ver;
	__u8	pmgn;
	__le16	pma;
	__le32	sze;
	__le32	pmc;
	__le16	nphd;
	__le16	smtr;
	struct nvme_timestamp	smts;
	__le16	phds;
	__le16	phbs;
	__le16	nphds;
	__le16	vss;
	__le32	phdoc;
	__u8	rsvd36[4];
	__le32	aipwr;
	__le32	mipwr;
	struct nvme_timestamp	mipwrt;
	__u8	ipwrpe;
	__u8	rsvd57[7];
	struct nvme_power_histogram_desc descs[];
};

/**
 * enum nvme_power_meas_aipwr - Average interval power
 * @NVME_POWER_MEAS_AIPWRV_SHIFT:	AIPWRV shift
 * @NVME_POWER_MEAS_AIPWRS_SHIFT:	AIPWRS shift
 * @NVME_POWER_MEAS_AIPWRV_MASK:	AIPWRV mask
 * @NVME_POWER_MEAS_AIPWRS_MASK:	AIPWRS mask
 */
enum nvme_power_meas_aipwr {
	NVME_POWER_MEAS_AIPWRV_SHIFT	= 0,
	NVME_POWER_MEAS_AIPWRS_SHIFT	= 16,
	NVME_POWER_MEAS_AIPWRV_MASK	= 0xffff,
	NVME_POWER_MEAS_AIPWRS_MASK	= 0x3,
};

#define NVME_POWER_MEAS_AIPWRV(aipwr)	NVME_GET(aipwr, POWER_MEAS_AIPWRV)
#define NVME_POWER_MEAS_AIPWRS(aipwr)	NVME_GET(aipwr, POWER_MEAS_AIPWRS)

/**
 * enum nvme_power_meas_mipwr - Maximum interval power
 * @NVME_POWER_MEAS_MIPWRV_SHIFT:	MIPWRV shift
 * @NVME_POWER_MEAS_MIPWRS_SHIFT:	MIPWRS shift
 * @NVME_POWER_MEAS_MIPWRV_MASK:	MIPWRV mask
 * @NVME_POWER_MEAS_MIPWRS_MASK:	MIPWRS mask
 */
enum nvme_power_meas_mipwr {
	NVME_POWER_MEAS_MIPWRV_SHIFT	= 0,
	NVME_POWER_MEAS_MIPWRS_SHIFT	= 16,
	NVME_POWER_MEAS_MIPWRV_MASK	= 0xffff,
	NVME_POWER_MEAS_MIPWRS_MASK	= 0x3,
};

#define NVME_POWER_MEAS_MIPWRV(mipwr)	NVME_GET(mipwr, POWER_MEAS_MIPWRV)
#define NVME_POWER_MEAS_MIPWRS(mipwr)	NVME_GET(mipwr, POWER_MEAS_MIPWRS)

/**
 * enum nvme_send_discovery_log_page_rlps - Send Discovery Log Page (SDLP) -
 *					     Requested Log Page Status (RLPS)
 * @NVME_SDLP_RLPS_VALID:	 Valid Log Page: the requested log page is
 *				 carried in the command.
 * @NVME_SDLP_RLPS_INVALID:	 Invalid Log Page: the requested log page is
 *				 invalid or not supported.
 * @NVME_SDLP_RLPS_NOT_ALLOWED: Not Allowed Log Page: the requested log page
 *				 is not allowed to be transferred by an SDLP
 *				 command.
 * @NVME_SDLP_RLPS_NOT_SUCCESSFUL: Not Successful: retrieving the requested
 *				 log page failed. Further details are
 *				 provided in the SCT and SC fields.
 */
enum nvme_send_discovery_log_page_rlps {
	NVME_SDLP_RLPS_VALID		= 0x0,
	NVME_SDLP_RLPS_INVALID		= 0x1,
	NVME_SDLP_RLPS_NOT_ALLOWED	= 0x2,
	NVME_SDLP_RLPS_NOT_SUCCESSFUL	= 0x3,
};

/**
 * enum nvme_send_discovery_log_page_cdw10 - Send Discovery Log Page (SDLP) -
 *					      Command Dword 10
 * @NVME_SDLP_CDW10_TLID_SHIFT: Shift amount to set Transferred Log Page
 *				Identifier (TLID)
 * @NVME_SDLP_CDW10_TLID_MASK:	Mask to set TLID
 * @NVME_SDLP_CDW10_TLSP_SHIFT: Shift amount to set Transferred Log Specific
 *				Parameter (TLSP)
 * @NVME_SDLP_CDW10_TLSP_MASK:	Mask to set TLSP
 * @NVME_SDLP_CDW10_SC_SHIFT:	Shift amount to set Status Code (SC)
 * @NVME_SDLP_CDW10_SC_MASK:	Mask to set SC
 * @NVME_SDLP_CDW10_SCT_SHIFT:	Shift amount to set Status Code Type (SCT)
 * @NVME_SDLP_CDW10_SCT_MASK:	Mask to set SCT
 * @NVME_SDLP_CDW10_RLPS_SHIFT:	Shift amount to set Requested Log Page
 *				Status (RLPS), see &enum
 *				nvme_send_discovery_log_page_rlps
 * @NVME_SDLP_CDW10_RLPS_MASK:	Mask to set RLPS
 */
enum nvme_send_discovery_log_page_cdw10 {
	NVME_SDLP_CDW10_TLID_SHIFT	= 0,
	NVME_SDLP_CDW10_TLID_MASK	= 0xff,
	NVME_SDLP_CDW10_TLSP_SHIFT	= 8,
	NVME_SDLP_CDW10_TLSP_MASK	= 0x7f,
	NVME_SDLP_CDW10_SC_SHIFT	= 17,
	NVME_SDLP_CDW10_SC_MASK		= 0xff,
	NVME_SDLP_CDW10_SCT_SHIFT	= 25,
	NVME_SDLP_CDW10_SCT_MASK	= 0x7,
	NVME_SDLP_CDW10_RLPS_SHIFT	= 30,
	NVME_SDLP_CDW10_RLPS_MASK	= 0x3,
};

/**
 * enum nvme_send_discovery_log_page_cqe_dw0 - Send Discovery Log Page (SDLP)
 *					 Completion Queue Entry Dword 0
 * @NVME_SDLP_CQE_LPUR: Log Page Update Registration (LPUR)
 */
enum nvme_send_discovery_log_page_cqe_dw0 {
	NVME_SDLP_CQE_LPUR	= 1 << 31,
};

/**
 * enum nvme_cross_ctrl_reset_ccrs - Cross-Controller Reset Entry - Cross-
 *				      Controller Reset Status (CCRS)
 * @NVME_CROSS_CTRL_RESET_CCRS_IN_PROGRESS: In Progress
 * @NVME_CROSS_CTRL_RESET_CCRS_SUCCESS:	   Success
 * @NVME_CROSS_CTRL_RESET_CCRS_FAILED:	   Failed
 */
enum nvme_cross_ctrl_reset_ccrs {
	NVME_CROSS_CTRL_RESET_CCRS_IN_PROGRESS	= 0x00,
	NVME_CROSS_CTRL_RESET_CCRS_SUCCESS	= 0x01,
	NVME_CROSS_CTRL_RESET_CCRS_FAILED	= 0x02,
};

/**
 * enum nvme_cross_ctrl_reset_ccrf - Cross-Controller Reset Entry - Cross-
 *				      Controller Reset Flags (CCRF)
 * @NVME_CROSS_CTRL_RESET_CCRF_V:	    Validated (V)
 * @NVME_CROSS_CTRL_RESET_CCRF_CLRI:	    Controller Level Reset Initiated
 *					    (CLRI)
 * @NVME_CROSS_CTRL_RESET_CCRF_RETRY_SHIFT: Shift amount to get the Retry
 *					     (RETRY) field
 * @NVME_CROSS_CTRL_RESET_CCRF_RETRY_MASK:  Mask to get RETRY
 */
enum nvme_cross_ctrl_reset_ccrf {
	NVME_CROSS_CTRL_RESET_CCRF_V		= 1 << 0,
	NVME_CROSS_CTRL_RESET_CCRF_CLRI		= 1 << 1,
	NVME_CROSS_CTRL_RESET_CCRF_RETRY_SHIFT	= 2,
	NVME_CROSS_CTRL_RESET_CCRF_RETRY_MASK	= 0x3,
};

#define NVME_CROSS_CTRL_RESET_CCRF_RETRY(ccrf) \
	NVME_GET(ccrf, CROSS_CTRL_RESET_CCRF_RETRY)

/**
 * struct nvme_cross_ctrl_reset_entry - Cross-Controller Reset Entry Data
 *					 Structure
 * @icid:	Impacted Controller ID (ICID)
 * @ciu:	Controller Instance Uniquifier (CIU)
 * @rsvd3:	Reserved
 * @acid:	Alternate Controller ID (ACID)
 * @ccrs:	Cross-Controller Reset Status (CCRS), see &enum
 *		nvme_cross_ctrl_reset_ccrs
 * @ccrf:	Cross-Controller Reset Flags (CCRF), see &enum
 *		nvme_cross_ctrl_reset_ccrf
 */
struct nvme_cross_ctrl_reset_entry {
	__le16	icid;
	__u8	ciu;
	__u8	rsvd3;
	__le16	acid;
	__u8	ccrs;
	__u8	ccrf;
};

/**
 * struct nvme_cross_ctrl_reset_log - Cross-Controller Reset Log Page
 *				       (Log Identifier 1Eh)
 * @ne:		Number of Entries (NE)
 * @rsvd2:	Reserved
 * @entries:	Cross-Controller Reset Entry list, see &struct
 *		nvme_cross_ctrl_reset_entry
 */
struct nvme_cross_ctrl_reset_log {
	__le16	ne;
	__u8	rsvd2[6];
	struct nvme_cross_ctrl_reset_entry entries[];
};

/**
 * struct nvme_lost_host_comm_entry - Lost Host Communication Entry Data
 *				       Structure
 * @cntlid:	Controller ID (CNTLID) of the LHC Controller
 * @lc:		Loss Count (LC)
 * @ciu:	Controller Instance Uniquifier (CIU)
 * @rsvd4:	Reserved
 */
struct nvme_lost_host_comm_entry {
	__le16	cntlid;
	__u8	lc;
	__u8	ciu;
	__u8	rsvd4[4];
};

/**
 * struct nvme_lost_host_comm_log - Lost Host Communication Log Page
 *				     (Log Identifier 1Fh)
 * @ne:		Number of Entries (NE)
 * @rsvd2:	Reserved
 * @entries:	Lost Host Communication Entry list, see &struct
 *		nvme_lost_host_comm_entry
 */
struct nvme_lost_host_comm_log {
	__le16	ne;
	__u8	rsvd2[6];
	struct nvme_lost_host_comm_entry entries[];
};

/**
 * struct nvme_pull_model_ddc_req_log - Pull Model DDC Request Log
 * @ori:	Operation Request Identifier
 * @rsvd1:	Reserved
 * @tpdrpl:	Total Pull Model DDC Request Log Page Length
 * @osp:	Operation Specific Parameters
 */
struct nvme_pull_model_ddc_req_log {
	__u8	ori;
	__u8	rsvd1[3];
	__le32	tpdrpl;
	__u8	osp[];
};

/**
 * enum nvme_cmd_get_log_lid - Get Log Page -Log Page Identifiers
 * @NVME_LOG_LID_SUPPORTED_LOG_PAGES:		Supported Log Pages
 * @NVME_LOG_LID_ERROR:				Error Information
 * @NVME_LOG_LID_SMART:				SMART / Health Information
 * @NVME_LOG_LID_FW_SLOT:			Firmware Slot Information
 * @NVME_LOG_LID_CHANGED_ATTACHED_NS:		Changed Attached Namespace List
 * @NVME_LOG_LID_CMD_EFFECTS:			Commands Supported and Effects
 * @NVME_LOG_LID_DEVICE_SELF_TEST:		Device Self-test
 * @NVME_LOG_LID_TELEMETRY_HOST:		Telemetry Host-Initiated
 * @NVME_LOG_LID_TELEMETRY_CTRL:		Telemetry Controller-Initiated
 * @NVME_LOG_LID_ENDURANCE_GROUP:		Endurance Group Information
 * @NVME_LOG_LID_PREDICTABLE_LAT_NVMSET:	Predictable Latency Per NVM Set
 * @NVME_LOG_LID_PREDICTABLE_LAT_AGG:
 *			Predictable Latency Event Aggregate
 * @NVME_LOG_LID_ANA:				Asymmetric Namespace Access
 * @NVME_LOG_LID_PERSISTENT_EVENT:		Persistent Event Log
 * @NVME_LOG_LID_LBA_STATUS:			LBA Status Information
 * @NVME_LOG_LID_ENDURANCE_GRP_EVT:		Endurance Group Event Aggregate
 * @NVME_LOG_LID_MEDIA_UNIT_STATUS:		Media Unit Status
 * @NVME_LOG_LID_SUPPORTED_CAP_CONFIG_LIST:
 *			Supported Capacity Configuration Lis
 * @NVME_LOG_LID_FID_SUPPORTED_EFFECTS:
 *			Feature Identifiers Supported and Effects
 * @NVME_LOG_LID_MI_CMD_SUPPORTED_EFFECTS:
 *			NVMe-MI Commands Supported and Effects
 * @NVME_LOG_LID_CMD_AND_FEAT_LOCKDOWN:		Command and Feature Lockdown
 * @NVME_LOG_LID_BOOT_PARTITION:		Boot Partition
 * @NVME_LOG_LID_ROTATIONAL_MEDIA_INFO:		Rotational Media Information
 * @NVME_LOG_LID_DISPERSED_NS_PARTICIPATING_NSS:
 *			Dispersed Namespace Participating NVM Subsystems
 * @NVME_LOG_LID_MGMT_ADDR_LIST:		Management Address List
 * @NVME_LOG_LID_PHY_RX_EOM:
 *			Physical Interface Receiver Eye Opening Measurement
 * @NVME_LOG_LID_REACHABILITY_GROUPS:		Reachability Groups
 * @NVME_LOG_LID_REACHABILITY_ASSOCIATIONS:	Reachability Associations
 * @NVME_LOG_LID_CHANGED_ALLOC_NS:		Changed Allocated Namespace List
 * @NVME_LOG_LID_DEV_PERSONALITY:
 *			Device Personalities, see
 *			&struct nvme_dev_personalities_log
 * @NVME_LOG_LID_CROSS_CTRL_RESET:		Cross-Controller Reset
 * @NVME_LOG_LID_LOST_HOST_COMMUNICATION:	Lost Host Communication
 * @NVME_LOG_LID_FDP_CONFIGS:			FDP Configurations
 * @NVME_LOG_LID_FDP_RUH_USAGE:			Reclaim Unit Handle Usage
 * @NVME_LOG_LID_FDP_STATS:			FDP Statistics
 * @NVME_LOG_LID_FDP_EVENTS:			FDP Events
 * @NVME_LOG_LID_MFG_DEFAULT_CONFIG:
 *			Manufacturer Default Configuration Status, see
 *			&struct nvme_mfg_default_config_status_log
 * @NVME_LOG_LID_POWER_MEASUREMENT:		Power Measurement
 * @NVME_LOG_LID_VOLTAGE_MEASUREMENT:		Voltage Measurement, see
 *						&struct
 *						nvme_voltage_measurement_log
 * @NVME_LOG_LID_RATE_LIMITING:			Rate Limiting
 * @NVME_LOG_LID_DISCOVERY:			Discovery
 * @NVME_LOG_LID_HOST_DISCOVERY:		Host Discovery
 * @NVME_LOG_LID_AVE_DISCOVERY:			AVE Discovery
 * @NVME_LOG_LID_PULL_MODEL_DDC_REQ:		Pull Model DDC Request
 * @NVME_LOG_LID_SANITIZE_NS_STATUS_LIST:	Sanitize Namespace Status List
 * @NVME_LOG_LID_RESERVATION:			Reservation Notification
 * @NVME_LOG_LID_SANITIZE:			Sanitize Status
 * @NVME_LOG_LID_HOST_ADDRESSABLE_NS:
 *			Host Addressable Namespaces, see
 *			&struct nvme_host_addressable_ns_log
 * @NVME_LOG_LID_ZNS_CHANGED_ZONES:		Changed Zone List
 */
enum nvme_cmd_get_log_lid {
	NVME_LOG_LID_SUPPORTED_LOG_PAGES			= 0x00,
	NVME_LOG_LID_ERROR					= 0x01,
	NVME_LOG_LID_SMART					= 0x02,
	NVME_LOG_LID_FW_SLOT					= 0x03,
	NVME_LOG_LID_CHANGED_ATTACHED_NS			= 0x04,
	NVME_LOG_LID_CMD_EFFECTS				= 0x05,
	NVME_LOG_LID_DEVICE_SELF_TEST				= 0x06,
	NVME_LOG_LID_TELEMETRY_HOST				= 0x07,
	NVME_LOG_LID_TELEMETRY_CTRL				= 0x08,
	NVME_LOG_LID_ENDURANCE_GROUP				= 0x09,
	NVME_LOG_LID_PREDICTABLE_LAT_NVMSET			= 0x0a,
	NVME_LOG_LID_PREDICTABLE_LAT_AGG			= 0x0b,
	NVME_LOG_LID_ANA					= 0x0c,
	NVME_LOG_LID_PERSISTENT_EVENT				= 0x0d,
	NVME_LOG_LID_LBA_STATUS					= 0x0e,
	NVME_LOG_LID_ENDURANCE_GRP_EVT				= 0x0f,
	NVME_LOG_LID_MEDIA_UNIT_STATUS				= 0x10,
	NVME_LOG_LID_SUPPORTED_CAP_CONFIG_LIST			= 0x11,
	NVME_LOG_LID_FID_SUPPORTED_EFFECTS			= 0x12,
	NVME_LOG_LID_MI_CMD_SUPPORTED_EFFECTS			= 0x13,
	NVME_LOG_LID_CMD_AND_FEAT_LOCKDOWN			= 0x14,
	NVME_LOG_LID_BOOT_PARTITION				= 0x15,
	NVME_LOG_LID_ROTATIONAL_MEDIA_INFO			= 0x16,
	NVME_LOG_LID_DISPERSED_NS_PARTICIPATING_NSS		= 0x17,
	NVME_LOG_LID_MGMT_ADDR_LIST				= 0x18,
	NVME_LOG_LID_PHY_RX_EOM					= 0x19,
	NVME_LOG_LID_REACHABILITY_GROUPS			= 0x1a,
	NVME_LOG_LID_REACHABILITY_ASSOCIATIONS			= 0x1b,
	NVME_LOG_LID_CHANGED_ALLOC_NS				= 0x1c,
	NVME_LOG_LID_DEV_PERSONALITY				= 0x1d,
	NVME_LOG_LID_CROSS_CTRL_RESET				= 0x1e,
	NVME_LOG_LID_LOST_HOST_COMMUNICATION			= 0x1f,
	NVME_LOG_LID_FDP_CONFIGS				= 0x20,
	NVME_LOG_LID_FDP_RUH_USAGE				= 0x21,
	NVME_LOG_LID_FDP_STATS					= 0x22,
	NVME_LOG_LID_FDP_EVENTS					= 0x23,
	NVME_LOG_LID_MFG_DEFAULT_CONFIG				= 0x24,
	NVME_LOG_LID_POWER_MEASUREMENT				= 0x25,
	NVME_LOG_LID_VOLTAGE_MEASUREMENT			= 0x27,
	NVME_LOG_LID_RATE_LIMITING				= 0x28,
	NVME_LOG_LID_DISCOVERY					= 0x70,
	NVME_LOG_LID_HOST_DISCOVERY				= 0x71,
	NVME_LOG_LID_AVE_DISCOVERY				= 0x72,
	NVME_LOG_LID_PULL_MODEL_DDC_REQ				= 0x73,
	NVME_LOG_LID_SANITIZE_NS_STATUS_LIST			= 0x7f,
	NVME_LOG_LID_RESERVATION				= 0x80,
	NVME_LOG_LID_SANITIZE					= 0x81,
	NVME_LOG_LID_HOST_ADDRESSABLE_NS			= 0x85,
	NVME_LOG_LID_ZNS_CHANGED_ZONES				= 0xbf,
};

/**
 * enum nvme_log_ana_lsp - Asymmetric Namespace Access - Return Groups Only
 * @NVME_LOG_ANA_LSP_RGO_NAMESPACES:
 * @NVME_LOG_ANA_LSP_RGO_GROUPS_ONLY:
 */
enum nvme_log_ana_lsp {
	NVME_LOG_ANA_LSP_RGO_NAMESPACES				= 0,
	NVME_LOG_ANA_LSP_RGO_GROUPS_ONLY			= 1,
};

/**
 * enum nvme_log_phy_rx_eom_action - Physical Interface Receiver Eye Opening
 *				     Measurement Action
 * @NVME_LOG_PHY_RX_EOM_READ:		Read Log Data
 * @NVME_LOG_PHY_RX_EOM_START_READ:	Start Measurement and Read Log Data
 * @NVME_LOG_PHY_RX_EOM_ABORT_CLEAR:	Abort Measurement and Clear Log Data
 */
enum nvme_log_phy_rx_eom_action {
	NVME_LOG_PHY_RX_EOM_READ				= 0,
	NVME_LOG_PHY_RX_EOM_START_READ				= 1,
	NVME_LOG_PHY_RX_EOM_ABORT_CLEAR				= 2,
};

/**
 * enum nvme_log_phy_rx_eom_quality - Physical Interface Receiver Eye Opening
 *				      Measurement Quality
 * @NVME_LOG_PHY_RX_EOM_GOOD:		<= Better Quality
 * @NVME_LOG_PHY_RX_EOM_BETTER:		<= Best Quality, >= Good Quality
 * @NVME_LOG_PHY_RX_EOM_BEST:		>= Better Quality
 */
enum nvme_log_phy_rx_eom_quality {
	NVME_LOG_PHY_RX_EOM_GOOD				= 0,
	NVME_LOG_PHY_RX_EOM_BETTER				= 1,
	NVME_LOG_PHY_RX_EOM_BEST				= 2,
};

/**
 * enum nvme_pevent_log_action - Persistent Event Log - Action
 * @NVME_PEVENT_LOG_READ:		Read Log Data
 * @NVME_PEVENT_LOG_EST_CTX_AND_READ:	Establish Context and Read Log Data
 * @NVME_PEVENT_LOG_RELEASE_CTX:	Release Context
 * @NVME_PEVENT_LOG_EST_CTX_AND_READ_HDR: Establish Context and Read 512 Bytes
 *					of Header
 */
enum nvme_pevent_log_action {
	NVME_PEVENT_LOG_READ			= 0x0,
	NVME_PEVENT_LOG_EST_CTX_AND_READ	= 0x1,
	NVME_PEVENT_LOG_RELEASE_CTX		= 0x2,
	NVME_PEVENT_LOG_EST_CTX_AND_READ_HDR	= 0x3,
};
