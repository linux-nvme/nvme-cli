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

/**
 * DOC: nvme-types-base-feat.h
 *
 * NVMe Base Specification type feature definitions
 *
 * Based on NVM Express Base Specification,
 * Revision 2.4, July 31, 2026 (Ratified)
 *
 * This file contains core NVMe types organized by functional area:
 * - Features: Feature identifiers and feature-specific data
 */

/**
 * enum nvme_smart_crit - Critical Warning
 * @NVME_SMART_CW_ASCBT_SHIFT: Shift amount to get the available spare capacity
 *			   has fallen below the threshold.
 * @NVME_SMART_CW_TTC_SHIFT: Shift amount to get the temperature is either
 *			   greater than or equal to an over temperature
 *			   threshold; or less than or equal to an under
 *			   temperature threshold.
 * @NVME_SMART_CW_NDR_SHIFT: Shift amount to get the NVM subsystem reliability
 *			   has been degraded due to significant media related
 *			   errors or any internal error that degrades NVM
 *			   subsystem reliability.
 * @NVME_SMART_CW_AMRO_SHIFT: Shift amount to get the all of the media has been
 *			   placed in read only mode. The controller shall not
 *			   set this bit if the read-only condition on the media
 *			   is a result of a change in the write protection state
 *			   of a namespace.
 * @NVME_SMART_CW_VMBF_SHIFT: Shift amount to get the  volatile memory backup
 *			   device has failed. This field is only valid if the
 *			   controller has a volatile memory backup solution.
 * @NVME_SMART_CW_PMRRO_SHIFT: Shift amount to get the Persistent Memory Region
 *			   has become read-only or unreliable.
 * @NVME_SMART_CW_IPS_SHIFT: Shift amount to get the indeterminate Personality
 *			   State.
 * @NVME_SMART_CW_ASCBT_MASK: If set, then the available spare capacity has
 *			   fallen below the threshold.
 * @NVME_SMART_CW_TTC_MASK: Mask to get the temperature is either greater
 *			   than or equal to an over temperature threshold; or
 *			   less than or equal to an under temperature threshold.
 * @NVME_SMART_CW_NDR_MASK: Mask to get the NVM subsystem reliability has
 *			   been degraded due to significant media related errors
 *			   or any internal error that degrades NVM subsystem
 *			   reliability.
 * @NVME_SMART_CW_AMRO_MASK: Mask to get the all of the media has been placed in
 *			   read only mode. The controller shall not set this bit
 *			   if the read-only condition on the media is a result
 *			   of a change in the write protection state of a
 *			   namespace.
 * @NVME_SMART_CW_VMBF_MASK: Mask to get the volatile memory backup
 *			   device has failed. This field is only valid if the
 *			   controller has a volatile memory backup solution.
 * @NVME_SMART_CW_PMRRO_MASK: Mask to get the Persistent Memory Region has
 *			   become read-only or unreliable.
 * @NVME_SMART_CW_IPS_MASK: Mask to get the indeterminate Personality State.
 * @NVME_SMART_CRIT_SPARE: If set, then the available spare capacity has fallen
 *			   below the threshold.
 * @NVME_SMART_CRIT_TEMPERATURE: If set, then a temperature is either greater
 *			   than or equal to an over temperature threshold; or
 *			   less than or equal to an under temperature threshold.
 * @NVME_SMART_CRIT_DEGRADED: If set, then the NVM subsystem reliability has
 *			   been degraded due to significant media related errors
 *			   or any internal error that degrades NVM subsystem
 *			   reliability.
 * @NVME_SMART_CRIT_MEDIA: If set, then all of the media has been placed in read
 *			   only mode. The controller shall not set this bit if
 *			   the read-only condition on the media is a result of
 *			   a change in the write protection state of a
 *			   namespace.
 * @NVME_SMART_CRIT_VOLATILE_MEMORY: If set, then the volatile memory backup
 *			   device has failed. This field is only valid if the
 *			   controller has a volatile memory backup solution.
 * @NVME_SMART_CRIT_PMR_RO: If set, then the Persistent Memory Region has become
 *			   read-only or unreliable.
 * @NVME_SMART_CRIT_INDETERMINATE_PERSONALITY: If set, then a requested change
 *			   to the settings of a Configurable Device Personality
 *			   did not complete successfully and the controller was
 *			   not able to revert to the previous settings of that
 *			   personality.
 */
enum nvme_smart_crit {
	NVME_SMART_CW_ASCBT_SHIFT	= 0,
	NVME_SMART_CW_TTC_SHIFT		= 1,
	NVME_SMART_CW_NDR_SHIFT		= 2,
	NVME_SMART_CW_AMRO_SHIFT	= 3,
	NVME_SMART_CW_VMBF_SHIFT	= 4,
	NVME_SMART_CW_PMRRO_SHIFT	= 5,
	NVME_SMART_CW_IPS_SHIFT		= 6,
	NVME_SMART_CW_ASCBT_MASK	= 0x1,
	NVME_SMART_CW_TTC_MASK		= 0x1,
	NVME_SMART_CW_NDR_MASK		= 0x1,
	NVME_SMART_CW_AMRO_MASK		= 0x1,
	NVME_SMART_CW_VMBF_MASK		= 0x1,
	NVME_SMART_CW_PMRRO_MASK	= 0x1,
	NVME_SMART_CW_IPS_MASK		= 0x1,
	NVME_SMART_CRIT_SPARE		= NVME_VAL(SMART_CW_ASCBT),
	NVME_SMART_CRIT_TEMPERATURE	= NVME_VAL(SMART_CW_TTC),
	NVME_SMART_CRIT_DEGRADED	= NVME_VAL(SMART_CW_NDR),
	NVME_SMART_CRIT_MEDIA		= NVME_VAL(SMART_CW_AMRO),
	NVME_SMART_CRIT_VOLATILE_MEMORY	= NVME_VAL(SMART_CW_VMBF),
	NVME_SMART_CRIT_PMR_RO		= NVME_VAL(SMART_CW_PMRRO),
	NVME_SMART_CRIT_INDETERMINATE_PERSONALITY = NVME_VAL(SMART_CW_IPS),
};

#define NVME_SMART_CW_ASCBT(crit)	NVME_GET(crit, SMART_CW_ASCBT)
#define NVME_SMART_CW_TTC(crit)		NVME_GET(crit, SMART_CW_TTC)
#define NVME_SMART_CW_NDR(crit)		NVME_GET(crit, SMART_CW_NDR)
#define NVME_SMART_CW_AMRO(crit)	NVME_GET(crit, SMART_CW_AMRO)
#define NVME_SMART_CW_VMBF(crit)	NVME_GET(crit, SMART_CW_VMBF)
#define NVME_SMART_CW_PMRRO(crit)	NVME_GET(crit, SMART_CW_PMRRO)
#define NVME_SMART_CW_IPS(crit)		NVME_GET(crit, SMART_CW_IPS)

/**
 * enum nvme_lockdown_persistence_cdw11 - Lockdown Persistence Personality -
 *					   Command Dword 11 (Set Features)
 * @NVME_LOCKDOWN_PERSISTENCE_LDPE: Lockdown Persistence Enable: If set to
 *				     '1', then Lockdown Persistence is
 *				     enabled and the prohibitions of the
 *				     Lockdown command that affect all
 *				     controllers in the NVM subsystem persist
 *				     across power cycles of the NVM subsystem.
 *				     If cleared to '0', then Lockdown
 *				     Persistence is disabled.
 */
enum nvme_lockdown_persistence_cdw11 {
	NVME_LOCKDOWN_PERSISTENCE_LDPE	= 1 << 0,
};

/**
 * enum nvme_lockdown_persistence_cqe_dw1 - Lockdown Persistence Personality -
 *					     Get Features Completion Queue
 *					     Entry Dword 1
 * @NVME_LOCKDOWN_PERSISTENCE_LDPS: Lockdown Persistence State: set to '1' if
 *				     Lockdown Persistence is enabled; cleared
 *				     to '0' if disabled.
 */
enum nvme_lockdown_persistence_cqe_dw1 {
	NVME_LOCKDOWN_PERSISTENCE_LDPS	= 1 << 0,
};

/**
 * struct nvme_timestamp - Timestamp - Data Structure for Get Features
 * @timestamp:	Timestamp value based on origin and synch field
 * @attr:	Attribute
 * @rsvd:	Reserved
 */
struct nvme_timestamp {
	__u8 timestamp[6];
	__u8 attr;
	__u8 rsvd;
};

/**
 * enum nvme_timestamp_attr - Timestamp Attribute field
 * @NVME_TIMESTAMP_ATTR_SYNC_SHIFT:	Shift amount to get the timestamp synch
 * @NVME_TIMESTAMP_ATTR_TO_SHIFT:	Shift amount to get the timestamp origin
 * @NVME_TIMESTAMP_ATTR_SYNC_MASK:	Mask to get the timestamp synch
 * @NVME_TIMESTAMP_ATTR_TO_MASK:	Mask to get the timestamp origin
 */
enum nvme_timestamp_attr {
	NVME_TIMESTAMP_ATTR_SYNC_SHIFT	= 0,
	NVME_TIMESTAMP_ATTR_TO_SHIFT	= 1,
	NVME_TIMESTAMP_ATTR_SYNC_MASK	= 0x1,
	NVME_TIMESTAMP_ATTR_TO_MASK	= 0x7,
};

/**
 * struct nvme_feat_auto_pst - Autonomous Power State Transition
 * @apst_entry: See &enum nvme_apst_entry
 */
struct nvme_feat_auto_pst {
	__le64	apst_entry[32];
};

/**
 * enum nvme_apst_entry - Autonomous Power State Transition
 * @NVME_APST_ENTRY_ITPS_SHIFT:	Idle Transition Power State Shift
 * @NVME_APST_ENTRY_ITPT_SHIFT:	Idle Time Prior to Transition Shift
 * @NVME_APST_ENTRY_ITPS_MASK:	Idle Transition Power State Mask
 * @NVME_APST_ENTRY_ITPT_MASK:	Idle Time Prior to Transition Mask
 */
enum nvme_apst_entry {
	NVME_APST_ENTRY_ITPS_SHIFT = 3,
	NVME_APST_ENTRY_ITPT_SHIFT = 8,
	NVME_APST_ENTRY_ITPS_MASK = 0x1f,
	NVME_APST_ENTRY_ITPT_MASK = 0xffffff,
};

/**
 * struct nvme_std_perf_attr - Standard performance attribute structure
 * @rsvd0:	Reserved
 * @r4karl:	Random 4 KiB average read latency
 * @rsvd5:	Reserved
 */
struct nvme_std_perf_attr {
	__u8 rsvd0[4];
	__u8 r4karl;
	__u8 rsvd5[4091];
};

/**
 * struct nvme_perf_attr_id - Performance attribute identifier structure
 * @id:	Performance attribute identifier
 */
struct nvme_perf_attr_id {
	__u8 id[NVME_UUID_LEN];
};

/**
 * struct nvme_perf_attr_id_list - Performance attribute identifier list
 *				   structure
 * @attrtyp:	Bits 7-3: Reserved
 *		Bits 2-0: Attribute type
 * @msvspa:	Maximum saveable vendor specific performance attributes
 * @usvspa:	Unused saveable vendor specific performance attributes
 * @rsvd3:	Reserved
 * @id_list:	Performance attribute identifier list
 * @rsvd1024:	Reserved
 */
struct nvme_perf_attr_id_list {
	__u8 attrtyp;
	__u8 msvspa;
	__u8 usvspa;
	__u8 rsvd3[13];
	struct nvme_perf_attr_id id_list[63];
	__u8 rsvd1024[3072];
};

/**
 * struct nvme_vs_perf_attr - Vendor specific performance attribute structure
 * @paid:	Performance attribute identifier
 * @rsvd16:	Reserved
 * @attrl:	Attribute Length
 * @vs:		Vendor specific
 */
struct nvme_vs_perf_attr {
	__u8 paid[16];
	__u8 rsvd16[14];
	__le16 attrl;
	__u8 vs[4064];
};

/**
 * struct nvme_perf_characteristics - Performance attribute structure
 * @std_perf:	Standard performance attribute
 * @id_list:	Performance attribute identifier list
 * @vs_perf:	Vendor specific performance attribute
 * @attr_buf:	Attribute buffer
 */
struct nvme_perf_characteristics {
	union {
		struct nvme_std_perf_attr std_perf[0];
		struct nvme_perf_attr_id_list id_list[0];
		struct nvme_vs_perf_attr vs_perf[0];
		__u8 attr_buf[4096];
	};
};

/**
 * struct nvme_metadata_element_desc - Metadata Element Descriptor
 * @type:	Element Type (ET)
 * @rev:	Element Revision (ER)
 * @len:	Element Length (ELEN)
 * @val:	Element Value (EVAL), UTF-8 string
 */
struct nvme_metadata_element_desc {
	__u8	type;
	__u8	rev;
	__le16	len;
	__u8	val[];
};

/**
 * struct nvme_host_metadata - Host Metadata Data Structure
 * @ndesc:	Number of metadata element descriptors
 * @rsvd1:	Reserved
 * @descs:	Metadata element descriptors
 * @descs_buf:	Metadata element descriptor buffer
 */
struct nvme_host_metadata {
	__u8	ndesc;
	__u8	rsvd1;
	union {
		struct nvme_metadata_element_desc descs[0];
		__u8 descs_buf[4094];
	};
};

/**
 * enum nvme_host_metadata_cdw11 - Host Metadata Features (7Dh/7Eh/7Fh) -
 *				    Command Dword 11
 * @NVME_HOST_METADATA_GDHM: Generate Default Host Metadata (Get Features
 *			     Command Dword 11 only)
 * @NVME_HOST_METADATA_EA_SHIFT: Shift amount to set the Element Action (EA)
 *				 field (Set Features Command Dword 11 only)
 * @NVME_HOST_METADATA_EA_MASK: Mask to set EA
 */
enum nvme_host_metadata_cdw11 {
	NVME_HOST_METADATA_GDHM	= 1 << 0,
	NVME_HOST_METADATA_EA_SHIFT	= 13,
	NVME_HOST_METADATA_EA_MASK	= 0x3,
};

#define NVME_HOST_METADATA_EA(cdw11)	NVME_GET(cdw11, HOST_METADATA_EA)

/**
 * enum nvme_host_metadata_ea - Host Metadata Features - Element Action (EA)
 * @NVME_HOST_METADATA_EA_ADD_REPLACE: Add or Replace Entry
 * @NVME_HOST_METADATA_EA_DELETE_MULTIPLE: Delete Entry Multiple
 * @NVME_HOST_METADATA_EA_ADD_MULTIPLE: Add Entry Multiple
 */
enum nvme_host_metadata_ea {
	NVME_HOST_METADATA_EA_ADD_REPLACE	= 0,
	NVME_HOST_METADATA_EA_DELETE_MULTIPLE	= 1,
	NVME_HOST_METADATA_EA_ADD_MULTIPLE	= 2,
};

/**
 * enum nvme_ctrl_metadata_type - Controller Metadata Element Types
 * @NVME_CTRL_METADATA_OS_CTRL_NAME:		Name of the controller in
 *						the operating system.
 * @NVME_CTRL_METADATA_OS_DRIVER_NAME:		Name of the driver in the
 *						operating system.
 * @NVME_CTRL_METADATA_OS_DRIVER_VER:		Version of the driver in
 *						the operating system.
 * @NVME_CTRL_METADATA_PRE_BOOT_CTRL_NAME:	Name of the controller in
 *						the pre-boot environment.
 * @NVME_CTRL_METADATA_PRE_BOOT_DRIVER_NAME:	Name of the driver in the
 *						pre-boot environment.
 * @NVME_CTRL_METADATA_PRE_BOOT_DRIVER_VER:	Version of the driver in the
 *						pre-boot environment.
 * @NVME_CTRL_METADATA_SYS_PROC_MODEL:		Model of the processor.
 * @NVME_CTRL_METADATA_CHIPSET_DRV_NAME:	Chipset driver name.
 * @NVME_CTRL_METADATA_CHIPSET_DRV_VERSION:	Chipset driver version.
 * @NVME_CTRL_METADATA_OS_NAME_AND_BUILD:	Operating system name and build.
 * @NVME_CTRL_METADATA_SYS_PROD_NAME:		System product name.
 * @NVME_CTRL_METADATA_FIRMWARE_VERSION:	Host firmware (e.g UEFI)
 *						version.
 * @NVME_CTRL_METADATA_OS_DRIVER_FILENAME:	Operating system driver
 *						filename.
 * @NVME_CTRL_METADATA_DISPLAY_DRV_NAME:	Display driver name.
 * @NVME_CTRL_METADATA_DISPLAY_DRV_VERSION:	Display driver version.
 * @NVME_CTRL_METADATA_HOST_DET_FAIL_REC:	Failure record.
 */
enum nvme_ctrl_metadata_type {
	NVME_CTRL_METADATA_OS_CTRL_NAME		= 0x01,
	NVME_CTRL_METADATA_OS_DRIVER_NAME	= 0x02,
	NVME_CTRL_METADATA_OS_DRIVER_VER	= 0x03,
	NVME_CTRL_METADATA_PRE_BOOT_CTRL_NAME	= 0x04,
	NVME_CTRL_METADATA_PRE_BOOT_DRIVER_NAME	= 0x05,
	NVME_CTRL_METADATA_PRE_BOOT_DRIVER_VER	= 0x06,
	NVME_CTRL_METADATA_SYS_PROC_MODEL	= 0x07,
	NVME_CTRL_METADATA_CHIPSET_DRV_NAME	= 0x08,
	NVME_CTRL_METADATA_CHIPSET_DRV_VERSION	= 0x09,
	NVME_CTRL_METADATA_OS_NAME_AND_BUILD	= 0x0a,
	NVME_CTRL_METADATA_SYS_PROD_NAME	= 0x0b,
	NVME_CTRL_METADATA_FIRMWARE_VERSION	= 0x0c,
	NVME_CTRL_METADATA_OS_DRIVER_FILENAME	= 0x0d,
	NVME_CTRL_METADATA_DISPLAY_DRV_NAME	= 0x0e,
	NVME_CTRL_METADATA_DISPLAY_DRV_VERSION	= 0x0f,
	NVME_CTRL_METADATA_HOST_DET_FAIL_REC	= 0x10,
};

/**
 * enum nvme_ns_metadata_type - Namespace Metadata Element Types
 * @NVME_NS_METADATA_OS_NS_NAME:	Name of the namespace in the
 *					operating system
 * @NVME_NS_METADATA_PRE_BOOT_NS_NAME:	Name of the namespace in the pre-boot
 *					environment.
 * @NVME_NS_METADATA_OS_NS_QUAL_1:	First qualifier of the Operating System
 *					Namespace Name.
 * @NVME_NS_METADATA_OS_NS_QUAL_2:	Second qualifier of the Operating System
 *					Namespace Name.
 */
enum nvme_ns_metadata_type {
	NVME_NS_METADATA_OS_NS_NAME		= 0x01,
	NVME_NS_METADATA_PRE_BOOT_NS_NAME	= 0x02,
	NVME_NS_METADATA_OS_NS_QUAL_1		= 0x03,
	NVME_NS_METADATA_OS_NS_QUAL_2		= 0x04,
};

/**
 * struct nvme_lba_range_type_entry - LBA Range Type - Data Structure Entry
 * @type:	Specifies the Type of the LBA range
 * @attributes: Specifies attributes of the LBA range
 * @rsvd2:	Reserved
 * @slba:	Starting LBA
 * @nlb:	Number of Logical Blocks
 * @guid:	Unique Identifier
 * @rsvd48:	Reserved
 */
struct nvme_lba_range_type_entry {
	__u8	type;
	__u8	attributes;
	__u8	rsvd2[14];
	__le64	slba;
	__le64	nlb;
	__u8	guid[16];
	__u8	rsvd48[16];
};

/**
 * enum nvme_lbart - LBA Range Type - Data Structure Entry
 * @NVME_LBART_TYPE_GP:		General Purpose
 * @NVME_LBART_TYPE_FS:		Filesystem
 * @NVME_LBART_TYPE_RAID:	RAID
 * @NVME_LBART_TYPE_CACHE:	Cache
 * @NVME_LBART_TYPE_SWAP:	Page / swap file
 * @NVME_LBART_ATTRB_LBARO_SHIFT: LBA range overwriteable shift
 * @NVME_LBART_ATTRB_HLBAR_SHIFT: Hide LBA range shift
 * @NVME_LBART_ATTRB_LBARO_MASK: LBA range overwriteable mask
 * @NVME_LBART_ATTRB_HLBAR_MASK: Hide LBA range mask
 * @NVME_LBART_ATTRIB_TEMP:	Temp
 * @NVME_LBART_ATTRIB_HIDE:	Hidden
 */
enum nvme_lbart {
	NVME_LBART_TYPE_GP		= 0,
	NVME_LBART_TYPE_FS		= 1,
	NVME_LBART_TYPE_RAID		= 2,
	NVME_LBART_TYPE_CACHE		= 3,
	NVME_LBART_TYPE_SWAP		= 4,
	NVME_LBART_ATTRB_LBARO_SHIFT	= 0,
	NVME_LBART_ATTRB_HLBAR_SHIFT	= 1,
	NVME_LBART_ATTRB_LBARO_MASK	= 0x1,
	NVME_LBART_ATTRB_HLBAR_MASK	= 0x1,
	NVME_LBART_ATTRIB_TEMP		= NVME_VAL(LBART_ATTRB_LBARO),
	NVME_LBART_ATTRIB_HIDE		= NVME_VAL(LBART_ATTRB_HLBAR),
};

#define NVME_LBART_ATTRB_LBARO(attrb)	NVME_GET(attrb, LBART_ATTRB_LBARO)
#define NVME_LBART_ATTRB_HLBAR(attrb)	NVME_GET(attrb, LBART_ATTRB_HLBAR)

/**
 * struct nvme_lba_range_type - LBA Range Type
 * @entry:	LBA range type entry. See @struct nvme_lba_range_type_entry
 */
struct nvme_lba_range_type {
	struct nvme_lba_range_type_entry entry[NVME_FEAT_LBA_RANGE_MAX];
};

/**
 * struct nvme_plm_config - Predictable Latency Mode - Deterministic Threshold
 *						       Configuration Data
 *						       Structure
 * @ee:		Enable Event
 * @rsvd2:	Reserved
 * @dtwinrt:	DTWIN Reads Threshold
 * @dtwinwt:	DTWIN Writes Threshold
 * @dtwintt:	DTWIN Time Threshold
 * @rsvd56:	Reserved
 */
struct nvme_plm_config {
	__le16	ee;
	__u8	rsvd2[30];
	__le64	dtwinrt;
	__le64	dtwinwt;
	__le64	dtwintt;
	__u8	rsvd56[456];
};

/**
 * struct nvme_feat_host_behavior - Host Behavior Support - Data Structure
 * @acre:	Advanced Command Retry Enable
 * @etdas:	Extended Telemetry Data Area 4 Supported
 * @lbafee:	LBA Format Extension Enable
 * @hdisns:	Host Dispersed Namespace Support
 * @cdfe:	Copy Descriptor Formats Enable
 * @rsvd6:	Reserved
 */
struct nvme_feat_host_behavior {
	__u8 acre;
	__u8 etdas;
	__u8 lbafee;
	__u8 hdisns;
	__le16 cdfe;
	__u8 rsvd6[506];
};

/**
 * enum nvme_host_behavior_support - Enable Advanced Command
 * @NVME_ENABLE_ACRE:	Enable Advanced Command Retry Enable
 */
enum nvme_host_behavior_support {
	NVME_ENABLE_ACRE	= 1 << 0,
};

/**
 * enum nvme_feat_host_behavior_cdfe - Copy Descriptor Formats Enable fields
 * @NVME_FEAT_HB_CDF2E_SHIFT:	Shift amount to get CDF2E
 * @NVME_FEAT_HB_CDF2E_MASK:	Mask to get CDF2E
 * @NVME_FEAT_HB_CDF3E_SHIFT:	Shift amount to get CDF3E
 * @NVME_FEAT_HB_CDF3E_MASK:	Mask to get CDF3E
 * @NVME_FEAT_HB_CDF4E_SHIFT:	Shift amount to get CDF4E
 * @NVME_FEAT_HB_CDF4E_MASK:	Mask to get CDF4E
 */
enum nvme_feat_host_behavior_cdfe {
	NVME_FEAT_HB_CDF2E_SHIFT	= 2,
	NVME_FEAT_HB_CDF2E_MASK		= 0x1,
	NVME_FEAT_HB_CDF3E_SHIFT	= 3,
	NVME_FEAT_HB_CDF3E_MASK		= 0x1,
	NVME_FEAT_HB_CDF4E_SHIFT	= 4,
	NVME_FEAT_HB_CDF4E_MASK		= 0x1,
};

#define NVME_FEAT_HB_CDF2E(v)	NVME_GET(v, FEAT_HB_CDF2E)
#define NVME_FEAT_HB_CDF3E(v)	NVME_GET(v, FEAT_HB_CDF3E)
#define NVME_FEAT_HB_CDF4E(v)	NVME_GET(v, FEAT_HB_CDF4E)

/**
 * struct nvme_host_mem_buf_attrs - Host Memory Buffer - Attributes Data
 *				    Structure
 * @hsize:	Host Memory Buffer Size
 * @hmdlal:	Host Memory Descriptor List Lower Address
 * @hmdlau:	Host Memory Descriptor List Upper Address
 * @hmdlec:	Host Memory Descriptor List Entry Count
 * @rsvd16:	Reserved
 */
struct nvme_host_mem_buf_attrs {
	__le32	hsize;
	__le32	hmdlal;
	__le32	hmdlau;
	__le32	hmdlec;
	__u8	rsvd16[4080];
};

/** enum nvme_features_id -		Features - Feature Identifiers
 * @NVME_FEAT_FID_ARBITRATION:		Arbitration
 * @NVME_FEAT_FID_POWER_MGMT:		Power Management
 * @NVME_FEAT_FID_LBA_RANGE:		LBA Range Type
 * @NVME_FEAT_FID_TEMP_THRESH:		Temperature Threshold
 * @NVME_FEAT_FID_ERR_RECOVERY:		Error Recovery
 * @NVME_FEAT_FID_VOLATILE_WC:		Volatile Write Cache
 * @NVME_FEAT_FID_NUM_QUEUES:		Number of Queues
 * @NVME_FEAT_FID_IRQ_COALESCE:		Interrupt Coalescing
 * @NVME_FEAT_FID_IRQ_CONFIG:		Interrupt Vector Configuration
 * @NVME_FEAT_FID_WRITE_ATOMIC:		Write Atomicity Normal
 * @NVME_FEAT_FID_ASYNC_EVENT:		Asynchronous Event Configuration
 * @NVME_FEAT_FID_AUTO_PST:		Autonomous Power State Transition
 * @NVME_FEAT_FID_HOST_MEM_BUF:		Host Memory Buffer
 * @NVME_FEAT_FID_TIMESTAMP:		Timestamp
 * @NVME_FEAT_FID_KATO:			Keep Alive Timer
 * @NVME_FEAT_FID_HCTM:			Host Controlled Thermal Management
 * @NVME_FEAT_FID_NOPSC:		Non-Operational Power State Config
 * @NVME_FEAT_FID_RRL:			Read Recovery Level Config
 * @NVME_FEAT_FID_PLM_CONFIG:		Predictable Latency Mode Config
 * @NVME_FEAT_FID_PLM_WINDOW:		Predictable Latency Mode Window
 * @NVME_FEAT_FID_LBA_STS_INTERVAL:	LBA Status Information Report Interval
 * @NVME_FEAT_FID_HOST_BEHAVIOR:	Host Behavior Support
 * @NVME_FEAT_FID_SANITIZE:		Sanitize Config
 * @NVME_FEAT_FID_ENDURANCE_EVT_CFG:	Endurance Group Event Configuration
 * @NVME_FEAT_FID_IOCS_PROFILE:		I/O Command Set Profile
 * @NVME_FEAT_FID_SPINUP_CONTROL:	Spinup Control
 * @NVME_FEAT_FID_POWER_LOSS_SIGNAL:	Power Loss Signaling Config
 * @NVME_FEAT_FID_PERF_CHARACTERISTICS:	Performance Characteristics
 * @NVME_FEAT_FID_FDP:			Flexible Data Placement
 * @NVME_FEAT_FID_FDP_EVENTS:		FDP Events
 * @NVME_FEAT_FID_NS_ADMIN_LABEL:	Namespace Admin Label
 * @NVME_FEAT_FID_KEY_VALUE:		Key Value Configuration
 * @NVME_FEAT_FID_CTRL_DATA_QUEUE:	Controller Data Queue
 * @NVME_FEAT_FID_CONF_DEV_PERSONALITY: Configurable Device Personality, see
 *					&enum nvme_cdp_cdw13_fields (Set/Get
 *					Features Command Dword 13), &enum
 *					nvme_cdp_cqe_dw0_fields (Get Features
 *					Completion Queue Entry Dword 0), and
 *					&enum nvme_personality_identifier
 * @NVME_FEAT_FID_POWER_LIMIT:		Power Limit
 * @NVME_FEAT_FID_POWER_THRESH:		Power Threshold
 * @NVME_FEAT_FID_POWER_MEASUREMENT:	Power Measurement
 * @NVME_FEAT_FID_VOLTAGE_THRESHOLD:	Voltage Threshold, see &enum
 *					nvme_voltage_sensor
 * @NVME_FEAT_FID_VOLTAGE_MEASUREMENT:	Voltage Measurement, see &enum
 *					nvme_voltage_measurement_act and
 *					&struct
 *					nvme_voltage_measurement_start_data
 * @NVME_FEAT_FID_RATE_LIMITING:	Rate Limiting
 * @NVME_FEAT_FID_EMB_MGMT_CTRL_ADDR:	Embedded Management Controller Address
 * @NVME_FEAT_FID_HOST_MGMT_AGENT_ADDR:	Host Management Agent Address
 * @NVME_FEAT_FID_ENH_CTRL_METADATA:	Enhanced Controller Metadata
 * @NVME_FEAT_FID_CTRL_METADATA:	Controller Metadata
 * @NVME_FEAT_FID_NS_METADATA:		Namespace Metadata
 * @NVME_FEAT_FID_SW_PROGRESS:		Software Progress Marker
 * @NVME_FEAT_FID_HOST_ID:		Host Identifier
 * @NVME_FEAT_FID_RESV_NF_MASK:		Reservation Notification Mask
 * @NVME_FEAT_FID_RESV_PERSIST:		Reservation Persistence
 * @NVME_FEAT_FID_WRITE_PROTECT:	Namespace Write Protection Config
 * @NVME_FEAT_FID_BP_WRITE_PROTECT:	Boot Partition Write Protection Config
 */
enum nvme_features_id {
	NVME_FEAT_FID_ARBITRATION				= 0x01,
	NVME_FEAT_FID_POWER_MGMT				= 0x02,
	NVME_FEAT_FID_LBA_RANGE					= 0x03,
	NVME_FEAT_FID_TEMP_THRESH				= 0x04,
	NVME_FEAT_FID_ERR_RECOVERY				= 0x05,
	NVME_FEAT_FID_VOLATILE_WC				= 0x06,
	NVME_FEAT_FID_NUM_QUEUES				= 0x07,
	NVME_FEAT_FID_IRQ_COALESCE				= 0x08,
	NVME_FEAT_FID_IRQ_CONFIG				= 0x09,
	NVME_FEAT_FID_WRITE_ATOMIC				= 0x0a,
	NVME_FEAT_FID_ASYNC_EVENT				= 0x0b,
	NVME_FEAT_FID_AUTO_PST					= 0x0c,
	NVME_FEAT_FID_HOST_MEM_BUF				= 0x0d,
	NVME_FEAT_FID_TIMESTAMP					= 0x0e,
	NVME_FEAT_FID_KATO					= 0x0f,
	NVME_FEAT_FID_HCTM					= 0x10,
	NVME_FEAT_FID_NOPSC					= 0x11,
	NVME_FEAT_FID_RRL					= 0x12,
	NVME_FEAT_FID_PLM_CONFIG				= 0x13,
	NVME_FEAT_FID_PLM_WINDOW				= 0x14,
	NVME_FEAT_FID_LBA_STS_INTERVAL				= 0x15,
	NVME_FEAT_FID_HOST_BEHAVIOR				= 0x16,
	NVME_FEAT_FID_SANITIZE					= 0x17,
	NVME_FEAT_FID_ENDURANCE_EVT_CFG				= 0x18,
	NVME_FEAT_FID_IOCS_PROFILE				= 0x19,
	NVME_FEAT_FID_SPINUP_CONTROL				= 0x1a,
	NVME_FEAT_FID_POWER_LOSS_SIGNAL				= 0x1b,
	NVME_FEAT_FID_PERF_CHARACTERISTICS			= 0x1c,
	NVME_FEAT_FID_FDP					= 0x1d,
	NVME_FEAT_FID_FDP_EVENTS				= 0x1e,
	NVME_FEAT_FID_NS_ADMIN_LABEL				= 0x1f,
	NVME_FEAT_FID_KEY_VALUE					= 0x20,
	NVME_FEAT_FID_CTRL_DATA_QUEUE				= 0x21,
	NVME_FEAT_FID_CONF_DEV_PERSONALITY			= 0x22,
	NVME_FEAT_FID_POWER_LIMIT				= 0x23,
	NVME_FEAT_FID_POWER_THRESH				= 0x24,
	NVME_FEAT_FID_POWER_MEASUREMENT				= 0x25,
	NVME_FEAT_FID_VOLTAGE_THRESHOLD				= 0x26,
	NVME_FEAT_FID_VOLTAGE_MEASUREMENT			= 0x27,
	NVME_FEAT_FID_RATE_LIMITING				= 0x28,
	NVME_FEAT_FID_EMB_MGMT_CTRL_ADDR			= 0x78,
	NVME_FEAT_FID_HOST_MGMT_AGENT_ADDR			= 0x79,
	NVME_FEAT_FID_ENH_CTRL_METADATA				= 0x7d,
	NVME_FEAT_FID_CTRL_METADATA				= 0x7e,
	NVME_FEAT_FID_NS_METADATA				= 0x7f,
	NVME_FEAT_FID_SW_PROGRESS				= 0x80,
	NVME_FEAT_FID_HOST_ID					= 0x81,
	NVME_FEAT_FID_RESV_NF_MASK				= 0x82,
	NVME_FEAT_FID_RESV_PERSIST				= 0x83,
	NVME_FEAT_FID_WRITE_PROTECT				= 0x84,
	NVME_FEAT_FID_BP_WRITE_PROTECT				= 0x85,
};

/**
 * enum nvme_feat - Features Access Shifts/Masks values
 * @NVME_FEAT_ARBITRATION_BURST_SHIFT:
 * @NVME_FEAT_ARBITRATION_BURST_MASK:
 * @NVME_FEAT_ARBITRATION_LPW_SHIFT:
 * @NVME_FEAT_ARBITRATION_LPW_MASK:
 * @NVME_FEAT_ARBITRATION_MPW_SHIFT:
 * @NVME_FEAT_ARBITRATION_MPW_MASK:
 * @NVME_FEAT_ARBITRATION_HPW_SHIFT:
 * @NVME_FEAT_ARBITRATION_HPW_MASK:
 * @NVME_FEAT_PWRMGMT_PS_SHIFT:
 * @NVME_FEAT_PWRMGMT_PS_MASK:
 * @NVME_FEAT_PWRMGMT_WH_SHIFT:
 * @NVME_FEAT_PWRMGMT_WH_MASK:
 * @NVME_FEAT_PWRMGMT_IIELL_SHIFT: Shift amount to set/get the Idle I/O Exit
 *				    Latency Limit (IIELL), in units of 100
 *				    microseconds
 * @NVME_FEAT_PWRMGMT_IIELL_MASK: Mask to set/get IIELL
 * @NVME_FEAT_LBAR_NR_SHIFT:
 * @NVME_FEAT_LBAR_NR_MASK:
 * @NVME_FEAT_TT_TMPTH_SHIFT:
 * @NVME_FEAT_TT_TMPTH_MASK:
 * @NVME_FEAT_TT_TMPSEL_SHIFT:
 * @NVME_FEAT_TT_TMPSEL_MASK:
 * @NVME_FEAT_TT_THSEL_SHIFT:
 * @NVME_FEAT_TT_THSEL_MASK:
 * @NVME_FEAT_TT_TMPTHH_SHIFT:
 * @NVME_FEAT_TT_TMPTHH_MASK:
 * @NVME_FEAT_ERROR_RECOVERY_TLER_SHIFT:
 * @NVME_FEAT_ERROR_RECOVERY_TLER_MASK:
 * @NVME_FEAT_ERROR_RECOVERY_DULBE_SHIFT:
 * @NVME_FEAT_ERROR_RECOVERY_DULBE_MASK:
 * @NVME_FEAT_VWC_WCE_SHIFT:
 * @NVME_FEAT_VWC_WCE_MASK:
 * @NVME_FEAT_NRQS_NSQR_SHIFT:
 * @NVME_FEAT_NRQS_NSQR_MASK:
 * @NVME_FEAT_NRQS_NCQR_SHIFT:
 * @NVME_FEAT_NRQS_NCQR_MASK:
 * @NVME_FEAT_IRQC_THR_SHIFT:
 * @NVME_FEAT_IRQC_THR_MASK:
 * @NVME_FEAT_IRQC_TIME_SHIFT:
 * @NVME_FEAT_IRQC_TIME_MASK:
 * @NVME_FEAT_ICFG_IV_SHIFT:
 * @NVME_FEAT_ICFG_IV_MASK:
 * @NVME_FEAT_ICFG_CD_SHIFT:
 * @NVME_FEAT_ICFG_CD_MASK:
 * @NVME_FEAT_WA_DN_SHIFT:
 * @NVME_FEAT_WA_DN_MASK:
 * @NVME_FEAT_AE_SMART_SHIFT:
 * @NVME_FEAT_AE_SMART_MASK:
 * @NVME_FEAT_AE_NAN_SHIFT:
 * @NVME_FEAT_AE_NAN_MASK:
 * @NVME_FEAT_AE_FW_SHIFT:
 * @NVME_FEAT_AE_FW_MASK:
 * @NVME_FEAT_AE_TELEM_SHIFT:
 * @NVME_FEAT_AE_TELEM_MASK:
 * @NVME_FEAT_AE_ANA_SHIFT:
 * @NVME_FEAT_AE_ANA_MASK:
 * @NVME_FEAT_AE_PLA_SHIFT:
 * @NVME_FEAT_AE_PLA_MASK:
 * @NVME_FEAT_AE_LBAS_SHIFT:
 * @NVME_FEAT_AE_LBAS_MASK:
 * @NVME_FEAT_AE_EGA_SHIFT:
 * @NVME_FEAT_AE_EGA_MASK:
 * @NVME_FEAT_AE_NNSSHDN_SHIFT:
 * @NVME_FEAT_AE_NNSSHDN_MASK:
 * @NVME_FEAT_AE_TTHRY_SHIFT:
 * @NVME_FEAT_AE_TTHRY_MASK:
 * @NVME_FEAT_AE_RASSN_SHIFT:
 * @NVME_FEAT_AE_RASSN_MASK:
 * @NVME_FEAT_AE_RGRP0_SHIFT:
 * @NVME_FEAT_AE_RGRP0_MASK:
 * @NVME_FEAT_AE_ANSAN_SHIFT:
 * @NVME_FEAT_AE_ANSAN_MASK:
 * @NVME_FEAT_AE_CCRCN_SHIFT:
 * @NVME_FEAT_AE_CCRCN_MASK:
 * @NVME_FEAT_AE_LHCN_SHIFT:
 * @NVME_FEAT_AE_LHCN_MASK:
 * @NVME_FEAT_AE_RLCCN_SHIFT:	Shift amount to get/set the Rate Limiting
 *				Configuration Change Notices (RLCCN)
 * @NVME_FEAT_AE_RLCCN_MASK:	Mask to get/set RLCCN
 * @NVME_FEAT_AE_ZDCN_SHIFT:
 * @NVME_FEAT_AE_ZDCN_MASK:
 * @NVME_FEAT_AE_PMDRLPCN_SHIFT:
 * @NVME_FEAT_AE_PMDRLPCN_MASK:
 * @NVME_FEAT_AE_ADLPCN_SHIFT:
 * @NVME_FEAT_AE_ADLPCN_MASK:
 * @NVME_FEAT_AE_HDLPCN_SHIFT:
 * @NVME_FEAT_AE_HDLPCN_MASK:
 * @NVME_FEAT_AE_DLPCN_SHIFT:
 * @NVME_FEAT_AE_DLPCN_MASK:
 * @NVME_FEAT_APST_APSTE_SHIFT:
 * @NVME_FEAT_APST_APSTE_MASK:
 * @NVME_FEAT_HMEM_EHM_SHIFT:
 * @NVME_FEAT_HMEM_EHM_MASK:
 * @NVME_FEAT_KATO_TIMEOUT_SHIFT:
 * @NVME_FEAT_KATO_TIMEOUT_MASK:
 * @NVME_FEAT_HCTM_TMT2_SHIFT:
 * @NVME_FEAT_HCTM_TMT2_MASK:
 * @NVME_FEAT_HCTM_TMT1_SHIFT:
 * @NVME_FEAT_HCTM_TMT1_MASK:
 * @NVME_FEAT_NOPS_NOPPME_SHIFT:
 * @NVME_FEAT_NOPS_NOPPME_MASK:
 * @NVME_FEAT_RRL_RRL_SHIFT:
 * @NVME_FEAT_RRL_RRL_MASK:
 * @NVME_FEAT_PLM_LPE_SHIFT:
 * @NVME_FEAT_PLM_LPE_MASK:
 * @NVME_FEAT_PLMW_WS_SHIFT:
 * @NVME_FEAT_PLMW_WS_MASK:
 * @NVME_FEAT_LBAS_LSIRI_SHIFT:
 * @NVME_FEAT_LBAS_LSIRI_MASK:
 * @NVME_FEAT_LBAS_LSIPI_SHIFT:
 * @NVME_FEAT_LBAS_LSIPI_MASK:
 * @NVME_FEAT_SC_NODRM_SHIFT:
 * @NVME_FEAT_SC_NODRM_MASK:
 * @NVME_FEAT_EG_ENDGID_SHIFT:
 * @NVME_FEAT_EG_ENDGID_MASK:
 * @NVME_FEAT_EG_EGCW_SHIFT:
 * @NVME_FEAT_EG_EGCW_MASK:
 * @NVME_FEAT_FDPE_PHNDL_SHIFT:
 * @NVME_FEAT_FDPE_PHNDL_MASK:
 * @NVME_FEAT_FDPE_NOET_SHIFT:
 * @NVME_FEAT_FDPE_NOET_MASK:
 * @NVME_FEAT_SPM_PBSLC_SHIFT:
 * @NVME_FEAT_SPM_PBSLC_MASK:
 * @NVME_FEAT_HOSTID_EXHID_SHIFT:
 * @NVME_FEAT_HOSTID_EXHID_MASK:
 * @NVME_FEAT_RM_REGPRE_SHIFT:
 * @NVME_FEAT_RM_REGPRE_MASK:
 * @NVME_FEAT_RM_RESREL_SHIFT:
 * @NVME_FEAT_RM_RESREL_MASK:
 * @NVME_FEAT_RM_RESPRE_SHIFT:
 * @NVME_FEAT_RM_RESPRE_MASK:
 * @NVME_FEAT_RP_PTPL_SHIFT:
 * @NVME_FEAT_RP_PTPL_MASK:
 * @NVME_FEAT_WP_WPS_SHIFT:
 * @NVME_FEAT_WP_WPS_MASK:
 * @NVME_FEAT_IOCSP_IOCSCI_SHIFT:
 * @NVME_FEAT_IOCSP_IOCSCI_MASK:
 * @NVME_FEAT_SPINUP_CONTROL_SHIFT:
 * @NVME_FEAT_SPINUP_CONTROL_MASK:
 * @NVME_FEAT_PLS_MODE_SHIFT:
 * @NVME_FEAT_PLS_MODE_MASK:
 * @NVME_FEAT_PERFC_ATTRI_SHIFT:
 * @NVME_FEAT_PERFC_ATTRI_MASK:
 * @NVME_FEAT_PERFC_RVSPA_SHIFT:
 * @NVME_FEAT_PERFC_RVSPA_MASK:
 * @NVME_FEAT_PERFC_ATTRTYP_SHIFT:
 * @NVME_FEAT_PERFC_ATTRTYP_MASK:
 * @NVME_FEAT_FDP_ENABLED_SHIFT:
 * @NVME_FEAT_FDP_ENABLED_MASK:
 * @NVME_FEAT_FDP_INDEX_SHIFT:
 * @NVME_FEAT_FDP_INDEX_MASK:
 * @NVME_FEAT_FDP_EVENTS_ENABLE_SHIFT:
 * @NVME_FEAT_FDP_EVENTS_ENABLE_MASK:
 * @NVME_FEAT_HOST_ID_EXHID_SHIFT:
 * @NVME_FEAT_HOST_ID_EXHID_MASK:
 * @NVME_FEAT_BPWPC_BP0WPS_SHIFT:
 * @NVME_FEAT_BPWPC_BP0WPS_MASK:
 * @NVME_FEAT_BPWPC_BP1WPS_SHIFT:
 * @NVME_FEAT_BPWPC_BP1WPS_MASK:
 * @NVME_FEAT_SANITIZE_NODRM_SHIFT:
 * @NVME_FEAT_SANITIZE_NODRM_MASK:
 * @NVME_FEAT_RESP_PTPL_SHIFT:
 * @NVME_FEAT_RESP_PTPL_MASK:
 * @NVME_FEAT_RRL_NVMSETID_SHIFT:
 * @NVME_FEAT_RRL_NVMSETID_MASK:
 * @NVME_FEAT_PLM_NVMSETID_SHIFT:
 * @NVME_FEAT_PLM_NVMSETID_MASK:
 * @NVME_FEAT_CDP_CHPS:		Change Personality Settings (Set Features
 *				Command Dword 13 only)
 * @NVME_FEAT_CDP_PERFS:	Personality Freeze State (Set Features
 *				Command Dword 13, and Get Features Completion
 *				Queue Entry Dword 0)
 * @NVME_FEAT_CDP_PERID_SHIFT:	Shift amount to set/get the Personality
 *				Identifier (Set Features Command Dword 13, and
 *				Get Features Completion Queue Entry Dword 0)
 * @NVME_FEAT_CDP_PERID_MASK:	Mask to set/get the Personality Identifier
 * @NVME_FEAT_CDP_PMDSS:	Personality Manufacturing Default Settings
 *				State (Get Features Completion Queue Entry
 *				Dword 0 only)
 * @NVME_FEAT_CDP_PPSC:		Pending Personality Settings Change (Get
 *				Features Completion Queue Entry Dword 0 only)
 * @NVME_FEAT_POWER_LIMIT_PLV_SHIFT:
 * @NVME_FEAT_POWER_LIMIT_PLV_MASK:
 * @NVME_FEAT_POWER_LIMIT_PLS_SHIFT:
 * @NVME_FEAT_POWER_LIMIT_PLS_MASK:
 * @NVME_FEAT_POWER_THRESH_PTV_SHIFT:
 * @NVME_FEAT_POWER_THRESH_PTV_MASK:
 * @NVME_FEAT_POWER_THRESH_PTS_SHIFT:
 * @NVME_FEAT_POWER_THRESH_PTS_MASK:
 * @NVME_FEAT_POWER_THRESH_PMTS_SHIFT:
 * @NVME_FEAT_POWER_THRESH_PMTS_MASK:
 * @NVME_FEAT_POWER_THRESH_EPT_SHIFT:
 * @NVME_FEAT_POWER_THRESH_EPT_MASK:
 * @NVME_FEAT_POWER_MEAS_ACT_SHIFT:
 * @NVME_FEAT_POWER_MEAS_ACT_MASK:
 * @NVME_FEAT_POWER_MEAS_PMTS_SHIFT:
 * @NVME_FEAT_POWER_MEAS_PMTS_MASK:
 * @NVME_FEAT_POWER_MEAS_SMT_SHIFT:
 * @NVME_FEAT_POWER_MEAS_SMT_MASK:
 * @NVME_FEAT_VOLTAGE_THRESHOLD_UVT_SHIFT:	Shift amount to set/get the
 *						Undervoltage Threshold (UVT)
 * @NVME_FEAT_VOLTAGE_THRESHOLD_UVT_MASK:	Mask to set/get UVT
 * @NVME_FEAT_VOLTAGE_THRESHOLD_OVT_SHIFT:	Shift amount to set/get the
 *						Overvoltage Threshold (OVT)
 * @NVME_FEAT_VOLTAGE_THRESHOLD_OVT_MASK:	Mask to set/get OVT
 * @NVME_FEAT_VOLTAGE_THRESHOLD_EVT:		Enable Voltage Threshold
 * @NVME_FEAT_VOLTAGE_THRESHOLD_VSENS_SHIFT:	Shift amount to set/get the
 *						Voltage Sensor Select (VSENS),
 *						see &enum nvme_voltage_sensor
 * @NVME_FEAT_VOLTAGE_THRESHOLD_VSENS_MASK:	Mask to set/get VSENS
 * @NVME_FEAT_VOLTAGE_MEASUREMENT_ACT_SHIFT:	Shift amount to set the
 *						Action (ACT), see &enum
 *						nvme_voltage_measurement_act
 * @NVME_FEAT_VOLTAGE_MEASUREMENT_ACT_MASK:	Mask to set ACT
 * @NVME_FEAT_RATE_LIMITING_TID_SHIFT:	Shift amount to set/get the Target
 *					Identifier (TID)
 * @NVME_FEAT_RATE_LIMITING_TID_MASK:	Mask to set/get TID
 * @NVME_FEAT_RATE_LIMITING_TGT_SHIFT:	Shift amount to set/get the Target
 *					(TGT), see
 *					&enum nvme_rate_limiting_target
 * @NVME_FEAT_RATE_LIMITING_TGT_MASK:	Mask to set/get TGT
 **/
enum nvme_feat {
	NVME_FEAT_ARBITRATION_BURST_SHIFT	= 0,
	NVME_FEAT_ARBITRATION_BURST_MASK	= 0x7,
	NVME_FEAT_ARBITRATION_LPW_SHIFT		= 8,
	NVME_FEAT_ARBITRATION_LPW_MASK		= 0xff,
	NVME_FEAT_ARBITRATION_MPW_SHIFT		= 16,
	NVME_FEAT_ARBITRATION_MPW_MASK		= 0xff,
	NVME_FEAT_ARBITRATION_HPW_SHIFT		= 24,
	NVME_FEAT_ARBITRATION_HPW_MASK		= 0xff,
	NVME_FEAT_PWRMGMT_PS_SHIFT		= 0,
	NVME_FEAT_PWRMGMT_PS_MASK		= 0x1f,
	NVME_FEAT_PWRMGMT_WH_SHIFT		= 5,
	NVME_FEAT_PWRMGMT_WH_MASK		= 0x7,
	NVME_FEAT_PWRMGMT_IIELL_SHIFT		= 16,
	NVME_FEAT_PWRMGMT_IIELL_MASK		= 0xffff,
	NVME_FEAT_LBAR_NR_SHIFT			= 0,
	NVME_FEAT_LBAR_NR_MASK			= 0x3f,
	NVME_FEAT_TT_TMPTH_SHIFT		= 0,
	NVME_FEAT_TT_TMPTH_MASK			= 0xffff,
	NVME_FEAT_TT_TMPSEL_SHIFT		= 16,
	NVME_FEAT_TT_TMPSEL_MASK		= 0xf,
	NVME_FEAT_TT_THSEL_SHIFT		= 20,
	NVME_FEAT_TT_THSEL_MASK			= 0x3,
	NVME_FEAT_TT_TMPTHH_SHIFT		= 22,
	NVME_FEAT_TT_TMPTHH_MASK		= 0x7,
	NVME_FEAT_ERROR_RECOVERY_TLER_SHIFT	= 0,
	NVME_FEAT_ERROR_RECOVERY_TLER_MASK	= 0xffff,
	NVME_FEAT_ERROR_RECOVERY_DULBE_SHIFT	= 16,
	NVME_FEAT_ERROR_RECOVERY_DULBE_MASK	= 0x1,
	NVME_FEAT_VWC_WCE_SHIFT		= 0,
	NVME_FEAT_VWC_WCE_MASK		= 0x1,
	NVME_FEAT_NRQS_NSQR_SHIFT	= 0,
	NVME_FEAT_NRQS_NSQR_MASK	= 0xffff,
	NVME_FEAT_NRQS_NCQR_SHIFT	= 16,
	NVME_FEAT_NRQS_NCQR_MASK	= 0xffff,
	NVME_FEAT_IRQC_THR_SHIFT	= 0,
	NVME_FEAT_IRQC_THR_MASK	= 0xff,
	NVME_FEAT_IRQC_TIME_SHIFT	= 8,
	NVME_FEAT_IRQC_TIME_MASK	= 0xff,
	NVME_FEAT_ICFG_IV_SHIFT		= 0,
	NVME_FEAT_ICFG_IV_MASK		= 0xffff,
	NVME_FEAT_ICFG_CD_SHIFT		= 16,
	NVME_FEAT_ICFG_CD_MASK		= 0x1,
	NVME_FEAT_WA_DN_SHIFT		= 0,
	NVME_FEAT_WA_DN_MASK		= 0x1,
	NVME_FEAT_AE_SMART_SHIFT	= 0,
	NVME_FEAT_AE_SMART_MASK		= 0xff,
	NVME_FEAT_AE_NAN_SHIFT		= 8,
	NVME_FEAT_AE_NAN_MASK		= 0x1,
	NVME_FEAT_AE_FW_SHIFT		= 9,
	NVME_FEAT_AE_FW_MASK		= 0x1,
	NVME_FEAT_AE_TELEM_SHIFT	= 10,
	NVME_FEAT_AE_TELEM_MASK		= 0x1,
	NVME_FEAT_AE_ANA_SHIFT		= 11,
	NVME_FEAT_AE_ANA_MASK		= 0x1,
	NVME_FEAT_AE_PLA_SHIFT		= 12,
	NVME_FEAT_AE_PLA_MASK		= 0x1,
	NVME_FEAT_AE_LBAS_SHIFT		= 13,
	NVME_FEAT_AE_LBAS_MASK		= 0x1,
	NVME_FEAT_AE_EGA_SHIFT		= 14,
	NVME_FEAT_AE_EGA_MASK		= 0x1,
	NVME_FEAT_AE_NNSSHDN_SHIFT	= 15,
	NVME_FEAT_AE_NNSSHDN_MASK	= 0x1,
	NVME_FEAT_AE_TTHRY_SHIFT	= 16,
	NVME_FEAT_AE_TTHRY_MASK		= 0x1,
	NVME_FEAT_AE_RASSN_SHIFT	= 17,
	NVME_FEAT_AE_RASSN_MASK		= 0x1,
	NVME_FEAT_AE_RGRP0_SHIFT	= 18,
	NVME_FEAT_AE_RGRP0_MASK		= 0x1,
	NVME_FEAT_AE_ANSAN_SHIFT	= 19,
	NVME_FEAT_AE_ANSAN_MASK		= 0x1,
	NVME_FEAT_AE_CCRCN_SHIFT	= 20,
	NVME_FEAT_AE_CCRCN_MASK		= 0x1,
	NVME_FEAT_AE_LHCN_SHIFT		= 21,
	NVME_FEAT_AE_LHCN_MASK		= 0x1,
	NVME_FEAT_AE_RLCCN_SHIFT	= 22,
	NVME_FEAT_AE_RLCCN_MASK		= 0x1,
	NVME_FEAT_AE_ZDCN_SHIFT		= 27,
	NVME_FEAT_AE_ZDCN_MASK		= 0x1,
	NVME_FEAT_AE_PMDRLPCN_SHIFT	= 28,
	NVME_FEAT_AE_PMDRLPCN_MASK	= 0x1,
	NVME_FEAT_AE_ADLPCN_SHIFT	= 29,
	NVME_FEAT_AE_ADLPCN_MASK	= 0x1,
	NVME_FEAT_AE_HDLPCN_SHIFT	= 30,
	NVME_FEAT_AE_HDLPCN_MASK	= 0x1,
	NVME_FEAT_AE_DLPCN_SHIFT	= 31,
	NVME_FEAT_AE_DLPCN_MASK		= 0x1,
	NVME_FEAT_APST_APSTE_SHIFT	= 0,
	NVME_FEAT_APST_APSTE_MASK	= 0x1,
	NVME_FEAT_HMEM_EHM_SHIFT	= 0,
	NVME_FEAT_HMEM_EHM_MASK		= 0x1,
	NVME_FEAT_KATO_TIMEOUT_SHIFT	= 0,
	NVME_FEAT_KATO_TIMEOUT_MASK	= 0xffffffff,
	NVME_FEAT_HCTM_TMT2_SHIFT	= 0,
	NVME_FEAT_HCTM_TMT2_MASK	= 0xffff,
	NVME_FEAT_HCTM_TMT1_SHIFT	= 16,
	NVME_FEAT_HCTM_TMT1_MASK	= 0xffff,
	NVME_FEAT_NOPS_NOPPME_SHIFT	= 0,
	NVME_FEAT_NOPS_NOPPME_MASK	= 0x1,
	NVME_FEAT_RRL_NVMSETID_SHIFT	= 0,
	NVME_FEAT_RRL_NVMSETID_MASK	= 0xffff,
	NVME_FEAT_RRL_RRL_SHIFT		= 0,
	NVME_FEAT_RRL_RRL_MASK		= 0xff,
	NVME_FEAT_PLM_NVMSETID_SHIFT	= 0,
	NVME_FEAT_PLM_NVMSETID_MASK	= 0xffff,
	NVME_FEAT_PLM_LPE_SHIFT		= 0,
	NVME_FEAT_PLM_LPE_MASK		= 0x1,
	NVME_FEAT_PLMW_WS_SHIFT		= 0,
	NVME_FEAT_PLMW_WS_MASK		= 0x7,
	NVME_FEAT_LBAS_LSIRI_SHIFT	= 0,
	NVME_FEAT_LBAS_LSIRI_MASK	= 0xffff,
	NVME_FEAT_LBAS_LSIPI_SHIFT	= 16,
	NVME_FEAT_LBAS_LSIPI_MASK	= 0xffff,
	NVME_FEAT_SC_NODRM_SHIFT	= 0,
	NVME_FEAT_SC_NODRM_MASK		= 0x1,
	NVME_FEAT_EG_ENDGID_SHIFT	= 0,
	NVME_FEAT_EG_ENDGID_MASK	= 0xffff,
	NVME_FEAT_EG_EGCW_SHIFT		= 16,
	NVME_FEAT_EG_EGCW_MASK		= 0xff,
	NVME_FEAT_FDPE_PHNDL_SHIFT	= 0,
	NVME_FEAT_FDPE_PHNDL_MASK	= 0xffff,
	NVME_FEAT_FDPE_NOET_SHIFT	= 16,
	NVME_FEAT_FDPE_NOET_MASK	= 0xff,
	NVME_FEAT_SPM_PBSLC_SHIFT	= 0,
	NVME_FEAT_SPM_PBSLC_MASK	= 0xff,
	NVME_FEAT_HOSTID_EXHID_SHIFT	= 0,
	NVME_FEAT_HOSTID_EXHID_MASK	= 0x1,
	NVME_FEAT_RM_REGPRE_SHIFT	= 1,
	NVME_FEAT_RM_REGPRE_MASK	= 0x1,
	NVME_FEAT_RM_RESREL_SHIFT	= 2,
	NVME_FEAT_RM_RESREL_MASK	= 0x1,
	NVME_FEAT_RM_RESPRE_SHIFT	= 0x3,
	NVME_FEAT_RM_RESPRE_MASK	= 0x1,
	NVME_FEAT_RP_PTPL_SHIFT		= 0,
	NVME_FEAT_RP_PTPL_MASK		= 0x1,
	NVME_FEAT_WP_WPS_SHIFT		= 0,
	NVME_FEAT_WP_WPS_MASK		= 0x7,
	NVME_FEAT_IOCSP_IOCSCI_SHIFT	= 0,
	NVME_FEAT_IOCSP_IOCSCI_MASK	= 0x1ff,
	NVME_FEAT_SPINUP_CONTROL_SHIFT	= 0,
	NVME_FEAT_SPINUP_CONTROL_MASK	= 0x1,
	NVME_FEAT_PLS_MODE_SHIFT	= 0,
	NVME_FEAT_PLS_MODE_MASK		= 0x3,
	NVME_FEAT_PERFC_ATTRI_SHIFT	= 0,
	NVME_FEAT_PERFC_ATTRI_MASK	= 0xff,
	NVME_FEAT_PERFC_RVSPA_SHIFT	= 8,
	NVME_FEAT_PERFC_RVSPA_MASK	= 0x1,
	NVME_FEAT_PERFC_ATTRTYP_SHIFT	= 0,
	NVME_FEAT_PERFC_ATTRTYP_MASK	= 0x3,
	NVME_FEAT_FDP_ENABLED_SHIFT	= 0,
	NVME_FEAT_FDP_ENABLED_MASK	= 0x1,
	NVME_FEAT_FDP_INDEX_SHIFT	= 8,
	NVME_FEAT_FDP_INDEX_MASK	= 0xff,
	NVME_FEAT_FDP_EVENTS_ENABLE_SHIFT = 0,
	NVME_FEAT_FDP_EVENTS_ENABLE_MASK  = 0x1,
	NVME_FEAT_HOST_ID_EXHID_SHIFT	= 0,
	NVME_FEAT_HOST_ID_EXHID_MASK	= 0x1,
	NVME_FEAT_BPWPC_BP0WPS_SHIFT	= 0,
	NVME_FEAT_BPWPC_BP0WPS_MASK	= 0x7,
	NVME_FEAT_BPWPC_BP1WPS_SHIFT	= 3,
	NVME_FEAT_BPWPC_BP1WPS_MASK	= 0x7,
	NVME_FEAT_SANITIZE_NODRM_SHIFT	= 0,
	NVME_FEAT_SANITIZE_NODRM_MASK	= 0x1,
	NVME_FEAT_RESP_PTPL_SHIFT	= 0,
	NVME_FEAT_RESP_PTPL_MASK	= 0x1,
	NVME_FEAT_CDP_CHPS		= 1 << 9,
	NVME_FEAT_CDP_PERFS		= 1 << 8,
	NVME_FEAT_CDP_PERID_SHIFT	= 0,
	NVME_FEAT_CDP_PERID_MASK	= 0xff,
	NVME_FEAT_CDP_PMDSS		= 1 << 10,
	NVME_FEAT_CDP_PPSC		= 1 << 9,
	NVME_FEAT_POWER_LIMIT_PLV_SHIFT	= 0,
	NVME_FEAT_POWER_LIMIT_PLV_MASK	= 0xffff,
	NVME_FEAT_POWER_LIMIT_PLS_SHIFT	= 16,
	NVME_FEAT_POWER_LIMIT_PLS_MASK	= 0x3,
	NVME_FEAT_POWER_THRESH_PTV_SHIFT = 0,
	NVME_FEAT_POWER_THRESH_PTV_MASK	= 0xffff,
	NVME_FEAT_POWER_THRESH_PTS_SHIFT = 16,
	NVME_FEAT_POWER_THRESH_PTS_MASK	= 0x3,
	NVME_FEAT_POWER_THRESH_PMTS_SHIFT = 20,
	NVME_FEAT_POWER_THRESH_PMTS_MASK = 0xf,
	NVME_FEAT_POWER_THRESH_EPT_SHIFT = 31,
	NVME_FEAT_POWER_THRESH_EPT_MASK	= 0x1,
	NVME_FEAT_POWER_MEAS_ACT_SHIFT	= 0,
	NVME_FEAT_POWER_MEAS_ACT_MASK	= 0xf,
	NVME_FEAT_POWER_MEAS_PMTS_SHIFT	= 4,
	NVME_FEAT_POWER_MEAS_PMTS_MASK	= 0xf,
	NVME_FEAT_POWER_MEAS_SMT_SHIFT	= 16,
	NVME_FEAT_POWER_MEAS_SMT_MASK	= 0xffff,
	NVME_FEAT_VOLTAGE_THRESHOLD_UVT_SHIFT	= 0,
	NVME_FEAT_VOLTAGE_THRESHOLD_UVT_MASK	= 0x3fff,
	NVME_FEAT_VOLTAGE_THRESHOLD_OVT_SHIFT	= 14,
	NVME_FEAT_VOLTAGE_THRESHOLD_OVT_MASK	= 0x3fff,
	NVME_FEAT_VOLTAGE_THRESHOLD_EVT		= 1 << 28,
	NVME_FEAT_VOLTAGE_THRESHOLD_VSENS_SHIFT	= 29,
	NVME_FEAT_VOLTAGE_THRESHOLD_VSENS_MASK	= 0x3,
	NVME_FEAT_VOLTAGE_MEASUREMENT_ACT_SHIFT	= 0,
	NVME_FEAT_VOLTAGE_MEASUREMENT_ACT_MASK	= 0xf,
	NVME_FEAT_RATE_LIMITING_TID_SHIFT	= 0,
	NVME_FEAT_RATE_LIMITING_TID_MASK	= 0xffff,
	NVME_FEAT_RATE_LIMITING_TGT_SHIFT	= 16,
	NVME_FEAT_RATE_LIMITING_TGT_MASK	= 0xff,
};

/**
 * enum nvme_get_features_sel - Get Features - Select
 * @NVME_GET_FEATURES_SEL_CURRENT:	Current value
 * @NVME_GET_FEATURES_SEL_DEFAULT:	Default value
 * @NVME_GET_FEATURES_SEL_SAVED:	Saved value
 * @NVME_GET_FEATURES_SEL_SUPPORTED:	Supported capabilities
 */
enum nvme_get_features_sel {
	NVME_GET_FEATURES_SEL_CURRENT				= 0,
	NVME_GET_FEATURES_SEL_DEFAULT				= 1,
	NVME_GET_FEATURES_SEL_SAVED				= 2,
	NVME_GET_FEATURES_SEL_SUPPORTED				= 3,
};

/**
 * enum nvme_get_features_supported_cqe_dw0 - Get Features Completion Queue
 *		Entry Dword 0 when the Select field is set to
 *		%NVME_GET_FEATURES_SEL_SUPPORTED
 * @NVME_GET_FEATURES_SUPPORTED_SVBL:  Saveable: the feature values are
 *				       saveable if set to '1'.
 * @NVME_GET_FEATURES_SUPPORTED_NSSPEC: NS Specific: the Feature Identifier
 *				       has a namespace scope if set to '1'.
 * @NVME_GET_FEATURES_SUPPORTED_CHANG: Changeable: the feature values are
 *				       changeable if set to '1'.
 */
enum nvme_get_features_supported_cqe_dw0 {
	NVME_GET_FEATURES_SUPPORTED_SVBL	= 1 << 0,
	NVME_GET_FEATURES_SUPPORTED_NSSPEC	= 1 << 1,
	NVME_GET_FEATURES_SUPPORTED_CHANG	= 1 << 2,
};

/**
 * enum nvme_ns_write_protect_cfg - Write Protection - Write Protection State
 * @NVME_NS_WP_CFG_NONE:		No Write Protect
 * @NVME_NS_WP_CFG_PROTECT:		Write Protect
 * @NVME_NS_WP_CFG_PROTECT_POWER_CYCLE:	Write Protect Until Power Cycle
 * @NVME_NS_WP_CFG_PROTECT_PERMANENT:	Permanent Write Protect
 */
enum nvme_ns_write_protect_cfg {
	NVME_NS_WP_CFG_NONE					= 0,
	NVME_NS_WP_CFG_PROTECT					= 1,
	NVME_NS_WP_CFG_PROTECT_POWER_CYCLE			= 2,
	NVME_NS_WP_CFG_PROTECT_PERMANENT			= 3,
};

/**
 * enum nvme_feat_tmpthresh_thsel - Temperature Threshold - Threshold Type
 *				    Select
 * @NVME_FEATURE_TEMPTHRESH_THSEL_OVER:	 Over temperature threshold select
 * @NVME_FEATURE_TEMPTHRESH_THSEL_UNDER: Under temperature threshold select
 */
enum nvme_feat_tmpthresh_thsel {
	NVME_FEATURE_TEMPTHRESH_THSEL_OVER			= 0,
	NVME_FEATURE_TEMPTHRESH_THSEL_UNDER			= 1,
};

/**
 * enum nvme_features_async_event_config_flags - Asynchronous Event
 *						 Configuration flags
 * @NVME_FEATURE_AENCFG_SMART_CRIT_SPARE:
 * @NVME_FEATURE_AENCFG_SMART_CRIT_TEMPERATURE:
 * @NVME_FEATURE_AENCFG_SMART_CRIT_DEGRADED:
 * @NVME_FEATURE_AENCFG_SMART_CRIT_READ_ONLY:
 * @NVME_FEATURE_AENCFG_SMART_CRIT_VOLATILE_BACKUP:
 * @NVME_FEATURE_AENCFG_SMART_CRIT_READ_ONLY_PMR:
 * @NVME_FEATURE_AENCFG_NOTICE_NAMESPACE_ATTRIBUTES:
 * @NVME_FEATURE_AENCFG_NOTICE_FIRMWARE_ACTIVATION:
 * @NVME_FEATURE_AENCFG_NOTICE_TELEMETRY_LOG:
 * @NVME_FEATURE_AENCFG_NOTICE_ANA_CHANGE:
 * @NVME_FEATURE_AENCFG_NOTICE_PL_EVENT:
 * @NVME_FEATURE_AENCFG_NOTICE_LBA_STATUS:
 * @NVME_FEATURE_AENCFG_NOTICE_EG_EVENT:
 * @NVME_FEATURE_AENCFG_NOTICE_DISCOVERY_CHANGE:
 */
enum nvme_features_async_event_config_flags {
	NVME_FEATURE_AENCFG_SMART_CRIT_SPARE			=
						NVME_SMART_CRIT_SPARE,
	NVME_FEATURE_AENCFG_SMART_CRIT_TEMPERATURE		=
						NVME_SMART_CRIT_TEMPERATURE,
	NVME_FEATURE_AENCFG_SMART_CRIT_DEGRADED			=
						NVME_SMART_CRIT_DEGRADED,
	NVME_FEATURE_AENCFG_SMART_CRIT_READ_ONLY		=
						NVME_SMART_CRIT_MEDIA,
	NVME_FEATURE_AENCFG_SMART_CRIT_VOLATILE_BACKUP		=
						NVME_SMART_CRIT_VOLATILE_MEMORY,
	NVME_FEATURE_AENCFG_SMART_CRIT_READ_ONLY_PMR		=
						NVME_SMART_CRIT_PMR_RO,
	NVME_FEATURE_AENCFG_NOTICE_NAMESPACE_ATTRIBUTES		= 1 << 8,
	NVME_FEATURE_AENCFG_NOTICE_FIRMWARE_ACTIVATION		= 1 << 9,
	NVME_FEATURE_AENCFG_NOTICE_TELEMETRY_LOG		= 1 << 10,
	NVME_FEATURE_AENCFG_NOTICE_ANA_CHANGE			= 1 << 11,
	NVME_FEATURE_AENCFG_NOTICE_PL_EVENT			= 1 << 12,
	NVME_FEATURE_AENCFG_NOTICE_LBA_STATUS			= 1 << 13,
	NVME_FEATURE_AENCFG_NOTICE_EG_EVENT			= 1 << 14,
	NVME_FEATURE_AENCFG_NOTICE_DISCOVERY_CHANGE		= 1 << 31,
};

/**
 * enum nvme_feat_plm_window_select - Predictable Latency Per NVM Set Log
 * @NVME_FEATURE_PLM_DTWIN:	Deterministic Window select
 * @NVME_FEATURE_PLM_NDWIN:	Non-Deterministic Window select
 */
enum nvme_feat_plm_window_select {
	NVME_FEATURE_PLM_DTWIN					= 1,
	NVME_FEATURE_PLM_NDWIN					= 2,
};

/**
 * enum nvme_feat_nswpcfg_state - Write Protection - Write Protection State
 * @NVME_FEAT_NS_NO_WRITE_PROTECT:		No Write Protect
 * @NVME_FEAT_NS_WRITE_PROTECT:			Write Protect
 * @NVME_FEAT_NS_WRITE_PROTECT_PWR_CYCLE:	Write Protect Until Power Cycle
 * @NVME_FEAT_NS_WRITE_PROTECT_PERMANENT:	Permanent Write Protect
 */
enum nvme_feat_nswpcfg_state {
	NVME_FEAT_NS_NO_WRITE_PROTECT		= 0,
	NVME_FEAT_NS_WRITE_PROTECT		= 1,
	NVME_FEAT_NS_WRITE_PROTECT_PWR_CYCLE	= 2,
	NVME_FEAT_NS_WRITE_PROTECT_PERMANENT	= 3,
};

/**
 * enum nvme_feat_perfc_attri - performance characteristics attribute index
 * @NVME_FEAT_PERFC_ATTRI_STD:		standard performance attribute
 * @NVME_FEAT_PERFC_ATTRI_ID_LIST:	performance attribute identifier list
 * @NVME_FEAT_PERFC_ATTRI_VS_MIN:	vendor specific performance attribute
 *					minimum index
 * @NVME_FEAT_PERFC_ATTRI_VS_MAX:	vendor specific performance attribute
 *					maximum index
 */
enum nvme_feat_perfc_attri {
	NVME_FEAT_PERFC_ATTRI_STD	= 0,
	NVME_FEAT_PERFC_ATTRI_ID_LIST	= 0xc0,
	NVME_FEAT_PERFC_ATTRI_VS_MIN	= 0xc1,
	NVME_FEAT_PERFC_ATTRI_VS_MAX	= 0xff,
};

/**
 * enum nvme_feat_perfc_r4karl - standard performance attribute random 4 kib
 *				 average latency
 * @NVME_FEAT_PERFC_R4KARL_NO_REPORT:	not reported
 * @NVME_FEAT_PERFC_R4KARL_GE_100_SEC:	greater than or equal to 100 secs
 * @NVME_FEAT_PERFC_R4KARL_GE_50_SEC:	greater than or equal to 50 secs and
 *					less than 100 secs
 * @NVME_FEAT_PERFC_R4KARL_GE_10_SEC:	greater than or equal to 10 secs and
 *					less than 50 secs
 * @NVME_FEAT_PERFC_R4KARL_GE_5_SEC:	greater than or equal to 5 secs and less
 *					than 10 secs
 * @NVME_FEAT_PERFC_R4KARL_GE_1_SEC:	greater than or equal to 1 sec and less
 *					than 5 secs
 * @NVME_FEAT_PERFC_R4KARL_GE_500_MS:	greater than or equal to 500 msecs and
 *					less than 1 sec
 * @NVME_FEAT_PERFC_R4KARL_GE_100_MS:	greater than or equal to 100 msecs and
 *					less than 500 msecs
 * @NVME_FEAT_PERFC_R4KARL_GE_50_MS:	greater than or equal to 50 msecs and
 *					less than 100 msecs
 * @NVME_FEAT_PERFC_R4KARL_GE_10_MS:	greater than or equal to 10 msecs and
 *					less than 50 msecs
 * @NVME_FEAT_PERFC_R4KARL_GE_5_MS:	greater than or equal to 5 msecs and
 *					less than 10 msecs
 * @NVME_FEAT_PERFC_R4KARL_GE_1_MS:	greater than or equal to 1 msec and less
 *					than 5 msecs
 * @NVME_FEAT_PERFC_R4KARL_GE_500_US:	greater than or equal to 500 usecs and
 *					less than 1 msec
 * @NVME_FEAT_PERFC_R4KARL_GE_100_US:	greater than or equal to 100 usecs and
 *					less than 500 usecs
 * @NVME_FEAT_PERFC_R4KARL_GE_50_US:	greater than or equal to 50 usecs and
 *					less than 100 usecs
 * @NVME_FEAT_PERFC_R4KARL_GE_10_US:	greater than or equal to 10 usecs and
 *					less than 50 usecs
 * @NVME_FEAT_PERFC_R4KARL_GE_5_US:	greater than or equal to 5 usecs and
 *					less than 10 usecs
 * @NVME_FEAT_PERFC_R4KARL_GE_1_US:	greater than or equal to 1 usec and less
 *					than 5 usecs
 * @NVME_FEAT_PERFC_R4KARL_GE_500_NS:	greater than or equal to 500 nsecs and
 *					less than 1 usec
 * @NVME_FEAT_PERFC_R4KARL_GE_100_NS:	greater than or equal to 100 nsecs and
 *					less than 500 nsecs
 * @NVME_FEAT_PERFC_R4KARL_GE_50_NS:	greater than or equal to 50 nsecs and
 *					less than 100 nsecs
 * @NVME_FEAT_PERFC_R4KARL_GE_10_NS:	greater than or equal to 10 nsecs and
 *					less than 50 nsecs
 * @NVME_FEAT_PERFC_R4KARL_GE_5_NS:	greater than or equal to 5 nsecs and
 *					less than 10 nsecs
 * @NVME_FEAT_PERFC_R4KARL_GE_1_NS:	greater than or equal to 1 nsec and
 *					less than 5 nsecs
 */
enum nvme_feat_perfc_r4karl {
	NVME_FEAT_PERFC_R4KARL_NO_REPORT	= 0x0,
	NVME_FEAT_PERFC_R4KARL_GE_100_SEC	= 0x1,
	NVME_FEAT_PERFC_R4KARL_GE_50_SEC	= 0x2,
	NVME_FEAT_PERFC_R4KARL_GE_10_SEC	= 0x3,
	NVME_FEAT_PERFC_R4KARL_GE_5_SEC		= 0x4,
	NVME_FEAT_PERFC_R4KARL_GE_1_SEC		= 0x5,
	NVME_FEAT_PERFC_R4KARL_GE_500_MS	= 0x6,
	NVME_FEAT_PERFC_R4KARL_GE_100_MS	= 0x7,
	NVME_FEAT_PERFC_R4KARL_GE_50_MS		= 0x8,
	NVME_FEAT_PERFC_R4KARL_GE_10_MS		= 0x9,
	NVME_FEAT_PERFC_R4KARL_GE_5_MS		= 0xa,
	NVME_FEAT_PERFC_R4KARL_GE_1_MS		= 0xb,
	NVME_FEAT_PERFC_R4KARL_GE_500_US	= 0xc,
	NVME_FEAT_PERFC_R4KARL_GE_100_US	= 0xd,
	NVME_FEAT_PERFC_R4KARL_GE_50_US		= 0xe,
	NVME_FEAT_PERFC_R4KARL_GE_10_US		= 0xf,
	NVME_FEAT_PERFC_R4KARL_GE_5_US		= 0x10,
	NVME_FEAT_PERFC_R4KARL_GE_1_US		= 0x11,
	NVME_FEAT_PERFC_R4KARL_GE_500_NS	= 0x12,
	NVME_FEAT_PERFC_R4KARL_GE_100_NS	= 0x13,
	NVME_FEAT_PERFC_R4KARL_GE_50_NS		= 0x14,
	NVME_FEAT_PERFC_R4KARL_GE_10_NS		= 0x15,
	NVME_FEAT_PERFC_R4KARL_GE_5_NS		= 0x16,
	NVME_FEAT_PERFC_R4KARL_GE_1_NS		= 0x17,
};

/**
 * enum nvme_feat_bpwp_state - Boot Partition Write Protection State
 * @NVME_FEAT_BPWPS_CHANGE_NOT_REQUESTED:	Change in state not requested
 * @NVME_FEAT_BPWPS_WRITE_UNLOCKED:		Write Unlocked
 * @NVME_FEAT_BPWPS_WRITE_LOCKED:		Write Locked
 * @NVME_FEAT_BPWPS_WRITE_LOCKED_PWR_CYCLE:	Write Locked Until Power Cycle
 * @NVME_FEAT_BPWPS_WRITE_PROTECTION_RPMB:	Write Protection controlled by
 *						RPMB
 */
enum nvme_feat_bpwp_state {
	NVME_FEAT_BPWPS_CHANGE_NOT_REQUESTED	= 0,
	NVME_FEAT_BPWPS_WRITE_UNLOCKED		= 1,
	NVME_FEAT_BPWPS_WRITE_LOCKED		= 2,
	NVME_FEAT_BPWPS_WRITE_LOCKED_PWR_CYCLE	= 3,
	NVME_FEAT_BPWPS_WRITE_PROTECTION_RPMB	= 4,
};

#define NVME_FEAT_ARB_BURST(v)		NVME_GET(v, FEAT_ARBITRATION_BURST)
#define NVME_FEAT_ARB_LPW(v)		NVME_GET(v, FEAT_ARBITRATION_LPW)
#define NVME_FEAT_ARB_MPW(v)		NVME_GET(v, FEAT_ARBITRATION_MPW)
#define NVME_FEAT_ARB_HPW(v)		NVME_GET(v, FEAT_ARBITRATION_HPW)

static inline void nvme_feature_decode_arbitration(__u32 value, __u8 *ab,
						   __u8 *lpw, __u8 *mpw,
						   __u8 *hpw)
{
	*ab  = NVME_FEAT_ARB_BURST(value);
	*lpw = NVME_FEAT_ARB_LPW(value);
	*mpw = NVME_FEAT_ARB_MPW(value);
	*hpw = NVME_FEAT_ARB_HPW(value);
};

#define NVME_FEAT_PM_PS(v)		NVME_GET(v, FEAT_PWRMGMT_PS)
#define NVME_FEAT_PM_WH(v)		NVME_GET(v, FEAT_PWRMGMT_WH)
#define NVME_FEAT_PM_IIELL(v)		NVME_GET(v, FEAT_PWRMGMT_IIELL)

#define NVME_FEAT_CDP_PERID(v)		NVME_GET(v, FEAT_CDP_PERID)

#define NVME_FEAT_POWER_LIMIT_PLV(v)	NVME_GET(v, FEAT_POWER_LIMIT_PLV)
#define NVME_FEAT_POWER_LIMIT_PLS(v)	NVME_GET(v, FEAT_POWER_LIMIT_PLS)

#define NVME_FEAT_POWER_THRESH_PTV(v)	NVME_GET(v, FEAT_POWER_THRESH_PTV)
#define NVME_FEAT_POWER_THRESH_PTS(v)	NVME_GET(v, FEAT_POWER_THRESH_PTS)
#define NVME_FEAT_POWER_THRESH_PMTS(v)	NVME_GET(v, FEAT_POWER_THRESH_PMTS)
#define NVME_FEAT_POWER_THRESH_EPT(v)	NVME_GET(v, FEAT_POWER_THRESH_EPT)

#define NVME_FEAT_POWER_MEAS_ACT(v)	NVME_GET(v, FEAT_POWER_MEAS_ACT)
#define NVME_FEAT_POWER_MEAS_PMTS(v)	NVME_GET(v, FEAT_POWER_MEAS_PMTS)
#define NVME_FEAT_POWER_MEAS_SMT(v)	NVME_GET(v, FEAT_POWER_MEAS_SMT)

#define NVME_FEAT_VOLTAGE_THRESHOLD_UVT(v) \
	NVME_GET(v, FEAT_VOLTAGE_THRESHOLD_UVT)
#define NVME_FEAT_VOLTAGE_THRESHOLD_OVT(v) \
	NVME_GET(v, FEAT_VOLTAGE_THRESHOLD_OVT)
#define NVME_FEAT_VOLTAGE_THRESHOLD_VSENS(v) \
	NVME_GET(v, FEAT_VOLTAGE_THRESHOLD_VSENS)

#define NVME_FEAT_VOLTAGE_MEASUREMENT_ACT(v) \
	NVME_GET(v, FEAT_VOLTAGE_MEASUREMENT_ACT)

#define NVME_FEAT_RATE_LIMITING_TID(v)	NVME_GET(v, FEAT_RATE_LIMITING_TID)
#define NVME_FEAT_RATE_LIMITING_TGT(v)	NVME_GET(v, FEAT_RATE_LIMITING_TGT)

/**
 * enum nvme_rate_limiting_target - Rate Limiting Feature Command Dword 11
 *				     Target (TGT)
 * @NVME_RATE_LIMITING_TARGET_CONTROLLER:	Target Identifier field
 *						specifies
 *						the controller identifier
 * @NVME_RATE_LIMITING_TARGET_VENDOR_MIN:	Start of vendor specific range
 * @NVME_RATE_LIMITING_TARGET_VENDOR_MAX:	End of vendor specific range
 */
enum nvme_rate_limiting_target {
	NVME_RATE_LIMITING_TARGET_CONTROLLER	= 0x00,
	NVME_RATE_LIMITING_TARGET_VENDOR_MIN	= 0xc0,
	NVME_RATE_LIMITING_TARGET_VENDOR_MAX	= 0xff,
};

/**
 * enum nvme_voltage_measurement_act - Voltage Measurement Feature -
 *					Command Dword 11 Action (ACT)
 * @NVME_VOLTAGE_MEASUREMENT_ACT_STOP:  Stop Voltage Measurements
 * @NVME_VOLTAGE_MEASUREMENT_ACT_START: Start Voltage Measurements
 * @NVME_VOLTAGE_MEASUREMENT_ACT_CLEAR: Clear Overvoltage Valid and
 *					 Undervoltage Valid
 */
enum nvme_voltage_measurement_act {
	NVME_VOLTAGE_MEASUREMENT_ACT_STOP	= 0x0,
	NVME_VOLTAGE_MEASUREMENT_ACT_START	= 0x1,
	NVME_VOLTAGE_MEASUREMENT_ACT_CLEAR	= 0x2,
};

static inline void
nvme_feature_decode_power_mgmt(__u32 value, __u8 *ps, __u8 *wh, __u16 *iiell)
{
	*ps = NVME_FEAT_PM_PS(value);
	*wh = NVME_FEAT_PM_WH(value);
	*iiell = NVME_FEAT_PM_IIELL(value);
}

#define NVME_FEAT_LBAR_NR(v)		NVME_GET(v, FEAT_LBAR_NR)

static inline void
nvme_feature_decode_lba_range(__u32 value, __u8 *num)
{
	*num = NVME_FEAT_LBAR_NR(value);
}

#define NVME_FEAT_TT_TMPTH(v)		NVME_GET(v, FEAT_TT_TMPTH)
#define NVME_FEAT_TT_TMPSEL(v)		NVME_GET(v, FEAT_TT_TMPSEL)
#define NVME_FEAT_TT_THSEL(v)		NVME_GET(v, FEAT_TT_THSEL)
#define NVME_FEAT_TT_TMPTHH(v)		NVME_GET(v, FEAT_TT_TMPTHH)

static inline void
nvme_feature_decode_temp_threshold(__u32 value, __u16 *tmpth,
		__u8 *tmpsel, __u8 *thsel, __u8 *tmpthh)
{
	*tmpth	= NVME_FEAT_TT_TMPTH(value);
	*tmpsel	= NVME_FEAT_TT_TMPSEL(value);
	*thsel	= NVME_FEAT_TT_THSEL(value);
	*tmpthh	= NVME_FEAT_TT_TMPTHH(value);
}

#define NVME_FEAT_ER_TLER(v)		NVME_GET(v, FEAT_ERROR_RECOVERY_TLER)
#define NVME_FEAT_ER_DULBE(v)		NVME_GET(v, FEAT_ERROR_RECOVERY_DULBE)

static inline void
nvme_feature_decode_error_recovery(__u32 value, __u16 *tler, bool *dulbe)
{
	*tler	= NVME_FEAT_ER_TLER(value);
	*dulbe	= NVME_FEAT_ER_DULBE(value);
}

#define NVME_FEAT_VWC_WCE(v)		NVME_GET(v, FEAT_VWC_WCE)

static inline void
nvme_feature_decode_volatile_write_cache(__u32 value, bool *wce)
{
	*wce	= NVME_FEAT_VWC_WCE(value);
}

#define NVME_FEAT_NRQS_NSQR(v)		NVME_GET(v, FEAT_NRQS_NSQR)
#define NVME_FEAT_NRQS_NCQR(v)		NVME_GET(v, FEAT_NRQS_NCQR)

static inline void
nvme_feature_decode_number_of_queues(__u32 value, __u16 *nsqr, __u16 *ncqr)
{
	*nsqr	= NVME_FEAT_NRQS_NSQR(value);
	*ncqr	= NVME_FEAT_NRQS_NCQR(value);
}

#define NVME_FEAT_IRQC_THR(v)		NVME_GET(v, FEAT_IRQC_THR)
#define NVME_FEAT_IRQC_TIME(v)		NVME_GET(v, FEAT_IRQC_TIME)

static inline void
nvme_feature_decode_interrupt_coalescing(__u32 value, __u8 *thr, __u8 *time)
{
	*thr	= NVME_FEAT_IRQC_THR(value);
	*time	= NVME_FEAT_IRQC_TIME(value);
}

#define NVME_FEAT_ICFG_IV(v)		NVME_GET(v, FEAT_ICFG_IV)
#define NVME_FEAT_ICFG_CD(v)		NVME_GET(v, FEAT_ICFG_CD)

static inline void
nvme_feature_decode_interrupt_config(__u32 value, __u16 *iv, bool *cd)
{
	*iv	= NVME_FEAT_ICFG_IV(value);
	*cd	= NVME_FEAT_ICFG_CD(value);
}

#define NVME_FEAT_WA_DN(v)		NVME_GET(v, FEAT_WA_DN)

static inline void
nvme_feature_decode_write_atomicity(__u32 value, bool *dn)
{
	*dn	= NVME_FEAT_WA_DN(value);
}

#define NVME_FEAT_AE_SMART(v)		NVME_GET(v, FEAT_AE_SMART)
#define NVME_FEAT_AE_NAN(v)		NVME_GET(v, FEAT_AE_NAN)
#define NVME_FEAT_AE_FW(v)		NVME_GET(v, FEAT_AE_FW)
#define NVME_FEAT_AE_TELEM(v)		NVME_GET(v, FEAT_AE_TELEM)
#define NVME_FEAT_AE_ANA(v)		NVME_GET(v, FEAT_AE_ANA)
#define NVME_FEAT_AE_PLA(v)		NVME_GET(v, FEAT_AE_PLA)
#define NVME_FEAT_AE_LBAS(v)		NVME_GET(v, FEAT_AE_LBAS)
#define NVME_FEAT_AE_EGA(v)		NVME_GET(v, FEAT_AE_EGA)
#define NVME_FEAT_AE_NNSSHDN(v)		NVME_GET(v, FEAT_AE_NNSSHDN)
#define NVME_FEAT_AE_TTHRY(v)		NVME_GET(v, FEAT_AE_TTHRY)
#define NVME_FEAT_AE_RASSN(v)		NVME_GET(v, FEAT_AE_RASSN)
#define NVME_FEAT_AE_RGRP0(v)		NVME_GET(v, FEAT_AE_RGRP0)
#define NVME_FEAT_AE_ANSAN(v)		NVME_GET(v, FEAT_AE_ANSAN)
#define NVME_FEAT_AE_CCRCN(v)		NVME_GET(v, FEAT_AE_CCRCN)
#define NVME_FEAT_AE_LHCN(v)		NVME_GET(v, FEAT_AE_LHCN)
#define NVME_FEAT_AE_RLCCN(v)		NVME_GET(v, FEAT_AE_RLCCN)
#define NVME_FEAT_AE_ZDCN(v)		NVME_GET(v, FEAT_AE_ZDCN)
#define NVME_FEAT_AE_PMDRLPCN(v)	NVME_GET(v, FEAT_AE_PMDRLPCN)
#define NVME_FEAT_AE_ADLPCN(v)		NVME_GET(v, FEAT_AE_ADLPCN)
#define NVME_FEAT_AE_HDLPCN(v)		NVME_GET(v, FEAT_AE_HDLPCN)
#define NVME_FEAT_AE_DLPCN(v)		NVME_GET(v, FEAT_AE_DLPCN)
#define NVME_FEAT_AE_RLCCN(v)		NVME_GET(v, FEAT_AE_RLCCN)

static inline void
nvme_feature_decode_async_event_config(__u32 value, __u8 *smart, bool *nan,
		bool *fw, bool *telem, bool *ana, bool *pla,
		bool *lbas, bool *ega)
{
	*smart	= NVME_FEAT_AE_SMART(value);
	*nan	= NVME_FEAT_AE_NAN(value);
	*fw	= NVME_FEAT_AE_FW(value);
	*telem	= NVME_FEAT_AE_TELEM(value);
	*ana	= NVME_FEAT_AE_ANA(value);
	*pla	= NVME_FEAT_AE_PLA(value);
	*lbas	= NVME_FEAT_AE_LBAS(value);
	*ega	= NVME_FEAT_AE_EGA(value);
}

#define NVME_FEAT_APST_APSTE(v)		NVME_GET(v, FEAT_APST_APSTE)

static inline void
nvme_feature_decode_auto_power_state(__u32 value, bool *apste)
{
	*apste	= NVME_FEAT_APST_APSTE(value);
}

#define NVME_FEAT_HMEM_EHM(v)		NVME_GET(v, FEAT_HMEM_EHM)

static inline void
nvme_feature_decode_host_memory_buffer(__u32 value, bool *ehm)
{
	*ehm	= NVME_FEAT_HMEM_EHM(value);
}

#define NVME_FEAT_HCTM_TMT2(v)		NVME_GET(v, FEAT_HCTM_TMT2)
#define NVME_FEAT_HCTM_TMT1(v)		NVME_GET(v, FEAT_HCTM_TMT1)

static inline void
nvme_feature_decode_host_thermal_mgmt(__u32 value, __u16 *tmt2, __u16 *tmt1)
{
	*tmt2	= NVME_FEAT_HCTM_TMT2(value);
	*tmt1	= NVME_FEAT_HCTM_TMT1(value);
}

#define NVME_FEAT_NOPS_NOPPME(v)	NVME_GET(v, FEAT_NOPS_NOPPME)

static inline void
nvme_feature_decode_non_op_power_config(__u32 value, bool *noppme)
{
	*noppme	= NVME_FEAT_NOPS_NOPPME(value);
}

#define NVME_FEAT_RRL_RRL(v)		NVME_GET(v, FEAT_RRL_RRL)

static inline void
nvme_feature_decode_read_recovery_level_config(__u32 value, __u8 *rrl)
{
	*rrl	= NVME_FEAT_RRL_RRL(value);
}

#define NVME_FEAT_PLM_LPE(v)		NVME_GET(v, FEAT_PLM_LPE)

static inline void
nvme_feature_decode_predictable_latency_mode_config(__u32 value, bool *lpe)
{
	*lpe	= NVME_FEAT_PLM_LPE(value);
}

#define NVME_FEAT_PLMW_WS(v)		NVME_GET(v, FEAT_PLMW_WS)

static inline void
nvme_feature_decode_predictable_latency_mode_window(__u32 value, __u8 *ws)
{
	*ws	= NVME_FEAT_PLMW_WS(value);
}

#define NVME_FEAT_LBAS_LSIRI(v)		NVME_GET(v, FEAT_LBAS_LSIRI)
#define NVME_FEAT_LBAS_LSIPI(v)		NVME_GET(v, FEAT_LBAS_LSIPI)

static inline void
nvme_feature_decode_lba_status_attributes(__u32 value, __u16 *lsiri,
		__u16 *lsipi)
{
	*lsiri	= NVME_FEAT_LBAS_LSIRI(value);
	*lsipi	= NVME_FEAT_LBAS_LSIPI(value);
}

#define NVME_FEAT_SC_NODRM(v)		NVME_GET(v, FEAT_SC_NODRM)

static inline void
nvme_feature_decode_sanitize_config(__u32 value, bool *nodrm)
{
	*nodrm	= NVME_FEAT_SC_NODRM(value);
}

#define NVME_FEAT_EG_ENDGID(v)		NVME_GET(v, FEAT_EG_ENDGID)
#define NVME_FEAT_EG_EGCW(v)		NVME_GET(v, FEAT_EG_EGCW)

static inline void
nvme_feature_decode_endurance_group_event_config(__u32 value,
		__u16 *endgid, __u8 *endgcw)
{
	*endgid	= NVME_FEAT_EG_ENDGID(value);
	*endgcw	= NVME_FEAT_EG_EGCW(value);
}

#define NVME_FEAT_PERFC_ATTRI(v) NVME_GET(v, FEAT_PERFC_ATTRI)
#define NVME_FEAT_PERFC_RVSPA(v) NVME_GET(v, FEAT_PERFC_RVSPA)

static inline void
nvme_feature_decode_perf_characteristics(__u32 value, __u8 *attri, bool *rvspa)
{
	*attri = NVME_FEAT_PERFC_ATTRI(value);
	*rvspa = NVME_FEAT_PERFC_RVSPA(value);
}

#define NVME_FEAT_FDPE(v) NVME_GET(v, FEAT_FDP_ENABLED)
#define NVME_FEAT_FDPCIDX(v) NVME_GET(v, FEAT_FDP_INDEX)

#define NVME_FEAT_HOST_ID_EXHID(v) NVME_GET(v, FEAT_HOST_ID_EXHID)

static inline void
nvme_feature_decode_host_id(__u32 value, bool *exhid)
{
	*exhid = NVME_FEAT_HOST_ID_EXHID(value);
}

#define NVME_FEAT_SPM_PBSLC(v)		NVME_GET(v, FEAT_SPM_PBSLC)

static inline void
nvme_feature_decode_software_progress_marker(__u32 value, __u8 *pbslc)
{
	*pbslc	= NVME_FEAT_SPM_PBSLC(value);
}

#define NVME_FEAT_HOSTID_EXHID(v)	NVME_GET(v, FEAT_HOSTID_EXHID)

static inline void
nvme_feature_decode_host_identifier(__u32 value, bool *exhid)
{
	*exhid = NVME_FEAT_HOSTID_EXHID(value);
}

#define NVME_FEAT_RM_REGPRE(v)		NVME_GET(v, FEAT_RM_REGPRE)
#define NVME_FEAT_RM_RESREL(v)		NVME_GET(v, FEAT_RM_RESREL)
#define NVME_FEAT_RM_RESPRE(v)		NVME_GET(v, FEAT_RM_RESPRE)

static inline void
nvme_feature_decode_reservation_notification(__u32 value, bool *regpre,
		bool *resrel, bool *respre)
{
	*regpre	= NVME_FEAT_RM_REGPRE(value);
	*resrel	= NVME_FEAT_RM_RESREL(value);
	*respre	= NVME_FEAT_RM_RESPRE(value);
}

#define NVME_FEAT_RP_PTPL(v)		NVME_GET(v, FEAT_RP_PTPL)

static inline void
nvme_feature_decode_reservation_persistance(__u32 value, bool *ptpl)
{
	*ptpl	= NVME_FEAT_RP_PTPL(value);
}

#define NVME_FEAT_WP_WPS(v)		NVME_GET(v, FEAT_WP_WPS)

static inline void
nvme_feature_decode_namespace_write_protect(__u32 value, __u8 *wps)
{
	*wps	= NVME_FEAT_WP_WPS(value);
}

#define NVME_FEAT_BPWPC_BP0WPS(v)	NVME_GET(v, FEAT_BPWPC_BP0WPS)
#define NVME_FEAT_BPWPC_BP1WPS(v)	NVME_GET(v, FEAT_BPWPC_BP1WPS)
