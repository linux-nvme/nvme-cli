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
#include <stdint.h>
#include <stdio.h>

#include <nvme/types.h>
#include <nvme/nvme-types-base-common.h>
#include <nvme/nvme-types-base-id.h>
#include <nvme/nvme-types-base-feat.h>
#include <nvme/nvme-types-base-log.h>

/**
 * DOC: nvme-types-base.h
 *
 * NVMe Base Specification type definitions
 *
 * Based on NVM Express Base Specification,
 * Revision 2.4, July 31, 2026 (Ratified)
 *
 * This file contains core NVMe types organized by functional area:
 * - Controller Registers: CAP, CC, CSTS, and other BAR0 registers
 * - Commands: Admin and I/O command structures
 * - Namespace Management: Namespace descriptors and attributes
 * - Status & Errors: Status codes and error information
 */

/**
 * enum nvme_csi - Defined command set indicators
 * @NVME_CSI_NVM:	NVM Command Set Indicator
 * @NVME_CSI_KV:	Key Value Command Set
 * @NVME_CSI_ZNS:	Zoned Namespace Command Set
 * @NVME_CSI_SLM:	Subsystem Local Memory Command Set
 * @NVME_CSI_CP:	Computational Programs Command Set
 */
enum nvme_csi {
	NVME_CSI_NVM			= 0,
	NVME_CSI_KV			= 1,
	NVME_CSI_ZNS			= 2,
	NVME_CSI_SLM			= 3,
	NVME_CSI_CP			= 4,
};

/**
 * enum nvme_register_offsets - controller registers for all transports. This
 *				is the layout of BAR0/1 for PCIe, and
 *				properties for fabrics.
 * @NVME_REG_CAP:	Controller Capabilities
 * @NVME_REG_VS:	Version
 * @NVME_REG_INTMS:	Interrupt Mask Set
 * @NVME_REG_INTMC:	Interrupt Mask Clear
 * @NVME_REG_CC:	Controller Configuration
 * @NVME_REG_CSTS:	Controller Status
 * @NVME_REG_NSSR:	NVM Subsystem Reset
 * @NVME_REG_AQA:	Admin Queue Attributes
 * @NVME_REG_ASQ:	Admin SQ Base Address
 * @NVME_REG_ACQ:	Admin CQ Base Address
 * @NVME_REG_CMBLOC:	Controller Memory Buffer Location
 * @NVME_REG_CMBSZ:	Controller Memory Buffer Size
 * @NVME_REG_BPINFO:	Boot Partition Information
 * @NVME_REG_BPRSEL:	Boot Partition Read Select
 * @NVME_REG_BPMBL:	Boot Partition Memory Buffer Location
 * @NVME_REG_CMBMSC:	Controller Memory Buffer Memory Space Control
 * @NVME_REG_CMBSTS:	Controller Memory Buffer Status
 * @NVME_REG_CMBEBS:	Controller Memory Buffer Elasticity Buffer Size
 * @NVME_REG_CMBSWTP:	Controller Memory Buffer Sustained Write Throughput
 * @NVME_REG_NSSD:	NVM Subsystem Shutdown
 * @NVME_REG_CRTO:	Controller Ready Timeouts
 * @NVME_REG_PMRCAP:	Persistent Memory Capabilities
 * @NVME_REG_PMRCTL:	Persistent Memory Region Control
 * @NVME_REG_PMRSTS:	Persistent Memory Region Status
 * @NVME_REG_PMREBS:	Persistent Memory Region Elasticity Buffer Size
 * @NVME_REG_PMRSWTP:	Memory Region Sustained Write Throughput
 * @NVME_REG_PMRMSCL:	Persistent Memory Region Controller Memory Space Control Lower
 * @NVME_REG_PMRMSCU:	Persistent Memory Region Controller Memory Space Control Upper
 */
enum nvme_register_offsets {
	NVME_REG_CAP			= 0x0000,
	NVME_REG_VS			= 0x0008,
	NVME_REG_INTMS			= 0x000c,
	NVME_REG_INTMC			= 0x0010,
	NVME_REG_CC			= 0x0014,
	NVME_REG_CSTS			= 0x001c,
	NVME_REG_NSSR			= 0x0020,
	NVME_REG_AQA			= 0x0024,
	NVME_REG_ASQ			= 0x0028,
	NVME_REG_ACQ			= 0x0030,
	NVME_REG_CMBLOC			= 0x0038,
	NVME_REG_CMBSZ			= 0x003c,
	NVME_REG_BPINFO			= 0x0040,
	NVME_REG_BPRSEL			= 0x0044,
	NVME_REG_BPMBL			= 0x0048,
	NVME_REG_CMBMSC			= 0x0050,
	NVME_REG_CMBSTS			= 0x0058,
	NVME_REG_CMBEBS			= 0x005c,
	NVME_REG_CMBSWTP		= 0x0060,
	NVME_REG_NSSD			= 0x0064,
	NVME_REG_CRTO			= 0x0068,
	NVME_REG_PMRCAP			= 0x0e00,
	NVME_REG_PMRCTL			= 0x0e04,
	NVME_REG_PMRSTS			= 0x0e08,
	NVME_REG_PMREBS			= 0x0e0c,
	NVME_REG_PMRSWTP		= 0x0e10,
	NVME_REG_PMRMSCL		= 0x0e14,
	NVME_REG_PMRMSCU		= 0x0e18,
};

/**
 * nvme_is_64bit_reg() - Checks if offset of the controller register is a know
 *			 64bit value.
 * @offset:	Offset of controller register field in bytes
 *
 * This function does not care about transport so that the offset is not going
 * to be checked inside of this function for the unsupported fields in a
 * specific transport. For example, BPMBL(Boot Partition Memory Buffer
 * Location) register is not supported by fabrics, but it can be checked here.
 *
 * Return: true if given offset is 64bit register, otherwise it returns false.
 */
static inline bool nvme_is_64bit_reg(__u32 offset)
{
	switch (offset) {
	case NVME_REG_CAP:
	case NVME_REG_ASQ:
	case NVME_REG_ACQ:
	case NVME_REG_BPMBL:
	case NVME_REG_CMBMSC:
		return true;
	default:
		return false;
	}
}

/**
 * enum nvme_cap - This field indicates the controller capabilities register
 * @NVME_CAP_MQES_SHIFT:	Shift amount to get the maximum queue entries supported
 * @NVME_CAP_CQR_SHIFT:		Shift amount to get the contiguous queues required
 * @NVME_CAP_AMS_SHIFT:		Shift amount to get the arbitration mechanism supported
 * @NVME_CAP_TO_SHIFT:		Shift amount to get the timeout
 * @NVME_CAP_DSTRD_SHIFT:	Shift amount to get the doorbell stride
 * @NVME_CAP_NSSRS_SHIFT:	Shift amount to get the NVM subsystem reset supported
 * @NVME_CAP_CSS_SHIFT:		Shift amount to get the command sets supported
 * @NVME_CAP_BPS_SHIFT:		Shift amount to get the boot partition support
 * @NVME_CAP_CPS_SHIFT:		Shift amount to get the controller power scope
 * @NVME_CAP_MPSMIN_SHIFT:	Shift amount to get the memory page size minimum
 * @NVME_CAP_MPSMAX_SHIFT:	Shift amount to get the memory page size maximum
 * @NVME_CAP_PMRS_SHIFT:	Shift amount to get the persistent memory region supported
 * @NVME_CAP_CMBS_SHIFT:	Shift amount to get the controller memory buffer supported
 * @NVME_CAP_NSSS_SHIFT:	Shift amount to get the NVM subsystem shutdown supported
 * @NVME_CAP_CRMS_SHIFT:	Shift amount to get the controller ready modes supported
 * @NVME_CAP_NSSES_SHIFT:	Shift amount to get the NVM subsystem shutdown enhancements supported
 * @NVME_CAP_CSS_NCSS_SHIFT:	Shift amount to get the CSS.NCSS
 * @NVME_CAP_CSS_IOCSS_SHIFT:	Shift amount to get the CSS.IOCSS
 * @NVME_CAP_CSS_NOIOCSS_SHIFT:	Shift amount to get the CSS.NOIOCSS
 * @NVME_CAP_MQES_MASK:		Mask to get the maximum queue entries supported
 * @NVME_CAP_CQR_MASK:		Mask to get the contiguous queues required
 * @NVME_CAP_AMS_MASK:		Mask to get the arbitration mechanism supported
 * @NVME_CAP_TO_MASK:		Mask to get the timeout
 * @NVME_CAP_DSTRD_MASK:	Mask to get the doorbell stride
 * @NVME_CAP_NSSRS_MASK:	Mask to get the NVM subsystem reset supported
 * @NVME_CAP_CSS_MASK:		Mask to get the command sets supported
 * @NVME_CAP_BPS_MASK:		Mask to get the boot partition support
 * @NVME_CAP_CPS_MASK:		Mask to get the controller power scope
 * @NVME_CAP_MPSMIN_MASK:	Mask to get the memory page size minimum
 * @NVME_CAP_MPSMAX_MASK:	Mask to get the memory page size maximum
 * @NVME_CAP_PMRS_MASK:		Mask to get the persistent memory region supported
 * @NVME_CAP_CMBS_MASK:		Mask to get the controller memory buffer supported
 * @NVME_CAP_NSSS_MASK:		Mask to get the NVM subsystem shutdown supported
 * @NVME_CAP_CRMS_MASK:		Mask to get the controller ready modes supported
 * @NVME_CAP_NSSES_MASK:	Mask to get the NVM subsystem shutdown enhancements supported
 * @NVME_CAP_CSS_NCSS_MASK:	Mask to get the CSS.NCSS
 * @NVME_CAP_CSS_IOCSS_MASK:	Mask to get the CSS.IOCSS
 * @NVME_CAP_CSS_NOIOCSS_MASK:	Mask to get the CSS.NOIOCSS
 * @NVME_CAP_AMS_WRR:		Weighted round robin with urgent priority class
 * @NVME_CAP_AMS_VS:		Vendor specific
 * @NVME_CAP_CSS_NVM:		NVM command set or a discovery controller
 * @NVME_CAP_CSS_CSI:		Controller supports one or more I/O command sets
 * @NVME_CAP_CSS_ADMIN:		No I/O command set is supported
 * @NVME_CAP_CPS_NONE:		Not reported
 * @NVME_CAP_CPS_CTRL:		Controller scope
 * @NVME_CAP_CPS_DOMAIN:	Domain scope
 * @NVME_CAP_CPS_NVMS:		NVM subsystem scope
 * @NVME_CAP_CRWMS:		Controller ready with media support
 * @NVME_CAP_CRIMS:		Controller ready independent of media support
 */
enum nvme_cap {
	NVME_CAP_MQES_SHIFT		= 0,
	NVME_CAP_CQR_SHIFT		= 16,
	NVME_CAP_AMS_SHIFT		= 17,
	NVME_CAP_TO_SHIFT		= 24,
	NVME_CAP_DSTRD_SHIFT		= 32,
	NVME_CAP_NSSRS_SHIFT		= 36,
	NVME_CAP_CSS_SHIFT		= 37,
	NVME_CAP_BPS_SHIFT		= 45,
	NVME_CAP_CPS_SHIFT		= 46,
	NVME_CAP_MPSMIN_SHIFT		= 48,
	NVME_CAP_MPSMAX_SHIFT		= 52,
	NVME_CAP_PMRS_SHIFT		= 56,
	NVME_CAP_CMBS_SHIFT		= 57,
	NVME_CAP_NSSS_SHIFT		= 58,
	NVME_CAP_CRMS_SHIFT		= 59,
	NVME_CAP_NSSES_SHIFT		= 61,
	NVME_CAP_CSS_NCSS_SHIFT		= 0x0,
	NVME_CAP_CSS_IOCSS_SHIFT	= 0x6,
	NVME_CAP_CSS_NOIOCSS_SHIFT	= 0x7,
	NVME_CAP_MQES_MASK		= 0xffff,
	NVME_CAP_CQR_MASK		= 0x1,
	NVME_CAP_AMS_MASK		= 0x3,
	NVME_CAP_TO_MASK		= 0xff,
	NVME_CAP_DSTRD_MASK		= 0xf,
	NVME_CAP_NSSRS_MASK		= 0x1,
	NVME_CAP_CSS_MASK		= 0xff,
	NVME_CAP_BPS_MASK		= 0x1,
	NVME_CAP_CPS_MASK		= 0x3,
	NVME_CAP_MPSMIN_MASK		= 0xf,
	NVME_CAP_MPSMAX_MASK		= 0xf,
	NVME_CAP_PMRS_MASK		= 0x1,
	NVME_CAP_CMBS_MASK		= 0x1,
	NVME_CAP_NSSS_MASK		= 0x1,
	NVME_CAP_CRMS_MASK		= 0x3,
	NVME_CAP_NSSES_MASK		= 0x1,
	NVME_CAP_CSS_NCSS_MASK		= 0x1,
	NVME_CAP_CSS_IOCSS_MASK		= 0x1,
	NVME_CAP_CSS_NOIOCSS_MASK	= 0x1,
	NVME_CAP_AMS_WRR		= 1 << 0,
	NVME_CAP_AMS_VS			= 1 << 1,
	NVME_CAP_CSS_NVM		= NVME_VAL(CAP_CSS_NCSS),
	NVME_CAP_CSS_CSI		= NVME_VAL(CAP_CSS_IOCSS),
	NVME_CAP_CSS_ADMIN		= NVME_VAL(CAP_CSS_NOIOCSS),
	NVME_CAP_CPS_NONE		= 0,
	NVME_CAP_CPS_CTRL		= 1,
	NVME_CAP_CPS_DOMAIN		= 2,
	NVME_CAP_CPS_NVMS		= 3,
	NVME_CAP_CRWMS			= 1 << 0,
	NVME_CAP_CRIMS			= 1 << 1,
};

#define NVME_CAP_MQES(cap)	NVME_GET(cap, CAP_MQES)
#define NVME_CAP_CQR(cap)	NVME_GET(cap, CAP_CQR)
#define NVME_CAP_AMS(cap)	NVME_GET(cap, CAP_AMS)
#define NVME_CAP_TO(cap)	NVME_GET(cap, CAP_TO)
#define NVME_CAP_DSTRD(cap)	NVME_GET(cap, CAP_DSTRD)
#define NVME_CAP_NSSRS(cap)	NVME_GET(cap, CAP_NSSRS)
#define NVME_CAP_CSS(cap)	NVME_GET(cap, CAP_CSS)
#define NVME_CAP_BPS(cap)	NVME_GET(cap, CAP_BPS)
#define NVME_CAP_CPS(cap)	NVME_GET(cap, CAP_CPS)
#define NVME_CAP_MPSMIN(cap)	NVME_GET(cap, CAP_MPSMIN)
#define NVME_CAP_MPSMAX(cap)	NVME_GET(cap, CAP_MPSMAX)
#define NVME_CAP_PMRS(cap)	NVME_GET(cap, CAP_PMRS)
#define NVME_CAP_CMBS(cap)	NVME_GET(cap, CAP_CMBS)
#define NVME_CAP_NSSS(cap)	NVME_GET(cap, CAP_NSSS)
#define NVME_CAP_CRMS(cap)	NVME_GET(cap, CAP_CRMS)
#define NVME_CAP_NSSES(cap)	NVME_GET(cap, CAP_NSSES)

#define NVME_CAP_CSS_NCSS(cap)	NVME_GET(NVME_CAP_CSS(cap), CAP_CSS_NCSS)
#define NVME_CAP_CSS_IOCSS(cap)	NVME_GET(NVME_CAP_CSS(cap), CAP_CSS_IOCSS)
#define NVME_CAP_CSS_NOIOCSS(cap) NVME_GET(NVME_CAP_CSS(cap), CAP_CSS_NOIOCSS)

/**
 * enum nvme_vs - This field indicates the version
 * @NVME_VS_TER_SHIFT:	Shift amount to get the tertiary version
 * @NVME_VS_MNR_SHIFT:	Shift amount to get the minor version
 * @NVME_VS_MJR_SHIFT:	Shift amount to get the major version
 * @NVME_VS_TER_MASK:	Mask to get the tertiary version
 * @NVME_VS_MNR_MASK:	Mask to get the minor version
 * @NVME_VS_MJR_MASK:	Mask to get the major version
 */
enum nvme_vs {
	NVME_VS_TER_SHIFT		= 0,
	NVME_VS_MNR_SHIFT		= 8,
	NVME_VS_MJR_SHIFT		= 16,
	NVME_VS_TER_MASK		= 0xff,
	NVME_VS_MNR_MASK		= 0xff,
	NVME_VS_MJR_MASK		= 0xffff,
};

#define NVME_VS_TER(vs)		NVME_GET(vs, VS_TER)
#define NVME_VS_MNR(vs)		NVME_GET(vs, VS_MNR)
#define NVME_VS_MJR(vs)		NVME_GET(vs, VS_MJR)

#define NVME_MAJOR(ver)		NVME_VS_MJR(ver)
#define NVME_MINOR(ver)		NVME_VS_MNR(ver)
#define NVME_TERTIARY(ver)	NVME_VS_TER(ver)

/**
 * enum nvme_cc - This field indicates the controller configuration
 * @NVME_CC_EN_SHIFT:		Shift amount to get the enable
 * @NVME_CC_CSS_SHIFT:		Shift amount to get the I/O command set selected
 * @NVME_CC_MPS_SHIFT:		Shift amount to get the memory page size
 * @NVME_CC_AMS_SHIFT:		Shift amount to get the arbitration mechanism selected
 * @NVME_CC_SHN_SHIFT:		Shift amount to get the shutdown notification
 * @NVME_CC_IOSQES_SHIFT:	Shift amount to get the I/O submission queue entry size
 * @NVME_CC_IOCQES_SHIFT:	Shift amount to get the I/O completion queue entry size
 * @NVME_CC_CRIME_SHIFT:	Shift amount to get the controller ready independent of media enable
 * @NVME_CC_EN_MASK:		Mask to get the enable
 * @NVME_CC_CSS_MASK:		Mask to get the I/O command set selected
 * @NVME_CC_MPS_MASK:		Mask to get the memory page size
 * @NVME_CC_AMS_MASK:		Mask to get the arbitration mechanism selected
 * @NVME_CC_SHN_MASK:		Mask to get the shutdown notification
 * @NVME_CC_CRIME_MASK:		Mask to get the I/O submission queue entry size
 * @NVME_CC_IOSQES_MASK:	Mask to get the I/O completion queue entry size
 * @NVME_CC_IOCQES_MASK:	Mask to get the controller ready independent of media enable
 * @NVME_CC_CSS_NVM:		NVM command set
 * @NVME_CC_CSS_CSI:		All supported I/O command sets
 * @NVME_CC_CSS_ADMIN:		Admin command set only
 * @NVME_CC_AMS_RR:		Round robin
 * @NVME_CC_AMS_WRRU:		Weighted round robin with urgent priority class
 * @NVME_CC_AMS_VS:		Vendor specific
 * @NVME_CC_SHN_NONE:		No notification; no effect
 * @NVME_CC_SHN_NORMAL:		Normal shutdown notification
 * @NVME_CC_SHN_ABRUPT:		Abrupt shutdown notification
 * @NVME_CC_CRWME:		Controller ready with media enable
 * @NVME_CC_CRIME:		Controller ready independent of media enable
 */
enum nvme_cc {
	NVME_CC_EN_SHIFT	= 0,
	NVME_CC_CSS_SHIFT	= 4,
	NVME_CC_MPS_SHIFT	= 7,
	NVME_CC_AMS_SHIFT	= 11,
	NVME_CC_SHN_SHIFT	= 14,
	NVME_CC_IOSQES_SHIFT	= 16,
	NVME_CC_IOCQES_SHIFT	= 20,
	NVME_CC_CRIME_SHIFT	= 24,
	NVME_CC_EN_MASK		= 0x1,
	NVME_CC_CSS_MASK	= 0x7,
	NVME_CC_MPS_MASK	= 0xf,
	NVME_CC_AMS_MASK	= 0x7,
	NVME_CC_SHN_MASK	= 0x3,
	NVME_CC_CRIME_MASK	= 0x1,
	NVME_CC_IOSQES_MASK	= 0xf,
	NVME_CC_IOCQES_MASK	= 0xf,
	NVME_CC_CSS_NVM		= 0,
	NVME_CC_CSS_CSI		= 6,
	NVME_CC_CSS_ADMIN	= 7,
	NVME_CC_AMS_RR		= 0,
	NVME_CC_AMS_WRRU	= 1,
	NVME_CC_AMS_VS		= 7,
	NVME_CC_SHN_NONE	= 0,
	NVME_CC_SHN_NORMAL	= 1,
	NVME_CC_SHN_ABRUPT	= 2,
	NVME_CC_CRWME		= 0,
	NVME_CC_CRIME		= 1,
};

#define NVME_CC_EN(cc)		NVME_GET(cc, CC_EN)
#define NVME_CC_CSS(cc)		NVME_GET(cc, CC_CSS)
#define NVME_CC_MPS(cc)		NVME_GET(cc, CC_MPS)
#define NVME_CC_AMS(cc)		NVME_GET(cc, CC_AMS)
#define NVME_CC_SHN(cc)		NVME_GET(cc, CC_SHN)
#define NVME_CC_IOSQES(cc)	NVME_GET(cc, CC_IOSQES)
#define NVME_CC_IOCQES(cc)	NVME_GET(cc, CC_IOCQES)
#define NVME_CC_CRIME(cc)	NVME_GET(cc, CC_CRIME)

/**
 * enum nvme_csts - This field indicates the controller status register
 * @NVME_CSTS_RDY_SHIFT:	Shift amount to get the ready
 * @NVME_CSTS_CFS_SHIFT:	Shift amount to get the controller fatal status
 * @NVME_CSTS_SHST_SHIFT:	Shift amount to get the shutdown status
 * @NVME_CSTS_NSSRO_SHIFT:	Shift amount to get the NVM subsystem reset occurred
 * @NVME_CSTS_PP_SHIFT:		Shift amount to get the processing paused
 * @NVME_CSTS_ST_SHIFT:		Shift amount to get the shutdown type
 * @NVME_CSTS_RDY_MASK:		Mask to get the ready
 * @NVME_CSTS_CFS_MASK:		Mask to get the controller fatal status
 * @NVME_CSTS_SHST_MASK:	Mask to get the shutdown status
 * @NVME_CSTS_NSSRO_MASK:	Mask to get the NVM subsystem reset occurred
 * @NVME_CSTS_PP_MASK:		Mask to get the processing paused
 * @NVME_CSTS_ST_MASK:		Mask to get the shutdown type
 * @NVME_CSTS_SHST_NORMAL:	Normal operation
 * @NVME_CSTS_SHST_OCCUR:	Shutdown processing occurring
 * @NVME_CSTS_SHST_CMPLT:	Shutdown processing complete
 */
enum nvme_csts {
	NVME_CSTS_RDY_SHIFT	= 0,
	NVME_CSTS_CFS_SHIFT	= 1,
	NVME_CSTS_SHST_SHIFT	= 2,
	NVME_CSTS_NSSRO_SHIFT	= 4,
	NVME_CSTS_PP_SHIFT	= 5,
	NVME_CSTS_ST_SHIFT	= 6,
	NVME_CSTS_RDY_MASK	= 0x1,
	NVME_CSTS_CFS_MASK	= 0x1,
	NVME_CSTS_SHST_MASK	= 0x3,
	NVME_CSTS_NSSRO_MASK	= 0x1,
	NVME_CSTS_PP_MASK	= 0x1,
	NVME_CSTS_ST_MASK	= 0x1,
	NVME_CSTS_SHST_NORMAL	= 0,
	NVME_CSTS_SHST_OCCUR	= 1,
	NVME_CSTS_SHST_CMPLT	= 2,
};

#define NVME_CSTS_RDY(csts)	NVME_GET(csts, CSTS_RDY)
#define NVME_CSTS_CFS(csts)	NVME_GET(csts, CSTS_CFS)
#define NVME_CSTS_SHST(csts)	NVME_GET(csts, CSTS_SHST)
#define NVME_CSTS_NSSRO(csts)	NVME_GET(csts, CSTS_NSSRO)
#define NVME_CSTS_PP(csts)	NVME_GET(csts, CSTS_PP)
#define NVME_CSTS_ST(csts)	NVME_GET(csts, CSTS_ST)

/**
 * enum nvme_aqa - This field indicates the admin queue attributes
 * @NVME_AQA_ASQS_SHIFT:	Shift amount to get the admin submission queue size
 * @NVME_AQA_ACQS_SHIFT:	Shift amount to get the admin completion queue size
 * @NVME_AQA_ASQS_MASK:		Mask to get the admin submission queue size
 * @NVME_AQA_ACQS_MASK:		Mask to get the admin completion queue size
 */
enum nvme_aqa {
	NVME_AQA_ASQS_SHIFT	= 0,
	NVME_AQA_ACQS_SHIFT	= 16,
	NVME_AQA_ASQS_MASK	= 0xfff,
	NVME_AQA_ACQS_MASK	= 0xfff,
};

#define NVME_AQA_ASQS(aqa)	NVME_GET(aqa, AQA_ASQS)
#define NVME_AQA_ACQS(aqa)	NVME_GET(aqa, AQA_ACQS)

/**
 * enum nvme_asq - This field indicates the admin submission queue base address
 * @NVME_ASQ_ASQB_SHIFT:	Shift amount to get the admin submission queue base
 */
enum nvme_asq {
	NVME_ASQ_ASQB_SHIFT		= 12,
};
#define NVME_ASQ_ASQB_MASK		0xfffffffffffffull

#define NVME_ASQ_ASQB(asq)		NVME_GET(asq, ASQ_ASQB)

/**
 * enum nvme_acq - This field indicates the admin completion queue base address
 * @NVME_ACQ_ACQB_SHIFT:	Shift amount to get the admin completion queue base
 */
enum nvme_acq {
	NVME_ACQ_ACQB_SHIFT		= 12,
};
#define NVME_ACQ_ACQB_MASK		0xfffffffffffffull

#define NVME_ACQ_ACQB(acq)		NVME_GET(acq, ACQ_ACQB)

/**
 * enum nvme_cmbloc - This field indicates the controller memory buffer location
 * @NVME_CMBLOC_BIR_SHIFT:	Shift amount to get the base indicator register
 * @NVME_CMBLOC_CQMMS_SHIFT:	Shift amount to get the CMB queue mixed memory support
 * @NVME_CMBLOC_CQPDS_SHIFT:	Shift amount to get the CMB queue physically discontiguous support
 * @NVME_CMBLOC_CDPLMS_SHIFT:	Shift amount to get the CMB data pointer mixed locations support
 * @NVME_CMBLOC_CDPCILS_SHIFT:	Shift amount to get the CMB data pointer and command independent locations support
 * @NVME_CMBLOC_CDMMMS_SHIFT:	Shift amount to get the CMB data metadata mixed memory support
 * @NVME_CMBLOC_CQDA_SHIFT:	Shift amount to get the CMB queue dword alignment
 * @NVME_CMBLOC_OFST_SHIFT:	Shift amount to get the offset
 * @NVME_CMBLOC_BIR_MASK:	Mask to get the base indicator register
 * @NVME_CMBLOC_CQMMS_MASK:	Mask to get the CMB queue mixed memory support
 * @NVME_CMBLOC_CQPDS_MASK:	Mask to get the CMB queue physically discontiguous support
 * @NVME_CMBLOC_CDPLMS_MASK:	Mask to get the CMB data pointer mixed locations support
 * @NVME_CMBLOC_CDPCILS_MASK:	Mask to get the CMB data pointer and command independent locations support
 * @NVME_CMBLOC_CDMMMS_MASK:	Mask to get the CMB data metadata mixed memory support
 * @NVME_CMBLOC_CQDA_MASK:	Mask to get the CMB queue dword alignment
 * @NVME_CMBLOC_OFST_MASK:	Mask to get the offset
 */
enum nvme_cmbloc {
	NVME_CMBLOC_BIR_SHIFT		= 0,
	NVME_CMBLOC_CQMMS_SHIFT		= 3,
	NVME_CMBLOC_CQPDS_SHIFT		= 4,
	NVME_CMBLOC_CDPLMS_SHIFT	= 5,
	NVME_CMBLOC_CDPCILS_SHIFT	= 6,
	NVME_CMBLOC_CDMMMS_SHIFT	= 7,
	NVME_CMBLOC_CQDA_SHIFT		= 8,
	NVME_CMBLOC_OFST_SHIFT		= 12,
	NVME_CMBLOC_BIR_MASK		= 0x7,
	NVME_CMBLOC_CQMMS_MASK		= 0x1,
	NVME_CMBLOC_CQPDS_MASK		= 0x1,
	NVME_CMBLOC_CDPLMS_MASK		= 0x1,
	NVME_CMBLOC_CDPCILS_MASK	= 0x1,
	NVME_CMBLOC_CDMMMS_MASK		= 0x1,
	NVME_CMBLOC_CQDA_MASK		= 0x1,
	NVME_CMBLOC_OFST_MASK		= 0xfffff,
};

#define NVME_CMBLOC_BIR(cmbloc)		NVME_GET(cmbloc, CMBLOC_BIR)
#define NVME_CMBLOC_CQMMS(cmbloc)	NVME_GET(cmbloc, CMBLOC_CQMMS)
#define NVME_CMBLOC_CQPDS(cmbloc)	NVME_GET(cmbloc, CMBLOC_CQPDS)
#define NVME_CMBLOC_CDPLMS(cmbloc)	NVME_GET(cmbloc, CMBLOC_CDPLMS)
#define NVME_CMBLOC_CDPCILS(cmbloc)	NVME_GET(cmbloc, CMBLOC_CDPCILS)
#define NVME_CMBLOC_CDMMMS(cmbloc)	NVME_GET(cmbloc, CMBLOC_CDMMMS)
#define NVME_CMBLOC_CQDA(cmbloc)	NVME_GET(cmbloc, CMBLOC_CQDA)
#define NVME_CMBLOC_OFST(cmbloc)	NVME_GET(cmbloc, CMBLOC_OFST)

/**
 * enum nvme_cmbsz - This field indicates the controller memory buffer size
 * @NVME_CMBSZ_SQS_SHIFT:	Shift amount to get the submission queue support
 * @NVME_CMBSZ_CQS_SHIFT:	Shift amount to get the completion queue support
 * @NVME_CMBSZ_LISTS_SHIFT:	Shift amount to get the PLP SGL list support
 * @NVME_CMBSZ_RDS_SHIFT:	Shift amount to get the read data support
 * @NVME_CMBSZ_WDS_SHIFT:	Shift amount to get the write data support
 * @NVME_CMBSZ_SZU_SHIFT:	Shift amount to get the size units
 * @NVME_CMBSZ_SZ_SHIFT:	Shift amount to get the size
 * @NVME_CMBSZ_SQS_MASK:	Mask to get the submission queue support
 * @NVME_CMBSZ_CQS_MASK:	Mask to get the completion queue support
 * @NVME_CMBSZ_LISTS_MASK:	Mask to get the PLP SGL list support
 * @NVME_CMBSZ_RDS_MASK:	Mask to get the read data support
 * @NVME_CMBSZ_WDS_MASK:	Mask to get the write data support
 * @NVME_CMBSZ_SZU_MASK:	Mask to get the size units
 * @NVME_CMBSZ_SZ_MASK:		Mask to get the size
 * @NVME_CMBSZ_SZU_4K:		4 KiB
 * @NVME_CMBSZ_SZU_64K:		64 KiB
 * @NVME_CMBSZ_SZU_1M:		1 MiB
 * @NVME_CMBSZ_SZU_16M:		16 MiB
 * @NVME_CMBSZ_SZU_256M:	256 MiB
 * @NVME_CMBSZ_SZU_4G:		4 GiB
 * @NVME_CMBSZ_SZU_64G:		64 GiB
 */
enum nvme_cmbsz {
	NVME_CMBSZ_SQS_SHIFT	= 0,
	NVME_CMBSZ_CQS_SHIFT	= 1,
	NVME_CMBSZ_LISTS_SHIFT	= 2,
	NVME_CMBSZ_RDS_SHIFT	= 3,
	NVME_CMBSZ_WDS_SHIFT	= 4,
	NVME_CMBSZ_SZU_SHIFT	= 8,
	NVME_CMBSZ_SZ_SHIFT	= 12,
	NVME_CMBSZ_SQS_MASK	= 0x1,
	NVME_CMBSZ_CQS_MASK	= 0x1,
	NVME_CMBSZ_LISTS_MASK	= 0x1,
	NVME_CMBSZ_RDS_MASK	= 0x1,
	NVME_CMBSZ_WDS_MASK	= 0x1,
	NVME_CMBSZ_SZU_MASK	= 0xf,
	NVME_CMBSZ_SZ_MASK	= 0xfffff,
	NVME_CMBSZ_SZU_4K	= 0,
	NVME_CMBSZ_SZU_64K	= 1,
	NVME_CMBSZ_SZU_1M	= 2,
	NVME_CMBSZ_SZU_16M	= 3,
	NVME_CMBSZ_SZU_256M	= 4,
	NVME_CMBSZ_SZU_4G	= 5,
	NVME_CMBSZ_SZU_64G	= 6,
};

#define NVME_CMBSZ_SQS(cmbsz)		NVME_GET(cmbsz, CMBSZ_SQS)
#define NVME_CMBSZ_CQS(cmbsz)		NVME_GET(cmbsz, CMBSZ_CQS)
#define NVME_CMBSZ_LISTS(cmbsz)		NVME_GET(cmbsz, CMBSZ_LISTS)
#define NVME_CMBSZ_RDS(cmbsz)		NVME_GET(cmbsz, CMBSZ_RDS)
#define NVME_CMBSZ_WDS(cmbsz)		NVME_GET(cmbsz, CMBSZ_WDS)
#define NVME_CMBSZ_SZU(cmbsz)		NVME_GET(cmbsz, CMBSZ_SZU)
#define NVME_CMBSZ_SZ(cmbsz)		NVME_GET(cmbsz, CMBSZ_SZ)

/**
 * nvme_cmb_size() - Calculate size of the controller memory buffer
 * @cmbsz:	Value from controller register %NVME_REG_CMBSZ
 *
 * Return: size of controller memory buffer in bytes
 */
static inline __u64 nvme_cmb_size(__u32 cmbsz)
{
	return ((__u64)NVME_CMBSZ_SZ(cmbsz)) *
		(1ULL << (12 + 4 * NVME_CMBSZ_SZU(cmbsz)));
}

/**
 * enum nvme_bpinfo - This field indicates the boot partition information
 * @NVME_BPINFO_BPSZ_SHIFT:		Shift amount to get the boot partition size
 * @NVME_BPINFO_BRS_SHIFT:		Shift amount to get the boot read status
 * @NVME_BPINFO_ABPID_SHIFT:		Shift amount to get the active boot partition ID
 * @NVME_BPINFO_BPSZ_MASK:		Mask to get the boot partition size
 * @NVME_BPINFO_BRS_MASK:		Mask to get the boot read status
 * @NVME_BPINFO_ABPID_MASK:		Mask to get the active boot partition ID
 * @NVME_BPINFO_BRS_NONE:		No boot partition read operation requested
 * @NVME_BPINFO_BRS_READ_IN_PROGRESS:	Boot partition read in progress
 * @NVME_BPINFO_BRS_READ_SUCCESS:	Boot partition read completed successfully
 * @NVME_BPINFO_BRS_READ_ERROR:		Error completing boot partition read
 */
enum nvme_bpinfo {
	NVME_BPINFO_BPSZ_SHIFT			= 0,
	NVME_BPINFO_BRS_SHIFT			= 24,
	NVME_BPINFO_ABPID_SHIFT			= 31,
	NVME_BPINFO_BPSZ_MASK			= 0x7fff,
	NVME_BPINFO_BRS_MASK			= 0x3,
	NVME_BPINFO_ABPID_MASK			= 0x1,
	NVME_BPINFO_BRS_NONE			= 0,
	NVME_BPINFO_BRS_READ_IN_PROGRESS	= 1,
	NVME_BPINFO_BRS_READ_SUCCESS		= 2,
	NVME_BPINFO_BRS_READ_ERROR		= 3,
};

#define NVME_BPINFO_BPSZ(bpinfo)	NVME_GET(bpinfo, BPINFO_BPSZ)
#define NVME_BPINFO_BRS(bpinfo)		NVME_GET(bpinfo, BPINFO_BRS)
#define NVME_BPINFO_ABPID(bpinfo)	NVME_GET(bpinfo, BPINFO_ABPID)

/**
 * enum nvme_bprsel - This field indicates the boot partition read select
 * @NVME_BPRSEL_BPRSZ_SHIFT:	Shift amount to get the boot partition read size
 * @NVME_BPRSEL_BPROF_SHIFT:	Shift amount to get the boot partition read offset
 * @NVME_BPRSEL_BPID_SHIFT:	Shift amount to get the boot partition identifier
 * @NVME_BPRSEL_BPRSZ_MASK:	Mask to get the boot partition read size
 * @NVME_BPRSEL_BPROF_MASK:	Mask to get the boot partition read offset
 * @NVME_BPRSEL_BPID_MASK:	Mask to get the boot partition identifier
 */
enum nvme_bprsel {
	NVME_BPRSEL_BPRSZ_SHIFT		= 0,
	NVME_BPRSEL_BPROF_SHIFT		= 10,
	NVME_BPRSEL_BPID_SHIFT		= 31,
	NVME_BPRSEL_BPRSZ_MASK		= 0x3ff,
	NVME_BPRSEL_BPROF_MASK		= 0xfffff,
	NVME_BPRSEL_BPID_MASK		= 0x1,
};

#define NVME_BPRSEL_BPRSZ(bprsel)	NVME_GET(bprsel, BPRSEL_BPRSZ)
#define NVME_BPRSEL_BPROF(bprsel)	NVME_GET(bprsel, BPRSEL_BPROF)
#define NVME_BPRSEL_BPID(bprsel)	NVME_GET(bprsel, BPRSEL_BPID)

/**
 * enum nvme_bpmbl - This field indicates the boot partition memory buffer location
 * @NVME_BPMBL_BMBBA_SHIFT:	Shift amount to get the boot partition memory buffer base address
 */
enum nvme_bpmbl {
	NVME_BPMBL_BMBBA_SHIFT		= 12,
};
#define NVME_BPMBL_BMBBA_MASK		0xfffffffffffffull

#define NVME_BPMBL_BMBBA(bpmbl)		NVME_GET(bpmbl, BPMBL_BMBBA)

/**
 * enum nvme_cmbmsc - This field indicates the controller memory buffer memory space control
 * @NVME_CMBMSC_CRE_SHIFT:	Shift amount to get the capabilities registers enabled
 * @NVME_CMBMSC_CMSE_SHIFT:	Shift amount to get the controller memory space enable
 * @NVME_CMBMSC_CBA_SHIFT:	Shift amount to get the controller base address
 * @NVME_CMBMSC_CRE_MASK:	Mask to get the capabilities registers enabled
 * @NVME_CMBMSC_CMSE_MASK:	Mask to get the controller memory space enable
 */
enum nvme_cmbmsc {
	NVME_CMBMSC_CRE_SHIFT		= 0,
	NVME_CMBMSC_CMSE_SHIFT		= 1,
	NVME_CMBMSC_CBA_SHIFT		= 12,
	NVME_CMBMSC_CRE_MASK		= 0x1,
	NVME_CMBMSC_CMSE_MASK		= 0x1,
};
#define NVME_CMBMSC_CBA_MASK		0xfffffffffffffull

#define NVME_CMBMSC_CRE(cmbmsc)		NVME_GET(cmbmsc, CMBMSC_CRE)
#define NVME_CMBMSC_CMSE(cmbmsc)	NVME_GET(cmbmsc, CMBMSC_CMSE)
#define NVME_CMBMSC_CBA(cmbmsc)		NVME_GET(cmbmsc, CMBMSC_CBA)

/**
 * enum nvme_cmbsts - This field indicates the controller memory buffer status
 * @NVME_CMBSTS_CBAI_SHIFT:	Shift amount to get the controller base address invalid
 * @NVME_CMBSTS_CBAI_MASK:	Mask to get the controller base address invalid
 */
enum nvme_cmbsts {
	NVME_CMBSTS_CBAI_SHIFT	= 0,
	NVME_CMBSTS_CBAI_MASK	= 0x1,
};

#define NVME_CMBSTS_CBAI(cmbsts)	NVME_GET(cmbsts, CMBSTS_CBAI)

/**
 * enum nvme_unit - Defined buffer size and write throughput granularity units
 * @NVME_UNIT_B:	Bytes or Bytes/second
 * @NVME_UNIT_1K:	1 KiB or 1 KiB/second
 * @NVME_UNIT_1M:	1 MiB or 1 MiB/second
 * @NVME_UNIT_1G:	1 GiB or 1 GiB/second
 */
enum nvme_unit {
	NVME_UNIT_B	= 0,
	NVME_UNIT_1K	= 1,
	NVME_UNIT_1M	= 2,
	NVME_UNIT_1G	= 3,
};

/**
 * enum nvme_cmbebs - This field indicates the controller memory buffer elasticity buffer size
 * @NVME_CMBEBS_CMBSZU_SHIFT:	Shift amount to get the CMB elasticity buffer size units
 * @NVME_CMBEBS_RBB_SHIFT:	Shift amount to get the read bypass behavior
 * @NVME_CMBEBS_CMBWBZ_SHIFT:	Shift amount to get the CMB elasiticity buffer size base
 * @NVME_CMBEBS_CMBSZU_MASK:	Mask to get the CMB elasticity buffer size units
 * @NVME_CMBEBS_RBB_MASK:	Mask to get the read bypass behavior
 * @NVME_CMBEBS_CMBWBZ_MASK:	Mask to get the CMB elasiticity buffer size base
 * @NVME_CMBEBS_CMBSZU_B:	Bytes granularity
 * @NVME_CMBEBS_CMBSZU_1K:	1 KiB granularity
 * @NVME_CMBEBS_CMBSZU_1M:	1 MiB granularity
 * @NVME_CMBEBS_CMBSZU_1G:	1 GiB granularity
 */
enum nvme_cmbebs {
	NVME_CMBEBS_CMBSZU_SHIFT	= 0,
	NVME_CMBEBS_RBB_SHIFT		= 4,
	NVME_CMBEBS_CMBWBZ_SHIFT	= 8,
	NVME_CMBEBS_CMBSZU_MASK		= 0xf,
	NVME_CMBEBS_RBB_MASK		= 0x1,
	NVME_CMBEBS_CMBWBZ_MASK		= 0xffffff,
	NVME_CMBEBS_CMBSZU_B		= NVME_UNIT_B,
	NVME_CMBEBS_CMBSZU_1K		= NVME_UNIT_1K,
	NVME_CMBEBS_CMBSZU_1M		= NVME_UNIT_1M,
	NVME_CMBEBS_CMBSZU_1G		= NVME_UNIT_1G,
};

#define NVME_CMBEBS_CMBSZU(cmbebs)	NVME_GET(cmbebs, CMBEBS_CMBSZU)
#define NVME_CMBEBS_RBB(cmbebs)		NVME_GET(cmbebs, CMBEBS_RBB)
#define NVME_CMBEBS_CMBWBZ(cmbebs)	NVME_GET(cmbebs, CMBEBS_CMBWBZ)

/**
 * enum nvme_cmbswtp - This field indicates the controller memory buffer sustained write throughput
 * @NVME_CMBSWTP_CMBSWTU_SHIFT:	Shift amount to get the CMB sustained write throughput units
 * @NVME_CMBSWTP_CMBSWTV_SHIFT:	Shift amount to get the CMB sustained write throughput
 * @NVME_CMBSWTP_CMBSWTU_MASK:	Mask to get the CMB sustained write throughput units
 * @NVME_CMBSWTP_CMBSWTV_MASK:	Mask to get the CMB sustained write throughput
 * @NVME_CMBSWTP_CMBSWTU_B:	Bytes/second granularity
 * @NVME_CMBSWTP_CMBSWTU_1K:	1 KiB/second granularity
 * @NVME_CMBSWTP_CMBSWTU_1M:	1 MiB/second granularity
 * @NVME_CMBSWTP_CMBSWTU_1G:	1 GiB/second granularity
 */
enum nvme_cmbswtp {
	NVME_CMBSWTP_CMBSWTU_SHIFT	= 0,
	NVME_CMBSWTP_CMBSWTV_SHIFT	= 8,
	NVME_CMBSWTP_CMBSWTU_MASK	= 0xf,
	NVME_CMBSWTP_CMBSWTV_MASK	= 0xffffff,
	NVME_CMBSWTP_CMBSWTU_B		= NVME_UNIT_B,
	NVME_CMBSWTP_CMBSWTU_1K		= NVME_UNIT_1K,
	NVME_CMBSWTP_CMBSWTU_1M		= NVME_UNIT_1M,
	NVME_CMBSWTP_CMBSWTU_1G		= NVME_UNIT_1G,
};

#define NVME_CMBSWTP_CMBSWTU(cmbswtp)	NVME_GET(cmbswtp, CMBSWTP_CMBSWTU)
#define NVME_CMBSWTP_CMBSWTV(cmbswtp)	NVME_GET(cmbswtp, CMBSWTP_CMBSWTV)

/**
 * enum nvme_crto - This field indicates the controller ready timeouts
 * @NVME_CRTO_CRWMT_SHIFT:	Shift amount to get the  controller ready with media timeout
 * @NVME_CRTO_CRIMT_SHIFT:	Shift amount to get the controller ready independent of media timeout
 * @NVME_CRTO_CRWMT_MASK:	Mask to get the controller ready with media timeout
 * @NVME_CRTO_CRIMT_MASK:	Mask to get the controller ready independent of media timeout
 */
enum nvme_crto {
	NVME_CRTO_CRWMT_SHIFT	= 0,
	NVME_CRTO_CRIMT_SHIFT	= 16,
	NVME_CRTO_CRWMT_MASK	= 0xffff,
	NVME_CRTO_CRIMT_MASK	= 0xffff,
};

#define NVME_CRTO_CRIMT(crto)	NVME_GET(crto, CRTO_CRIMT)
#define NVME_CRTO_CRWMT(crto)	NVME_GET(crto, CRTO_CRWMT)

/**
 * enum nvme_pmrcap - This field indicates the persistent memory region capabilities
 * @NVME_PMRCAP_RDS_SHIFT:	Shift amount to get the read data support
 * @NVME_PMRCAP_WDS_SHIFT:	Shift amount to get the write data support
 * @NVME_PMRCAP_BIR_SHIFT:	Shift amount to get the base indicator register
 * @NVME_PMRCAP_PMRTU_SHIFT:	Shift amount to get the persistent memory region time units
 * @NVME_PMRCAP_PMRWBM_SHIFT:	Shift amount to get the persistent memory region write barrier mechanisms
 * @NVME_PMRCAP_PMRTO_SHIFT:	Shift amount to get the persistent memory region timeout
 * @NVME_PMRCAP_CMSS_SHIFT:	Shift amount to get the controller memory space supported
 * @NVME_PMRCAP_PMRWMB_SHIFT:	Deprecated shift amount to get the persistent memory region write barrier mechanisms
 * @NVME_PMRCAP_RDS_MASK:	Mask to get the read data support
 * @NVME_PMRCAP_WDS_MASK:	Mask to get the write data support
 * @NVME_PMRCAP_BIR_MASK:	Mask to get the base indicator register
 * @NVME_PMRCAP_PMRTU_MASK:	Mask to get the persistent memory region time units
 * @NVME_PMRCAP_PMRWBM_MASK:	Mask to get the persistent memory region write barrier mechanisms
 * @NVME_PMRCAP_PMRTO_MASK:	Mask to get the persistent memory region timeout
 * @NVME_PMRCAP_CMSS_MASK:	Mask to get the controller memory space supported
 * @NVME_PMRCAP_PMRWMB_MASK:	Deprecated mask to get the persistent memory region write barrier mechanisms
 * @NVME_PMRCAP_PMRTU_500MS:	500 milliseconds
 * @NVME_PMRCAP_PMRTU_60S:	minutes
 */
enum nvme_pmrcap {
	NVME_PMRCAP_RDS_SHIFT		= 3,
	NVME_PMRCAP_WDS_SHIFT		= 4,
	NVME_PMRCAP_BIR_SHIFT		= 5,
	NVME_PMRCAP_PMRTU_SHIFT		= 8,
	NVME_PMRCAP_PMRWBM_SHIFT	= 10,
	NVME_PMRCAP_PMRTO_SHIFT		= 16,
	NVME_PMRCAP_CMSS_SHIFT		= 24,
	NVME_PMRCAP_PMRWMB_SHIFT	= NVME_PMRCAP_PMRWBM_SHIFT, /* Deprecated */
	NVME_PMRCAP_RDS_MASK		= 0x1,
	NVME_PMRCAP_WDS_MASK		= 0x1,
	NVME_PMRCAP_BIR_MASK		= 0x7,
	NVME_PMRCAP_PMRTU_MASK		= 0x3,
	NVME_PMRCAP_PMRWBM_MASK		= 0xf,
	NVME_PMRCAP_PMRTO_MASK		= 0xff,
	NVME_PMRCAP_CMSS_MASK		= 0x1,
	NVME_PMRCAP_PMRWMB_MASK		= NVME_PMRCAP_PMRWBM_MASK, /* Deprecated */
	NVME_PMRCAP_PMRTU_500MS		= 0,
	NVME_PMRCAP_PMRTU_60S		= 1,
};

#define NVME_PMRCAP_RDS(pmrcap)		NVME_GET(pmrcap, PMRCAP_RDS)
#define NVME_PMRCAP_WDS(pmrcap)		NVME_GET(pmrcap, PMRCAP_WDS)
#define NVME_PMRCAP_BIR(pmrcap)		NVME_GET(pmrcap, PMRCAP_BIR)
#define NVME_PMRCAP_PMRTU(pmrcap)	NVME_GET(pmrcap, PMRCAP_PMRTU)
#define NVME_PMRCAP_PMRWBM(pmrcap)	NVME_GET(pmrcap, PMRCAP_PMRWBM)
#define NVME_PMRCAP_PMRTO(pmrcap)	NVME_GET(pmrcap, PMRCAP_PMRTO)
#define NVME_PMRCAP_CMSS(pmrcap)	NVME_GET(pmrcap, PMRCAP_CMSS)
#define NVME_PMRCAP_PMRWMB(pmrcap)	NVME_GET(pmrcap, PMRCAP_PMRWMB) /* Deprecated */

/**
 * enum nvme_pmrctl - This field indicates the persistent memory region control
 * @NVME_PMRCTL_EN_SHIFT:	Shift amount to get the enable
 * @NVME_PMRCTL_EN_MASK:	Mask to get the enable
 */
enum nvme_pmrctl {
	NVME_PMRCTL_EN_SHIFT	= 0,
	NVME_PMRCTL_EN_MASK	= 0x1,
};

#define NVME_PMRCTL_EN(pmrctl)		NVME_GET(pmrctl, PMRCTL_EN)

/**
 * enum nvme_pmrsts - This field indicates the persistent memory region status
 * @NVME_PMRSTS_ERR_SHIFT:	Shift amount to get the error
 * @NVME_PMRSTS_NRDY_SHIFT:	Shift amount to get the not ready
 * @NVME_PMRSTS_HSTS_SHIFT:	Shift amount to get the health status
 * @NVME_PMRSTS_CBAI_SHIFT:	Shift amount to get the controller base address invalid
 * @NVME_PMRSTS_ERR_MASK:	Mask to get the error
 * @NVME_PMRSTS_NRDY_MASK:	Mask to get the not ready
 * @NVME_PMRSTS_HSTS_MASK:	Mask to get the health status
 * @NVME_PMRSTS_CBAI_MASK:	Mask to get the controller base address invalid
 */
enum nvme_pmrsts {
	NVME_PMRSTS_ERR_SHIFT		= 0,
	NVME_PMRSTS_NRDY_SHIFT		= 8,
	NVME_PMRSTS_HSTS_SHIFT		= 9,
	NVME_PMRSTS_CBAI_SHIFT		= 12,
	NVME_PMRSTS_ERR_MASK		= 0xff,
	NVME_PMRSTS_NRDY_MASK		= 0x1,
	NVME_PMRSTS_HSTS_MASK		= 0x7,
	NVME_PMRSTS_CBAI_MASK		= 0x1,
};

#define NVME_PMRSTS_ERR(pmrsts)		NVME_GET(pmrsts, PMRSTS_ERR)
#define NVME_PMRSTS_NRDY(pmrsts)	NVME_GET(pmrsts, PMRSTS_NRDY)
#define NVME_PMRSTS_HSTS(pmrsts)	NVME_GET(pmrsts, PMRSTS_HSTS)
#define NVME_PMRSTS_CBAI(pmrsts)	NVME_GET(pmrsts, PMRSTS_CBAI)

/**
 * enum nvme_pmrebs - This field indicates the persistent memory region elasticity buffer size
 * @NVME_PMREBS_PMRSZU_SHIFT:	Shift amount to get the PMR elasticity buffer size units
 * @NVME_PMREBS_RBB_SHIFT:	Shift amount to get the read bypass behavior
 * @NVME_PMREBS_PMRWBZ_SHIFT:	Shift amount to get the PMR elasticity buffer size base
 * @NVME_PMREBS_PMRSZU_MASK:	Mask to get the PMR elasticity buffer size units
 * @NVME_PMREBS_RBB_MASK:	Mask to get the read bypass behavior
 * @NVME_PMREBS_PMRWBZ_MASK:	Mask to get the PMR elasticity buffer size base
 * @NVME_PMREBS_PMRSZU_B:	Bytes
 * @NVME_PMREBS_PMRSZU_1K:	1 KiB
 * @NVME_PMREBS_PMRSZU_1M:	1 MiB
 * @NVME_PMREBS_PMRSZU_1G:	1 GiB
 */
enum nvme_pmrebs {
	NVME_PMREBS_PMRSZU_SHIFT	= 0,
	NVME_PMREBS_RBB_SHIFT		= 4,
	NVME_PMREBS_PMRWBZ_SHIFT	= 8,
	NVME_PMREBS_PMRSZU_MASK		= 0xf,
	NVME_PMREBS_RBB_MASK		= 0x1,
	NVME_PMREBS_PMRWBZ_MASK		= 0xffffff,
	NVME_PMREBS_PMRSZU_B		= NVME_UNIT_B,
	NVME_PMREBS_PMRSZU_1K		= NVME_UNIT_1K,
	NVME_PMREBS_PMRSZU_1M		= NVME_UNIT_1M,
	NVME_PMREBS_PMRSZU_1G		= NVME_UNIT_1G,
};

#define NVME_PMREBS_PMRSZU(pmrebs)	NVME_GET(pmrebs, PMREBS_PMRSZU)
#define NVME_PMREBS_RBB(pmrebs)		NVME_GET(pmrebs, PMREBS_RBB)
#define NVME_PMREBS_PMRWBZ(pmrebs)	NVME_GET(pmrebs, PMREBS_PMRWBZ)

/**
 * nvme_pmr_size() - Calculate size of persistent memory region elasticity
 *		     buffer
 * @pmrebs:	Value from controller register %NVME_REG_PMREBS
 *
 * Return: size of controller persistent memory buffer in bytes
 */
static inline __u64 nvme_pmr_size(__u32 pmrebs)
{
	return ((__u64)NVME_PMREBS_PMRWBZ(pmrebs)) *
		(1ULL << (10 * NVME_PMREBS_PMRSZU(pmrebs)));
}

/**
 * enum nvme_pmrswtp - This field indicates the persistent memory region sustained write throughput
 * @NVME_PMRSWTP_PMRSWTU_SHIFT:	Shift amount to get the PMR sustained write throughput units
 * @NVME_PMRSWTP_PMRSWTV_SHIFT:	Shift amount to get the PMR sustained write throughput
 * @NVME_PMRSWTP_PMRSWTU_MASK:	Mask to get the PMR sustained write throughput units
 * @NVME_PMRSWTP_PMRSWTV_MASK:	Mask to get the PMR sustained write throughput
 * @NVME_PMRSWTP_PMRSWTU_BPS:	Bytes per second
 * @NVME_PMRSWTP_PMRSWTU_KBPS:	1 KiB / s
 * @NVME_PMRSWTP_PMRSWTU_MBPS:	1 MiB / s
 * @NVME_PMRSWTP_PMRSWTU_GBPS:	1 GiB / s
 */
enum nvme_pmrswtp {
	NVME_PMRSWTP_PMRSWTU_SHIFT	= 0,
	NVME_PMRSWTP_PMRSWTV_SHIFT	= 8,
	NVME_PMRSWTP_PMRSWTU_MASK	= 0xf,
	NVME_PMRSWTP_PMRSWTV_MASK	= 0xffffff,
	NVME_PMRSWTP_PMRSWTU_BPS	= NVME_UNIT_B,
	NVME_PMRSWTP_PMRSWTU_KBPS	= NVME_UNIT_1K,
	NVME_PMRSWTP_PMRSWTU_MBPS	= NVME_UNIT_1M,
	NVME_PMRSWTP_PMRSWTU_GBPS	= NVME_UNIT_1G,
};

#define NVME_PMRSWTP_PMRSWTU(pmrswtp)	NVME_GET(pmrswtp, PMRSWTP_PMRSWTU)
#define NVME_PMRSWTP_PMRSWTV(pmrswtp)	NVME_GET(pmrswtp, PMRSWTP_PMRSWTU)

/**
 * nvme_pmr_throughput() - Calculate throughput of persistent memory buffer
 * @pmrswtp:	Value from controller register %NVME_REG_PMRSWTP
 *
 * Return: throughput of controller persistent memory buffer in bytes/second
 */
static inline __u64 nvme_pmr_throughput(__u32 pmrswtp)
{
	return ((__u64)NVME_PMRSWTP_PMRSWTV(pmrswtp)) *
		(1ULL << (10 * NVME_PMRSWTP_PMRSWTU(pmrswtp)));
}

/**
 * enum nvme_pmrmsc - This field indicates the persistent memory region memory space control
 * @NVME_PMRMSC_CMSE_SHIFT:	Shift amount to get the controller memory space enable
 * @NVME_PMRMSC_CBA_SHIFT:	Shift amount to get the controller base address
 * @NVME_PMRMSC_CMSE_MASK:	Mask to get the controller memory space enable
 */
enum nvme_pmrmsc {
	NVME_PMRMSC_CMSE_SHIFT	= 1,
	NVME_PMRMSC_CBA_SHIFT	= 12,
	NVME_PMRMSC_CMSE_MASK	= 0x1,
};
#define NVME_PMRMSC_CBA_MASK	0xfffffffffffffULL

#define NVME_PMRMSC_CMSE(pmrmsc)	NVME_GET(pmrmsc, PMRMSC_CMSE)
#define NVME_PMRMSC_CBA(pmrmsc)		NVME_GET(pmrmsc, PMRMSC_CBA)

/**
 * struct nvme_cdp_change_event - CDP Change Event Data Format (Event Type 0Fh)
 * @ps:		Personality Status, see &enum nvme_cdp_change_event_ps.
 * @perid:	Personality Identifier of the personality whose settings a Set
 *		Features command requested to change, see &enum
 *		nvme_personality_identifier.
 * @rsvd2:	Reserved
 * @ped:	Personality Event Data: the data buffer of the Set Features
 *		command corresponding to @perid, if any.
 */
struct nvme_cdp_change_event {
	__u8	ps;
	__u8	perid;
	__u8	rsvd2[10];
	__u8	ped[];
};

/**
 * enum nvme_cdp_change_event_ps - CDP Change Event - Personality Status
 * @NVME_CDP_CHANGE_EVENT_PS_CDPCE:  CDP Change Error: If the change to the
 *				     settings of the specified personality was
 *				     successful, then this bit is cleared to
 *				     '0'; otherwise, this bit is set to '1'.
 * @NVME_CDP_CHANGE_EVENT_PS_CDPRFS: CDP Requested Freeze State: If the
 *				     personality was requested to be frozen,
 *				     then this bit is set to '1'; otherwise,
 *				     this bit is cleared to '0'.
 */
enum nvme_cdp_change_event_ps {
	NVME_CDP_CHANGE_EVENT_PS_CDPCE	= 1 << 0,
	NVME_CDP_CHANGE_EVENT_PS_CDPRFS	= 1 << 1,
};

/**
 * enum nvme_personality_identifier - Personality Identifier List
 * @NVME_PERID_MFG_DEFAULT:		Manufacturing Default Personality
 * @NVME_PERID_SECURITY:		Security Personality
 * @NVME_PERID_LOCKDOWN_PERSISTENCE:	Lockdown Persistence Personality, see
 *					&enum nvme_lockdown_persistence_cdw11
 *					and &enum
 *					nvme_lockdown_persistence_cqe_dw1
 * @NVME_PERID_REVERT_MFG_SETTINGS:	Revert to Subsystem Manufacturing
 *					Settings Personality: reverts all
 *					supported Features (other than CDP
 *					itself), restorable log pages, and
 *					vendor specific settings to their
 *					manufacturing default content for the
 *					current active firmware image. Uses no
 *					data buffer; requires an NVM Subsystem
 *					Reset (see &enum
 *					nvme_personality_mrstt) to take effect.
 * @NVME_PERID_ALL:			All Personalities
 */
enum nvme_personality_identifier {
	NVME_PERID_MFG_DEFAULT		= 0x00,
	NVME_PERID_SECURITY		= 0x01,
	NVME_PERID_LOCKDOWN_PERSISTENCE	= 0x02,
	NVME_PERID_REVERT_MFG_SETTINGS	= 0x03,
	NVME_PERID_ALL			= 0xff,
};

/**
 * enum nvme_personality_mrstt - Personality Properties - Minimum Required
 *				  Reset Type (MRSTT)
 * @NVME_PERSONALITY_MRSTT_NONE:		No reset required
 * @NVME_PERSONALITY_MRSTT_CTRL_RESET:		Controller Level Reset required
 * @NVME_PERSONALITY_MRSTT_LIMITED_CTRL_RESET:	Controller Level Reset other
 *						than one initiated by a
 *						Controller Reset required
 * @NVME_PERSONALITY_MRSTT_NVM_SUBSYSTEM_RESET: NVM Subsystem Reset required
 * @NVME_PERSONALITY_MRSTT_POWER_CYCLE:	Main power cycle required
 */
enum nvme_personality_mrstt {
	NVME_PERSONALITY_MRSTT_NONE			= 0x00,
	NVME_PERSONALITY_MRSTT_CTRL_RESET		= 0x01,
	NVME_PERSONALITY_MRSTT_LIMITED_CTRL_RESET	= 0x02,
	NVME_PERSONALITY_MRSTT_NVM_SUBSYSTEM_RESET	= 0x03,
	NVME_PERSONALITY_MRSTT_POWER_CYCLE		= 0x04,
};

/**
 * enum nvme_personality_aus - Personality Properties - Authenticated
 *			       Unfreeze Support (AUS)
 * @NVME_PERSONALITY_AUS_PCAS: Physical Credential Authentication Support
 * @NVME_PERSONALITY_AUS_PKAS: Programmable Key Authentication Support
 */
enum nvme_personality_aus {
	NVME_PERSONALITY_AUS_PCAS	= 1 << 0,
	NVME_PERSONALITY_AUS_PKAS	= 1 << 1,
};

/**
 * enum nvme_personality_attrs - Personality Properties - Personality
 *				  Attributes
 * @NVME_PERSONALITY_ATTRS_PSCUDE: Personality Settings Change User Data
 *				    Effect
 */
enum nvme_personality_attrs {
	NVME_PERSONALITY_ATTRS_PSCUDE	= 1 << 0,
};

/**
 * enum nvme_lba_status_lbars - LBA Range Status (LBARS), used with the
 *				 &struct nvme_lba_status_desc.status field.
 * @NVME_LBA_STATUS_LBARS_SHIFT:	Shift amount to get the value of LBARS
 * @NVME_LBA_STATUS_LBARS_MASK:	Mask to get the value of LBARS
 * @NVME_LBA_STATUS_LBARS_MAY_ERR:	Each logical block may report Unrecovered
 *					Read Error status, be a logical block
 *					most recently written by a Write
 *					Uncorrectable command, or be read
 *					successfully. Used with ATYPE 10h/11h.
 * @NVME_LBA_STATUS_LBARS_ERR:		Each logical block may report
 *					Unrecovered Read Error status or be a
 *					logical block most recently written by
 *					a Write Uncorrectable command. Used
 *					with ATYPE 10h/11h.
 * @NVME_LBA_STATUS_LBARS_ALLOCATED:	One or more of the reported logical
 *					blocks are allocated. Used with
 *					ATYPE 02h.
 * @NVME_LBA_STATUS_LBARS_WRITE_UNC:	Each logical block was most recently
 *					written by a Write Uncorrectable
 *					command. Used with ATYPE 10h/11h.
 */
enum nvme_lba_status_lbars {
	NVME_LBA_STATUS_LBARS_SHIFT		= 0,
	NVME_LBA_STATUS_LBARS_MASK		= 0x7,
	NVME_LBA_STATUS_LBARS_MAY_ERR		= 0x0,
	NVME_LBA_STATUS_LBARS_ERR		= 0x1,
	NVME_LBA_STATUS_LBARS_ALLOCATED	= 0x2,
	NVME_LBA_STATUS_LBARS_WRITE_UNC	= 0x3,
};

#define NVME_LBA_STATUS_LBARS(status)	NVME_GET(status, LBA_STATUS_LBARS)

/**
 * struct nvme_lba_status_desc - LBA Status Descriptor Entry
 * @dslba:	Descriptor Starting LBA
 * @nlb:	Number of Logical Blocks
 * @rsvd12:	Reserved
 * @status:	Additional status about this LBA range, see
 *		&enum nvme_lba_status_lbars
 * @rsvd14:	Reserved
 */
struct nvme_lba_status_desc {
	__le64	dslba;
	__le32	nlb;
	__u8	rsvd12;
	__u8	status;
	__u8	rsvd14[2];
};

/**
 * struct nvme_lba_status - LBA Status Descriptor List
 * @nlsd:	Number of LBA Status Descriptors
 * @cmpc:	Completion Condition
 * @rsvd5:	Reserved
 * @descs:	LBA status descriptor Entry
 */
struct nvme_lba_status {
	__le32	nlsd;
	__u8	cmpc;
	__u8	rsvd5[3];
	struct nvme_lba_status_desc descs[];
};

/**
 * enum nvme_lba_status_cmpc - Get LBA Status Command Completion Condition
 * @NVME_LBA_STATUS_CMPC_NO_CMPC:	No indication of the completion condition
 * @NVME_LBA_STATUS_CMPC_INCOMPLETE:	Command completed, but additional LBA Status
 *					Descriptor Entries are available to transfer
 *					or scan did not complete (if ATYPE = 10h)
 * @NVME_LBA_STATUS_CMPC_COMPLETE:	Completed the specified action over the number
 *					of LBAs specified in the Range Length field and
 *					transferred all available LBA Status Descriptors
 */
enum nvme_lba_status_cmpc {
	NVME_LBA_STATUS_CMPC_NO_CMPC	= 0x0,
	NVME_LBA_STATUS_CMPC_INCOMPLETE	= 0x1,
	NVME_LBA_STATUS_CMPC_COMPLETE	= 0x2,
};

/**
 * struct nvme_streams_directive_params -  Streams Directive - Return Parameters Data Structure
 * @msl:	Max Streams Limit
 * @nssa:	NVM Subsystem Streams Available
 * @nsso:	NVM Subsystem Streams Open
 * @nssc:	NVM Subsystem Stream Capability
 * @rsvd:	Reserved
 * @sws:	Stream Write Size
 * @sgs:	Stream Granularity Size
 * @nsa:	Namespace Streams Allocated
 * @nso:	Namespace Streams Open
 * @rsvd2:	Reserved
 */
struct nvme_streams_directive_params {
	__le16	msl;
	__le16	nssa;
	__le16	nsso;
	__u8	nssc;
	__u8	rsvd[9];
	__le32	sws;
	__le16	sgs;
	__le16	nsa;
	__le16	nso;
	__u8	rsvd2[6];
};

/**
 * struct nvme_streams_directive_status - Streams Directive - Get Status Data Structure
 * @osc: Open Stream Count
 * @sid: Stream Identifier
 */
struct nvme_streams_directive_status {
	__le16	osc;
	__le16	sid[];
};

/**
 * enum nvme_directive_types - Directives Supported or Enabled
 * @NVME_ID_DIR_ID_BIT: Identify directive is supported
 * @NVME_ID_DIR_SD_BIT: Streams directive is supported
 * @NVME_ID_DIR_DP_BIT: Direct Placement directive is supported
 */
enum nvme_directive_types {
	NVME_ID_DIR_ID_BIT	= 0,
	NVME_ID_DIR_SD_BIT	= 1,
	NVME_ID_DIR_DP_BIT	= 2,
};

/**
 * enum nvme_ae_type - Asynchronous Event Type
 * @NVME_AER_ERROR:	Error event
 * @NVME_AER_SMART:	SMART / Health Status event
 * @NVME_AER_NOTICE:	Notice event
 * @NVME_AER_IMMEDIATE:	Immediate
 * @NVME_AER_ONESHOT:	One-Shot
 * @NVME_AER_CSS:	NVM Command Set Specific events
 * @NVME_AER_VS:	Vendor Specific event
 */
enum nvme_ae_type {
	NVME_AER_ERROR				= 0,
	NVME_AER_SMART				= 1,
	NVME_AER_NOTICE				= 2,
	NVME_AER_IMMEDIATE			= 3,
	NVME_AER_ONESHOT			= 4,
	NVME_AER_CSS				= 6,
	NVME_AER_VS				= 7,
};

/**
 * enum nvme_ae_info_error - Asynchronous Event Information - Error Status
 * @NVME_AER_ERROR_INVALID_DB_REG:		Write to Invalid Doorbell Register
 * @NVME_AER_ERROR_INVALID_DB_VAL:		Invalid Doorbell Write Value
 * @NVME_AER_ERROR_DIAG_FAILURE:		Diagnostic Failure
 * @NVME_AER_ERROR_PERSISTENT_INTERNAL_ERROR:	Persistent Internal Error
 * @NVME_AER_ERROR_TRANSIENT_INTERNAL_ERROR:	Transient Internal Error
 * @NVME_AER_ERROR_FW_IMAGE_LOAD_ERROR:		Firmware Image Load Error
 */
enum nvme_ae_info_error {
	NVME_AER_ERROR_INVALID_DB_REG			= 0x00,
	NVME_AER_ERROR_INVALID_DB_VAL			= 0x01,
	NVME_AER_ERROR_DIAG_FAILURE			= 0x02,
	NVME_AER_ERROR_PERSISTENT_INTERNAL_ERROR	= 0x03,
	NVME_AER_ERROR_TRANSIENT_INTERNAL_ERROR		= 0x04,
	NVME_AER_ERROR_FW_IMAGE_LOAD_ERROR		= 0x05,
};

/**
 * enum nvme_ae_info_smart - Asynchronous Event Information - SMART / Health Status
 * @NVME_AER_SMART_SUBSYSTEM_RELIABILITY:	NVM subsystem Reliability
 * @NVME_AER_SMART_TEMPERATURE_THRESHOLD:	Temperature Threshold
 * @NVME_AER_SMART_SPARE_THRESHOLD:		Spare Below Threshold
 */
enum nvme_ae_info_smart {
	NVME_AER_SMART_SUBSYSTEM_RELIABILITY		= 0x00,
	NVME_AER_SMART_TEMPERATURE_THRESHOLD		= 0x01,
	NVME_AER_SMART_SPARE_THRESHOLD			= 0x02,
};

/**
 * enum nvme_ae_info_css_nvm - Asynchronous Event Information - I/O Command Specific Status
 * @NVME_AER_CSS_NVM_RESERVATION:			Reservation Log Page Available
 * @NVME_AER_CSS_NVM_SANITIZE_COMPLETED:		Sanitize Operation Completed
 * @NVME_AER_CSS_NVM_UNEXPECTED_SANITIZE_DEALLOC:	Sanitize Operation Completed
 *							With Unexpected Deallocation
 */
enum nvme_ae_info_css_nvm {
	NVME_AER_CSS_NVM_RESERVATION			= 0x00,
	NVME_AER_CSS_NVM_SANITIZE_COMPLETED		= 0x01,
	NVME_AER_CSS_NVM_UNEXPECTED_SANITIZE_DEALLOC	= 0x02,
};

/**
 * enum nvme_ae_info_notice - Asynchronous Event Information - Notice
 * @NVME_AER_NOTICE_ATTACHED_NS_CHANGED:	Attached Namespace Attribute Changed
 * @NVME_AER_NOTICE_FW_ACT_STARTING:	Firmware Activation Starting
 * @NVME_AER_NOTICE_TELEMETRY:		Telemetry Log Changed
 * @NVME_AER_NOTICE_ANA:		Asymmetric Namespace Access Change
 * @NVME_AER_NOTICE_PL_EVENT:		Predictable Latency Event Aggregate Log Change
 * @NVME_AER_NOTICE_LBA_STATUS_ALERT:	LBA Status Information Alert
 * @NVME_AER_NOTICE_EG_EVENT:		Endurance Group Event Aggregate Log Page Change
 * @NVME_AER_NOTICE_RATE_LIMITING_CFG_CHANGE:	Rate Limiting Configuration Change
 * @NVME_AER_NOTICE_ZONE_DESC_CHANGED:	Zone Descriptor Changed (Zoned Namespace
 *					Command Set specific)
 * @NVME_AER_NOTICE_DISC_CHANGED:	Discovery Log Page Change
 */
enum nvme_ae_info_notice {
	NVME_AER_NOTICE_ATTACHED_NS_CHANGED		= 0x00,
	NVME_AER_NOTICE_FW_ACT_STARTING			= 0x01,
	NVME_AER_NOTICE_TELEMETRY			= 0x02,
	NVME_AER_NOTICE_ANA				= 0x03,
	NVME_AER_NOTICE_PL_EVENT			= 0x04,
	NVME_AER_NOTICE_LBA_STATUS_ALERT		= 0x05,
	NVME_AER_NOTICE_EG_EVENT			= 0x06,
	NVME_AER_NOTICE_RATE_LIMITING_CFG_CHANGE	= 0x0a,
	NVME_AER_NOTICE_ZONE_DESC_CHANGED		= 0xef,
	NVME_AER_NOTICE_DISC_CHANGED			= 0xf0,
};


/**
 * enum nvme_cross_ctrl_reset_cdw10 - Cross-Controller Reset - Command
 *				       Dword 10
 * @NVME_CROSS_CTRL_RESET_CDW10_ICID_SHIFT: Shift amount to set Impacted
 *					     Controller ID (ICID)
 * @NVME_CROSS_CTRL_RESET_CDW10_ICID_MASK:  Mask to set ICID
 * @NVME_CROSS_CTRL_RESET_CDW10_CIU_SHIFT:  Shift amount to set Controller
 *					     Instance Uniquifier (CIU)
 * @NVME_CROSS_CTRL_RESET_CDW10_CIU_MASK:   Mask to set CIU
 */
enum nvme_cross_ctrl_reset_cdw10 {
	NVME_CROSS_CTRL_RESET_CDW10_ICID_SHIFT	= 0,
	NVME_CROSS_CTRL_RESET_CDW10_ICID_MASK	= 0xffff,
	NVME_CROSS_CTRL_RESET_CDW10_CIU_SHIFT	= 16,
	NVME_CROSS_CTRL_RESET_CDW10_CIU_MASK	= 0xff,
};

/**
 * enum nvme_cross_ctrl_reset_cqe_dw0 - Cross-Controller Reset Command -
 *					 Completion Queue Entry Dword 0
 * @NVME_CROSS_CTRL_RESET_CQE_IRS:  Immediate Reset Successful (IRS)
 * @NVME_CROSS_CTRL_RESET_CQE_V:    Validated (V). Undefined if IRS is
 *				    cleared to '0'.
 * @NVME_CROSS_CTRL_RESET_CQE_CLRI: Controller Level Reset Initiated (CLRI).
 *				    Undefined if IRS is cleared to '0'.
 */
enum nvme_cross_ctrl_reset_cqe_dw0 {
	NVME_CROSS_CTRL_RESET_CQE_IRS	= 1 << 0,
	NVME_CROSS_CTRL_RESET_CQE_V	= 1 << 1,
	NVME_CROSS_CTRL_RESET_CQE_CLRI	= 1 << 2,
};

/**
 * enum nvme_cross_ctrl_reset_lsp - Cross-Controller Reset Log Specific
 *				     Parameter Field
 * @NVME_CROSS_CTRL_RESET_LSP_RMC: Remove Completed (RMC)
 */
enum nvme_cross_ctrl_reset_lsp {
	NVME_CROSS_CTRL_RESET_LSP_RMC	= 1 << 0,
};

/**
 * enum nvme_fabric_zoning_recv_cdw12 - Fabric Zoning Receive - Command
 *					 Dword 12
 * @NVME_FABRIC_ZONING_RECV_CDW12_NUMD_SHIFT: Shift amount to set Number of
 *					       Dwords (NUMD)
 * @NVME_FABRIC_ZONING_RECV_CDW12_NUMD_MASK:  Mask to set NUMD
 * @NVME_FABRIC_ZONING_RECV_CDW12_ZDKC:	     ZDK Context (ZDKC)
 */
enum nvme_fabric_zoning_recv_cdw12 {
	NVME_FABRIC_ZONING_RECV_CDW12_NUMD_SHIFT	= 0,
	NVME_FABRIC_ZONING_RECV_CDW12_NUMD_MASK	= 0xfffffff,
	NVME_FABRIC_ZONING_RECV_CDW12_ZDKC		= 1 << 28,
};

/**
 * enum nvme_fabric_zoning_recv_cqe_dw0 - Fabric Zoning Receive - Completion
 *					   Queue Entry Dword 0
 * @NVME_FABRIC_ZONING_RECV_CQE_LF: Last Fragment (LF)
 */
enum nvme_fabric_zoning_recv_cqe_dw0 {
	NVME_FABRIC_ZONING_RECV_CQE_LF	= 1 << 31,
};

/**
 * enum nvme_fabric_zoning_send_cdw12 - Fabric Zoning Send - Command
 *					 Dword 12
 * @NVME_FABRIC_ZONING_SEND_CDW12_NUMD_SHIFT: Shift amount to set Number of
 *					       Dwords (NUMD)
 * @NVME_FABRIC_ZONING_SEND_CDW12_NUMD_MASK:  Mask to set NUMD
 * @NVME_FABRIC_ZONING_SEND_CDW12_ZDKC:	     ZDK Context (ZDKC)
 * @NVME_FABRIC_ZONING_SEND_CDW12_LF:	     Last Fragment (LF)
 */
enum nvme_fabric_zoning_send_cdw12 {
	NVME_FABRIC_ZONING_SEND_CDW12_NUMD_SHIFT	= 0,
	NVME_FABRIC_ZONING_SEND_CDW12_NUMD_MASK	= 0xfffffff,
	NVME_FABRIC_ZONING_SEND_CDW12_ZDKC		= 1 << 28,
	NVME_FABRIC_ZONING_SEND_CDW12_LF		= 1 << 31,
};

/**
 * enum nvme_manage_export_nvms_recv_sel - Manage Exported NVM Subsystem
 *		       Receive - Select (SEL)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_CREATE:	    Create Exported NVM
 *						    Subsystem
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_SUBSYSTEMS: List Exported NVM
 *						    Subsystems
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_NAMESPACES: List Exported
 *						    Namespaces
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_CONTROLLERS: List Exported
 *						    Controllers (message-based
 *						    transports only)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_PORTS: List Exported Ports
 *						    (memory-based transports
 *						    only)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_SEL_GET_CONFIG_STATE: Get Exported NVM
 *						    Subsystem Configuration
 *						    State
 */
enum nvme_manage_export_nvms_recv_sel {
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_CREATE		= 0x00,
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_SUBSYSTEMS	= 0x01,
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_NAMESPACES	= 0x02,
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_CONTROLLERS	= 0x03,
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_LIST_PORTS		= 0x04,
	NVME_MANAGE_EXPORT_NVMS_RECV_SEL_GET_CONFIG_STATE	= 0x05,
};

/**
 * enum nvme_manage_export_nvms_recv_cdw10 - Manage Exported NVM Subsystem
 *		       Receive - Command Dword 10
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_SEL_SHIFT:  Shift amount to set Select
 *						    (SEL), see &enum
 *						    nvme_manage_export_nvms_recv_sel
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_SEL_MASK:   Mask to set SEL
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOS_SHIFT:  Shift amount to set
 *						    Management Operation
 *						    Specific (MOS)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOS_MASK:   Mask to set MOS
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOSE_SHIFT: Shift amount to set
 *						    Management Operation
 *						    Specific Extended (MOSE)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOSE_MASK:  Mask to set MOSE
 */
enum nvme_manage_export_nvms_recv_cdw10 {
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_SEL_SHIFT	= 0,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_SEL_MASK	= 0xff,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOS_SHIFT	= 8,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOS_MASK	= 0xff,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOSE_SHIFT	= 16,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW10_MOSE_MASK	= 0xffff,
};

/**
 * enum nvme_manage_export_nvms_recv_cdw14 - Manage Exported NVM Subsystem
 *		       Receive - Command Dword 14
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW14_MOSI_SHIFT: Shift amount to set
 *						    Management Operation
 *						    Specific Identifier (MOSI)
 * @NVME_MANAGE_EXPORT_NVMS_RECV_CDW14_MOSI_MASK:  Mask to set MOSI
 */
enum nvme_manage_export_nvms_recv_cdw14 {
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW14_MOSI_SHIFT	= 16,
	NVME_MANAGE_EXPORT_NVMS_RECV_CDW14_MOSI_MASK	= 0xffff,
};

/**
 * enum nvme_export_nvms_create_cdw11 - Manage Exported NVM Subsystem Receive
 *		       - Create Exported NVM Subsystem - Command Dword 11
 * @NVME_EXPORT_NVMS_CREATE_CDW11_ENSTI_SHIFT: Shift amount to set Exported
 *		       NVM Subsystem Template Index (ENSTI), see the Identify
 *		       CNS value %NVME_IDENTIFY_CNS_EXPORTED_NVM_SUBSYS_TEMPLATE_UUID_LIST
 * @NVME_EXPORT_NVMS_CREATE_CDW11_ENSTI_MASK:  Mask to set ENSTI
 * @NVME_EXPORT_NVMS_CREATE_CDW11_TR:	       Template Required (TR)
 */
enum nvme_export_nvms_create_cdw11 {
	NVME_EXPORT_NVMS_CREATE_CDW11_ENSTI_SHIFT	= 0,
	NVME_EXPORT_NVMS_CREATE_CDW11_ENSTI_MASK	= 0xff,
	NVME_EXPORT_NVMS_CREATE_CDW11_TR		= 1 << 31,
};

/**
 * enum nvme_export_nvms_create_mos - Manage Exported NVM Subsystem Receive -
 *		       Create Exported NVM Subsystem - Management Operation
 *		       Specific (MOS) field, message-based transports only
 * @NVME_EXPORT_NVMS_CREATE_MOS_RA: Restricted Access (RA)
 */
enum nvme_export_nvms_create_mos {
	NVME_EXPORT_NVMS_CREATE_MOS_RA	= 1 << 0,
};

/**
 * enum nvme_export_nvms_create_cqe_dw0 - Manage Exported NVM Subsystem
 *		       Receive - Create Exported NVM Subsystem - Completion
 *		       Queue Entry Dword 0
 * @NVME_EXPORT_NVMS_CREATE_CQE_ESUBID_SHIFT: Shift amount to get Exported
 *		       NVM Subsystem Identifier (ESUBID)
 * @NVME_EXPORT_NVMS_CREATE_CQE_ESUBID_MASK:  Mask to get ESUBID
 */
enum nvme_export_nvms_create_cqe_dw0 {
	NVME_EXPORT_NVMS_CREATE_CQE_ESUBID_SHIFT	= 0,
	NVME_EXPORT_NVMS_CREATE_CQE_ESUBID_MASK		= 0xffff,
};

#define NVME_EXPORT_NVMS_CREATE_CQE_ESUBID(dw0) \
	NVME_GET(dw0, EXPORT_NVMS_CREATE_CQE_ESUBID)

/**
 * struct nvme_exported_nvm_subsys_create_data - Create Exported NVM
 *		       Subsystem Data Buffer
 * @esubnqn:	Exported NVM Subsystem NQN (ESUBNQN): the host may leave this
 *		field cleared to request an NQN be assigned by the
 *		controller; the assigned/confirmed NQN is returned in this
 *		same buffer on successful completion.
 */
struct nvme_exported_nvm_subsys_create_data {
	__u8	esubnqn[256];
};

/**
 * struct nvme_exported_nvm_subsys_descriptor - Exported NVM Subsystem
 *		       Descriptor
 * @esubnqn:	Exported NVM Subsystem NQN (ESUBNQN)
 * @rsvd256:	Reserved
 * @esubid:	Exported NVM Subsystem Identifier (ESUBID)
 */
struct nvme_exported_nvm_subsys_descriptor {
	__u8	esubnqn[256];
	__u8	rsvd256[2];
	__le16	esubid;
};

/**
 * struct nvme_exported_nvm_subsys_list - Exported NVM Subsystems List Data
 *		       Structure, returned by the Manage Exported NVM
 *		       Subsystem Receive command's List Exported NVM
 *		       Subsystems management operation
 * @n:		Number of Exported NVM Subsystem Descriptors (N)
 * @rsvd2:	Reserved
 * @gn:		Generation Number (GN)
 * @entries:	Exported NVM Subsystem Descriptor list, see &struct
 *		nvme_exported_nvm_subsys_descriptor
 */
struct nvme_exported_nvm_subsys_list {
	__le16	n;
	__u8	rsvd2;
	__u8	gn;
	struct nvme_exported_nvm_subsys_descriptor entries[];
};

/**
 * struct nvme_exported_ns_descriptor - Exported Namespace Descriptor
 * @ensid:	Exported Namespace ID (ENSID)
 * @unsid:	Underlying Namespace ID (UNSID)
 */
struct nvme_exported_ns_descriptor {
	__le32	ensid;
	__le32	unsid;
};

/**
 * struct nvme_exported_ns_list - Exported Namespace List Data Structure,
 *		       returned by the Manage Exported NVM Subsystem Receive
 *		       command's List Exported Namespaces management
 *		       operation
 * @n:		Number of Exported Namespaces (N)
 * @rsvd2:	Reserved
 * @gn:		Generation Number (GN)
 * @rsvd4:	Reserved
 * @entries:	Exported Namespace Descriptor list, see &struct
 *		nvme_exported_ns_descriptor
 */
struct nvme_exported_ns_list {
	__le16	n;
	__u8	rsvd2;
	__u8	gn;
	__u8	rsvd4[4];
	struct nvme_exported_ns_descriptor entries[];
};

/**
 * struct nvme_exported_ctrl_descriptor - Exported Controller Descriptor
 * @ecntlid:	Exported Controller Identifier (ECNTLID)
 * @cntlid:	Controller Identifier (CNTLID) of the associated Underlying
 *		Controller
 */
struct nvme_exported_ctrl_descriptor {
	__le16	ecntlid;
	__le16	cntlid;
};

/**
 * struct nvme_exported_ctrl_list - Exported Controller List Data Structure,
 *		       returned by the Manage Exported NVM Subsystem Receive
 *		       command's List Exported Controllers management
 *		       operation (message-based transports only)
 * @n:		Number of Exported Controllers (N)
 * @rsvd2:	Reserved
 * @gn:		Generation Number (GN)
 * @entries:	Exported Controller Descriptor list, see &struct
 *		nvme_exported_ctrl_descriptor
 */
struct nvme_exported_ctrl_list {
	__le16	n;
	__u8	rsvd2;
	__u8	gn;
	struct nvme_exported_ctrl_descriptor entries[];
};

/**
 * struct nvme_exported_port_descriptor - Exported Port Descriptor
 * @epid:	Exported Port ID (EPID)
 * @pidud:	Port ID of the Underlying Port (PIDUD)
 * @rsvd4:	Reserved
 * @trsvcid:	Transport Service ID (TRSVCID), ASCII string
 */
struct nvme_exported_port_descriptor {
	__le16	epid;
	__le16	pidud;
	__u8	rsvd4[4];
	__u8	trsvcid[32];
};

/**
 * struct nvme_exported_port_list - Exported Ports List Data Structure,
 *		       returned by the Manage Exported NVM Subsystem Receive
 *		       command's List Exported Ports management operation
 *		       (memory-based transports only)
 * @n:		Number of Exported Ports (N)
 * @rsvd2:	Reserved
 * @entries:	Exported Port Descriptor list, see &struct
 *		nvme_exported_port_descriptor
 */
struct nvme_exported_port_list {
	__le16	n;
	__u8	rsvd2[6];
	struct nvme_exported_port_descriptor entries[];
};

/**
 * enum nvme_manage_export_ns_sel - Manage Exported Namespace - Select (SEL)
 * @NVME_MANAGE_EXPORT_NS_SEL_ASSOCIATE:    Associate Namespace
 * @NVME_MANAGE_EXPORT_NS_SEL_DISASSOCIATE: Disassociate Namespace
 */
enum nvme_manage_export_ns_sel {
	NVME_MANAGE_EXPORT_NS_SEL_ASSOCIATE	= 0x01,
	NVME_MANAGE_EXPORT_NS_SEL_DISASSOCIATE	= 0x02,
};

/**
 * enum nvme_manage_export_ns_cdw10 - Manage Exported Namespace - Command
 *		       Dword 10
 * @NVME_MANAGE_EXPORT_NS_CDW10_SEL_SHIFT: Shift amount to set Select (SEL),
 *		       see &enum nvme_manage_export_ns_sel
 * @NVME_MANAGE_EXPORT_NS_CDW10_SEL_MASK:  Mask to set SEL
 * @NVME_MANAGE_EXPORT_NS_CDW10_MOS_SHIFT: Shift amount to set Management
 *		       Operation Specific (MOS)
 * @NVME_MANAGE_EXPORT_NS_CDW10_MOS_MASK:  Mask to set MOS
 */
enum nvme_manage_export_ns_cdw10 {
	NVME_MANAGE_EXPORT_NS_CDW10_SEL_SHIFT	= 0,
	NVME_MANAGE_EXPORT_NS_CDW10_SEL_MASK	= 0xff,
	NVME_MANAGE_EXPORT_NS_CDW10_MOS_SHIFT	= 8,
	NVME_MANAGE_EXPORT_NS_CDW10_MOS_MASK	= 0xff,
};

/**
 * enum nvme_manage_export_ns_cdw14 - Manage Exported Namespace - Command
 *		       Dword 14
 * @NVME_MANAGE_EXPORT_NS_CDW14_ESUBIDV: Exported NVM Subsystem Identifier
 *		       Valid (ESUBIDV)
 * @NVME_MANAGE_EXPORT_NS_CDW14_ESUBID_SHIFT: Shift amount to set Exported
 *		       NVM Subsystem Identifier (ESUBID), used if ESUBIDV is
 *		       set
 * @NVME_MANAGE_EXPORT_NS_CDW14_ESUBID_MASK: Mask to set ESUBID
 */
enum nvme_manage_export_ns_cdw14 {
	NVME_MANAGE_EXPORT_NS_CDW14_ESUBIDV		= 1 << 7,
	NVME_MANAGE_EXPORT_NS_CDW14_ESUBID_SHIFT	= 16,
	NVME_MANAGE_EXPORT_NS_CDW14_ESUBID_MASK		= 0xffff,
};

/**
 * struct nvme_associate_ns_data - Associate Namespace Data Structure
 * @pad:	Padding (PAD), shall be cleared to 0h
 * @ensid:	Exported Namespace ID (ENSID) to associate
 * @ensnqn:	Exported NVM Subsystem NQN (ENSNQN). Ignored for a
 *		memory-based controller, or if ESUBIDV is set.
 * @unsid:	Underlying Namespace ID (UNSID) to associate with @ensid
 * @uctrlid:	Underlying Controller ID (UCTRLID). Ignored for a
 *		memory-based controller.
 * @unsnqn:	Underlying NVM Subsystem NQN (UNSNQN). Ignored for a
 *		memory-based controller.
 * @rsvd554:	Reserved
 */
struct nvme_associate_ns_data {
	__u8	pad[32];
	__le32	ensid;
	__u8	ensnqn[256];
	__le32	unsid;
	__le16	uctrlid;
	__u8	unsnqn[256];
	__u8	rsvd554[22];
};

/**
 * struct nvme_disassociate_ns_data - Disassociate Namespace Data Structure
 * @pad:	Padding (PAD), shall be cleared to 0h
 * @ensid:	Exported Namespace ID (ENSID) to disassociate
 * @ensnqn:	Exported NVM Subsystem NQN (ENSNQN). Ignored for a
 *		memory-based controller, or if ESUBIDV is set.
 * @rsvd292:	Reserved
 */
struct nvme_disassociate_ns_data {
	__u8	pad[32];
	__le32	ensid;
	__u8	ensnqn[256];
	__u8	rsvd292[28];
};

/**
 * enum nvme_export_nvms_change_access_mode_mos - Manage Exported NVM
 *		       Subsystem Send - Change Access Mode - Management
 *		       Operation Specific (MOS) field, message-based
 *		       transports only
 * @NVME_EXPORT_NVMS_CHANGE_ACCESS_MODE_MOS_RA: Restricted Access (RA)
 */
enum nvme_export_nvms_change_access_mode_mos {
	NVME_EXPORT_NVMS_CHANGE_ACCESS_MODE_MOS_RA	= 1 << 0,
};

/**
 * struct nvme_exported_subsys_mgmt_host_entry - Host Entry Data Structure,
 *		       used by the Manage Exported NVM Subsystem Send Grant
 *		       Host Access and Revoke Host Access operations
 * @rsvd0:	Reserved
 * @hostid:	Host Identifier (HOSTID)
 * @hostnqn:	Host NVMe Qualified Name (HOSTNQN)
 * @rsvd280:	Reserved
 */
struct nvme_exported_subsys_mgmt_host_entry {
	__u8	rsvd0[8];
	__u8	hostid[16];
	__u8	hostnqn[256];
	__u8	rsvd280[40];
};

/**
 * struct nvme_exported_subsys_mgmt_subsys_entry - Exported NVM Subsystem
 *		       Entry Data Structure, used by the Manage Exported NVM
 *		       Subsystem Send Grant Host Access and Revoke Host
 *		       Access operations
 * @rsvd0:	Reserved
 * @subnqn:	NVM Subsystem NVMe Qualified Name (SUBNQN) of an Exported NVM
 *		Subsystem
 * @pidup:	Port ID of the Underlying Port (PIDUP)
 * @rsvd282:	Reserved
 */
struct nvme_exported_subsys_mgmt_subsys_entry {
	__u8	rsvd0[24];
	__u8	subnqn[256];
	__le16	pidup;
	__u8	rsvd282[38];
};

/**
 * struct nvme_exported_subsys_mgmt_data - Subsystem Management Data
 *		       Structure, used by the Manage Exported NVM Subsystem
 *		       Send Grant Host Access and Revoke Host Access
 *		       operations
 * @rsvd0:	Reserved
 * @numhent:	Number of Host Entries (NUMHENT), shall be greater than 0h
 * @numense:	Number of Exported NVM Subsystem Entries (NUMENSE), shall be
 *		greater than 0h
 * @rsvd68:	Reserved
 * @entries:	@numhent entries of &struct nvme_exported_subsys_mgmt_host_entry
 *		followed by @numense entries of &struct
 *		nvme_exported_subsys_mgmt_subsys_entry. Left as a raw byte
 *		buffer since the two variable-length lists have different
 *		element sizes and cannot both be expressed as fixed struct
 *		members - the caller walks @entries using the sizes of those
 *		two struct types.
 */
struct nvme_exported_subsys_mgmt_data {
	__u8	rsvd0[64];
	__le16	numhent;
	__le16	numense;
	__u8	rsvd68[188];
	__u8	entries[];
};

/**
 * struct nvme_exported_ctrl_assoc_descriptor - Exported Controller
 *		       Association Descriptor
 * @cntlid:	Controller Identifier (CNTLID) of the Underlying Controller
 * @ecntlid:	Exported Controller Identifier (ECNTLID) to associate with
 *		@cntlid
 */
struct nvme_exported_ctrl_assoc_descriptor {
	__le16	cntlid;
	__le16	ecntlid;
};

/**
 * struct nvme_exported_ctrl_assoc_data - Associate Controllers Management
 *		       Operation Data Buffer
 * @n:		Number of Associated Exported Controller Descriptors (N),
 *		0's based
 * @rsvd2:	Reserved
 * @entries:	Exported Controller Association Descriptor list, see &struct
 *		nvme_exported_ctrl_assoc_descriptor
 */
struct nvme_exported_ctrl_assoc_data {
	__le16	n;
	__u8	rsvd2[2];
	struct nvme_exported_ctrl_assoc_descriptor entries[];
};

/**
 * enum nvme_export_nvms_set_config_state_cqe_dw0 - Manage Exported NVM
 *		       Subsystem Send - Set Exported Configuration State -
 *		       Completion Queue Entry Dword 0, valid when the command
 *		       fails with %NVME_SC_INVALID_EXPORTED_CONFIG_STATE
 * @NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_DWLOC_SHIFT: Shift amount to get
 *		       Dword Location (DWLOC): offset in the data buffer to
 *		       the Dword that contained an invalid bit
 * @NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_DWLOC_MASK:  Mask to get DWLOC
 * @NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_BITLOC_SHIFT: Shift amount to get
 *		       Bit Location (BITLOC): offset of the invalid bit
 *		       within the Dword indicated by DWLOC
 * @NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_BITLOC_MASK: Mask to get BITLOC
 */
enum nvme_export_nvms_set_config_state_cqe_dw0 {
	NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_DWLOC_SHIFT	= 0,
	NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_DWLOC_MASK	= 0x7ffffff,
	NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_BITLOC_SHIFT	= 27,
	NVME_EXPORT_NVMS_SET_CONFIG_STATE_CQE_BITLOC_MASK	= 0x1f,
};

/**
 * struct nvme_exported_nvm_subsys_nqn_data - Exported NVM Subsystem NQN
 *		       Data Buffer, used by Manage Exported NVM Subsystem
 *		       Send operations that identify the target Exported NVM
 *		       Subsystem by NQN instead of by Exported NVM Subsystem
 *		       Identifier (ESUBID)
 * @esubnqn:	Exported NVM Subsystem NQN (ESUBNQN)
 */
struct nvme_exported_nvm_subsys_nqn_data {
	__u8	esubnqn[256];
};

/**
 * enum nvme_manage_export_nvms_send_sel - Manage Exported NVM Subsystem
 *		       Send - Select (SEL)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_DELETE:  Delete
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_CHANGE_ACCESS_MODE: Change Access Mode
 *		       (message-based transports only)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_GRANT_HOST_ACCESS: Grant Host Access
 *		       (message-based transports only)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_REVOKE_HOST_ACCESS: Revoke Host Access
 *		       (message-based transports only)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_ASSOCIATE_CONTROLLERS: Associate
 *		       Controllers (memory-based transports only)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_SEL_SET_CONFIG_STATE: Set Exported
 *		       Configuration State
 */
enum nvme_manage_export_nvms_send_sel {
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_DELETE		= 0x01,
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_CHANGE_ACCESS_MODE	= 0x02,
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_GRANT_HOST_ACCESS	= 0x03,
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_REVOKE_HOST_ACCESS	= 0x04,
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_ASSOCIATE_CONTROLLERS	= 0x05,
	NVME_MANAGE_EXPORT_NVMS_SEND_SEL_SET_CONFIG_STATE	= 0x06,
};

/**
 * enum nvme_manage_export_nvms_send_cdw10 - Manage Exported NVM Subsystem
 *		       Send - Command Dword 10
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_SEL_SHIFT:  Shift amount to set Select
 *		       (SEL), see &enum nvme_manage_export_nvms_send_sel
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_SEL_MASK:   Mask to set SEL
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOS_SHIFT:  Shift amount to set
 *		       Management Operation Specific (MOS)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOS_MASK:   Mask to set MOS
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOSE_SHIFT: Shift amount to set
 *		       Management Operation Specific Extended (MOSE)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOSE_MASK:  Mask to set MOSE
 */
enum nvme_manage_export_nvms_send_cdw10 {
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_SEL_SHIFT	= 0,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_SEL_MASK	= 0xff,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOS_SHIFT	= 8,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOS_MASK	= 0xff,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOSE_SHIFT	= 16,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW10_MOSE_MASK	= 0xffff,
};

/**
 * enum nvme_manage_export_nvms_send_cdw14 - Manage Exported NVM Subsystem
 *		       Send - Command Dword 14
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBIDV: Exported NVM Subsystem
 *		       Identifier Valid (ESUBIDV)
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBID_SHIFT: Shift amount to set
 *		       Exported NVM Subsystem Identifier (ESUBID), used if
 *		       ESUBIDV is set
 * @NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBID_MASK: Mask to set ESUBID
 */
enum nvme_manage_export_nvms_send_cdw14 {
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBIDV		= 1 << 7,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBID_SHIFT	= 16,
	NVME_MANAGE_EXPORT_NVMS_SEND_CDW14_ESUBID_MASK		= 0xffff,
};

/**
 * enum nvme_manage_export_port_sel - Manage Exported Port - Select (SEL)
 * @NVME_MANAGE_EXPORT_PORT_SEL_CREATE: Create
 * @NVME_MANAGE_EXPORT_PORT_SEL_DELETE: Delete
 */
enum nvme_manage_export_port_sel {
	NVME_MANAGE_EXPORT_PORT_SEL_CREATE	= 0x01,
	NVME_MANAGE_EXPORT_PORT_SEL_DELETE	= 0x02,
};

/**
 * enum nvme_manage_export_port_cdw10 - Manage Exported Port - Command
 *		       Dword 10
 * @NVME_MANAGE_EXPORT_PORT_CDW10_SEL_SHIFT: Shift amount to set Select
 *		       (SEL), see &enum nvme_manage_export_port_sel
 * @NVME_MANAGE_EXPORT_PORT_CDW10_SEL_MASK:  Mask to set SEL
 * @NVME_MANAGE_EXPORT_PORT_CDW10_MOS_SHIFT: Shift amount to set Management
 *		       Operation Specific (MOS)
 * @NVME_MANAGE_EXPORT_PORT_CDW10_MOS_MASK:  Mask to set MOS
 */
enum nvme_manage_export_port_cdw10 {
	NVME_MANAGE_EXPORT_PORT_CDW10_SEL_SHIFT	= 0,
	NVME_MANAGE_EXPORT_PORT_CDW10_SEL_MASK		= 0xff,
	NVME_MANAGE_EXPORT_PORT_CDW10_MOS_SHIFT	= 8,
	NVME_MANAGE_EXPORT_PORT_CDW10_MOS_MASK		= 0xff,
};

/**
 * enum nvme_export_port_create_mos - Manage Exported Port - Create -
 *		       Management Operation Specific (MOS) field
 * @NVME_EXPORT_PORT_CREATE_MOS_GEPID: Generate Exported Port ID (GEPID): if
 *		       set, the controller generates the Exported Port ID
 *		       instead of using the value in the data buffer
 */
enum nvme_export_port_create_mos {
	NVME_EXPORT_PORT_CREATE_MOS_GEPID	= 1 << 0,
};

/**
 * enum nvme_export_port_create_cqe_dw0 - Manage Exported Port - Create -
 *		       Completion Queue Entry Dword 0
 * @NVME_EXPORT_PORT_CREATE_CQE_EPID_SHIFT: Shift amount to get Exported
 *		       Port ID (EPID)
 * @NVME_EXPORT_PORT_CREATE_CQE_EPID_MASK:  Mask to get EPID
 */
enum nvme_export_port_create_cqe_dw0 {
	NVME_EXPORT_PORT_CREATE_CQE_EPID_SHIFT	= 0,
	NVME_EXPORT_PORT_CREATE_CQE_EPID_MASK	= 0xffff,
};

/**
 * struct nvme_exported_port_create_data - Manage Exported Port - Create
 *		       Data Structure
 * @subnqn:	Exported NVM Subsystem NQN (SUBNQN) to associate the created
 *		Exported Port with
 * @epid:	Exported Port ID (EPID). Used unless GEPID is set in the MOS
 *		field, in which case this field is ignored and the assigned
 *		Exported Port ID is returned in the CQE result instead.
 * @pidud:	Port ID of the Underlying Port (PIDUD)
 * @trsvcid:	Transport Service ID (TRSVCID), ASCII string
 * @rsvd292:	Reserved
 */
struct nvme_exported_port_create_data {
	__u8	subnqn[256];
	__le16	epid;
	__le16	pidud;
	__u8	trsvcid[32];
	__u8	rsvd292[28];
};

/**
 * struct nvme_exported_port_delete_data - Manage Exported Port - Delete
 *		       Data Structure
 * @subnqn:	Exported NVM Subsystem NQN (SUBNQN) associated with the
 *		Exported Port to delete
 * @epid:	Exported Port ID (EPID) of the Exported Port to delete
 * @rsvd258:	Reserved
 */
struct nvme_exported_port_delete_data {
	__u8	subnqn[256];
	__le16	epid;
	__u8	rsvd258[62];
};

/**
 * enum nvme_status_field - Defines all parts of the nvme status field: status
 *			    code, status code type, and additional flags.
 * @NVME_SCT_GENERIC:		      Generic errors applicable to multiple opcodes
 * @NVME_SCT_CMD_SPECIFIC:	      Errors associated to a specific opcode
 * @NVME_SCT_MEDIA:		      Errors associated with media and data integrity
 * @NVME_SCT_PATH:		      Errors associated with the paths connection
 * @NVME_SCT_VS:		      Vendor specific errors
 * @NVME_SCT_MASK:		      Mask to get the value of the Status Code Type
 * @NVME_SCT_SHIFT:		      Shift value to get the value of the Status
 *				      Code Type
 * @NVME_SC_MASK:		      Mask to get the value of the status code.
 * @NVME_SC_SHIFT:		      Shift value to get the value of the status
 *				      code.
 * @NVME_SC_SUCCESS:		      Successful Completion: The command
 *				      completed without error.
 * @NVME_SC_INVALID_OPCODE:	      Invalid Command Opcode: A reserved coded
 *				      value or an unsupported value in the
 *				      command opcode field.
 * @NVME_SC_INVALID_FIELD:	      Invalid Field in Command: A reserved
 *				      coded value or an unsupported value in a
 *				      defined field.
 * @NVME_SC_CMDID_CONFLICT:	      Command ID Conflict: The command
 *				      identifier is already in use.
 * @NVME_SC_DATA_XFER_ERROR:	      Data Transfer Error: Transferring the
 *				      data or metadata associated with a
 *				      command experienced an error.
 * @NVME_SC_POWER_LOSS:		      Commands Aborted due to Power Loss
 *				      Notification: Indicates that the command
 *				      was aborted due to a power loss
 *				      notification.
 * @NVME_SC_INTERNAL:		      Internal Error: The command was not
 *				      completed successfully due to an internal error.
 * @NVME_SC_ABORT_REQ:		      Command Abort Requested: The command was
 *				      aborted due to an Abort command being
 *				      received that specified the Submission
 *				      Queue Identifier and Command Identifier
 *				      of this command.
 * @NVME_SC_ABORT_QUEUE:	      Command Aborted due to SQ Deletion: The
 *				      command was aborted due to a Delete I/O
 *				      Submission Queue request received for the
 *				      Submission Queue to which the command was
 *				      submitted.
 * @NVME_SC_FUSED_FAIL:		      Command Aborted due to Failed Fused Command:
 *				      The command was aborted due to the other
 *				      command in a fused operation failing.
 * @NVME_SC_FUSED_MISSING:	      Aborted due to Missing Fused Command: The
 *				      fused command was aborted due to the
 *				      adjacent submission queue entry not
 *				      containing a fused command that is the
 *				      other command.
 * @NVME_SC_INVALID_NS:		      Invalid Namespace or Format: The
 *				      namespace or the format of that namespace
 *				      is invalid.
 * @NVME_SC_CMD_SEQ_ERROR:	      Command Sequence Error: The command was
 *				      aborted due to a protocol violation in a
 *				      multi-command sequence.
 * @NVME_SC_SGL_INVALID_LAST:	      Invalid SGL Segment Descriptor: The
 *				      command includes an invalid SGL Last
 *				      Segment or SGL Segment descriptor.
 * @NVME_SC_SGL_INVALID_COUNT:	      Invalid Number of SGL Descriptors: There
 *				      is an SGL Last Segment descriptor or an
 *				      SGL Segment descriptor in a location
 *				      other than the last descriptor of a
 *				      segment based on the length indicated.
 * @NVME_SC_SGL_INVALID_DATA:	      Data SGL Length Invalid: This may occur
 *				      if the length of a Data SGL is too short.
 *				      This may occur if the length of a Data
 *				      SGL is too long and the controller does
 *				      not support SGL transfers longer than the
 *				      amount of data to be transferred as
 *				      indicated in the SGL Support field of the
 *				      Identify Controller data structure.
 * @NVME_SC_SGL_INVALID_METADATA:     Metadata SGL Length Invalid: This may
 *				      occur if the length of a Metadata SGL is
 *				      too short. This may occur if the length
 *				      of a Metadata SGL is too long and the
 *				      controller does not support SGL transfers
 *				      longer than the amount of data to be
 *				      transferred as indicated in the SGL
 *				      Support field of the Identify Controller
 *				      data structure.
 * @NVME_SC_SGL_INVALID_TYPE:	      SGL Descriptor Type Invalid: The type of
 *				      an SGL Descriptor is a type that is not
 *				      supported by the controller.
 * @NVME_SC_CMB_INVALID_USE:	      Invalid Use of Controller Memory Buffer:
 *				      The attempted use of the Controller
 *				      Memory Buffer is not supported by the
 *				      controller.
 * @NVME_SC_PRP_INVALID_OFFSET:	      PRP Offset Invalid: The Offset field for
 *				      a PRP entry is invalid.
 * @NVME_SC_AWU_EXCEEDED:	      Atomic Write Unit Exceeded: The length
 *				      specified exceeds the atomic write unit size.
 * @NVME_SC_OP_DENIED:		      Operation Denied: The command was denied
 *				      due to lack of access rights. Refer to
 *				      the appropriate security specification.
 * @NVME_SC_SGL_INVALID_OFFSET:	      SGL Offset Invalid: The offset specified
 *				      in a descriptor is invalid. This may
 *				      occur when using capsules for data
 *				      transfers in NVMe over Fabrics
 *				      implementations and an invalid offset in
 *				      the capsule is specified.
 * @NVME_SC_HOSTID_FORMAT:	      Host Identifier Inconsistent Format: The
 *				      NVM subsystem detected the simultaneous
 *				      use of 64- bit and 128-bit Host
 *				      Identifier values on different
 *				      controllers.
 * @NVME_SC_KAT_EXPIRED:	      Keep Alive Timer Expired: The Keep Alive
 *				      Timer expired.
 * @NVME_SC_KAT_INVALID:	      Keep Alive Timeout Invalid: The Keep
 *				      Alive Timeout value specified is invalid.
 * @NVME_SC_CMD_ABORTED_PREMEPT:      Command Aborted due to Preempt and Abort:
 *				      The command was aborted due to a
 *				      Reservation Acquire command.
 * @NVME_SC_SANITIZE_FAILED:	      Sanitize Failed: The most recent sanitize
 *				      operation failed and no recovery action
 *				      has been successfully completed.
 * @NVME_SC_SANITIZE_IN_PROGRESS:     Sanitize In Progress: The requested
 *				      function (e.g., command) is prohibited
 *				      while a sanitize operation is in
 *				      progress.
 * @NVME_SC_SGL_INVALID_GRANULARITY:  SGL Data Block Granularity Invalid: The
 *				      Address alignment or Length granularity
 *				      for an SGL Data Block descriptor is
 *				      invalid.
 * @NVME_SC_CMD_IN_CMBQ_NOT_SUPP:     Command Not Supported for Queue in CMB:
 *				      The implementation does not support
 *				      submission of the command to a Submission
 *				      Queue in the Controller Memory Buffer or
 *				      command completion to a Completion Queue
 *				      in the Controller Memory Buffer.
 * @NVME_SC_NS_WRITE_PROTECTED:	      Namespace is Write Protected: The command
 *				      is prohibited while the namespace is
 *				      write protected as a result of a change
 *				      in the namespace write protection state
 *				      as defined by the Namespace Write
 *				      Protection State Machine.
 * @NVME_SC_CMD_INTERRUPTED:	      Command Interrupted: Command processing
 *				      was interrupted and the controller is
 *				      unable to successfully complete the
 *				      command. The host should retry the
 *				      command.
 * @NVME_SC_TRAN_TPORT_ERROR:	      Transient Transport Error: A transient
 *				      transport error was detected. If the
 *				      command is retried on the same
 *				      controller, the command is likely to
 *				      succeed. A command that fails with a
 *				      transient transport error four or more
 *				      times should be treated as a persistent
 *				      transport error that is not likely to
 *				      succeed if retried on the same
 *				      controller.
 * @NVME_SC_PROHIBITED_BY_CMD_AND_FEAT: Command Prohibited by Command and Feature
 *				      Lockdown: The command was aborted due to
 *				      command execution being prohibited by
 *				      the Command and Feature Lockdown.
 * @NVME_SC_ADMIN_CMD_MEDIA_NOT_READY: Admin Command Media Not Ready: The Admin
 *				      command requires access to media and
 *				      the media is not ready.
 * @NVME_SC_INVALID_KEY_TAG:	      The command was aborted due to an invalid KEYTAG
 *				      field value.
 * @NVME_SC_HOST_DISPERSED_NS_NOT_ENABLED: The command is prohibited while the
 *				      Host Disperesed Namespace Support (HDISNS) field is not
 *				      set to 1h in the Host Behavior Support feature.
 * @NVME_SC_HOST_ID_NOT_INITIALIZED:  Host Identifier Not Initialized.
 * @NVME_SC_INCORRECT_KEY:	      The command was aborted due to the key associated
 *				      with the KEYTAG field being incorrect.
 * @NVME_SC_FDP_DISABLED:	      Command is not allowed when
 *				      Flexible Data Placement is disabled.
 * @NVME_SC_INVALID_PLACEMENT_HANDLE_LIST: The Placement Handle List is invalid
 *				      due to invalid Reclaim Unit Handle Identifier or
 *				      valid Reclaim Unit Handle Identifier but restricted or
 *				      the Placement Handle List number of entries exceeded the
 *				      maximum number allowed.
 * @NVME_SC_SANITIZE_NS_FAILED:	      Sanitize Namespace Failed: The most
 *				      recent namespace sanitize operation failed
 *				      and no recovery action has been
 *				      successfully completed.
 * @NVME_SC_SANITIZE_NS_IN_PROGRESS:  Sanitize Namespace In Progress: The
 *				      requested function (e.g., command) is
 *				      prohibited while a namespace sanitize
 *				      operation is in progress.
 * @NVME_SC_FAILED_TO_RESTORE_CONFIG:  Failed to Restore Configuration: The
 *				      command was aborted due to the command
 *				      failing to restore configuration.
 * @NVME_SC_LBA_RANGE:		      LBA Out of Range: The command references
 *				      an LBA that exceeds the size of the namespace.
 * @NVME_SC_CAP_EXCEEDED:	      Capacity Exceeded: Execution of the
 *				      command has caused the capacity of the
 *				      namespace to be exceeded.
 * @NVME_SC_NS_NOT_READY:	      Namespace Not Ready: The namespace is not
 *				      ready to be accessed as a result of a
 *				      condition other than a condition that is
 *				      reported as an Asymmetric Namespace
 *				      Access condition.
 * @NVME_SC_RESERVATION_CONFLICT:     Reservation Conflict: The command was
 *				      aborted due to a conflict with a
 *				      reservation held on the accessed
 *				      namespace.
 * @NVME_SC_FORMAT_IN_PROGRESS:	      Format In Progress: A Format NVM command
 *				      is in progress on the namespace.
 * @NVME_SC_INVALID_VALUE_SIZE:	      The value size is not valid.
 * @NVME_SC_INVALID_KEY_SIZE:	      The KV key size is not valid.
 * @NVME_SC_KV_KEY_NOT_EXISTS:	      The Store If Key Exists (SIKE) bit is set to
 *				      '1' in the Store Option field and the KV key does not
 *				      exists.
 * @NVME_SC_UNRECOVERED_ERROR:	      There was an unrecovered error when reading
 *				      from the meidum.
 * @NVME_SC_KEY_EXISTS:		      The Store If No Key Exists (SINKE) bit is set to '1'
 *				      in the Store Option field and the KV key exists.
 * @NVME_SC_CQ_INVALID:		      Completion Queue Invalid: The Completion
 *				      Queue identifier specified in the command
 *				      does not exist.
 * @NVME_SC_QID_INVALID:	      Invalid Queue Identifier: The creation of
 *				      the I/O Completion Queue failed due to an
 *				      invalid queue identifier specified as
 *				      part of the command. An invalid queue
 *				      identifier is one that is currently in
 *				      use or one that is outside the range
 *				      supported by the controller.
 * @NVME_SC_QUEUE_SIZE:		      Invalid Queue Size: The host attempted to
 *				      create an I/O Completion Queue with an
 *				      invalid number of entries.
 * @NVME_SC_ABORT_LIMIT:	      Abort Command Limit Exceeded: The number
 *				      of concurrently outstanding Abort commands
 *				      has exceeded the limit indicated in the
 *				      Identify Controller data structure.
 * @NVME_SC_ABORT_MISSING:	      Abort Command is missing: The abort
 *				      command is missing.
 * @NVME_SC_ASYNC_LIMIT:	      Asynchronous Event Request Limit
 *				      Exceeded: The number of concurrently
 *				      outstanding Asynchronous Event Request
 *				      commands has been exceeded.
 * @NVME_SC_FIRMWARE_SLOT:	      Invalid Firmware Slot: The firmware slot
 *				      indicated is invalid or read only. This
 *				      error is indicated if the firmware slot
 *				      exceeds the number supported.
 * @NVME_SC_FIRMWARE_IMAGE:	      Invalid Firmware Image: The firmware
 *				      image specified for activation is invalid
 *				      and not loaded by the controller.
 * @NVME_SC_INVALID_VECTOR:	      Invalid Interrupt Vector: The creation of
 *				      the I/O Completion Queue failed due to an
 *				      invalid interrupt vector specified as
 *				      part of the command.
 * @NVME_SC_INVALID_LOG_PAGE:	      Invalid Log Page: The log page indicated
 *				      is invalid. This error condition is also
 *				      returned if a reserved log page is
 *				      requested.
 * @NVME_SC_INVALID_FORMAT:	      Invalid Format: The LBA Format specified
 *				      is not supported.
 * @NVME_SC_FW_NEEDS_CONV_RESET:      Firmware Activation Requires Conventional Reset:
 *				      The firmware commit was successful,
 *				      however, activation of the firmware image
 *				      requires a conventional reset.
 * @NVME_SC_INVALID_QUEUE:	      Invalid Queue Deletion: Invalid I/O
 *				      Completion Queue specified to delete.
 * @NVME_SC_FEATURE_NOT_SAVEABLE:     Feature Identifier Not Saveable: The
 *				      Feature Identifier specified does not
 *				      support a saveable value.
 * @NVME_SC_FEATURE_NOT_CHANGEABLE:   Feature Not Changeable: The Feature
 *				      Identifier is not able to be changed.
 * @NVME_SC_FEATURE_NOT_PER_NS:	      Feature Not Namespace Specific: The
 *				      Feature Identifier specified is not
 *				      namespace specific. The Feature
 *				      Identifier settings apply across all
 *				      namespaces.
 * @NVME_SC_FW_NEEDS_SUBSYS_RESET:    Firmware Activation Requires NVM
 *				      Subsystem Reset: The firmware commit was
 *				      successful, however, activation of the
 *				      firmware image requires an NVM Subsystem.
 * @NVME_SC_FW_NEEDS_RESET:	      Firmware Activation Requires Controller
 *				      Level Reset: The firmware commit was
 *				      successful; however, the image specified
 *				      does not support being activated without
 *				      a reset.
 * @NVME_SC_FW_NEEDS_MAX_TIME:	      Firmware Activation Requires Maximum Time
 *				      Violation: The image specified if
 *				      activated immediately would exceed the
 *				      Maximum Time for Firmware Activation
 *				      (MTFA) value reported in Identify
 *				      Controller.
 * @NVME_SC_FW_ACTIVATE_PROHIBITED:   Firmware Activation Prohibited: The image
 *				      specified is being prohibited from
 *				      activation by the controller for vendor
 *				      specific reasons.
 * @NVME_SC_OVERLAPPING_RANGE:	      Overlapping Range: The downloaded
 *				      firmware image has overlapping ranges.
 * @NVME_SC_NS_INSUFFICIENT_CAP:      Namespace Insufficient Capacity: Creating
 *				      the namespace requires more free space
 *				      than is currently available.
 * @NVME_SC_NS_ID_UNAVAILABLE:	      Namespace Identifier Unavailable: The
 *				      number of namespaces supported has been
 *				      exceeded.
 * @NVME_SC_NS_ALREADY_ATTACHED:      Namespace Already Attached: The
 *				      controller is already attached to the
 *				      namespace specified.
 * @NVME_SC_NS_IS_PRIVATE:	      Namespace Is Private: The namespace is
 *				      private and is already attached to one
 *				      controller.
 * @NVME_SC_NS_NOT_ATTACHED:	      Namespace Not Attached: The request to
 *				      detach the controller could not be
 *				      completed because the controller is not
 *				      attached to the namespace.
 * @NVME_SC_THIN_PROV_NOT_SUPP:	      Thin Provisioning Not Supported: Thin
 *				      provisioning is not supported by the
 *				      controller.
 * @NVME_SC_CTRL_LIST_INVALID:	      Controller List Invalid: The controller
 *				      list provided contains invalid controller
 *				      ids.
 * @NVME_SC_SELF_TEST_IN_PROGRESS:    Device Self-test In Progress: The controller
 *				      or NVM subsystem already has a device
 *				      self-test operation in process.
 * @NVME_SC_BP_WRITE_PROHIBITED:      Boot Partition Write Prohibited: The
 *				      command is trying to modify a locked Boot
 *				      Partition.
 * @NVME_SC_INVALID_CTRL_ID:	      Invalid Controller Identifier:
 * @NVME_SC_INVALID_SEC_CTRL_STATE:   Invalid Secondary Controller State
 * @NVME_SC_INVALID_CTRL_RESOURCES:   Invalid Number of Controller Resources
 * @NVME_SC_INVALID_RESOURCE_ID:      Invalid Resource Identifier
 * @NVME_SC_PMR_SAN_PROHIBITED:	      Sanitize Prohibited While Persistent
 *				      Memory Region is Enabled
 * @NVME_SC_ANA_GROUP_ID_INVALID:     ANA Group Identifier Invalid: The specified
 *				      ANA Group Identifier (ANAGRPID) is not
 *				      supported in the submitted command.
 * @NVME_SC_ANA_ATTACH_FAILED:	      ANA Attach Failed: The controller is not
 *				      attached to the namespace as a result
 *				      of an ANA condition.
 * @NVME_SC_INSUFFICIENT_CAP:	      Insufficient Capacity: Requested operation
 *				      requires more free space than is currently
 *				      available.
 * @NVME_SC_NS_ATTACHMENT_LIMIT_EXCEEDED: Namespace Attachment Limit Exceeded:
 *				      Attaching the ns to a controller causes
 *				      max number of ns attachments allowed
 *				      to be exceeded.
 * @NVME_SC_PROHIBIT_CMD_EXEC_NOT_SUPPORTED: Prohibition of Command Execution
 *				      Not Supported
 * @NVME_SC_IOCS_NOT_SUPPORTED:	      I/O Command Set Not Supported
 * @NVME_SC_IOCS_NOT_ENABLED:	      I/O Command Set Not Enabled
 * @NVME_SC_IOCS_COMBINATION_REJECTED:	I/O Command Set Combination Rejected
 * @NVME_SC_INVALID_IOCS:	      Invalid I/O Command Set
 * @NVME_SC_ID_UNAVAILABLE:	      Identifier Unavailable
 * @NVME_SC_INVALID_DISCOVERY_INFO:   The discovery information provided in
 *				      one or more extended discovery
 *				      information entries is not applicable
 *				      for the type of entity selected in
 *				      the Entity Type (ETYPE) field of the
 *				      Discovery Information Management
 *				      command data portion’s header.
 * @NVME_SC_ZONING_DATA_STRUCT_LOCKED:The requested Zoning data structure
 *				      is locked on the CDC.
 * @NVME_SC_ZONING_DATA_STRUCT_NOTFND:The requested Zoning data structure
 *				      does not exist on the CDC.
 * @NVME_SC_INSUFFICIENT_DISC_RES:    The number of discover information
 *				      entries provided in the data portion
 *				      of the Discovery Information
 *				      Management command for a registration
 *				      task (i.e., TAS field cleared to 0h)
 *				      exceeds the available capacity for
 *				      new discovery information entries on
 *				      the CDC or DDC. This may be a
 *				      transient condition.
 * @NVME_SC_REQSTD_FUNCTION_DISABLED: Fabric Zoning is not enabled on the
 *				      CDC
 * @NVME_SC_ZONEGRP_ORIGINATOR_INVLD:  The NQN contained in the ZoneGroup
 *				      Originator field does not match the
 *				      Host NQN used by the DDC to connect
 *				      to the CDC.
 * @NVME_SC_INVALID_HOST:	      Invalid Host: the Manage Exported NVM
 *				      Subsystem Send Grant/Revoke Host Access
 *				      operation specified a host entry that
 *				      could not be processed.
 * @NVME_SC_INVALID_NVM_SUBSYSTEM:    Invalid NVM Subsystem: the Manage
 *				      Exported NVM Subsystem Send Grant/Revoke
 *				      Host Access operation specified an
 *				      Exported NVM Subsystem entry that could
 *				      not be processed.
 * @NVME_SC_INVALID_CONTROLER_DATA_QUEUE: This error indicates that the
 *				      specified Controller Data Queue
 *				      Identifier is invalid for the controller
 *				      processing the command.
 * @NVME_SC_NOT_ENOUGH_RESOURCES:     This error indicates that there is not
 *				      enough resources in the controller to
 *				      process the command.
 * @NVME_SC_CONTROLLER_SUSPENDED:     The operation requested is not allowed if
 *				      the specified controller is suspended.
 * @NVME_SC_CONTROLLER_NOT_SUSPENDED: The operation requested is not allowed if
 *				      the specified controller is not
 *				      suspended.
 * @NVME_SC_CONTROLLER_DATA_QUEUE_FULL: The controller detected that a
 *				      Controller Data Queue became full.
 * @NVME_SC_EXCEEDS_MAX_NS_SANITIZE:  Request Exceeds Maximum Namespace
 *				      Sanitize Operations In Progress
 *				      (Sanitize Namespace command specific
 *				      status). Numerically identical to
 *				      %NVME_SC_FW_NEEDS_MAX_TIME (Firmware
 *				      Commit) - command specific status is
 *				      scoped per opcode, so this collision is
 *				      expected; use only when decoding the
 *				      completion of a Sanitize Namespace
 *				      command.
 * @NVME_SC_MFG_DEFAULT_PERSONALITY_REQUIRED: Manufacturing Default Personality
 *				      Required: The Firmware Commit command was
 *				      aborted due to the firmware image being
 *				      incompatible with the current personality
 *				      settings; the settings of each affected
 *				      personality are required to be compatible
 *				      with the current personality settings for
 *				      the firmware image to be committed.
 * @NVME_SC_INVALID_POWER_LIMIT:      Invalid Power Limit: The power limit
 *				      specified for the Power Limit feature is
 *				      invalid because that power limit prohibits
 *				      all operational power states.
 * @NVME_SC_CROSS_CTRL_RESET_IN_PROGRESS: Cross-Controller Reset in Progress:
 *				      there is already an in-progress
 *				      Cross-Controller Reset operation that
 *				      this controller caused to be initiated
 *				      for the Impacted Controller.
 * @NVME_SC_CROSS_CTRL_RESET_LOG_FULL: Cross-Controller Reset Log Page Full:
 *				      the Cross-Controller Reset log page
 *				      already contains the maximum number of
 *				      entries.
 * @NVME_SC_CROSS_CTRL_RESET_LIMIT_EXCEEDED: Cross-Controller Reset Limit
 *				      Exceeded: the number of simultaneous
 *				      in-progress Cross-Controller Reset
 *				      operations this controller caused to be
 *				      initiated is greater than or equal to
 *				      the Cross-Controller Reset Limit field
 *				      in the Identify Controller data
 *				      structure.
 * @NVME_SC_CONTROLLER_ACTIVE:	      Controller Active: for a Manage Exported
 *				      NVM Subsystem Send Delete operation, an
 *				      Underlying Controller in the specified
 *				      Exported NVM Subsystem is able to
 *				      process commands. For an Associate
 *				      Controllers operation, an Underlying
 *				      Controller being associated with an
 *				      Exported NVM Subsystem was in a state
 *				      that could process commands.
 * @NVME_SC_INVALID_EXPORTED_ASSOCIATION: Invalid Exported Association: an
 *				      Underlying Controller being associated
 *				      with an Exported NVM Subsystem has
 *				      Underlying Namespaces attached that are
 *				      not associated with that Exported NVM
 *				      Subsystem, or the association otherwise
 *				      conflicts with an existing one.
 * @NVME_SC_INVALID_EXPORTED_CONFIG_STATE: Invalid Exported Configuration
 *				      State: invalid data was found in the
 *				      Exported Configuration State provided
 *				      with the Set Exported Configuration
 *				      State management operation.
 * @NVME_SC_BAD_ATTRIBUTES:	      Conflicting Dataset Management Attributes
 * @NVME_SC_INVALID_PI:		      Invalid Protection Information
 * @NVME_SC_READ_ONLY:		      Attempted Write to Read Only Range
 * @NVME_SC_CMD_SIZE_LIMIT_EXCEEDED:  Command Size Limit Exceeded
 * @NVME_SC_INVALID_CMD_ID:	      Invalid Command ID: for the Cancel
 *				      command, the specified Command
 *				      Identifier (CID) matched the CID of
 *				      the Cancel command itself.
 * @NVME_SC_INCOMPATIBLE_NS:	      Incompatible Namespace or Format: At
 *				      least one source namespace and the
 *				      destination namespace have incompatible
 *				      formats.
 * @NVME_SC_FAST_COPY_NOT_POSSIBLE:   Fast Copy Not Possible: The Fast Copy
 *				      Only (FCO) bit was set to ‘1’ in a Source
 *				      Range entry and the controller was not
 *				      able to use fast copy operations to copy
 *				      the specified data.
 * @NVME_SC_OVERLAPPING_IO_RANGE:     Overlapping I/O Range: A source logical
 *				      block range overlaps the destination
 *				      logical block range.
 * @NVME_SC_INSUFFICIENT_RESOURCES:   Insufficient Resources: A resource
 *				      shortage prevented the controller from
 *				      performing the requested copy.
 * @NVME_SC_CONNECT_FORMAT:	      Incompatible Format: The NVM subsystem
 *				      does not support the record format
 *				      specified by the host.
 * @NVME_SC_CONNECT_CTRL_BUSY:	      Controller Busy: The controller is
 *				      already associated with a host.
 * @NVME_SC_CONNECT_INVALID_PARAM:    Connect Invalid Parameters: One or more
 *				      of the command parameters.
 * @NVME_SC_CONNECT_RESTART_DISC:     Connect Restart Discovery: The NVM
 *				      subsystem requested is not available.
 * @NVME_SC_CONNECT_INVALID_HOST:     Connect Invalid Host: The host is either
 *				      not allowed to establish an association
 *				      to any controller in the NVM subsystem or
 *				      the host is not allowed to establish an
 *				      association to the specified controller
 * @NVME_SC_DISCONNECT_INVALID_QTYPE: Invalid Queue Type: The command was sent
 *				      on the wrong queue type.
 * @NVME_SC_DISCOVERY_RESTART:	      Discover Restart: The snapshot of the
 *				      records is now invalid or out of date.
 * @NVME_SC_AUTH_REQUIRED:	      Authentication Required: NVMe in-band
 *				      authentication is required and the queue
 *				      has not yet been authenticated.
 * @NVME_SC_WRITE_FAULT:	      Write Fault: The write data could not be
 *				      committed to the media.
 * @NVME_SC_READ_ERROR:		      Unrecovered Read Error: The read data
 *				      could not be recovered from the media.
 * @NVME_SC_GUARD_CHECK:	      End-to-end Guard Check Error: The command
 *				      was aborted due to an end-to-end guard
 *				      check failure.
 * @NVME_SC_APPTAG_CHECK:	      End-to-end Application Tag Check Error:
 *				      The command was aborted due to an
 *				      end-to-end application tag check failure.
 * @NVME_SC_REFTAG_CHECK:	      End-to-end Reference Tag Check Error: The
 *				      command was aborted due to an end-to-end
 *				      reference tag check failure.
 * @NVME_SC_COMPARE_FAILED:	      Compare Failure: The command failed due
 *				      to a miscompare during a Compare command.
 * @NVME_SC_ACCESS_DENIED:	      Access Denied: Access to the namespace
 *				      and/or LBA range is denied due to lack of
 *				      access rights.
 * @NVME_SC_UNWRITTEN_BLOCK:	      Deallocated or Unwritten Logical Block:
 *				      The command failed due to an attempt to
 *				      read from or verify an LBA range
 *				      containing a deallocated or unwritten
 *				      logical block.
 * @NVME_SC_STORAGE_TAG_CHECK:	      End-to-End Storage Tag Check Error: The
 *				      command was aborted due to an end-to-end
 *				      storage tag check failure.
 * @NVME_SC_ANA_INTERNAL_PATH_ERROR:  Internal Path Error: The command was not
 *				      completed as the result of a controller
 *				      internal error that is specific to the
 *				      controller processing the command.
 * @NVME_SC_ANA_PERSISTENT_LOSS:      Asymmetric Access Persistent Loss: The
 *				      requested function (e.g., command) is not
 *				      able to be performed as a result of the
 *				      relationship between the controller and
 *				      the namespace being in the ANA Persistent
 *				      Loss state.
 * @NVME_SC_ANA_INACCESSIBLE:	      Asymmetric Access Inaccessible: The
 *				      requested function (e.g., command) is not
 *				      able to be performed as a result of the
 *				      relationship between the controller and
 *				      the namespace being in the ANA
 *				      Inaccessible state.
 * @NVME_SC_ANA_TRANSITION:	      Asymmetric Access Transition: The
 *				      requested function (e.g., command) is not
 *				      able to be performed as a result of the
 *				      relationship between the controller and
 *				      the namespace transitioning between
 *				      Asymmetric Namespace Access states.
 * @NVME_SC_CTRL_PATH_ERROR:	      Controller Pathing Error: A pathing error
 *				      was detected by the controller.
 * @NVME_SC_HOST_PATH_ERROR:	      Host Pathing Error: A pathing error was
 *				      detected by the host.
 * @NVME_SC_CMD_ABORTED_BY_HOST:      Command Aborted By Host: The command was
 *				      aborted as a result of host action.
 * @NVME_SC_CRD:		      Mask to get value of Command Retry Delay
 *				      index
 * @NVME_SC_MORE:		      More bit. If set, more status information
 *				      for this command as part of the Error
 *				      Information log that may be retrieved with
 *				      the Get Log Page command.
 * @NVME_SC_DNR:		      Do Not Retry bit. If set, if the same
 *				      command is re-submitted to any controller
 *				      in the NVM subsystem, then that
 *				      re-submitted command is expected to fail.
 * @NVME_SC_ZNS_INVALID_OP_REQUEST:	Invalid Zone Operation Request:
 *				      The operation requested is invalid. This may be due to
 *				      various conditions, including: attempting to allocate a
 *				      ZRWA when a zone is not in the ZSE:Empty state; or
 *				      invalid Flush Explicit ZRWA Range Send Zone Action
 *				      operation.
 * @NVME_SC_ZNS_ZRWA_RESOURCES_UNAVAILABLE: ZRWA Resources Unavailable:
 *				      No ZRWAs are available.
 * @NVME_SC_ZNS_BOUNDARY_ERROR:	      Zone Boundary Error: The command specifies
 *				      logical blocks in more than one zone.
 * @NVME_SC_ZNS_FULL:		      Zone Is Full: The accessed zone is in the
 *				      ZSF:Full state.
 * @NVME_SC_ZNS_READ_ONLY:	      Zone Is Read Only: The accessed zone is
 *				      in the ZSRO:Read Only state.
 * @NVME_SC_ZNS_OFFLINE:	      Zone Is Offline: The accessed zone is
 *				      in the ZSO:Offline state.
 * @NVME_SC_ZNS_INVALID_WRITE:	      Zone Invalid Write: The write to a zone
 *				      was not at the write pointer.
 * @NVME_SC_ZNS_TOO_MANY_ACTIVE:      Too Many Active Zones: The controller
 *				      does not allow additional active zones.
 * @NVME_SC_ZNS_TOO_MANY_OPENS:	      Too Many Open Zones: The controller does
 *				      not allow additional open zones.
 * @NVME_SC_ZNS_INVAL_TRANSITION:     Invalid Zone State Transition: The request
 *				      is not a valid zone state transition.
 */
enum nvme_status_field {
	/*
	 * Status Code Type indicators
	 */
	NVME_SCT_GENERIC		= 0x0,
	NVME_SCT_CMD_SPECIFIC		= 0x1,
	NVME_SCT_MEDIA			= 0x2,
	NVME_SCT_PATH			= 0x3,
	NVME_SCT_VS			= 0x7,
	NVME_SCT_MASK			= 0x7,
	NVME_SCT_SHIFT			= 0x8,

	/*
	 * Status Code inidicators
	 */
	NVME_SC_MASK			= 0xff,
	NVME_SC_SHIFT			= 0x0,

	/*
	 * Generic Command Status Codes:
	 */
	NVME_SC_SUCCESS				= 0x0,
	NVME_SC_INVALID_OPCODE			= 0x1,
	NVME_SC_INVALID_FIELD			= 0x2,
	NVME_SC_CMDID_CONFLICT			= 0x3,
	NVME_SC_DATA_XFER_ERROR			= 0x4,
	NVME_SC_POWER_LOSS			= 0x5,
	NVME_SC_INTERNAL			= 0x6,
	NVME_SC_ABORT_REQ			= 0x7,
	NVME_SC_ABORT_QUEUE			= 0x8,
	NVME_SC_FUSED_FAIL			= 0x9,
	NVME_SC_FUSED_MISSING			= 0xa,
	NVME_SC_INVALID_NS			= 0xb,
	NVME_SC_CMD_SEQ_ERROR			= 0xc,
	NVME_SC_SGL_INVALID_LAST		= 0xd,
	NVME_SC_SGL_INVALID_COUNT		= 0xe,
	NVME_SC_SGL_INVALID_DATA		= 0xf,
	NVME_SC_SGL_INVALID_METADATA		= 0x10,
	NVME_SC_SGL_INVALID_TYPE		= 0x11,
	NVME_SC_CMB_INVALID_USE			= 0x12,
	NVME_SC_PRP_INVALID_OFFSET		= 0x13,
	NVME_SC_AWU_EXCEEDED			= 0x14,
	NVME_SC_OP_DENIED			= 0x15,
	NVME_SC_SGL_INVALID_OFFSET		= 0x16,
	NVME_SC_HOSTID_FORMAT			= 0x18,
	NVME_SC_KAT_EXPIRED			= 0x19,
	NVME_SC_KAT_INVALID			= 0x1a,
	NVME_SC_CMD_ABORTED_PREMEPT		= 0x1b,
	NVME_SC_SANITIZE_FAILED			= 0x1c,
	NVME_SC_SANITIZE_IN_PROGRESS		= 0x1d,
	NVME_SC_SGL_INVALID_GRANULARITY		= 0x1e,
	NVME_SC_CMD_IN_CMBQ_NOT_SUPP		= 0x1f,
	NVME_SC_NS_WRITE_PROTECTED		= 0x20,
	NVME_SC_CMD_INTERRUPTED			= 0x21,
	NVME_SC_TRAN_TPORT_ERROR		= 0x22,
	NVME_SC_PROHIBITED_BY_CMD_AND_FEAT	= 0x23,
	NVME_SC_ADMIN_CMD_MEDIA_NOT_READY	= 0x24,
	NVME_SC_INVALID_KEY_TAG			= 0x25,
	NVME_SC_HOST_DISPERSED_NS_NOT_ENABLED	= 0x26,
	NVME_SC_HOST_ID_NOT_INITIALIZED		= 0x27,
	NVME_SC_INCORRECT_KEY			= 0x28,
	NVME_SC_FDP_DISABLED			= 0x29,
	NVME_SC_INVALID_PLACEMENT_HANDLE_LIST	= 0x2A,
	NVME_SC_SANITIZE_NS_FAILED		= 0x2B,
	NVME_SC_SANITIZE_NS_IN_PROGRESS		= 0x2C,
	NVME_SC_FAILED_TO_RESTORE_CONFIG	= 0x2D,
	NVME_SC_LBA_RANGE			= 0x80,
	NVME_SC_CAP_EXCEEDED			= 0x81,
	NVME_SC_NS_NOT_READY			= 0x82,
	NVME_SC_RESERVATION_CONFLICT		= 0x83,
	NVME_SC_FORMAT_IN_PROGRESS		= 0x84,
	NVME_SC_INVALID_VALUE_SIZE		= 0x85,
	NVME_SC_INVALID_KEY_SIZE		= 0x86,
	NVME_SC_KV_KEY_NOT_EXISTS		= 0x87,
	NVME_SC_UNRECOVERED_ERROR		= 0x88,
	NVME_SC_KEY_EXISTS			= 0x89,

	/*
	 * Command Specific Status Codes:
	 */
	NVME_SC_CQ_INVALID			= 0x00,
	NVME_SC_QID_INVALID			= 0x01,
	NVME_SC_QUEUE_SIZE			= 0x02,
	NVME_SC_ABORT_LIMIT			= 0x03,
	NVME_SC_ABORT_MISSING			= 0x04,
	NVME_SC_ASYNC_LIMIT			= 0x05,
	NVME_SC_FIRMWARE_SLOT			= 0x06,
	NVME_SC_FIRMWARE_IMAGE			= 0x07,
	NVME_SC_INVALID_VECTOR			= 0x08,
	NVME_SC_INVALID_LOG_PAGE		= 0x09,
	NVME_SC_INVALID_FORMAT			= 0x0a,
	NVME_SC_FW_NEEDS_CONV_RESET		= 0x0b,
	NVME_SC_INVALID_QUEUE			= 0x0c,
	NVME_SC_FEATURE_NOT_SAVEABLE		= 0x0d,
	NVME_SC_FEATURE_NOT_CHANGEABLE		= 0x0e,
	NVME_SC_FEATURE_NOT_PER_NS		= 0x0f,
	NVME_SC_FW_NEEDS_SUBSYS_RESET		= 0x10,
	NVME_SC_FW_NEEDS_RESET			= 0x11,
	NVME_SC_FW_NEEDS_MAX_TIME		= 0x12,
	NVME_SC_FW_ACTIVATE_PROHIBITED		= 0x13,
	NVME_SC_OVERLAPPING_RANGE		= 0x14,
	NVME_SC_NS_INSUFFICIENT_CAP		= 0x15,
	NVME_SC_NS_ID_UNAVAILABLE		= 0x16,
	NVME_SC_NS_ALREADY_ATTACHED		= 0x18,
	NVME_SC_NS_IS_PRIVATE			= 0x19,
	NVME_SC_NS_NOT_ATTACHED			= 0x1a,
	NVME_SC_THIN_PROV_NOT_SUPP		= 0x1b,
	NVME_SC_CTRL_LIST_INVALID		= 0x1c,
	NVME_SC_SELF_TEST_IN_PROGRESS		= 0x1d,
	NVME_SC_BP_WRITE_PROHIBITED		= 0x1e,
	NVME_SC_INVALID_CTRL_ID			= 0x1f,
	NVME_SC_INVALID_SEC_CTRL_STATE		= 0x20,
	NVME_SC_INVALID_CTRL_RESOURCES		= 0x21,
	NVME_SC_INVALID_RESOURCE_ID		= 0x22,
	NVME_SC_PMR_SAN_PROHIBITED		= 0x23,
	NVME_SC_ANA_GROUP_ID_INVALID		= 0x24,
	NVME_SC_ANA_ATTACH_FAILED		= 0x25,
	NVME_SC_INSUFFICIENT_CAP		= 0x26,
	NVME_SC_NS_ATTACHMENT_LIMIT_EXCEEDED	= 0x27,
	NVME_SC_PROHIBIT_CMD_EXEC_NOT_SUPPORTED = 0x28,

	/*
	 * Command Set Specific - Namespace Types commands:
	 */
	NVME_SC_IOCS_NOT_SUPPORTED		= 0x29,
	NVME_SC_IOCS_NOT_ENABLED		= 0x2a,
	NVME_SC_IOCS_COMBINATION_REJECTED	= 0x2b,
	NVME_SC_INVALID_IOCS			= 0x2c,
	NVME_SC_ID_UNAVAILABLE			= 0x2d,

	/*
	 * Discovery Information Management
	 */
	NVME_SC_INVALID_DISCOVERY_INFO		= 0x2f,
	NVME_SC_ZONING_DATA_STRUCT_LOCKED	= 0x30,
	NVME_SC_ZONING_DATA_STRUCT_NOTFND	= 0x31,
	NVME_SC_INSUFFICIENT_DISC_RES		= 0x32,
	NVME_SC_REQSTD_FUNCTION_DISABLED	= 0x33,
	NVME_SC_ZONEGRP_ORIGINATOR_INVLD	= 0x34,
	NVME_SC_INVALID_HOST			= 0x35,
	NVME_SC_INVALID_NVM_SUBSYSTEM		= 0x36,

	/*
	 * Command Set Specific - Live Migration
	 */
	NVME_SC_INVALID_CONTROLER_DATA_QUEUE	= 0x37,
	NVME_SC_NOT_ENOUGH_RESOURCES		= 0x38,
	NVME_SC_CONTROLLER_SUSPENDED		= 0x39,
	NVME_SC_CONTROLLER_NOT_SUSPENDED	= 0x3A,
	NVME_SC_CONTROLLER_DATA_QUEUE_FULL	= 0x3B,

	/*
	 * Command Set Specific - Sanitize Namespace
	 */
	NVME_SC_EXCEEDS_MAX_NS_SANITIZE		= 0x12,

	/*
	 * Command Set Specific - Firmware Commit
	 */
	NVME_SC_MFG_DEFAULT_PERSONALITY_REQUIRED = 0x3d,

	/*
	 * Command Set Specific - Set Features
	 */
	NVME_SC_INVALID_POWER_LIMIT		= 0x3e,
	NVME_SC_CROSS_CTRL_RESET_IN_PROGRESS	= 0x3f,
	NVME_SC_CROSS_CTRL_RESET_LOG_FULL	= 0x40,
	NVME_SC_CROSS_CTRL_RESET_LIMIT_EXCEEDED = 0x41,

	/*
	 * Command Set Specific - Manage Exported NVM Subsystem Send
	 */
	NVME_SC_CONTROLLER_ACTIVE		= 0x42,
	NVME_SC_INVALID_EXPORTED_ASSOCIATION	= 0x43,
	NVME_SC_INVALID_EXPORTED_CONFIG_STATE	= 0x44,

	/*
	 * I/O Command Set Specific - NVM commands:
	 */
	NVME_SC_BAD_ATTRIBUTES		= 0x80,
	NVME_SC_INVALID_PI		= 0x81,
	NVME_SC_READ_ONLY		= 0x82,
	NVME_SC_CMD_SIZE_LIMIT_EXCEEDED = 0x83,
	NVME_SC_INVALID_CMD_ID		= 0x84,
	NVME_SC_INCOMPATIBLE_NS		= 0x85,
	NVME_SC_FAST_COPY_NOT_POSSIBLE	= 0x86,
	NVME_SC_OVERLAPPING_IO_RANGE	= 0x87,
	NVME_SC_INSUFFICIENT_RESOURCES	= 0x89,

	/*
	 * I/O Command Set Specific - Fabrics commands:
	 */
	NVME_SC_CONNECT_FORMAT		= 0x80,
	NVME_SC_CONNECT_CTRL_BUSY	= 0x81,
	NVME_SC_CONNECT_INVALID_PARAM	= 0x82,
	NVME_SC_CONNECT_RESTART_DISC	= 0x83,
	NVME_SC_CONNECT_INVALID_HOST	= 0x84,
	NVME_SC_DISCONNECT_INVALID_QTYPE= 0x85,
	NVME_SC_DISCOVERY_RESTART	= 0x90,
	NVME_SC_AUTH_REQUIRED		= 0x91,

	/*
	 * I/O Command Set Specific - ZNS commands:
	 */
	NVME_SC_ZNS_INVALID_OP_REQUEST	       = 0xb6,
	NVME_SC_ZNS_ZRWA_RESOURCES_UNAVAILABLE = 0xb7,
	NVME_SC_ZNS_BOUNDARY_ERROR	       = 0xb8,
	NVME_SC_ZNS_FULL		       = 0xb9,
	NVME_SC_ZNS_READ_ONLY		       = 0xba,
	NVME_SC_ZNS_OFFLINE		       = 0xbb,
	NVME_SC_ZNS_INVALID_WRITE	       = 0xbc,
	NVME_SC_ZNS_TOO_MANY_ACTIVE	       = 0xbd,
	NVME_SC_ZNS_TOO_MANY_OPENS	       = 0xbe,
	NVME_SC_ZNS_INVAL_TRANSITION	       = 0xbf,

	/*
	 * Media and Data Integrity Errors:
	 */
	NVME_SC_WRITE_FAULT		= 0x80,
	NVME_SC_READ_ERROR		= 0x81,
	NVME_SC_GUARD_CHECK		= 0x82,
	NVME_SC_APPTAG_CHECK		= 0x83,
	NVME_SC_REFTAG_CHECK		= 0x84,
	NVME_SC_COMPARE_FAILED		= 0x85,
	NVME_SC_ACCESS_DENIED		= 0x86,
	NVME_SC_UNWRITTEN_BLOCK		= 0x87,
	NVME_SC_STORAGE_TAG_CHECK	= 0x88,

	/*
	 * Path-related Errors:
	 */
	NVME_SC_ANA_INTERNAL_PATH_ERROR	= 0x00,
	NVME_SC_ANA_PERSISTENT_LOSS	= 0x01,
	NVME_SC_ANA_INACCESSIBLE	= 0x02,
	NVME_SC_ANA_TRANSITION		= 0x03,
	NVME_SC_CTRL_PATH_ERROR		= 0x60,
	NVME_SC_HOST_PATH_ERROR		= 0x70,
	NVME_SC_CMD_ABORTED_BY_HOST	= 0x71,

	/*
	 * Additional status field flags
	 */
	NVME_SC_CRD			= 0x1800,
	NVME_SC_MORE			= 0x2000,
	NVME_SC_DNR			= 0x4000,
};

/**
 * nvme_status_code_type() - Returns the NVMe Status Code Type
 * @status_field:	The NVMe Completion Queue Entry's Status Field
 *			See &enum nvme_status_field
 *
 * Return: status code type
 */
static inline __u16 nvme_status_code_type(__u16 status_field)
{
	return NVME_GET(status_field, SCT);
}

/**
 * nvme_status_code() - Returns the NVMe Status Code
 * @status_field:	The NVMe Completion Queue Entry's Status Field
 *			See &enum nvme_status_field
 *
 * Return: status code
 */
static inline __u16 nvme_status_code(__u16 status_field)
{
	return NVME_GET(status_field, SC);
}

/**
 * enum nvme_status_type - type encoding for NVMe return values, when
 * represented as an int.
 *
 * The nvme_* api returns an int, with negative values indicating an internal
 * or syscall error, zero signifying success, positive values representing
 * the NVMe status.
 *
 * That latter case (the NVMe status) may represent status values from
 * different parts of the transport/controller/etc, and are at most 16 bits of
 * data. So, we use the most-significant 3 bits of the signed int to indicate
 * which type of status this is.
 *
 * @NVME_STATUS_TYPE_SHIFT: shift value for status bits
 * @NVME_STATUS_TYPE_MASK:  mask value for status bits
 *
 * @NVME_STATUS_TYPE_NVME:  NVMe command status value, typically from CDW3
 * @NVME_STATUS_TYPE_MI:    NVMe-MI header status
 */
enum nvme_status_type {
	NVME_STATUS_TYPE_SHIFT		= 27,
	NVME_STATUS_TYPE_MASK		= 0x7,

	NVME_STATUS_TYPE_NVME		= 0,
	NVME_STATUS_TYPE_MI		= 1,
};

#define NVME_STATUS_TYPE(type)	NVME_GET(type, STATUS_TYPE)

/**
 * nvme_status_get_type() - extract the type from a nvme_* return value
 * @status: the (non-negative) return value from the NVMe API
 *
 * Return: the type component of the status.
 */
static inline __u32 nvme_status_get_type(int status)
{
	return NVME_GET(status, STATUS_TYPE);
}

/**
 * nvme_status_get_value() - extract the status value from a nvme_* return
 * value
 * @status: the (non-negative) return value from the NVMe API
 *
 * Return: the value component of the status; the set of values will depend
 * on the status type.
 */
static inline __u32 nvme_status_get_value(int status)
{
	return status & ~NVME_SET(NVME_STATUS_TYPE_MASK, STATUS_TYPE);
}

/**
 * nvme_status_equals() - helper to check a status against a type and value
 * @status: the (non-negative) return value from the NVMe API
 * @type: the status type
 * @value: the status value
 *
 * Return: true if @status is of the specified type and value
 */
static inline __u32 nvme_status_equals(int status, enum nvme_status_type type,
				       unsigned int value)
{
	if (status < 0)
		return false;

	return nvme_status_get_type(status) == type &&
		nvme_status_get_value(status) == value;
}

/**
 * enum nvme_admin_opcode - Known NVMe admin opcodes
 * @nvme_admin_delete_sq:		Delete I/O Submission Queue
 * @nvme_admin_create_sq:		Create I/O Submission Queue
 * @nvme_admin_get_log_page:		Get Log Page
 * @nvme_admin_delete_cq:		Delete I/O Completion Queue
 * @nvme_admin_create_cq:		Create I/O Completion Queue
 * @nvme_admin_identify:		Identify
 * @nvme_admin_abort_cmd:		Abort
 * @nvme_admin_set_features:		Set Features
 * @nvme_admin_get_features:		Get Features
 * @nvme_admin_async_event:		Asynchronous Event Request
 * @nvme_admin_ns_mgmt:			Namespace Management
 * @nvme_admin_fw_activate:		Firmware Commit
 * @nvme_admin_fw_commit:		Firmware Commit
 * @nvme_admin_fw_download:		Firmware Image Download
 * @nvme_admin_dev_self_test:		Device Self-test
 * @nvme_admin_ns_attach:		Namespace Attachment
 * @nvme_admin_keep_alive:		Keep Alive
 * @nvme_admin_directive_send:		Directive Send
 * @nvme_admin_directive_recv:		Directive Receive
 * @nvme_admin_virtual_mgmt:		Virtualization Management
 * @nvme_admin_nvme_mi_send:		NVMe-MI Send
 * @nvme_admin_nvme_mi_recv:		NVMe-MI Receive
 * @nvme_admin_capacity_mgmt:		Capacity Management
 * @nvme_admin_discovery_info_mgmt:	Discovery Information Management (DIM)
 * @nvme_admin_fabric_zoning_recv:	Fabric Zoning Receive
 * @nvme_admin_lockdown:		Lockdown
 * @nvme_admin_fabric_zoning_lookup:	Fabric Zoning Lookup
 * @nvme_admin_clear_export_nvm_res:	Clear Exported NVM Resource Configuration
 * @nvme_admin_fabric_zoning_send:	Fabric Zoning Send
 * @nvme_admin_manage_export_nvms_receive:	Manage Exported NVM Subsystem Receive
 * @nvme_admin_manage_export_nvms_send:	Manage Exported NVM Subsystem Send
 * @nvme_admin_manage_export_ns:	Manage Exported Namespace
 * @nvme_admin_manage_export_port:	Manage Exported Port
 * @nvme_admin_cross_ctrl_reset:	Cross-Controller Reset
 * @nvme_admin_send_disc_log_page:	Send Discovery Log Page
 * @nvme_admin_track_send:		Track Send
 * @nvme_admin_track_receive:		Track Receive
 * @nvme_admin_migration_send:		Migration Send
 * @nvme_admin_migration_receive:	Migration Receive
 * @nvme_admin_ctrl_data_queue:		Controller Data Queue
 * @nvme_admin_dbbuf:			Doorbell Buffer Config
 * @nvme_admin_fabrics:			Fabrics Commands
 * @nvme_admin_format_nvm:		Format NVM
 * @nvme_admin_security_send:		Security Send
 * @nvme_admin_security_recv:		Security Receive
 * @nvme_admin_sanitize_nvm:		Sanitize
 * @nvme_admin_load_program:		Load Program
 * @nvme_admin_get_lba_status:		Get LBA Status
 * @nvme_admin_program_act_mgmt:	Program Activation Management
 * @nvme_admin_mem_range_set_mgmt:	Memory Range Set Management
 * @nvme_admin_sanitize_ns:		Sanitize Namespace
 */
enum nvme_admin_opcode {
	nvme_admin_delete_sq		= 0x00,
	nvme_admin_create_sq		= 0x01,
	nvme_admin_get_log_page		= 0x02,
	nvme_admin_delete_cq		= 0x04,
	nvme_admin_create_cq		= 0x05,
	nvme_admin_identify		= 0x06,
	nvme_admin_abort_cmd		= 0x08,
	nvme_admin_set_features		= 0x09,
	nvme_admin_get_features		= 0x0a,
	nvme_admin_async_event		= 0x0c,
	nvme_admin_ns_mgmt		= 0x0d,
	nvme_admin_fw_commit		= 0x10,
	nvme_admin_fw_activate		= nvme_admin_fw_commit,
	nvme_admin_fw_download		= 0x11,
	nvme_admin_dev_self_test	= 0x14,
	nvme_admin_ns_attach		= 0x15,
	nvme_admin_keep_alive		= 0x18,
	nvme_admin_directive_send	= 0x19,
	nvme_admin_directive_recv	= 0x1a,
	nvme_admin_virtual_mgmt		= 0x1c,
	nvme_admin_nvme_mi_send		= 0x1d,
	nvme_admin_nvme_mi_recv		= 0x1e,
	nvme_admin_capacity_mgmt	= 0x20,
	nvme_admin_discovery_info_mgmt	= 0x21,
	nvme_admin_fabric_zoning_recv	= 0x22,
	nvme_admin_lockdown		= 0x24,
	nvme_admin_fabric_zoning_lookup	= 0x25,
	nvme_admin_clear_export_nvm_res	= 0x28,
	nvme_admin_fabric_zoning_send	= 0x29,
	nvme_admin_manage_export_nvms_receive	= 0x2a,
	nvme_admin_manage_export_nvms_send	= 0x2d,
	nvme_admin_manage_export_ns	= 0x31,
	nvme_admin_manage_export_port	= 0x35,
	nvme_admin_cross_ctrl_reset	= 0x38,
	nvme_admin_send_disc_log_page	= 0x39,
	nvme_admin_track_send		= 0x3d,
	nvme_admin_track_receive	= 0x3e,
	nvme_admin_migration_send	= 0x41,
	nvme_admin_migration_receive	= 0x42,
	nvme_admin_ctrl_data_queue	= 0x45,
	nvme_admin_dbbuf		= 0x7c,
	nvme_admin_fabrics		= 0x7f,
	nvme_admin_format_nvm		= 0x80,
	nvme_admin_security_send	= 0x81,
	nvme_admin_security_recv	= 0x82,
	nvme_admin_sanitize_nvm		= 0x84,
	nvme_admin_load_program		= 0x85,
	nvme_admin_get_lba_status	= 0x86,
	nvme_admin_program_act_mgmt	= 0x88,
	nvme_admin_mem_range_set_mgmt	= 0x89,
	nvme_admin_sanitize_ns		= 0x8c,
};

/**
 * enum nvme_abort_cqe_dw0 - Abort Command – Completion Queue Entry Dword 0
 * @NVME_ABORT_CQE_DW0_IANP: Immediate Abort Not Performed: if set to '1',
 *			     then an immediate abort was not performed for
 *			     any reason. If cleared to '0', then an
 *			     immediate abort was performed.
 */
enum nvme_abort_cqe_dw0 {
	NVME_ABORT_CQE_DW0_IANP	= 1 << 0,
};

/**
 * enum nvme_async_event_cqe_dw0 - AER command – CQ entry Dword 0
 * @NVME_ASYNC_EVENT_CQE_DW0_AET_SHIFT: AET shift
 * @NVME_ASYNC_EVENT_CQE_DW0_AEI_SHIFT: AEI shift
 * @NVME_ASYNC_EVENT_CQE_DW0_LID_SHIFT: LID shift
 * @NVME_ASYNC_EVENT_CQE_DW0_AET_MASK: AET mask
 * @NVME_ASYNC_EVENT_CQE_DW0_AEI_MASK: AEI mask
 * @NVME_ASYNC_EVENT_CQE_DW0_LID_MASK: LID mask
 */
enum nvme_async_event_cqe_dw0 {
	NVME_ASYNC_EVENT_CQE_DW0_AET_SHIFT	= 0,
	NVME_ASYNC_EVENT_CQE_DW0_AEI_SHIFT	= 8,
	NVME_ASYNC_EVENT_CQE_DW0_LID_SHIFT	= 16,
	NVME_ASYNC_EVENT_CQE_DW0_AET_MASK	= 0x7,
	NVME_ASYNC_EVENT_CQE_DW0_AEI_MASK	= 0xff,
	NVME_ASYNC_EVENT_CQE_DW0_LID_MASK	= 0xff,
};

#define NVME_ASYNC_EVENT_CQE_DW0_AET(dw0) NVME_GET(dw0, ASYNC_EVENT_CQE_DW0_AET)
#define NVME_ASYNC_EVENT_CQE_DW0_AEI(dw0) NVME_GET(dw0, ASYNC_EVENT_CQE_DW0_AEI)
#define NVME_ASYNC_EVENT_CQE_DW0_LID(dw0) NVME_GET(dw0, ASYNC_EVENT_CQE_DW0_LID)

/**
 * enum nvme_cmd_format_mset - Format NVM - Metadata Settings
 * @NVME_FORMAT_MSET_SEPARATE:	indicates that the metadata is transferred
 *				as part of a separate buffer.
 * @NVME_FORMAT_MSET_EXTENDED:	indicates that the metadata is transferred
 *				as part of an extended data LBA.
 */
enum nvme_cmd_format_mset {
	NVME_FORMAT_MSET_SEPARATE				= 0,
	NVME_FORMAT_MSET_EXTENDED				= 1,
};

/**
 * enum nvme_cmd_format_pi - Format NVM - Protection Information
 * @NVME_FORMAT_PI_DISABLE: Protection information is not enabled.
 * @NVME_FORMAT_PI_TYPE1:   Protection information is enabled, Type 1.
 * @NVME_FORMAT_PI_TYPE2:   Protection information is enabled, Type 2.
 * @NVME_FORMAT_PI_TYPE3:   Protection information is enabled, Type 3.
 */
enum nvme_cmd_format_pi {
	NVME_FORMAT_PI_DISABLE					= 0,
	NVME_FORMAT_PI_TYPE1					= 1,
	NVME_FORMAT_PI_TYPE2					= 2,
	NVME_FORMAT_PI_TYPE3					= 3,
};

/**
 * enum nvme_cmd_format_pil - Format NVM - Protection Information Location
 * @NVME_FORMAT_PIL_LAST:  Protection information is transferred as the last
 *			   bytes of metadata.
 * @NVME_FORMAT_PIL_FIRST: Protection information is transferred as the first
 *			   bytes of metadata.
 */
enum nvme_cmd_format_pil {
	NVME_FORMAT_PIL_LAST					= 0,
	NVME_FORMAT_PIL_FIRST					= 1,
};

/**
 * enum nvme_cmd_format_ses - Format NVM - Secure Erase Settings
 * @NVME_FORMAT_SES_NONE:	     No secure erase operation requested.
 * @NVME_FORMAT_SES_USER_DATA_ERASE: User Data Erase: All user data shall be erased,
 *				     contents of the user data after the erase is
 *				     indeterminate (e.g. the user data may be zero
 *				     filled, one filled, etc.). If a User Data Erase
 *				     is requested and all affected user data is
 *				     encrypted, then the controller is allowed
 *				     to use a cryptographic erase to perform
 *				     the requested User Data Erase.
 * @NVME_FORMAT_SES_CRYPTO_ERASE:    Cryptographic Erase: All user data shall
 *				     be erased cryptographically. This is
 *				     accomplished by deleting the encryption key.
 */
enum nvme_cmd_format_ses {
	NVME_FORMAT_SES_NONE					= 0,
	NVME_FORMAT_SES_USER_DATA_ERASE				= 1,
	NVME_FORMAT_SES_CRYPTO_ERASE				= 2,
};

/**
 * enum nvme_ns_mgmt_sel - Namespace Management - Select
 * @NVME_NS_MGMT_SEL_CREATE:	Namespace Create selection
 * @NVME_NS_MGMT_SEL_DELETE:	Namespace Delete selection
 * @NVME_NS_MGMT_SEL_RESTORE_DEFAULT_CONFIG:	Restore Default Namespace
 *						Configuration selection
 */
enum nvme_ns_mgmt_sel {
	NVME_NS_MGMT_SEL_CREATE					= 0,
	NVME_NS_MGMT_SEL_DELETE					= 1,
	NVME_NS_MGMT_SEL_RESTORE_DEFAULT_CONFIG			= 2,
};

/**
 * enum nvme_ns_attach_sel - Namespace Attachment - Select
 * @NVME_NS_ATTACH_SEL_CTRL_ATTACH:	Namespace attach selection
 * @NVME_NS_ATTACH_SEL_CTRL_DEATTACH:	Namespace detach selection
 */
enum nvme_ns_attach_sel {
	NVME_NS_ATTACH_SEL_CTRL_ATTACH				= 0,
	NVME_NS_ATTACH_SEL_CTRL_DEATTACH			= 1,
};

/**
 * enum nvme_fw_commit_ca - Firmware Commit - Commit Action
 * @NVME_FW_COMMIT_CA_REPLACE:				Downloaded image replaces the existing
 *							image, if any, in the specified Firmware
 *							Slot. The newly placed image is not
 *							activated.
 * @NVME_FW_COMMIT_CA_REPLACE_AND_ACTIVATE:		Downloaded image replaces the existing
 *							image, if any, in the specified Firmware
 *							Slot. The newly placed image is activated
 *							at the next Controller Level Reset.
 * @NVME_FW_COMMIT_CA_SET_ACTIVE:			The existing image in the specified
 *							Firmware Slot is activated at the
 *							next Controller Level Reset.
 * @NVME_FW_COMMIT_CA_REPLACE_AND_ACTIVATE_IMMEDIATE:	Downloaded image replaces the existing
 *							image, if any, in the specified Firmware
 *							Slot and is then activated immediately.
 *							If there is not a newly downloaded image,
 *							then the existing image in the specified
 *							firmware slot is activated immediately.
 * @NVME_FW_COMMIT_CA_REPLACE_BOOT_PARTITION:		Downloaded image replaces the Boot
 *							Partition specified by the Boot
 *							Partition ID field.
 * @NVME_FW_COMMIT_CA_ACTIVATE_BOOT_PARTITION:		Mark the Boot Partition specified in
 *							the BPID field as active and update
 *							BPINFO.ABPID.
 */
enum nvme_fw_commit_ca {
	NVME_FW_COMMIT_CA_REPLACE				= 0,
	NVME_FW_COMMIT_CA_REPLACE_AND_ACTIVATE			= 1,
	NVME_FW_COMMIT_CA_SET_ACTIVE				= 2,
	NVME_FW_COMMIT_CA_REPLACE_AND_ACTIVATE_IMMEDIATE	= 3,
	NVME_FW_COMMIT_CA_REPLACE_BOOT_PARTITION		= 6,
	NVME_FW_COMMIT_CA_ACTIVATE_BOOT_PARTITION		= 7,
};

/**
 * enum nvme_fw_commit_mud - Firmware Commit - Multiple Update Detected
 * @NVME_FW_COMMIT_MUD_ADMIN_SQ_SHIFT:	Admin SQ shift
 * @NVME_FW_COMMIT_MUD_ADMIN_SQ_MASK:	Admin SQ mask
 * @NVME_FW_COMMIT_MUD_MGMT_EP_SHIFT:	Mgmt Endpoint shift
 * @NVME_FW_COMMIT_MUD_MGMT_EP_MASK:	Mgmt Endpoint mask
 */
enum nvme_fw_commit_mud {
	NVME_FW_COMMIT_MUD_ADMIN_SQ_SHIFT	= 0,
	NVME_FW_COMMIT_MUD_ADMIN_SQ_MASK	= 0x1,
	NVME_FW_COMMIT_MUD_MGMT_EP_SHIFT	= 1,
	NVME_FW_COMMIT_MUD_MGMT_EP_MASK		= 0x1,
};

#define NVME_FW_COMMIT_MUD_ADMIN_SQ(v)	NVME_GET(v, FW_COMMIT_MUD_ADMIN_SQ)
#define NVME_FW_COMMIT_MUD_MGMT_EP(v)	NVME_GET(v, FW_COMMIT_MUD_MGMT_EP)

/**
 * enum nvme_directive_dtype - Directive Types
 * @NVME_DIRECTIVE_DTYPE_IDENTIFY:	Identify directive type
 * @NVME_DIRECTIVE_DTYPE_STREAMS:	Streams directive type
 */
enum nvme_directive_dtype {
	NVME_DIRECTIVE_DTYPE_IDENTIFY				= 0,
	NVME_DIRECTIVE_DTYPE_STREAMS				= 1,
};

/**
 * enum nvme_directive_receive_doper - Directive Receive Directive Operation
 * @NVME_DIRECTIVE_RECEIVE_IDENTIFY_DOPER_PARAM:
 * @NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_PARAM:
 * @NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_STATUS:
 * @NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_RESOURCE:
 */
enum nvme_directive_receive_doper {
	NVME_DIRECTIVE_RECEIVE_IDENTIFY_DOPER_PARAM		= 0x01,
	NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_PARAM		= 0x01,
	NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_STATUS		= 0x02,
	NVME_DIRECTIVE_RECEIVE_STREAMS_DOPER_RESOURCE		= 0x03,
};

/**
 * enum nvme_directive_send_doper - Directive Send Directive Operation
 * @NVME_DIRECTIVE_SEND_IDENTIFY_DOPER_ENDIR:
 * @NVME_DIRECTIVE_SEND_STREAMS_DOPER_RELEASE_IDENTIFIER:
 * @NVME_DIRECTIVE_SEND_STREAMS_DOPER_RELEASE_RESOURCE:
 */
enum nvme_directive_send_doper {
	NVME_DIRECTIVE_SEND_IDENTIFY_DOPER_ENDIR		= 0x01,
	NVME_DIRECTIVE_SEND_STREAMS_DOPER_RELEASE_IDENTIFIER	= 0x01,
	NVME_DIRECTIVE_SEND_STREAMS_DOPER_RELEASE_RESOURCE	= 0x02,
};

/**
 * enum nvme_directive_send_identify_endir - Enable Directive
 * @NVME_DIRECTIVE_SEND_IDENTIFY_ENDIR_DISABLE:
 * @NVME_DIRECTIVE_SEND_IDENTIFY_ENDIR_ENABLE:
 */
enum nvme_directive_send_identify_endir {
	NVME_DIRECTIVE_SEND_IDENTIFY_ENDIR_DISABLE		= 0,
	NVME_DIRECTIVE_SEND_IDENTIFY_ENDIR_ENABLE		= 1,
};

/**
 * enum nvme_sanitize_sanact - Sanitize Action
 * @NVME_SANITIZE_SANACT_EXIT_FAILURE:	     Exit Failure Mode.
 * @NVME_SANITIZE_SANACT_START_BLOCK_ERASE:  Start a Block Erase sanitize operation.
 * @NVME_SANITIZE_SANACT_START_OVERWRITE:    Start an Overwrite sanitize operation.
 * @NVME_SANITIZE_SANACT_START_CRYPTO_ERASE: Start a Crypto Erase sanitize operation.
 * @NVME_SANITIZE_SANACT_EXIT_MEDIA_VERIF:   Exit Media Verification State
 */
enum nvme_sanitize_sanact {
	NVME_SANITIZE_SANACT_EXIT_FAILURE			= 1,
	NVME_SANITIZE_SANACT_START_BLOCK_ERASE			= 2,
	NVME_SANITIZE_SANACT_START_OVERWRITE			= 3,
	NVME_SANITIZE_SANACT_START_CRYPTO_ERASE			= 4,
	NVME_SANITIZE_SANACT_EXIT_MEDIA_VERIF			= 5,
};

/**
 * enum nvme_dst_stc - Action taken by the Device Self-test command
 * @NVME_DST_STC_SHORT:	 Start a short device self-test operation
 * @NVME_DST_STC_LONG:	 Start an extended device self-test operation
 * @NVME_DST_STC_HOST_INIT:Start a Host-Initiated Refresh operation
 * @NVME_DST_STC_VS:	 Start a vendor specific device self-test operation
 * @NVME_DST_STC_ABORT:	 Abort device self-test operation
 */
enum nvme_dst_stc {
	NVME_DST_STC_SHORT					= 0x1,
	NVME_DST_STC_LONG					= 0x2,
	NVME_DST_STC_HOST_INIT					= 0x3,
	NVME_DST_STC_VS						= 0xe,
	NVME_DST_STC_ABORT					= 0xf,
};

/**
 * enum nvme_virt_mgmt_act - Virtualization Management - Action
 * @NVME_VIRT_MGMT_ACT_PRIM_CTRL_FLEX_ALLOC:	Primary Controller Flexible
 *						Allocation
 * @NVME_VIRT_MGMT_ACT_OFFLINE_SEC_CTRL:	Secondary Controller Offline
 * @NVME_VIRT_MGMT_ACT_ASSIGN_SEC_CTRL:		Secondary Controller Assign
 * @NVME_VIRT_MGMT_ACT_ONLINE_SEC_CTRL:		Secondary Controller Online
 */
enum nvme_virt_mgmt_act {
	NVME_VIRT_MGMT_ACT_PRIM_CTRL_FLEX_ALLOC			= 1,
	NVME_VIRT_MGMT_ACT_OFFLINE_SEC_CTRL			= 7,
	NVME_VIRT_MGMT_ACT_ASSIGN_SEC_CTRL			= 8,
	NVME_VIRT_MGMT_ACT_ONLINE_SEC_CTRL			= 9,
};

/**
 * enum nvme_capacity_mgmt_oper - Capacity Management - Operation (OPER)
 * @NVME_CAPACITY_MGMT_OPER_RESTORE_DEFAULT_CONFIG:	Restore Default
 *		Capacity Management Configuration: restores the default
 *		Endurance Groups and NVM Sets configuration in the NVM
 *		subsystem. The Element Identifier field should be set to
 *		0h and shall be ignored by the controller.
 */
enum nvme_capacity_mgmt_oper {
	NVME_CAPACITY_MGMT_OPER_RESTORE_DEFAULT_CONFIG		= 0x5,
};

/**
 * enum nvme_virt_mgmt_rt - Virtualization Management - Resource Type
 * @NVME_VIRT_MGMT_RT_VQ_RESOURCE:	VQ Resources
 * @NVME_VIRT_MGMT_RT_VI_RESOURCE:	VI Resources
 */
enum nvme_virt_mgmt_rt {
	NVME_VIRT_MGMT_RT_VQ_RESOURCE				= 0,
	NVME_VIRT_MGMT_RT_VI_RESOURCE				= 1,
};

/**
 * enum nvme_fctype - Fabrics Command Types
 * @nvme_fabrics_type_property_set:	Property set
 * @nvme_fabrics_type_connect:		Connect
 * @nvme_fabrics_type_property_get:	Property Get
 * @nvme_fabrics_type_auth_send:	Authentication Send
 * @nvme_fabrics_type_auth_receive:	Authentication Receive
 * @nvme_fabrics_type_disconnect:	Disconnect
 */
enum nvme_fctype {
	nvme_fabrics_type_property_set		= 0x00,
	nvme_fabrics_type_connect		= 0x01,
	nvme_fabrics_type_property_get		= 0x04,
	nvme_fabrics_type_auth_send		= 0x05,
	nvme_fabrics_type_auth_receive		= 0x06,
	nvme_fabrics_type_disconnect		= 0x08,
};

/**
 * enum nvme_data_tfr - Data transfer direction of the command
 * @NVME_DATA_TFR_NO_DATA_TFR:		No data transfer
 * @NVME_DATA_TFR_HOST_TO_CTRL:		Host to controller
 * @NVME_DATA_TFR_CTRL_TO_HOST:		Controller to host
 * @NVME_DATA_TFR_BIDIRECTIONAL:	Bidirectional
 */
enum nvme_data_tfr {
	NVME_DATA_TFR_NO_DATA_TFR	= 0x0,
	NVME_DATA_TFR_HOST_TO_CTRL	= 0x1,
	NVME_DATA_TFR_CTRL_TO_HOST	= 0x2,
	NVME_DATA_TFR_BIDIRECTIONAL	= 0x3,
};

/**
 * enum nvme_io_opcode - Opcodes for I/O Commands
 * @nvme_cmd_flush:		Flush
 * @nvme_cmd_write:		Write
 * @nvme_cmd_read:		Read
 * @nvme_cmd_write_uncor:	Write Uncorrectable
 * @nvme_cmd_compare:		Compare
 * @nvme_cmd_write_zeroes:	write Zeros
 * @nvme_cmd_dsm:		Dataset Management
 * @nvme_cmd_verify:		Verify
 * @nvme_cmd_resv_register:	Reservation Register
 * @nvme_cmd_resv_report:	Reservation Report
 * @nvme_cmd_resv_acquire:	Reservation Acquire
 * @nvme_cmd_io_mgmt_recv:	I/O Management Receive
 * @nvme_cmd_resv_release:	Reservation Release
 * @nvme_cmd_cancel:		Cancel
 * @nvme_cmd_copy:		Copy
 * @nvme_cmd_io_mgmt_send:	I/O Management Send
 * @nvme_zns_cmd_mgmt_send:	Zone Management Send
 * @nvme_zns_cmd_mgmt_recv:	Zone Management Receive
 * @nvme_zns_cmd_append:	Zone Append
 * @nvme_cmd_fabric:		Fabric Commands
 */
enum nvme_io_opcode {
	nvme_cmd_flush		= 0x00,
	nvme_cmd_write		= 0x01,
	nvme_cmd_read		= 0x02,
	nvme_cmd_write_uncor	= 0x04,
	nvme_cmd_compare	= 0x05,
	nvme_cmd_write_zeroes	= 0x08,
	nvme_cmd_dsm		= 0x09,
	nvme_cmd_verify		= 0x0c,
	nvme_cmd_resv_register	= 0x0d,
	nvme_cmd_resv_report	= 0x0e,
	nvme_cmd_resv_acquire	= 0x11,
	nvme_cmd_io_mgmt_recv	= 0x12,
	nvme_cmd_resv_release	= 0x15,
	nvme_cmd_cancel		= 0x18,
	nvme_cmd_copy		= 0x19,
	nvme_cmd_io_mgmt_send	= 0x1d,
	nvme_zns_cmd_mgmt_send	= 0x79,
	nvme_zns_cmd_mgmt_recv	= 0x7a,
	nvme_zns_cmd_append	= 0x7d,
	nvme_cmd_fabric		= 0x7f,
};

/**
 * enum nvme_kv_opcode - Opcodes for KV Commands
 * @nvme_kv_cmd_flush:				Flush
 * @nvme_kv_cmd_store:				Store
 * @nvme_kv_cmd_retrieve:			Retrieve
 * @nvme_kv_cmd_list:				List
 * @nvme_kv_cmd_resv_register:			Reservation Register
 * @nvme_kv_cmd_resv_report:			Reservation Report
 * @nvme_kv_cmd_delete:				Delete
 * @nvme_kv_cmd_resv_acquire:			Reservation Acquire
 * @nvme_kv_cmd_exist:				Exist
 * @nvme_kv_cmd_resv_release:			Reservation Release
 */
enum nvme_kv_opcode {
	nvme_kv_cmd_flush			= 0x00,
	nvme_kv_cmd_store			= 0x01,
	nvme_kv_cmd_retrieve			= 0x02,
	nvme_kv_cmd_list			= 0x06,
	nvme_kv_cmd_resv_register		= 0x0d,
	nvme_kv_cmd_resv_report			= 0x0e,
	nvme_kv_cmd_delete			= 0x10,
	nvme_kv_cmd_resv_acquire		= 0x11,
	nvme_kv_cmd_exist			= 0x14,
	nvme_kv_cmd_resv_release		= 0x15,
};

#ifndef SWIG
/**
 * enum nvme_ns_mgmt_zns_znsco - Zoned Namespace Create Options, see
 *				  &struct nvme_ns_mgmt_host_sw_specified.zns.znsco
 * @NVME_NS_MGMT_ZNSCO_AZR:	Allocate ZRWA Resources (AZR)
 */
enum nvme_ns_mgmt_zns_znsco {
	NVME_NS_MGMT_ZNSCO_AZR	= 1 << 0,
};

/**
 * struct nvme_ns_mgmt_host_sw_specified - Namespace management Host Software
 * Specified Fields.
 * @nsze:     Namespace Size indicates the total size of the namespace in
 *	      logical blocks. The number of logical blocks is based on the
 *	      formatted LBA size.
 * @ncap:     Namespace Capacity indicates the maximum number of logical blocks
 *	      that may be allocated in the namespace at any point in time. The
 *	      number of logical blocks is based on the formatted LBA size.
 * @rsvd16:   Reserved
 * @flbas:    Formatted LBA Size, see &enum nvme_id_ns_flbas.
 * @rsvd27:   Reserved
 * @dps:      End-to-end Data Protection Type Settings, see
 *	      &enum nvme_id_ns_dps.
 * @nmic:     Namespace Multi-path I/O and Namespace Sharing Capabilities, see
 *	      &enum nvme_id_ns_nmic.
 * @rsvd31:   Reserved
 * @anagrpid: ANA Group Identifier indicates the ANA Group Identifier of the
 *	      ANA group of which the namespace is a member.
 * @rsvd96:   Reserved
 * @nvmsetid: NVM Set Identifier indicates the NVM Set with which this
 *	      namespace is associated.
 * @endgid:   Endurance Group Identifier indicates the Endurance Group with
 *	      which this namespace is associated.
 * @rsvd104:  Reserved
 * @lbstm:    Logical Block Storage Tag Mask Identifies the mask for the
 *        Storage Tag field for the protection information
 * @nphndls:  Number of Placement Handles specifies the number of Placement
 *        Handles included in the Placement Handle List
 * @rsvd394:  Reserved
 * @rsvd499:  Reserved for I/O Command Sets that extend this specification.
 * @zns:      rsvd499( Zoned Namespace Command Set specific field )
 * @znsco:    Zoned Namespace Create Options
 *	      Bits 7-1: Reserved.
 *	      Bits 0: Allocate ZRWA Resources (AZR): If set to ‘1’, then the
 *	      namespace is to be created with the number of ZRWA resource specified
 *	      in the RNUMZRWA field of this data structure. If cleared to ‘0’, then
 *	      no ZRWA resources are allocated to the namespace to be created. If
 *	      the ZRWASUP bit is cleared to ‘0’, then this field shall be ignored
 *	      by the controller.
 * @rar:      Requested Active Resources specifies the number of active
 *	      resources to be allocated to the created namespace.
 * @ror:      Requested Open Resources specifies the number of open resources
 *	      to be allocated to the created namespace.
 * @rnumzrwa: Requested Number of ZRWA Resources specifies the number of ZRWA
 *	      resources to be allocated to the created namespace.
 *        see &struct nvme_ns_mgmt_host_sw_specified_zns.
 * @phndl:    Placement Handle Associated RUH : This field specifies the Reclaim
 *        Unit Handle Identifier to be associated with the Placement Handle
 *        value. If the Flexible Data Placement capability is not supported or
 *        not enabled in specified Endurance Group, then the controller shall
 *        ignore this field.
 * @rsvd768:   Reserved
 */
struct nvme_ns_mgmt_host_sw_specified {
	__le64			nsze;
	__le64			ncap;
	__u8			rsvd16[10];
	__u8			flbas;
	__u8			rsvd27[2];
	__u8			dps;
	__u8			nmic;
	__u8			rsvd31[61];
	__le32			anagrpid;
	__u8			rsvd96[4];
	__le16			nvmsetid;
	__le16			endgid;
	__u8			rsvd104[280];
	__le64			lbstm;
	__le16			nphndls;
	__u8			rsvd394[105];
	union {
		__u8		rsvd499[13];
		struct {
			__u8	znsco;
			__le32	rar;
			__le32	ror;
			__le32	rnumzrwa;
		} __attribute__((packed)) zns;
	};
	__le16			phndl[128];
	__u8			rsvd768[3328];
};
#endif /* SWIG */

/**
 * enum nvme_lm_cdq_fields - Controller Data Queue command fields
 *
 * @NVME_LM_CDQ_MOS_SHIFT:		Shift to set Management Operation Specific (MOS) field
 * @NVME_LM_CDQ_MOS_MASK:		Mask to set MOS field
 * @NVME_LM_CDQ_SEL_SHIFT:		Shift to set Select (SEL) field
 * @NVME_LM_CDQ_SEL_MASK:		Mask to set SEL field
 * @NVME_LM_SEL_CREATE_CDQ:		Create CDQ select option
 * @NVME_LM_SEL_DELETE_CDQ:		Delete CDQ select option
 * @NVME_LM_QT_SHIFT:			Shift amount to set Queue Type (QT) field relative to MOS
 * @NVME_LM_QT_MASK:			Mask to set QT field relative to MOS
 * @NVME_LM_QT_USER_DATA_MIGRATION_QUEUE: User Data Migration Queue type
 * @NVME_LM_CQS_SHIFT:			Shift amount for Create Queue Specific (CQS) field
 * @NVME_LM_CQS_MASK:			Mask to set CQS field
 * @NVME_LM_CREATE_CDQ_PC:		Physically Contiguous (PC)
 * @NVME_LM_CREATE_CDQ_PC_SHIFT:	Shift amount to set the PC field
 * @NVME_LM_CREATE_CDQ_PC_MASK:		Mask to set PC field
 * @NVME_LM_CREATE_CDQ_CNTLID_SHIFT:	Shift amount to set CNTLID field relative to MOS
 * @NVME_LM_CREATE_CDQ_CNTLID_MASK:	Mask to set CNTLID field relative to MOS
 * @NVME_LM_DELETE_CDQ_CDQID_SHIFT:	Shift amount to set CDQID field for deletion
 * @NVME_LM_DELETE_CDQ_CDQID_MASK:	Mask to set CDQID field for deletion
 * @NVME_LM_CREATE_CDQ_CDQID_SHIFT:	Shift amount to get CDQID field from Create response in
 *					completion dword0
 * @NVME_LM_CREATE_CDQ_CDQID_MASK:	Mask to get CNTLID field from Create response in
 *					completion dword0
 */
enum nvme_lm_cdq_fields {
	NVME_LM_CDQ_MOS_SHIFT			= 16,
	NVME_LM_CDQ_MOS_MASK			= 0xffff,
	NVME_LM_CDQ_SEL_SHIFT			= 0,
	NVME_LM_CDQ_SEL_MASK			= 0xff,
	NVME_LM_SEL_CREATE_CDQ			= 0,
	NVME_LM_SEL_DELETE_CDQ			= 1,

	/* Controller Data Queue - Create CDQ */
	NVME_LM_QT_SHIFT			= 0,
	NVME_LM_QT_MASK				= 0xff,
	NVME_LM_CQS_SHIFT			= 16,
	NVME_LM_CQS_MASK			= 0xffff,
	NVME_LM_QT_USER_DATA_MIGRATION_QUEUE	= 0,
	NVME_LM_CREATE_CDQ_PC			= 1,
	NVME_LM_CREATE_CDQ_PC_SHIFT		= 0,
	NVME_LM_CREATE_CDQ_PC_MASK		= 0x1,
	NVME_LM_CREATE_CDQ_CNTLID_SHIFT		= 0,
	NVME_LM_CREATE_CDQ_CNTLID_MASK		= 0xffff,

	/* Controller Data Queue - Delete CDQ */
	NVME_LM_DELETE_CDQ_CDQID_SHIFT		= 0,
	NVME_LM_DELETE_CDQ_CDQID_MASK		= 0xffff,

	/* Controller Data Queue - Create CDQ - Completion Queue Entry Dword 0 */
	NVME_LM_CREATE_CDQ_CDQID_SHIFT		= 0,
	NVME_LM_CREATE_CDQ_CDQID_MASK		= 0xffff,
};

#define NVME_LM_CDQ_MOS(fields)			NVME_GET(fields, LM_CDQ_MOS)
#define NVME_LM_CDQ_SEL(fields)		 	NVME_GET(fields, LM_CDQ_SEL)

#define NVME_LM_QT(fields)			NVME_GET(fields, LM_QT)
#define NVME_LM_CQS(fields)			NVME_GET(fields, LM_CQS)

#define NVME_LM_CREATE_CDQ_PC(fields)		NVME_GET(fields, LM_CREATE_CDQ_PC)
#define NVME_LM_CREATE_CDQ_CNTLID(fields)	NVME_GET(fields, LM_CREATE_CDQ_CNTLID)

#define NVME_LM_DELETE_CDQ_CDQID(fields)	NVME_GET(fields, LM_DELETE_CDQ_CDQID)
#define NVME_LM_CREATE_CDQ_CDQID(fields)	NVME_GET(fields, LM_CREATE_CDQ_CDQID)

/**
 * enum nvme_lm_track_send_fields - Track Send command fields
 *
 * @NVME_LM_TRACK_SEND_MOS_SHIFT:	Shift to set Management Operation Specific (MOS) field
 * @NVME_LM_TRACK_SEND_MOS_MASK:	Mask to set MOS field
 * @NVME_LM_TRACK_SEND_SEL_SHIFT:	Shift to set Select (SEL) field
 * @NVME_LM_TRACK_SEND_SEL_MASK:	Mask to set SEL field
 * @NVME_LM_SEL_LOG_USER_DATA_CHANGES:	Log User Data Changes select option
 * @NVME_LM_SEL_TRACK_MEMORY_CHANGES:	Track Memory Changes select option
 * @NVME_LM_LACT_SHIFT:			Shift to set Logging Action (LACT) relative to MOS
 * @NVME_LM_LACT_MASK:			Mask to set LACT relative to MOS
 * @NVME_LM_LACT_STOP_LOGGING:		The controller shall stop logging user data changes to
 *					namespaces attached to the controller associated with the
 *					User Data Migration Queue specified in the CDQ ID.
 * @NVME_LM_LACT_START_LOGGING:		The controller shall start logging user data changes to
 *					namespaces attached to the controller associated with the
 *					User Data Migration Queue into that User Data Migration
 *					Queue where those user data changes are caused by the
 *					controller associated with that User Data Migration Queue
 *					processing commands.
 */
enum nvme_lm_track_send_fields {
	NVME_LM_TRACK_SEND_MOS_SHIFT		= 16,
	NVME_LM_TRACK_SEND_MOS_MASK		= 0xffff,
	NVME_LM_TRACK_SEND_SEL_SHIFT		= 0,
	NVME_LM_TRACK_SEND_SEL_MASK		= 0xff,
	NVME_LM_SEL_LOG_USER_DATA_CHANGES	= 0,
	NVME_LM_SEL_TRACK_MEMORY_CHANGES	= 1,

	/* Track Send - Log User Data Changes */
	NVME_LM_LACT_SHIFT			= 0,
	NVME_LM_LACT_MASK			= 0xf,
	NVME_LM_LACT_STOP_LOGGING		= 0,
	NVME_LM_LACT_START_LOGGING		= 1,
};

#define NVME_LM_TRACK_SEND_MOS(fields)	NVME_GET(fields, LM_TRACK_SEND_MOS)
#define NVME_LM_TRACK_SEND_SEL(fields)	NVME_GET(fields, LM_TRACK_SEND_SEL)

#define NVME_LM_LACT(fields)		NVME_GET(fields, LM_LACT)

/**
 * enum nvme_lm_tact - Track Send - Track Memory Changes - Management
 *		       Operation Specific field - Tracking Action (TACT)
 * @NVME_LM_TACT_STOP_TRACKING:  Stop tracking host memory changes
 * @NVME_LM_TACT_START_TRACKING: Start tracking host memory changes; the
 *		       data buffer contains a Track Memory Changes data
 *		       structure, see &struct nvme_lm_track_memory_changes_data
 */
enum nvme_lm_tact {
	NVME_LM_TACT_STOP_TRACKING	= 0,
	NVME_LM_TACT_START_TRACKING	= 1,
};

/**
 * enum nvme_lm_track_memory_changes_cqe - Track Send - Track Memory Changes -
 *		       Completion Queue Entry Dword 0
 * @NVME_LM_TRACK_MEMORY_CHANGES_CQE_MRTG_SHIFT: Shift amount to get Memory
 *		       Range Tracking Granularity (MRTG)
 * @NVME_LM_TRACK_MEMORY_CHANGES_CQE_MRTG_MASK:  Mask to get MRTG
 */
enum nvme_lm_track_memory_changes_cqe {
	NVME_LM_TRACK_MEMORY_CHANGES_CQE_MRTG_SHIFT	= 0,
	NVME_LM_TRACK_MEMORY_CHANGES_CQE_MRTG_MASK	= 0xffff,
};

#define NVME_LM_TRACK_MEMORY_CHANGES_CQE_MRTG(dw0) \
	NVME_GET(dw0, LM_TRACK_MEMORY_CHANGES_CQE_MRTG)

/**
 * struct nvme_lm_memory_range_tracking_descriptor - Memory Range Tracking
 *		       Descriptor
 * @saddr:	Address (SADDR): starting host memory address of the range,
 *		aligned to the granularity specified by @rmrtg in &struct
 *		nvme_lm_track_memory_changes_data
 * @len:	Length (LEN), in units of the tracking granularity specified
 *		by @rmrtg
 */
struct nvme_lm_memory_range_tracking_descriptor {
	__le64	saddr;
	__le32	len;
} __attribute__((packed));

/**
 * struct nvme_lm_track_memory_changes_data - Track Memory Changes Data
 *		       Structure, supplied by the host in the data buffer of a
 *		       Track Send command's Track Memory Changes management
 *		       operation when starting tracking (TACT set to
 *		       %NVME_LM_TACT_START_TRACKING)
 * @ver:	Version (VER), shall be cleared to 0h
 * @rsvd1:	Reserved
 * @rmrtg:	Requested Memory Range Tracking Granularity (RMRTG)
 * @rnmrtd:	Number of Memory Range Tracking Descriptors (RNMRTD), a 1's
 *		based value
 * @desc:	Memory Range Tracking Descriptor list, see &struct
 *		nvme_lm_memory_range_tracking_descriptor
 */
struct nvme_lm_track_memory_changes_data {
	__u8	ver;
	__u8	rsvd1[2];
	__u8	rmrtg;
	__le32	rnmrtd;
	struct nvme_lm_memory_range_tracking_descriptor desc[];
};

/**
 * enum nvme_lm_track_receive_fields - Track Receive command fields
 *
 * @NVME_LM_TRACK_RECV_SEL_SHIFT:		Shift to set Select (SEL) field
 * @NVME_LM_TRACK_RECV_SEL_MASK:		Mask to set SEL field
 * @NVME_LM_SEL_TRACKED_MEMORY_CHANGES:	Tracked Memory Changes select option
 * @NVME_LM_TRACKED_MEMORY_CHANGES_CNTLID_SHIFT: Shift amount to set Controller
 *						Identifier (CNTLID)
 * @NVME_LM_TRACKED_MEMORY_CHANGES_CNTLID_MASK: Mask to set CNTLID
 */
enum nvme_lm_track_receive_fields {
	NVME_LM_TRACK_RECV_SEL_SHIFT			= 0,
	NVME_LM_TRACK_RECV_SEL_MASK			= 0xff,
	NVME_LM_SEL_TRACKED_MEMORY_CHANGES		= 0,

	NVME_LM_TRACKED_MEMORY_CHANGES_CNTLID_SHIFT	= 0,
	NVME_LM_TRACKED_MEMORY_CHANGES_CNTLID_MASK	= 0xffff,
};

#define NVME_LM_TRACK_RECV_SEL(fields)	NVME_GET(fields, LM_TRACK_RECV_SEL)

/**
 * enum nvme_lm_tracked_memory_change_attrb - Tracked Memory Change Data
 * Structure Attributes (ATTRB) field
 *
 * @NVME_LM_TMC_ATTRB_MTR_SHIFT:	Shift to get More To Report (MTR)
 * @NVME_LM_TMC_ATTRB_MTR_MASK:	Mask to get MTR
 * @NVME_LM_TMC_ATTRB_SUSP_SHIFT:	Shift to get Suspended (SUSP)
 * @NVME_LM_TMC_ATTRB_SUSP_MASK:	Mask to get SUSP
 */
enum nvme_lm_tracked_memory_change_attrb {
	NVME_LM_TMC_ATTRB_MTR_SHIFT	= 0,
	NVME_LM_TMC_ATTRB_MTR_MASK	= 0x1,
	NVME_LM_TMC_ATTRB_SUSP_SHIFT	= 1,
	NVME_LM_TMC_ATTRB_SUSP_MASK	= 0x1,
};

#define NVME_LM_TMC_ATTRB_MTR(attrb)	NVME_GET(attrb, LM_TMC_ATTRB_MTR)
#define NVME_LM_TMC_ATTRB_SUSP(attrb)	NVME_GET(attrb, LM_TMC_ATTRB_SUSP)

/**
 * struct nvme_lm_tracked_memory_changed_descriptor - Tracked Memory Changed
 * Descriptor
 *
 * @saddr:	Start Address (SADDR)
 * @len:	Length (LEN), in units of the tracking granularity indicated
 *		by @rpmpg in &struct nvme_lm_tracked_memory_change_data
 * @rsvd12:	Reserved
 */
struct nvme_lm_tracked_memory_changed_descriptor {
	__le64	saddr;
	__le32	len;
	__u8	rsvd12[4];
};

/**
 * struct nvme_lm_tracked_memory_change_data - Tracked Memory Change Data
 * Structure returned by the Track Receive command's Tracked Memory Changes
 * management operation
 *
 * @ver:	Version (VER)
 * @attrb:	Attributes (ATTRB), see &enum nvme_lm_tracked_memory_change_attrb
 * @cntlid:	Controller Identifier (CNTLID) whose memory modifications are
 *		being tracked and reported
 * @ntmcd:	Number of Tracked Memory Changed Descriptors (NTMCD)
 * @rpmpg:	Reported Memory Range Granularity (RPMPG)
 * @rsvd10:	Reserved
 * @desc:	Tracked Memory Changed Descriptor list
 */
struct nvme_lm_tracked_memory_change_data {
	__u8	ver;
	__u8	attrb;
	__le16	cntlid;
	__le32	ntmcd;
	__le16	rpmpg;
	__u8	rsvd10[6];
	struct nvme_lm_tracked_memory_changed_descriptor desc[];
};

/**
 * enum nvme_lm_migration_send_fields - Migration Send command fields
 *
 * @NVME_LM_MIGRATION_SEND_MOS_SHIFT:		Shift to set Management Operation Specific (MOS)
 *						field
 * @NVME_LM_MIGRATION_SEND_MOS_MASK:		Mask to set MOS field
 * @NVME_LM_MIGRATION_SEND_SEL_SHIFT:		Shift amount to set Select (SEL) field
 * @NVME_LM_MIGRATION_SEND_SEL_MASK:		Mask to set SEL field
 * @NVME_LM_SEL_SUSPEND:			Migration Send - Suspend
 * @NVME_LM_SEL_RESUME:				Migration Send - Resume
 * @NVME_LM_SEL_SET_CONTROLLER_STATE:		Migration Send - Set Controller State
 * @NVME_LM_MIGRATION_SEND_UIDX_SHIFT:		Shift to set UUID Index (UIDX)
 * @NVME_LM_MIGRATION_SEND_UIDX_MASK:		Mask to set UIDX
 * @NVME_LM_DUDMQ:				Delete User Data Migration Queue
 * @NVME_LM_STYPE_SHIFT:			Shift amount to set Suspend Type (STYPE)
 * @NVME_LM_STYPE_MASK:				Mask to set STYPE
 * @NVME_LM_STYPE_SUSPEND_NOTIFICATION:		Suspend Notification - The specified controller is
 *						going to be suspended in the future with a
 *						subsequent Migration Send command
 * @NVME_LM_STYPE_SUSPEND:			Suspend - Suspend the controller
 * @NVME_LM_SUSPEND_CNTLID_SHIFT:		Shift amount to set Controller ID (CNTLID) when SEL
 *						is Suspend
 * @NVME_LM_SUSPEND_CNTLID_MASK:		Mask to set CNTLID with SEL Suspend
 * @NVME_LM_RESUME_CNTLID_SHIFT:		Shift amount to set Controller ID (CNTLID) when SEL
 *						is Resume
 * @NVME_LM_RESUME_CNTLID_MASK:			Mask to set CNTLID when SEL is Resume
 * @NVME_LM_SEQIND_SHIFT:			Shift amount to set Sequence Indicator (SEQIND)
 *						field relative to MOS
 * @NVME_LM_SEQIND_MASK:			Mask to set SEQIND field relative to MOS
 * @NVME_LM_SEQIND_NOT_FIRST_NOT_LAST:		This command is not the first or last of a sequence
 *						of two or more Migration Send commands with this
 *						management operation used to transfer the controller
 *						state from host to controller
 * @NVME_LM_SEQIND_FIRST:			This command is the first of a sequence of two or
 *						more Migration Send commands
 * @NVME_LM_SEQIND_LAST:			This command is the last command of a sequence of
 *						two or more Migration Send commands
 * @NVME_LM_SEQIND_ENTIRE:			This Migration Send command is the only command and
 *						contains the entire controller state for this
 *						management operation
 * @NVME_LM_SET_CONTROLLER_STATE_CSUUIDI_SHIFT:	Shift amount to set Controller State UUID Index
 *						(CSUUIDI)
 * @NVME_LM_SET_CONTROLLER_STATE_CSUUIDI_MASK:	Mask to set CSUUIDI
 * @NVME_LM_SET_CONTROLLER_STATE_CSVI_SHIFT:	Shift amount to set Controller State Version Index
 *						(CSVI)
 * @NVME_LM_SET_CONTROLLER_STATE_CSVI_MASK:	Mask to set CSVI
 * @NVME_LM_SET_CONTROLLER_STATE_CNTLID_SHIFT:	Shift amount to set Controller ID (CNTLID) when SEL
 *						is Set Controller State
 * @NVME_LM_SET_CONTROLLER_STATE_CNTLID_MASK:	Mask to set CNTLID when SEL is Set Controller State
 */
enum nvme_lm_migration_send_fields {
	NVME_LM_MIGRATION_SEND_MOS_SHIFT		= 16,
	NVME_LM_MIGRATION_SEND_MOS_MASK			= 0xffff,
	NVME_LM_MIGRATION_SEND_SEL_SHIFT		= 0,
	NVME_LM_MIGRATION_SEND_SEL_MASK			= 0xff,
	NVME_LM_SEL_SUSPEND				= 0,
	NVME_LM_SEL_RESUME				= 1,
	NVME_LM_SEL_SET_CONTROLLER_STATE		= 2,
	NVME_LM_MIGRATION_SEND_UIDX_SHIFT		= 0,
	NVME_LM_MIGRATION_SEND_UIDX_MASK		= 0x7f,

	/* Migration Send - Suspend */
	NVME_LM_DUDMQ					= 1 << 31,
	NVME_LM_STYPE_SHIFT				= 16,
	NVME_LM_STYPE_MASK				= 0xff,
	NVME_LM_STYPE_SUSPEND_NOTIFICATION		= 0,
	NVME_LM_STYPE_SUSPEND				= 1,
	NVME_LM_SUSPEND_CNTLID_SHIFT			= 0,
	NVME_LM_SUSPEND_CNTLID_MASK			= 0Xffff,

	/* Migration Send - Resume */
	NVME_LM_RESUME_CNTLID_SHIFT			= 0,
	NVME_LM_RESUME_CNTLID_MASK			= 0xffff,

	/* Migration Send - Set Controller State */
	NVME_LM_SEQIND_SHIFT				= 0,
	NVME_LM_SEQIND_MASK				= 0x3,
	NVME_LM_SEQIND_NOT_FIRST_NOT_LAST		= 0,
	NVME_LM_SEQIND_FIRST				= 1,
	NVME_LM_SEQIND_LAST				= 2,
	NVME_LM_SEQIND_ENTIRE				= 3,
	NVME_LM_SET_CONTROLLER_STATE_CSUUIDI_SHIFT	= 24,
	NVME_LM_SET_CONTROLLER_STATE_CSUUIDI_MASK	= 0xff,
	NVME_LM_SET_CONTROLLER_STATE_CSVI_SHIFT		= 16,
	NVME_LM_SET_CONTROLLER_STATE_CSVI_MASK		= 0xff,
	NVME_LM_SET_CONTROLLER_STATE_CNTLID_SHIFT	= 0,
	NVME_LM_SET_CONTROLLER_STATE_CNTLID_MASK	= 0xffff,
};

#define NVME_LM_MIGRATION_SEND_MOS(fields)	NVME_GET(fields, LM_MIGRATION_SEND_MOS)
#define NVME_LM_MIGRATION_SEND_SEL(fields)	NVME_GET(fields, LM_MIGRATION_SEND_SEL)
#define NVME_LM_MIGRATION_SEND_UIDX(fields)	NVME_GET(fields, LM_MIGRATION_SEND_UIDX)

#define NVME_LM_STYPE(fields)			NVME_GET(fields, LM_STYPE)
#define NVME_LM_SUSPEND_CNTLID(fields)		NVME_GET(fields, LM_SUSPEND_CNTLID)

#define NVME_LM_RESUME_CNTLID(fields)		NVME_GET(fields, LM_RESUME_CNTLID)

#define NVME_LM_SEQIND(fields)			NVME_GET(fields, LM_SEQIND)

#define NVME_LM_SET_CONTROLLER_STATE_CSUUIDI(fields)	NVME_GET(fields, LM_SET_CONTROLLER_STATE_CSUUIDI)
#define NVME_LM_SET_CONTROLLER_STATE_CSVI(fields)	NVME_GET(fields, LM_SET_CONTROLLER_STATE_CSVI)
#define NVME_LM_SET_CONTROLLER_STATE_CNTLID(fields)	NVME_GET(fields, LM_SET_CONTROLLER_STATE_CNTLID)

/**
 * enum nvme_lm_migration_recv_fields - Migration Receive command fields
 *
 * @NVME_LM_MIGRATION_RECV_MOS_SHIFT:		Shift amount to set Management Specific Operation
 *						(MOS) field
 * @NVME_LM_MIGRATION_RECV_MOS_MASK:		Mask to set MOS field
 * @NVME_LM_MIGRATION_RECV_SEL_SHIFT:		Shift amount to set Select (SEL) field
 * @NVME_LM_MIGRATION_RECV_SEL_MASK:		Mask to set SEL field
 * @NVME_LM_SEL_GET_CONTROLLER_STATE:		Get Controller State select option
 * @NVME_LM_MIGRATION_RECV_UIDX_SHIFT:		Shift to set UUID Index (UIDX)
 * @NVME_LM_MIGRATION_RECV_UIDX_MASK:		Mask to set UIDX
 * @NVME_LM_GET_CONTROLLER_STATE_CSVI_SHIFT:	Shift amount to set Controller State Version Index
 *						(CSVI) relative to MOS
 * @NVME_LM_GET_CONTROLLER_STATE_CSVI_MASK:	Mask to set CSVI relative to MOS
 * @NVME_LM_GET_CONTROLLER_STATE_CSUIDXP_SHIFT:	Shift amount to set Controller State UUID Index
 *						Parameter (CSUIDXP)
 * @NVME_LM_GET_CONTROLLER_STATE_CSUIDXP_MASK:	Mask to set CSUIDXP
 * @NVME_LM_GET_CONTROLLER_STATE_CSUUIDI_SHIFT:	Shift amount to set Controller State UUID Index
 *						(CSUUIDI)
 * @NVME_LM_GET_CONTROLLER_STATE_CSUUIDI_MASK:	Mask to set CSUUIDI
 * @NVME_LM_GET_CONTROLLER_STATE_CNTLID_SHIFT:	Shift amount to set Controller ID (CNTLID)
 * @NVME_LM_GET_CONTROLLER_STATE_CNTLID_MASK:	Mask to set CNTLID
 * @NVME_LM_GET_CONTROLLER_STATE_CSUP:		Controller Suspended
 */
enum nvme_lm_migration_recv_fields {
	NVME_LM_MIGRATION_RECV_MOS_SHIFT		= 16,
	NVME_LM_MIGRATION_RECV_MOS_MASK			= 0xffff,
	NVME_LM_MIGRATION_RECV_SEL_SHIFT		= 0,
	NVME_LM_MIGRATION_RECV_SEL_MASK			= 0xff,
	NVME_LM_SEL_GET_CONTROLLER_STATE		= 0,
	NVME_LM_MIGRATION_RECV_UIDX_SHIFT		= 0,
	NVME_LM_MIGRATION_RECV_UIDX_MASK		= 0x7f,

	/* Migration Receive - Get Controller State */
	NVME_LM_GET_CONTROLLER_STATE_CSVI_SHIFT		= 0,
	NVME_LM_GET_CONTROLLER_STATE_CSVI_MASK		= 0xff,
	NVME_LM_GET_CONTROLLER_STATE_CSUIDXP_SHIFT	= 24,
	NVME_LM_GET_CONTROLLER_STATE_CSUIDXP_MASK	= 0xff,
	NVME_LM_GET_CONTROLLER_STATE_CSUUIDI_SHIFT	= 16,
	NVME_LM_GET_CONTROLLER_STATE_CSUUIDI_MASK	= 0xff,
	NVME_LM_GET_CONTROLLER_STATE_CNTLID_SHIFT	= 0,
	NVME_LM_GET_CONTROLLER_STATE_CNTLID_MASK	= 0xffff,

	/* Migration Receive - Get Controller State - Completion Queue Entry Dword 0 */
	NVME_LM_GET_CONTROLLER_STATE_CSUP		= 1 << 0,
};

#define NVME_LM_MIGRATION_RECV_MOS(fields)	NVME_GET(fields, LM_MIGRATION_RECV_MOS)
#define NVME_LM_MIGRATION_RECV_SEL(fields)	NVME_GET(fields, LM_MIGRATION_RECV_SEL)
#define NVME_LM_MIGRATION_RECV_UIDX(fields)	NVME_GET(fields, LM_MIGRATION_RECV_UIDX)

#define NVME_LM_GET_CONTROLLER_STATE_CSVI(fields)	NVME_GET(fields, LM_GET_CONTROLLER_STATE_CSVI)
#define NVME_LM_GET_CONTROLLER_STATE_CSUIDXP(fields)	NVME_GET(fields, LM_GET_CONTROLLER_STATE_CSUIDXP)
#define NVME_LM_GET_CONTROLLER_STATE_CSUUIDI(fields)	NVME_GET(fields, LM_GET_CONTROLLER_STATE_CSUUIDI)
#define NVME_LM_GET_CONTROLLER_STATE_CNTLID(fields)	NVME_GET(fields, LM_GET_CONTROLLER_STATE_CNTLID)

/**
 * struct nvme_lm_io_submission_queue_data - I/O Submission Queue data structure. Fields related to
 * the contents of Create I/O Submission Queue command that created an I/O Submission Queue.
 *
 * @iosqprp1:	I/O Submission PRP Entry 1 (IOSQPRP1)
 * @iosqqsize:	I/O Submission Queue Size (IOSQQSIZE)
 * @iosqqid:	I/O Submission Queue Identifier (IOSQQID)
 * @iosqcqid:	I/O Completion Queue Identifier (IOSQCQID)
 * @iosqa:	I/O Submission Queue Attributes (IOSQA)
 * @iosqhp:	I/O Submission Queue Head Pointer (IOSQHP)
 * @iosqtp:	I/O Submission Queue Tail Pointer (IOSQTP)
 * @rsvd20:	Reserved
 */
struct nvme_lm_io_submission_queue_data {
	__le64 iosqprp1;
	__le16 iosqqsize;
	__le16 iosqqid;
	__le16 iosqcqid;
	__le16 iosqa;
	__le16 iosqhp;
	__le16 iosqtp;
	__u8   rsvd20[4];
};

/**
 * struct nvme_lm_io_completion_queue_data - I/O Completion Queue data structure. Fields related to
 * the contents of Create I/O Completion Queue command that created an I/O Completion Queue.
 *
 * @iocqprp1:	I/O Completion Queue PRP Entry 1 (IOCQPRP1)
 * @iocqqsize:	I/O Completion Queue Size (IOCQQSIZE)
 * @iocqqid:	I/O Completion Queue Identifier (IOCQQID)
 * @iocqhp:	I/O Completion Queue Head Pointer (IOCQHP)
 * @iocqtp:	I/O Completion Queue Tail Pointer (IOCQTP)
 * @iocqa:	I/O Completion Queue Attributes (IOCQA)
 * @rsvd20:	Reserved
 */
struct nvme_lm_io_completion_queue_data {
	__le64 iocqprp1;
	__le16 iocqqsize;
	__le16 iocqqid;
	__le16 iocqhp;
	__le16 iocqtp;
	__le32 iocqa;
	__u8   rsvd20[4];
};

/**
 * struct nvme_lm_nvme_controller_state_data_header - Header of version 0 of
 * the NVMe Controller State data structure
 *
 * @ver:   The version of this data structure.
 * @niosq: The number of I/O Submission Queues contained in this data structure.
 * @niocq: The number of I/O Completion Queues contained in this data structure.
 * @rsvd6: Reserved
 */
struct nvme_lm_nvme_controller_state_data_header {
	__le16 ver;
	__le16 niosq;
	__le16 niocq;
	__le16 rsvd6;
};

/**
 * struct nvme_lm_nvme_controller_state_data_header_v1 - Header of version 1
 * of the NVMe Controller State data structure
 *
 * @ver:    The version of this data structure: 1.
 * @noaerc: Number of Outstanding Asynchronous Event Request Commands
 *	    (NOAERC).
 * @nper:   Number of Pending Events to Report (NPER).
 * @rsvd6:  Reserved
 * @ama:    Admin Migration Attributes (AMA), see
 *	    &enum nvme_lm_admin_migration_attributes.
 * @aqa:    Admin Queue Attributes (AQA).
 * @rsvd12: Reserved
 * @asq:    Admin Submission Queue Base Address (ASQ).
 * @asqhp:  Admin Submission Queue Head Pointer (ASQHP).
 * @asqtp:  Admin Submission Queue Tail Pointer (ASQTP).
 * @rsvd28: Reserved
 * @acq:    Admin Completion Queue Base Address (ACQ).
 * @acqhp:  Admin Completion Queue Head Pointer (ACQHP).
 * @acqtp:  Admin Completion Queue Tail Pointer (ACQTP).
 * @intm:   Interrupt Mask (INTM).
 * @cc:     Controller Configuration (CC).
 * @csts:   Controller Status (CSTS).
 * @niosq:  The number of I/O Submission Queues contained in this data
 *	    structure.
 * @niocq:  The number of I/O Completion Queues contained in this data
 *	    structure.
 *
 * The header is followed by the I/O Submission Queue list, the I/O
 * Completion Queue list, the Command Identifiers of the outstanding
 * Asynchronous Event Request commands, 2 bytes each, and the Pending
 * Events To Report list (&struct nvme_lm_pending_event_data). The lists
 * are not padded: the first queue state starts at byte 60.
 */
struct nvme_lm_nvme_controller_state_data_header_v1 {
	__le16 ver;
	__le16 noaerc;
	__le16 nper;
	__u8   rsvd6;
	__u8   ama;
	__le32 aqa;
	__u8   rsvd12[4];
	__le64 asq;
	__le16 asqhp;
	__le16 asqtp;
	__u8   rsvd28[4];
	__le64 acq;
	__le16 acqhp;
	__le16 acqtp;
	__le32 intm;
	__le32 cc;
	__le32 csts;
	__le16 niosq;
	__le16 niocq;
} __attribute__((packed));

/**
 * struct nvme_lm_pending_event_data - Pending Event data structure
 *
 * @cqed0: Completion Queue Entry Dword 0 (CQED0) of the pending
 *	   asynchronous event.
 * @cqed1: Completion Queue Entry Dword 1 (CQED1) of the pending
 *	   asynchronous event.
 */
struct nvme_lm_pending_event_data {
	__le32 cqed0;
	__le32 cqed1;
};

/**
 * struct nvme_lm_nvme_controller_state_data - Version 0 of the NVMe
 * Controller State data structure: the state of a NVMe Controller's I/O
 * Submission and I/O Completion queues
 *
 * @hdr: Header
 * @sqs: I/O Submission Queue list
 * @cqs: I/O Completion Queue list
 * @queue_data_buf: Queue data buffer
 */
struct nvme_lm_nvme_controller_state_data {
	struct nvme_lm_nvme_controller_state_data_header hdr;
	union {
		struct nvme_lm_io_submission_queue_data sqs[0];
		struct nvme_lm_io_completion_queue_data cqs[0];
		__u8 queue_data_buf[4088];
	};
};

/**
 * struct nvme_lm_controller_state_data_header - Controller State data header structure describes
 * the contents of the Controller State data
 *
 * @ver:     Version of this data structure
 * @csattr:  Controller state attributes
 * @rsvd3:   Reserved
 * @nvmecss: NVMe Controller state size in dwords
 * @vss:     Vendor specific size in dowrds
 */
struct nvme_lm_controller_state_data_header {
	__le16 ver;
	__u8   csattr;
	__u8   rsvd3[13];
	__u8   nvmecss[16];
	__u8   vss[16];
};

/**
 * struct nvme_lm_controller_state_data - Controller State data structure contains data on the
 * controller's state.
 *
 * @hdr:  Header
 * @data: Data
 */
struct nvme_lm_controller_state_data {
	struct nvme_lm_controller_state_data_header hdr;
	struct nvme_lm_nvme_controller_state_data   data;
};

#define NVME_TDISP_NVME_IDENTIFIER 0x4e564d65

/**
 * enum nvme_tdisp_ti - NVMe TDISP DEVICE_INTERFACE_REPORT - TDISP Information (TI)
 * @NVME_TDISP_TI_VER_SHIFT:	Shift amount to get the Version (VER)
 * @NVME_TDISP_TI_VER_MASK:	Mask to get VER
 * @NVME_TDISP_TI_ACPS_SHIFT:	Shift amount to get the Admin Command Processing
 *				Status (ACPS)
 * @NVME_TDISP_TI_ACPS_MASK:	Mask to get ACPS
 * @NVME_TDISP_TI_ENV_SHIFT:	Shift amount to get the Enable Value (ENV)
 * @NVME_TDISP_TI_ENV_MASK:	Mask to get ENV
 * @NVME_TDISP_TI_SHNV_SHIFT:	Shift amount to get the Shutdown Notification
 *				Value (SHNV)
 * @NVME_TDISP_TI_SHNV_MASK:	Mask to get SHNV
 * @NVME_TDISP_TI_SHSTV_SHIFT:	Shift amount to get the Shutdown Status Value
 *				(SHSTV)
 * @NVME_TDISP_TI_SHSTV_MASK:	Mask to get SHSTV
 * @NVME_TDISP_TI_STV_SHIFT:	Shift amount to get the Shutdown Type Value (STV)
 * @NVME_TDISP_TI_STV_MASK:	Mask to get STV
 * @NVME_TDISP_TI_CSSV_SHIFT:	Shift amount to get the Command Sets Supported
 *				Value (CSSV)
 * @NVME_TDISP_TI_CSSV_MASK:	Mask to get CSSV
 * @NVME_TDISP_TI_MPSV_SHIFT:	Shift amount to get the Memory Page Size Value
 *				(MPSV)
 * @NVME_TDISP_TI_MPSV_MASK:	Mask to get MPSV
 * @NVME_TDISP_TI_IOSQESV_SHIFT: Shift amount to get the I/O Submission Queue
 *				 Entry Size Value (IOSQESV)
 * @NVME_TDISP_TI_IOSQESV_MASK: Mask to get IOSQESV
 * @NVME_TDISP_TI_IOCQESV_SHIFT: Shift amount to get the I/O Completion Queue
 *				 Entry Size Value (IOCQESV)
 * @NVME_TDISP_TI_IOCQESV_MASK: Mask to get IOCQESV
 */
enum nvme_tdisp_ti {
	NVME_TDISP_TI_VER_SHIFT		= 0,
	NVME_TDISP_TI_VER_MASK		= 0xff,
	NVME_TDISP_TI_ACPS_SHIFT	= 8,
	NVME_TDISP_TI_ACPS_MASK		= 0x1,
	NVME_TDISP_TI_ENV_SHIFT		= 9,
	NVME_TDISP_TI_ENV_MASK		= 0x1,
	NVME_TDISP_TI_SHNV_SHIFT	= 10,
	NVME_TDISP_TI_SHNV_MASK		= 0x3,
	NVME_TDISP_TI_SHSTV_SHIFT	= 12,
	NVME_TDISP_TI_SHSTV_MASK	= 0x3,
	NVME_TDISP_TI_STV_SHIFT		= 14,
	NVME_TDISP_TI_STV_MASK		= 0x1,
	NVME_TDISP_TI_CSSV_SHIFT	= 16,
	NVME_TDISP_TI_CSSV_MASK		= 0x7,
	NVME_TDISP_TI_MPSV_SHIFT	= 20,
	NVME_TDISP_TI_MPSV_MASK		= 0xf,
	NVME_TDISP_TI_IOSQESV_SHIFT	= 24,
	NVME_TDISP_TI_IOSQESV_MASK	= 0xf,
	NVME_TDISP_TI_IOCQESV_SHIFT	= 28,
	NVME_TDISP_TI_IOCQESV_MASK	= 0xf,
};

#define NVME_TDISP_TI_VER(ti)		NVME_GET(ti, TDISP_TI_VER)
#define NVME_TDISP_TI_ACPS(ti)		NVME_GET(ti, TDISP_TI_ACPS)
#define NVME_TDISP_TI_ENV(ti)		NVME_GET(ti, TDISP_TI_ENV)
#define NVME_TDISP_TI_SHNV(ti)		NVME_GET(ti, TDISP_TI_SHNV)
#define NVME_TDISP_TI_SHSTV(ti)		NVME_GET(ti, TDISP_TI_SHSTV)
#define NVME_TDISP_TI_STV(ti)		NVME_GET(ti, TDISP_TI_STV)
#define NVME_TDISP_TI_CSSV(ti)		NVME_GET(ti, TDISP_TI_CSSV)
#define NVME_TDISP_TI_MPSV(ti)		NVME_GET(ti, TDISP_TI_MPSV)
#define NVME_TDISP_TI_IOSQESV(ti)	NVME_GET(ti, TDISP_TI_IOSQESV)
#define NVME_TDISP_TI_IOCQESV(ti)	NVME_GET(ti, TDISP_TI_IOCQESV)

/**
 * struct nvme_tdisp_device_interface_report - NVMe TDISP
 *		DEVICE_INTERFACE_REPORT Reporting Structure
 *
 * This is the NVMe class-specific DEVICE_SPECIFIC_INFO payload that a PCIe
 * Function returns in response to a PCIe TDISP GET_DEVICE_INTERFACE_REPORT
 * request (refer to the NVM Express over PCIe Transport Specification).
 * There is no NVMe Admin, I/O, or MI command that transfers this structure
 * -- it is produced by the device's Device Security Module and consumed by
 * a platform TEE Security Module entirely via the PCIe TDISP protocol,
 * outside of any NVMe command/response mechanism. This type is provided
 * purely so that software which has otherwise obtained a
 * DEVICE_INTERFACE_REPORT (e.g., from a TDISP/SPDM stack) can decode its
 * NVMe-specific portion.
 *
 * @tni:    TDISP NVMe Identifier, shall be %NVME_TDISP_NVME_IDENTIFIER
 * @ti:     TDISP Information, see &enum nvme_tdisp_ti
 * @cu:     CSVL Used, the Controller State Version Index of the NVMe
 *	    Controller State data structure used to generate @qh
 * @vu:     VER Used, the Version field in the NVMe Controller State data
 *	    structure used to generate @qh
 * @rsvd10: Reserved
 * @aqv:    AQA Value
 * @asv:    ASQ Value
 * @acv:    ACQ Value
 * @cv:     CMBMSC Value
 * @pmv:    PMRMSC Value
 * @pcv:    PMRCTL Value
 * @qh:     Queue Hash, a SHA-384 hash of all the fields in the NVMe
 *	    Controller State data structure, see
 *	    &struct nvme_lm_controller_state_data
 * @rsvd84: Reserved
 */
struct nvme_tdisp_device_interface_report {
	__le32	tni;
	__le32	ti;
	__u8	cu;
	__u8	vu;
	__u8	rsvd10[2];
	__le32	aqv;
	__le32	asv;
	__le32	acv;
	__le32	cv;
	__le32	pmv;
	__le32	pcv;
	__u8	qh[48];
	__u8	rsvd84[44];
};

/**
 * enum nvme_lm_queue_attributes - I/O Submission and I/O Completion Queue Attributes
 *
 * @NVME_LM_IOSQPC_MASK:	Mask to get the Physically Contiguous (PC) bit for this I/O
 *				submission queue.
 * @NVME_LM_IOSQPC_SHIFT:	Shift to get the PC bit for this I/O submission queue
 * @NVME_LM_IOSQPRIO_MASK:	Mask to get the Priority for this I/O submission queue.
 * @NVME_LM_IOSQPRIO_SHIFT:	Shift to get the Priority for this I/O submission queue.
 * @NVME_LM_IOCQPC_MASK:	Mask to get the Physicaly Contiguous (PC) bit for this I/O
 *				completion queue.
 * @NVME_LM_IOCQPC_SHIFT:	Shift to get the PC bit for this I/O completion queue.
 * @NVME_LM_IOCQIEN_MASK:	Mask to get the Interrupts Enabled bit for this I/O completion
 *				queue
 * @NVME_LM_IOCQIEN_SHIFT:	Shift to get the Interrupts Enabled bit for this I/O completion
 * @NVME_LM_S0PT_MASK:		Mask to get the value of the Phase Tag bit for Slot 0 of this I/O
 *				completion queue.
 * @NVME_LM_S0PT_SHIFT:		Shift to get the value of the Phase Tag bit for Slot 0 of this I/O
 *				completion queue.
 * @NVME_LM_IOCQIV_MASK:	Mask to get the Interrupt Vector (IV) for this I/O completion
 *				queue.
 * @NVME_LM_IOCQIV_SHIFT:	Shift to get the IV for this I/O completion queue.
 */
enum nvme_lm_queue_attributes {
	/* I/O Submission Queue */
	NVME_LM_IOSQPC_MASK	= 0x1,
	NVME_LM_IOSQPC_SHIFT	= 0,
	NVME_LM_IOSQPRIO_MASK	= 0x3,
	NVME_LM_IOSQPRIO_SHIFT	= 1,
	/* I/O Completion Queue */
	NVME_LM_IOCQPC_MASK	= 0x1,
	NVME_LM_IOCQPC_SHIFT	= 0,
	NVME_LM_IOCQIEN_MASK	= 0x1,
	NVME_LM_IOCQIEN_SHIFT	= 1,
	NVME_LM_S0PT_MASK	= 0x1,
	NVME_LM_S0PT_SHIFT	= 2,
	NVME_LM_IOCQIV_MASK	= 0xffff,
	NVME_LM_IOCQIV_SHIFT	= 16,
};

#define NVME_LM_IOSQPC(attributes)	NVME_GET(attributes, LM_IOSQPC)
#define NVME_LM_IOSQPRIO(attributes)	NVME_GET(attributes, LM_IOSQPRIO)

#define NVME_LM_IOCQPC(fid)	NVME_GET(fid, LM_IOCQPC)
#define NVME_LM_IOCQIEN(fid)	NVME_GET(fid, LM_IOCQIEN)
#define NVME_LM_S0PT(fid)	NVME_GET(fid, LM_S0PT)
#define NVME_LM_IOCQIV(fid)	NVME_GET(fid, LM_IOCQIV)

/**
 * enum nvme_lm_admin_migration_attributes - Admin Migration Attributes (AMA)
 *
 * @NVME_LM_AMA_S0PT_MASK:	Mask to get the value of the Phase Tag bit for
 *				Slot 0 of the Admin Completion Queue.
 * @NVME_LM_AMA_S0PT_SHIFT:	Shift to get the value of the Phase Tag bit for
 *				Slot 0 of the Admin Completion Queue.
 */
enum nvme_lm_admin_migration_attributes {
	NVME_LM_AMA_S0PT_MASK	= 0x1,
	NVME_LM_AMA_S0PT_SHIFT	= 0,
};

#define NVME_LM_AMA_S0PT(ama)	NVME_GET(ama, LM_AMA_S0PT)

/**
 * enum nvme_lm_ctrl_data_queue_fid - Controller Data Queue - Set Feature
 *
 * @NVME_LM_CTRL_DATA_QUEUE_ETPT_MASK:	Mask to set Enable Tail Pointer Trigger (ETPT)
 * @NVME_LM_CTRL_DATA_QUEUE_ETPT_SHIFT: Shift to set ETPT
 */
enum nvme_lm_ctrl_data_queue_fid {
	NVME_LM_CTRL_DATA_QUEUE_ETPT_MASK	= 0x1,
	NVME_LM_CTRL_DATA_QUEUE_ETPT_SHIFT	= 31,
};

#define NVME_LM_CTRL_DATA_QUEUE_ETPT(fid)	NVME_GET(fid, LM_CTRL_DATA_QUEUE_ETPT)

/**
 * struct nvme_lm_ctrl_data_queue_fid_data - Get Controller Data Queue feature data
 *
 * @hp:		Head Pointer
 * @tpt:	Tail Pointer Trigger
 * @rsvd8:	Reserved
 */
struct nvme_lm_ctrl_data_queue_fid_data {
	__le32 hp;
	__le32 tpt;
	__u8   rsvd8[504];
};
