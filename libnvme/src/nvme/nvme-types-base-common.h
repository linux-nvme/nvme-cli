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
#include <nvme/types.h>

/**
 * DOC: nvme-types-base-common.h
 *
 * NVMe Base Specification type common definitions
 *
 * Based on NVM Express Base Specification,
 * Revision 2.4, July 31, 2026 (Ratified)
 *
 * This file contains core NVMe types organized by functional area:
 * - Helper Macros: NVME_GET, NVME_SET, NVME_CHECK, NVME_VAL
 */

#define NVME_UUID_LEN 16
#define NVME_UUID_LEN_STRING 37 /* 1b4e28ba-2fa1-11d2-883f-0016d3cca427 + \0 */

#ifdef __cplusplus
#define NVME_STATIC_CHECK_ZERO(cond, msg) \
	((int)(sizeof(char[((cond) && (msg)) ? 1 : -1]) - 1))
#else /* __cplusplus */
#define NVME_STATIC_CHECK_ZERO(cond, msg) \
	((int)(sizeof(struct { _Static_assert(cond, msg); char c_; }) - 1))
#endif /* __cplusplus */

#define NVME_MASK(name) NVME_##name##_MASK
#define NVME_SHIFT(name) NVME_##name##_SHIFT

#define NVME_MASK_CHECK(name)                                                  \
	(NVME_STATIC_CHECK_ZERO(NVME_MASK(name), #name ": MASK is 0") +        \
	 NVME_STATIC_CHECK_ZERO(!(NVME_MASK(name) & (NVME_MASK(name) + 1ULL)), \
				#name ": MASK is not contiguous low bits"))

#define NVME_FIELD_CHECK(value, name) (NVME_MASK_CHECK(name) +                 \
	NVME_STATIC_CHECK_ZERO(NVME_SHIFT(name) < sizeof(value) * CHAR_BIT,    \
			       #name ": SHIFT exceeds value width"))

/**
 * NVME_GET() - extract field from complex value
 * @value: The original value of a complex field
 * @name: The name of the sub-field within an nvme value
 *
 * By convention, this library defines _SHIFT and _MASK such that mask can be
 * applied after the shift to isolate a specific set of bits that decode to a
 * sub-field.
 *
 * Return: The 'name' field from 'value'
 */
#define NVME_GET(value, name) (NVME_FIELD_CHECK(value, name) + \
	(((value) >> NVME_SHIFT(name)) & NVME_MASK(name)))

/**
 * NVME_SET() - set field into complex value
 * @value: The value to be set in its completed position
 * @name: The name of the sub-field within an nvme value
 *
 * Return: The 'name' field from 'value'
 */
#define NVME_SET(value, name) (NVME_MASK_CHECK(name) + \
	(((__u32)(value) & NVME_MASK(name)) << NVME_SHIFT(name)))

/**
 * NVME_CHECK() - check value to compare field value
 * @value: The value to be checked
 * @name: The name of the sub-field within an nvme value
 * @check: The sub-field value to check
 *
 * Return: The result of compare the value and the sub-field value
 */
#define NVME_CHECK(value, name, check) ((value) == NVME_##name##_##check)

/**
 * NVME_VAL() - get mask value shifted
 * @name: The name of the sub-field within an nvme value
 *
 * Return: The mask value shifted
 */
#define NVME_VAL(name) ((__u32)NVME_MASK(name) << NVME_SHIFT(name))

/**
 * enum nvme_constants - A place to stash various constant nvme values
 * @NVME_NSID_ALL:		A broadcast value that is used to specify all
 *				namespaces
 * @NVME_NSID_NONE:		The invalid namespace id, for when the nsid
 *				parameter is not used in a command
 * @NVME_UUID_NONE:		Use to omit a uuid command parameter
 * @NVME_CNTLID_NONE:		Use to omit a cntlid command parameter
 * @NVME_CNSSPECID_NONE:	Use to omit a cns_specific_id command parameter
 * @NVME_LOG_LSP_NONE:		Use to omit a log lsp command parameter
 * @NVME_LOG_LSI_NONE:		Use to omit a log lsi command parameter
 * @NVME_LOG_LPO_NONE:		Use to omit a log lpo command parameter
 * @NVME_IDENTIFY_DATA_SIZE:	The transfer size for nvme identify commands
 * @NVME_LOG_SUPPORTED_LOG_PAGES_MAX: The largest possible index in the
 *				      supporte log pages log.
 * @NVME_ID_NVMSET_LIST_MAX:	The largest possible nvmset index in identify
 *				nvmeset
 * @NVME_ID_UUID_LIST_MAX:	The largest possible uuid index in identify
 *				uuid list
 * @NVME_ID_CTRL_LIST_MAX:	The largest possible controller index in
 *				identify controller list
 * @NVME_ID_NS_LIST_MAX:	The largest possible namespace index in
 *				identify namespace list
 * @NVME_ID_SECONDARY_CTRL_MAX:	The largest possible secondary controller index
 *				in identify secondary controller
 * @NVME_ID_DOMAIN_LIST_MAX:	The largest possible domain index in the
 *				in domain list
 * @NVME_ID_ENDURANCE_GROUP_LIST_MAX: The largest possible endurance group
 *				index in the endurance group list
 * @NVME_ID_ND_DESCRIPTOR_MAX:	The largest possible namespace granularity
 *				index in the namespace granularity descriptor
 *				list (i.e. with the LBA Format Extension
 *				Enable field set to 1h in the Host Behavior
 *				Support feature)
 * @NVME_FEAT_LBA_RANGE_MAX:	The largest possible LBA range index in feature
 *				lba range type
 * @NVME_LOG_ST_MAX_RESULTS:	The largest possible self test result index in
 *				the device self test log
 * @NVME_LOG_FID_SUPPORTED_EFFECTS_MAX:	The largest possible FID index in the
 *				feature	identifiers effects log.
 * @NVME_LOG_MI_CMD_SUPPORTED_EFFECTS_MAX:	The largest possible MI Command
 *				index in the MI Command effects log.
 * @NVME_LOG_MI_CMD_SUPPORTED_EFFECTS_RESERVED:	The reserved space in the MI
 *				Command effects log.
 * @NVME_LOG_TELEM_BLOCK_SIZE:	Specification defined size of Telemetry Data
 *				Blocks
 * @NVME_DSM_MAX_RANGES:	The largest possible range index in a data-set
 *				management command
 * @NVME_NQN_LENGTH:		Max length for NVMe Qualified Name
 * @NVMF_TRADDR_SIZE:		Max Transport Address size
 * @NVMF_TSAS_SIZE:		Max Transport Specific Address Subtype size
 * @NVME_ZNS_CHANGED_ZONES_MAX: Max number of zones in the changed zones log
 *				page
 * @NVME_STREAM_ID_MAX:	Max number of stream IDs
 * @NVME_UNDERLYING_NS_LIST_MAX: The maximum number of Underlying Namespace
 *				Entry data structures reportable in the Get
 *				Underlying Namespace List Identify data
 *				structure
 */
enum nvme_constants {
	NVME_NSID_ALL				= 0xffffffff,
	NVME_NSID_NONE				= 0,
	NVME_UUID_NONE				= 0,
	NVME_CNTLID_NONE			= 0,
	NVME_CNSSPECID_NONE			= 0,
	NVME_LOG_LSP_NONE			= 0,
	NVME_LOG_LSI_NONE			= 0,
	NVME_LOG_LPO_NONE			= 0,
	NVME_IDENTIFY_DATA_SIZE			= 4096,
	NVME_LOG_SUPPORTED_LOG_PAGES_MAX	= 256,
	NVME_ID_NVMSET_LIST_MAX			= 31,
	NVME_ID_UUID_LIST_MAX			= 127,
	NVME_ID_CTRL_LIST_MAX			= 2047,
	NVME_ID_NS_LIST_MAX			= 1024,
	NVME_ID_SECONDARY_CTRL_MAX		= 127,
	NVME_ID_DOMAIN_LIST_MAX			= 31,
	NVME_ID_ENDURANCE_GROUP_LIST_MAX	= 2047,
	NVME_ID_ND_DESCRIPTOR_MAX		= 64,
	NVME_FEAT_LBA_RANGE_MAX			= 64,
	NVME_LOG_ST_MAX_RESULTS			= 20,
	NVME_LOG_TELEM_BLOCK_SIZE		= 512,
	NVME_LOG_FID_SUPPORTED_EFFECTS_MAX	= 256,
	NVME_LOG_MI_CMD_SUPPORTED_EFFECTS_MAX	= 256,
	NVME_LOG_MI_CMD_SUPPORTED_EFFECTS_RESERVED = 768,
	NVME_DSM_MAX_RANGES			= 256,
	NVME_NQN_LENGTH				= 256,
	NVMF_TRADDR_SIZE			= 256,
	NVMF_TSAS_SIZE				= 256,
	NVME_ZNS_CHANGED_ZONES_MAX		= 511,
	NVME_STREAM_ID_MAX			= 0xffff,
	NVME_UNDERLYING_NS_LIST_MAX		= 12,
};
