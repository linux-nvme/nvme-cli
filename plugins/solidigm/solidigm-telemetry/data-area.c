// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2022 Solidigm.
 *
 * Author: leonardo.da.cunha@solidigm.com
 */

#include <ccan/endian/endian.h>

#include <string.h>

#include "cod.h"
#include "config.h"
#include "data-area.h"
#include "header.h"
#include "nlog.h"
#include "side-trace.h"
#include "skht.h"
#include "type-lengh-val.h"

#define SIGNED_int_PREFIX "int"
#define SIGNED_INT_PREFIX "INT"

#define MAX_WARNING_SIZE 1024
#define MAX_ARRAY_RANK 16
#define NLOG_HEADER_ID 101

static void reverse_string(char *buff, size_t len)
{
	char *start = buff;
	char *end = buff + len - 1;
	char temp;

	while (end > start) {
		temp = *end;
		*end = *start;
		*start = temp;
		start++;
		end--;
	}
}

// Build a JSON path for an array element from its parent path and index.
// Reserve 13 bytes for the brackets, up to 10 digits, and the terminating NUL.
static void telemetry_json_path_index(char *path, size_t path_size,
				      const char *parent_path, uint32_t index)
{
	snprintf(path, path_size, "%.*s[%u]",
		 (int)(path_size - 13), parent_path, index);
}

static bool telemetry_log_get_value(const struct telemetry_log *tl,
				    uint64_t offset_bit, uint32_t size_bit,
				    bool is_signed, const char *json_path,
				    struct json_object **val_obj)
{
	uint32_t offset_bit_from_byte = 0;
	uint64_t offset_byte = 0;
	uint32_t size_byte = 0;
	uint64_t val = 0;
	char warning[MAX_WARNING_SIZE];

	if (!size_bit) {
		snprintf(warning, sizeof(warning),
			 "Value with size_bit=0 not supported.");
		goto warning;
	}
	offset_byte = offset_bit / NUM_BITS_IN_BYTE;
	offset_bit_from_byte = offset_bit % NUM_BITS_IN_BYTE;
	if (size_bit > sizeof(uint64_t) * NUM_BITS_IN_BYTE -
		       offset_bit_from_byte) {
		snprintf(warning, sizeof(warning),
			"Value crossing 64 bit, byte aligned boundary, not supported. size_bit=%u, offset_bit_from_byte=%u.",
			size_bit, offset_bit_from_byte);
		goto warning;
	}

	size_byte = (size_bit + offset_bit_from_byte + NUM_BITS_IN_BYTE - 1) /
		    NUM_BITS_IN_BYTE;
	if (offset_byte > tl->log_size ||
	    size_byte > tl->log_size - offset_byte) {
		snprintf(warning, sizeof(warning),
			 "Value offset greater than binary size (%llu + %u > %zu).",
			 (unsigned long long)offset_byte, size_byte,
			 tl->log_size);
		goto warning;
	}

	for (uint32_t i = 0; i < size_byte; i++)
		val |= (uint64_t)((const uint8_t *)tl->log)[offset_byte + i] <<
		       (i * 8);
	val >>= offset_bit_from_byte;
	if (size_bit < 64)
		val &= (1ULL << size_bit) - 1;
	if (is_signed) {
		if (size_bit < 64 && val >> (size_bit - 1))
			val |= ~((1ULL << size_bit) - 1);
		*val_obj = json_object_new_int64(val);
	} else {
		*val_obj = json_object_new_uint64(val);
	}

	return true;

warning:
	if (!tl->has_tlv)
		SOLIDIGM_LOG_WARNING("Warning: %s From JSON path '%s'",
				     warning, json_path);
	return false;
}

static int telemetry_structure_parse_with_path(const struct telemetry_log *tl,
					       struct json_object *struct_def,
					       uint64_t parent_offset_bit,
					       struct json_object *output,
					       struct json_object *metadata,
					       const char *parent_path)
{
	struct json_object *obj_arraySizeArray = NULL;
	struct json_object *obj = NULL;
	struct json_object *obj_memberList;
	struct json_object *sub_output;
	struct json_object *obj_arraySizeIndicator = NULL;
	bool force_array = false;
	bool is_enumeration = false;
	bool has_member_list;
	const char *type = "";
	const char *name;
	char json_path[MAX_WARNING_SIZE];
	size_t array_rank;
	uint64_t offset_bit;
	uint32_t size_bit;
	uint64_t linear_array_pos_bit;
	uint32_t array_size_dimension[MAX_ARRAY_RANK] = { 0 };

	if (!json_object_object_get_ex(struct_def, "name", &obj)) {
		SOLIDIGM_LOG_WARNING("Warning: Structure definition missing property 'name': %s",
				     json_object_to_json_string(struct_def));
		return  -1;
	}

	name = json_object_get_string(obj);
	if (!name) {
		SOLIDIGM_LOG_WARNING(
			"Warning: Structure definition property 'name' is NULL: %s",
				     json_object_to_json_string(struct_def));
		return  -1;
	}

	if (json_object_is_type(output, json_type_array))
		snprintf(json_path, sizeof(json_path), "%s", parent_path);
	else if (parent_path[0])
		snprintf(json_path, sizeof(json_path), "%s.%s",
			 parent_path, name);
	else
		snprintf(json_path, sizeof(json_path), "$.%s", name);

	if (metadata) {
		json_object_get(obj);
		json_object_object_add(metadata, "objName", obj);
	}

	if (json_object_object_get_ex(struct_def, "type", &obj)) {
		type = json_object_get_string(obj);
		if (!type) {
			SOLIDIGM_LOG_WARNING(
				"Warning: Structure '%s' property 'type' is not a string.",
				json_path);
			return -1;
		}
	}

	if (!json_object_object_get_ex(struct_def, "offsetBit", &obj)) {
		SOLIDIGM_LOG_WARNING(
			    "Warning: Structure '%s' missing property 'offsetBit'.",
			    json_path);
		return  -1;
	}

	offset_bit = json_object_get_uint64(obj);

	if (!json_object_object_get_ex(struct_def, "sizeBit", &obj)) {
		SOLIDIGM_LOG_WARNING(
			    "Warning: Structure '%s' missing property 'sizeBit'.",
			    json_path);
		return  -1;
	}

	size_bit = (uint32_t)json_object_get_uint64(obj);

	if (json_object_object_get_ex(struct_def, "enum", &obj))
		is_enumeration = json_object_get_boolean(obj);

	has_member_list = json_object_object_get_ex(struct_def,
						    "memberList",
						    &obj_memberList) &&
			  json_object_array_length(obj_memberList) > 0;

	if (!json_object_object_get_ex(struct_def, "arraySize",
				       &obj_arraySizeArray)) {
		SOLIDIGM_LOG_WARNING(
			    "Warning: Structure '%s' missing property 'arraySize'.",
			    json_path);
		return  -1;
	}

	array_rank = json_object_array_length(obj_arraySizeArray);
	if (!array_rank) {
		SOLIDIGM_LOG_WARNING(
			    "Warning: '%s' arraySize does not support flexible arrays.",
			    json_path);
		return -1;
	}
	if (array_rank > MAX_ARRAY_RANK) {
		SOLIDIGM_LOG_WARNING(
		    "Warning: Structure '%s' 'arraySize' exceeds maximum %d dimensions.",
		    json_path, MAX_ARRAY_RANK);
		return -1;
	}

	for (size_t i = 0; i < array_rank; i++) {
		struct json_object *dimension = json_object_array_get_idx(obj_arraySizeArray, i);

		array_size_dimension[i] = json_object_get_int(dimension);
	}

	// Check for arraySizeIndicator property to support dynamic array sizes
	if (json_object_object_get_ex(struct_def, "arraySizeIndicator", &obj_arraySizeIndicator)) {
		const char *indicator_name = json_object_get_string(obj_arraySizeIndicator);

		force_array = true; // Force array output even if size is 1

		// Look for the indicator property in the parent object (output)
		if (indicator_name && output) {
			struct json_object *parent_prop = NULL;

			if (json_object_object_get_ex(output, indicator_name, &parent_prop)) {
				// Get the dynamic array size from the parent property
				uint32_t dynamic_size = json_object_get_int(parent_prop);

				array_size_dimension[0] = dynamic_size;
			}
		}
	}

	if (array_rank > 1) {
		uint32_t linear_pos_per_index = 1;
		uint32_t outer_size = array_size_dimension[array_rank - 1];
		uint32_t prev_index_offset_bit = 0;
		struct json_object *dimension_output;
		struct json_object *inner_dim_array;

		/*
		 * arraySize convention: the last element is the outermost
		 * (major) dimension. Stride = product of all inner dims
		 * [0..rank-2].
		 */
		for (unsigned int i = 0; i < array_rank - 1; i++)
			linear_pos_per_index *= array_size_dimension[i];

		/*
		 * When output is already an array (recursive call from
		 * outer dimension), fill it directly to avoid extra wrap.
		 */
		if (json_object_get_type(output) == json_type_array) {
			dimension_output = output;
		} else {
			dimension_output = json_create_array();
			json_object_add_value_array(output, name, dimension_output);
		}

		/*
		 * Build a copy of arraySize without the last (outermost)
		 * dimension so recursive calls see only the inner dimensions.
		 */
		inner_dim_array = json_create_array();
		for (size_t i = 0; i < array_rank - 1; i++) {
			struct json_object *dim =
				json_object_array_get_idx(
					obj_arraySizeArray, i);

			json_object_get(dim);
			json_object_array_add(inner_dim_array, dim);
		}
		json_object_get(obj_arraySizeArray);
		json_object_object_add(struct_def, "arraySize",
				      inner_dim_array);

		for (unsigned int i = 0 ; i < outer_size; i++) {
			struct json_object *sub_array = json_create_array();
			uint64_t offset;
			char element_path[MAX_WARNING_SIZE];

			offset = parent_offset_bit + prev_index_offset_bit;

			json_object_array_add(dimension_output, sub_array);
			telemetry_json_path_index(element_path,
						  sizeof(element_path),
						  json_path, i);
			if (telemetry_structure_parse_with_path(tl, struct_def,
				offset, sub_array, NULL, element_path))
				break;
			prev_index_offset_bit += linear_pos_per_index * size_bit;
		}

		json_object_object_add(struct_def, "arraySize",
				      obj_arraySizeArray);

		return 0;
	}

	linear_array_pos_bit = 0;
	sub_output = output;

	if (array_size_dimension[0] > 1 || force_array) {
		/*
		 * When output is already an array (from an outer
		 * multi-dim call), fill it directly to avoid extra wrap.
		 */
		if (json_object_is_type(output, json_type_array)) {
			sub_output = output;
		} else {
			sub_output = json_create_array();
			json_object_add_value_array(output, name, sub_output);
		}
	}

	for (uint32_t j = 0; j < array_size_dimension[0]; j++) {
		if (is_enumeration || !has_member_list) {
			bool is_signed = !strncmp(type, SIGNED_int_PREFIX,
					sizeof(SIGNED_int_PREFIX)-1) ||
					!strncmp(type, SIGNED_INT_PREFIX,
					sizeof(SIGNED_INT_PREFIX)-1);
			struct json_object *val_obj;
			uint64_t offset;
			char element_path[MAX_WARNING_SIZE];

			offset = parent_offset_bit + offset_bit + linear_array_pos_bit;
			if (json_object_is_type(sub_output, json_type_array))
				telemetry_json_path_index(element_path,
					sizeof(element_path), json_path, j);
			else
				snprintf(element_path, sizeof(element_path),
					 "%s", json_path);
			if (telemetry_log_get_value(tl, offset, size_bit,
						    is_signed, element_path,
						    &val_obj)) {
				if (json_object_is_type(sub_output,
							json_type_array))
					json_object_array_put_idx(sub_output, j, val_obj);
				else
					json_object_object_add(sub_output, name, val_obj);
			}
		} else {
			struct json_object *sub_sub_output = json_object_new_object();
			int num_members;

			if (json_object_is_type(sub_output, json_type_array))
				json_object_array_put_idx(sub_output, j, sub_sub_output);
			else
				json_object_add_value_object(sub_output, name, sub_sub_output);
			num_members = json_object_array_length(obj_memberList);
			for (int k = 0; k < num_members; k++) {
				struct json_object *member = json_object_array_get_idx(obj_memberList, k);
				uint64_t offset;
				char element_path[MAX_WARNING_SIZE];

				offset = parent_offset_bit + offset_bit + linear_array_pos_bit;
				if (json_object_is_type(sub_output,
							json_type_array))
					telemetry_json_path_index(element_path,
						sizeof(element_path),
						json_path, j);
				else
					snprintf(element_path,
						 sizeof(element_path), "%s",
						 json_path);
				if (telemetry_structure_parse_with_path(tl,
					member, offset, sub_sub_output, NULL,
					element_path))
					break;
			}
		}
		linear_array_pos_bit += size_bit;
	}
	return 0;
}

int sldm_telemetry_structure_parse(const struct telemetry_log *tl,
				   struct json_object *struct_def,
				   uint64_t parent_offset_bit,
				   struct json_object *output,
				   struct json_object *metadata)
{
	return telemetry_structure_parse_with_path(tl, struct_def,
						   parent_offset_bit, output,
						   metadata, "");
}

static int telemetry_log_data_area_get_offset(const struct telemetry_log *tl,
					      enum nvme_telemetry_da da,
					      uint32_t *offset, uint32_t *size)
{
	uint32_t offset_blocks = 1;
	uint32_t last_block;
	uint32_t last;

	switch (da) {
	case NVME_TELEMETRY_DA_1:
		offset_blocks = 1;
		last_block = tl->log->dalb1;
		break;
	case NVME_TELEMETRY_DA_2:
		offset_blocks = tl->log->dalb1 + 1;
		last_block = tl->log->dalb2;
		break;
	case NVME_TELEMETRY_DA_3:
		offset_blocks = tl->log->dalb2 + 1;
		last_block = tl->log->dalb3;
		break;
	case NVME_TELEMETRY_DA_4:
		offset_blocks = tl->log->dalb3 + 1;
		last_block = tl->log->dalb4;
		break;
	default:
		return -1;
	}

	*offset = offset_blocks * NVME_LOG_TELEM_BLOCK_SIZE;
	last = (last_block + 1) * NVME_LOG_TELEM_BLOCK_SIZE;
	*size = last - *offset;
	if (last < *offset)
		return -1; /* DA is absent or empty, skip silently */
	if ((*offset > tl->log_size) || (last > tl->log_size)) {
		SOLIDIGM_LOG_WARNING("Warning: Data Area %d don't fit this Telemetry log.", da);
		return -1;
	}

	return 0;
}

static int telemetry_log_nlog_parse(const struct telemetry_log *tl, struct json_object *formats,
				    uint64_t nlog_file_offset,	uint64_t nlog_size,
				    struct json_object *output, struct json_object *metadata)
{
	/* boundary check */
	if (tl->log_size < (nlog_file_offset + nlog_size)) {
		const char *name = "";
		int media_bank = -1;
		struct json_object *jobj;

		if (json_object_object_get_ex(metadata, "objName", &jobj))
			name = json_object_get_string(jobj);
		if (json_object_object_get_ex(metadata, "mediaBankId", &jobj))
			media_bank = json_object_get_int(jobj);
		SOLIDIGM_LOG_WARNING("%s:%d do not fit this log dump.", name, media_bank);
		return -1;
	}
	return solidigm_nlog_parse(((char *) tl->log) + nlog_file_offset,
				   nlog_size, formats, metadata, output);
}
//packed structures
#pragma pack(push, 1)
struct toc_item {
	uint32_t OffsetBytes;
	uint32_t ContentSizeBytes;
};

struct data_area_header {
	uint8_t versionMajor;
	uint8_t versionMinor;
	uint16_t TableOfContentsCount;
	uint32_t DataAreaSize;
	uint8_t Reserved[8];
};

struct table_of_contents {
	struct data_area_header header;
	struct toc_item items[];
};

struct telemetry_object_header {
	uint16_t versionMajor;
	uint16_t versionMinor;
	uint32_t Token;
	uint8_t CoreId;
	uint8_t Reserved[3];
};

#pragma pack(pop)

static void telemetry_log_data_area_toc_parse(const struct telemetry_log *tl,
					      enum nvme_telemetry_da da,
					      struct json_object *toc_array,
					      struct json_object *tele_obj_array)
{

	const struct telemetry_object_header *header;
	const struct table_of_contents *toc;
	char *payload;
	uint32_t da_offset;
	uint32_t da_size;
	struct json_object *nlog_formats;

	if (telemetry_log_data_area_get_offset(tl, da, &da_offset, &da_size))
		return;

	toc = (struct table_of_contents *)(((char *)tl->log) + da_offset);
	payload = (char *) tl->log;
	nlog_formats = solidigm_config_get_nlog_formats(tl->configuration);

	for (int i = 0; i < toc->header.TableOfContentsCount; i++) {
		struct json_object *structure_definition = NULL;
		struct json_object *toc_item;
		uint32_t obj_offset;
		bool has_struct;
		const char *nlog_name = NULL;
		uint32_t header_offset = sizeof(const struct telemetry_object_header);
		struct json_object *tele_obj_item;
		struct json_object *parsed_struct;
		struct json_object *obj_hasTelemObjHdr = NULL;
		uint64_t object_file_offset;

		if ((char *)&toc->items[i] >
			(((char *)toc) + da_size - sizeof(const struct toc_item))) {
			SOLIDIGM_LOG_WARNING(
			    "Warning: Data Area %d, Table of Contents item %d crossed Data Area size.",
			    da, i);
			return;
		}

		obj_offset = toc->items[i].OffsetBytes;
		if ((obj_offset + sizeof(const struct telemetry_object_header)) > da_size) {
			SOLIDIGM_LOG_WARNING(
			    "Warning: Data Area %d, item %d data, crossed Data Area size.", da, i);
			continue;
		}

		toc_item = json_object_new_object();
		json_object_array_add(toc_array, toc_item);
		json_object_add_value_uint(toc_item, "dataArea", da);
		json_object_add_value_uint(toc_item, "dataAreaIndex", i);
		json_object_add_value_uint(toc_item, "dataAreaOffset", obj_offset);
		json_object_add_value_uint(toc_item, "fileOffset", obj_offset + da_offset);
		json_object_add_value_uint(toc_item, "size", toc->items[i].ContentSizeBytes);

		header = (const struct telemetry_object_header *) (payload + da_offset + obj_offset);
		json_object_add_value_uint(toc_item, "telemMajor", header->versionMajor);
		json_object_add_value_uint(toc_item, "telemMinor", header->versionMinor);
		json_object_add_value_uint(toc_item, "objectId", header->Token);
		json_object_add_value_uint(toc_item, "mediaBankId", header->CoreId);

		has_struct = solidigm_config_get_struct_by_token_version(tl->configuration,
									 header->Token,
									 header->versionMajor,
									 header->versionMinor,
									 &structure_definition);
		if (!has_struct) {
			if (!nlog_formats)
				continue;
			nlog_name = solidigm_config_get_nlog_obj_name(tl->configuration,
									header->Token);
			if (!nlog_name)
				continue;

			// NLOGs have different parser from other Telemetry objects
			has_struct = solidigm_config_get_struct_by_token_version(tl->configuration,
				NLOG_HEADER_ID,
				header->versionMajor,
				header->versionMinor,
				&structure_definition);
		}
		tele_obj_item = json_object_new_object();

		json_object_array_add(tele_obj_array, tele_obj_item);
		json_object_get(toc_item);
		json_object_add_value_object(tele_obj_item, "metadata", toc_item);
		parsed_struct = json_object_new_object();

		json_object_add_value_object(tele_obj_item, "objectData", parsed_struct);

		if (json_object_object_get_ex(structure_definition,
						"hasTelemObjHdr",
						&obj_hasTelemObjHdr)) {
			bool hasHeader = json_object_get_boolean(obj_hasTelemObjHdr);

			if (hasHeader)
				header_offset = 0;
		}
		object_file_offset = ((uint64_t)da_offset) + obj_offset + header_offset;
		if (has_struct) {
			if (sldm_telemetry_structure_parse(tl, structure_definition,
							NUM_BITS_IN_BYTE * object_file_offset,
							parsed_struct, toc_item))
				continue;
		}
		// NLOGs have different parser from other Telemetry objects
		if (nlog_name) {
			if (has_struct) {
				struct json_object *header_sizeBits = NULL;
				struct json_object *header_nlogSelect = NULL;
				struct json_object *header_nlogName = NULL;

				if (json_object_object_get_ex(structure_definition, "sizeBit",
							      &header_sizeBits))
					header_offset = json_object_get_int(header_sizeBits) /
							NUM_BITS_IN_BYTE;
				// Overwrite nlogName with correct type
				if (json_object_object_get_ex(parsed_struct, "nlogSelect",
				    &header_nlogSelect) &&
				    json_object_object_get_ex(header_nlogSelect, "nlogName",
				    &header_nlogName)) {
					int nlogName = json_object_get_int(header_nlogName);
					char *name = (char *)&nlogName;
					struct json_object *nlog_name_obj = NULL;

					reverse_string(name, sizeof(uint32_t));
					sldm_uint8_array_to_string((const uint8_t *)name,
								   sizeof(uint32_t),
								   &nlog_name_obj);
					json_object_object_add(header_nlogSelect, "nlogName",
							       nlog_name_obj);
				}
			}
			// Overwrite the object name
			json_object_object_add(toc_item, "objName",
					       json_object_new_string(nlog_name));

			telemetry_log_nlog_parse(tl, nlog_formats,
						 object_file_offset + header_offset,
						 toc->items[i].ContentSizeBytes - header_offset,
						 parsed_struct, toc_item);
		}

		// Check if this is a side trace object
		struct json_object *obj_name = NULL;

		if (json_object_object_get_ex(toc_item, "objName", &obj_name)) {
			const char *obj_name_str =
				json_object_get_string(obj_name);

			if (obj_name_str &&
			    (strstr(obj_name_str, "sideTrace") ||
			     strstr(obj_name_str, "SideTrace") ||
			     strstr(obj_name_str, "SIDETRACE"))) {
				/* This is a side trace object, parse it when
				 * configuration is available. We want to
				 * replace array member fwSideTrace by parsed
				 * entries.
				 */
				struct json_object *first_dic = NULL;
				struct json_object *val;

				json_object_for_each_value(parsed_struct,
							   val) {
					if (json_object_is_type(val,
							json_type_object)) {
						first_dic = val;
						break;
					}
				}
				sldm_parse_side_trace(tl, object_file_offset,
						      toc->items[i]
						      .ContentSizeBytes,
						      first_dic, toc_item);
			}
		}
	}
}

static void telemetry_log_data_area_parse(struct telemetry_log *tl,
					  enum nvme_telemetry_da da,
					  struct json_object *toc_array,
					  struct json_object *tele_obj_array)
{
	const uint8_t *data_area;
	uint32_t da_offset;
	uint32_t da_size;

	if (telemetry_log_data_area_get_offset(tl, da, &da_offset, &da_size))
		return;
	if (da_size < 2) {
		SOLIDIGM_LOG_WARNING(
		    "Warning: Data Area %d is too small for its header.", da);
		return;
	}

	data_area = (const uint8_t *)tl->log + da_offset;
	if (data_area[0] == 10 && data_area[1] == 0) {
		tl->has_tlv = true;
		sldm_tlv_parse(tl, da, da_offset, da_size, tele_obj_array);
	} else
		telemetry_log_data_area_toc_parse(tl, da, toc_array,
						  tele_obj_array);
}

void solidigm_telemetry_log_da1_check_ocp(struct telemetry_log *tl)
{
	const uint64_t ocp_telemetry_uuid[] = {0xBC73719D87E64EFA, 0xBA560A9C3043424C};
	const uint64_t *log_uuid = (uint64_t *) &tl->log->data_area[16];

	tl->is_ocp = tl->log_size >= (size_t)(&tl->log->data_area[32] - (uint8_t *) tl->log) &&
		log_uuid[0] == ocp_telemetry_uuid[0] && log_uuid[1] == ocp_telemetry_uuid[1];
}

int solidigm_telemetry_log_data_areas_parse(struct telemetry_log *tl,
					    enum nvme_telemetry_da last_da)
{
	struct json_object *tele_obj_array = NULL;
	struct json_object *toc_array = NULL;

	solidigm_telemetry_log_da1_check_ocp(tl);
	sldm_telemetry_check_for_skhT(tl);

	// if TELEMETRY_CONFIG_META available copy it to the output for better
	// context in the output data
	if (tl->configuration) {
		struct json_object *config_meta = NULL;

		if (json_object_object_get_ex(tl->configuration,
					     "TELEMETRY_CONFIG_META",
					      &config_meta)) {
			json_object_get(config_meta);
			json_object_object_add(tl->root,
					       "TELEMETRY_CONFIG_META",
					       config_meta);
		}
	}
	solidigm_telemetry_log_header_parse(tl);
	solidigm_telemetry_log_cod_parse(tl);
	if (tl->configuration) {
		enum nvme_telemetry_da first_da = NVME_TELEMETRY_DA_1;

		if (tl->is_ocp)
			first_da = NVME_TELEMETRY_DA_3;

		if (tl->skhT_offset) {
			if (last_da >= NVME_TELEMETRY_DA_2)
				sldm_telemetry_skhT_parse(tl);
			if (last_da >= NVME_TELEMETRY_DA_3)
				sldm_telemetry_sktT_segment_parse(tl, toc_array,
									   tele_obj_array);
			return 0;
		}

		tele_obj_array = json_create_array();
		toc_array = json_create_array();
		json_object_add_value_array(tl->root, "tableOfContents", toc_array);
		json_object_add_value_array(tl->root, "telemetryObjects", tele_obj_array);

		for (enum nvme_telemetry_da da = first_da; da <= last_da; da++)
			telemetry_log_data_area_parse(tl, da, toc_array,
						      tele_obj_array);
	}
	return 0;
}
