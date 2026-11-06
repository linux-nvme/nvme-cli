// SPDX-License-Identifier: MIT
/*
 * Copyright (c) 2022 Solidigm.
 *
 * Author: leonardo.da.cunha@solidigm.com
 */

#include <ccan/endian/endian.h>

#include <string.h>

#include "config.h"
#include "type-lengh-val.h"

#pragma pack(push, 1)
struct telemetry_sd_object_header {
	uint32_t Guid;
	uint32_t SizeBytes;
	uint16_t versionMajor;
	uint16_t versionMinor;
	uint64_t Addr;
	uint8_t Flags;
	uint8_t Reserved[11];
};
#pragma pack(pop)

void sldm_tlv_parse(const struct telemetry_log *tl,
		    enum nvme_telemetry_da da,
		    uint32_t da_offset, uint32_t da_size,
		    struct json_object *tele_obj_array)
{
	const uint8_t *data_area = (const uint8_t *)tl->log + da_offset;
	uint32_t obj_offset = 2;
	unsigned int object_index = 0;

	static_assert(sizeof(struct telemetry_sd_object_header) == 32,
		      "Self-describing telemetry object header must be 32 bytes");

	if (da_size < obj_offset) {
		SOLIDIGM_LOG_WARNING(
			"Warning: Data Area %d is too small for its SD header.",
			da);
		return;
	}

	while (obj_offset < da_size) {
		struct telemetry_sd_object_header object_header;
		const struct telemetry_sd_object_header *header =
			&object_header;
		uint64_t object_size;
		uint32_t remaining = da_size - obj_offset;
		struct json_object *tele_obj_item;
		struct json_object *metadata;
		struct json_object *object_data;
		struct json_object *structure_definition = NULL;

		if (remaining < sizeof(*header)) {
			SOLIDIGM_LOG_WARNING(
			    "Warning: Data Area %d, SD object %u header crossed Data Area size.",
			    da, object_index);
			return;
		}

		memcpy(&object_header, data_area + obj_offset,
		       sizeof(object_header));
		if (!header->Guid)
			break;
		object_size = le32_to_cpu(header->SizeBytes);
		if (object_size > remaining - sizeof(*header)) {
			SOLIDIGM_LOG_WARNING(
			    "Warning: Data Area %d, SD object %u data (%u) crossed Data Area size.",
			    da, object_index, (unsigned int)object_size);
			return;
		}

		metadata = json_object_new_object();
		json_object_add_value_uint(metadata, "dataArea", da);
		json_object_add_value_uint(metadata, "dataAreaIndex",
					   object_index);
		json_object_add_value_uint(metadata, "dataAreaOffset",
					   obj_offset);
		json_object_add_value_uint(metadata, "fileOffset",
					   da_offset + obj_offset);
		json_object_add_value_uint64(metadata, "size", object_size);
		json_object_add_value_uint(metadata, "objectGuid",
					   le32_to_cpu(header->Guid));
		json_object_add_value_uint(metadata, "telemMajor",
					   le16_to_cpu(header->versionMajor));
		json_object_add_value_uint(metadata, "telemMinor",
					   le16_to_cpu(header->versionMinor));
		json_object_add_value_uint64(metadata, "addr",
					     le64_to_cpu(header->Addr));
		json_object_add_value_uint(metadata, "flags", header->Flags);
		tele_obj_item = json_object_new_object();
		json_object_object_add(tele_obj_item, "metadata", metadata);
		object_data = json_object_new_object();
		json_object_object_add(tele_obj_item, "objectData",
				       object_data);
		json_object_array_add(tele_obj_array, tele_obj_item);

		if (solidigm_config_get_struct_by_guid_version(
			    tl->configuration, le32_to_cpu(header->Guid),
			    le16_to_cpu(header->versionMajor),
			    le16_to_cpu(header->versionMinor),
			    &structure_definition)) {
			struct json_object *size_obj, *offset_obj;
			uint64_t available_bits =
				(sizeof(*header) + object_size) *
				NUM_BITS_IN_BYTE;

			/* SD definitions include the object header. */
			if (json_object_object_get_ex(structure_definition,
						      "sizeBit", &size_obj) &&
			    json_object_object_get_ex(structure_definition,
						      "offsetBit",
						      &offset_obj) &&
			    (json_object_get_uint64(offset_obj) >
				     available_bits ||
			     json_object_get_uint64(size_obj) >
				     available_bits -
				     json_object_get_uint64(offset_obj))) {
				const char *struct_name = NULL;
				struct json_object *struct_name_obj = NULL;

				if (json_object_object_get_ex(
					    structure_definition, "name",
					    &struct_name_obj))
					struct_name =
						json_object_get_string(
							struct_name_obj);

				SOLIDIGM_LOG_WARNING(
					"DA %d SD object %u(%s) def > %llu bits",
					da, object_index, struct_name,
					(unsigned long long)available_bits);
			} else {
				struct telemetry_log object_tl = *tl;

				object_tl.log = (struct nvme_telemetry_log *)
					(data_area + obj_offset);
				object_tl.log_size = sizeof(*header) +
					object_size;
				sldm_telemetry_structure_parse(
					&object_tl, structure_definition, 0,
					object_data, metadata);
			}
		}

		obj_offset += sizeof(*header) + object_size;
		object_index++;
		if (da_size - obj_offset < sizeof(header->Guid))
			break;
		{
			uint32_t next_guid;

			memcpy(&next_guid, data_area + obj_offset,
			       sizeof(next_guid));
			if (!le32_to_cpu(next_guid))
				break;
		}
	}
}
