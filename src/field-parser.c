// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Copyright (c) Micron, Inc 2024.
 *
 * @file: field-parser.c
 * @brief: This module parses generic log page structures field-by-field for printing/JSON output.
 * @author: Chaithanya Shoba <ashoba@micron.com>
 */

#include <ccan/endian/endian.h>
#include <shared/hex-util.h>
#include <shared/int-util.h>
#include <shared/string-util.h>
#include <shared/time-util.h>
#include <shared/unaligned-util.h>

#include "cleanup.h"
#include "field-parser.h"
#include "nvme-json.h"
#include "nvme-print.h"

void print_formatted_var_size_str(const char *msg, const __u8 *pdata, size_t data_size, FILE *fp)
{
	char *description_str = NULL;

	/* Allocate 2 chars for each value in the data + 2 bytes for the null terminator */
	description_str = (char *) calloc(1, data_size*2 + 2);
	if (!description_str) {
		nvme_show_error("Failed to allocate description buffer");
		return;
	}

	shr_bin_to_hex(description_str, data_size * 2 + 2, pdata, data_size,
		       SHR_HEX_UPPER);

	if (!fp)
		fp = stdout;

	fprintf(fp, "%s: %s\n", msg, description_str);
	free(description_str);
}

char *process_field_size_16(int offset, const char *sfield, __u8 *buf)
{
	uint64_t lval_lo, lval_hi;
	char *datastr = NULL;

	if (strstr(sfield, "GUID")) {
		if (asprintf(&datastr, "0x%"PRIx64"%"PRIx64"",
			     shr_get_unaligned_le64(&buf[offset + 8]),
			     shr_get_unaligned_le64(&buf[offset])) < 0)
			return NULL;
	} else {
		lval_lo = shr_get_unaligned_le64(&buf[offset]);
		lval_hi = shr_get_unaligned_le64(&buf[offset + 8]);

		if (lval_hi) {
			if (asprintf(&datastr, "0x%"PRIx64"%016"PRIx64"",
				     lval_hi, lval_lo) < 0)
				return NULL;
		} else {
			if (asprintf(&datastr, "0x%"PRIx64"", lval_lo) < 0)
				return NULL;
		}
	}
	return datastr;
}

char *process_field_size_8(int offset, const char *sfield, __u8 *buf)
{
	uint64_t lval_lo;
	char *datastr = NULL;

	if (strstr(sfield, "Boot SSD Spec Version")) {
		if (asprintf(&datastr, "%x.%x.%x.%x",
			     shr_get_unaligned_le16(&buf[300]),
			     shr_get_unaligned_le16(&buf[302]),
			     shr_get_unaligned_le16(&buf[304]),
			     shr_get_unaligned_le16(&buf[306])) < 0)
			return NULL;
	} else if (strstr(sfield, "Firmware Revision")) {
		char buffer[30] = {'\0'};

		lval_lo = shr_get_unaligned_le64(&buf[offset]);

		sprintf(buffer, "%"PRIx64, __builtin_bswap64(lval_lo));
		datastr = shr_hex_to_ascii(buffer);
	} else if (strstr(sfield, "Timestamp")) {
		char ts_buf[128];
		/*
		 * OCP defines the NVMe Timestamp field in the
		 * (Feature Identifier 0Eh) get features structure,
		 * It's not a flat 64-bit value.
		 */
		struct nvme_timestamp *ts =
				(struct nvme_timestamp *)&buf[offset];

		shr_format_ts(int48_to_long(ts->timestamp), ts_buf);
		datastr = strdup(ts_buf);
	} else {
		if (asprintf(&datastr, "0x%"PRIx64"",
			     shr_get_unaligned_le64(&buf[offset])) < 0)
			return NULL;
	}
	return datastr;
}

char *process_field_size_7(int offset, const char *sfield, __u8 *buf)
{
	__u8 lval[8] = { 0 };
	__u64 lval_lo;
	char *datastr = NULL;

	/* 7 bytes will be in little-endian format, with last byte as MSB */
	memcpy(&lval[0], &buf[offset], 7);
	memcpy((void *)&lval_lo, lval, 8);
	if (asprintf(&datastr, "0x%"PRIx64"", le64_to_cpu(lval_lo)) < 0)
		return NULL;
	return datastr;
}

char *process_field_size_6(int offset, const char *sfield, __u8 *buf)
{
	__u32 ival;
	__u16 sval;
	uint64_t lval_lo;
	char *datastr = NULL;

	if (strstr(sfield, "DSSD Spec Version")) {
		if (asprintf(&datastr, "%x.%x.%x.%x", buf[103],
			     shr_get_unaligned_le16(&buf[101]),
			     shr_get_unaligned_le16(&buf[99]), buf[98]) < 0)
			return NULL;
	} else {
		ival = shr_get_unaligned_le32(&buf[offset]);
		sval = shr_get_unaligned_le16(&buf[offset + 4]);
		lval_lo = (((__u64)sval << 32) | ival);

		if (asprintf(&datastr, "0x%"PRIx64"", lval_lo) < 0)
			return NULL;
	}
	return datastr;
}

/*
 * Process an ASCII field padded with spaces or NULs.
 * Bytes outside printable ASCII print as '.'.
 */
static char *process_field_ascii(__u8 *buf, int size)
{
	char *datastr = shr_buf2str((const char *)buf, size);
	unsigned char *p;

	if (!datastr)
		return NULL;

	/*
	 * JSON output must be valid UTF-8, and isprint() passes high bytes
	 * in single-byte locales, so test the ASCII range directly.
	 */
	for (p = (unsigned char *)datastr; *p; p++)
		if (*p < 0x20 || *p > 0x7e)
			*p = '.';

	return datastr;
}

char *process_field_size_default(int offset, const char *sfield, __u8 *buf,
	int size)
{
	/* "0x" prefix + 2 hex chars per byte + null terminator */
	char *datastr = malloc(size * 2 + 3);

	if (!datastr)
		return NULL;

	datastr[0] = '0';
	datastr[1] = 'x';
	shr_bin_to_hex(datastr + 2, size * 2 + 1, buf + offset, size,
		       SHR_HEX_UPPER);

	return datastr;
}

static char *process_field_by_size(int offset, const char *sfield, __u8 *buf,
	int size)
{
	char *datastr = NULL;

	switch (size) {
	case FIELD_SIZE_16:
		datastr = process_field_size_16(offset, sfield, buf);
		break;
	case FIELD_SIZE_8:
		datastr = process_field_size_8(offset, sfield, buf);
		break;
	case FIELD_SIZE_7:
		datastr = process_field_size_7(offset, sfield, buf);
		break;
	case FIELD_SIZE_6:
		datastr = process_field_size_6(offset, sfield, buf);
		break;
	case FIELD_SIZE_4:
		if (asprintf(&datastr, "0x%x",
			     shr_get_unaligned_le32(&buf[offset])) < 0)
			datastr = NULL;
		break;
	case FIELD_SIZE_3:
		if (asprintf(&datastr, "0x%02X%02X%02X",
			     buf[offset + 0], buf[offset + 1],
			     buf[offset + 2]) < 0)
			datastr = NULL;
		break;
	case FIELD_SIZE_2:
		if (asprintf(&datastr, "0x%04x",
			     shr_get_unaligned_le16(&buf[offset])) < 0)
			datastr = NULL;
		break;
	case FIELD_SIZE_1:
		if (asprintf(&datastr, "0x%02x", buf[offset]) < 0)
			datastr = NULL;
		break;
	default:
		datastr = process_field_size_default(offset, sfield, buf, size);
		break;
	}
	return datastr;
}

void versioned_structure_parser(__u8 *buf, const struct request_data *req_data,
	int field_count, struct json_object *stats, __u8 spec, __u16 version,
	FILE *fp)
{
	int offset = 0;

	for (int field = 0; field < field_count; field++) {
		__cleanup_free char *datastr = NULL;
		const char *sfield = req_data[field].field;
		int size = !spec ? req_data[field].size : req_data[field].size2;

		if (!size || sfield == NULL)
			continue;

		/* do not print reserved values */
		if (strstr(sfield, "Reserved") ||
		    version < req_data[field].min_version) {
			offset += size;
			continue;
		}

		if (req_data[field].format == FIELD_FORMAT_ASCII)
			datastr = process_field_ascii(&buf[offset], size);
		else
			datastr = process_field_by_size(offset, sfield, buf, size);

		if (datastr) {
			if (stats)
				json_object_add_value_string(stats, sfield, datastr);
			else if (fp)
				fprintf(fp, "%-40s : %-4s\n", sfield, datastr);
			else
				printf("%-40s : %-4s\n", sfield, datastr);
		}
		offset += size;
	}
}

void generic_structure_parser(__u8 *buf, const struct request_data *req_data,
	int field_count, struct json_object *stats, __u8 spec, FILE *fp)
{
	versioned_structure_parser(buf, req_data, field_count, stats, spec, 0,
				   fp);
}
