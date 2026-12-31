// SPDX-License-Identifier: LGPL-2.1-or-later
/*
 * This file is part of nvme-cli.
 * Copyright (c) 2026 Dell Technologies Inc. or its subsidiaries.
 *
 * Authors: Martin Belanger <martin.belanger@dell.com>
 */

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <locale.h>
#include <float.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <ccan/array_size/array_size.h>

#include "cleanup-util.h"
#include "string-util.h"

#include "parse-util.h"

int shr_parse_bool(const char *value, bool *out)
{
	static const char * const yes[] = {
		"1", "yes", "y", "true", "t", "on"
	};
	static const char * const no[] = {
		"0", "no", "n", "false", "f", "off"
	};
	size_t i;

	if (!value || !out)
		return -EINVAL;

	for (i = 0; i < ARRAY_SIZE(yes); i++) {
		if (!strcasecmp(value, yes[i])) {
			*out = true;
			return 0;
		}
	}
	for (i = 0; i < ARRAY_SIZE(no); i++) {
		if (!strcasecmp(value, no[i])) {
			*out = false;
			return 0;
		}
	}

	return -EINVAL;
}

bool shr_has_leading_zero(const char *s)
{
	if (!s)
		return false;

	return s[0] == '0' && isdigit((unsigned char)s[1]);
}

int shr_parse_u64(const char *s, uint64_t max, uint64_t *out)
{
	unsigned long long v;
	char *end;

	/* strtoull() skips whitespace and takes a sign, a digit must lead */
	if (!s || !isdigit((unsigned char)*s) || shr_has_leading_zero(s))
		return -EINVAL;

	errno = 0;
	v = strtoull(s, &end, 0);
	if (end == s || *end)
		return -EINVAL;
	if (errno == ERANGE || v > max)
		return -ERANGE;

	*out = v;
	return 0;
}

int shr_parse_s64(const char *s, int64_t min, int64_t max, int64_t *out)
{
	const char *digits;
	long long v;
	char *end;

	if (!s)
		return -EINVAL;
	digits = *s == '-' ? s + 1 : s;
	if (!isdigit((unsigned char)*digits) || shr_has_leading_zero(digits))
		return -EINVAL;

	errno = 0;
	v = strtoll(s, &end, 0);
	if (end == s || *end)
		return -EINVAL;
	if (errno == ERANGE || v < min || v > max)
		return -ERANGE;

	*out = v;
	return 0;
}

int shr_parse_int(const char *s, int *out)
{
	int64_t v;
	int ret;

	ret = shr_parse_s64(s, INT_MIN, INT_MAX, &v);
	if (ret)
		return ret;

	*out = v;
	return 0;
}

int shr_parse_double(const char *s, double *out)
{
	char *old, *end;
	double v;
	int err;

	/* a digit, a sign or the point must lead, no whitespace */
	if (!s || !(isdigit((unsigned char)*s) || *s == '-' || *s == '+' ||
		    *s == '.'))
		return -EINVAL;

	/* strtod() takes the decimal point of LC_NUMERIC */
	old = setlocale(LC_NUMERIC, NULL);
	old = shr_xstrdup(old);
	setlocale(LC_NUMERIC, "C");

	errno = 0;
	v = strtod(s, &end);
	err = errno;

	if (old) {
		setlocale(LC_NUMERIC, old);
		free(old);
	}

	/* NaN, +inf or -inf, without isfinite() from libm */
	if (end == s || *end || v != v || v > DBL_MAX || v < -DBL_MAX)
		return -EINVAL;
	if (err == ERANGE)
		return -ERANGE;

	*out = v;
	return 0;
}

/*
 * Split @string at the commas, trim each entry and parse it with
 * shr_parse_u64(), up to @max. Empty entries are skipped, like strtok()
 * did before, but blank ones are no number.
 */
#define DEFINE_SHR_PARSE_CSV_FUNC(name, ret_t, max)			\
int shr_parse_csv_ ## name(char *string, ret_t *val,			\
			   unsigned int max_length)			\
{									\
	char *rest = string, *tok;					\
	unsigned int n = 0;						\
	uint64_t v;							\
	int err;							\
									\
	if (!string || !*string)					\
		return 0;						\
									\
	while ((tok = shr_strsep(&rest, ",")) != NULL) {		\
		if (!*tok)						\
			continue;					\
		if (n >= max_length)					\
			return -1;					\
									\
		tok = shr_trim(tok);					\
									\
		err = shr_parse_u64(tok, max, &v);			\
		if (err == -ERANGE) {					\
			__cleanup_free char *e = shr_escape(tok);	\
									\
			fprintf(stderr, "%s out of range\n",		\
				e ? e : "");				\
		}							\
		if (err)						\
			return -1;					\
		val[n++] = v;						\
	}								\
									\
	return n;							\
}

DEFINE_SHR_PARSE_CSV_FUNC(int, int, INT_MAX)
DEFINE_SHR_PARSE_CSV_FUNC(ushort, unsigned short, USHRT_MAX)
DEFINE_SHR_PARSE_CSV_FUNC(uint, unsigned int, UINT_MAX)
DEFINE_SHR_PARSE_CSV_FUNC(ulonglong, unsigned long long, ULLONG_MAX)
DEFINE_SHR_PARSE_CSV_FUNC(uchar, unsigned char, UCHAR_MAX)

#ifdef NVME_HAVE_INT128
int shr_parse_csv_uint128(char *string, uint128_t *val, unsigned int max_length)
{
	unsigned int digit;
	int ret = 0;
	uint128_t v;
	char *temp;
	char *src;
	int base;

	char *rest = string;

	if (!string || !*string)
		return 0;

	while ((temp = shr_strsep(&rest, ",")) != NULL) {
		if (!*temp)
			continue;
		if (ret >= max_length)
			return -EINVAL;

		temp = shr_trim(temp);

		errno = 0;
		v = 0;
		base = 10;
		src = temp;

		if (src[0] == '0' && (src[1] == 'x' || src[1] == 'X')) {
			base = 16;
			src += 2;
		} else if (shr_has_leading_zero(src)) {
			return -EINVAL;
		}

		if (*src == '\0')
			return -EINVAL;

		while (*src) {
			if (*src >= '0' && *src <= '9')
				digit = *src - '0';
			else if (base == 16 && *src >= 'a' && *src <= 'f')
				digit = *src - 'a' + 10;
			else if (base == 16 && *src >= 'A' && *src <= 'F')
				digit = *src - 'A' + 10;
			else
				return -1;

			if (v > (UINT128_MAX - digit) / base)
				return -ERANGE;

			v = v * base + digit;
			src++;
		}

		val[ret] = v;
		ret++;
	}

	return ret;
}
#endif /* NVME_HAVE_INT128 */
