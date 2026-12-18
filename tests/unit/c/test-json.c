// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * This file is part of nvme-cli.
 *
 * Authors: Daniel Wagner <wagi@monom.org>
 */

/*
 * Unit tests for the json-c helpers of nvme-json.h. The JSON output is an
 * interface: the tests check the exact text.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvme-json.h"

static bool report(const char *what, bool pass)
{
	printf(" - %s [%s]\n", what, pass ? "PASS" : "FAIL");
	return pass;
}

/* Compare the JSON text of @obj and release it */
static bool check(const char *what, struct json_object *obj, const char *want)
{
	const char *got;
	bool pass;

	got = json_object_to_json_string_ext(obj, JSON_C_TO_STRING_PLAIN);
	pass = !strcmp(got, want);
	if (!pass)
		printf("   got %s, want %s\n", got, want);
	json_free_object(obj);

	return report(what, pass);
}

static bool test_numbers(void)
{
	shr_uint128_t big = le128_to_cpu((uint8_t[16]) { [8] = 1 });
	bool pass = true;

	printf("numbers\n");
	pass &= check("double", util_json_object_new_double(1.5),
		      "\"1.500000\"");
	pass &= check("uint64 maximum",
		      util_json_object_new_uint64(UINT64_MAX),
		      "\"18446744073709551615\"");
	/* a number, not a string */
	pass &= check("uint128 above 64 bits",
		      util_json_object_new_uint128(big),
		      "18446744073709551616");

	return pass;
}

static bool check_get(const char *what, struct json_object *obj, uint64_t want)
{
	uint64_t got = util_json_object_get_uint64(obj);

	json_free_object(obj);

	return report(what, got == want);
}

static bool test_get_uint64(void)
{
	bool pass = true;

	printf("get uint64\n");
	pass &= check_get("maximum", util_json_object_new_uint64(UINT64_MAX),
			  UINT64_MAX);
	pass &= check_get("zero", util_json_object_new_uint64(0), 0);
	pass &= check_get("no number", json_object_new_string("abc"), 0);
	pass &= check_get("no string", json_object_new_boolean(true), 0);

	return pass;
}

static bool test_add_hex(void)
{
	struct json_object *o;
	bool pass = true;

	printf("add hexadecimal values\n");
	o = json_create_object();
	json_object_add_uint_02x(o, "a", 5);
	json_object_add_uint_02x(o, "b", 0x123);
	pass &= check("uint_02x", o, "{\"a\":\"0x05\",\"b\":\"0x123\"}");

	o = json_create_object();
	json_object_add_uint_0x(o, "a", 0);
	json_object_add_uint_0x(o, "b", UINT32_MAX);
	pass &= check("uint_0x", o, "{\"a\":\"0x0\",\"b\":\"0xffffffff\"}");

	o = json_create_object();
	json_object_add_uint_0nx(o, "a", 0xab, 8);
	pass &= check("uint_0nx", o, "{\"a\":\"0x000000ab\"}");

	/* zero has no prefix */
	o = json_create_object();
	json_object_add_nprix64(o, "a", 0);
	json_object_add_nprix64(o, "b", UINT64_MAX);
	pass &= check("nprix64", o,
		      "{\"a\":\"0\",\"b\":\"0xffffffffffffffff\"}");

	o = json_create_object();
	json_object_add_0nprix64(o, "a", 0xab, 16);
	pass &= check("0nprix64", o, "{\"a\":\"0x00000000000000ab\"}");

	return pass;
}

static bool test_add_byte_array(void)
{
	unsigned char buf[] = { 0x01, 0x02, 0xff };
	struct json_object *o;
	bool pass = true;

	printf("add a byte array\n");
	o = json_create_object();
	json_object_add_byte_array(o, "a", buf, sizeof(buf));
	pass &= check("last byte first", o, "{\"a\":\"0xff0201\"}");

	o = json_create_object();
	json_object_add_byte_array(o, "a", NULL, sizeof(buf));
	json_object_add_byte_array(o, "b", buf, 0);
	pass &= check("no data", o,
		      "{\"a\":\"No information provided\",\"b\":\"No information provided\"}");

	return pass;
}

static bool test_add_values(void)
{
	struct json_object *o, *a;
	bool pass = true;

	printf("add values\n");
	o = json_create_object();
	json_object_add_string(o, "a", "%s-%d", "x", 7);
	json_object_add_value_string(o, "b", "y");
	json_object_add_value_string(o, "c", NULL);
	pass &= check("strings", o, "{\"a\":\"x-7\",\"b\":\"y\",\"c\":null}");

	o = json_create_object();
	json_object_add_value_int(o, "a", -1);
	json_object_add_value_bool(o, "b", true);
	pass &= check("int and bool", o, "{\"a\":-1,\"b\":true}");

	o = json_create_object();
	a = json_create_array();
	json_array_add_value_string(a, "x");
	json_array_add_value_string(a, NULL);
	json_object_add_value_array(o, "a", a);
	pass &= check("array", o, "{\"a\":[\"x\",null]}");

	return pass;
}

static bool test_iterate_values(void)
{
	struct json_object *o, *inner, *val, *v;
	int n = 0, sum = 0;
	bool pass = true;

	printf("for each value\n");
	o = json_create_object();
	json_object_for_each_value(o, val)
		n++;
	pass &= report("empty object", n == 0);

	json_object_add_value_int(o, "a", 1);
	json_object_add_value_int(o, "b", 2);
	json_object_add_value_int(o, "c", 4);
	json_object_for_each_value(o, val) {
		/* the values come in the order they were added */
		pass &= json_object_get_int(val) == 1 << n;
		n++;
	}
	pass &= report("all values, in order", pass && n == 3);

	json_object_for_each_value(o, val) {
		if (json_object_get_int(val) == 1)
			continue;
		sum += json_object_get_int(val);
		break;
	}
	pass &= report("continue and break", sum == 2);

	/* a null value does not end the loop */
	json_object_add_value_string(o, "d", NULL);
	json_object_add_value_int(o, "e", 8);
	n = 0;
	json_object_for_each_value(o, val)
		n++;
	pass &= report("null value",
		       n == 5 && json_object_get_int(val) == 8);
	json_free_object(o);

	o = json_create_object();
	for (n = 0; n < 2; n++) {
		inner = json_create_object();
		json_object_add_value_int(inner, "x", 1);
		json_object_add_value_int(inner, "y", 2);
		json_object_add_value_object(o, n ? "b" : "a", inner);
	}
	sum = 0;
	json_object_for_each_value(o, val)
		json_object_for_each_value(val, v)
			sum += json_object_get_int(v);
	pass &= report("nested loops", sum == 6);
	json_free_object(o);

	return pass;
}

int main(void)
{
	bool pass = true;

	pass &= test_numbers();
	pass &= test_get_uint64();
	pass &= test_add_hex();
	pass &= test_add_byte_array();
	pass &= test_add_values();
	pass &= test_iterate_values();

	return pass ? EXIT_SUCCESS : EXIT_FAILURE;
}
