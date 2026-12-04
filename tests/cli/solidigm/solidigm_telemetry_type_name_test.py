#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise skhT segment type_name parsing without a device."""

import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

NVME = sys.argv.pop(1)

# Helper function to define a field in the telemetry log configuration.
def field(name, offset, size, array=1, members=None):
    result = {
        "name": name, "offsetBit": offset, "sizeBit": size,
        "arraySize": [array], "type": "uint",
    }
    if members is not None:
        result["memberList"] = members
    return result

# Helper function to define the segment header layout in the telemetry
# log configuration.
def config():
    descriptor = field("Descriptors", 32, 320, members=[
        field("nOffset", 0, 32),
        field("nSize", 32, 32),
        field("nDescription", 64, 8, 16),
        field("nTypeName", 192, 8, 16),
    ])
    descriptor["arraySizeIndicator"] = "nNumSegment"
    header = field("SegmentHeader", 0, 352, members=[
        field("nNumSegment", 0, 32), descriptor,
    ])
    return {
        "SegmentHeader": {"47837": {"49374": header}},
        "TypeX": {"*": {"*": field("Value", 0, 16, members=[
            field("first", 0, 8), field("second", 8, 8),
        ])}},
    }


class TypeNameTest(unittest.TestCase):
    # Populates Telemetry skhT style binary buffer with the segment header and
    # payload. Then invokes the NVMe CLI to parse the telemetry log with the given configuration.
    def parse(self, description="UNKNOWN", type_name="TypeX", offset=1536,
              size=2, payload=b"\x12\x34", configuration=None):
        data = bytearray(4096)
        struct.pack_into("<HHH", data, 8, 1, 2, 7)
        data[1024:1028] = b"skhT"
        struct.pack_into("<III16s16s", data, 1536, 1, offset, size,
                         description.encode(), type_name.encode())
        if offset <= len(data) - 512 - len(payload):
            data[512 + offset:512 + offset + len(payload)] = payload
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            (path / "log.bin").write_bytes(data)
            (path / "config.json").write_text(json.dumps(
                config() if configuration is None else configuration))
            result = subprocess.run(
                [NVME, "solidigm", "parse-telemetry-log", "-s", str(path / "log.bin"),
                 "-j", str(path / "config.json")],
                capture_output=True, text=True, check=True,
            )
        return json.loads(result.stdout), result.stderr

    def test_configured_type_and_exact_boundary(self):
        # A valid segment ends at 512 + 3582 + 2 = 4096; its default
        # description becomes the top-level "UNKNOWN" key.
        result, _ = self.parse(offset=3582)
        self.assertEqual(result["UNKNOWN"], {"Value": {"first": 0x12, "second": 0x34}})
        descriptor = result["SegmentHeader"]["Descriptors"][0]
        self.assertEqual(descriptor["nTypeName"], "TypeX")

    def test_unknown_type_is_not_parsed(self):
        result, _ = self.parse(type_name="NoSuchType")
        self.assertNotIn("UNKNOWN", result)

    def test_signed_bitfield_and_full_width_values(self):
        configuration = config()
        signed = field("signed", 8, 8)
        signed["type"] = "int8_t"
        configuration["TypeX"]["*"]["*"] = field("Value", 0, 64, members=[
            field("bits", 4, 12), signed, field("whole", 0, 64),
        ])
        payload = bytes.fromhex("fe8078563412abcd")
        result, errors = self.parse(offset=3576, size=8, payload=payload,
                                    configuration=configuration)
        self.assertEqual(result["UNKNOWN"]["Value"], {
            "bits": 0x80f, "signed": -128, "whole": int.from_bytes(payload, "little"),
        })
        self.assertNotIn("Value offset greater than binary size", errors)

    def test_dedicated_parser_takes_priority(self):
        result, _ = self.parse(description="UART_LOG_INFO", size=6, payload=b"hello\0")
        self.assertEqual(result["UART_LOG_INFO"], "hello")

    def test_outside_segment_is_not_read(self):
        result, errors = self.parse(size=1)
        self.assertEqual(result["UNKNOWN"], {"Value": {"first": 0x12}})
        self.assertIn("Value offset greater than binary size", errors)

    def test_invalid_segment_extent(self):
        # 512 + 3580 + 8 = 4100 exceeds the log; the large offset also
        # tests overflow. Neither segment should produce an "UNKNOWN" key.
        for offset, size in ((3580, 8), (0xffffffff, 2)):
            with self.subTest(offset=offset):
                result, errors = self.parse(offset=offset, size=size, payload=b"")
                self.assertNotIn("UNKNOWN", result)
                self.assertNotIn("exceeds telemetry log size", errors)


if __name__ == "__main__":
    unittest.main()
