#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for Solidigm telemetry configuration loading.

Usage: python3 solidigm_telemetry_test.py <path-to-nvme-binary>
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


_NVME_BIN = sys.argv.pop(1) if len(sys.argv) > 1 else 'nvme'


class SolidigmTelemetryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.source = Path(self.tmp.name) / 'telemetry.bin'
        self.source.write_bytes(bytes(4096))
        self.config = Path(self.tmp.name) / 'config.json'

    def parse(self, config):
        self.config.write_text(config, encoding='utf-8')
        return subprocess.run(
            [_NVME_BIN, 'solidigm', 'parse-telemetry-log',
             '-s', str(self.source), '-j', str(self.config), '-d', '1'],
            capture_output=True, text=True, timeout=10)

    @staticmethod
    def nested_config(depth, arrays=False):
        metadata = {}
        for _ in range(depth - 2):
            metadata = [metadata] if arrays else {'nested': metadata}
        return {'TELEMETRY_CONFIG_META': metadata}

    def test_supported_depths(self):
        for arrays in (False, True):
            for depth in (2, 32, 33, 34):
                with self.subTest(depth=depth, arrays=arrays):
                    config = self.nested_config(depth, arrays)
                    result = self.parse(json.dumps(config))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(
                        json.loads(result.stdout)['TELEMETRY_CONFIG_META'],
                        config['TELEMETRY_CONFIG_META'])

    def test_excessive_depth(self):
        for arrays in (False, True):
            with self.subTest(arrays=arrays):
                config = self.nested_config(35, arrays)
                result = self.parse(json.dumps(config))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('nesting too deep', result.stderr)
                self.assertEqual(result.stdout, '')

    def test_invalid_json(self):
        for config in ('{"broken": }', '{"incomplete":'):
            with self.subTest(config=config):
                result = self.parse(config)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Failed to parse JSON file', result.stderr)
                self.assertEqual(result.stdout, '')

    @staticmethod
    def field(name, field_type, offset, size, members=None):
        return {'name': name, 'type': field_type, 'offsetBit': offset,
                'sizeBit': size, 'enum': False, 'arraySize': [1],
                'memberList': members or []}

    def test_legacy_token_lookup(self):
        data = bytearray(1024)
        data[0] = 7
        struct.pack_into('<HHH', data, 8, 1, 1, 1)
        struct.pack_into('<BBHI8xII', data, 512, 1, 0, 1, 512, 24, 16)
        struct.pack_into('<HHIB3xI', data, 536, 1, 0, 42, 0, 123)
        self.source.write_bytes(data)
        definition = self.field('legacyObject', 'legacy_t', 0, 32, [
            self.field('value', 'uint32_t', 0, 32)])
        result = self.parse(json.dumps({'42': {'1': {'0': definition}}}))
        self.assertEqual(result.returncode, 0, result.stderr)
        obj = json.loads(result.stdout)['telemetryObjects'][0]
        self.assertEqual(obj['objectData'], {'legacyObject': {'value': 123}})


if __name__ == '__main__':
    unittest.main()
