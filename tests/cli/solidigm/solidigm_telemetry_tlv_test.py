#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for Solidigm TLV telemetry objects.

Usage: python3 solidigm_telemetry_tlv_test.py <path-to-nvme-binary>
"""
import json
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


_NVME_BIN = sys.argv.pop(1) if len(sys.argv) > 1 else 'nvme'

_TEST_GUID = 0x1234
_TEST_GUID_NO_TELEM_PREFIX = 0x5678
_TEST_VERSION_MAJOR = 7
_TEST_VERSION_MINOR = 3


class SolidigmTelemetryTlvTest(unittest.TestCase):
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
    def field(name, field_type, offset, size, members=None):
        return {'name': name, 'type': field_type, 'offsetBit': offset,
                'sizeBit': size, 'enum': False, 'arraySize': [1],
                'memberList': members or []}

    def tlv_config(self, enum_major='7', enum_minor='3',
                   obj_major='7', obj_minor='3', name='telemSampleObject'):
        entry = self.field('TEL_GUID_SAMPLE_OBJECT', _TEST_GUID, None, 32)
        entry['enum'] = True
        enum_def = self.field('telGUID', '_test_guid_e', 0, 32, [entry])
        enum_def['enum'] = True
        definition = self.field(name, 'sample_object_t', 0, 288, [
            self.field('guid', 'uint32_t', 0, 32),
            self.field('version_major', 'uint16_t', 64, 16),
            self.field('value', 'uint32_t', 256, 32)])
        return {'telGUID': {enum_major: {enum_minor: enum_def}},
                name: {obj_major: {obj_minor: definition}}}

    def write_tlv_log(self, guids=(_TEST_GUID,)):
        data = bytearray(1024)
        data[0] = 7
        struct.pack_into('<HHH', data, 8, 1, 1, 1)
        data[512:514] = b'\x0a\x00'
        offset = 514
        for guid in guids:
            struct.pack_into('<IIHHQB11xI', data, offset,
                             guid, 4, _TEST_VERSION_MAJOR,
                             _TEST_VERSION_MINOR, 0x123456789, 3,
                             0x1234abcd)
            offset += 36
        self.source.write_bytes(data)

    def test_tlv_guid_mapping(self):
        self.write_tlv_log((_TEST_GUID, _TEST_GUID))
        for name in ('telemSampleObject', 'telemSAMPLEObject',
                     'telemSample_Object', 'sampleObject', 'SAMPLEObject',
                     'sample_Object'):
            with self.subTest(name=name):
                result = self.parse(json.dumps(self.tlv_config(name=name)))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stderr, '')
                objects = json.loads(result.stdout)['telemetryObjects']
                self.assertEqual(len(objects), 2)
                for index, obj in enumerate(objects):
                    self.assertEqual(obj['metadata']['objName'], name)
                    self.assertEqual(obj['metadata']['objectGuid'], _TEST_GUID)
                    self.assertEqual(obj['metadata']['fileOffset'],
                                     514 + index * 36)
                    self.assertEqual(obj['metadata']['size'], 4)
                    self.assertEqual(obj['objectData'][name], {
                        'guid': _TEST_GUID,
                        'version_major': _TEST_VERSION_MAJOR,
                        'value': 0x1234abcd})

    def test_tlv_guid_without_prefix(self):
        self.write_tlv_log((_TEST_GUID_NO_TELEM_PREFIX,))
        config = self.tlv_config(name='plainObject')
        entry = config['telGUID'][str(_TEST_VERSION_MAJOR)][
            str(_TEST_VERSION_MINOR)]['memberList'][0]
        entry['name'] = 'TEL_GUID_PLAIN_OBJECT'
        entry['type'] = _TEST_GUID_NO_TELEM_PREFIX
        result = self.parse(json.dumps(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        obj = json.loads(result.stdout)['telemetryObjects'][0]
        self.assertEqual(obj['metadata']['objName'], 'plainObject')
        self.assertEqual(obj['objectData']['plainObject'], {
            'guid': _TEST_GUID_NO_TELEM_PREFIX,
            'version_major': _TEST_VERSION_MAJOR,
            'value': 0x1234abcd})

    def test_tlv_version_selection(self):
        self.write_tlv_log()
        for major, minor in (('7', '3'), ('7', '*'), ('*', '3'), ('*', '*')):
            with self.subTest(major=major, minor=minor):
                config = self.tlv_config(major, minor, major, minor)
                result = self.parse(json.dumps(config))
                self.assertEqual(result.returncode, 0, result.stderr)
                obj = json.loads(result.stdout)['telemetryObjects'][0]
                self.assertIn('telemSampleObject', obj['objectData'])

    def test_tlv_unresolved_guid(self):
        self.write_tlv_log()
        for missing in ('telGUID', 'telemSampleObject', 'guid', 'version'):
            with self.subTest(missing=missing):
                config = self.tlv_config()
                if missing == 'guid':
                    config['telGUID']['7']['3']['memberList'][0]['type'] = 1
                elif missing == 'version':
                    config['telemSampleObject']['99'] = \
                        config['telemSampleObject'].pop('7')
                else:
                    del config[missing]
                result = self.parse(json.dumps(config))
                self.assertEqual(result.returncode, 0, result.stderr)
                obj = json.loads(result.stdout)['telemetryObjects'][0]
                self.assertEqual(obj['metadata']['objectGuid'], _TEST_GUID)
                self.assertEqual(obj['objectData'], {})

    def test_tlv_oversized_definition(self):
        self.write_tlv_log()
        config = self.tlv_config()
        config['telemSampleObject']['7']['3']['sizeBit'] = 296
        result = self.parse(json.dumps(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('def >', result.stderr)
        obj = json.loads(result.stdout)['telemetryObjects'][0]
        self.assertEqual(obj['objectData'], {})

    def test_tlv_member_cannot_read_next_object(self):
        self.write_tlv_log((_TEST_GUID, _TEST_GUID))
        config = self.tlv_config()
        definition = config['telemSampleObject']['7']['3']
        definition['memberList'].append(
            self.field('following_guid', 'uint32_t', 288, 32))
        result = self.parse(json.dumps(config))
        self.assertEqual(result.returncode, 0, result.stderr)
        objects = json.loads(result.stdout)['telemetryObjects']
        self.assertEqual(len(objects), 2)
        self.assertNotIn('following_guid',
                         objects[0]['objectData']['telemSampleObject'])

    def test_tlv_zero_guid_terminator(self):
        self.write_tlv_log(())
        result = self.parse(json.dumps(self.tlv_config()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['telemetryObjects'], [])


if __name__ == '__main__':
    unittest.main()
