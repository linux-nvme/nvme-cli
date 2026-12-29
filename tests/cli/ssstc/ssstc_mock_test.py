#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the SSSTC plugin.

Covers smart-log-add (vendor log page 0xCA).

Usage: python3 ssstc_mock_test.py <nvme-binary> <mock-lib>
"""

import json
import struct
import unittest

from tests.cli.nvme_mock import (HAVE_JSON, NSID_ALL, SC_INVALID_FIELD,
                                 MockTestCase, main)

_LID_SSSTC_SMART = 0xCA


def int48(n):
    return struct.pack('<Q', n)[:6]


def u16x3(a, b, c):
    return struct.pack('<HHH', a, b, c)


# The raw values of the items of struct nvme_additional_smart_log, in log
# order
_RAW = [
    int48(11),                  # program_fail_cnt
    int48(12),                  # erase_fail_cnt
    u16x3(21, 23, 22),          # wear_leveling_cnt
    u16x3(31, 32, 33),          # e2e_err_cnt
    int48(15),                  # crc_err_cnt
    int48(0x123456789A),        # nand_bytes_written
    int48(0x23456789AB),        # host_bytes_written
    int48(18),                  # reallocated_sector_count
    int48(19),                  # uncorrectable_sector_count
    int48(20),                  # NAND_ECC_Detection_Count
    int48(21),                  # NAND_ECC_Correction_Count
    int48(22),                  # Bad_Block_Failure_Rate
    int48(23),                  # GC_Count
    u16x3(0, 41, 42),           # DRAM_UECC_Detection_Count
    u16x3(51, 52, 53),          # SRAM_UECC_Detection_Count
    int48(26),                  # Raid_Recovery_Fail_Count
    u16x3(61, 62, 63),          # Inflight_Command
    u16x3(71, 72, 73),          # Internal_End_to_End_Dect_Count
    int48(29),                  # PCIe_Correctable_Error_Count
    int48(30),                  # die_fail_count
    int48(31),                  # wear_leveling_exec_count
    int48(32),                  # read_disturb_count
    int48(33),                  # data_retention_count
]


def smart_log():
    """A log page 0xCA in which item i has key i + 1 and norm 70 + i.
    Each item is the key, the norm, 6 raw bytes and 2 reserved bytes."""
    return b''.join(bytes([i + 1, 70 + i]) + raw + bytes(2)
                    for i, raw in enumerate(_RAW))


def field(out, name):
    """The text after the first colon of the line of the field @name."""
    for line in out.splitlines():
        key, sep, val = line.partition(':')
        if sep and key.strip() == name:
            return val.strip()
    raise AssertionError(f'no {name} line in:\n{out}')


class TestSsstcSmartLog(MockTestCase):
    """smart-log-add against a simulated log page 0xCA."""

    def smart_log_add(self, *args, **kwargs):
        return self.nvme('ssstc', 'smart-log-add', self.ctrl, *args,
                         **kwargs)

    def test_fields(self):
        self.server.logs[_LID_SSSTC_SMART] = smart_log()
        out = self.assertOk(self.smart_log_add()).stdout

        expected = {
            'program_fail_count': '001   70%       11',
            'erase_fail_count': '002   71%       12',
            'wear_leveling': '003   72%       min: 21, max: 23, avg: 22',
            'end_to_end_error_dect_count':
                '004   73%       guard check error: 31, '
                'application tag check error: 32, '
                'reference tag check error: 33',
            'crc_error_count': '005   74%       15',
            'nand_bytes_written': f'006   75%       sectors: {0x123456789A}',
            'host_bytes_written': f'7   76%       sectors: {0x23456789AB}',
            'reallocated_sector_count': '008   77%       18',
            'uncorrectable_sector_count': '009   78%       19',
            'NAND_ECC_detection_count': '010   79%       20',
            'NAND_ECC_correction_count': '011   80%       21',
            'GC_count': '013   82%       23',
            'DRAM_UECC_detection_count':
                '014   83%       1-Bit Err: 41, 2-Bit Err: 42',
            'SRAM_UECC_Detection_Count':
                '015   84%       parity error detected: 51, '
                'ecc error detection: 52, axi data parity errors: 53',
            'raid_recovery_fail_count': '016   85%       26',
            'Inflight_Command':
                '017   86%       Read Cmd: 61, Write Cmd: 62, Admin Cmd: 63',
            'internal_end_to_end_dect_count':
                '018  100%       read hcrc: 71, write hcrc: 72, reserved: 73',
            'die_fail_count': '020   89%       30',
            'wear_leveling_exec_count': '021   90%       31',
            'read_disturb_count': '022   91%       32',
            'data_retention_count': '023   92%       33',
        }
        for name, value in expected.items():
            with self.subTest(name):
                self.assertEqual(field(out, name), value)

    @unittest.skipUnless(HAVE_JSON, 'built without json-c')
    def test_json(self):
        self.server.logs[_LID_SSSTC_SMART] = smart_log()
        out = self.assertOk(self.smart_log_add('--json')).stdout
        stats = json.loads(out)['Device stats']

        self.assertEqual(stats['program_fail_count'],
                         {'#id': 1, 'normalized': 70, 'raw': 11})
        self.assertEqual(stats['nand_bytes_written']['raw'], 0x123456789A)
        self.assertEqual(stats['wear_leveling']['raw'],
                         {'min': 21, 'max': 23, 'avg': 22})
        self.assertEqual(stats['DRAM_UECC_detection_count']['raw'],
                         {'1-Bit Err': 41, '2-Bit Err': 42})
        self.assertEqual(stats['Inflight_Command']['raw'],
                         {'Read Cmd': 61, 'Write Cmd': 62, 'Admin Cmd': 63})
        self.assertEqual(stats['data_retention_count'],
                         {'#id': 23, 'normalized': 92, 'raw': 33})

    def test_default_namespace(self):
        self.server.logs[_LID_SSSTC_SMART] = smart_log()
        self.assertOk(self.smart_log_add())
        self.assertEqual(
            [c.nsid for c in self.server.log_reads(_LID_SSSTC_SMART)],
            [NSID_ALL])

    def test_namespace(self):
        """--namespace-id is the namespace of the log page read."""
        self.server.logs[_LID_SSSTC_SMART] = smart_log()
        out = self.assertOk(self.smart_log_add('--namespace-id=1')).stdout
        self.assertIn('namespace-id:1', out)
        self.assertEqual(
            [c.nsid for c in self.server.log_reads(_LID_SSSTC_SMART)],
            [1])

    def test_raw_binary(self):
        log = smart_log()
        self.server.logs[_LID_SSSTC_SMART] = log
        res = self.assertOk(self.smart_log_add('--raw-binary',
                                               encoding=None))
        self.assertEqual(res.stdout, log)

    def test_error(self):
        self.server.logs[_LID_SSSTC_SMART] = SC_INVALID_FIELD
        res = self.smart_log_add()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


if __name__ == '__main__':
    main()
