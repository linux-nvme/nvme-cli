#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Shannon plugin.

Covers smart-log-add (vendor log page 0xCA), get-additional-feature,
set-additioal-feature and id-ctrl.

Usage: python3 shannon_mock_test.py <nvme-binary> <mock-lib>
"""

import os
import struct

from tests.cli.nvme_mock import (CNS_CTRL, OPC_GET_FEATURES,
                                 OPC_SET_FEATURES, Reply, SC_INVALID_FIELD,
                                 MockTestCase, id_ctrl, main)

_LID_SHANNON_SMART = 0xCA
_FID_POWER_MGMT = 0x02

# The items of struct nvme_shannon_smart_log, in log order
_ITEMS = [
    'program_fail', 'erase_fail', 'wear_leveling', 'e2e_err', 'crc_err',
    'media_wear', 'host_reads', 'timer', 'thermal_throttle',
    'retry_overflow', 'pll_lock_loss', 'nand_write', 'host_write',
    'sram_error',
]


def item(norm, val):
    """A log item: 3 reserved bytes, norm, reserved, 6 value bytes,
    reserved."""
    return bytes(3) + bytes([norm, 0]) + val.ljust(6, b'\0') + bytes(1)


def int48(n):
    return struct.pack('<Q', n)[:6]


def smart_log():
    """A log page 0xCA in which each item has its own norm and value."""
    items = {
        'program_fail': item(91, int48(11)),
        'erase_fail': item(92, int48(12)),
        'wear_leveling': item(93, struct.pack('<HHH', 21, 23, 22)),
        'e2e_err': item(94, int48(14)),
        'crc_err': item(95, int48(15)),
        'media_wear': item(96, int48(2048)),
        'host_reads': item(97, int48(17)),
        'timer': item(98, int48(18)),
        'thermal_throttle': item(99, bytes([5]) + struct.pack('<I', 19)),
        'retry_overflow': item(81, int48(20)),
        'pll_lock_loss': item(82, int48(21)),
        'nand_write': item(83, int48(0x123456789A)),
        'host_write': item(84, int48(0x23456789AB)),
        'sram_error': item(85, int48(24)),
    }
    return b''.join(items[k] for k in _ITEMS) + bytes(1)


def field(out, name):
    """The text after the colon of the line of the field @name."""
    for line in out.splitlines():
        key, sep, val = line.partition(':')
        if sep and key.strip() == name:
            return val.strip()
    raise AssertionError(f'no {name} line in:\n{out}')


class TestShannonSmartLog(MockTestCase):
    """smart-log-add against a simulated log page 0xCA."""

    def smart_log_add(self, *args, **kwargs):
        return self.nvme('shannon', 'smart-log-add', self.ctrl, *args,
                         **kwargs)

    def test_fields(self):
        self.server.logs[_LID_SHANNON_SMART] = smart_log()
        out = self.assertOk(self.smart_log_add()).stdout

        expected = {
            'program_fail_count': '91%       11',
            'erase_fail_count': '92%       12',
            'wear_leveling': '93%       min: 21, max: 23, avg: 22',
            'end_to_end_error_detection_count': '94%       14',
            'crc_error_count': '95%       15',
            'timed_workload_media_wear': '96%       2.000%',
            'timed_workload_host_reads': '97%       17%',
            'timed_workload_timer': '98%       18 min',
            'thermal_throttle_status':
                '99%       CurTTSta: 5%, TTCnt: 19',
            'retry_buffer_overflow_count': '81%       20',
            'pll_lock_loss_count': '82%       21',
            'nand_bytes_written': f'83%       sectors: {0x123456789A}',
            'host_bytes_written': f'84%       sectors: {0x23456789AB}',
        }
        for name, value in expected.items():
            with self.subTest(name):
                self.assertEqual(field(out, name), value)

    def test_sram_error_count(self):
        """sram_error_count shows the norm of the SRAM error item."""
        self.server.logs[_LID_SHANNON_SMART] = smart_log()
        out = self.assertOk(self.smart_log_add()).stdout
        self.assertEqual(field(out, 'sram_error_count'), '85%       24')

    def test_namespace(self):
        self.server.logs[_LID_SHANNON_SMART] = smart_log()
        self.assertOk(self.smart_log_add('--namespace-id=1'))
        self.assertEqual(
            [c.nsid for c in self.server.log_reads(_LID_SHANNON_SMART)],
            [1])

    def test_raw_binary(self):
        log = smart_log()
        self.server.logs[_LID_SHANNON_SMART] = log
        res = self.assertOk(self.smart_log_add('--raw-binary',
                                               encoding=None))
        self.assertEqual(res.stdout, log)

    def test_error(self):
        self.server.logs[_LID_SHANNON_SMART] = SC_INVALID_FIELD
        res = self.smart_log_add()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


class TestShannonGetFeature(MockTestCase):
    """get-additional-feature against simulated Get Features answers."""

    def get_feature(self, *args, **kwargs):
        return self.nvme('shannon', 'get-additional-feature', self.ctrl,
                         f'--feature-id={_FID_POWER_MGMT}', *args, **kwargs)

    def test_result(self):
        """The value the controller returns is shown."""
        self.server.features[_FID_POWER_MGMT] = Reply(result=0x1d)
        out = self.assertOk(self.get_feature()).stdout
        self.assertIn('get-feature:0x02', out)
        self.assertIn('value:0x0000001d', out)

    def test_data(self):
        """The data the controller returns is shown."""
        data = bytes(range(0x40, 0x50))
        self.server.features[_FID_POWER_MGMT] = Reply(result=0x3, data=data)
        out = self.assertOk(self.get_feature(f'--data-len={len(data)}')).stdout
        self.assertIn('value:0x00000003', out)
        self.assertIn('40 41 42 43 44 45 46 47', out)

    def test_raw_binary(self):
        """--raw-binary writes the data the controller returns."""
        data = bytes(range(0x40, 0x50))
        self.server.features[_FID_POWER_MGMT] = Reply(result=0x3, data=data)
        res = self.assertOk(self.get_feature(f'--data-len={len(data)}',
                                             '--raw-binary', encoding=None))
        self.assertEqual(res.stdout, data)

    def test_select(self):
        self.server.features[_FID_POWER_MGMT] = Reply(result=0x1)
        self.assertOk(self.get_feature('--sel=1'))
        cmds = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual([c.cdw10 for c in cmds], [_FID_POWER_MGMT | 1 << 8])

    def test_error(self):
        self.server.features[_FID_POWER_MGMT] = SC_INVALID_FIELD
        res = self.get_feature()
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


class TestShannonSetFeature(MockTestCase):
    """set-additioal-feature: what it sends."""

    def test_value(self):
        self.assertOk(self.nvme('shannon', 'set-additioal-feature', self.ctrl,
                                f'--feature-id={_FID_POWER_MGMT}',
                                '--value=3', '--save'))
        cmds = self.server.admin_cmds(OPC_SET_FEATURES)
        self.assertEqual([(c.cdw10, c.cdw11) for c in cmds],
                         [(_FID_POWER_MGMT | 1 << 31, 3)])

    def test_data(self):
        data = bytes(range(0x60, 0x70))
        path = os.path.join(self.tmp, 'feature.bin')
        with open(path, 'wb') as f:
            f.write(data)
        self.server.features[_FID_POWER_MGMT] = bytes(len(data))
        res = self.assertOk(self.nvme('shannon', 'set-additioal-feature',
                                      self.ctrl,
                                      f'--feature-id={_FID_POWER_MGMT}',
                                      '--value=1',
                                      f'--data-len={len(data)}',
                                      f'--data={path}'))
        cmds = self.server.admin_cmds(OPC_SET_FEATURES)
        self.assertEqual([(c.cdw10, c.cdw11, bytes(c.data)) for c in cmds],
                         [(_FID_POWER_MGMT, 1, data)])
        self.assertIn('60 61 62 63', res.stdout)

    def test_error(self):
        self.server.features[_FID_POWER_MGMT] = SC_INVALID_FIELD
        res = self.nvme('shannon', 'set-additioal-feature', self.ctrl,
                        f'--feature-id={_FID_POWER_MGMT}', '--value=1')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


class TestShannonIdCtrl(MockTestCase):
    """id-ctrl shows the Identify Controller data."""

    def test_fields(self):
        self.server.identify[CNS_CTRL] = id_ctrl(
            vid=0x1cb0, ssvid=0x1cb1, sn='SN0123456789', mn='Shannon Model',
            fr='FW1.2.3', cntlid=0x21)
        out = self.assertOk(self.nvme('shannon', 'id-ctrl', self.ctrl)).stdout
        self.assertEqual(field(out, 'vid'), '0x1cb0')
        self.assertEqual(field(out, 'ssvid'), '0x1cb1')
        self.assertEqual(field(out, 'sn'), 'SN0123456789')
        self.assertEqual(field(out, 'mn'), 'Shannon Model')
        self.assertEqual(field(out, 'fr'), 'FW1.2.3')
        self.assertEqual(field(out, 'cntlid'), '0x21')


if __name__ == '__main__':
    main()
