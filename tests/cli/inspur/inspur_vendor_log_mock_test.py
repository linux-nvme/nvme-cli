#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Inspur nvme-vendor-log command.

Tests retrieval and decoding of the Inspur vendor SMART log page (LID 0xC0):
- Healthy vs warning device_state formatting
- Non-zero temperature (Kelvin -> Celsius), power, voltage, current, and
  commit_id decoding
- Failure reporting when log retrieval returns an NVMe error status

Usage: python3 inspur_vendor_log_mock_test.py <nvme-binary> <mock-lib>
"""

import struct

from tests.cli.nvme_mock import SC_INVALID_FIELD, MockTestCase, main

_LID_INSPUR_VENDOR = 0xC0
_LOG_SIZE = 4096


def make_inspur_vendor_log(
    max_power=18500,
    disk_max_temper_k=320,
    ctrl_max_temper_k=335,
    device_state=0,
    power_info=12400,
    voltage_info=12050,
    current_info=1030,
    current_temps_k=(308, 310, 312, 315),
    nand_max_temper_k=325,
    mcu_data_id=0x1234ABCD,
    commit_id=b'inspur-fw-12345',
):
    """Build a 4096-byte Inspur r1_cli_vendor_log_t buffer (packed LE)."""
    buf = bytearray(_LOG_SIZE)
    struct.pack_into('<I', buf, 0, max_power)
    struct.pack_into('<I', buf, 4, disk_max_temper_k)
    struct.pack_into('<I', buf, 12, ctrl_max_temper_k)
    struct.pack_into('<I', buf, 28, device_state)
    struct.pack_into('<III', buf, 368, power_info, voltage_info, current_info)
    struct.pack_into('<4I', buf, 380, *current_temps_k)
    struct.pack_into('<I', buf, 396, nand_max_temper_k)
    struct.pack_into('<I', buf, 404, mcu_data_id)
    cid = commit_id[:15]
    buf[408:408 + len(cid)] = cid
    return bytes(buf)


class TestInspurVendorLog(MockTestCase):
    """Run inspur nvme-vendor-log against a simulated controller."""

    def test_healthy_vendor_log_decodes_fields(self):
        self.server.logs[_LID_INSPUR_VENDOR] = make_inspur_vendor_log()
        res = self.assertOk(self.nvme('inspur', 'nvme-vendor-log', self.ctrl))
        out = res.stdout
        self.assertIn('device_state              : [healthy]', out)
        self.assertIn('commit id          : inspur-fw-12345', out)
        self.assertIn('mcu data id(mcu)          : 0x1234abcd', out)
        self.assertIn('power_info(mcu)           : 12400 mW', out)
        self.assertIn('voltage_info(mcu)         : 12050 mV', out)
        self.assertIn('current_info(mcu)         : 1030 mA', out)
        self.assertIn('history max_power(mcu)         : 18500 mW', out)
        self.assertIn('disk_max_temper(mcu)           : 47 C', out)
        self.assertIn('ctrl_max_temper(mcu)           : 62 C', out)
        self.assertIn('nand_max_temper(mcu)           : 52 C', out)
        self.assertIn('temperature[0](mcu)           : 35 C', out)
        self.assertIn('temperature[3](mcu)           : 42 C', out)

    def test_warning_device_state(self):
        self.server.logs[_LID_INSPUR_VENDOR] = make_inspur_vendor_log(
            device_state=1
        )
        res = self.assertOk(self.nvme('inspur', 'nvme-vendor-log', self.ctrl))
        self.assertIn('device_state              : [warning]', res.stdout)

    def test_log_error_is_reported(self):
        self.server.logs[_LID_INSPUR_VENDOR] = SC_INVALID_FIELD
        res = self.nvme('inspur', 'nvme-vendor-log', self.ctrl)
        self.assertNotEqual(res.returncode, 0)


if __name__ == '__main__':
    main()
