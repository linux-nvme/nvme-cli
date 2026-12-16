#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the YMTC smart-log-add command.

Tests retrieval and decoding of YMTC vendor SMART log page (LID 0xCA)
for supported PCI IDs (e.g. 0x1E49:0x1058 PE310), unsupported model
fallback, raw binary output (-b), and log retrieval failure.

Usage: python3 ymtc_smart_log_mock_test.py <nvme-binary> <mock-lib>
"""

import struct

from tests.cli.nvme_mock import (CNS_CTRL, SC_INVALID_FIELD, MockTestCase,
                                 id_ctrl, main)

_YMTC_VID = 0x1E49
_YMTC_PE310_DID = 0x1058
_LID_YMTC_SMART = 0xCA
_SMART_INFO_SIZE = 4096
_ITEM_SIZE = 12


def _make_item(item_id, norm, raw_u48):
    buf = bytearray(_ITEM_SIZE)
    buf[0] = item_id & 0xFF
    buf[3] = norm & 0xFF
    buf[5:11] = struct.pack('<Q', raw_u48 & 0xFFFFFFFFFFFF)[:6]
    return bytes(buf)


def make_ymtc_smart_log(items):
    buf = bytearray(_SMART_INFO_SIZE)
    for idx, item in enumerate(items):
        off = idx * _ITEM_SIZE
        buf[off:off + _ITEM_SIZE] = item
    return bytes(buf)


class TestYmtcSmartLog(MockTestCase):
    """Run ymtc smart-log-add against a simulated controller."""

    def test_pe310_smart_log_decodes_items(self):
        self.write_sysfs_pci_ctrl(vid=_YMTC_VID, did=_YMTC_PE310_DID)
        self.server.identify[CNS_CTRL] = id_ctrl()
        self.server.logs[_LID_YMTC_SMART] = make_ymtc_smart_log([
            _make_item(0xE2, 98, 2048),   # timed_workload_media_wear
            _make_item(0xE3, 95, 512),    # timed_workload_host_read
            _make_item(0xF2, 100, 7),     # read_fail
        ])
        res = self.assertOk(self.nvme('ymtc', 'smart-log-add', self.ctrl))
        out = res.stdout
        self.assertIn('Additional Smart Log for NVME device:', out)
        self.assertIn('timed_workload_media_wear       :  98%       2048', out)
        self.assertIn('timed_workload_host_read        :  95%       512', out)
        self.assertIn('read_fail                       : 100%       7', out)

    def test_unknown_model_prints_not_supported(self):
        self.write_sysfs_pci_ctrl(vid=0x1B36, did=0x0010)
        self.server.logs[_LID_YMTC_SMART] = make_ymtc_smart_log([])
        res = self.assertOk(self.nvme('ymtc', 'smart-log-add', self.ctrl))
        self.assertIn('Not support for parsing current product log!',
                      res.stdout)

    def test_raw_binary_output(self):
        self.write_sysfs_pci_ctrl(vid=_YMTC_VID, did=_YMTC_PE310_DID)
        payload = make_ymtc_smart_log([_make_item(0xF2, 99, 42)])
        self.server.logs[_LID_YMTC_SMART] = payload
        res = self.assertOk(
            self.nvme('ymtc', 'smart-log-add', '-b', self.ctrl, encoding=None)
        )
        self.assertEqual(res.stdout, payload)

    def test_log_error_is_reported(self):
        self.write_sysfs_pci_ctrl(vid=_YMTC_VID, did=_YMTC_PE310_DID)
        self.server.logs[_LID_YMTC_SMART] = SC_INVALID_FIELD
        res = self.nvme('ymtc', 'smart-log-add', self.ctrl)
        self.assertNotEqual(res.returncode, 0)


if __name__ == '__main__':
    main()
