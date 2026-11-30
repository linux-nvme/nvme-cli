#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the SanDisk (sndk) plugin.

Usage: python3 sandisk_mock_test.py <nvme-binary> <mock-lib>
"""
import json
import struct

from tests.cli.nvme_mock import HAVE_JSON, MockTestCase, main

_SNDK_VID = 0x15b7
_SN820CL_DID = 0x5037
_GUID_EXT_SMART_C0 = bytes.fromhex('65438878acd878a166421e0f92d76dc4')


class SN820CLTest(MockTestCase):
    """Test sndk vs-smart-add-log against a mocked SN820CL controller."""

    def setUp(self):
        super().setUp()
        self.write_sysfs_pci_ctrl(vid=_SNDK_VID, did=_SN820CL_DID)
        log = bytearray(512)
        struct.pack_into('<H', log, 512 - 18, 3)
        log[512 - 16:] = _GUID_EXT_SMART_C0
        self.server.logs[0xc0] = bytes(log)

    def test_vs_smart_add_log(self):
        result = self.assertOk(self.nvme('sndk', 'vs-smart-add-log',
                                         self.ctrl))
        self.assertNotIn('ERROR', result.stderr)
        self.assertIn('SMART Cloud Attributes', result.stdout)

    def test_vs_smart_add_log_json(self):
        if not HAVE_JSON:
            self.skipTest('nvme built without json-c')
        result = self.assertOk(self.nvme('sndk', 'vs-smart-add-log',
                                         self.ctrl, '--output-format=json'))
        self.assertNotIn('ERROR', result.stderr)
        doc = json.loads(result.stdout)
        self.assertIn('physical_media_units_bytes_tlc', doc)


if __name__ == '__main__':
    main()
