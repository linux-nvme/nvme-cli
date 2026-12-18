#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free mock tests for the IBM plugin commands.

Usage: python3 ibm_mock_test.py <nvme-binary> <mock-lib>
"""

import struct

from tests.cli.nvme_mock import (MockTestCase, SC_INVALID_FIELD, main)

_LID_PERSISTENT_EVENT = 0x0D
_LID_IBM_CRIT_LOG = 0xF0
_LID_IBM_VPD = 0xF1


def make_ibm_crit_log():
    # struct nvme_ibm_additional_smart_log: 4-byte header + 25 * 18-byte items
    buf = bytearray(454)
    struct.pack_into('<HH', buf, 0, 0x00F0, 450)
    struct.pack_into('<HQQ', buf, 4, 0x0001, 3, 100000)
    struct.pack_into('<HQQ', buf, 4 + 18, 0x0009, 42, 500)
    struct.pack_into('<HQQ', buf, 4 + 36, 0x00C2, 35, 0)
    return bytes(buf)


def make_ibm_vpd_log():
    # struct nvme_ibm_vpd_log = 203 bytes
    buf = bytearray(203)
    buf[0:4] = b'0001'          # version
    buf[4:17] = b'IBM NVMe SSD '  # description
    buf[44:54] = b'PN12345678'    # masterpn
    buf[169:171] = b'00'          # mediatype: NAND TLC
    buf[171:181] = b'SN12345678'  # mfgsn
    buf[191:199] = b'FW010203'    # firmware
    return bytes(buf)


def make_ibm_persist_event_log():
    # 512-byte nvme_persistent_event_log header + 1 IBM vendor-specific event
    # ehl=21 so (ehl + 3) = 24 bytes; el = 6 (vse hdr) + 11 (change_def) = 17
    vse_hdr_len = 6
    chg_def_len = 11
    el = vse_hdr_len + chg_def_len
    entry_len = 24 + el
    total_len = 512 + entry_len
    buf = bytearray(total_len)
    # lid=0x0d, tnev=1, tll=total_len
    struct.pack_into('<B3xIQ', buf, 0, _LID_PERSISTENT_EVENT, 1, total_len)
    # entry: etype=0xde, rev=1, ehl=21, ehai=0, cntlid=1, ets=100, pelpid=0
    struct.pack_into('<BBBBHQH4xHH', buf, 512,
                     0xDE, 1, 21, 0, 1, 100, 0, 0, el)
    # nvme_pel_ibm_specific_event: vsecode=1 (NVME_IBM_CHG_DEF), vsedl=11
    struct.pack_into('<HBBH', buf, 512 + 24, 1, 0, 0, chg_def_len)
    # ibm_change_def_event: pom=1234, vs1=1, vs2=0, dp=0
    struct.pack_into('<QBBB', buf, 512 + 24 + vse_hdr_len, 1234, 1, 0, 0)
    return bytes(buf)


class IbmPluginMockTest(MockTestCase):

    def setUp(self):
        super().setUp()
        self.write_sysfs_pci_ctrl(vid=0x1014, did=0x0001)

    def test_crit_log(self):
        payload = make_ibm_crit_log()
        self.server.logs[_LID_IBM_CRIT_LOG] = payload
        res = self.assertOk(self.nvme('ibm', 'crit-log', self.ctrl))
        self.assertIn('Additional IBM Smart Log', res.stdout)
        self.assertIn('Total Power On Hours', res.stdout)

    def test_crit_log_length(self):
        # the last value of the log ends at byte 454
        payload = bytearray(make_ibm_crit_log())
        struct.pack_into('<HQII', payload, 4 + 24 * 18, 0x00F5, 0, 7,
                         0x12345678)
        self.server.logs[_LID_IBM_CRIT_LOG] = bytes(payload)
        res = self.assertOk(self.nvme('ibm', 'crit-log', self.ctrl))
        self.assertRegex(res.stdout,
                         rf'PCIe Received Bad DLLP +: {0x12345678}\n')

        cmds = self.server.log_reads(_LID_IBM_CRIT_LOG)
        self.assertEqual(len(cmds), 1)
        self.assertEqual(cmds[0].numd * 4, 456)
        self.assertEqual(cmds[0].data_len, 456)

    def test_crit_log_raw_and_error(self):
        payload = make_ibm_crit_log()
        self.server.logs[_LID_IBM_CRIT_LOG] = payload
        res = self.assertOk(
            self.nvme('ibm', 'crit-log', self.ctrl, '--raw-binary'))
        self.assertGreater(len(res.stdout), 0)

        self.server.logs[_LID_IBM_CRIT_LOG] = SC_INVALID_FIELD
        err = self.nvme('ibm', 'crit-log', self.ctrl)
        self.assertNotEqual(err.returncode, 0)

    def test_vpd(self):
        payload = make_ibm_vpd_log()
        self.server.logs[_LID_IBM_VPD] = payload
        res = self.assertOk(self.nvme('ibm', 'vpd', self.ctrl))
        self.assertIn('IBM VPD for NVME device', res.stdout)
        self.assertIn('IBM NVMe SSD', res.stdout)

    def test_vpd_raw_and_error(self):
        payload = make_ibm_vpd_log()
        self.server.logs[_LID_IBM_VPD] = payload
        res = self.assertOk(
            self.nvme('ibm', 'vpd', self.ctrl, '--raw-binary'))
        self.assertGreater(len(res.stdout), 0)

        self.server.logs[_LID_IBM_VPD] = SC_INVALID_FIELD
        err = self.nvme('ibm', 'vpd', self.ctrl)
        self.assertNotEqual(err.returncode, 0)

    def test_persist_event_log(self):
        payload = make_ibm_persist_event_log()
        self.server.logs[_LID_PERSISTENT_EVENT] = payload
        res = self.assertOk(
            self.nvme('ibm', 'persist-event-log', self.ctrl, '--action=0'))
        self.assertIn('Persistent Event Log for device', res.stdout)


if __name__ == '__main__':
    main()
