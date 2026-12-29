#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Toshiba plugin.

Covers vs-smart-add-log, vs-internal-log and
clear-pcie-correctable-errors. Each first checks the SCT status the
controller returns for the vendor opcode 0xE0.

The mock, like the kernel, takes bit 0 of an opcode as the direction of
its data. The SCT data transfer opcode 0xE1 is a write, so the controller
can't return the pages of vs-internal-log: these tests only cover the
first page, whose header then gives no more pages.

Usage: python3 toshiba_mock_test.py <nvme-binary> <mock-lib>
"""

import os

from tests.cli.nvme_mock import (NSID_ALL, OPC_GET_LOG_PAGE,
                                 OPC_SET_FEATURES, SC_INVALID_FIELD,
                                 MockTestCase, Reply, main)

_OPC_SCT_STATUS = 0xE0          # and SCT command transfer, with cdw10 1
_OPC_SCT_DATA_TRANSFER = 0xE1
_FID_CLEAR_PCIE_ERRORS = 0xCA
_PAGE_LEN = 32 * 512


def sct_status(version=1, device=0x0D):
    """The data of an SCT status: a version and a device code."""
    return bytes([version, device]).ljust(512, b'\0')


class ToshibaTestCase(MockTestCase):

    def setUp(self):
        super().setUp()
        self.status = sct_status()
        self.server.admin[_OPC_SCT_STATUS] = self.sct

    def sct(self, cmd):
        """SCT status for cdw10 0, else an SCT command transfer."""
        return self.status if cmd.cdw10 == 0 else Reply()

    def toshiba(self, *args, **kwargs):
        return self.nvme('toshiba', args[0], self.ctrl, *args[1:], **kwargs)


class TestToshibaSmartAddLog(ToshibaTestCase):
    """vs-smart-add-log against simulated log pages 0xC0 and 0xCA."""

    def test_log_c0(self):
        self.server.logs[0xC0] = bytes(range(1, 8))
        out = self.assertOk(self.toshiba('vs-smart-add-log',
                                         '--log=0xc0')).stdout
        expected = [
            'Error Log          : 1',
            'SMART Health Log   : 2',
            'Firmware Slot Info : 3',
            'Command Effects    : 4',
            'Device Self Test   : 5',
            'Log Page Directory : 6',
            'SMART Attributes   : 7',
        ]
        for line in expected:
            with self.subTest(line):
                self.assertIn(line, out)

    def test_log_ca(self):
        """The default log page 0xCA is read for all namespaces after the
        SCT status, and dumped."""
        self.server.logs[0xCA] = bytes([0xde, 0xad, 0xbe, 0xef])
        out = self.assertOk(self.toshiba('vs-smart-add-log')).stdout
        self.assertIn('de ad be ef', out)
        self.assertEqual(self.server.opcodes(),
                         [_OPC_SCT_STATUS, OPC_GET_LOG_PAGE])
        reads = self.server.log_reads(0xCA)
        self.assertEqual([(c.nsid, c.data_len) for c in reads],
                         [(NSID_ALL, 512)])

    def test_namespace(self):
        self.assertOk(self.toshiba('vs-smart-add-log', '--namespace-id=1'))
        self.assertEqual([c.nsid for c in self.server.log_reads(0xCA)], [1])

    def test_output_file(self):
        log = bytes(range(256)) * 2
        self.server.logs[0xCA] = log
        path = os.path.join(self.tmp, 'log.bin')
        self.assertOk(self.toshiba('vs-smart-add-log',
                                   f'--output-file={path}'))
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), log)

    def test_invalid_log(self):
        res = self.toshiba('vs-smart-add-log', '--log=0xc1')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('invalid log page 0xc1', res.stderr)
        self.assertEqual(self.server.log_reads(), [])

    def test_unsupported_device(self):
        self.status = sct_status(device=0x22)
        res = self.toshiba('vs-smart-add-log')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('command unsupported on this device: (0x22)',
                      res.stderr)
        self.assertEqual(self.server.log_reads(), [])

    def test_sct_status_version(self):
        self.status = sct_status(version=2)
        res = self.toshiba('vs-smart-add-log')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('unexpected value in SCT status[0]:(2)', res.stderr)
        self.assertEqual(self.server.log_reads(), [])

    def test_error(self):
        self.server.logs[0xCA] = SC_INVALID_FIELD
        res = self.toshiba('vs-smart-add-log')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


class TestToshibaInternalLog(ToshibaTestCase):
    """vs-internal-log, up to its first page."""

    def test_commands(self):
        """The SCT status, the command transfer, the data transfer of
        the first page, then the SCT status again."""
        out = self.assertOk(self.toshiba('vs-internal-log')).stdout
        self.assertIn('Getting current log', out)
        self.assertIn('Page: 0 of 0', out)
        cmds = [(c.opcode, c.cdw10, c.cdw11, c.data_len)
                for c in self.server.commands]
        self.assertEqual(cmds, [
            (_OPC_SCT_STATUS, 0, 0, 512),
            (_OPC_SCT_STATUS, 1, 0, 512),
            (_OPC_SCT_DATA_TRANSFER, 32 - 1, 0, _PAGE_LEN),
            (_OPC_SCT_STATUS, 0, 0, 512),
        ])

    def test_prev_log(self):
        out = self.assertOk(self.toshiba('vs-internal-log',
                                         '--prev-log')).stdout
        self.assertIn('Getting previous log', out)

    def test_output_file(self):
        path = os.path.join(self.tmp, 'internal.bin')
        self.assertOk(self.toshiba('vs-internal-log',
                                   f'--output-file={path}'))
        self.assertEqual(os.path.getsize(path), _PAGE_LEN)

    def test_unsupported_device(self):
        self.status = sct_status(device=0x22)
        res = self.toshiba('vs-internal-log')
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.server.admin_cmds(_OPC_SCT_DATA_TRANSFER), [])

    def test_transfer_error(self):
        self.server.admin[_OPC_SCT_DATA_TRANSFER] = SC_INVALID_FIELD
        res = self.toshiba('vs-internal-log')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('SCT data transfer failed, page 0', res.stderr)


class TestToshibaClearPcieErrors(ToshibaTestCase):
    """clear-pcie-correctable-errors"""

    def test_clear(self):
        """Set Features 0xCA, not saved, with bit 0 of cdw11 set."""
        self.assertOk(self.toshiba('clear-pcie-correctable-errors'))
        cmds = self.server.admin_cmds(OPC_SET_FEATURES)
        self.assertEqual([(c.nsid, c.cdw10, c.cdw11) for c in cmds],
                         [(NSID_ALL, _FID_CLEAR_PCIE_ERRORS, 1)])

    def test_unsupported_device(self):
        self.status = sct_status(device=0x22)
        res = self.toshiba('clear-pcie-correctable-errors')
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.server.admin_cmds(OPC_SET_FEATURES), [])

    def test_error(self):
        self.server.features[_FID_CLEAR_PCIE_ERRORS] = SC_INVALID_FIELD
        res = self.toshiba('clear-pcie-correctable-errors')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("couldn't clear PCIe correctable errors", res.stderr)
        self.assertIn('Invalid Field in Command', res.stdout + res.stderr)


if __name__ == '__main__':
    main()
