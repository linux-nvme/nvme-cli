#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Innogrit get-eventlog and get-cdump
commands.

Both commands write what the drive returns to files in the current
directory:
- get-eventlog reads log page 0xCB, whose size the drive returns in
  dword 0 of a read with LSP 2, or falls back to the vendor command
  0xC2 until a page ends with the end marker
- get-cdump reads the cdump packs the vendor command 0xE6 describes in
  a cdumpinfo block at offset 3072 of its first page, or falls back to
  log page 0x07

Usage: python3 innogrit_mock_test.py <nvme-binary> <mock-lib>
"""

import glob
import os
import struct
import unittest

from tests.cli.nvme_mock import (MOCK_LIB, NVME_BIN, Reply, SC_INVALID_FIELD,
                                 MockTestCase, main)

_LID_EVENTLOG = 0xCB
_LID_CDUMP = 0x07
_OPC_GET_EVENT_LOG = 0xC2
_OPC_VSC_GET = 0xE6

_PAGE = 4096
_EVLOG_SIG = 0x65766C67
_CDUMP_SIG = 0x5A5B5C5D
_CDUMPINFO_OFFSET = 3072
_CDUMP_PACKS = 32


def page(fill, sig=None, end=False):
    """A 4 KiB page of @fill bytes, with the event log signature @sig in
    its first dword and the end marker of the vendor event log if
    @end."""
    buf = bytearray([fill]) * _PAGE
    if sig is not None:
        buf[0:4] = struct.pack('<I', sig)
    if end:
        buf[_PAGE - 32:_PAGE - 24] = struct.pack('<Q', 0xFFFFFFFF00000000)
    return bytes(buf)


def cdump_info(packs, count=None):
    """The first page of vendor command 0xE6: a cdumpinfo block of
    @packs, a list of (length, firmware version), at offset 3072.
    @count overrides the pack count."""
    buf = bytearray(_PAGE)
    info = struct.pack('<II', _CDUMP_SIG,
                       len(packs) if count is None else count)
    for length, fwver in packs:
        info += struct.pack('<I8s', length, fwver)
    buf[_CDUMPINFO_OFFSET:_CDUMPINFO_OFFSET + len(info)] = info
    return bytes(buf)


def sequence(*answers):
    """An answer which returns @answers one per command, then zeroes."""
    it = iter(answers)
    return lambda cmd: next(it, bytes(_PAGE))


class TestInnogrit(MockTestCase):
    """Run innogrit get-eventlog and get-cdump against a mocked drive."""

    def setUp(self):
        super().setUp()
        self.chdir_out_dir()

    def files(self, pattern):
        return sorted(glob.glob(os.path.join(self.out_dir, pattern)))

    def read(self, path):
        with open(path, 'rb') as f:
            return f.read()

    def test_eventlog_log_page(self):
        """The size from dword 0 of LSP 2 selects the log page path."""
        pages = [page(0x11), page(0x22), page(0x33)]

        def eventlog(cmd):
            if cmd.lsp == 2:
                return Reply(result=2, data=bytes(_PAGE))
            if cmd.lsp == 0:
                return pages.pop(0)
            return bytes(_PAGE)

        self.server.logs[_LID_EVENTLOG] = eventlog
        res = self.assertOk(self.nvme('innogrit', 'get-eventlog', self.ctrl))
        self.assertIn('total eventlog : 0.0 MB', res.stdout)

        reads = [c.lsp for c in self.server.log_reads(_LID_EVENTLOG)]
        self.assertEqual(reads, [1, 2, 0, 0, 0])
        self.assertEqual(self.server.admin_cmds(_OPC_GET_EVENT_LOG), [])
        files = self.files('eventlog_*.eraw')
        self.assertEqual(len(files), 1)
        self.assertEqual(self.read(files[0]),
                         page(0x11) + page(0x22) + page(0x33))

    def test_eventlog_vendor_command(self):
        """Without log page 0xCB the event log comes from opcode 0xC2."""
        self.server.logs[_LID_EVENTLOG] = SC_INVALID_FIELD
        first = page(0x44, sig=_EVLOG_SIG)
        second = page(0x55, sig=_EVLOG_SIG)
        last = page(0x66, sig=_EVLOG_SIG, end=True)
        self.server.admin[_OPC_GET_EVENT_LOG] = sequence(first, second,
                                                         last)

        self.assertOk(self.nvme('innogrit', 'get-eventlog', self.ctrl))
        self.assertEqual(len(self.server.admin_cmds(_OPC_GET_EVENT_LOG)), 3)
        files = self.files('eventlog_*.eraw')
        self.assertEqual(len(files), 1)
        self.assertEqual(self.read(files[0]), first + second)

    def test_cdump_vendor_command(self):
        """Each pack the cdumpinfo block lists goes into its own file."""
        info = cdump_info([(2 * _PAGE, b'FW000001'), (_PAGE, b'FW000002')])
        self.server.admin[_OPC_VSC_GET] = sequence(
            info, page(0x01), page(0x02), page(0xEE), page(0x03))

        self.assertOk(self.nvme('innogrit', 'get-cdump', self.ctrl))
        self.assertEqual(len(self.server.admin_cmds(_OPC_VSC_GET)), 5)
        first = self.files('cdump_*_0_FW000001.cdp')
        second = self.files('cdump_*_1_FW000002.cdp')
        self.assertEqual(len(first), 1)
        self.assertEqual(len(second), 1)
        self.assertEqual(self.read(first[0]), b'cdumpstart' + page(0x01) +
                         page(0x02) + b'cdumpend')
        self.assertEqual(self.read(second[0]),
                         b'cdumpstart' + page(0x03) + b'cdumpend')

    def test_cdump_too_many_packs(self):
        """A pack count larger than the cdumpinfo block holds is
        rejected before any pack is read."""
        packs = [(_PAGE, b'FW000001')] + [(0, b'')] * (_CDUMP_PACKS - 1)
        self.server.admin[_OPC_VSC_GET] = sequence(
            cdump_info(packs, count=_CDUMP_PACKS + 1))

        res = self.nvme('innogrit', 'get-cdump', self.ctrl)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('invalid cdump pack count 33', res.stderr)
        self.assertEqual(len(self.server.admin_cmds(_OPC_VSC_GET)), 1)
        self.assertEqual(self.files('cdump_*'), [])

    def test_cdump_log_page(self):
        """Without a cdumpinfo block the cdump comes from log page 0x07,
        whose size is in the last dword of its first page."""
        first = bytearray(page(0x07))
        first[_PAGE - 4:] = struct.pack('<I', 2 * _PAGE)
        self.server.logs[_LID_CDUMP] = sequence(bytes(first), page(0x08),
                                                page(0x09))

        self.assertOk(self.nvme('innogrit', 'get-cdump', self.ctrl))
        self.assertEqual(len(self.server.log_reads(_LID_CDUMP)), 3)
        files = self.files('cdump_*.cdp')
        self.assertEqual(len(files), 1)
        self.assertEqual(self.read(files[0]), b'cdumpstart' + page(0x08) +
                         page(0x09) + b'cdumpend')

    @unittest.skipIf(os.geteuid() == 0, 'root can write a read-only directory')
    def test_unwritable_directory(self):
        """Both commands fail if they can't create their file."""
        self.server.admin[_OPC_VSC_GET] = sequence(
            cdump_info([(_PAGE, b'FW000001')]))
        os.chmod(self.out_dir, 0o555)
        self.addCleanup(os.chmod, self.out_dir, 0o755)

        for cmd in ('get-eventlog', 'get-cdump'):
            with self.subTest(cmd=cmd):
                res = self.nvme('innogrit', cmd, self.ctrl)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn('failed to open', res.stderr)


if __name__ == '__main__':
    main()
