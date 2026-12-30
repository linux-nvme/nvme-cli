#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 SUSE LLC
#
# Authors: Daniel Wagner <dwagner@suse.de>
"""Tests the printers of the fdp plugin: they decode in the sandbox, and
get-log -v uses them for the FDP log pages (NVM Express Base Specification
2.4, sections 5.2.13.1.29 to 5.2.13.1.32).

Usage: python3 nvme_fdp_test.py <path-to-nvme-binary> <mock-lib>
"""
import struct

from tests.cli.nvme_mock import (HAVE_GET_LOG, HAVE_JSON, NVME_IOCTL_ID,
                                 MockTestCase, Reply, main)

LID_FDP_CONFIGS = 0x20
LID_FDP_RUH_USAGE = 0x21
LID_FDP_STATS = 0x22
LID_FDP_EVENTS = 0x23
OPC_IO_MGMT_SEND = 0x1d
OPC_IO_MGMT_RECV = 0x12


def _configs_log():
    # one configuration (n is zero based) with one reclaim unit handle
    desc = struct.pack('<HBBIHHIQI36x', 68, 0x80, 0, 1, 1, 1, 1, 4096, 0)
    ruh = struct.pack('<B3x', 1)
    return struct.pack('<HHI8x', 0, 0, 16 + len(desc) + len(ruh)) + \
        desc + ruh


def _usage_log():
    return struct.pack('<H6x', 1) + struct.pack('<B7x', 1)


def _stats_log():
    return (5).to_bytes(16, 'little') + bytes(48)


def _events_log():
    return struct.pack('<I60x', 1) + bytes(64)


# log page ID -> (log page, expected stdout line, expected JSON key)
_LOGS = {
    LID_FDP_CONFIGS: (_configs_log(), 'Number of Reclaim Unit Handles',
                      '"configs"'),
    LID_FDP_RUH_USAGE: (_usage_log(), 'Reclaim Unit Handle 0 Attributes',
                        '"ruhus"'),
    LID_FDP_STATS: (_stats_log(), 'Host Bytes with Metadata Written',
                    '"hbmw"'),
    LID_FDP_EVENTS: (_events_log(), 'Reclaim Unit Not Fully Written',
                     '"events"'),
}


class FdpTestCase(MockTestCase):
    """Serves the FDP log pages of _LOGS, and namespace 1."""

    def setUp(self):
        super().setUp()
        for lid, (log, _, _) in _LOGS.items():
            self.server.logs[lid] = log
        self.server.ioctls[NVME_IOCTL_ID] = Reply(status=1)


class FdpGetLogTest(FdpTestCase):

    def setUp(self):
        super().setUp()
        if not HAVE_GET_LOG:
            self.skipTest('built without the log plugin')

    def get_log(self, lid, *args):
        log = _LOGS[lid][0]
        result = self.nvme('get-log', self.ctrl, f'--log-id={lid:#x}',
                           f'--log-len={len(log)}', '-v', *args)
        self.assertOk(result)
        return result

    def test_decoded(self):
        for lid, (_, line, _) in _LOGS.items():
            with self.subTest(lid=lid):
                self.assertIn(line, self.get_log(lid).stdout)

    def test_decoded_json(self):
        if not HAVE_JSON:
            self.skipTest('built without json-c')
        for lid, (_, _, key) in _LOGS.items():
            with self.subTest(lid=lid):
                self.assertIn(key, self.get_log(lid, '-o', 'json').stdout)


class FdpPrintTest(FdpTestCase):

    def test_decoded_in_sandbox(self):
        for cmd in ('configs', 'usage', 'stats', 'events'):
            with self.subTest(cmd=cmd):
                self.assertDecodedInSandbox('fdp', cmd, self.ctrl,
                                            '-e', '1')

    def test_status_decoded_in_sandbox(self):
        self.assertDecodedInSandbox('fdp', 'status', self.ns)


class FdpUpdateTest(FdpTestCase):

    def test_update_sends_placement_identifiers(self):
        # I/O Management Send: MO 1, MOS is the zero-based PID count.
        for pids in ((0x1234,), (3, 0x101), tuple(range(256))):
            with self.subTest(count=len(pids)):
                before = len(self.server.io_cmds(OPC_IO_MGMT_SEND))
                self.assertOk(self.nvme(
                    'fdp', 'update', self.ctrl, '--namespace-id=7',
                    '--pids=' + ','.join(map(str, pids))))
                commands = self.server.io_cmds(OPC_IO_MGMT_SEND)[before:]
                self.assertEqual(len(commands), 1)
                cmd, = commands
                self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11),
                                 (7, (len(pids) - 1) << 16 | 1, 0))
                self.assertEqual(cmd.data_len, 2 * len(pids))
                self.assertEqual(cmd.data, struct.pack(f'<{len(pids)}H', *pids))
                self.assertEqual(self.server.io_cmds(OPC_IO_MGMT_RECV), [])

    def test_update_infers_namespace(self):
        self.assertOk(self.nvme('fdp', 'update', self.ns, '--pids=5'))
        cmd, = self.server.io_cmds(OPC_IO_MGMT_SEND)
        self.assertEqual((cmd.nsid, cmd.cdw10, cmd.data), (1, 1, b'\x05\x00'))

    def test_update_propagates_controller_failure(self):
        self.server.io[OPC_IO_MGMT_SEND] = Reply(status=2)
        result = self.nvme('fdp', 'update', self.ns, '--pids=5')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Invalid Field in Command', result.stderr)
        self.assertEqual(len(self.server.io_cmds(OPC_IO_MGMT_SEND)), 1)

    def test_invalid_placement_identifiers_do_not_send(self):
        for pids in ('', '65536', 'invalid', ','.join(map(str, range(257)))):
            with self.subTest(pids=pids):
                result = self.nvme('fdp', 'update', self.ns, '--pids=' + pids)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.server.io_cmds(OPC_IO_MGMT_SEND), [])
                self.assertEqual(self.server.io_cmds(OPC_IO_MGMT_RECV), [])


class FdpSetEventsTest(FdpTestCase):

    def test_event_list_and_feature_fields(self):
        for events in ((1,), (1, 0x80, 0xff), tuple(range(255))):
            with self.subTest(count=len(events)):
                before = len(self.server.admin_cmds(0x09))
                self.assertOk(self.nvme(
                    'fdp', 'set-events', self.ctrl, '--namespace-id=7',
                    '--placement-handle=4660', '--enable', '--save',
                    '--event-types=' + ','.join(map(str, events))))
                commands = self.server.admin_cmds(0x09)[before:]
                self.assertEqual(len(commands), 1)
                cmd, = commands
                self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11, cmd.cdw12),
                                 (7, 1 << 31 | 0x1e,
                                  len(events) << 16 | 0x1234, 1))
                self.assertEqual(cmd.data_len, len(events))
                self.assertEqual(cmd.data, bytes(events))

    def test_disable_infers_namespace(self):
        self.assertOk(self.nvme('fdp', 'set-events', self.ns, '--event-types=1'))
        cmd, = self.server.admin_cmds(0x09)
        self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11, cmd.cdw12),
                         (1, 0x1e, 1 << 16, 0))
        self.assertEqual(cmd.data, b'\x01')

    def test_invalid_event_types_do_not_send(self):
        for events in ('', '256', '65535', 'invalid',
                       ','.join(map(str, range(256)))):
            with self.subTest(events=events):
                result = self.nvme('fdp', 'set-events', self.ns,
                                   '--event-types=' + events)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(self.server.admin_cmds(0x09), [])

    def test_controller_failure_propagates(self):
        self.server.features[0x1e] = Reply(status=2)
        result = self.nvme('fdp', 'set-events', self.ns, '--event-types=1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Invalid Field in Command', result.stderr)


if __name__ == '__main__':
    main()
