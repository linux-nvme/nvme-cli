#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 SUSE LLC
#
# Authors: Daniel Wagner <dwagner@suse.de>
"""Tests the lm plugin: the commands it sends, Controller Data Queue,
Track Send, Migration Send and Migration Receive, and the Controller
State data structure that migration-recv prints (NVM Express Base
Specification 2.4, sections 5.2.5, 5.2.20, 5.2.21, 5.2.30.1.24 and
5.2.32).

Usage: python3 nvme_lm_test.py <path-to-nvme-binary> <mock-lib>
"""
import json
import os
import struct
import unittest

from tests.cli.nvme_mock import HAVE_JSON, MockTestCase, Reply, main

needs_json = unittest.skipUnless(HAVE_JSON, 'built without json-c')

OPC_SET_FEATURES = 0x09
OPC_GET_FEATURES = 0x0a
OPC_TRACK_SEND = 0x3d
OPC_MIGRATION_SEND = 0x41
OPC_MIGRATION_RECV = 0x42
OPC_CTRL_DATA_QUEUE = 0x45
FID_CTRL_DATA_QUEUE = 0x21
SEL_CREATE_CDQ = 0
SEL_DELETE_CDQ = 1

CTRL_STATE_HDR_LEN = 48         # Figure 431
NVME_CTRL_STATE_HDR_LEN = 8     # version 0, NVMe 2.1 Figure 359
NVME_CTRL_STATE_V1_HDR_LEN = 60  # version 1, Figure 432
QUEUE_STATE_LEN = 24            # Figures 433 and 434


def sq_state(prp1, qsize, qid, cqid, attr, hp, tp):
    """An I/O Submission Queue State data structure (Figure 433)."""
    return struct.pack('<QHHHHHH4x', prp1, qsize, qid, cqid, attr, hp, tp)


def cq_state(prp1, qsize, qid, hp, tp, attr):
    """An I/O Completion Queue State data structure (Figure 434)."""
    return struct.pack('<QHHHHI4x', prp1, qsize, qid, hp, tp, attr)


def nvme_ctrl_state(sqs=(), cqs=(), niosq=None, niocq=None):
    """A version 0 NVMe Controller State data structure (NVM Express
    Base Specification 2.1, Figure 359): a header, then the I/O
    Submission Queue list and the I/O Completion Queue list."""
    if niosq is None:
        niosq = len(sqs)
    if niocq is None:
        niocq = len(cqs)
    return (struct.pack('<HHHH', 0, niosq, niocq, 0) + b''.join(sqs) +
            b''.join(cqs))


def nvme_ctrl_state_v1(sqs=(), cqs=(), cids=(), events=(), niosq=None,
                       niocq=None, noaerc=None, nper=None, ver=1):
    """A version 1 NVMe Controller State data structure (NVM Express
    Base Specification 2.4, Figure 432): the header, with the state of
    the Admin Queues (ADMIN) before NIOSQ and NIOCQ at bytes 59:56, the
    I/O Submission Queue list, the I/O Completion Queue list, the Command
    Identifiers of the outstanding Asynchronous Event Requests and the
    Pending Event data structures (Figure 435), padded to a dword."""
    if niosq is None:
        niosq = len(sqs)
    if niocq is None:
        niocq = len(cqs)
    if noaerc is None:
        noaerc = len(cids)
    if nper is None:
        nper = len(events)
    a = ADMIN
    data = (struct.pack('<HHHxBI4xQHH4xQHHIIIHH', ver, noaerc, nper,
                        a['ama'], a['aqa'], a['asq'], a['asqhp'],
                        a['asqtp'], a['acq'], a['acqhp'], a['acqtp'],
                        a['intm'], a['cc'], a['csts'], niosq, niocq) +
            b''.join(sqs) + b''.join(cqs) +
            b''.join(struct.pack('<H', cid) for cid in cids) +
            b''.join(struct.pack('<II', *ev) for ev in events))
    return data + bytes(-len(data) % 4)


def ctrl_state(nvmecs=b'', vsd=b'', csattr=0):
    """A Controller State data structure (Figure 431): the header, the
    NVMe Controller State and the vendor specific data, their sizes in
    dwords."""
    return (struct.pack('<HB13x', 0, csattr) +
            (len(nvmecs) // 4).to_bytes(16, 'little') +
            (len(vsd) // 4).to_bytes(16, 'little') + nvmecs + vsd)


def numd(data):
    """The 0's based NUMD of migration-recv that reads all of @data."""
    return f'--numd={len(data) // 4 - 1}'


def kv(text):
    """The "key : value" lines of a text output as (key, value) pairs."""
    pairs = []
    for line in text.splitlines():
        if ':' in line and not line.startswith(' '):
            k, v = line.split(':', 1)
            pairs.append((k.strip(), v.strip()))
    return pairs


def values(text, key):
    """The values of all the lines of @text whose key starts with @key."""
    return [v for k, v in kv(text) if k.startswith(key)]


SQ0 = dict(prp1=0x123456789000, qsize=63, qid=1, cqid=1, attr=0x5,
           hp=7, tp=9)
SQ1 = dict(prp1=0x2000, qsize=127, qid=2, cqid=2, attr=0x2,
           hp=0x10, tp=0x11)
CQ0 = dict(prp1=0xabcdef000, qsize=63, qid=1, hp=3, tp=4,
           attr=0x00050007)
CQ1 = dict(prp1=0x3000, qsize=31, qid=2, hp=0, tp=1, attr=0x00060002)
# the header fields of version 1 before NIOSQ: AQA holds ACQS 0x3f and
# ASQS 0x1f, AMA the Slot 0 Phase Tag
ADMIN = dict(ama=0x1, aqa=0x003f001f, asq=0x1122334455667000, asqhp=0x2,
             asqtp=0x3, acq=0x8877665544332000, acqhp=0x4, acqtp=0x5,
             intm=0x80000001, cc=0x00460001, csts=0x9)
EV0 = (0x00020001, 0x12345678)  # CQED0, CQED1
EV1 = (0x00070102, 0x9abcdef0)


class LmCdqTest(MockTestCase):

    def cdq_cmds(self):
        return self.server.admin_cmds(OPC_CTRL_DATA_QUEUE)

    def test_needs_consent(self):
        # the device would write the queue to memory nvme-cli can't map
        result = self.nvme('lm', 'create-cdq', self.ctrl, '--size=1024')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('consent required', result.stderr)
        self.assertEqual(self.cdq_cmds(), [])

    def test_create(self):
        self.assertOk(self.nvme('lm', 'create-cdq', self.ctrl,
                                '--size=1024', '--cntlid=3', '--consent'))
        cmd, = self.cdq_cmds()
        self.assertEqual(cmd.cdw10 & 0xff, SEL_CREATE_CDQ)
        # QT (MOS 7:0) 0h: User Data Migration Queue
        self.assertEqual(cmd.cdw10 >> 16, 0)
        # CQS (31:16) of a User Data Migration Queue: CNTLID; PC (0)
        self.assertEqual(cmd.cdw11, 3 << 16 | 1)
        # CDQSIZE in dwords
        self.assertEqual(cmd.cdw12, 1024)
        self.assertEqual(cmd.data_len, 4096)

    def test_create_prints_the_queue_id(self):
        self.server.admin[OPC_CTRL_DATA_QUEUE] = Reply(result=0x2a)
        out = self.assertOk(self.nvme('lm', 'create-cdq', self.ctrl,
                                      '--size=1024', '--consent',
                                      '-v')).stdout
        self.assertIn('CDQID=0x002a', out)

    def test_delete(self):
        self.assertOk(self.nvme('lm', 'delete-cdq', self.ctrl,
                                '--cdqid=4'))
        cmd, = self.cdq_cmds()
        self.assertEqual(cmd.cdw10, SEL_DELETE_CDQ)
        # CDQID (15:00)
        self.assertEqual(cmd.cdw11, 4)
        self.assertEqual(cmd.data_len, 0)


class LmTrackSendTest(MockTestCase):

    def track_cmds(self):
        return self.server.admin_cmds(OPC_TRACK_SEND)

    def test_start_logging(self):
        self.assertOk(self.nvme('lm', 'track-send', self.ctrl, '--sel=0',
                                '--start', '--cdqid=9'))
        cmd, = self.track_cmds()
        # SEL 0h: Log User Data Changes; LACT (MOS 3:0) 1h: Start Logging
        self.assertEqual(cmd.cdw10, 1 << 16)
        # CDQID (15:00)
        self.assertEqual(cmd.cdw11, 9)

    def test_stop_logging(self):
        self.assertOk(self.nvme('lm', 'track-send', self.ctrl, '--sel=0',
                                '--stop', '--cdqid=9'))
        cmd, = self.track_cmds()
        self.assertEqual(cmd.cdw10, 0)
        self.assertEqual(cmd.cdw11, 9)

    def test_start_and_stop_refused(self):
        result = self.nvme('lm', 'track-send', self.ctrl, '--sel=0',
                           '--start', '--stop')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.track_cmds(), [])

    def test_needs_select(self):
        result = self.nvme('lm', 'track-send', self.ctrl, '--start')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Select field required', result.stderr)
        self.assertEqual(self.track_cmds(), [])

    def test_track_memory_changes_unsupported(self):
        result = self.nvme('lm', 'track-send', self.ctrl, '--sel=1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Unsupported select option', result.stderr)
        self.assertEqual(self.track_cmds(), [])


class LmMigrationSendTest(MockTestCase):

    def send_cmds(self):
        return self.server.admin_cmds(OPC_MIGRATION_SEND)

    def test_suspend(self):
        self.assertOk(self.nvme('lm', 'migration-send', self.ctrl,
                                '--sel=0', '--cntlid=5', '--stype=1',
                                '--dudmq'))
        cmd, = self.send_cmds()
        self.assertEqual(cmd.cdw10, 0)
        # DUDMQ (31), STYPE (23:16) 1h: Suspend, CNTLID (15:00)
        self.assertEqual(cmd.cdw11, 1 << 31 | 1 << 16 | 5)
        self.assertEqual(cmd.data_len, 0)

    def test_suspend_notification(self):
        self.assertOk(self.nvme('lm', 'migration-send', self.ctrl,
                                '--sel=0', '--cntlid=5'))
        cmd, = self.send_cmds()
        self.assertEqual(cmd.cdw11, 5)

    def test_resume(self):
        self.assertOk(self.nvme('lm', 'migration-send', self.ctrl,
                                '--sel=1', '--cntlid=6'))
        cmd, = self.send_cmds()
        self.assertEqual(cmd.cdw10, 1)
        self.assertEqual(cmd.cdw11, 6)

    def test_set_controller_state(self):
        state = bytes(range(16))
        path = os.path.join(self.tmp, 'state.bin')
        with open(path, 'wb') as f:
            f.write(state)
        self.assertOk(self.nvme('lm', 'migration-send', self.ctrl,
                                '--sel=2', '--cntlid=7', '--csvi=1',
                                '--csuuidi=2', '--seq-ind=3', '--uidx=4',
                                '--offset=0x40', '--numd=4',
                                f'--input-file={path}'))
        cmd, = self.send_cmds()
        # SEQIND (MOS 1:0) 11b: the entire state in one command
        self.assertEqual(cmd.cdw10, 3 << 16 | 2)
        # CSUUIDI (31:24), CSVI (23:16), CNTLID (15:00)
        self.assertEqual(cmd.cdw11, 2 << 24 | 1 << 16 | 7)
        self.assertEqual((cmd.cdw13 << 32) | cmd.cdw12, 0x40)
        self.assertEqual(cmd.cdw14 & 0x7f, 4)
        # NUMD of Set Controller State is not 0's based (Figure 430)
        self.assertEqual(cmd.cdw15, 4)
        self.assertEqual(cmd.data, state)

    def test_set_controller_state_needs_a_file(self):
        result = self.nvme('lm', 'migration-send', self.ctrl, '--sel=2')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Expected file for Set Controller State',
                      result.stderr)
        self.assertEqual(self.send_cmds(), [])

    def test_set_controller_state_rejects_short_files(self):
        path = os.path.join(self.tmp, 'short-state.bin')
        for size in (0, 3, 15):
            with self.subTest(size=size):
                with open(path, 'wb') as f:
                    f.write(bytes(range(size)))
                result = self.nvme('lm', 'migration-send', self.ctrl,
                                   '--sel=2', '--numd=4',
                                   f'--input-file={path}')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('failed to read controller state data',
                              result.stderr)
                self.assertIn('Input/output error', result.stderr)
                self.assertEqual(self.send_cmds(), [])

    def test_set_controller_state_reports_read_error(self):
        result = self.nvme('lm', 'migration-send', self.ctrl,
                           '--sel=2', '--numd=4',
                           f'--input-file={self.tmp}')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('failed to read controller state data', result.stderr)
        self.assertIn('Is a directory', result.stderr)
        self.assertEqual(self.send_cmds(), [])

    def test_suspend_refuses_state_fields(self):
        result = self.nvme('lm', 'migration-send', self.ctrl, '--sel=0',
                           '--csvi=1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Unexpected fields for Suspend', result.stderr)
        self.assertEqual(self.send_cmds(), [])

    def test_needs_select(self):
        result = self.nvme('lm', 'migration-send', self.ctrl, '--cntlid=1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Select field required', result.stderr)
        self.assertEqual(self.send_cmds(), [])


class LmMigrationRecvTest(MockTestCase):

    def recv_cmds(self):
        return self.server.admin_cmds(OPC_MIGRATION_RECV)

    def recv(self, data, *args, result=0, **kwargs):
        self.server.admin[OPC_MIGRATION_RECV] = Reply(data=data,
                                                      result=result)
        return self.assertOk(self.nvme('lm', 'migration-recv', self.ctrl,
                                       '--sel=0', numd(data), *args,
                                       **kwargs))

    def test_get_controller_state_command(self):
        self.assertOk(self.nvme('lm', 'migration-recv', self.ctrl,
                                '--sel=0', '--cntlid=3', '--csvi=1',
                                '--csuuidi=2', '--uidx=5', '--numd=127'))
        cmd, = self.recv_cmds()
        # SEL (7:0) 0h: Get Controller State, CSVI (MOS 7:0)
        self.assertEqual(cmd.cdw10, 1 << 16)
        # CSUUIDI (23:16), CNTLID (15:00)
        self.assertEqual(cmd.cdw11, 2 << 16 | 3)
        self.assertEqual(cmd.cdw14 & 0x7f, 5)
        # NUMD is 0's based (Figure 413)
        self.assertEqual(cmd.cdw15, 127)
        self.assertEqual(cmd.data_len, 128 * 4)

    def test_output_file(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0)]))
        path = os.path.join(self.tmp, 'state.bin')
        self.recv(data, f'--output-file={path}')
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), data)

    def test_offset(self):
        self.assertOk(self.nvme('lm', 'migration-recv', self.ctrl,
                                '--sel=0', '--offset=0x100000000',
                                '--numd=1', '-o', 'binary', encoding=None))
        cmd, = self.recv_cmds()
        self.assertEqual(cmd.cdw12, 0)
        self.assertEqual(cmd.cdw13, 1)

    def test_offset_only_binary(self):
        result = self.nvme('lm', 'migration-recv', self.ctrl, '--sel=0',
                           '--offset=4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot parse non-zero offset', result.stderr)
        self.assertEqual(self.recv_cmds(), [])

    def test_needs_select(self):
        result = self.nvme('lm', 'migration-recv', self.ctrl)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Select field required', result.stderr)
        self.assertEqual(self.recv_cmds(), [])

    def test_header(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0)]), csattr=1)
        out = self.recv(data, result=1).stdout
        self.assertIn('CDW0: 0x1: Controller Suspended', out)
        self.assertEqual(values(out, 'Controller State Attributes'),
                         ['0x1'])
        self.assertEqual(values(out, 'NVMe Controller State Size'),
                         [str((8 + 24) // 4)])
        self.assertEqual(values(out, 'Vendor Specific Size'), ['0'])

    def test_hex_values(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0)],
                                          [cq_state(**CQ0)]))
        out = self.recv(data, result=0x11).stdout
        self.assertIn('CDW0: 0x11: Controller Suspended', out)
        self.assertEqual(values(out, 'PRP Entry 1 (IOSQPRP1)'),
                         ['0x123456789000'])
        self.assertEqual(values(out, 'I/O Completion PRP Entry 1'),
                         ['0xabcdef000'])

    def test_queues(self):
        data = ctrl_state(nvme_ctrl_state(
            [sq_state(**SQ0), sq_state(**SQ1)],
            [cq_state(**CQ0), cq_state(**CQ1)]))
        out = self.recv(data).stdout
        self.assertEqual(values(out, 'Number of I/O Submission Queues'),
                         ['2'])
        self.assertEqual(values(out, 'Number of I/O Completion Queues'),
                         ['2'])
        self.assertEqual(values(out, 'Queue Size (IOSQQSIZE)'),
                         ['0x3f', '0x7f'])
        self.assertEqual(values(out, 'Identifier (IOSQQID)'), ['0x1', '0x2'])
        self.assertEqual(values(out, 'Completion Queue Identifier'),
                         ['0x1', '0x2'])
        self.assertEqual(values(out, 'Attributes (IOSQA)'), ['0x5', '0x2'])
        self.assertEqual(values(out, 'I/O Submission Queue Head Pointer'),
                         ['0x7', '0x10'])
        self.assertEqual(values(out, 'I/O Submission Queue Tail Pointer'),
                         ['0x9', '0x11'])
        self.assertEqual(values(out, 'I/O Completion Queue Size'),
                         ['0x3f', '0x1f'])
        self.assertEqual(values(out, 'I/O Completion Queue Identifier'),
                         ['0x1', '0x2'])
        self.assertEqual(
            values(out, 'I/O Completion Queue Head Pointer (IOCQHP)'),
            ['0x3', '0x0'])
        self.assertEqual(
            values(out, 'I/O Completion Queue Tail Pointer (IOCQTP)'),
            ['0x4', '0x1'])
        self.assertEqual(values(out, 'I/O Completion Queue Attributes'),
                         ['0x50007', '0x60002'])

    def test_attributes_decoded_verbose(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0),
                                           sq_state(**SQ1)],
                                          [cq_state(**CQ0),
                                           cq_state(**CQ1)]), csattr=1)
        out = self.recv(data, '-v').stdout
        self.assertIn('[0:0] : 0x1 Controller Suspended', out)
        self.assertIn('[2:1] : 0x2 Queue Priority (IOSQQPRIO)', out)
        self.assertIn('[0:0] : 0x1 Queue Physically Contiguous (IOSQPC)',
                      out)
        self.assertIn('[2:1] : 0x1 Queue Priority (IOSQQPRIO)', out)
        self.assertIn('[0:0] : 0x0 Queue NOT Physically Contiguous '
                      '(IOSQPC)', out)
        self.assertIn('[31:16] : 0x5 I/O Completion Queue Interrupt Vector '
                      '(IOCQIV)', out)
        self.assertIn('[31:16] : 0x6 I/O Completion Queue Interrupt Vector '
                      '(IOCQIV)', out)
        self.assertIn('[2:2] : 0x1 Slot 0 Phase Tag (S0PT)', out)
        self.assertIn('[2:2] : 0x0 Slot 0 Phase Tag (S0PT)', out)
        self.assertIn('[1:1] : 0x1 Interrupts Enabled (IOCQIEN)', out)
        self.assertIn('[0:0] : 0x1 Queue Physically Contiguous (IOCQPC)',
                      out)
        self.assertIn('[0:0] : 0x0 Queue NOT Physically Contiguous '
                      '(IOCQPC)', out)

    def test_no_nvme_controller_state(self):
        # CSVI 0 asks for no NVMe Controller State: NVMECSS is 0, and the
        # vendor specific data follows the header (Figure 431)
        data = ctrl_state(vsd=b'\xaa' * 64)
        out = self.recv(data).stdout
        self.assertEqual(values(out, 'NVMe Controller State Size'), ['0'])
        self.assertEqual(values(out, 'Vendor Specific Size'), ['16'])
        self.assertNotIn('NVMe Controller State Data Structure', out)
        self.assertNotIn('Number of I/O Submission Queues', out)

    @needs_json
    def test_no_nvme_controller_state_json(self):
        data = ctrl_state(vsd=b'\xaa' * 64)
        out = json.loads(self.recv(data, '-o', 'json').stdout)
        self.assertEqual(out['vendor specific size'], 16)
        self.assertNotIn('nvme controller state', out)

    def test_vendor_data_is_not_a_queue(self):
        # NIOSQ says 2, NVMECSS holds 1; vendor data follows
        nvmecs = nvme_ctrl_state([sq_state(**SQ0)], niosq=2)
        data = ctrl_state(nvmecs, vsd=sq_state(**SQ1))
        result = self.recv(data)
        self.assertIn('I/O Submission Queues truncated', result.stderr)
        self.assertEqual(values(result.stdout, 'Queue Size (IOSQQSIZE)'),
                         ['0x3f'])

    @needs_json
    def test_vendor_data_is_not_a_queue_json(self):
        nvmecs = nvme_ctrl_state([sq_state(**SQ0)], niosq=2)
        data = ctrl_state(nvmecs, vsd=sq_state(**SQ1))
        cs = json.loads(self.recv(data, '-o', 'json').stdout)[
            'nvme controller state']
        sq, = cs['io submission queue list']
        self.assertEqual(sq['io submission queue size'], SQ0['qsize'])

    def test_nvme_controller_state_version_1(self):
        # the I/O Submission Queue list starts at byte 60: the PRP Entry 1
        # fields are not 8 byte aligned
        data = ctrl_state(nvme_ctrl_state_v1(
            [sq_state(**SQ0), sq_state(**SQ1)], [cq_state(**CQ0)],
            cids=[0x1234, 0x5678], events=[EV0]))
        result = self.recv(data)
        out = result.stdout
        self.assertEqual(result.stderr, '')
        self.assertEqual(values(out, 'Version (VER)'), ['0x0', '0x1'])
        self.assertEqual(values(out, 'Number of Outstanding AER Commands'),
                         ['2'])
        self.assertEqual(values(out, 'Number of Pending Events to Report'),
                         ['1'])
        self.assertEqual(values(out, 'Admin Migration Attributes (AMA)'),
                         ['0x1'])
        self.assertEqual(values(out, 'Admin Queue Attributes (AQA)'),
                         ['0x3f001f'])
        self.assertEqual(values(out, 'Admin Submission Queue Base Address'),
                         ['0x1122334455667000'])
        self.assertEqual(values(out, 'Admin Submission Queue Head Pointer'),
                         ['0x2'])
        self.assertEqual(values(out, 'Admin Submission Queue Tail Pointer'),
                         ['0x3'])
        self.assertEqual(values(out, 'Admin Completion Queue Base Address'),
                         ['0x8877665544332000'])
        self.assertEqual(values(out, 'Admin Completion Queue Head Pointer'),
                         ['0x4'])
        self.assertEqual(values(out, 'Admin Completion Queue Tail Pointer'),
                         ['0x5'])
        self.assertEqual(values(out, 'Interrupt Mask (INTM)'),
                         ['0x80000001'])
        self.assertEqual(values(out, 'Controller Configuration (CC)'),
                         ['0x460001'])
        self.assertEqual(values(out, 'Controller Status (CSTS)'), ['0x9'])
        self.assertEqual(values(out, 'Number of I/O Submission Queues'),
                         ['2'])
        self.assertEqual(values(out, 'Number of I/O Completion Queues'),
                         ['1'])
        self.assertEqual(values(out, 'PRP Entry 1 (IOSQPRP1)'),
                         ['0x123456789000', '0x2000'])
        self.assertEqual(values(out, 'Queue Size (IOSQQSIZE)'),
                         ['0x3f', '0x7f'])
        self.assertEqual(values(out, 'I/O Submission Queue Tail Pointer'),
                         ['0x9', '0x11'])
        self.assertEqual(values(out, 'I/O Completion PRP Entry 1'),
                         ['0xabcdef000'])
        self.assertEqual(values(out, 'I/O Completion Queue Attributes'),
                         ['0x50007'])
        self.assertEqual(values(out, 'AER Command Identifier'),
                         ['0x1234', '0x5678'])
        self.assertEqual(values(out, 'Completion Queue Entry Dword 0'),
                         ['0x20001'])
        self.assertEqual(values(out, 'Completion Queue Entry Dword 1'),
                         ['0x12345678'])

    def test_nvme_controller_state_version_1_verbose(self):
        out = self.recv(ctrl_state(nvme_ctrl_state_v1()), '-v').stdout
        self.assertIn('[0:0] : 0x1 Slot 0 Phase Tag (S0PT)', out)
        self.assertIn('[27:16] : 0x3f Admin Completion Queue Size (ACQS)',
                      out)
        self.assertIn('[11:0] : 0x1f Admin Submission Queue Size (ASQS)',
                      out)

    @needs_json
    def test_nvme_controller_state_version_1_json(self):
        data = ctrl_state(nvme_ctrl_state_v1(
            [sq_state(**SQ0)], [cq_state(**CQ0), cq_state(**CQ1)],
            cids=[0x1234], events=[EV0, EV1]))
        cs = json.loads(self.recv(data, '-o', 'json').stdout)[
            'nvme controller state']
        self.assertEqual(list(cs), [
            'version',
            'number of outstanding aer commands',
            'number of pending events to report',
            'admin migration attributes',
            'admin queue attributes',
            'admin submission queue base address',
            'admin submission queue head pointer',
            'admin submission queue tail pointer',
            'admin completion queue base address',
            'admin completion queue head pointer',
            'admin completion queue tail pointer',
            'interrupt mask',
            'controller configuration',
            'controller status',
            'number of io submission queues',
            'number of io completion queues',
            'io submission queue list',
            'io completion queue list',
            'outstanding aer command list',
            'pending events to report list'])
        self.assertEqual(cs['version'], 1)
        self.assertEqual(cs['number of outstanding aer commands'], 1)
        self.assertEqual(cs['number of pending events to report'], 2)
        self.assertEqual(cs['admin migration attributes'], ADMIN['ama'])
        self.assertEqual(cs['admin queue attributes'], ADMIN['aqa'])
        self.assertEqual(cs['admin submission queue base address'],
                         ADMIN['asq'])
        self.assertEqual(cs['admin submission queue head pointer'],
                         ADMIN['asqhp'])
        self.assertEqual(cs['admin submission queue tail pointer'],
                         ADMIN['asqtp'])
        self.assertEqual(cs['admin completion queue base address'],
                         ADMIN['acq'])
        self.assertEqual(cs['admin completion queue head pointer'],
                         ADMIN['acqhp'])
        self.assertEqual(cs['admin completion queue tail pointer'],
                         ADMIN['acqtp'])
        self.assertEqual(cs['interrupt mask'], ADMIN['intm'])
        self.assertEqual(cs['controller configuration'], ADMIN['cc'])
        self.assertEqual(cs['controller status'], ADMIN['csts'])
        self.assertEqual(cs['number of io submission queues'], 1)
        self.assertEqual(cs['number of io completion queues'], 2)
        sq, = cs['io submission queue list']
        self.assertEqual(sq['io submission prp entry 1'], SQ0['prp1'])
        self.assertEqual(sq['io submission queue tail pointer'], SQ0['tp'])
        self.assertEqual([cq['io completion prp entry 1']
                          for cq in cs['io completion queue list']],
                         [CQ0['prp1'], CQ1['prp1']])
        self.assertEqual(cs['outstanding aer command list'],
                         [{'aer command identifier': 0x1234}])
        self.assertEqual(cs['pending events to report list'], [
            {'completion queue entry dword 0': EV0[0],
             'completion queue entry dword 1': EV0[1]},
            {'completion queue entry dword 0': EV1[0],
             'completion queue entry dword 1': EV1[1]}])

    def test_nvme_controller_state_version_1_header_truncated(self):
        # NVMECSS holds 8 of the 60 bytes of the header
        result = self.recv(ctrl_state(nvme_ctrl_state_v1()[:8]))
        self.assertEqual(values(result.stdout, 'Version (VER)'),
                         ['0x0', '0x1'])
        self.assertNotIn('Admin Queue Attributes', result.stdout)
        self.assertIn('NVMe Controller State Data Structure truncated',
                      result.stderr)

    @needs_json
    def test_nvme_controller_state_version_1_header_truncated_json(self):
        out = json.loads(self.recv(ctrl_state(nvme_ctrl_state_v1()[:8]),
                                   '-o', 'json').stdout)
        self.assertEqual(out['nvme controller state'], {'version': 1})

    def test_nvme_controller_state_version_1_lists_end_with_the_data(self):
        # the data ends 12 bytes into the second I/O Submission Queue
        # State: those bytes are not the Command Identifier that the
        # header says follows the queue lists
        nvmecs = nvme_ctrl_state_v1([sq_state(**SQ0), sq_state(**SQ1)],
                                    cids=[0x1234])
        nvmecs = nvmecs[:NVME_CTRL_STATE_V1_HDR_LEN + QUEUE_STATE_LEN + 12]
        result = self.recv(ctrl_state(nvmecs))
        self.assertIn('I/O Submission Queues truncated', result.stderr)
        self.assertIn('Outstanding AER Commands truncated', result.stderr)
        self.assertEqual(values(result.stdout, 'Queue Size (IOSQQSIZE)'),
                         ['0x3f'])
        self.assertEqual(values(result.stdout, 'AER Command Identifier'),
                         [])

    @needs_json
    def test_nvme_controller_state_version_1_lists_end_with_the_data_json(
            self):
        nvmecs = nvme_ctrl_state_v1([sq_state(**SQ0), sq_state(**SQ1)],
                                    cids=[0x1234])
        nvmecs = nvmecs[:NVME_CTRL_STATE_V1_HDR_LEN + QUEUE_STATE_LEN + 12]
        cs = json.loads(self.recv(ctrl_state(nvmecs), '-o', 'json').stdout)[
            'nvme controller state']
        self.assertEqual(cs['number of io submission queues'], 2)
        self.assertEqual(len(cs['io submission queue list']), 1)
        self.assertEqual(cs['number of outstanding aer commands'], 1)
        self.assertEqual(cs['outstanding aer command list'], [])

    def test_nvme_controller_state_version_1_pending_events_truncated(self):
        nvmecs = nvme_ctrl_state_v1(events=[EV0, EV1])
        nvmecs = nvmecs[:NVME_CTRL_STATE_V1_HDR_LEN + 8]
        result = self.recv(ctrl_state(nvmecs))
        self.assertIn('Pending Events truncated', result.stderr)
        self.assertEqual(values(result.stdout,
                                'Completion Queue Entry Dword 0'),
                         ['0x20001'])

    def test_nvme_controller_state_version_2_not_decoded(self):
        result = self.recv(ctrl_state(nvme_ctrl_state_v1(ver=2)))
        self.assertEqual(values(result.stdout, 'Version (VER)'),
                         ['0x0', '0x2'])
        self.assertNotIn('Admin Queue Attributes', result.stdout)
        self.assertNotIn('Number of I/O Submission Queues', result.stdout)
        self.assertIn('version 2 not decoded', result.stderr)

    @needs_json
    def test_nvme_controller_state_version_2_not_decoded_json(self):
        out = json.loads(self.recv(ctrl_state(nvme_ctrl_state_v1(ver=2)),
                                   '-o', 'json').stdout)
        self.assertEqual(out['nvme controller state'], {'version': 2})

    def test_submission_queues_truncated(self):
        nvmecs = nvme_ctrl_state([sq_state(**SQ0), sq_state(**SQ1)])
        data = ctrl_state(nvmecs)
        # only the first I/O Submission Queue State is read
        short = data[:CTRL_STATE_HDR_LEN + NVME_CTRL_STATE_HDR_LEN +
                     QUEUE_STATE_LEN]
        self.server.admin[OPC_MIGRATION_RECV] = data
        result = self.assertOk(self.nvme('lm', 'migration-recv', self.ctrl,
                                         '--sel=0', numd(short)))
        self.assertIn('I/O Submission Queues truncated', result.stderr)
        self.assertEqual(values(result.stdout, 'Queue Size (IOSQQSIZE)'),
                         ['0x3f'])

    @needs_json
    def test_json_submission_queues_truncated(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0),
                                           sq_state(**SQ1)]))
        # only the first I/O Submission Queue State is read
        short = data[:CTRL_STATE_HDR_LEN + NVME_CTRL_STATE_HDR_LEN +
                     QUEUE_STATE_LEN]
        self.server.admin[OPC_MIGRATION_RECV] = data
        result = self.assertOk(self.nvme('lm', 'migration-recv', self.ctrl,
                                         '--sel=0', numd(short), '-o',
                                         'json'))
        cs = json.loads(result.stdout)['nvme controller state']
        self.assertEqual(cs['number of io submission queues'], 2)
        sq, = cs['io submission queue list']
        self.assertEqual(sq['io submission queue size'], SQ0['qsize'])

    @needs_json
    def test_json_submission_queues(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0),
                                           sq_state(**SQ1)]), csattr=1)
        out = json.loads(self.recv(data, '-o', 'json').stdout)
        self.assertEqual(out['version'], 0)
        self.assertEqual(out['controller state attributes'], 1)
        self.assertEqual(out['nvme controller state size'],
                         (8 + 2 * 24) // 4)
        self.assertEqual(out['vendor specific size'], 0)
        cs = out['nvme controller state']
        self.assertEqual(cs['number of io submission queues'], 2)
        self.assertEqual(cs['number of io completion queues'], 0)
        self.assertEqual(cs['io completion queue list'], [])
        sqs = cs['io submission queue list']
        self.assertEqual(len(sqs), 2)
        for sq, want in zip(sqs, (SQ0, SQ1)):
            self.assertEqual(sq['io submission prp entry 1'], want['prp1'])
            self.assertEqual(sq['io submission queue size'], want['qsize'])
            self.assertEqual(sq['io submission queue identifier'],
                             want['qid'])
            self.assertEqual(sq['io completion queue identifier'],
                             want['cqid'])
            self.assertEqual(sq['io submission queue attributes'],
                             want['attr'])
            self.assertEqual(sq['io submission queue head pointer'],
                             want['hp'])
            self.assertEqual(sq['io submission queue tail pointer'],
                             want['tp'])

    @needs_json
    def test_json_completion_queues(self):
        data = ctrl_state(nvme_ctrl_state(cqs=[cq_state(**CQ0),
                                               cq_state(**CQ1)]))
        cs = json.loads(self.recv(data, '-o', 'json').stdout)[
            'nvme controller state']
        self.assertEqual(cs['io submission queue list'], [])
        cqs = cs['io completion queue list']
        self.assertEqual(len(cqs), 2)
        for cq, want in zip(cqs, (CQ0, CQ1)):
            self.assertEqual(cq['io completion prp entry 1'], want['prp1'])
            self.assertEqual(cq['io completion queue size'], want['qsize'])
            self.assertEqual(cq['io completion queue identifier'],
                             want['qid'])
            self.assertEqual(cq['io completion queue head pointer'],
                             want['hp'])
            self.assertEqual(cq['io completion queue tail pointer'],
                             want['tp'])
            self.assertEqual(cq['io completion queue attributes'],
                             want['attr'])

    @needs_json
    def test_json_completion_queues_after_submission_queues(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0)],
                                          [cq_state(**CQ0)]))
        cs = json.loads(self.recv(data, '-o', 'json').stdout)[
            'nvme controller state']
        cq, = cs['io completion queue list']
        self.assertEqual(cq['io completion prp entry 1'], CQ0['prp1'])
        self.assertEqual(cq['io completion queue size'], CQ0['qsize'])
        self.assertEqual(cq['io completion queue identifier'], CQ0['qid'])
        self.assertEqual(cq['io completion queue head pointer'], CQ0['hp'])
        self.assertEqual(cq['io completion queue tail pointer'], CQ0['tp'])
        self.assertEqual(cq['io completion queue attributes'], CQ0['attr'])

    def test_binary(self):
        data = ctrl_state(nvme_ctrl_state([sq_state(**SQ0)],
                                          [cq_state(**CQ0)]))
        out = self.recv(data, '-o', 'binary', encoding=None).stdout
        self.assertEqual(out, data)

    def test_decoded_in_sandbox(self):
        self.server.admin[OPC_MIGRATION_RECV] = ctrl_state(
            nvme_ctrl_state([sq_state(**SQ0)]))
        self.assertDecodedInSandbox('lm', 'migration-recv', self.ctrl,
                                    '--sel=0', '--numd=19')

    def test_version_1_decoded_in_sandbox(self):
        data = ctrl_state(nvme_ctrl_state_v1([sq_state(**SQ0)],
                                             cids=[0x1234], events=[EV0]))
        self.server.admin[OPC_MIGRATION_RECV] = data
        self.assertDecodedInSandbox('lm', 'migration-recv', self.ctrl,
                                    '--sel=0', numd(data))


class LmCdqFeatureTest(MockTestCase):

    def test_set(self):
        self.assertOk(self.nvme('lm', 'set-cdq', self.ctrl, '--cdqid=2',
                                '--hp=5'))
        cmd, = self.server.admin_cmds(OPC_SET_FEATURES)
        self.assertEqual(cmd.fid, FID_CTRL_DATA_QUEUE)
        # ETPT (31) clear, CDQID (15:00); HP
        self.assertEqual(cmd.cdw11, 2)
        self.assertEqual(cmd.cdw12, 5)

    def test_set_tail_pointer_trigger(self):
        self.assertOk(self.nvme('lm', 'set-cdq', self.ctrl, '--cdqid=2',
                                '--hp=5', '--tpt=7'))
        cmd, = self.server.admin_cmds(OPC_SET_FEATURES)
        self.assertEqual(cmd.cdw11, 1 << 31 | 2)
        self.assertEqual(cmd.cdw13, 7)

    def test_get(self):
        self.server.features[FID_CTRL_DATA_QUEUE] = struct.pack('<II', 5, 7)
        out = self.assertOk(self.nvme('lm', 'get-cdq', self.ctrl,
                                      '--cdqid=2')).stdout
        cmd, = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual(cmd.fid, FID_CTRL_DATA_QUEUE)
        self.assertEqual(cmd.cdw11, 2)
        self.assertIn('Head Pointer: 0x5', out)
        self.assertIn('Tail Pointer Trigger: 0x7', out)

    def test_get_reads_the_whole_data_structure(self):
        # the data structure of the feature is 512 bytes (Figure 511)
        self.server.features[FID_CTRL_DATA_QUEUE] = struct.pack('<II', 5, 7)
        self.assertOk(self.nvme('lm', 'get-cdq', self.ctrl, '--cdqid=2'))
        cmd, = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual(cmd.data_len, 512)

    @needs_json
    def test_get_json(self):
        self.server.features[FID_CTRL_DATA_QUEUE] = struct.pack('<II', 5, 7)
        out = json.loads(self.assertOk(self.nvme('lm', 'get-cdq', self.ctrl,
                                                 '--cdqid=2', '-o',
                                                 'json')).stdout)
        self.assertEqual(out, {'head_pointer': 5, 'tail_pointer_trigger': 7})

    def test_cdq_decoded_in_sandbox(self):
        self.assertDecodedInSandbox('lm', 'get-cdq', self.ctrl)


if __name__ == '__main__':
    main()
