#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 Micron Technology, Inc.
#
# Authors: Broc Going <bgoing@micron.com>
"""Tests for "nvme ocp internal-log -t host|controller|latency-monitor"
against a mocked controller.

Without -l and -s, internal-log reads the telemetry log and the C9h
Telemetry String Log from the drive, saves both, and decodes them; with
them it decodes the given files. The mock serves synthetic logs built by
tests/e2e/plugins/cmds_ocp/ocp_telemetry_layout.py and records every command,
so the tests can check how each log was requested as well as how it was
decoded. Event FIFO decoding has its own suite,
ocp_internal_log_event_fifo_mock_test.py.

Tests in this module verify:
  * Fetching: the host log's header read creates a new snapshot unless
    --host-generate=0 asks for the existing one, the body reads retain
    it, the deprecated host0 and host1 types warn and map onto
    --host-generate, the controller log is read from LID 08h and ignores
    --host-generate, both cover exactly the requested data areas, the
    string log is read with the OCP UUID index (or index 0 under --no-uuid), the saved files
    match what the drive returned, and fetch failures are reported.
  * Decoding a fetched log gives the same report as decoding the same
    bytes from files.
  * --print-only: the report on stdout is the one that is saved
    otherwise, for each data area and both log types, read with the same
    commands, without the progress messages and without writing any
    file; log files decode to stdout; --output-file is rejected.
  * The telemetry header, Reason Identifier, Data Area 1 header and SMART
    sections decode to the values in the log, for host and controller
    logs, with the Serial and Model Numbers as text, the OCP 2.8 Data
    Area 1 header fields left out of a log older than OCP 2.8, and a log
    ending inside the Data Area 1 header decodes no further.
  * Data Area 1 and 2 statistics: every descriptor field, each
    Statistic Information field from its own bits, names from the string
    log and the built-in table, string log tables and ASCII strings that
    do not lie within the string log left unread, a later entry naming
    an identifier whose first entry cannot be read, the bad block
    statistics and one too short for its fields, and the end-of-list
    identifier.
  * The statistics walk: statistics of different sizes and of none, the
    statistics size bounding it, a statistic running past that size
    being reported, and statistics running past the end of the log or
    outside their data area being rejected.
  * Context Statistic Descriptors (6Dh, 6Eh, 6Fh, 71h, and any statistic
    with the Context Index flag): the context data and each type's scope
    fields, the encapsulated statistics as records of their own, the OCP
    2.7 and 2.8 Context Data Sizes decoding alike, an invalid Context
    Data Size reported without changing where they start, a container
    too small for its context data, containers that nest, encapsulated
    statistics running past their container, and the end-of-list
    identifier inside one. Two containers are checked against a
    customer's example report, field for field.
  * Option handling: fetching a controller log the drive does not
    support failing, log files decoded without querying the drive, -t
    taken from a log file's ID and checked against it, the log
    ID check, telemetry and string logs shorter than their headers, files
    read whatever their names, invalid -a, -t and -o values, and -o json.
  * Data Areas 3 and 4: decoded under -a 3 and -a 4 only when Telemetry
    Log Info marks them partly or fully human readable, their statistics
    and FIFOs, Data Areas 1 and 2 decoding the same as under -a 2, and
    statistics outside Data Area 3, or in a Data Area 3 the log does not
    hold, being rejected.
  * The Latency Monitor Debug log page (CAh): read only when the C3h log
    page enables its human readable format (LMDLOG-1), from LID CAh with
    the OCP UUID index; a log file with LID CAh decoded as one, a -t
    naming another type refused; decoded with the Host-Initiated header
    layout and its data areas as a host log's; and the header values
    LMDLOG-4, TELDF-6, TELDF-7 and TELDF-73 fix checked.

Runs nowhere but Linux: libmock_nvme.so is an LD_PRELOAD shim.

Usage: python3 ocp_internal_log_mock_test.py <nvme-binary> <mock-lib>
"""
import itertools
import json
import os
import struct

from tests.cli.nvme_mock import (CNS_CTRL, CNS_UUID_LIST, FID_HOST_BEHAVIOR,
                                 LPA_TELEMETRY, NSID_ALL, OPC_GET_LOG_PAGE,
                                 OPC_SET_FEATURES, SC_INVALID_FIELD,
                                 host_behavior, main)
from tests.cli.cmds_ocp.ocp_mock_test import (MODES, STR_DA_EVENT_FIFO_INFO,
                                         STR_DA_STATS, TEXT_RULE,
                                         OCPController,
                                         OCPInternalLogTestBase, pack_id_ctrl,
                                         parse_text_report, text_fields,
                                         text_records)
from tests.e2e.plugins.cmds_ocp import ocp_c3_layout as c3
from tests.e2e.plugins.cmds_ocp import ocp_telemetry_layout as layout

# Get Log Page Log Specific Parameter for the host-initiated log.
LSP_RETAIN = 0
LSP_CREATE = 1

LPA_TELEMETRY_DA4 = 0x40
DA1_TIMESTAMP_MS = 1700000000123

# struct nvme_feat_host_behavior: 512 bytes, ETDAS at byte 1.

FETCH_TELEMETRY_MSG = 'Failed to fetch telemetry-log from the drive.'
FETCH_STRING_MSG = 'Failed to fetch string-log from the drive.'
NO_UUID_MSG = 'No OCP UUID index found'

FIFO_ID = layout.virtual_fifo_id(2, 0x21)
EVENTS_DA1 = [layout.virtual_fifo_event(FIFO_ID, 0x21),
              layout.event(layout.CLASS_PCIE, 0x31, b'\xA1\xA2\xA3\xA4')]
EVENTS_DA2 = [layout.event(layout.CLASS_NVME, 0x32, bytes(8))]


def telemetry_log(lid=layout.LID_TELEMETRY_HOST, **kwargs):
    kwargs.setdefault('fifos', {1: layout.Fifo(1, EVENTS_DA1),
                                2: layout.Fifo(2, EVENTS_DA2)})
    kwargs.setdefault('da1_stats', [layout.statistic(0x22, bytes(8))])
    kwargs.setdefault('da2_stats', [layout.statistic(0x23, bytes(8))])
    return layout.pack_telemetry(lid=lid, **kwargs)


def lm_debug_log(overlay=None, **kwargs):
    """A Latency Monitor Debug log page with the header values LMDLOG-4,
    TELDF-6, TELDF-7 and TELDF-73 give it, then @overlay."""
    fixed = {
        layout.HDR_BYTE_380: b'\x01',
        layout.DA1_START + layout.DA1_PROFILES_SUPPORTED: b'\xff\xff',
        layout.DA1_START + layout.DA1_LOG_ADDRESS: bytes([layout.LID_LM_DEBUG]),
    }
    return telemetry_log(lid=layout.LID_LM_DEBUG,
                         overlay={**fixed, **(overlay or {})}, **kwargs)


def string_log():
    return layout.pack_string_log(
        fifo_names={1: 'HOST FIFO', 2: 'PHYS FIFO 02'},
        event_strings={(layout.CLASS_VIRTUAL_FIFO, 0x21): 'VFIFO EVT'},
        vu_event_strings={(layout.CLASS_VIRTUAL_FIFO, FIFO_ID): 'VFIFO 2.33'})


def data_area_end(telemetry, da):
    last_block = layout.data_area_last_blocks(telemetry)[da - 1]
    return layout.HEADER_SIZE + last_block * layout.BLOCK_SIZE


class TestInternalLogFetch(OCPInternalLogTestBase):
    """Reading the logs from the drive."""

    def setUp(self):
        super().setUp()
        self.host = telemetry_log()
        self.ctrl_log = telemetry_log(lid=layout.LID_TELEMETRY_CTRL)
        self.strings = string_log()
        self.server.logs = {layout.LID_TELEMETRY_HOST: self.host,
                            layout.LID_TELEMETRY_CTRL: self.ctrl_log,
                            layout.LID_STRING_LOG: self.strings}

    def saved(self, suffix):
        with open(f'{self.out_prefix}-{suffix}.bin', 'rb') as f:
            return f.read()

    def assert_covers(self, reads, start, end):
        """@reads are back to back and span [@start, @end)."""
        offset = start
        for read in reads:
            self.assertEqual(read.lpo, offset, reads)
            offset += read.data_len
        self.assertEqual(offset, end, reads)

    def test_host_header_read_creates_a_snapshot(self):
        self.assertOk(self.run_internal_log())
        header = self.server.log_reads(layout.LID_TELEMETRY_HOST)[0]
        self.assertEqual((header.lsp, header.lpo, header.data_len),
                         (LSP_CREATE, 0, layout.HEADER_SIZE))

    def test_host_body_reads_retain_the_snapshot(self):
        """The body is read from the snapshot the header read created,
        not a new one per chunk."""
        for da in (1, 2):
            with self.subTest(data_area=da):
                self.assertOk(self.run_internal_log('-a', str(da)))
                body = self.server.log_reads(layout.LID_TELEMETRY_HOST)[1:]
                self.assertTrue(body)
                self.assertEqual({r.lsp for r in body}, {LSP_RETAIN})
                self.assert_covers(body, layout.HEADER_SIZE,
                                   data_area_end(self.host, da))
                self.assertEqual(self.saved('telemetry'),
                                 self.host[:data_area_end(self.host, da)])

    def host_header_lsp(self, *args):
        result = self.assertOk(self.run_internal_log(*args))
        reads = self.server.log_reads(layout.LID_TELEMETRY_HOST)
        self.assertEqual((reads[0].lpo, reads[0].data_len),
                         (0, layout.HEADER_SIZE))
        self.assertEqual({r.lsp for r in reads[1:]}, {LSP_RETAIN})
        self.assertEqual(self.saved('telemetry'),
                         self.host[:data_area_end(self.host, 1)])
        return reads[0].lsp, result

    def test_host_generate_selects_create_or_retain(self):
        for args, lsp in ((('--host-generate=0',), LSP_RETAIN),
                          (('-g', '0'), LSP_RETAIN),
                          (('-t', 'host', '-g', '0'), LSP_RETAIN),
                          (('--host-generate=1',), LSP_CREATE),
                          (('-g', '1'), LSP_CREATE),
                          (('-t', 'host'), LSP_CREATE)):
            with self.subTest(args=args):
                got, result = self.host_header_lsp(*args)
                self.assertEqual(got, lsp)
                self.assertNotIn('deprecated', result.stderr)

    def test_deprecated_host_types_warn_and_map_to_host_generate(self):
        for value, lsp, use in (
                ('host0', LSP_RETAIN,
                 "'--telemetry-type host --host-generate=0'"),
                ('host1', LSP_CREATE, "'--telemetry-type host'")):
            with self.subTest(telemetry_type=value):
                got, result = self.host_header_lsp('-t', value)
                self.assertEqual(got, lsp)
                self.assertIn(
                    f"WARNING: '--telemetry-type {value}' is deprecated and "
                    'will be removed in the next major version. Use '
                    f'{use} instead.', result.stderr)

    def test_deprecated_host_types_decode_like_host(self):
        host = self.decode(self.host, self.strings, '-a', '2')
        for value in ('host0', 'host1'):
            with self.subTest(telemetry_type=value):
                self.assertEqual(
                    self.decode(self.host, self.strings, '-a', '2',
                                '-t', value), host)

    def test_controller_log_ignores_host_generate(self):
        for value in ('0', '1'):
            with self.subTest(host_generate=value):
                self.assertOk(self.run_internal_log('-t', 'controller',
                                                    '-g', value))
                self.assertEqual(
                    self.server.log_reads(layout.LID_TELEMETRY_HOST), [])
                reads = self.server.log_reads(layout.LID_TELEMETRY_CTRL)
                self.assertEqual({r.lsp for r in reads}, {0})
                self.assert_covers(reads, 0, data_area_end(self.ctrl_log, 1))

    def test_controller_log_is_read_from_lid_08h(self):
        self.assertOk(self.run_internal_log('-t', 'controller', '-a', '2'))
        self.assertEqual(self.server.log_reads(layout.LID_TELEMETRY_HOST), [])
        reads = self.server.log_reads(layout.LID_TELEMETRY_CTRL)
        self.assertEqual({r.lsp for r in reads}, {0})
        self.assertEqual(reads[0].data_len, layout.HEADER_SIZE)
        self.assert_covers(reads, 0, data_area_end(self.ctrl_log, 2))
        self.assertEqual(self.saved('telemetry'), self.ctrl_log)

    def test_telemetry_is_read_without_a_namespace(self):
        self.assertOk(self.run_internal_log())
        reads = (self.server.log_reads(layout.LID_TELEMETRY_HOST)
                 + self.server.log_reads(layout.LID_TELEMETRY_CTRL))
        self.assertEqual({r.nsid for r in reads}, {0})

    def test_string_log_is_read_with_the_ocp_uuid_index(self):
        """The 432-byte header first, then the whole log its table sizes
        add up to, both with the OCP UUID's 1-based index in CDW14."""
        self.server.uuid_slot = 1
        self.assertOk(self.run_internal_log())
        reads = self.server.log_reads(layout.LID_STRING_LOG)
        self.assertEqual((reads[0].lpo, reads[0].data_len),
                         (0, layout.STR_HEADER_SIZE))
        self.assert_covers(reads[1:], 0, len(self.strings))
        self.assertEqual({r.nsid for r in reads}, {NSID_ALL})
        self.assertEqual({r.cdw14 & 0x7F for r in reads}, {2})
        self.assertEqual(self.saved('string'), self.strings)

    def test_no_uuid_reads_the_string_log_with_index_zero(self):
        self.server.uuid_slot = None
        for flag in ('--no-uuid', '-n'):
            with self.subTest(flag=flag):
                self.assertOk(self.run_internal_log(flag))
                self.assertEqual(
                    self.server.identifies(CNS_UUID_LIST), [])
                reads = self.server.log_reads(layout.LID_STRING_LOG)
                self.assertTrue(reads)
                self.assertEqual({r.cdw14 & 0x7F for r in reads}, {0})

    def test_missing_ocp_uuid_fails_the_string_log_fetch(self):
        self.server.uuid_slot = None
        result = self.run_internal_log()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(NO_UUID_MSG, result.stderr)
        self.assertIn(FETCH_STRING_MSG, result.stderr)
        self.assertEqual(self.server.log_reads(layout.LID_STRING_LOG), [])
        self.assertFalse(os.path.exists(self.report_path('json')))

    def test_failed_header_read_is_reported(self):
        self.server.logs[layout.LID_TELEMETRY_HOST] = SC_INVALID_FIELD
        result = self.run_internal_log()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(FETCH_TELEMETRY_MSG, result.stderr)
        self.assertEqual(self.server.log_reads(layout.LID_STRING_LOG), [])
        self.assertFalse(os.path.exists(self.report_path('json')))

    def test_fetched_logs_decode_like_the_same_files(self):
        for args in ((), ('-t', 'controller')):
            with self.subTest(args=args):
                fetched = self.decode(None, None, '-a', '2', *args)
                lid = (layout.LID_TELEMETRY_CTRL if args
                       else layout.LID_TELEMETRY_HOST)
                from_files = self.decode(self.server.logs[lid], self.strings,
                                         '-a', '2', *args,
                                         prefix=self.out_prefix + '-files')
                self.assertEqual(fetched, from_files)
                fifo = fetched['Data Area 1 Event FIFO info'][
                    'EVENT FIFO 1 - HOST FIFO']
                self.assertEqual(fifo[0]['VU Virtual FIFO String'],
                                 'VFIFO 2.33')


class HostBehaviorController(OCPController):
    """Keeps Host Behavior Support's ETDAS bit across commands."""

    def __init__(self, sock_path):
        super().__init__(sock_path)
        self.features[FID_HOST_BEHAVIOR] = host_behavior()

    @property
    def etdas(self):
        return bool(self.features[FID_HOST_BEHAVIOR][1])

    @etdas.setter
    def etdas(self, value):
        self.features[FID_HOST_BEHAVIOR] = host_behavior(etdas=int(value))


class TestInternalLogDataArea4(OCPInternalLogTestBase):
    """Data Area 4 is readable only while ETDAS is set."""

    controller_class = HostBehaviorController

    def setUp(self):
        super().setUp()
        self.host = telemetry_log()
        self.server.logs = {layout.LID_TELEMETRY_HOST: self.host,
                            layout.LID_STRING_LOG: string_log()}
        self.server.identify[CNS_CTRL] = pack_id_ctrl(
            LPA_TELEMETRY | LPA_TELEMETRY_DA4)

    def sequence(self):
        """Host Behavior writes and telemetry reads, in order."""
        return ['set' if c.opcode == OPC_SET_FEATURES else 'read'
                for c in self.server.commands
                if (c.opcode == OPC_SET_FEATURES
                    and c.fid == FID_HOST_BEHAVIOR)
                or (c.opcode == OPC_GET_LOG_PAGE
                    and c.lid == layout.LID_TELEMETRY_HOST)]

    def test_etdas_is_set_for_the_read_and_cleared_after(self):
        self.assertOk(self.run_internal_log('-a', '4'))
        sequence = self.sequence()
        self.assertEqual(sequence[0], 'set', sequence)
        self.assertEqual(sequence[-1], 'set', sequence)
        self.assertEqual(sequence.count('set'), 2, sequence)
        self.assertFalse(self.server.etdas)
        reads = self.server.log_reads(layout.LID_TELEMETRY_HOST)
        self.assertEqual(reads[-1].lpo + reads[-1].data_len,
                         data_area_end(self.host, 4))

    def test_etdas_already_set_is_left_alone(self):
        self.server.etdas = True
        self.assertOk(self.run_internal_log('-a', '4'))
        self.assertNotIn('set', self.sequence())
        self.assertTrue(self.server.etdas)

    def test_data_area_4_needs_extended_telemetry_support(self):
        """Without LPA bit 6 the controller has no Data Area 4 to read."""
        self.server.identify[CNS_CTRL] = pack_id_ctrl()
        result = self.run_internal_log('-a', '4')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Telemetry data area 4 not supported by device.',
                      result.stderr)
        self.assertEqual(self.sequence(), [])


class TestInternalLogPrintOnly(OCPInternalLogTestBase):
    """--print-only prints the report to stdout and writes no file. The
    runs use long options only, so that they make seeds for the device
    fuzz target (scripts/fuzz/nvme_fuzz/seeds.py)."""

    controller_class = HostBehaviorController

    # option sets of the fuzz target's entry, and the log each one reads
    OPTION_SETS = (((), layout.LID_TELEMETRY_HOST),
                   (('--data-area=2',), layout.LID_TELEMETRY_HOST),
                   (('--data-area=4',), layout.LID_TELEMETRY_HOST),
                   (('--telemetry-type=controller', '--data-area=3'),
                    layout.LID_TELEMETRY_CTRL))

    def setUp(self):
        super().setUp()
        self.strings = string_log()
        self.server.logs = {
            layout.LID_TELEMETRY_HOST: telemetry_log(),
            layout.LID_TELEMETRY_CTRL: telemetry_log(
                lid=layout.LID_TELEMETRY_CTRL),
            layout.LID_STRING_LOG: self.strings}
        self.server.identify[CNS_CTRL] = pack_id_ctrl(
            LPA_TELEMETRY | LPA_TELEMETRY_DA4)
        self.chdir_out_dir()
        # where the reports to compare with go, away from work_dir
        saved_dir = os.path.join(self.tmp, 'saved')
        os.mkdir(saved_dir)
        self.saved_prefix = os.path.join(saved_dir, 'report')

    def run_print_only(self, *args, telemetry=None, strings=None):
        cmd = ['--print-only']
        if telemetry is not None:
            cmd += ['--telemetry-log',
                    self.write_file('telemetry.bin', telemetry)]
        if strings is not None:
            cmd += ['--string-log', self.write_file('string.bin', strings)]
        self.server.commands.clear()
        return self.run_ocp('internal-log', *cmd, *args)

    def printed(self, *args, mode='json', **kwargs):
        """The report --print-only prints, parsed like decode()'s."""
        fmt = ('--output-format=json' if mode == 'json'
               else '--output-format=normal')
        result = self.assertOk(self.run_print_only(fmt, *args, **kwargs))
        if mode == 'text':
            return parse_text_report(result.stdout)
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            self.fail(f'stdout is not only the JSON report ({exc}): '
                      f'{result.stdout!r}')

    def assert_nothing_written(self):
        self.assertEqual(os.listdir(self.out_dir), [])
        self.assertEqual(os.listdir(self.work_dir), [])

    def sent(self):
        """The commands sent to the drive, without the sending process."""
        return [c._replace(pid=None) for c in self.server.commands]

    def test_printed_report_is_the_saved_report(self):
        for args, lid in self.OPTION_SETS:
            for mode in MODES:
                with self.subTest(args=args, mode=mode):
                    printed = self.printed(*args, mode=mode)
                    self.assert_nothing_written()
                    saved = self.decode(None, None, *args, mode=mode,
                                        prefix=self.saved_prefix)
                    self.assertEqual(printed, saved)
                    if mode == 'json':
                        self.assertEqual(
                            printed['Log Page Header']['LogIdentifier'],
                            f'0x{lid:02x}')

    def test_logs_are_read_like_without_it(self):
        """The same commands go to the drive as for a saved report."""
        for args, _ in self.OPTION_SETS:
            with self.subTest(args=args):
                self.printed(*args)
                printed = self.sent()
                self.decode(None, None, *args, prefix=self.saved_prefix)
                self.assertEqual(printed, self.sent())

    def test_progress_messages_are_left_out(self):
        result = self.assertOk(self.run_print_only('--output-format=normal'))
        for msg in ('Fetching', 'generated', 'Missing', 'Extracting',
                    'completed'):
            self.assertNotIn(msg, result.stdout)
        self.assertTrue(result.stdout.startswith(TEXT_RULE),
                        result.stdout[:200])

    def test_log_files_decode_to_stdout(self):
        """Nothing is sent to the drive, and the given files are left as
        they are."""
        telemetry = telemetry_log()
        printed = self.printed('--data-area=2', telemetry=telemetry,
                               strings=self.strings)
        self.assertEqual(self.server.commands, [])
        self.assertEqual(os.listdir(self.out_dir), [])
        self.assertEqual(sorted(os.listdir(self.work_dir)),
                         ['string.bin', 'telemetry.bin'])
        saved = self.decode(telemetry, self.strings, '--data-area=2',
                            prefix=self.saved_prefix)
        self.assertEqual(printed, saved)

    def test_output_file_is_rejected(self):
        result = self.run_print_only('--output-file', self.out_prefix)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('--print-only and --output-file are mutually '
                      'exclusive.', result.stderr)
        self.assertEqual(self.server.commands, [])
        self.assert_nothing_written()

    def test_failed_string_log_fetch_writes_nothing(self):
        self.server.logs[layout.LID_STRING_LOG] = SC_INVALID_FIELD
        result = self.run_print_only()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(FETCH_STRING_MSG, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assert_nothing_written()


# Padded with NULs, then spaces; the tab and the byte above 7Eh print as
# '.' in any locale.
SERIAL_NUMBER = b'SN-1234\tAB'.ljust(12, b'\0').ljust(
    layout.SERIAL_NUMBER_LEN, b' ')
MODEL_NUMBER = b'OCP TEST\xe9MODEL 2.8'.ljust(layout.MODEL_NUMBER_LEN, b' ')

# Data Area 1 header fields that were Reserved before OCP 2.8.
OCP_2_8_DA1_FIELDS = (
    'Telemetry Log Info', 'Log Address', 'PCI Vendor ID',
    'PCI Subsystem Vendor ID', 'Serial Number',
    'Data Area 3 Statistic Start', 'Data Area 3 Statistic Size',
    'Data Area 4 Statistic Start', 'Data Area 4 Statistic Size',
    'Model Number')


class TestInternalLogHeaders(OCPInternalLogTestBase):
    """The fixed-layout sections ahead of the statistics."""

    def _telemetry(self, lid=layout.LID_TELEMETRY_HOST, major_version=4):
        reason = layout.HDR_REASON_ID
        da1 = layout.DA1_START
        return telemetry_log(lid=lid, overlay={
            layout.HDR_IEEE_OUI: b'\x12\x34\x56',
            layout.HDR_BYTE_380: b'\x11\x22\x33\x44',
            reason + layout.REASON_ERROR_ID: bytes(range(64)),
            reason + layout.REASON_FILE_ID: struct.pack('<Q', 0x0102030405),
            reason + layout.REASON_LINE_NUMBER: struct.pack('<H', 0x1234),
            reason + layout.REASON_VALID_FLAGS: b'\x07',
            reason + layout.REASON_VU_EXTENSION: bytes(range(0x80, 0xA0)),
            da1 + layout.DA1_MAJOR_VERSION: struct.pack('<HH', major_version,
                                                        2),
            da1 + layout.DA1_TIMESTAMP: DA1_TIMESTAMP_MS.to_bytes(
                6, 'little') + b'\xA5\x5A',
            da1 + layout.DA1_PROFILES_SUPPORTED: b'\x03\x01',
            da1 + layout.DA1_TELEMETRY_LOG_INFO: b'\x02\x07',
            da1 + layout.DA1_STRING_LOG_SIZE: struct.pack('<Q', 0x1234),
            da1 + layout.DA1_PCI_VID: struct.pack('<HH', 0x1344, 0x1345),
            da1 + layout.DA1_SERIAL_NUMBER: SERIAL_NUMBER,
            da1 + layout.DA3_STAT_START: struct.pack('<QQQQ', 0x31, 0x32,
                                                     0x41, 0x42),
            da1 + layout.DA1_MODEL_NUMBER: MODEL_NUMBER,
            da1 + layout.DA1_SMART: b'\x05\x40\x01',
            da1 + layout.DA1_SMART_EXTENDED: b'\x10',
        })

    def _header_expected(self, telemetry):
        dalb = layout.data_area_last_blocks(telemetry)
        initiator = ('Controller' if telemetry[0] == layout.LID_TELEMETRY_CTRL
                     else 'Host')
        label = f'Telemetry {initiator}-Initiated Data Area {{}} Last Block'
        return {
            'LogIdentifier': f'0x{telemetry[0]:02x}',
            'IEEE OUI Identifier': '0x123456',
            label.format(1): f'0x{dalb[0]:04x}',
            label.format(2): f'0x{dalb[1]:04x}',
            label.format(3): f'0x{dalb[2]:04x}',
            label.format(4): f'0x{dalb[3]:x}',
        }

    _HOST_BYTES_380_383 = {
        'Telemetry Host-Initiated Scope': '0x11',
        'Telemetry Host-Initiated Data Generation Number': '0x22',
        'Telemetry Controller-Initiated Data Available': '0x33',
        'Telemetry Controller-Initiated Data Generation Number': '0x44',
    }
    _CTRL_BYTES_381_383 = {
        'Telemetry Controller-Initiated Scope': '0x22',
        'Telemetry Controller-Initiated Data Available': '0x33',
        'Telemetry Controller-Initiated Data Generation Number': '0x44',
    }

    # OCP 2.8 decodes bytes 7:0 of the 64 overlaid as the Error ID
    # (TELRI-1) and leaves bytes 63:8 Reserved (TELRI-7).
    _REASON_EXPECTED = {
        'Error ID': f'0x{int.from_bytes(bytes(range(8)), "little"):x}',
        'File ID': '0x102030405',
        'Line Number': '0x1234',
        'Valid Flags': '0x07',
        'VU Reason Extension': '0x' + layout.hex_upper(bytes(range(0x80,
                                                                   0xA0))),
    }

    def _da1_expected(self, telemetry):
        fifo1, fifo2 = layout.fifo_table(telemetry)[:2]
        return {
            'Major Version': '0x0004',
            'Minor Version': '0x0002',
            'Timestamp': '2023-11-14D|22:13:20:123',
            'Number Telemetry Profiles Supported': '0x03',
            'Telemetry Profile Selected': '0x01',
            'Telemetry Log Info': '0x02',
            'Log Address': '0x07',
            'Telemetry String Log Size': '0x1234',
            'PCI Vendor ID': '0x1344',
            'PCI Subsystem Vendor ID': '0x1345',
            'Serial Number': 'SN-1234.AB',
            'Data Area 3 Statistic Start': '0x31',
            'Data Area 3 Statistic Size': '0x32',
            'Data Area 4 Statistic Start': '0x41',
            'Data Area 4 Statistic Size': '0x42',
            'Event FIFO 1 Data Area': '0x01',
            'Event FIFO 1 Start': f'0x{fifo1.start_dw:x}',
            'Event FIFO 1 Size': f'0x{fifo1.size_dw:x}',
            'Event FIFO 2 Data Area': '0x02',
            'Event FIFO 2 Start': f'0x{fifo2.start_dw:x}',
            'Event FIFO 2 Size': f'0x{fifo2.size_dw:x}',
            'Event FIFO 3 Data Area': '0x00',
            'Model Number': 'OCP TEST.MODEL 2.8',
        }

    def _sections(self, report):
        """(header, reason, DA1 header, SMART, SMART extended) fields."""
        if isinstance(report, dict):
            header = dict(report['Log Page Header'])
            reason = header.pop('Reason Identifier')
            da1 = dict(report['Telemetry Host-Initiated Data Block 1'])
            smart = da1.pop('SMART / Health Information Log(LID-02h)')
            smart_ext = da1.pop('SMART / Health Information Extended(LID-C0h)')
            return header, reason, da1, smart, smart_ext
        return tuple(text_fields(self.section(report, title)) for title in (
            'Log Page Header', 'Reason Identifier',
            'Telemetry Host-Initiated Data Block 1',
            'SMART / Health Information Log(LID-02h)',
            'SMART / Health Information Extended(LID-C0h)'))

    def assertSubset(self, expected, actual):
        for key, value in expected.items():
            with self.subTest(field=key):
                self.assertIn(key, actual)
                self.assertEqual(actual[key], value)

    def test_host_log_sections(self):
        telemetry = self._telemetry()
        for mode in MODES:
            with self.subTest(mode=mode):
                header, reason, da1, smart, smart_ext = self._sections(
                    self.decode(telemetry, string_log(), mode=mode))
                self.assertSubset({**self._header_expected(telemetry),
                                   **self._HOST_BYTES_380_383}, header)
                self.assertSubset(self._REASON_EXPECTED, reason)
                self.assertSubset(self._da1_expected(telemetry), da1)
                self.assertSubset({'Critical Warning': '0x05',
                                   'Composite Temperature': '0x0140'}, smart)
                self.assertSubset({'Physical Media Units Written': '0x10'},
                                  smart_ext)

    def test_reserved_fields_are_not_reported(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                for fields in self._sections(
                        self.decode(self._telemetry(), string_log(),
                                    mode=mode)):
                    self.assertEqual(
                        [k for k in fields if 'Reserved' in k], [])

    def test_log_before_ocp_2_8_omits_the_ocp_2_8_fields(self):
        """A Major Version below 4 leaves out the fields OCP 2.8 defines
        in formerly Reserved bytes, whatever those bytes hold."""
        telemetry = self._telemetry(major_version=3)
        expected = {k: v for k, v in self._da1_expected(telemetry).items()
                    if k not in OCP_2_8_DA1_FIELDS}
        expected['Major Version'] = '0x0003'
        for mode in MODES:
            with self.subTest(mode=mode):
                da1 = self._sections(self.decode(telemetry, string_log(),
                                                 mode=mode))[2]
                self.assertSubset(expected, da1)
                for key in OCP_2_8_DA1_FIELDS:
                    self.assertNotIn(key, da1)

    def test_log_before_ocp_2_8_has_a_64_byte_error_id(self):
        """A Major Version below 4 decodes bytes 63:0 of the Reason
        Identifier as the Error ID."""
        telemetry = self._telemetry(major_version=3)
        expected = {**self._REASON_EXPECTED,
                    'Error ID': '0x' + layout.hex_upper(bytes(range(64)))}
        for mode in MODES:
            with self.subTest(mode=mode):
                reason = self._sections(self.decode(telemetry, string_log(),
                                                    mode=mode))[1]
                self.assertSubset(expected, reason)

    def test_controller_log_sections(self):
        telemetry = self._telemetry(layout.LID_TELEMETRY_CTRL)
        for mode in MODES:
            with self.subTest(mode=mode):
                header, reason, da1, _, _ = self._sections(self.decode(
                    telemetry, string_log(), '-t', 'controller', mode=mode))
                self.assertSubset({**self._header_expected(telemetry),
                                   **self._CTRL_BYTES_381_383}, header)
                self.assertNotIn('Telemetry Host-Initiated Scope', header)
                self.assertSubset(self._REASON_EXPECTED, reason)
                self.assertSubset(self._da1_expected(telemetry), da1)

    def test_log_cut_inside_the_data_area_1_header(self):
        """A log that ends inside the Data Area 1 header decodes as far as
        its own header; the Data Area 1 sections it declares are not in
        the file."""
        telemetry = telemetry_log()[:layout.DA1_START +
                                    layout.DA1_HEADER_SIZE - 1]
        report = self.decode(telemetry, string_log())
        self.assertIn('Log Page Header', report)
        for title in ('Telemetry Host-Initiated Data Block 1',
                      STR_DA_STATS.format(1),
                      STR_DA_EVENT_FIFO_INFO.format(1)):
            self.assertNotIn(title, report)
        titles = [name for name, _ in self.decode(telemetry, string_log(),
                                                  mode='text')]
        self.assertIn('Reason Identifier', titles)
        self.assertNotIn('SMART / Health Information Log(LID-02h)', titles)
        self.assertFalse([t for t in titles if t.startswith('EVENT FIFO ')])

    def test_telemetry_type_comes_from_the_log(self):
        """Without -t, a log file is decoded as the type its Log
        Identifier names."""
        for lid, dump, expected, absent in (
                (layout.LID_TELEMETRY_HOST, 'Host', self._HOST_BYTES_380_383,
                 'Telemetry Controller-Initiated Scope'),
                (layout.LID_TELEMETRY_CTRL, 'Controller',
                 self._CTRL_BYTES_381_383,
                 'Telemetry Host-Initiated Scope')):
            for mode in MODES:
                with self.subTest(lid=lid, mode=mode):
                    report, output = self.decode_with_output(
                        self._telemetry(lid), string_log(), mode=mode)
                    self.assertIn(f'Extracting Telemetry {dump} Dump', output)
                    header = self._sections(report)[0]
                    self.assertSubset(expected, header)
                    self.assertNotIn(absent, header)


def stat_expected(stat_id, name, size_dw, behavior=0, context_index=0,
                  host_hint=0, info_reserved=0, nsid=0, valid=0, nsid_15_0=0):
    return {
        'Statistics Identifier': f'0x{stat_id:x}',
        'Statistic Identifier String': name,
        'Statistics Info Behavior Type': f'0x{behavior:x}',
        'Statistics Info Context Index': f'0x{context_index:x}',
        'Statistics Info Host Hint Type': f'0x{host_hint:x}',
        'Statistics Info Reserved': f'0x{info_reserved:x}',
        'Namespace Identifier': f'0x{nsid:x}',
        'Namespace Information Valid': f'0x{valid:x}',
        'Statistic Data Size': f'0x{size_dw:x}',
        'Namespace Identifier[15:0]': f'0x{nsid_15_0:x}',
    }


def leaf_expected(stat_id, name, data=b'', **stat):
    """A statistic whose data is printed undecoded."""
    return {**stat_expected(stat_id, name, len(data) // layout.DWORD, **stat),
            'Statistic Specific Data': layout.hex_upper(data)}


# One context per Context Statistic Descriptor type. The NSID needs the
# 32 bits only 6Dh's context field has.
CONTEXTS = {
    layout.STAT_NAMESPACE_ID_CONTEXT: layout.namespace_id_context(0x12345678),
    layout.STAT_CONTROLLER_ID_CONTEXT: layout.controller_id_context(0x0102),
    layout.STAT_QUEUE_ID_CONTEXT: layout.queue_id_context(0x0304, 0x0506),
    layout.STAT_FDP_CONTEXT: layout.fdp_context(0x0708),
}
CONTEXT_NAMES = {
    layout.STAT_NAMESPACE_ID_CONTEXT:
        'Namespace ID Context Statistic Descriptor',
    layout.STAT_CONTROLLER_ID_CONTEXT:
        'Controller ID Context Statistic Descriptor',
    layout.STAT_QUEUE_ID_CONTEXT: 'Queue ID Context Statistic Descriptor',
    layout.STAT_FDP_CONTEXT: 'FDP Context Descriptor',
}
# (name, offset, size) of each scope field, offsets into the context data.
SCOPE_FIELDS = {
    layout.STAT_NAMESPACE_ID_CONTEXT: [('Namespace ID', 4, 4)],
    layout.STAT_CONTROLLER_ID_CONTEXT: [('Controller ID', 6, 2)],
    layout.STAT_QUEUE_ID_CONTEXT: [('Controller ID', 4, 2),
                                   ('Queue ID', 6, 2)],
    layout.STAT_FDP_CONTEXT: [('Reclaim Unit Handle', 6, 2)],
}

# What the decoder reports on statistics it cannot decode as laid out.
STAT_ERRORS = ('Invalid statistic', 'Context Statistic 0x')


def context_expected(stat_id, name, context, encapsulated=(),
                     context_index=1, **stat):
    """A decoded Context Statistic Descriptor: its @context data, the
    scope fields of the defined types, and the @encapsulated
    statistics' expected records. Its data size spans the context data
    and every encapsulated descriptor."""
    size_dw = len(context) // layout.DWORD + sum(
        layout.STAT_DESCRIPTOR_SIZE // layout.DWORD
        + int(e['Statistic Data Size'], 16) for e in encapsulated)
    context_size, reserved = struct.unpack_from('<HH', context)
    expected = {
        **stat_expected(stat_id, name, size_dw, context_index=context_index,
                        **stat),
        'Context Data Size': f'0x{context_size:x}',
        'Context Data Reserved': f'0x{reserved:x}',
        'Context Scope': layout.hex_upper(context[4:8]),
    }
    if stat_id in SCOPE_FIELDS:
        expected['Context Scope Fields'] = [
            scope_field_expected(context, *field)
            for field in SCOPE_FIELDS[stat_id]]
    expected['Encapsulated Statistic Descriptors'] = list(encapsulated)
    return expected


def scope_field_expected(context, name, offset, size):
    value = int.from_bytes(context[offset:offset + size], 'little')
    return {
        'Scope Field String': name,
        'Scope Field Offset': f'0x{offset:x}',
        'Scope Field Size': f'0x{size:x}',
        'Scope Field Value': f'0x{value:x}',
    }


XOR_RECOVERY = layout.statistic(0x22, b'12345678')
XOR_RECOVERY_EXPECTED = leaf_expected(0x22, 'XOR Recovery Count', b'12345678')

INNER = [layout.statistic(0x01, bytes.fromhex('0A0B0C0D')),
         layout.statistic(0x04, bytes(range(12)), behavior=1, nsid=5,
                          ns_valid=True)]
INNER_EXPECTED = [
    leaf_expected(0x01, 'Outstanding Admin Commands',
                  bytes.fromhex('0A0B0C0D')),
    leaf_expected(0x04, 'Active Namespaces', bytes(range(12)), behavior=1,
                  nsid=5, valid=1),
]


class TestInternalLogStatistics(OCPInternalLogTestBase):
    """parse_statistics() and parse_statistic()."""

    def statistics(self, telemetry, strings, *args, mode='json', da=1):
        return self.statistics_with_output(telemetry, strings, *args,
                                           mode=mode, da=da)[0]

    def statistics_with_output(self, telemetry, strings, *args, mode='json',
                               da=1):
        report, output = self.decode_with_output(telemetry, strings, *args,
                                                 mode=mode)
        section = self.section(report, STR_DA_STATS.format(da))
        return (section if mode == 'json' else text_records(section)), output

    def assert_statistics(self, da1_stats, expected, strings=None,
                          errors=(), **kwargs):
        """Decode @da1_stats in both modes, expecting the records in
        @expected, and each of @errors reported, or no error at all."""
        telemetry = layout.pack_telemetry(da1_stats=da1_stats, **kwargs)
        for mode in MODES:
            with self.subTest(mode=mode):
                got, output = self.statistics_with_output(
                    telemetry, strings or layout.pack_string_log(),
                    mode=mode)
                self.assertEqual(got, expected)
                self.assertEqual(json.dumps(got), json.dumps(expected),
                                 'fields are out of order')
                for error in errors:
                    self.assertIn(error, output)
                if not errors:
                    for marker in STAT_ERRORS:
                        self.assertNotIn(marker, output)

    def test_descriptor_fields(self):
        stat = layout.statistic(0x01, bytes.fromhex('0102030405060708'),
                                behavior=3, host_hint=2, info_reserved=1,
                                nsid=0x45, ns_valid=True, nsid_15_0=0x1234)
        self.assert_statistics([stat], [{
            **stat_expected(0x01, 'Outstanding Admin Commands', 2,
                            behavior=3, host_hint=2, info_reserved=1,
                            nsid=0x45, valid=1, nsid_15_0=0x1234),
            'Statistic Specific Data': '0102030405060708',
        }])

    def test_statistic_information_fields(self):
        """Behavior Type, Host Hint Type and the reserved bit each come
        from their own bits of Statistic Information, with every other
        field left clear."""
        fields = [{'behavior': 0xF}, {'host_hint': 3}, {'info_reserved': 1}]
        self.assert_statistics(
            [layout.statistic(0x01, bytes(4), **f) for f in fields],
            [leaf_expected(0x01, 'Outstanding Admin Commands', bytes(4), **f)
             for f in fields])

    def test_names_from_the_string_log_and_the_built_in_table(self):
        """The string log names a statistic first; identifiers up to 83h
        fall back to the spec's names, and others stay unnamed."""
        ids = {
            0x0022: 'XOR Recovery Count',
            0x0023: 'CUSTOM UREC',
            0x006C: 'Proactive Bad Die Retirement',
            0x0070: 'Host Trim LBA Request Count (Non-persistent)',
            0x0072: 'Estimated Cold Data Percentage',
            0x0083: 'GC Writes',
            0x0084: '',
            0x8001: 'VENDOR STAT',
            0x8002: '',
        }
        strings = layout.pack_string_log(stat_strings={
            0x0023: 'CUSTOM UREC', 0x8001: 'VENDOR STAT'})
        self.assert_statistics(
            [layout.statistic(i, b'\xAB\xCD\xEF\x01') for i in ids],
            [{**stat_expected(i, name, 1),
              'Statistic Specific Data': 'ABCDEF01'}
             for i, name in ids.items()], strings)

    def _assert_stat_names(self, overlay, names):
        strings = layout.pack_string_log(
            stat_strings={0x0023: 'CUSTOM UREC', 0x8001: 'VENDOR STAT'},
            overlay=overlay)
        self.assert_statistics(
            [layout.statistic(i, bytes(4)) for i in names],
            [{**stat_expected(i, name, 1), 'Statistic Specific Data': '00000000'}
             for i, name in names.items()], strings)

    def test_out_of_bounds_string_table_falls_back_to_the_spec_names(self):
        """A Statistics Identifier String Table or ASCII table that does
        not lie within the string log is not read: identifiers up to 6Fh
        keep the spec's names and the rest stay unnamed. 2^28 DWORDs is
        far enough past the file to fault, and 2^62 + 4 DWORDs wraps to
        16 bytes when scaled."""
        names = {0x0022: 'XOR Recovery Count',
                 0x0023: 'Uncorrectable Read Error Count',
                 0x8001: ''}
        for field, value in ((layout.STR_SITS, 1 << 28),
                             (layout.STR_SITSZ, (1 << 62) + 4),
                             (layout.STR_ASCTS, 1 << 28),
                             (layout.STR_ASCTSZ, (1 << 62) + 4)):
            with self.subTest(field=field, value=value):
                self._assert_stat_names({field: struct.pack('<Q', value)},
                                        names)

    def test_ascii_offset_past_the_ascii_table(self):
        """Only the entry with the bad offset loses its string-log name;
        its table neighbour keeps its own."""
        second_entry = layout.STR_HEADER_SIZE + layout.STR_ENTRY_SIZE
        self._assert_stat_names(
            {second_entry + 4: struct.pack('<Q', 1 << 28)},
            {0x0023: 'CUSTOM UREC', 0x8001: ''})

    def test_unreadable_entry_defers_to_a_later_one(self):
        """An identifier listed twice whose first entry's ASCII string is
        not readable takes its name from the second entry."""
        first_entry = layout.STR_HEADER_SIZE
        self._assert_stat_names(
            {first_entry: struct.pack('<H', 0x8001),
             first_entry + 4: struct.pack('<Q', 1 << 28)},
            {0x0023: 'Uncorrectable Read Error Count',
             0x8001: 'VENDOR STAT'})

    def test_bad_block_statistics(self):
        """Max die, max NAND channel and min NAND channel bad blocks carry
        a percentage byte and a raw count at byte 2. The printers format
        them with different widths, so only the numbers are compared."""
        keys = {
            0x1B: ('Worst die % of bad blocks',
                   'Worst die raw number of bad blocks'),
            0x1C: ('Worst NAND channel % of bad blocks',
                   'Worst NAND channel number of bad blocks'),
            0x1D: ('Best NAND channel % of bad blocks',
                   'Best NAND channel number of bad blocks'),
        }
        telemetry = layout.pack_telemetry(da1_stats=[
            layout.statistic(i, bytes([i, 0]) + struct.pack('<H', 0x1200 + i))
            for i in keys])
        for mode in MODES:
            with self.subTest(mode=mode):
                stats = self.statistics(telemetry, layout.pack_string_log(),
                                        mode=mode)
                self.assertEqual(len(stats), len(keys))
                for stat, (stat_id, (percent, raw)) in zip(stats,
                                                           keys.items()):
                    with self.subTest(stat_id=stat_id):
                        self.assertNotIn('Statistic Specific Data', stat)
                        self.assertEqual(int(stat[percent], 16), stat_id)
                        self.assertEqual(int(stat[raw], 16), 0x1200 + stat_id)

    def test_bad_block_statistic_without_data(self):
        """A bad block statistic too short for its fields is printed as
        undecoded data rather than read past its end."""
        self.assert_statistics(
            [layout.statistic(0x1B), XOR_RECOVERY],
            [leaf_expected(0x1B, 'Max Die Bad Block'),
             XOR_RECOVERY_EXPECTED])

    def test_customer_queue_id_context(self):
        """A Queue ID Context Statistic Descriptor as a drive reports it,
        with a Context Data Size equal to its Statistic Data Size. The
        encapsulated descriptors still start after the two Dwords of
        context data."""
        inner = layout.statistic(0x07, bytes.fromhex('08000000'), behavior=5)
        stat = layout.context_statistic(
            layout.STAT_QUEUE_ID_CONTEXT,
            layout.queue_id_context(1, 3, context_data_size=5), [inner],
            behavior=2)
        self.assert_statistics([stat], [{
            'Statistics Identifier': '0x6f',
            'Statistic Identifier String':
                'Queue ID Context Statistic Descriptor',
            'Statistics Info Behavior Type': '0x2',
            'Statistics Info Context Index': '0x1',
            'Statistics Info Host Hint Type': '0x0',
            'Statistics Info Reserved': '0x0',
            'Namespace Identifier': '0x0',
            'Namespace Information Valid': '0x0',
            'Statistic Data Size': '0x5',
            'Namespace Identifier[15:0]': '0x0',
            'Context Data Size': '0x5',
            'Context Data Reserved': '0x0',
            'Context Scope': '01000300',
            'Context Scope Fields': [
                {'Scope Field String': 'Controller ID',
                 'Scope Field Offset': '0x4',
                 'Scope Field Size': '0x2',
                 'Scope Field Value': '0x1'},
                {'Scope Field String': 'Queue ID',
                 'Scope Field Offset': '0x6',
                 'Scope Field Size': '0x2',
                 'Scope Field Value': '0x3'},
            ],
            'Encapsulated Statistic Descriptors': [{
                'Statistics Identifier': '0x7',
                'Statistic Identifier String': 'Internal Write Queue Depth',
                'Statistics Info Behavior Type': '0x5',
                'Statistics Info Context Index': '0x0',
                'Statistics Info Host Hint Type': '0x0',
                'Statistics Info Reserved': '0x0',
                'Namespace Identifier': '0x0',
                'Namespace Information Valid': '0x0',
                'Statistic Data Size': '0x1',
                'Namespace Identifier[15:0]': '0x0',
                'Statistic Specific Data': '08000000',
            }],
        }])

    def test_customer_vendor_context(self):
        """A vendor unique statistic with the Context Index flag set is a
        Context Statistic Descriptor too. Its scope has no defined fields,
        so only the raw scope is printed."""
        inner = layout.statistic(0x9005, bytes.fromhex('2A000000'),
                                 behavior=4)
        stat = layout.context_statistic(
            0x9100, layout.context_data(bytes.fromhex('03000000'), 5),
            [inner], behavior=1)
        self.assert_statistics([stat], [{
            'Statistics Identifier': '0x9100',
            'Statistic Identifier String': '',
            'Statistics Info Behavior Type': '0x1',
            'Statistics Info Context Index': '0x1',
            'Statistics Info Host Hint Type': '0x0',
            'Statistics Info Reserved': '0x0',
            'Namespace Identifier': '0x0',
            'Namespace Information Valid': '0x0',
            'Statistic Data Size': '0x5',
            'Namespace Identifier[15:0]': '0x0',
            'Context Data Size': '0x5',
            'Context Data Reserved': '0x0',
            'Context Scope': '03000000',
            'Encapsulated Statistic Descriptors': [{
                'Statistics Identifier': '0x9005',
                'Statistic Identifier String': '',
                'Statistics Info Behavior Type': '0x4',
                'Statistics Info Context Index': '0x0',
                'Statistics Info Host Hint Type': '0x0',
                'Statistics Info Reserved': '0x0',
                'Namespace Identifier': '0x0',
                'Namespace Information Valid': '0x0',
                'Statistic Data Size': '0x1',
                'Namespace Identifier[15:0]': '0x0',
                'Statistic Specific Data': '2A000000',
            }],
        }])

    def test_context_descriptor_names(self):
        """Context Statistic Descriptors are named like any statistic: by
        the string log first, else by the spec's names."""
        custom = 'CUSTOM CNTLID CONTEXT'
        string_logs = (
            (None, {}),
            (layout.pack_string_log(stat_strings={
                layout.STAT_CONTROLLER_ID_CONTEXT: custom}),
             {layout.STAT_CONTROLLER_ID_CONTEXT: custom}),
        )
        for strings, overrides in string_logs:
            with self.subTest(string_log=bool(overrides)):
                names = {**CONTEXT_NAMES, **overrides}
                self.assert_statistics(
                    [layout.context_statistic(i, c)
                     for i, c in CONTEXTS.items()],
                    [context_expected(i, names[i], c)
                     for i, c in CONTEXTS.items()],
                    strings)

    def test_context_descriptors_decode(self):
        """Each type's context data comes out with its scope fields, and
        the statistics it encapsulates as records of their own under it.
        The container's Statistic Data Size spans all of that, so the
        statistic after the last container decodes."""
        values = {
            layout.STAT_NAMESPACE_ID_CONTEXT: ['0x12345678'],
            layout.STAT_CONTROLLER_ID_CONTEXT: ['0x102'],
            layout.STAT_QUEUE_ID_CONTEXT: ['0x304', '0x506'],
            layout.STAT_FDP_CONTEXT: ['0x708'],
        }
        stats, expected = [], []
        for stat_id, context in CONTEXTS.items():
            stats.append(layout.context_statistic(stat_id, context, INNER))
            fields = context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                      context, INNER_EXPECTED)
            self.assertEqual([f['Scope Field Value']
                              for f in fields['Context Scope Fields']],
                             values[stat_id])
            self.assertEqual(len(fields['Encapsulated Statistic Descriptors']),
                             len(INNER))
            expected.append(fields)
        stats.append(XOR_RECOVERY)
        expected.append(XOR_RECOVERY_EXPECTED)
        self.assert_statistics(stats, expected)

    def test_context_data_size_of_either_revision(self):
        """OCP 2.7 sets Context Data Size to 2h, the context data alone;
        OCP 2.8 sets it to the Statistic Data Size, the whole container.
        Either way the encapsulated descriptors start after the two Dwords
        of context data and run to the end of the container, so the
        statistic after it decodes."""
        stat_id = layout.STAT_FDP_CONTEXT
        size_dw = (len(CONTEXTS[stat_id])
                   + sum(len(stat) for stat in INNER)) // layout.DWORD
        for revision, context_data_size in (
                ('2.7', layout.CONTEXT_DATA_DWORDS), ('2.8', size_dw)):
            with self.subTest(revision=revision):
                context = layout.fdp_context(0x0708, context_data_size)
                expected = context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                            context, INNER_EXPECTED)
                self.assertEqual(expected['Statistic Data Size'],
                                 f'0x{size_dw:x}')
                self.assert_statistics(
                    [layout.context_statistic(stat_id, context, INNER),
                     XOR_RECOVERY],
                    [expected, XOR_RECOVERY_EXPECTED])

    def test_context_identifier_without_the_flag(self):
        """6Dh-6Fh and 71h are Context Statistic Descriptors even with the
        Context Index flag clear."""
        for stat_id, context in CONTEXTS.items():
            with self.subTest(stat_id=stat_id):
                self.assert_statistics(
                    [layout.context_statistic(stat_id, context, INNER,
                                              context_index=False)],
                    [context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                      context, INNER_EXPECTED,
                                      context_index=0)])

    def test_invalid_context_data_size(self):
        """A Context Data Size of 0, or one larger than the Statistic Data
        Size, is reported; the encapsulated descriptors still follow the
        two Dwords of context data."""
        stat_id = layout.STAT_CONTROLLER_ID_CONTEXT
        for size in (0, 0x40, 0xFFFF):
            with self.subTest(context_data_size=size):
                context = layout.controller_id_context(0x0102, size)
                self.assert_statistics(
                    [layout.context_statistic(stat_id, context, INNER),
                     XOR_RECOVERY],
                    [context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                      context, INNER_EXPECTED),
                     XOR_RECOVERY_EXPECTED],
                    errors=[f'Context Statistic 0x6e: Context Data Size '
                            f'0x{size:x} is outside 1 to 0xa'])

    def test_context_statistic_too_small_for_its_context(self):
        """A Context Statistic Descriptor of fewer than two Dwords cannot
        hold its context data: that is reported, its data printed
        undecoded, and the walk goes on after it."""
        stat_id = layout.STAT_NAMESPACE_ID_CONTEXT
        for data in (b'', bytes.fromhex('01000000')):
            with self.subTest(size_dw=len(data) // layout.DWORD):
                self.assert_statistics(
                    [layout.context_statistic(stat_id, data), XOR_RECOVERY],
                    [leaf_expected(stat_id, CONTEXT_NAMES[stat_id], data,
                                   context_index=1),
                     XOR_RECOVERY_EXPECTED],
                    errors=[f'Context Statistic 0x6d: {len(data)} data bytes '
                            'cannot hold its context data'])

    def test_context_statistics_do_not_nest(self):
        """An encapsulated descriptor flagged as a Context Statistic
        Descriptor, or with a context type's identifier, is reported and
        printed with its data undecoded; its siblings still decode."""
        flagged = layout.statistic(0x01, bytes(4), context_index=True)
        typed = layout.context_statistic(layout.STAT_NAMESPACE_ID_CONTEXT,
                                         layout.namespace_id_context(7),
                                         context_index=False)
        stat_id = layout.STAT_QUEUE_ID_CONTEXT
        where = ('Encapsulated Statistic Descriptors of Context Statistic '
                 '0x6f')
        self.assert_statistics(
            [layout.context_statistic(stat_id, CONTEXTS[stat_id],
                                      [flagged, typed, INNER[0]])],
            [context_expected(stat_id, CONTEXT_NAMES[stat_id],
                              CONTEXTS[stat_id], [
                leaf_expected(0x01, 'Outstanding Admin Commands', bytes(4),
                              context_index=1),
                leaf_expected(layout.STAT_NAMESPACE_ID_CONTEXT,
                              CONTEXT_NAMES[layout.STAT_NAMESPACE_ID_CONTEXT],
                              layout.namespace_id_context(7)),
                INNER_EXPECTED[0]])],
            errors=[f'Invalid statistic at offset 0x0 of {where}: Context '
                    'Statistic Descriptor 0x1 does not nest',
                    f'Invalid statistic at offset 0xc of {where}: Context '
                    'Statistic Descriptor 0x6d does not nest'])

    def test_encapsulated_statistic_past_its_container(self):
        """An encapsulated descriptor that runs past the end of its
        container, in its descriptor or its data, is reported and ends the
        container's list; the statistic after the container still
        decodes."""
        stat_id = layout.STAT_CONTROLLER_ID_CONTEXT
        where = ('Encapsulated Statistic Descriptors of Context Statistic '
                 '0x6e')
        long_data = bytearray(layout.statistic(0x02, bytes(8)))
        struct.pack_into('<H', long_data, 4, 4)
        cases = {
            'descriptor': (bytes.fromhex('03000000'),
                           f'Invalid statistic at offset 0xc of {where}: '
                           'descriptor needs 8 bytes, 4 left'),
            'data': (bytes(long_data),
                     f'Invalid statistic at offset 0xc of {where}: '
                     'Statistic ID 0x2 declares 16 data bytes, 8 left'),
        }
        for cut, (tail, error) in cases.items():
            with self.subTest(cut=cut):
                stat = layout.context_statistic(
                    stat_id, CONTEXTS[stat_id], [INNER[0], tail])
                expected = context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                            CONTEXTS[stat_id],
                                            [INNER_EXPECTED[0]])
                expected['Statistic Data Size'] = \
                    f'0x{(len(stat) - layout.STAT_DESCRIPTOR_SIZE) // 4:x}'
                self.assert_statistics([stat, XOR_RECOVERY],
                                       [expected, XOR_RECOVERY_EXPECTED],
                                       errors=[error])

    def test_identifier_zero_ends_the_encapsulated_list(self):
        stat_id = layout.STAT_QUEUE_ID_CONTEXT
        stat = layout.context_statistic(
            stat_id, CONTEXTS[stat_id],
            [INNER[0], layout.statistic(0), INNER[1]])
        expected = context_expected(stat_id, CONTEXT_NAMES[stat_id],
                                    CONTEXTS[stat_id], [INNER_EXPECTED[0]])
        expected['Statistic Data Size'] = \
            f'0x{(len(stat) - layout.STAT_DESCRIPTOR_SIZE) // 4:x}'
        self.assert_statistics([stat, XOR_RECOVERY],
                               [expected, XOR_RECOVERY_EXPECTED])

    def test_statistic_without_data(self):
        """A Statistic Data Size of 0 leaves just the descriptor, and the
        next statistic starts right after it."""
        self.assert_statistics(
            [layout.statistic(0x01, bytes(4)), layout.statistic(0x02),
             layout.statistic(0x03, bytes.fromhex('0A0B0C0D'))],
            [{**stat_expected(0x01, 'Outstanding Admin Commands', 1),
              'Statistic Specific Data': '00000000'},
             {**stat_expected(0x02, 'Host Write Bandwidth', 0),
              'Statistic Specific Data': ''},
             {**stat_expected(0x03, 'GC Write Bandwidth', 1),
              'Statistic Specific Data': '0A0B0C0D'}])

    def test_statistics_of_different_sizes(self):
        sizes = {
            0x05: ('Internal Write Workload', 1),
            0x06: ('Internal Read Workload', 3),
            0x07: ('Internal Write Queue Depth', 8),
        }
        data = {i: bytes((i * 0x10 + n) & 0xFF for n in range(size * 4))
                for i, (_, size) in sizes.items()}
        self.assert_statistics(
            [layout.statistic(i, data[i]) for i in sizes],
            [{**stat_expected(i, name, size),
              'Statistic Specific Data': layout.hex_upper(data[i])}
             for i, (name, size) in sizes.items()])

    def test_statistics_end_at_the_statistics_size(self):
        """The walk stops at the size the OCP header declares, even with
        another statistic right after it."""
        first = layout.statistic(0x01, bytes(4))
        size_field = layout.DA1_START + layout.DA1_STAT_SIZE
        self.assert_statistics(
            [first, layout.statistic(0x02, bytes(4))],
            [{**stat_expected(0x01, 'Outstanding Admin Commands', 1),
              'Statistic Specific Data': '00000000'}],
            overlay={size_field: struct.pack('<Q',
                                             len(first) // layout.DWORD)})

    def test_statistic_past_the_statistics_size(self):
        """A statistic that runs past the size the OCP header declares, in
        its descriptor or its data, is reported and ends the walk; the
        statistics before it are kept."""
        first = layout.statistic(0x01, bytes(4))
        size_field = layout.DA1_START + layout.DA1_STAT_SIZE
        cases = {
            'descriptor': (1, 'Invalid statistic at offset 0xc of Data Area '
                              '1: descriptor needs 8 bytes, 4 left'),
            'data': (3, 'Invalid statistic at offset 0xc of Data Area 1: '
                        'Statistic ID 0x2 declares 8 data bytes, 4 left'),
        }
        for cut, (extra_dw, error) in cases.items():
            with self.subTest(cut=cut):
                size_dw = len(first) // layout.DWORD + extra_dw
                self.assert_statistics(
                    [first, layout.statistic(0x02, bytes(8))],
                    [leaf_expected(0x01, 'Outstanding Admin Commands',
                                   bytes(4))],
                    errors=[error],
                    overlay={size_field: struct.pack('<Q', size_dw)})

    def test_statistics_past_the_end_of_the_log_are_rejected(self):
        """A log cut short inside the statistics does not hold the
        statistics size the OCP header declares."""
        telemetry = layout.pack_telemetry(
            da1_stats=[layout.statistic(0x01, bytes(64))])
        cut = layout.DA1_START + layout.DA1_HEADER_SIZE + 8
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertIn('Invalid statistics bounds for Data Area 1',
                              self.decode_fails(telemetry[:cut],
                                                layout.pack_string_log(),
                                                mode=mode))

    def test_statistics_outside_their_data_area_are_rejected(self):
        """Statistics the OCP header places past the end of their data
        area, including where the Dword counts would wrap, are
        rejected."""
        da1_dw = 4 * layout.BLOCK_SIZE // layout.DWORD
        for start_dw, size_dw in ((da1_dw, 1), (0, da1_dw + 1),
                                  (1, 2 ** 64 - 1), (2 ** 62, 2 ** 62)):
            telemetry = layout.pack_telemetry(
                da1_stats=[layout.statistic(0x01, bytes(4))], da1_blocks=4,
                overlay={layout.DA1_START + layout.DA1_STAT_START:
                         struct.pack('<QQ', start_dw, size_dw)})
            for mode in MODES:
                with self.subTest(start_dw=start_dw, size_dw=size_dw,
                                  mode=mode):
                    self.assertIn('Invalid statistics bounds for Data Area 1',
                                  self.decode_fails(telemetry,
                                                    layout.pack_string_log(),
                                                    mode=mode))

    def test_identifier_zero_ends_the_list(self):
        self.assert_statistics(
            [layout.statistic(0x01, bytes(4)), layout.statistic(0),
             layout.statistic(0x02, bytes(4))],
            [{**stat_expected(0x01, 'Outstanding Admin Commands', 1),
              'Statistic Specific Data': '00000000'}])

    def test_no_statistics(self):
        self.assert_statistics([], [])

    def test_data_area_2_statistics(self):
        telemetry = layout.pack_telemetry(
            da1_stats=[layout.statistic(0x01, bytes(4))],
            da2_stats=[layout.statistic(0x02, bytes.fromhex('0A0B0C0D'))])
        strings = layout.pack_string_log()
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertEqual(
                    self.statistics(telemetry, strings, '-a', '2',
                                    mode=mode, da=2),
                    [{**stat_expected(0x02, 'Host Write Bandwidth', 1),
                      'Statistic Specific Data': '0A0B0C0D'}])
                self.assertEqual(
                    len(self.statistics(telemetry, strings, '-a', '2',
                                        mode=mode)), 1)
        report = self.decode(telemetry, strings)
        self.assertNotIn(STR_DA_STATS.format(2), report)


class TestInternalLogOptions(OCPInternalLogTestBase):
    """Command options and the checks made before decoding."""

    def test_controller_log_needs_telemetry_support(self):
        """A controller without LPA bit 3 has no controller-initiated log
        to fetch, so nothing is read or written."""
        self.server.identify[CNS_CTRL] = pack_id_ctrl(lpa=0)
        self.server.logs = {
            layout.LID_TELEMETRY_CTRL: telemetry_log(
                lid=layout.LID_TELEMETRY_CTRL),
            layout.LID_STRING_LOG: string_log()}
        result = self.run_internal_log('-t', 'controller')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Controller-initiated telemetry not supported by '
                      'device.', result.stderr)
        self.assertEqual(self.server.log_reads(), [])
        for mode in MODES:
            self.assertFalse(os.path.exists(self.report_path(mode)))

    def test_controller_log_file_decodes_without_telemetry_support(self):
        """With both logs given as files nothing is sent to the drive, so
        what it supports does not matter."""
        self.server.identify[CNS_CTRL] = pack_id_ctrl(lpa=0)
        for args in ((), ('-t', 'controller')):
            with self.subTest(args=args):
                report = self.decode(
                    telemetry_log(lid=layout.LID_TELEMETRY_CTRL),
                    string_log(), *args)
                self.assertEqual(self.server.commands, [])
                self.assertEqual(
                    report['Log Page Header']['LogIdentifier'], '0x08')

    def test_telemetry_type_must_match_the_log(self):
        """A -t naming the other type than the log file is rejected
        before anything is read from the drive."""
        for lid, value, name in (
                (layout.LID_TELEMETRY_HOST, 'controller', 'Host'),
                (layout.LID_TELEMETRY_CTRL, 'host', 'Controller'),
                (layout.LID_TELEMETRY_CTRL, 'host0', 'Controller'),
                (layout.LID_TELEMETRY_CTRL, 'host1', 'Controller')):
            with self.subTest(lid=lid, telemetry_type=value):
                result = self.run_internal_log(
                    '-t', value, telemetry=telemetry_log(lid=lid))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(
                    f'does not match the {name}-Initiated log in '
                    'telemetry-log.', result.stderr)
                self.assertEqual(self.server.log_reads(), [])
                for mode in MODES:
                    self.assertFalse(os.path.exists(self.report_path(mode)))

    def test_log_that_is_not_telemetry_is_rejected(self):
        """Rejected before the string log is read from the drive."""
        telemetry = telemetry_log(overlay={layout.HDR_LID: b'\x05'})
        result = self.run_internal_log(telemetry=telemetry)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Invalid LogPageId [0x05]', result.stderr)
        self.assertEqual(self.server.log_reads(), [])
        self.assertFalse(os.path.exists(self.report_path('json')))

    def test_string_log_shorter_than_its_header_is_rejected(self):
        """Every name lookup reads the 432-byte header, FIFO names
        included, so a shorter string log cannot be used at all. An empty
        file already fails to read."""
        for size in (100, layout.STR_HEADER_SIZE - 1):
            with self.subTest(size=size):
                result = self.run_internal_log(
                    telemetry=telemetry_log(),
                    strings=string_log()[:size])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('string-log is smaller than its 432-byte header',
                              result.stderr)
                self.assertFalse(os.path.exists(self.report_path('json')))

    def test_telemetry_log_shorter_than_its_header_is_rejected(self):
        """The log ID and data area offsets come from the 512-byte
        header, so a shorter telemetry log cannot be decoded. An empty file
        already fails to read. Either is rejected before the string log is
        read from the drive."""
        for size, error in (
                (0, 'Failed to read telemetry-log.'),
                (1, 'telemetry-log is smaller than its 512-byte header'),
                (layout.HEADER_SIZE - 1,
                 'telemetry-log is smaller than its 512-byte header')):
            with self.subTest(size=size):
                result = self.run_internal_log(
                    telemetry=telemetry_log()[:size])
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertEqual(self.server.log_reads(), [])
                self.assertFalse(os.path.exists(self.report_path('json')))

    def test_files_are_read_whatever_their_names(self):
        """Neither file has to be named *.bin to be read."""
        self.assertOk(self.run_ocp(
            'internal-log', '-a', '2', '-f', self.out_prefix,
            '-l', self.write_file('telemetry.dat', telemetry_log()),
            '-s', self.write_file('strings.dat', string_log())))
        with open(self.report_path('json'), encoding='utf-8') as f:
            report = json.load(f)
        fifo = report['Data Area 1 Event FIFO info'][
            'EVENT FIFO 1 - HOST FIFO']
        self.assertEqual(fifo[0]['VU Virtual FIFO String'], 'VFIFO 2.33')

    def test_invalid_output_format_is_rejected(self):
        result = self.run_internal_log('-o', 'bogus',
                                       telemetry=telemetry_log(),
                                       strings=string_log())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Invalid output format', result.stderr)
        self.assertFalse(os.path.exists(self.report_path('json')))

    def test_explicit_json_matches_the_default(self):
        default = self.decode(telemetry_log(), string_log())
        explicit = self.decode(telemetry_log(), string_log(), '-o', 'json')
        self.assertEqual(default, explicit)

    def _invalid_option(self, *args):
        """Run with a bad option and no -l/-s, so any attempt to go on
        would show up as a log read."""
        result = self.run_internal_log(*args)
        self.assertEqual(self.server.log_reads(), [])
        for mode in MODES:
            self.assertFalse(os.path.exists(self.report_path(mode)))
        return result

    def test_invalid_data_area_is_rejected(self):
        for value in ('5', '-1'):
            with self.subTest(data_area=value):
                result = self._invalid_option('-a', value)
                self.assertIn('Invalid data-area specified', result.stdout)

    def test_invalid_telemetry_type_is_rejected(self):
        result = self._invalid_option('-t', 'bogus')
        self.assertIn("invalid value 'bogus' for -t: expected one of: host, "
                      "controller, latency-monitor, host0, host1",
                      result.stderr)

    def test_invalid_data_area_exits_nonzero(self):
        self.assertNotEqual(self._invalid_option('-a', '5').returncode, 0)

    def test_invalid_telemetry_type_exits_nonzero(self):
        self.assertNotEqual(self._invalid_option('-t', 'bogus').returncode,
                            0)


NO_HUMAN_READABLE_NOTE = ('NOTE: Telemetry Log Info reports no human '
                          'readable data in Data Areas 3 and 4.')
PARTLY_NOTE = ('NOTE: Data Areas 3 and 4 are only partly human readable.')
BOTH_BITS_WARNING = ('WARNING: Telemetry Log Info reports Data Areas 3 and 4 '
                     'as both partly and fully human readable; decoding '
                     'them.')
PRE_OCP_2_8_NOTE = ('NOTE: Telemetry log predates OCP 2.8; Data Areas 3 '
                    'and 4 are not decoded.')
TELEMETRY_LOG_INFO_MESSAGES = (NO_HUMAN_READABLE_NOTE, PARTLY_NOTE,
                               BOTH_BITS_WARNING, PRE_OCP_2_8_NOTE)
STR_DA_FIFOS = 'Data Area {} Event FIFO info'


class TestInternalLogDataAreas3And4(OCPInternalLogTestBase):
    """Data Areas 3 and 4 are decoded as Telemetry Log Info allows."""

    FIFO_NAMES = {1: 'HOST FIFO', 2: 'PHYS FIFO 02', 3: 'DA3 FIFO',
                  4: 'DA4 FIFO'}

    def telemetry(self, info, **kwargs):
        kwargs.setdefault('fifos', {
            1: layout.Fifo(1, EVENTS_DA1), 2: layout.Fifo(2, EVENTS_DA2),
            3: layout.Fifo(3, EVENTS_DA2), 4: layout.Fifo(4, EVENTS_DA2)})
        kwargs.setdefault('da3_stats', [layout.statistic(0x24, bytes(4))])
        kwargs.setdefault('da4_stats', [layout.statistic(0x25, bytes(8))])
        return telemetry_log(telemetry_log_info=info, **kwargs)

    def strings(self):
        return layout.pack_string_log(fifo_names=self.FIFO_NAMES)

    def titles(self, report):
        return list(report) if isinstance(report, dict) else [
            name for name, _ in report]

    def stat_ids(self, report, da):
        section = self.section(report, STR_DA_STATS.format(da))
        if not isinstance(report, dict):
            section = text_records(section)
        return [s['Statistics Identifier'] for s in section]

    def test_telemetry_log_info_selects_what_is_decoded(self):
        """The partly human readable note appears only with -v; the note
        that Data Areas 3 and 4 are not decoded, and the warning, appear
        unless --quiet is given."""
        cases = (
            (0, False, NO_HUMAN_READABLE_NOTE, ('', '-v')),
            (layout.TVDPHR, True, PARTLY_NOTE, ('-v',)),
            (layout.TVDFHR, True, None, ()),
            (layout.TVDPHR | layout.TVDFHR, True, BOTH_BITS_WARNING,
             ('', '-v')),
        )
        for info, decoded, expected, shown_with in cases:
            for flag, value, mode in itertools.product(
                    ('', '-v', '--quiet'), ('3', '4'), MODES):
                message = expected if flag in shown_with else None
                args = ('-a', value) + ((flag,) if flag else ())
                with self.subTest(info=info, flag=flag,
                                  data_area=value, mode=mode):
                    report, output = self.decode_with_output(
                        self.telemetry(info), self.strings(), *args,
                        mode=mode)
                    titles = self.titles(report)
                    self.assertIn(STR_DA_STATS.format(2), titles)
                    self.assertIn(STR_DA_FIFOS.format(2), titles)
                    for da in (3, 4):
                        present = decoded and da <= int(value)
                        for title in (STR_DA_STATS.format(da),
                                      STR_DA_FIFOS.format(da)):
                            self.assertEqual(title in titles, present, title)
                    for other in TELEMETRY_LOG_INFO_MESSAGES:
                        self.assertEqual(other in output, other == message,
                                         other)

    def test_log_before_ocp_2_8_ignores_telemetry_log_info(self):
        """Byte 34 is Reserved before OCP 2.8, so a set TVDFHR there does
        not decode Data Areas 3 and 4; the note appears unless --quiet is
        given."""
        telemetry = self.telemetry(layout.TVDFHR, major_version=3)
        for flag, mode in itertools.product(('', '-v', '--quiet'), MODES):
            args = ('-a', '4') + ((flag,) if flag else ())
            with self.subTest(flag=flag, mode=mode):
                report, output = self.decode_with_output(
                    telemetry, self.strings(), *args, mode=mode)
                titles = self.titles(report)
                self.assertIn(STR_DA_STATS.format(2), titles)
                for da in (3, 4):
                    self.assertNotIn(STR_DA_STATS.format(da), titles)
                    self.assertNotIn(STR_DA_FIFOS.format(da), titles)
                for message in TELEMETRY_LOG_INFO_MESSAGES:
                    self.assertEqual(
                        message in output,
                        flag != '--quiet' and message == PRE_OCP_2_8_NOTE,
                        message)

    def test_data_area_3_and_4_contents(self):
        telemetry = self.telemetry(layout.TVDFHR)
        for mode in MODES:
            with self.subTest(mode=mode):
                report = self.decode(telemetry, self.strings(), '-a', '4',
                                     mode=mode)
                self.assertEqual(self.stat_ids(report, 3), ['0x24'])
                self.assertEqual(self.stat_ids(report, 4), ['0x25'])
                for da in (3, 4):
                    self.assertEqual(
                        self.fifo_titles(report, da),
                        [f'EVENT FIFO {da} - {self.FIFO_NAMES[da]}'])

    def test_lower_data_areas_are_unchanged(self):
        """Telemetry Log Info and -a 3 or -a 4 leave the Data Area 1 and 2
        sections as -a 2 decodes them."""
        for info in (0, layout.TVDFHR):
            telemetry = self.telemetry(info)
            base = self.decode(telemetry, self.strings(), '-a', '2')
            for value in ('3', '4'):
                with self.subTest(info=info, data_area=value):
                    report = self.decode(telemetry, self.strings(), '-a',
                                         value)
                    for key in base:
                        self.assertEqual(report[key], base[key], key)

    def test_no_telemetry_log_info_note_below_data_area_3(self):
        _, output = self.decode_with_output(self.telemetry(0),
                                            self.strings(), '-a', '2', '-v')
        for message in TELEMETRY_LOG_INFO_MESSAGES:
            self.assertNotIn(message, output)

    def test_statistics_outside_data_area_3_are_rejected(self):
        """Data Area 3 statistics placed past its end are rejected."""
        overlay = {layout.DA1_START + layout.DA3_STAT_START:
                   struct.pack('<QQ', 0, layout.BLOCK_SIZE)}
        telemetry = self.telemetry(layout.TVDFHR, overlay=overlay)
        for mode in MODES:
            with self.subTest(mode=mode):
                self.assertIn('Invalid statistics bounds for Data Area 3',
                              self.decode_fails(telemetry, self.strings(),
                                                '-a', '4', mode=mode))

    def test_data_area_3_past_the_end_of_the_file_is_rejected(self):
        """A file read with -a 2 and decoded with -a 3 has the header's
        Data Area 3 statistics but not their bytes."""
        telemetry = self.telemetry(layout.TVDFHR)
        cut = telemetry[:data_area_end(telemetry, 2)]
        for value in ('3', '4'):
            for mode in MODES:
                with self.subTest(data_area=value, mode=mode):
                    self.assertIn('Invalid statistics bounds for Data Area 3',
                                  self.decode_fails(cut, self.strings(),
                                                    '-a', value, mode=mode))


class TestInternalLogLatencyMonitorDebug(OCPInternalLogTestBase):
    """-t latency-monitor: the Latency Monitor Debug log page (CAh)."""

    LM_TYPE = ('-t', 'latency-monitor')
    LM_DEBUG_WARNING = 'WARNING: Latency Monitor Debug log'
    NOT_HUMAN_READABLE_MSG = ('The Latency Monitor Debug log page (CAh) is '
                              'not human readable.')

    def setUp(self):
        super().setUp()
        self.lmd = lm_debug_log()
        self.server.logs = {
            layout.LID_LM_DEBUG: self.lmd,
            layout.LID_STRING_LOG: string_log(),
            c3.LID: c3.pack(feature_status=c3.LMDPHRE),
        }

    def saved(self):
        with open(f'{self.out_prefix}-lm-debug.bin', 'rb') as f:
            return f.read()

    def test_fetch_reads_lid_cah_with_the_ocp_uuid_index(self):
        self.server.uuid_slot = 1
        self.assertOk(self.run_internal_log(*self.LM_TYPE, '-a', '2'))
        reads = self.server.log_reads(layout.LID_LM_DEBUG)
        self.assertEqual((reads[0].lpo, reads[0].data_len),
                         (0, layout.HEADER_SIZE))
        offset = layout.HEADER_SIZE
        for read in reads[1:]:
            self.assertEqual(read.lpo, offset)
            offset += read.data_len
        self.assertEqual(offset, data_area_end(self.lmd, 2))
        self.assertEqual({r.cdw14 & 0x7F for r in reads}, {2})
        self.assertEqual({(r.nsid, r.lsp) for r in reads}, {(NSID_ALL, 0)})
        self.assertEqual(self.saved(), self.lmd[:data_area_end(self.lmd, 2)])
        self.assertEqual(self.server.log_reads(layout.LID_TELEMETRY_HOST), [])
        self.assertEqual(self.server.log_reads(layout.LID_TELEMETRY_CTRL), [])

    def test_no_uuid_reads_with_uuid_index_0(self):
        self.server.uuid_slot = 1
        self.assertOk(self.run_internal_log(*self.LM_TYPE, '--no-uuid'))
        for lid in (c3.LID, layout.LID_LM_DEBUG, layout.LID_STRING_LOG):
            with self.subTest(lid=hex(lid)):
                reads = self.server.log_reads(lid)
                self.assertTrue(reads)
                self.assertEqual({r.cdw14 & 0x7F for r in reads}, {0})

    def test_each_human_readable_enable_allows_the_fetch(self):
        for status in (c3.LMDPHRE, c3.LMDFHRE):
            with self.subTest(feature_status=hex(status)):
                self.server.logs[c3.LID] = c3.pack(feature_status=status)
                self.assertOk(self.run_internal_log(*self.LM_TYPE))
                self.assertTrue(self.server.log_reads(layout.LID_LM_DEBUG))

    def test_fetch_is_refused_unless_c3h_enables_human_readable(self):
        cases = {
            'version 6, neither enabled': (
                c3.pack(feature_status=c3.LMFE | c3.ALCALM1S | c3.AMLS),
                self.NOT_HUMAN_READABLE_MSG),
            'version 5 with HITFS': (
                c3.pack(version=5, feature_status=0x0F),
                self.NOT_HUMAN_READABLE_MSG),
            'unknown GUID': (
                c3.pack(feature_status=c3.LMDPHRE, guid=bytes(16)),
                'Unknown GUID in C3 Log Page data'),
            'unreadable': (SC_INVALID_FIELD,
                           'Could not read the C3h log page'),
        }
        for name, (page, message) in cases.items():
            with self.subTest(name):
                self.server.logs[c3.LID] = page
                result = self.run_internal_log(*self.LM_TYPE)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertEqual(self.server.log_reads(layout.LID_LM_DEBUG),
                                 [])

    @staticmethod
    def data_area_sections(report):
        """The statistics and event FIFO sections of a report."""
        if isinstance(report, dict):
            return {title: value for title, value in report.items()
                    if title.startswith('Data Area ')}
        return [(title, lines) for title, lines in report
                if title.startswith(('Data Area ', 'EVENT FIFO '))]

    def test_decodes_like_a_host_log(self):
        """Apart from its header, a Latency Monitor Debug log decodes as
        the Host-Initiated log with the same data areas does."""
        for mode in MODES:
            with self.subTest(mode=mode):
                lmd = self.decode(self.lmd, string_log(), '-a', '2',
                                  *self.LM_TYPE, mode=mode)
                host = self.decode(telemetry_log(), string_log(), '-a', '2',
                                   mode=mode)
                self.assertTrue(self.data_area_sections(host))
                self.assertEqual(self.data_area_sections(lmd),
                                 self.data_area_sections(host))

    def test_header_decodes_with_the_host_layout(self):
        """With or without -t, the type comes from the Log Identifier."""
        for mode in MODES:
            for args in (self.LM_TYPE, ()):
                with self.subTest(mode=mode, args=args):
                    report, output = self.decode_with_output(
                        self.lmd, string_log(), *args, mode=mode)
                    self.assertIn('Extracting Latency Monitor Debug '
                                  'Telemetry', output)
                    header = (dict(report['Log Page Header'])
                              if mode == 'json' else
                              text_fields(self.section(report,
                                                       'Log Page Header')))
                    self.assertEqual(header['LogIdentifier'], '0xca')
                    self.assertEqual(header['Telemetry Host-Initiated Scope'],
                                     '0x01')
                    da1 = (report['Telemetry Host-Initiated Data Block 1']
                           if mode == 'json' else
                           text_fields(self.section(
                               report, 'Telemetry Host-Initiated Data Block 1')))
                    self.assertEqual(da1['Log Address'], '0xca')
                    self.assertNotIn(self.LM_DEBUG_WARNING, output)

    def test_data_areas_3_and_4_follow_telemetry_log_info(self):
        lmd = lm_debug_log(telemetry_log_info=layout.TVDFHR,
                           da3_stats=[layout.statistic(0x24, bytes(4))])
        report = self.decode(lmd, string_log(), '-a', '3', *self.LM_TYPE)
        self.assertIn(STR_DA_STATS.format(3), report)
        lmd = lm_debug_log(da3_stats=[layout.statistic(0x24, bytes(4))])
        report = self.decode(lmd, string_log(), '-a', '3', *self.LM_TYPE)
        self.assertNotIn(STR_DA_STATS.format(3), report)

    def test_fixed_header_values_are_checked(self):
        da1 = layout.DA1_START
        cases = {
            'Host-Initiated Scope': {layout.HDR_BYTE_380: b'\x00'},
            'Controller-Initiated Data Available': {
                layout.HDR_BYTE_382: b'\x01'},
            'Generation Number': {layout.HDR_BYTE_383: b'\x02'},
            'Reason Identifier': {layout.HDR_REASON_ID + 127: b'\x01'},
            'Log Address': {da1 + layout.DA1_LOG_ADDRESS: b'\x07'},
            'Telemetry Profile Selected': {
                da1 + layout.DA1_PROFILE_SELECTED: b'\x00'},
        }
        for field, overlay in cases.items():
            for mode in MODES:
                with self.subTest(field=field, mode=mode):
                    _, output = self.decode_with_output(
                        lm_debug_log(overlay=overlay), string_log(),
                        *self.LM_TYPE, mode=mode)
                    warnings = [line for line in output.splitlines()
                                if self.LM_DEBUG_WARNING in line]
                    self.assertEqual(len(warnings), 1, output)
                    self.assertIn(field, warnings[0])

    def test_header_values_of_other_logs_are_not_checked(self):
        _, output = self.decode_with_output(telemetry_log(), string_log())
        self.assertNotIn(self.LM_DEBUG_WARNING, output)

    def test_telemetry_type_must_match_the_log(self):
        """Rejected before anything is read from the drive."""
        for telemetry, value, name in (
                (self.lmd, 'host', 'Latency Monitor Debug'),
                (telemetry_log(), 'latency-monitor', 'Host-Initiated')):
            with self.subTest(telemetry_type=value):
                result = self.run_internal_log('-t', value,
                                               telemetry=telemetry)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(f'does not match the {name} log in '
                              'telemetry-log.', result.stderr)
                self.assertEqual(self.server.log_reads(), [])


if __name__ == '__main__':
    main()
