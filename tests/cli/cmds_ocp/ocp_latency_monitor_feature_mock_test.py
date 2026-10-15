#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 Micron Technology, Inc.
#
# Authors: Broc Going <bgoing@micron.com>
"""Tests for "nvme ocp set-latency-monitor-feature" and "nvme ocp
get-latency-monitor" against a mocked controller.

The Set Features data is checked against the Latency Monitor Data
Structure as the OCP specification lays it out (LMDS-1..11), not against
nvme-cli's struct. Get Features for FID C5h returns Dword 0 cleared to
zero for SEL 0, 1 and 2 (2.7 section 4.15.12, LMGF-1), and the feature
is saved (LMSF-10).

Tests in this module verify:
  * Set Features for FID C5h carries the 4096-byte structure, every field
    at its LMDS offset with its default value.
  * Each option changes its own field and nothing else.
  * A value too large for its field is refused before anything is sent.
  * get-latency-monitor reads with the SEL and NSID given, the OCP UUID
    index (UUID-3) or index 0 with --no-uuid, prints what Dword 0
    reports, and SEL 3 as capabilities; without the OCP UUID it sends
    nothing and fails.
  * --part_human_readable_config and --full_human_readable_config set
    LMCONFIGE PHRC and FHRC (LMDS-12, byte 13), not both at once. The
    device ignores either unless C4h DCLP-15 reports the matching
    LMDPHRS or LMDFHRS bit, so the command warns, but still sends, when
    it does not, and when C4h is older than version 3. An unreadable C4h
    is reported once, by the C4h read, and the command still sends.

Runs nowhere but Linux: libmock_nvme.so is an LD_PRELOAD shim.

Usage:
    python3 ocp_latency_monitor_feature_mock_test.py <nvme-binary> <mock-lib>
"""
import struct

from tests.cli.nvme_mock import (NSID_ALL, OPC_GET_FEATURES,
                                 OPC_SET_FEATURES, SC_INVALID_FIELD, main)
from tests.cli.cmds_ocp.ocp_mock_test import (SEL_NAMES, UUID_INDEX,
                                         OCPFeatureController,
                                         OCPFeatureTestBase, OCPMockTestBase,
                                         OCPUUIDTests)
from tests.e2e.plugins.cmds_ocp import ocp_c4_layout as c4

FID_LATENCY_MONITOR = 0xC5
DATA_SIZE = 4096

GET_CMD = 'get-latency-monitor'

# LMDS-12 LM Config Extended.
LMCONFIGE = 13
FHRC = 1 << 0
PHRC = 1 << 1

NO_SUPPORT_MSG = ('WARNING: the device does not support Latency Monitor '
                  'Debug {} Human Readable')
C4_FAILURE_MSG = 'Unable to read C4 data from buffer'
OLD_C4_WARNING = 'WARNING: could not read the C4h log page'

# (option, offset, struct format, default) per LMDS field.
FIELDS = [
    ('--active_bucket_timer_threshold', 0, '<H', 0x7E0),   # LMDS-1
    ('--active_threshold_a', 2, '<B', 0x05),               # LMDS-2
    ('--active_threshold_b', 3, '<B', 0x13),               # LMDS-3
    ('--active_threshold_c', 4, '<B', 0x1E),               # LMDS-4
    ('--active_threshold_d', 5, '<B', 0x2E),               # LMDS-5
    ('--active_latency_config', 6, '<H', 0xFFF),           # LMDS-6
    ('--active_latency_minimum_window', 8, '<B', 0x0A),    # LMDS-7
    ('--debug_log_trigger_enable', 9, '<H', 0),            # LMDS-8
    ('--discard_debug_log', 11, '<B', 0),                  # LMDS-9
    ('--latency_monitor_feature_enable', 12, '<B', 0x01),  # LMDS-10
]


def expected_data(values=None, lmconfige=0):
    """The structure with every field at its default, except those in
    @values, a dict of offset to value, and LM Config Extended
    @lmconfige."""
    values = values or {}
    data = bytearray(DATA_SIZE)
    for _, offset, fmt, default in FIELDS:
        struct.pack_into(fmt, data, offset, values.get(offset, default))
    data[LMCONFIGE] = lmconfige
    return bytes(data)


class LatencyMonitorFeatureTestBase(OCPMockTestBase):

    def set_ok(self, *args):
        return self.assertOk(self.run_ocp('set-latency-monitor-feature',
                                          *args))

    def sent(self):
        sets = [c for c in self.server.admin_cmds(OPC_SET_FEATURES)
                if c.fid == FID_LATENCY_MONITOR]
        self.assertEqual(len(sets), 1, sets)
        return sets[0].data


class TestSetLatencyMonitorFeature(LatencyMonitorFeatureTestBase):

    def test_defaults_are_at_their_offsets(self):
        self.set_ok()
        self.assertEqual(self.sent(), expected_data())

    def test_each_option_sets_only_its_field(self):
        for option, offset, fmt, _ in FIELDS:
            value = 0xABCD if fmt == '<H' else 0xAB
            with self.subTest(option=option):
                self.server.commands.clear()
                result = self.set_ok(option, hex(value))
                self.assertEqual(self.sent(), expected_data({offset: value}))
                self.assertIn(f': {hex(value)}', result.stdout)

    def test_values_too_large_for_their_field_are_refused(self):
        for option, _, fmt, _ in FIELDS:
            too_large = 1 << (16 if fmt == '<H' else 8)
            with self.subTest(option=option):
                self.server.commands.clear()
                result = self.run_ocp('set-latency-monitor-feature', option,
                                      str(too_large))
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(
                    self.server.admin_cmds(OPC_SET_FEATURES), [])


class TestLatencyMonitorConfigExtended(LatencyMonitorFeatureTestBase):
    """LMCONFIGE, and the DCLP-15 support check behind it."""

    def serve_c4(self, dclp15, version=3):
        self.server.logs[c4.LID] = c4.pack(version=version, dclp15=dclp15)

    def set_with_output(self, *args):
        result = self.set_ok(*args)
        return result.stdout + result.stderr

    def test_neither_option_reads_no_c4h(self):
        self.set_ok()
        self.assertEqual(self.sent()[LMCONFIGE], 0)
        self.assertEqual(self.server.log_reads(c4.LID), [])

    def test_each_option_sets_its_bit(self):
        cases = (('--part_human_readable_config', PHRC, c4.LMDPHRS),
                 ('-p', PHRC, c4.LMDPHRS),
                 ('--full_human_readable_config', FHRC, c4.LMDFHRS),
                 ('-F', FHRC, c4.LMDFHRS))
        for option, bit, support in cases:
            with self.subTest(option=option):
                self.server.commands.clear()
                self.serve_c4(support)
                out = self.set_with_output(option, '1')
                self.assertEqual(self.sent(), expected_data(lmconfige=bit))
                self.assertNotIn('WARNING', out)
                self.assertIn('latency monitor configuration extended: '
                              f'{hex(bit)}', out)

    def test_unsupported_bit_is_sent_with_a_warning(self):
        cases = (('-p', PHRC, c4.LMDFHRS, 'Part'),
                 ('-F', FHRC, c4.LMDPHRS, 'Full'))
        for option, bit, other_support, kind in cases:
            with self.subTest(option=option):
                self.server.commands.clear()
                self.serve_c4(other_support)
                out = self.set_with_output(option, '1')
                self.assertIn(NO_SUPPORT_MSG.format(kind), out)
                self.assertEqual(self.sent()[LMCONFIGE], bit)

    def test_c4h_before_version_3_supports_neither(self):
        self.serve_c4(c4.LMDPHRS | c4.LMDFHRS, version=2)
        out = self.set_with_output('-p', '1')
        self.assertIn(NO_SUPPORT_MSG.format('Part'), out)
        self.assertEqual(self.sent()[LMCONFIGE], PHRC)

    def test_unreadable_c4h_is_reported_once_and_sent(self):
        self.server.logs[c4.LID] = SC_INVALID_FIELD
        out = self.set_with_output('-F', '1')
        self.assertEqual(out.count(C4_FAILURE_MSG), 1)
        self.assertNotIn(OLD_C4_WARNING, out)
        self.assertEqual(self.sent()[LMCONFIGE], FHRC)

    def test_part_and_full_together_are_refused(self):
        self.serve_c4(c4.LMDPHRS | c4.LMDFHRS)
        result = self.run_ocp('set-latency-monitor-feature', '-p', '1',
                              '-F', '1')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot both be 1', result.stderr)
        self.assertEqual(self.server.admin_cmds(OPC_SET_FEATURES), [])

    def test_configuration_is_0_or_1(self):
        for option in ('-p', '-F'):
            with self.subTest(option=option):
                self.server.commands.clear()
                result = self.run_ocp('set-latency-monitor-feature', option,
                                      '2')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(
                    self.server.admin_cmds(OPC_SET_FEATURES), [])


class LatencyMonitorController(OCPFeatureController):
    """Answers Get Features with Dword 0 cleared for SEL 0..2."""

    fid = FID_LATENCY_MONITOR


class TestGetLatencyMonitor(OCPUUIDTests, OCPFeatureTestBase):

    controller_class = LatencyMonitorController
    without_uuid = (OPC_GET_FEATURES, GET_CMD)

    def test_sel(self):
        for sel, name in enumerate(SEL_NAMES):
            with self.subTest(sel=sel):
                printed, cmd = self.get_value(GET_CMD, '--sel', str(sel))
                self.assertEqual(cmd.sel, sel)
                self.assertEqual(printed, (name, 0))

    def test_value_is_dword_0(self):
        """A device outside LMGF-1 shows what it returns."""
        self.server.dword0[0] = 0x1234
        printed, _ = self.get_value(GET_CMD)
        self.assertEqual(printed, ('Current', 0x1234))

    def test_read_with_nsid_0_and_the_ocp_uuid_index(self):
        _, cmd = self.get_value(GET_CMD)
        self.assertEqual((cmd.sel, cmd.nsid, cmd.uuid_index),
                         (0, 0, UUID_INDEX))

    def test_namespace_id(self):
        _, cmd = self.get_value(GET_CMD, '--namespace-id', str(NSID_ALL))
        self.assertEqual(cmd.nsid, NSID_ALL)

    def test_no_uuid_reads_index_0(self):
        _, cmd = self.get_value(GET_CMD, '--no-uuid')
        self.assertEqual(cmd.uuid_index, 0)

    def test_sel_3_prints_the_capabilities(self):
        result = self.assertOk(self.run_cmd(GET_CMD, '--sel', '3'))
        self.assertIn('Feature is saveable', result.stdout)
        self.assertIn('Feature is changeable', result.stdout)
        self.assertNotIn('Feature is per-namespace', result.stdout)


if __name__ == '__main__':
    main()
