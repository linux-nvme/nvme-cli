#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 Micron Technology, Inc.
#
# Authors: Broc Going <bgoing@micron.com>
"""Tests for "nvme ocp set-telemetry-profile" and "get-telemetry-profile",
the OCP Telemetry Profile/Management feature (FID C8h), against a mocked
controller.

Set Features for FID C8h is saved (TEL-CFG-SF-10; OCP 2.5 requires Save
and NSID FFFFFFFFh); Get Features returns the profile in Dword 0 bits
7:0 (TEL-CFG-GF-3).

Tests in this module verify:
  * Set Features carries Telemetry Profile Select (TPS) in Dword 11 bits
    7:0 with Save, NSID FFFFFFFFh and the OCP UUID index (UUID-3), or
    index 0 without reading the UUID List with --no-uuid, and sets TPS
    Disable (bit 8) when no profile is given (TEL-CFG-SF-14, -20). It
    fails when Set Features fails or neither option is given.
  * --full-human-readable sets TDFHRSFV (bit 9) and TDFHRSF (bit 10) to
    the value, and the reported Data Area 3/4 state follows the
    TEL-CFG-SF-18 truth table.
  * The command refuses to send TDFHRSFV unless the C4h log page reports
    TVDFHRSPT (TEL-CFG-SF-19): version 3 without the bit, version 2, an
    unreadable page. With --no-uuid that page is read with index 0. An
    out of range option is refused too.
  * get-telemetry-profile reads with the SEL and NSID given, the OCP UUID
    index or index 0 with --no-uuid, prints what Dword 0 reports, and
    SEL 3 as capabilities.
  * Get Features decodes TPS and TVDFHRSS (TEL-CFG-GF-3, -4) in text and
    JSON, and prints the supported capabilities raw.
  * Without the OCP UUID neither command sends anything, and both fail.

Runs nowhere but Linux: libmock_nvme.so is an LD_PRELOAD shim.

Usage: python3 ocp_telemetry_profile_mock_test.py <nvme-binary> <mock-lib>
"""
import json
import unittest

from tests.cli.nvme_mock import (CNS_UUID_LIST, HAVE_JSON, NSID_ALL,
                                 OPC_GET_FEATURES, OPC_SET_FEATURES,
                                 SC_INVALID_FIELD, main)
from tests.cli.cmds_ocp.ocp_mock_test import (SEL_NAMES, UUID_INDEX,
                                         OCPFeatureController,
                                         OCPFeatureTestBase, OCPUUIDTests)
from tests.e2e.plugins.cmds_ocp import ocp_c4_layout as c4

needs_json = unittest.skipUnless(HAVE_JSON, 'built without json-c')

# Set Features Dword 11 (TEL-CFG-SF-13..20).
TPS_DISABLE = 1 << 8
TDFHRSFV = 1 << 9
TDFHRSF = 1 << 10
# Get Features completion Dword 0 (TEL-CFG-GF-4).
TVDFHRSS = 1 << 31

# Set Features Dword 10 bit 31.
SV = 1 << 31

GET_CMD = 'get-telemetry-profile'
SET_CMD = 'set-telemetry-profile'

REFUSED_MSG = ('The device does not support Telemetry Vendor Data Full '
               'Human Readable')
C4_FAILURE_MSG = ('Could not read the C4h log page for Telemetry Data '
                  'Format Support')


class TelemetryProfileController(OCPFeatureController):

    fid = 0xC8

    def __init__(self, sock_path):
        super().__init__(sock_path)
        self.dword0.update({0: 0x02, 1: 0x00, 2: 0x01})


class TelemetryProfileTestBase(OCPFeatureTestBase):

    controller_class = TelemetryProfileController


class TestSetTelemetryProfile(OCPUUIDTests, TelemetryProfileTestBase):

    without_uuid = (OPC_SET_FEATURES, SET_CMD, '-t', '1')

    def serve_c4(self, dclp15, version=3):
        self.server.logs[c4.LID] = c4.pack(version=version, dclp15=dclp15)

    def set_ok(self, *args):
        return self.assertOk(self.run_cmd(SET_CMD, *args))

    def set_fails(self, *args):
        result = self.run_cmd(SET_CMD, *args)
        self.assertNotEqual(result.returncode, 0,
                            f'command succeeded:\n{result.stdout}')
        return result.stdout + result.stderr

    def test_profile_is_cdw11(self):
        for tps in (0x01, 0xFF):
            with self.subTest(tps=tps):
                result = self.set_ok('--telemetry-profile-select', hex(tps))
                cmd = self.only(OPC_SET_FEATURES)
                self.assertEqual(
                    (cmd.cdw11, cmd.cdw10 & SV, cmd.nsid, cmd.uuid_index),
                    (tps, SV, NSID_ALL, UUID_INDEX))
                self.assertIn(f'Telemetry Profile Select: {hex(tps)}',
                              result.stdout)

    def test_a_profile_alone_reads_no_c4(self):
        self.set_ok('-t', '5')
        self.assertEqual(self.server.log_reads(c4.LID), [])

    def test_no_uuid_skips_the_uuid_lookup(self):
        """With --no-uuid the UUID List is not read and index 0 is sent,
        so a drive without the OCP UUID takes the Set."""
        self.server.uuid_slot = None
        self.set_ok('-t', '1', '--no-uuid')
        self.assertEqual(self.server.identifies(CNS_UUID_LIST), [])
        self.assertEqual(self.only(OPC_SET_FEATURES).uuid_index, 0)

    def test_no_uuid_reads_c4_with_index_0(self):
        self.server.uuid_slot = None
        self.serve_c4(c4.TVDFHRSPT)
        self.set_ok('-F', '1', '--no-uuid')
        self.assertEqual(self.server.identifies(CNS_UUID_LIST), [])
        reads = self.server.log_reads(c4.LID)
        self.assertEqual([c.uuid_index for c in reads], [0])
        self.assertEqual(self.only(OPC_SET_FEATURES).uuid_index, 0)

    def test_human_readable_alone_keeps_the_profile(self):
        self.serve_c4(c4.TVDFHRSPT | c4.TVDPHRSPT)
        result = self.set_ok('-F', '1')
        self.assertEqual(self.only(OPC_SET_FEATURES).cdw11,
                         TPS_DISABLE | TDFHRSFV | TDFHRSF)
        self.assertIn('Telemetry Profile Select: not changed', result.stdout)

    def test_profile_and_human_readable_together(self):
        self.serve_c4(c4.TVDFHRSPT)
        self.set_ok('-t', '2', '-F', '1')
        self.assertEqual(self.only(OPC_SET_FEATURES).cdw11,
                         2 | TDFHRSFV | TDFHRSF)

    def test_resulting_state_follows_the_truth_table(self):
        cases = [
            (c4.TVDFHRSPT | c4.TVDPHRSPT, '1', TDFHRSFV | TDFHRSF,
             'fully human readable'),
            (c4.TVDFHRSPT | c4.TVDPHRSPT, '0', TDFHRSFV,
             'partly human readable'),
            (c4.TVDFHRSPT, '0', TDFHRSFV, 'not human readable'),
        ]
        for dclp15, value, bits, state in cases:
            with self.subTest(dclp15=hex(dclp15), value=value):
                self.serve_c4(dclp15)
                result = self.set_ok('-t', '0', '-F', value)
                self.assertEqual(self.only(OPC_SET_FEATURES).cdw11, bits)
                self.assertIn(f'Telemetry Data Areas 3 and 4: {state}',
                              result.stdout)

    def test_human_readable_is_refused_without_tvdfhrspt(self):
        cases = {
            'version 3, part only': c4.pack(version=3, dclp15=c4.TVDPHRSPT),
            'version 2': c4.pack(version=2, dclp15=c4.TVDFHRSPT),
        }
        for name, page in cases.items():
            with self.subTest(name):
                self.server.logs[c4.LID] = page
                self.assertIn(REFUSED_MSG, self.set_fails('-F', '1'))
                self.assertEqual(self.cmds(OPC_SET_FEATURES), [])

    def test_human_readable_is_refused_when_c4_is_unreadable(self):
        self.server.logs[c4.LID] = SC_INVALID_FIELD
        self.assertIn(C4_FAILURE_MSG, self.set_fails('-F', '0'))
        self.assertEqual(self.cmds(OPC_SET_FEATURES), [])

    def test_full_human_readable_is_0_or_1(self):
        self.serve_c4(c4.TVDFHRSPT)
        self.set_fails('-F', '2')
        self.assertEqual(self.cmds(OPC_SET_FEATURES), [])

    def test_failing_set_features_fails(self):
        self.server.set_status = SC_INVALID_FIELD
        self.set_fails('-t', '1')

    def test_without_an_option_nothing_is_sent(self):
        result = self.run_cmd(SET_CMD)
        self.assertIn('Telemetry Profile Select or Full Human Readable is '
                      'required', result.stderr)
        self.assertEqual(self.cmds(OPC_SET_FEATURES), [])

    def test_without_an_option_exits_nonzero(self):
        self.assertNotEqual(self.run_cmd(SET_CMD).returncode, 0)


class TestGetTelemetryProfile(OCPUUIDTests, TelemetryProfileTestBase):

    without_uuid = (OPC_GET_FEATURES, GET_CMD)

    VALUE = TVDFHRSS | 7

    def get(self, *args):
        return self.assertOk(self.run_cmd(GET_CMD, *args))

    def test_sel(self):
        for sel, name in enumerate(SEL_NAMES):
            with self.subTest(sel=sel):
                printed, cmd = self.get_value(GET_CMD, '--sel', str(sel))
                self.assertEqual(cmd.sel, sel)
                self.assertEqual(printed, (name, self.server.dword0[sel]))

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

    def test_fields_are_decoded(self):
        self.server.dword0[0] = self.VALUE
        out = self.get().stdout
        self.assertIn('Telemetry Profile Selected (TPS): 7', out)
        self.assertIn('Telemetry Vendor Data Full Human Readable '
                      '(TVDFHR): 1', out)

    def test_cleared_bit_decodes_as_zero(self):
        self.server.dword0[0] = 3
        out = self.get().stdout
        self.assertIn('Telemetry Profile Selected (TPS): 3', out)
        self.assertIn('Telemetry Vendor Data Full Human Readable '
                      '(TVDFHR): 0', out)

    def test_sel_3_prints_the_capabilities(self):
        out = self.get('--sel', '3').stdout
        self.assertIn('get-feature:0xC8 Supported capabilities value:', out)
        self.assertIn('Feature is saveable', out)
        self.assertIn('Feature is changeable', out)
        self.assertNotIn('Feature is per-namespace', out)
        self.assertNotIn('Telemetry Profile Selected', out)

    @needs_json
    def test_json(self):
        self.server.dword0[2] = self.VALUE
        out = self.get('-s', '2', '-o', 'json').stdout
        try:
            value = json.loads(out)
        except json.JSONDecodeError as exc:
            self.fail(f'-o json output is not valid JSON ({exc}): {out!r}')
        self.assertEqual(value, {
            'Select': 'Saved',
            'Value': self.VALUE,
            'Telemetry Profile Selected': 7,
            'Telemetry Vendor Data Full Human Readable': 1,
        })

    @needs_json
    def test_supported_capabilities_json(self):
        out = self.get('-s', '3', '-o', 'json').stdout
        try:
            value = json.loads(out)
        except json.JSONDecodeError as exc:
            self.fail(f'-o json output is not valid JSON ({exc}): {out!r}')
        self.assertEqual(value, {
            'Feature: 0xc8: select': ['saveable', 'changeable'],
        })

    def test_binary_is_refused(self):
        result = self.run_cmd(GET_CMD, '-o', 'binary')
        self.assertNotEqual(result.returncode, 0,
                            f'command succeeded:\n{result.stdout}')
        self.assertEqual(self.cmds(OPC_GET_FEATURES), [])


if __name__ == '__main__':
    main()
