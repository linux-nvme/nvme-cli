#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
"""Tests for "nvme ocp clear-pcie-uncorrectable-errors" against a mocked
controller.

The command is checked against the OCP 2.8 specification (section
4.15.27): Set Features for FID CDh clears the PCIe uncorrectable error
counters with CDW11 bit 31, bits 30:0 reserved (CPCIESF-13, 14), and
cannot be saved (CPCIESF-10).

Tests in this module verify:
  * clear-pcie-uncorrectable-errors sets bit 31 of CDW11 for FID CDh
    with NSID 0 (NVMe Base 2.1 section 4.4), without Save, and the OCP
    UUID index (UUID-3), or index 0 with --no-uuid, and fails when Set
    Features fails.
  * Without the OCP UUID it sends nothing, and fails.

Runs nowhere but Linux: libmock_nvme.so is an LD_PRELOAD shim.

Usage:
    python3 ocp_clear_pcie_uncorrectable_errors_mock_test.py
        <nvme-binary> <mock-lib>
"""
from tests.cli.nvme_mock import OPC_SET_FEATURES, SC_INVALID_FIELD, main
from tests.cli.cmds_ocp.ocp_mock_test import (UUID_INDEX, OCPFeatureController,
                                         OCPFeatureTestBase, OCPUUIDTests)

SV = 1 << 31
CLEAR = 1 << 31

CLEAR_CMD = 'clear-pcie-uncorrectable-errors'


class ClearPcieUncorrectableController(OCPFeatureController):
    """Answers Set Features for FID CDh."""

    fid = 0xCD


class TestClearPcieUncorrectableErrors(OCPUUIDTests, OCPFeatureTestBase):

    controller_class = ClearPcieUncorrectableController
    without_uuid = (OPC_SET_FEATURES, CLEAR_CMD)

    def test_clear_sets_cdw11_bit_31(self):
        self.assertOk(self.run_cmd(CLEAR_CMD))
        cmd = self.only(OPC_SET_FEATURES)
        self.assertEqual(
            (cmd.cdw11, cmd.cdw10 & SV, cmd.nsid, cmd.uuid_index),
            (CLEAR, 0, 0, UUID_INDEX))

    def test_no_uuid_clears_with_index_0(self):
        self.assertOk(self.run_cmd(CLEAR_CMD, '--no-uuid'))
        self.assertEqual(self.only(OPC_SET_FEATURES).uuid_index, 0)

    def test_failing_set_features_fails(self):
        self.server.set_status = SC_INVALID_FIELD
        result = self.run_cmd(CLEAR_CMD)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    main()
