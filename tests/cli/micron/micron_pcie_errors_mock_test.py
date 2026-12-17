#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Micron Technology, Inc.
#
#   Author: Broc Going <broc.going@micron.com>
#
"""Tests for the micron PCIe error commands, hardware-free.

vs-pcie-stats and clear-pcie-correctable-errors both report or reset PCIe
error state, and both pick their route from the drive model:

  M5407             a vendor 0xD6 admin command, which returns per-field
                    error counters for vs-pcie-stats and clears them for
                    clear-pcie-correctable-errors.
  M51CX/BY/CY       a vendor 0xC3 feature clearing the drive's counters,
                    then the AER route, for the clear command only.
  anything else     the PCIe AER status registers, read and written
                    directly in the device's PCI config space (the
                    "config" sysfs attribute the controller's "device"
                    symlink resolves to), which the plugin locates by
                    walking the PCI Express Extended Capability list.

On hardware only the attached drive's route runs, and the AER route needs a
device that exposes the AER capability. Here the model is an input and the
fake sysfs tree's PCI device directory gets a synthetic "config" file
modeling the AER capability and its two status registers, so all three
routes and their failure modes are covered.

Tests in this module verify:
  * Which route each model takes, and the fall-back to AER when the M5407
    vendor route fails.
  * M51CX/BY/CY clearing the AER register after the 0xC3 feature, and
    failing when the feature fails, or when the AER clear fails for a
    reason other than those below.
  * A host with no way to reach the AER register -- kernel lockdown
    refusing the write (EPERM), a read-only sysfs (EROFS), a denied open
    (EACCES), or no config space, no extended config space or no AER
    capability (ENOENT): M51CX/BY/CY succeed on the 0xC3 feature alone,
    other models fail naming the cause.
  * vs-pcie-stats decoding: per-field counters from 0xD6, single status bits
    from the AER registers, the three text layouts and the JSON form.
  * clear-pcie-correctable-errors writing all ones to the correctable status
    register, reporting the value read back, and staying idempotent.
  * The failure paths of vs-pcie-stats and of the clear on models other
    than M51CX/BY/CY: no AER capability at all, config space that ends
    before the extended capabilities, and a device with no PCI config
    space to read.
  * A config space read failure while looking for the AER capability
    failing every model, M51CX/BY/CY included.
  * Error handling for a non-existent device and a bad --output-format.

Usage: python3 micron_pcie_errors_mock_test.py <nvme-binary> <mock-lib>
"""

import json
import os
import re
import struct
from pathlib import Path

from tests.cli.nvme_mock import SC_INVALID_FIELD, Reply, main
from micron_mock_test import OPC_VENDOR_D6, TestMicronMock

_STATS = "vs-pcie-stats"
_CLEAR = "clear-pcie-correctable-errors"

_FID_CLEAR_PCI_CORRECTABLE = 0xC3
_C3H_FAILED_MSG = "Failed to clear the drive's PCIe correctable error counters"
_NOT_PERMITTED_MSG = ("Clearing the PCIe AER correctable error status is not "
                      "permitted by the kernel")
_READ_ONLY_MSG = ("Clearing the PCIe AER correctable error status is not "
                  "possible: sysfs is mounted read-only")
_ACCESS_DENIED_MSG = ("Clearing the PCIe AER correctable error status is "
                      "not possible: access to PCI config space denied")
_NO_AER_MSG = ("Clearing the PCIe AER correctable error status is not "
               "possible: no PCI config space or PCIe AER capability found")
_NO_AER_CAP_ERROR = "Device has no PCIe AER capability"
_CONFIG_READ_ERROR = "device/config: Input/output error"

_JSON_KEY = "PCIE Stats"

# Where the plugin finds the AER capability and its status registers, per
# the PCIe Base Specification -- the same offsets setpci used to name as
# "ECAP_AER+0x10.L" (correctable) and "ECAP_AER+0x4.L" (uncorrectable).
_PCI_EXT_CAP_ID_AER = 0x0001
_AER_CAP_OFFSET = 0x100
_AER_UNCORRECTABLE_OFFSET = _AER_CAP_OFFSET + 0x04
_AER_CORRECTABLE_OFFSET = _AER_CAP_OFFSET + 0x10
_CONFIG_SIZE = _AER_CORRECTABLE_OFFSET + 4

# Uncorrectable fields, in the order the command emits them, with the bit each
# occupies in the register it is decoded from and its offset in the counter
# struct.
_UNCORRECTABLE_FIELDS = (
    ("Unsupported Request Error Status (URES)", 20, 15),
    ("ECRC Error Status (ECRCES)", 19, 14),
    ("Malformed TLP Status (MTS)", 18, 13),
    ("Receiver Overflow Status (ROS)", 17, 12),
    ("Unexpected Completion Status (UCS)", 16, 11),
    ("Completer Abort Status (CAS)", 15, 10),
    ("Completion Timeout Status (CTS)", 14, 9),
    ("Flow Control Protocol Error Status (FCPES)", 13, 8),
    ("Poisoned TLP Status (PTS)", 12, 7),
    ("Data Link Protocol Error Status (DLPES)", 4, 6),
)

_CORRECTABLE_FIELDS = (
    ("Advisory Non-Fatal Error Status (ANFES)", 13, 5),
    ("Replay Timer Timeout Status (RTS)", 12, 4),
    ("REPLAY_NUM Rollover Status (RRS)", 8, 3),
    ("Bad DLLP Status (BDS)", 7, 2),
    ("Bad TLP Status (BTS)", 6, 1),
    ("Receiver Error Status (RES)", 0, 0),
)

_ALL_FIELDS = _UNCORRECTABLE_FIELDS + _CORRECTABLE_FIELDS
_ALL_NAMES = tuple(name for name, _, _ in _ALL_FIELDS)

# struct pcie_error_counters: 16 u16 counters.
_COUNTER_STRUCT_SIZE = 32

# Models that decode the AER registers into per-field bits rather than
# printing the raw register values.
_BIT_DECODE_MODELS = ('M5407', 'M5410')

# A model that takes the AER route and prints the raw register values.
_GENERIC_MODEL = 'M51BX'


def pack_error_counters(values=()):
    """Build a struct pcie_error_counters. @values maps a field name to its
    counter value."""
    buf = bytearray(_COUNTER_STRUCT_SIZE)
    offsets = {name: index for name, _, index in _ALL_FIELDS}
    for name, value in dict(values).items():
        struct.pack_into('<H', buf, offsets[name] * 2, value)
    return bytes(buf)


def build_pci_config(correctable=0, uncorrectable=0):
    """Build a minimal PCI config-space blob exposing a single PCI Express
    Extended Capability -- Advanced Error Reporting, immediately ending the
    list -- with its two status registers set to @correctable/@uncorrectable.
    """
    buf = bytearray(_CONFIG_SIZE)
    header = _PCI_EXT_CAP_ID_AER | (1 << 16)  # version 1, next = 0 (end)
    struct.pack_into('<I', buf, _AER_CAP_OFFSET, header)
    struct.pack_into('<I', buf, _AER_UNCORRECTABLE_OFFSET, uncorrectable)
    struct.pack_into('<I', buf, _AER_CORRECTABLE_OFFSET, correctable)
    return bytes(buf)


class PcieTestBase(TestMicronMock):
    """Fake PCI config space exposing (or not) the AER capability."""

    def config_path(self):
        """Path to the fake PCI device's "config" sysfs attribute, reached
        the same way the plugin reaches it: through the controller's
        "device" symlink."""
        device_link = self.sysfs_path_ctrl() / "device"
        return Path(os.path.realpath(device_link)) / "config"

    def install_aer(self, correctable=0, uncorrectable=0):
        """Give the fake PCI device an AER capability with these register
        values."""
        self.config_path().write_bytes(
            build_pci_config(correctable, uncorrectable))

    def install_config_without_aer(self):
        """A device with extended config space, but no AER capability in
        it."""
        self.config_path().write_bytes(bytes(_CONFIG_SIZE))

    def install_config_without_extended_space(self):
        """A device whose config space ends before the extended
        capabilities, as one with only conventional config space does."""
        self.config_path().write_bytes(bytes(_AER_CAP_OFFSET))

    def refuse_config_writes(self):
        """Fail writes to the config space with EPERM, as kernel lockdown
        does."""
        self.env['MOCK_PWRITE_EPERM'] = str(self.config_path())

    def mount_sysfs_read_only(self):
        """Fail opening the config space for writing with EROFS, as a
        read-only sysfs mount does."""
        self.env['MOCK_OPEN_EROFS'] = str(self.config_path())

    def deny_config_access(self):
        """Fail opening the config space for writing with EACCES, as a
        denying security policy does."""
        self.env['MOCK_OPEN_EACCES'] = str(self.config_path())

    def install_truncated_capability_list(self):
        """A device whose capability list points past the end of its
        config space, so walking the list hits a short read."""
        buf = bytearray(_AER_CAP_OFFSET + 4)
        header = 0x0003 | (1 << 16) | (0x200 << 20)  # not AER, next = 0x200
        struct.pack_into('<I', buf, _AER_CAP_OFFSET, header)
        self.config_path().write_bytes(bytes(buf))

    def fail_config_writes(self):
        """Fail writes to the config space with EIO."""
        self.env['MOCK_PWRITE_EIO'] = str(self.config_path())

    def register_value(self, offset, default=0):
        """Return a register's current value out of the fake config file."""
        if not self.config_path().exists():
            return default
        data = self.config_path().read_bytes()
        return struct.unpack_from('<I', data, offset)[0]

    def correctable_value(self, default=0):
        return self.register_value(_AER_CORRECTABLE_OFFSET, default)

    def uncorrectable_value(self, default=0):
        return self.register_value(_AER_UNCORRECTABLE_OFFSET, default)

    @staticmethod
    def expected_bits(correctable, uncorrectable):
        """Return the per-field values the AER bit decode should produce."""
        expected = {}
        for name, bit, _ in _UNCORRECTABLE_FIELDS:
            expected[name] = (uncorrectable >> bit) & 1
        for name, bit, _ in _CORRECTABLE_FIELDS:
            expected[name] = (correctable >> bit) & 1
        return expected


class TestMicronVsPcieStats(PcieTestBase):
    """vs-pcie-stats across its three routes."""

    def json_stats(self, device=None):
        data = self.run_plugin_cmd_json(_STATS, device=device)
        self.assertIn(_JSON_KEY, data,
                      f"Expected top-level {_JSON_KEY!r}, got {list(data)}")
        array = data[_JSON_KEY]
        self.assertIsInstance(array, list)
        self.assertEqual(len(array), 1,
                         f"Expected one stats object, got {len(array)}")
        return array[0]

    def text_fields(self, stdout):
        """Return {field: value} from the named-field text layout."""
        fields = {}
        for name, _, _ in _ALL_FIELDS:
            m = re.search(r"^" + re.escape(name) + r"\s*:\s*(\d+)$", stdout,
                          re.MULTILINE)
            if m:
                fields[name] = int(m.group(1))
        return fields

    # ---------------------------------------------------------------- #
    # Route selection                                                  #
    # ---------------------------------------------------------------- #

    def test_m5407_reads_the_vendor_counters(self):
        """M5407 gets per-field counters from the 0xD6 command.

        No AER capability is installed at all: if the plugin fell back to
        it regardless, the command would fail with no config space to
        read, and this would catch that instead of silently passing.
        """
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = pack_error_counters()
        self.run_plugin_cmd_check(_STATS)

        self.assertIn(OPC_VENDOR_D6, self.server.opcodes())

    def test_other_models_read_the_aer_registers(self):
        """Off M5407 the values come from the AER registers."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0x1234, uncorrectable=0xabcd)
        result = self.run_plugin_cmd_check(_STATS)

        self.assertNotIn(OPC_VENDOR_D6, self.server.opcodes())
        self.assertIn("Device correctable errors detected: 0x1234",
                      result.stdout)
        self.assertIn("Device uncorrectable errors detected: 0xabcd",
                      result.stdout)

    def test_vendor_failure_falls_back_to_the_aer_registers(self):
        """A M5407 drive rejecting 0xD6 still reports what AER knows."""
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = SC_INVALID_FIELD
        self.install_aer(correctable=1 << 12)
        result = self.run_plugin_cmd_check(_STATS)

        self.assertIn(OPC_VENDOR_D6, self.server.opcodes())
        self.assertEqual(self.text_fields(result.stdout)
                         ["Replay Timer Timeout Status (RTS)"], 1)

    # ---------------------------------------------------------------- #
    # Counter route decoding                                           #
    # ---------------------------------------------------------------- #

    def test_counters_are_decoded_per_field(self):
        """Each counter in the vendor struct lands in its own field."""
        values = {name: index + 1
                  for index, (name, _, _) in enumerate(_ALL_FIELDS)}
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = pack_error_counters(values)
        result = self.run_plugin_cmd_check(_STATS)

        self.assertEqual(self.text_fields(result.stdout), values)
        self.assertEqual(self.json_stats(), values)

    def test_counters_report_the_full_range(self):
        """A counter is 16 bits wide, so 65535 must not wrap or go negative."""
        values = {name: 0xFFFF for name, _, _ in _ALL_FIELDS}
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = pack_error_counters(values)

        self.assertEqual(self.json_stats(), values)

    def test_counter_route_requests_the_whole_struct(self):
        """The 0xD6 read asks for the counter struct, with cdw10 set to 1."""
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = pack_error_counters()
        self.run_plugin_cmd_check(_STATS)
        vendor = [c for c in self.server.commands
                  if c.opcode == OPC_VENDOR_D6]

        self.assertEqual(len(vendor), 1)
        self.assertEqual(vendor[0].data_len, _COUNTER_STRUCT_SIZE)
        self.assertEqual(vendor[0].cdw10, 1)

    # ---------------------------------------------------------------- #
    # AER route decoding                                               #
    # ---------------------------------------------------------------- #

    def test_aer_bits_are_decoded_to_their_fields(self):
        """On a bit-decoding model each field reports one register bit."""
        correctable = (1 << 0) | (1 << 6) | (1 << 12)     # RES, BTS, RTS
        uncorrectable = (1 << 4) | (1 << 12) | (1 << 20)  # DLPES, PTS, URES
        expected = self.expected_bits(correctable, uncorrectable)

        for model in _BIT_DECODE_MODELS:
            with self.subTest(model=model):
                self.select_model(model)
                self.install_aer(correctable=correctable,
                                  uncorrectable=uncorrectable)
                result = self.run_plugin_cmd_check(_STATS)

                self.assertEqual(self.text_fields(result.stdout), expected)

    def test_aer_bit_decode_covers_every_field(self):
        """Every field's bit is read from the register it belongs to."""
        for name, bit, _ in _CORRECTABLE_FIELDS:
            with self.subTest(field=name):
                self.select_model('M5410')
                self.install_aer(correctable=1 << bit)
                stats = self.json_stats()

                self.assertEqual(stats[name], 1)
                others = {k: v for k, v in stats.items() if k != name}
                self.assertEqual(set(others.values()), {0},
                                 f"setting bit {bit} affected another field")

    def test_aer_uncorrectable_bits_come_from_their_own_register(self):
        """The two registers are decoded independently."""
        for name, bit, _ in _UNCORRECTABLE_FIELDS:
            with self.subTest(field=name):
                self.select_model('M5410')
                self.install_aer(uncorrectable=1 << bit)
                stats = self.json_stats()

                self.assertEqual(stats[name], 1)

    def test_json_always_reports_every_field(self):
        """All 16 fields appear whichever route produced the values."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer()

        self.assertEqual(sorted(self.json_stats()), sorted(_ALL_NAMES))

    # ---------------------------------------------------------------- #
    # Text layouts                                                     #
    # ---------------------------------------------------------------- #

    def test_generic_model_prints_the_raw_register_values(self):
        """A model with neither route prints the two registers in hex."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0x1234, uncorrectable=0xABCD)
        result = self.run_plugin_cmd_check(_STATS)

        self.assertIn("PCIE Stats:", result.stdout)
        self.assertIn("Device correctable errors detected: 0x1234",
                      result.stdout)
        self.assertIn("Device uncorrectable errors detected: 0xabcd",
                      result.stdout)

    def test_generic_model_prints_no_named_fields(self):
        """The raw layout and the named layout are alternatives."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0x1234)
        result = self.run_plugin_cmd_check(_STATS)

        self.assertEqual(self.text_fields(result.stdout), {})

    def test_bit_decoding_models_print_named_fields(self):
        """The bit-decoding models list each field rather than the register."""
        for model in _BIT_DECODE_MODELS:
            with self.subTest(model=model):
                self.select_model(model)
                self.install_aer(correctable=0x1234)
                result = self.run_plugin_cmd_check(_STATS)

                self.assertNotIn("PCIE Stats:", result.stdout)
                self.assertEqual(sorted(self.text_fields(result.stdout)),
                                 sorted(_ALL_NAMES))

    def test_json_is_the_same_shape_for_every_route(self):
        """JSON hides the route difference the text layouts expose."""
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = pack_error_counters()
        counter_keys = sorted(self.json_stats())

        self.select_model(_GENERIC_MODEL)
        self.install_aer()

        self.assertEqual(sorted(self.json_stats()), counter_keys)

    def test_default_output_is_text(self):
        self.select_model(_GENERIC_MODEL)
        self.install_aer()
        result = self.run_plugin_cmd_check(_STATS)

        with self.assertRaises(ValueError,
                               msg="default output must not be JSON"):
            json.loads(result.stdout)

    # ---------------------------------------------------------------- #
    # Failure paths                                                    #
    # ---------------------------------------------------------------- #

    def test_missing_config_space_is_reported(self):
        """With no PCI config space to read, the AER route cannot report
        anything."""
        self.select_model(_GENERIC_MODEL)
        result = self.run_plugin_cmd(_STATS)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("config", result.stderr)

    def test_missing_aer_capability_is_reported(self):
        """Config space without an AER capability is reported, not decoded
        as all-zero registers."""
        self.select_model(_GENERIC_MODEL)
        self.install_config_without_aer()
        result = self.run_plugin_cmd(_STATS)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Device has no PCIe AER capability", result.stderr)

    def test_missing_extended_config_space_is_reported(self):
        """Config space that ends before the extended capabilities holds no
        AER capability, and is reported as such."""
        self.select_model(_GENERIC_MODEL)
        self.install_config_without_extended_space()
        result = self.run_plugin_cmd(_STATS)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_NO_AER_CAP_ERROR, result.stderr)

    def test_truncated_capability_list_is_reported(self):
        """A short read past the first capability is a read failure, not a
        missing AER capability."""
        self.select_model(_GENERIC_MODEL)
        self.install_truncated_capability_list()
        result = self.run_plugin_cmd(_STATS)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_CONFIG_READ_ERROR, result.stderr)
        self.assertNotIn(_NO_AER_CAP_ERROR, result.stderr)

    def test_invalid_output_format_returns_error(self):
        self.select_model(_GENERIC_MODEL)
        self.install_aer()
        self.check_output_format_rejected(_STATS, "notaformat")

    def test_bad_device_returns_error(self):
        self.check_bad_device_name(_STATS)


class TestMicronClearPcieCorrectableErrors(PcieTestBase):
    """clear-pcie-correctable-errors across its three routes."""

    def test_hyperscale_models_clear_the_feature_and_the_aer_register(self):
        """M51CX/BY/CY clear through the 0xC3 feature and then the AER route.

        The 0xC3 feature clears the drive's own counters (OCP C0h log), not
        the AER status register vs-pcie-stats reports for these models, so
        that register is cleared as well.
        """
        for model in ('M51CX', 'M51BY', 'M51CY'):
            with self.subTest(model=model):
                self.select_model(model)
                self.server.commands.clear()
                self.install_aer(correctable=0xFF)
                result = self.run_plugin_cmd_check(_CLEAR, args="--verbose")

                written = [c for c in self.server.commands
                           if c.fid == _FID_CLEAR_PCI_CORRECTABLE]
                self.assertTrue(written, "the 0xC3 feature was never written")
                self.assertEqual(self.correctable_value(), 0xffffffff)
                self.assertIn("Device correctable errors detected:",
                              result.stdout)
                self.assertIn("Device correctable errors cleared!",
                              result.stdout + result.stderr)

    def check_hyperscale_unreachable_aer_succeeds(self, msg):
        """Run the M51CX clear on a host set up so the AER register cannot
        be reached, and check that the 0xC3 feature alone succeeds, with
        @msg naming the cause under --verbose and no error reported."""
        self.select_model('M51CX')
        result = self.run_plugin_cmd_check(_CLEAR, args="--verbose")
        output = result.stdout + result.stderr

        written = [c for c in self.server.commands
                   if c.fid == _FID_CLEAR_PCI_CORRECTABLE]
        self.assertTrue(written, "the 0xC3 feature was never written")
        self.assertIn(msg, output)
        self.assertIn("Device correctable errors cleared!", output)
        self.assertNotIn(_NO_AER_CAP_ERROR, output)
        self.assertNotIn("Device correctable errors detected:", result.stdout)

    def test_hyperscale_missing_aer_capability_succeeds(self):
        """Without an AER capability, the 0xC3 feature alone is a
        success."""
        self.install_config_without_aer()
        self.check_hyperscale_unreachable_aer_succeeds(_NO_AER_MSG)

    def test_hyperscale_missing_config_space_succeeds(self):
        """Without PCI config space, the 0xC3 feature alone is a
        success."""
        self.check_hyperscale_unreachable_aer_succeeds(_NO_AER_MSG)

    def test_hyperscale_read_only_sysfs_succeeds(self):
        """On a read-only sysfs, the 0xC3 feature alone is a success, and
        the AER register is left as it was."""
        self.install_aer(correctable=0xFF)
        self.mount_sysfs_read_only()
        self.check_hyperscale_unreachable_aer_succeeds(_READ_ONLY_MSG)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_hyperscale_missing_extended_config_space_succeeds(self):
        """With config space that ends before the extended capabilities,
        so with no AER capability, the 0xC3 feature alone is a success."""
        self.install_config_without_extended_space()
        self.check_hyperscale_unreachable_aer_succeeds(_NO_AER_MSG)

    def test_hyperscale_denied_access_succeeds(self):
        """When opening the config space is denied, the 0xC3 feature alone
        is a success, and the AER register is left as it was."""
        self.install_aer(correctable=0xFF)
        self.deny_config_access()
        self.check_hyperscale_unreachable_aer_succeeds(_ACCESS_DENIED_MSG)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_hyperscale_aer_failure_fails_the_command(self):
        """Any other failed AER clear after a successful 0xC3 feature is a
        failure, not reported as cleared: here a write failing with
        EIO."""
        self.select_model('M51CX')
        self.install_aer(correctable=0xFF)
        self.fail_config_writes()
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        written = [c for c in self.server.commands
                   if c.fid == _FID_CLEAR_PCI_CORRECTABLE]
        self.assertTrue(written, "the 0xC3 feature was never written")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Failed to clear error count", result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)

    def test_hyperscale_config_read_failure_fails_the_command(self):
        """A config space read failure while looking for the AER
        capability is a failure, not a missing capability: here a short
        read past the first capability."""
        self.select_model('M51CX')
        self.install_truncated_capability_list()
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        written = [c for c in self.server.commands
                   if c.fid == _FID_CLEAR_PCI_CORRECTABLE]
        self.assertTrue(written, "the 0xC3 feature was never written")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_CONFIG_READ_ERROR, result.stderr)
        self.assertNotIn(_NO_AER_MSG, result.stdout + result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)

    def test_hyperscale_refused_aer_write_succeeds(self):
        """When the kernel refuses the AER write with EPERM, the 0xC3
        feature alone is a success, and the skipped AER clear is reported
        with --verbose."""
        self.select_model('M51CX')
        self.install_aer(correctable=0xFF)
        self.refuse_config_writes()
        result = self.run_plugin_cmd_check(_CLEAR, args="--verbose")
        output = result.stdout + result.stderr

        written = [c for c in self.server.commands
                   if c.fid == _FID_CLEAR_PCI_CORRECTABLE]
        self.assertTrue(written, "the 0xC3 feature was never written")
        self.assertEqual(self.correctable_value(), 0xFF)
        self.assertIn(_NOT_PERMITTED_MSG, output)
        self.assertIn("Device correctable errors cleared!", output)
        self.assertNotIn("Failed to clear error count", output)
        self.assertNotIn("Device correctable errors detected:", result.stdout)

    def test_aer_route_fails_on_a_refused_write(self):
        """Off M51CX/BY/CY the AER clear is all there is, so a refused write
        fails the command, naming the likely cause."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0xFF)
        self.refuse_config_writes()
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_NOT_PERMITTED_MSG, result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_aer_route_fails_when_access_is_denied(self):
        """Off M51CX/BY/CY a denied open of the config space fails the
        command, naming the cause."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0xFF)
        self.deny_config_access()
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_ACCESS_DENIED_MSG, result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_aer_route_fails_on_a_read_only_sysfs(self):
        """Off M51CX/BY/CY a read-only sysfs fails the command, naming the
        cause."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0xFF)
        self.mount_sysfs_read_only()
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_READ_ONLY_MSG, result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_vendor_feature_sets_the_clear_bit(self):
        """The clear request is the top bit of the feature value."""
        self.select_model('M51CX')
        self.install_aer()
        self.run_plugin_cmd_check(_CLEAR)
        written = [c for c in self.server.commands
                   if c.fid == _FID_CLEAR_PCI_CORRECTABLE]

        self.assertEqual(written[0].cdw11, 1 << 31)

    def test_m5407_uses_the_vendor_opcode(self):
        """M5407 clears with the 0xD6 command."""
        self.select_model('M5407')
        self.server.admin[OPC_VENDOR_D6] = b""
        result = self.run_plugin_cmd_check(_CLEAR, args="--verbose")

        self.assertIn(OPC_VENDOR_D6, self.server.opcodes())
        self.assertIn("Device correctable errors cleared!",
                      result.stdout + result.stderr)

    def assert_feature_failure_fails_the_command(self, result):
        """The command failed on the 0xC3 feature, named it, and left the
        AER register alone."""
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_C3H_FAILED_MSG, result.stderr)
        self.assertNotIn("Device correctable errors cleared!",
                         result.stdout + result.stderr)
        self.assertNotIn("Device correctable errors detected:", result.stdout)
        self.assertEqual(self.correctable_value(), 0xFF)

    def test_vendor_feature_failure_fails_the_command(self):
        """A drive rejecting 0xC3 fails the command without an AER clear.

        The AER clear does not clear the drive's counters, so it is no
        substitute for the feature.
        """
        self.select_model('M51CX')
        self.server.features[_FID_CLEAR_PCI_CORRECTABLE] = SC_INVALID_FIELD
        self.install_aer(correctable=0xFF)
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        self.assert_feature_failure_fails_the_command(result)

    def test_non_zero_feature_result_fails_the_command(self):
        """The feature reporting a non-zero result counts as a failure.

        A drive that accepts the command but reports a problem must not be
        treated as a successful clear.
        """
        self.select_model('M51CX')
        self.server.features[_FID_CLEAR_PCI_CORRECTABLE] = Reply(result=1)
        self.install_aer(correctable=0xFF)
        result = self.run_plugin_cmd(_CLEAR, args="--verbose")

        self.assert_feature_failure_fails_the_command(result)

    def test_aer_route_writes_all_ones_to_the_correctable_register(self):
        """Clearing writes ones to every bit of the correctable register,
        then reports back whatever is at that offset.

        Real AER hardware clears on such a write (write-1-to-clear), making
        a real readback come back 0; the fake config file is a plain file
        with no such behavior, so it just echoes back what was written.
        """
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0x1234)
        result = self.run_plugin_cmd_check(_CLEAR)

        self.assertEqual(self.correctable_value(), 0xffffffff)
        self.assertIn("Device correctable errors detected: ffffffff",
                      result.stdout)

    def test_aer_route_leaves_the_uncorrectable_register_alone(self):
        """Only the correctable status register is cleared."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0xFF, uncorrectable=0xAA)
        self.run_plugin_cmd_check(_CLEAR)

        self.assertEqual(self.uncorrectable_value(), 0xAA)

    def test_clearing_twice_succeeds(self):
        """Clearing an already-cleared register is not an error."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0xFF)

        first = self.run_plugin_cmd_check(_CLEAR)
        second = self.run_plugin_cmd_check(_CLEAR)

        self.assertIn("Device correctable errors detected: ffffffff",
                      first.stdout)
        self.assertEqual(first.stdout, second.stdout)

    def test_verbose_message_on_the_aer_route(self):
        """Every route reports the same success message."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer()
        result = self.run_plugin_cmd_check(_CLEAR, args="--verbose")

        self.assertIn("Device correctable errors cleared!",
                      result.stdout + result.stderr)

    def test_missing_config_space_is_reported(self):
        """With no PCI config space to read, the AER route cannot clear
        anything."""
        self.select_model(_GENERIC_MODEL)
        result = self.run_plugin_cmd(_CLEAR)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_NO_AER_MSG, result.stderr)

    def test_missing_aer_capability_is_reported(self):
        self.select_model(_GENERIC_MODEL)
        self.install_config_without_aer()
        result = self.run_plugin_cmd(_CLEAR)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_NO_AER_MSG, result.stderr)

    def test_missing_extended_config_space_is_reported(self):
        self.select_model(_GENERIC_MODEL)
        self.install_config_without_extended_space()
        result = self.run_plugin_cmd(_CLEAR)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(_NO_AER_MSG, result.stderr)

    def test_unknown_model_still_takes_the_aer_route(self):
        """The command has no model gate; an unrecognised drive uses AER."""
        self.select_model(None)
        self.install_aer(correctable=0x10)
        result = self.run_plugin_cmd_check(_CLEAR)

        self.assertIn("Device correctable errors detected: ffffffff",
                      result.stdout)

    def test_namespace_path_succeeds(self):
        """A namespace path resolves to its parent controller."""
        self.select_model(_GENERIC_MODEL)
        self.install_aer(correctable=0x10)
        result = self.run_plugin_cmd_check(_CLEAR, device=self.ns)

        self.assertIn("Device correctable errors detected: ffffffff",
                      result.stdout)

    def test_bad_device_returns_error(self):
        self.check_bad_device_name(_CLEAR)


if __name__ == '__main__':
    main()
