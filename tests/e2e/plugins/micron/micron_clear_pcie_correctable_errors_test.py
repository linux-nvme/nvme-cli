# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Micron Technology, Inc.
#
#   Author: Broc Going <broc.going@micron.com>
#
"""Tests for the micron clear-pcie-correctable-errors command.

The clear-pcie-correctable-errors command resets the PCIe correctable
error status and has two model-dependent success paths:

  NVMe command path:
    Clears the drive's own correctable error counters by issuing an NVMe
    command on drives that support it -- either an NVMe set-features
    command or a vendor-specific admin passthru command, depending on the
    model.  After the set-features command (feature 0xC3), the AER path
    below also runs where the platform supports it; on other platforms,
    and when the host offers no way to reach the register (kernel
    lockdown, a read-only sysfs, a denied open, no AER capability), the
    command succeeds without it.  After the passthru command, no
    correctable-error value is read back or reported.  A failed
    set-features command fails the command; a failed passthru command
    falls back to the AER path.

  AER/sysfs path:
    Writes 0xffffffff to the correctable error status register (via the
    device's PCI config space in sysfs) to clear all error bits, then
    reads the register back and prints the value to stdout.  On Windows, PCIe
    register writes are unsupported and drives without a dedicated clear
    command fail with -ENOTSUP; on Linux they fail with -EPERM under
    kernel lockdown, which refuses the write, with -EROFS on a read-only
    sysfs, with -EACCES when opening the config space is denied, and with
    -ENOENT without config space or an AER capability.

Which path runs depends on the drive model present in the test
environment, so the tests probe for support and assert only the
behaviour common to whichever path is exercised.

The route each drive model takes, the AER failure paths and the argument
surface are covered without hardware in micron_pcie_errors_mock_test.py.

Tests in this module verify:
  * Successful exit for controller and namespace device paths.
  * The verbose success message across every path (on stdout or stderr;
    the stream is chosen by nvme-cli core, not this plugin), and the
    AER/sysfs read-back value on stdout.
  * A read-back correctable error count of zero after an AER clear.
  * Idempotency: clearing an already-cleared register still succeeds.
  * Windows never reaching the AER registers.
  * Graceful skipping when the platform or the controller (e.g. one which
    is no PCIe device) does not support the command.
"""

import re

from .micron_test import TestMicron

_COMMAND = "clear-pcie-correctable-errors"

_WINDOWS_AER_UNSUPPORTED_MSG = "register writes not supported on the current platform"
_AER_CLEAR_FAILED_MSG = "Failed to clear error count"
_AER_READBACK_FAILED_MSG = "Failed to retrieve error count"
_PCI_ADDR_FAILED_MSG = "Failed to get PCI address"
_C3H_FAILED_MSG = "Failed to clear the drive's PCIe correctable error counters"
_AER_UNREACHABLE_MSG = "Clearing the PCIe AER correctable error status is not"
_UNSUPPORTED_MSGS = (
    _WINDOWS_AER_UNSUPPORTED_MSG,
    _AER_UNREACHABLE_MSG,
    _AER_CLEAR_FAILED_MSG,
    _AER_READBACK_FAILED_MSG,
    _PCI_ADDR_FAILED_MSG,
)
_AER_STDOUT_MARKER = "Device correctable errors detected:"
_VERBOSE_CLEARED_MSG = "Device correctable errors cleared!"


class TestMicronClearPcieCorrectableErrors(TestMicron):
    """Test suite for the micron clear-pcie-correctable-errors plugin command."""

    def _run_clear(self, device=None, args=""):
        """Run clear-pcie-correctable-errors and return the CompletedProcess result."""
        return self.run_plugin_cmd(_COMMAND, device=device, args=args)

    def _is_clear_supported(self):
        """Return True if clear-pcie-correctable-errors can succeed on this
        drive/platform.

        On Windows, PCIe register writes are unsupported, so drives without a
        dedicated clear command fail with the Windows-specific message below.
        On Linux, drives without a dedicated command fall back to the AER
        sysfs path, which can itself fail (e.g. no AER extended capability
        exposed by this device/kernel) -- always probe rather than assuming
        Linux support, since that fallback failure isn't platform-specific.
        The fallback needs the PCI config space of the controller, so it
        always fails for one which is no PCIe device, e.g. a fabrics one.
        """
        return not self._result_unsupported(self._run_clear())

    def _result_unsupported(self, result):
        """Return True if result is a clear that failed because the
        drive/platform does not support it."""
        if result.returncode == 0:
            return False
        if not self.is_windows() and not self.is_pci_device():
            return True
        return any(msg in result.stderr for msg in _UNSUPPORTED_MSGS)

    def _skip_unsupported(self):
        self.skipTest(
            "clear-pcie-correctable-errors is not supported on this drive/platform"
        )

    def _skip_if_clear_unavailable(self):
        """Skip the calling test if the clear command cannot succeed on this
        drive/platform."""
        if not self._is_clear_supported():
            self._skip_unsupported()

    def _skip_if_clear_result_unsupported(self, result):
        """Skip the calling test if result shows the clear command cannot
        succeed on this drive/platform."""
        if self._result_unsupported(result):
            self._skip_unsupported()

    def test_windows_cannot_write_the_aer_registers(self):
        """On Windows no drive reaches the AER registers.

        micron_clear_pcie_aer_correctable_errors() is a stub returning -ENOTSUP
        on Windows (plugins/micron/micron-utils-win.c).  Mock tests are not
        supported on Windows, so this path needs to be exercised on hardware.

        Only two outcomes are possible here: a vendor clear route
        (set-features 0xC3, or the M5407 0xD6 command) succeeds without
        touching the registers, or the command fails naming the cause --
        the platform limitation, or a failed 0xC3 feature, which has no
        AER fallback.
        """
        if not self.is_windows():
            self.skipTest(
                "micron_clear_pcie_aer_correctable_errors() only stubs out "
                "register writes on Windows; Linux writes them through sysfs"
            )

        result = self._run_clear(args="--verbose")
        combined = result.stdout + result.stderr

        self.assertNotIn(
            _AER_STDOUT_MARKER, combined,
            f"Reported an AER register read-back on a platform that cannot "
            f"reach the registers, so the value is fabricated; "
            f"stdout={result.stdout!r} stderr={result.stderr!r}",
        )

        if result.returncode != 0:
            self.assertNotIn(
                _VERBOSE_CLEARED_MSG, combined,
                f"Claimed the errors were cleared while failing, so a caller "
                f"cannot tell the clear did not happen; "
                f"stdout={result.stdout!r} stderr={result.stderr!r}",
            )
            self.assertTrue(
                any(msg in result.stderr for msg in
                    (_WINDOWS_AER_UNSUPPORTED_MSG, _C3H_FAILED_MSG)),
                f"Failed without naming the platform limitation or the "
                f"failed 0xC3 feature, so the reason is indistinguishable "
                f"from a drive or I/O error: {result.stderr!r}",
            )

    def test_command_exits_zero_on_success(self):
        """clear-pcie-correctable-errors exits 0 when the drive is reachable.

        Covers all hardware success paths. Which one is exercised depends on
        the drive model present in the test environment.
        """
        self._skip_if_clear_unavailable()
        result = self.run_plugin_cmd_check(_COMMAND)

        self.assertEqual(
            result.returncode, 0,
            f"Expected exit code 0, got {result.returncode}; "
            f"stderr={result.stderr!r}",
        )

    def test_verbose_output_reports_cleared(self):
        """With --verbose, every code path reports success.

        All paths print the same verbose message.  Which stream it lands on
        (stdout or stderr) is decided by nvme-cli core rather than this
        plugin and has changed before, so accept it on either stream.
        The AER/sysfs path additionally prints the read-back
        correctable value to stdout.
        """
        self._skip_if_clear_unavailable()
        result = self.run_plugin_cmd_check(_COMMAND, args="--verbose")
        stdout = result.stdout
        stderr = result.stderr

        # The verbose success message is emitted on every path.
        # Depending on nvme-cli's implementation of nvme_show_verbose_result,
        # it may land on stdout or stderr, so accept either.
        # Just confirm that the message is generated.
        self.assertIn(
            _VERBOSE_CLEARED_MSG, stdout + stderr,
            f"Expected verbose message {_VERBOSE_CLEARED_MSG!r} in stdout or "
            f"stderr, got stdout={stdout!r}, stderr={stderr!r}",
        )

        if _AER_STDOUT_MARKER in stdout:
            # AER/sysfs path: read-back value is printed to stdout.
            self.assertRegex(
                stdout,
                rf"{re.escape(_AER_STDOUT_MARKER)}\s+[0-9a-fA-F]+",
                f"Expected '{_AER_STDOUT_MARKER} <hex>', got: {stdout!r}",
            )

    def test_aer_path_reported_value_is_zero_after_clear(self):
        """After a clear, the read-back correctable error count is zero.

        The AER clear writes 0xffffffff to the correctable error status
        register, which clears all error bits.  Reading back
        the register immediately after should return 0x00000000.

        This test is skipped when the clear reports no read-back value: the
        M5407 passthru command, or the 0xC3 feature where the AER clear does
        not run (on Windows or FreeBSD, or on a Linux host that offers no way
        to reach the register).  Success there is validated by
        test_verbose_output_reports_cleared instead.
        """
        # The register is write-1-to-clear, so a separate support probe would
        # clear the state this test observes.
        result = self._run_clear()
        self._skip_if_clear_result_unsupported(result)
        self.assertEqual(
            result.returncode, 0,
            f"Expected exit code 0, got {result.returncode}; "
            f"stderr={result.stderr!r}",
        )
        stdout = result.stdout

        if _AER_STDOUT_MARKER not in stdout:
            self.skipTest(
                "No AER read-back value reported; the post-clear assertion "
                "applies only when the AER register is cleared"
            )

        m = re.search(rf"{re.escape(_AER_STDOUT_MARKER)}\s+([0-9a-fA-F]+)", stdout)
        self.assertIsNotNone(
            m,
            f"Could not parse correctable error value from output: {stdout!r}",
        )
        reported = int(m.group(1), 16)
        self.assertEqual(
            reported, 0,
            f"Expected correctable error count to be 0x0 after clear, "
            f"got 0x{m.group(1)}",
        )

    def test_command_is_idempotent(self):
        """clear-pcie-correctable-errors can be called twice and both invocations succeed.

        Clearing an already-cleared register must not cause an error.  Both
        success paths (the NVMe command path and AER/sysfs) should behave
        idempotently.
        """
        self._skip_if_clear_unavailable()
        result1 = self.run_plugin_cmd_check(_COMMAND)
        result2 = self.run_plugin_cmd_check(_COMMAND)

        self.assertEqual(
            result1.returncode, 0,
            f"First invocation failed: rc={result1.returncode}, "
            f"stderr={result1.stderr!r}",
        )
        self.assertEqual(
            result2.returncode, 0,
            f"Second invocation failed: rc={result2.returncode}, "
            f"stderr={result2.stderr!r}",
        )

    def test_namespace_device_succeeds(self):
        """clear-pcie-correctable-errors exits 0 when given a namespace path.

        micron_parse_options resolves the namespace device to its parent
        controller, so the clear operation should succeed regardless of whether
        a controller or namespace path is passed -- the same controller, so
        the shared ctrl-based support probe applies here too.
        """
        self._skip_if_clear_unavailable()
        result = self.run_plugin_cmd_check(_COMMAND, device=self.ns1)

        self.assertEqual(
            result.returncode, 0,
            f"Expected exit code 0 for namespace device, "
            f"got {result.returncode}; stderr={result.stderr!r}",
        )
