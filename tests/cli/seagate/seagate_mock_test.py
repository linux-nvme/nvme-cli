#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Seagate plugin commands.

The fixtures are built from the layouts of plugins/seagate/seagate-diag.h:
the supported log pages (LID C5h), the PCIe error log (LID CBh), the FW
activation history (LID C2h), the extended SMART log (LID C4h), the DRAM
SMART log (LID CFh), and the telemetry header, whose Data Area 3 Last
Block the telemetry commands read in chunks of 8 blocks after the header.

A model number of the legacy list (Jaguar or Panther) selects the other
branch of the commands which depend on it. vs-fw-activate-history prints
local time, so nvme runs with TZ=UTC.

vs-smart-add-log and vs-temperature-stats are also tested in
seagate_vs_smart_add_log_mock_test.py and
seagate_vs_temperature_stats_mock_test.py.

Usage: python3 seagate_mock_test.py <nvme-binary> <mock-lib>
"""
import errno
import json
import os
import re
import shlex
import struct
import subprocess

from tests.cli.nvme_mock import (CNS_CTRL, LID_SMART, LID_TELEMETRY_CTRL,
                                 LID_TELEMETRY_HOST, OPC_SET_FEATURES,
                                 SC_INTERNAL, MockTestCase, Reply, id_ctrl,
                                 main, smart_log)

_MN = 'ST800FM0173'
_JAGUAR_MN = 'ST1000KN0002'

_LID_FW_HISTORY = 0xC2
_LID_EXT_SMART = 0xC4
_LID_LOG_PAGES = 0xC5
_LID_PCIE_ERRORS = 0xCB
_LID_DRAM_SMART = 0xCF
_LID_SMART_C0 = 0xC0

_FID_CLEAR_FW_HISTORY = 0xC1
_FID_CLEAR_PCIE = 0xC3
_FID_CLEAR_PCIE_JAGUAR = 0xE1

# 2023-11-14 22:13:20.123 UTC, in ms
_TIMESTAMP_MS = 1700000000123
_TIMESTAMP_STR = '2023-11-14 22:13:20'

# The telemetry log of the tests: the header, then 20 blocks, read in
# chunks of 8, 8 and 4 blocks
_TELE_LAST_BLOCK = 20
_TELE_CHUNK_LPOS = [512, 512 + 4096, 512 + 8192]

_PCIE_FIELDS = (
    'Version', 'Bad DLLP Status (BDS)', 'Bad TLP Status (BTS)',
    'Receiver Error Status (RES)', 'Replay Timer Timeout Status(RTS)',
    'Replay_NUM Rollover Status(RRS)',
    'Flow Control Protocol Error Status (FCPES)',
    'Data Link Protocol Error Status(DLPES)',
    'Completion Timeout Status (CTS)', 'Receiver Overflow Status (ROS)',
    'Unexpected Completion Status(UCS)',
    'Cpl TLP Unsupported Request Error Count',
    'Cpl TLP Completion Abort Error Count',
    'Request Completion Abort Error Count',
    'Unsupported Request Error Status (URES)', 'ECRC Error Status (ECRCES)',
    'Malformed TLP Status (MTS)', 'Cpl TLP Poisoned Error Count',
    'Poisoned TLP Status (PTS)')


def _telemetry(lid, last_block=_TELE_LAST_BLOCK):
    """A telemetry log of a 512-byte header and @last_block blocks, with
    Data Area 1, 2 and 3 Last Blocks 4, 10 and @last_block."""
    buf = bytearray((i * 7 + 3) & 0xFF for i in range(512 * (last_block + 1)))
    buf[0] = lid
    struct.pack_into('<HHH', buf, 8, 4, 10, last_block)
    return bytes(buf)


def _log_pages(*lids, count=None):
    """A log_page_map of @lids, with NumLogPages @count, if given."""
    buf = bytearray(4096)
    struct.pack_into('<I', buf, 0, len(lids) if count is None else count)
    for i, lid in enumerate(lids):
        struct.pack_into('<III', buf, 4 + 12 * i, lid, 0, 1)
    return bytes(buf)


def _fw_entry(count, pcc, prev_fw, new_fw, slot, action, result):
    """A 64-byte stx_fw_activ_his_ele"""
    return struct.pack('<BBHHQQQ8s8sBBH14x', 1, 64, 0, count, _TIMESTAMP_MS,
                       0, pcc, prev_fw.encode(), new_fw.encode(), slot,
                       action, result)


def _fw_history(*entries, count=None):
    """A stx_fw_activ_history_log_page of @entries, with
    numValidFwActHisEnt @count, if given."""
    buf = bytearray(4096)
    buf[0] = _LID_FW_HISTORY
    struct.pack_into('<I', buf, 4, len(entries) if count is None else count)
    for i, entry in enumerate(entries):
        buf[8 + 64 * i:8 + 64 * (i + 1)] = entry
    return bytes(buf)


def _ext_smart(attrs):
    """An EXTENDED_SMART_INFO_T of version 1 with @attrs, a list of
    (attribute number, raw value)."""
    buf = bytearray(512)
    struct.pack_into('<H', buf, 0, 1)
    for i, (number, raw) in enumerate(attrs):
        struct.pack_into('<BHBBI3x', buf, 2 + 12 * i, number, 0, 100, 100,
                         raw)
    return bytes(buf)


class TestSeagate(MockTestCase):
    """Run the seagate commands against a mocked controller of model
    _MN, unless a test sets another."""

    def setUp(self):
        super().setUp()
        self.env['TZ'] = 'UTC'
        self._model(_MN)

    def _model(self, mn):
        self.server.identify[CNS_CTRL] = id_ctrl(mn=mn)

    def stx(self, cmd, *args, **kwargs):
        return self.nvme('seagate', cmd, self.ctrl, *args, **kwargs)

    def assertFails(self, result):
        self.assertNotEqual(result.returncode, 0,
                            f'nvme succeeded:\n{result.stdout}')
        return result

    def assertField(self, out, label, value):
        """Assert @out has a line '<label> <spaces>: <value>'."""
        self.assertRegex(out, re.compile(
            r'^' + re.escape(label) + r'\s*: ' + re.escape(str(value)) +
            r'$', re.M))

    def sent_features(self, fid=None):
        return [c for c in self.server.admin_cmds(OPC_SET_FEATURES)
                if fid is None or c.fid == fid]

    def lpos(self, lid):
        return [c.lpo for c in self.server.log_reads(lid)]

    def fail_once_at(self, lid, lpo):
        """Fail the first read of the log @lid at @lpo, as a transient
        error would."""
        log = self.server.logs[lid]
        failed = []

        def answer(cmd):
            if cmd.lpo == lpo and not failed:
                failed.append(cmd)
                return Reply(status=SC_INTERNAL)
            return log[cmd.lpo:]
        self.server.logs[lid] = answer

    def nvme_to_dev_full(self, *args):
        """Run `nvme seagate *args` like self.nvme(), but with stdout
        redirected to /dev/full, where every write fails with ENOSPC."""
        if not os.path.exists('/dev/full'):
            self.skipTest('no /dev/full')
        env = dict(self.env)
        ld_preload = env.pop('LD_PRELOAD', '')
        cmd = [self.nvme_bin, '--set-options',
               f'test-sysfs-dir={self.sysfs_dir},'
               f'test-base-dir={self.base_dir}', 'seagate', *args]
        return subprocess.run(
            ['/bin/sh', '-c',
             f'export LD_PRELOAD={shlex.quote(ld_preload)}; '
             'exec "$@" >/dev/full', 'nvme-mock-wrapper'] + cmd,
            env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, encoding='utf-8', errors='replace',
            timeout=60)

    # plugin-version, cloud-SSD-plugin-version

    def test_plugin_version(self):
        out = self.assertOk(self.nvme('seagate', 'plugin-version')).stdout
        self.assertIn('Seagate-Plugin version : 1.2', out)
        self.assertEqual(self.server.commands, [])

    def test_cloud_ssd_plugin_version(self):
        out = self.assertOk(self.nvme('seagate',
                                      'cloud-SSD-plugin-version')).stdout
        self.assertIn('Seagate-OCP-Plugin version : 1.0', out)
        self.assertEqual(self.server.commands, [])

    # vs-log-page-sup

    def test_log_pages_supp(self):
        self.server.logs[_LID_LOG_PAGES] = _log_pages(0xC0, 0x07, 0xEE)
        out = self.assertOk(self.stx('vs-log-page-sup')).stdout
        self.assertIn('Seagate Supported Log-pages count :3', out)
        self.assertIn('0x%-15X%-30s' % (0xC0, 'VS_MEDIA_SMART_LOG'), out)
        self.assertIn('0x%-15X%-30s' % (0x07, 'TELEMETRY_HOST_INITIATED'),
                      out)
        self.assertIn('0x%-15X%-30s' % (0xEE, 'UNKNOWN'), out)
        read, = self.server.log_reads(_LID_LOG_PAGES)
        self.assertEqual(read.numd * 4, 4096)

    def test_log_pages_supp_json(self):
        self.server.logs[_LID_LOG_PAGES] = _log_pages(0xC4, 0xCB)
        doc = json.loads(self.assertOk(self.stx('vs-log-page-sup', '-o',
                                                'json')).stdout)
        self.assertEqual(doc['supported_log_pages'], [
            {'logpage_id': 0xC4, 'logpage_name': 'VS_EXTENDED_SMART_INFO'},
            {'logpage_id': 0xCB, 'logpage_name': 'VS_PCIE_ERROR_LOG_PAGE'}])

    def test_log_pages_supp_count_clamped(self):
        """The count comes from the device: the table holds 341 entries."""
        self.server.logs[_LID_LOG_PAGES] = _log_pages(0xC0, count=100000)
        out = self.assertOk(self.stx('vs-log-page-sup')).stdout
        self.assertIn('Seagate Supported Log-pages count :341', out)
        self.assertEqual(len(re.findall(r'^0x', out, re.M)), 341)

    def test_log_pages_supp_error(self):
        self.server.logs[_LID_LOG_PAGES] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-log-page-sup'))
        self.assertNotIn('LogPage-Id', result.stdout)

    def test_log_pages_supp_errno(self):
        self.server.logs[_LID_LOG_PAGES] = Reply(errno=errno.EIO)
        self.assertFails(self.stx('vs-log-page-sup'))

    # vs-smart-add-log, vs-temperature-stats error paths

    def test_vs_smart_add_log_identify_error(self):
        self.server.identify[CNS_CTRL] = SC_INTERNAL
        self.assertFails(self.stx('vs-smart-add-log'))
        self.assertEqual(self.server.log_reads(), [])

    def test_vs_smart_add_log_error(self):
        self.server.logs[_LID_SMART_C0] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-smart-add-log'))
        self.assertNotIn('Log Page Version', result.stdout)

    def test_vs_smart_add_log_jaguar_error(self):
        self._model(_JAGUAR_MN)
        self.server.logs[_LID_EXT_SMART] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-smart-add-log'))
        self.assertNotIn('Ext-Smart-Id', result.stdout)
        self.assertEqual(self.server.log_reads(_LID_DRAM_SMART), [])

    def test_temperature_stats_max_and_supercap(self):
        self.server.logs[LID_SMART] = smart_log(temperature=300)
        self.server.logs[_LID_EXT_SMART] = _ext_smart([(194, 340),
                                                       (253, 350)])
        cf = bytearray(512)
        struct.pack_into('<HH', cf, 0, 310, 320)
        self.server.logs[_LID_DRAM_SMART] = bytes(cf)
        out = self.assertOk(self.stx('vs-temperature-stats')).stdout
        self.assertField(out, 'Current Temperature', '27 C')
        self.assertField(out, 'Highest Temperature', '67 C')
        self.assertField(out, 'Max SOC Temperature', '77 C')
        self.assertField(out, 'Super-cap Current Temperature', '37 C')
        self.assertField(out, 'Super-cap Max Temperature', '47 C')
        doc = json.loads(self.assertOk(self.stx('vs-temperature-stats',
                                                '-o', 'json')).stdout)
        self.assertEqual(doc['Highest temperature'], 67)
        self.assertEqual(doc['Max SOC temperature'], 77)
        self.assertEqual(doc['SuperCap Current temperature'], 37)
        self.assertEqual(doc['SuperCap Max temperature'], 47)

    def test_temperature_stats_ext_smart_error(self):
        self.server.logs[_LID_EXT_SMART] = SC_INTERNAL
        self.server.logs[_LID_DRAM_SMART] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-temperature-stats'))
        self.assertIn('Current Temperature', result.stdout)
        self.assertNotIn('Highest Temperature', result.stdout)
        self.assertNotIn('Super-cap', result.stdout)

    # vs-pcie-stats

    def _pcie_log(self):
        self.server.logs[_LID_PCIE_ERRORS] = struct.pack(
            '<19I', *range(len(_PCIE_FIELDS)))

    def test_pcie_stats(self):
        self._pcie_log()
        out = self.assertOk(self.stx('vs-pcie-stats')).stdout
        self.assertIn('Seagate PCIe error counters Information :', out)
        self.assertField(out, 'PCIe Correctable Error Count',
                         1 + 2 + 3 + 4 + 5)
        self.assertField(out, 'PCIe Un-Correctable Error Count',
                         sum(range(6, 19)))
        for value, label in enumerate(_PCIE_FIELDS[1:], 1):
            self.assertField(out, label, value)
        self.assertField(out, 'Completer Abort Status (CAS)', 'Not Supported')

    def test_pcie_stats_json(self):
        self._pcie_log()
        doc = json.loads(self.assertOk(self.stx('vs-pcie-stats', '-o',
                                                'json')).stdout)
        self.assertEqual(doc['PCIe Correctable Error Count'], 15)
        self.assertEqual(doc['PCIe Un-Correctable Error Count'], 156)
        for value, label in enumerate(_PCIE_FIELDS[1:], 1):
            self.assertEqual(doc[label], value)

    def test_pcie_stats_error(self):
        self.server.logs[_LID_PCIE_ERRORS] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-pcie-stats'))
        self.assertNotIn('PCIe Correctable Error Count', result.stdout)

    # clear-pcie-correctable-errors

    def test_clear_pcie_errors(self):
        self.assertOk(self.stx('clear-pcie-correctable-errors'))
        cmd, = self.sent_features()
        self.assertEqual((cmd.cdw10, cmd.cdw11), (_FID_CLEAR_PCIE, 1 << 31))

    def test_clear_pcie_errors_jaguar(self):
        self._model(_JAGUAR_MN)
        self.assertOk(self.stx('clear-pcie-correctable-errors'))
        cmd, = self.sent_features()
        self.assertEqual((cmd.cdw10, cmd.cdw11),
                         (_FID_CLEAR_PCIE_JAGUAR, 0xCB))

    def test_clear_pcie_errors_jaguar_save(self):
        self._model(_JAGUAR_MN)
        self.assertOk(self.stx('clear-pcie-correctable-errors', '--save'))
        cmd, = self.sent_features()
        self.assertEqual(cmd.cdw10, 1 << 31 | _FID_CLEAR_PCIE_JAGUAR)

    def test_clear_pcie_errors_error(self):
        self.server.features[_FID_CLEAR_PCIE] = SC_INTERNAL
        result = self.assertFails(self.stx('clear-pcie-correctable-errors'))
        self.assertIn("couldn't clear PCIe correctable errors", result.stderr)

    def test_clear_pcie_errors_jaguar_error(self):
        self._model(_JAGUAR_MN)
        self.server.features[_FID_CLEAR_PCIE_JAGUAR] = SC_INTERNAL
        self.assertFails(self.stx('clear-pcie-correctable-errors'))

    def test_clear_pcie_errors_identify_error(self):
        self.server.identify[CNS_CTRL] = SC_INTERNAL
        self.assertFails(self.stx('clear-pcie-correctable-errors'))
        self.assertEqual(self.sent_features(), [])

    # vs-fw-activate-history, clear-fw-activate-history

    def test_fw_activate_history(self):
        self.server.logs[_LID_FW_HISTORY] = _fw_history(
            _fw_entry(3, 7, 'FW0001', 'FW0002', 2, 1, 0),
            _fw_entry(4, 8, 'FW0002', 'FW0003', 1, 3, 5))
        out = self.assertOk(self.stx('vs-fw-activate-history')).stdout
        lines = [line.split() for line in out.splitlines()]
        self.assertIn(['3', *_TIMESTAMP_STR.split(), '7', 'FW0001', 'FW0002',
                       '2', '0x01', '0x00'], lines)
        self.assertIn(['4', *_TIMESTAMP_STR.split(), '8', 'FW0002', 'FW0003',
                       '1', '0x03', '0x05'], lines)

    def test_fw_activate_history_json(self):
        self.server.logs[_LID_FW_HISTORY] = _fw_history(
            _fw_entry(3, 7, 'FW0001', 'FW0002', 2, 1, 0))
        doc = json.loads(self.assertOk(self.stx('vs-fw-activate-history',
                                                '-o', 'json')).stdout)
        self.assertEqual(doc['Seagate FW Activation History'], [{
            'Counter': 3, 'Timestamp': _TIMESTAMP_STR, 'PCC': 7,
            'Previous_FW': 'FW0001', 'New_FW': 'FW0002', 'Slot': 2,
            'Commit_Action': 1, 'Result': 0}])

    def test_fw_activate_history_empty(self):
        self.server.logs[_LID_FW_HISTORY] = _fw_history()
        out = self.assertOk(self.stx('vs-fw-activate-history')).stdout
        self.assertIn('Do not have valid FW Activation History', out)

    def test_fw_activate_history_count_clamped(self):
        """The count comes from the device: the table holds 20 entries."""
        self.server.logs[_LID_FW_HISTORY] = _fw_history(count=1000)
        doc = json.loads(self.assertOk(self.stx('vs-fw-activate-history',
                                                '-o', 'json')).stdout)
        self.assertEqual(len(doc['Seagate FW Activation History']), 20)

    def test_fw_activate_history_error(self):
        self.server.logs[_LID_FW_HISTORY] = SC_INTERNAL
        result = self.assertFails(self.stx('vs-fw-activate-history'))
        self.assertNotIn('Seagate FW Activation History :', result.stdout)

    def test_clear_fw_activate_history(self):
        self.assertOk(self.stx('clear-fw-activate-history'))
        cmd, = self.sent_features()
        self.assertEqual((cmd.cdw10, cmd.cdw11),
                         (_FID_CLEAR_FW_HISTORY, 1 << 31))

    def test_clear_fw_activate_history_jaguar_unsupported(self):
        self._model(_JAGUAR_MN)
        out = self.assertOk(self.stx('clear-fw-activate-history')).stdout
        self.assertIn('Device does not support Clear FW Activation History',
                      out)
        self.assertEqual(self.sent_features(), [])

    def test_clear_fw_activate_history_identify_error(self):
        self.server.identify[CNS_CTRL] = SC_INTERNAL
        self.assertFails(self.stx('clear-fw-activate-history'))
        self.assertEqual(self.sent_features(), [])

    def test_clear_fw_activate_history_error_message(self):
        """Regression: the error named the PCIe correctable errors."""
        self.server.features[_FID_CLEAR_FW_HISTORY] = SC_INTERNAL
        result = self.assertFails(self.stx('clear-fw-activate-history'))
        self.assertIn("couldn't clear FW activation history", result.stderr)
        self.assertNotIn('PCIe', result.stderr)

    # get-host-tele, get-ctrl-tele

    def _blocks(self, out):
        return re.findall(r'^Block # :(\d+) to (\d+)$', out, re.M)

    def test_get_host_tele(self):
        self.server.logs[LID_TELEMETRY_HOST] = _telemetry(LID_TELEMETRY_HOST)
        out = self.assertOk(self.stx('get-host-tele')).stdout
        self.assertIn('Device:nvme0 log-id:7 namespace-id:0xffffffff', out)
        self.assertIn('Data Block 1 Last Block:4 Data Block 2 Last Block:10 '
                      'Data Block 3 Last Block:20', out)
        self.assertEqual(self._blocks(out),
                         [('1', '8'), ('9', '16'), ('17', '20')])
        reads = self.server.log_reads(LID_TELEMETRY_HOST)
        self.assertEqual([c.lpo for c in reads], [0] + _TELE_CHUNK_LPOS)
        self.assertEqual([c.numd * 4 for c in reads], [512, 4096, 4096, 2048])
        self.assertEqual([c.lsp for c in reads], [0, 0, 0, 0])

    def test_get_host_tele_raw(self):
        log = _telemetry(LID_TELEMETRY_HOST)
        self.server.logs[LID_TELEMETRY_HOST] = log
        result = self.assertOk(self.stx('get-host-tele', '-b',
                                        encoding=None))
        self.assertEqual(result.stdout, log)

    def test_get_host_tele_log_specific(self):
        """Regression: -i 1 was dropped, as the log page ID of the header
        read only has 8 bits. Only the header read asks for new data."""
        self.server.logs[LID_TELEMETRY_HOST] = _telemetry(LID_TELEMETRY_HOST)
        self.assertOk(self.stx('get-host-tele', '-i', '1'))
        reads = self.server.log_reads(LID_TELEMETRY_HOST)
        self.assertEqual([c.lid for c in reads], [LID_TELEMETRY_HOST] * 4)
        self.assertEqual([c.lsp for c in reads], [1, 0, 0, 0])

    def test_get_host_tele_header_error(self):
        self.server.logs[LID_TELEMETRY_HOST] = SC_INTERNAL
        result = self.assertFails(self.stx('get-host-tele'))
        self.assertEqual(self.lpos(LID_TELEMETRY_HOST), [0])
        self.assertEqual(self._blocks(result.stdout), [])

    def test_get_host_tele_stops_at_failed_chunk(self):
        """Regression: the dump went on after a failed read, and exited
        with the status of the last one."""
        self.server.logs[LID_TELEMETRY_HOST] = _telemetry(LID_TELEMETRY_HOST)
        self.fail_once_at(LID_TELEMETRY_HOST, _TELE_CHUNK_LPOS[1])
        result = self.assertFails(self.stx('get-host-tele'))
        self.assertEqual(self.lpos(LID_TELEMETRY_HOST),
                         [0] + _TELE_CHUNK_LPOS[:2])
        self.assertEqual(self._blocks(result.stdout), [('1', '8')])

    def test_get_host_tele_raw_write_error(self):
        """Regression: a failed write of -b was reported on stdout, and
        nvme exited with 0."""
        self.server.logs[LID_TELEMETRY_HOST] = _telemetry(LID_TELEMETRY_HOST)
        result = self.nvme_to_dev_full('get-host-tele', self.ctrl, '-b')
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(os.strerror(errno.ENOSPC), result.stderr)
        self.assertEqual(self.lpos(LID_TELEMETRY_HOST), [0])

    def test_get_ctrl_tele(self):
        self.server.logs[LID_TELEMETRY_CTRL] = _telemetry(LID_TELEMETRY_CTRL)
        out = self.assertOk(self.stx('get-ctrl-tele', '-n', '1')).stdout
        self.assertIn('Device:nvme0 namespace-id:0x1', out)
        self.assertIn('Data Block 3 Last Block:20', out)
        self.assertEqual(self._blocks(out),
                         [('1', '8'), ('9', '16'), ('17', '20')])
        reads = self.server.log_reads(LID_TELEMETRY_CTRL)
        self.assertEqual([c.lpo for c in reads], [0] + _TELE_CHUNK_LPOS)
        self.assertEqual({c.nsid for c in reads}, {1})

    def test_get_ctrl_tele_raw(self):
        log = _telemetry(LID_TELEMETRY_CTRL)
        self.server.logs[LID_TELEMETRY_CTRL] = log
        result = self.assertOk(self.stx('get-ctrl-tele', '-b',
                                        encoding=None))
        self.assertEqual(result.stdout, log)

    def test_get_ctrl_tele_header_error(self):
        self.server.logs[LID_TELEMETRY_CTRL] = SC_INTERNAL
        self.assertFails(self.stx('get-ctrl-tele'))
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL), [0])

    def test_get_ctrl_tele_stops_at_failed_chunk(self):
        """Regression: the dump went on after a failed read, and exited
        with the status of the last one."""
        self.server.logs[LID_TELEMETRY_CTRL] = _telemetry(LID_TELEMETRY_CTRL)
        self.fail_once_at(LID_TELEMETRY_CTRL, _TELE_CHUNK_LPOS[1])
        result = self.assertFails(self.stx('get-ctrl-tele'))
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL),
                         [0] + _TELE_CHUNK_LPOS[:2])
        self.assertEqual(self._blocks(result.stdout), [('1', '8')])

    def test_get_ctrl_tele_raw_write_error(self):
        """Regression: a failed write of -b was reported on stdout, and
        nvme exited with 0."""
        self.server.logs[LID_TELEMETRY_CTRL] = _telemetry(LID_TELEMETRY_CTRL)
        result = self.nvme_to_dev_full('get-ctrl-tele', self.ctrl, '-b')
        self.assertNotEqual(result.returncode, 0, result.stderr)
        self.assertIn(os.strerror(errno.ENOSPC), result.stderr)
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL), [0])

    # vs-internal-log

    def _dump_path(self):
        return os.path.join(self.tmp, 'internal.bin')

    def _read(self, path):
        with open(path, 'rb') as f:
            return f.read()

    def test_internal_log_stdout(self):
        log = _telemetry(LID_TELEMETRY_CTRL)
        self.server.logs[LID_TELEMETRY_CTRL] = log
        result = self.assertOk(self.stx('vs-internal-log', encoding=None))
        self.assertEqual(result.stdout, log)
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL),
                         [0] + _TELE_CHUNK_LPOS)

    def test_internal_log_dump_file(self):
        log = _telemetry(LID_TELEMETRY_CTRL)
        self.server.logs[LID_TELEMETRY_CTRL] = log
        path = self._dump_path()
        result = self.assertOk(self.stx('vs-internal-log', '-f', path))
        self.assertEqual(result.stdout, '')
        self.assertEqual(self._read(path), log)

    def test_internal_log_truncates_dump_file(self):
        """Regression: the tail of a larger file was left behind."""
        log = _telemetry(LID_TELEMETRY_CTRL)
        self.server.logs[LID_TELEMETRY_CTRL] = log
        path = self._dump_path()
        with open(path, 'wb') as f:
            f.write(b'\xff' * (4 * len(log)))
        self.assertOk(self.stx('vs-internal-log', '--dump-file', path))
        self.assertEqual(os.path.getsize(path), len(log))
        self.assertEqual(self._read(path), log)

    def test_internal_log_open_error(self):
        path = os.path.join(self.tmp, 'missing', 'internal.bin')
        self.assertFails(self.stx('vs-internal-log', '-f', path))
        self.assertEqual(self.server.log_reads(), [])

    def test_internal_log_header_error(self):
        self.server.logs[LID_TELEMETRY_CTRL] = SC_INTERNAL
        path = self._dump_path()
        self.assertFails(self.stx('vs-internal-log', '-f', path))
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL), [0])
        self.assertEqual(self._read(path), b'')

    def test_internal_log_stops_at_failed_chunk(self):
        """Regression: the dump went on after a failed read, and exited
        with the status of the last one."""
        log = _telemetry(LID_TELEMETRY_CTRL)
        self.server.logs[LID_TELEMETRY_CTRL] = log
        self.fail_once_at(LID_TELEMETRY_CTRL, _TELE_CHUNK_LPOS[1])
        path = self._dump_path()
        self.assertFails(self.stx('vs-internal-log', '-f', path))
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL),
                         [0] + _TELE_CHUNK_LPOS[:2])
        self.assertEqual(self._read(path), log[:_TELE_CHUNK_LPOS[1]])

    def test_internal_log_write_error(self):
        """Regression: a failed write was reported on stdout, and nvme
        exited with 0."""
        if not os.path.exists('/dev/full'):
            self.skipTest('no /dev/full')
        self.server.logs[LID_TELEMETRY_CTRL] = _telemetry(LID_TELEMETRY_CTRL)
        result = self.assertFails(self.stx('vs-internal-log', '-f',
                                           '/dev/full'))
        self.assertNotIn('Write Failed', result.stdout)
        self.assertIn(os.strerror(errno.ENOSPC), result.stderr)
        self.assertEqual(self.lpos(LID_TELEMETRY_CTRL), [0])


if __name__ == '__main__':
    main()
