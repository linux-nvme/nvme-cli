#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Memblaze plugin commands.

The fixtures are built from the layouts of plugins/memblaze: the
additional SMART log (LID CAh) of memblaze-utils.h in the old Memblaze
format (12-byte items with a 3-byte ID) and the new Intel format, and
of memblaze-smart-log-add-x.h (12- or 10-byte items, version in byte
511), and the structures of memblaze-nvme.c: the IO latency histograms
(LID C1h/C2h), the high latency log (LID C3h, 32-byte entries ending
with a DEADBEEFh page), and the latency statistics (LID D0h), high
latency (LID D1h) and performance statistics (LID D2h) logs of the -x
commands.

lat-stats-print and lat-log-print write log_c1.csv, log_c2.csv or
log_c3.csv to the current directory, so they run in a directory of
their own. The -x commands print local time, so nvme runs with TZ=UTC.

The lat-log command is tested in memblaze_lat_log_mock_test.py.

Usage: python3 memblaze_mock_test.py <nvme-binary> <mock-lib>
"""

import os
import re
import struct

from tests.cli.nvme_mock import (CNS_CTRL, OPC_FW_COMMIT, OPC_FW_DOWNLOAD,
                                 OPC_GET_FEATURES, OPC_SET_FEATURES,
                                 SC_INTERNAL, MockTestCase,
                                 Reply, id_ctrl, main)

_LID_SMART_ADD = 0xCA
_LID_LAT_READ = 0xC1
_LID_LAT_WRITE = 0xC2
_LID_HIGH_LAT = 0xC3
_LID_LAT_STATS_X = 0xD0
_LID_HIGH_LAT_X = 0xD1
_LID_PERF_STATS_X = 0xD2

_FID_POWER_MGMT = 0x02
_FID_LAT_STATS = 0xE2
_FID_CLEAR_ERRORLOG = 0xF7
_FID_LAT_FEATURE_X = 0xD0

_SC_FW_NEEDS_RESET = 0x10B

# 2023-11-14 22:13:20.123 UTC, in ms
_TIMESTAMP_MS = 1700000000123
_TIMESTAMP_STR = '2023-11-14 22:13:20.123'

# 6 bytes of timestamp and 3600 24-byte entries
_PERF_TIMESTAMP_SIZE = 6 + 3600 * 24


def _old_item(key, nmval=0, raw=b''):
    """A struct nvme_memblaze_smart_log_item: 3-byte ID, 16-bit
    normalized value, 6 raw bytes, 1 reserved."""
    return struct.pack('<3sH6sx', key.to_bytes(3, 'little'), nmval, raw)


def _p4_item(key, nm=0, raw=b''):
    """A struct nvme_p4_smart_log_item: 3-byte ID, 2 normalized bytes,
    7 raw bytes."""
    return struct.pack('<3s2s7s', key.to_bytes(3, 'little'),
                       bytes([nm]), raw)


def _u48(value):
    return value.to_bytes(6, 'little')


def _smart_log(items, size=512):
    """The log of @items, index -> 12-byte item, zero padded to
    @size."""
    buf = bytearray(size)
    for index, item in items.items():
        buf[12 * index:12 * index + 12] = item
    return bytes(buf)


def _item_12(key, norm, raw):
    """A struct smart_log_add_item_12"""
    return struct.pack('<B2xBx6sx', key, norm, raw)


def _item_10(key, norm, raw):
    """A struct smart_log_add_item_10"""
    return struct.pack('<BB6s2x', key, norm, raw)


def _smart_log_add_x(version, items):
    """A struct smart_log_add of @version, with the packed @items one
    after the other."""
    buf = bytearray(512)
    data = b''.join(items)
    buf[:len(data)] = data
    buf[511] = version
    return bytes(buf)


def _smart_x_line(key, attr, norm, raw):
    return '%#-12x%-36s%-12d%s' % (key, attr, norm, raw)


def _histogram(major=1, minor=0):
    """An IO latency histogram: minor and major revision, then 98
    buckets of 1000 + bucket."""
    return struct.pack('<II98I', minor, major, *range(1000, 1098))


def _histogram_line(index, start, end):
    return '%-11d %-11s %-11s %-11u' % (index, start, end, 1000 + index)


def _high_lat_entry(opcode=0, sqe=0, cid=0, nsid=0, latency=0, slba=0,
                    nlb=0, timestamp=0):
    """A struct log_page_high_latency of 32 bytes"""
    return struct.pack('<BBHBBHIIQHHI', 0, 1, 0, opcode, sqe, cid, nsid,
                       latency, slba, nlb, timestamp >> 32,
                       timestamp & 0xFFFFFFFF)


def _high_lat_line(time, opcode, sqe, cid, nsid, latency, slba, nlb):
    return '%-32s %-7x %-6x %-6x %-8x %4x%08x  %-8x %-d' % (
        time, opcode, sqe, cid, nsid, slba >> 32, slba & 0xFFFFFFFF, nlb,
        latency)


def _lat_stats_x(major=2, minor=0):
    """A struct latency_stats: version, then 32 read, write and trim
    buckets, each followed by 32 reserved dwords."""
    buf = bytearray(1024)
    struct.pack_into('<II', buf, 0, minor, major)
    for i, base in enumerate((100, 200, 300)):
        struct.pack_into('<32I', buf, 8 + 256 * i,
                         *range(base, base + 32))
    return bytes(buf)


def _high_lat_x_entry(latency, qid, opcode, cid, nsid, slba, nlb, fua):
    """A struct high_latency_log_entry of 64 bytes"""
    return struct.pack('<QIIIIQI28x', _TIMESTAMP_MS, latency, qid,
                       opcode | cid << 12, nsid, slba, nlb | fua << 28)


def _perf_stats_x(version, entries, timestamps=2):
    """A struct performance_stats of @timestamps timestamps, the first
    one with @entries, index -> 24-byte entry."""
    buf = bytearray(4 + timestamps * _PERF_TIMESTAMP_SIZE)
    buf[0] = version
    buf[4:10] = _u48(_TIMESTAMP_MS)
    for index, entry in entries.items():
        offset = 10 + 24 * index
        buf[offset:offset + 24] = entry
    return bytes(buf)


class TestMemblaze(MockTestCase):
    """Run the memblaze commands against a simulated controller."""

    def setUp(self):
        super().setUp()
        self.env['TZ'] = 'UTC'

    def mb(self, cmd, *args, **kwargs):
        return self.nvme('memblaze', cmd, self.ctrl, *args, **kwargs)

    def assertFails(self, result):
        self.assertNotEqual(result.returncode, 0,
                            f'nvme succeeded:\n{result.stdout}')
        return result

    def sent_features(self, opcode, fid):
        return [c for c in self.server.admin_cmds(opcode) if c.fid == fid]

    def assertField(self, out, label, value):
        """Assert @out has a line '<label> <spaces>: <value>'."""
        self.assertRegex(out, re.compile(
            r'^' + re.escape(label) + r'\s*: ' + re.escape(str(value)) +
            r'$', re.M))

    # smart-log-add

    def test_smart_log_add_old_format(self):
        """A model before P5920 has the old Memblaze format."""
        self.server.identify[CNS_CTRL] = id_ctrl(mn='P3200DT0640M00',
                                                 fr='1234567')
        self.server.logs[_LID_SMART_ADD] = _smart_log({
            0: _old_item(0, raw=_u48(1000)),
            1: _old_item(0, raw=_u48(2000)),
            2: _old_item(0, raw=struct.pack('<BIx', 1, 5)),
            3: _old_item(0, raw=struct.pack('<3H', 330, 290, 310)),
            4: _old_item(0, raw=struct.pack('<3H', 25, 10, 15)),
            5: _old_item(0, raw=struct.pack('<3H', 320, 300, 0)),
            6: _old_item(0xEC, raw=bytes([90]).ljust(6, b'\0')),
            7: _old_item(0xAD, 97, struct.pack('<3H', 1, 9, 5)),
            8: _old_item(0xF5, raw=_u48(777)),
            15: _old_item(0xF2, raw=_u48(3)),
        })
        out = self.assertOk(self.mb('smart-log-add')).stdout
        self.assertEqual(self.server.log_reads(_LID_SMART_ADD)[0].nsid,
                         0xFFFFFFFF)
        self.assertIn('Additional Smart Log for NVME device:nvme0 '
                      'namespace-id:ffffffff', out)
        for label, value in (
                ('Total write in GB since last factory reset', 1000),
                ('Total read in GB since last factory reset', 2000),
                ('Thermal throttling status[1:HTP in progress]', 1),
                ('Total thermal throttling minutes since power on', 5),
                ('Maximum temperature in kelvins since last factory '
                 'reset', 330),
                ('Minimum temperature in kelvins since power on', 300),
                ('Current temperature in kelvins', 310),
                ('Maximum power in watt since power on', 25),
                ('Power loss protection normalized value', 90),
                ('Percentage of wearleveling count left', 97),
                ('Wearleveling count avg erase cycle', 5),
                ('Total host write in GiB since device born', 777),
                ('Read Fail Count', 3)):
            self.assertField(out, label, value)
        # items whose ID doesn't match aren't printed
        self.assertNotIn('Program Fail Count', out)
        self.assertNotIn('program_fail_count', out)

    def test_smart_log_add_new_format(self):
        """P5920 and later models have the Intel format."""
        self.server.identify[CNS_CTRL] = id_ctrl(mn='P5920DS0384M00')
        self.server.logs[_LID_SMART_ADD] = _smart_log({
            0: _p4_item(0xAB, 100, _u48(5)),
            2: _p4_item(0xAD, 98, struct.pack('<3H', 1, 9, 5)),
            8: _p4_item(0xEA, 99, bytes([1]) + _u48(7)),
            11: _p4_item(0xF4, 97, _u48(123456789)),
            15: _p4_item(0xE7, 96, struct.pack('<3H', 330, 290, 310)),
            21: _p4_item(0xED, 95, _u48(4)),
        })
        out = self.assertOk(self.mb('smart-log-add')).stdout
        lines = out.splitlines()
        for line in ('%-32s: %3d%%       %d'
                     % ('program_fail_count', 100, 5),
                     '%-31s : %3d%%       min: 1, max: 9, avg: 5'
                     % ('wear_leveling', 98),
                     '%-32s: %3d%%       1%%, cnt: 7'
                     % ('thermal_throttle_status', 99),
                     '%-32s: %3d%%       sectors: 123456789'
                     % ('nand_bytes_written', 97),
                     '%-32s: %3d%%       max: 330, min: 290, curr: 310'
                     % ('tempt_since_born', 96),
                     '%-32s: %3d%%       %d'
                     % ('flash_media_error', 95, 4)):
            self.assertIn(line, lines)
        self.assertNotIn('Total write in GB', out)

    def test_smart_log_add_raw_binary(self):
        log = _smart_log({0: _p4_item(0xAB, 100, _u48(5))})
        self.server.logs[_LID_SMART_ADD] = log
        result = self.assertOk(self.mb('smart-log-add', '--raw-binary',
                                       encoding=None))
        self.assertEqual(result.stdout, log)
        self.assertEqual(self.server.identifies(CNS_CTRL), [])

    # get-pm-status, set-pm-status, clear-error-log

    def test_get_pm_status(self):
        self.server.features[_FID_POWER_MGMT] = Reply(result=1)
        result = self.assertOk(self.mb('get-pm-status'))
        self.assertIn('get-feature:0x02 (Memblaze power management), '
                      'Current value: 0x00000000000001', result.stdout)
        cmd, = self.sent_features(OPC_GET_FEATURES, _FID_POWER_MGMT)
        self.assertEqual(cmd.sel, 0)

    def test_set_pm_status(self):
        result = self.assertOk(self.mb('set-pm-status', '--value', '2'))
        self.assertIn('set-feature:02 (Memblaze power management), '
                      'value:0x000002', result.stdout)
        cmd, = self.sent_features(OPC_SET_FEATURES, _FID_POWER_MGMT)
        self.assertEqual(cmd.cdw11, 2)
        self.assertFalse(cmd.cdw10 & 1 << 31)

    def test_set_pm_status_save(self):
        self.assertOk(self.mb('set-pm-status', '--value', '1', '--save'))
        cmd, = self.sent_features(OPC_SET_FEATURES, _FID_POWER_MGMT)
        self.assertEqual(cmd.cdw10, 1 << 31 | _FID_POWER_MGMT)
        self.assertEqual(cmd.cdw11, 1)

    def test_clear_error_log(self):
        result = self.assertOk(self.mb('clear-error-log'))
        self.assertIn('set-feature:f7 (Memblaze clear error log), '
                      'value:0x534d0001', result.stdout)
        cmd, = self.sent_features(OPC_SET_FEATURES, _FID_CLEAR_ERRORLOG)
        self.assertEqual(cmd.cdw11, 0x534D0001)

    # select-download

    def write_fw(self, size):
        path = os.path.join(self.tmp, 'fw.bin')
        data = bytes(i * 7 & 0xFF for i in range(size))
        with open(path, 'wb') as f:
            f.write(data)
        return path, data

    def test_select_download(self):
        """The image goes in 4096-byte chunks, then a commit with
        action 1 and the selected images."""
        path, data = self.write_fw(4096 * 2 + 8)
        for select, value in (('OOB', 18), ('EEP', 10), ('ALL', 26)):
            with self.subTest(select=select):
                self.server.commands.clear()
                self.assertOk(self.mb('select-download', '--fw', path,
                                      '--select', select))
                chunks = self.server.admin_cmds(OPC_FW_DOWNLOAD)
                self.assertEqual([(c.cdw10, c.cdw11) for c in chunks],
                                 [(1023, 0), (1023, 1024), (1, 2048)])
                self.assertEqual(b''.join(c.data for c in chunks), data)
                commit, = self.server.admin_cmds(OPC_FW_COMMIT)
                self.assertEqual((commit.cdw10, commit.cdw12), (8, value))
                self.assertEqual(self.server.opcodes()[-1], OPC_FW_COMMIT)

    def test_select_download_reset_needed_is_success(self):
        path, _ = self.write_fw(4096)
        self.server.admin[OPC_FW_COMMIT] = _SC_FW_NEEDS_RESET
        self.assertOk(self.mb('select-download', '--fw', path,
                              '--select', 'ALL'))

    def test_select_download_needs_select(self):
        path, _ = self.write_fw(4096)
        result = self.assertFails(self.mb('select-download', '--fw', path))
        self.assertIn('Invalid select flag', result.stderr)
        self.assertEqual(self.server.commands, [])

    def test_select_download_size_not_dword_multiple(self):
        path, _ = self.write_fw(4098)
        result = self.assertFails(self.mb('select-download', '--fw', path,
                                          '--select', 'OOB'))
        self.assertIn('Invalid size:4098 for f/w image', result.stderr)
        self.assertEqual(self.server.commands, [])

    def test_select_download_device_error(self):
        path, _ = self.write_fw(4096 * 2)
        self.server.admin[OPC_FW_DOWNLOAD] = SC_INTERNAL
        self.assertFails(self.mb('select-download', '--fw', path,
                                 '--select', 'OOB'))
        self.assertEqual(len(self.server.admin_cmds(OPC_FW_DOWNLOAD)), 1)
        self.assertEqual(self.server.admin_cmds(OPC_FW_COMMIT), [])

    # lat-stats

    def test_lat_stats_get(self):
        self.server.features[_FID_LAT_STATS] = Reply(result=1)
        result = self.assertOk(self.mb('lat-stats'))
        self.assertIn('Latency Statistics Tracking (FID 0xE2) is '
                      'currently (1).', result.stdout)
        self.assertEqual(
            len(self.sent_features(OPC_GET_FEATURES, _FID_LAT_STATS)), 1)

    def test_lat_stats_enable_disable(self):
        for option, value in (('--enable', 1), ('--disable', 0)):
            with self.subTest(option=option):
                self.server.commands.clear()
                self.assertOk(self.mb('lat-stats', option))
                cmd, = self.sent_features(OPC_SET_FEATURES, _FID_LAT_STATS)
                self.assertEqual(cmd.cdw11, value)

    def test_lat_stats_enable_and_disable_is_refused(self):
        result = self.assertFails(self.mb('lat-stats', '--enable',
                                          '--disable'))
        self.assertIn('Cannot enable and disable simultaneously',
                      result.stderr)
        self.assertEqual(self.server.commands, [])

    # lat-stats-print

    def test_lat_stats_print_read(self):
        self.chdir_out_dir()
        self.server.logs[_LID_LAT_READ] = _histogram()
        out = self.assertOk(self.mb('lat-stats-print')).stdout
        lines = out.splitlines()
        self.assertEqual(lines[:3], [
            'Memblaze IO Read Command Latency Histogram',
            'Major Revision : 1', 'Minor Revision : 0'])
        for line in (_histogram_line(0, '0us', '32us'),
                     _histogram_line(31, '992us', '1ms'),
                     _histogram_line(32, '1ms', '2ms'),
                     _histogram_line(62, '31ms', '32ms'),
                     _histogram_line(63, '32ms', '64ms'),
                     _histogram_line(93, '992ms', '1s'),
                     _histogram_line(94, '1s', '2s'),
                     _histogram_line(97, '4s', '+INF')):
            self.assertIn(line, lines)
        self.assertEqual(len(lines), 3 + 3 + 98)
        with open(os.path.join(self.out_dir, 'log_c1.csv')) as f:
            self.assertEqual(f.read(), out)
        self.assertEqual(os.listdir(self.out_dir), ['log_c1.csv'])

    def test_lat_stats_print_write(self):
        self.chdir_out_dir()
        self.server.logs[_LID_LAT_WRITE] = _histogram()
        out = self.assertOk(self.mb('lat-stats-print', '--write')).stdout
        self.assertTrue(out.startswith(
            'Memblaze IO Write Command Latency Histogram\n'))
        self.assertEqual(self.server.lids_read(), {_LID_LAT_WRITE})
        self.assertEqual(os.listdir(self.out_dir), ['log_c2.csv'])

    def test_lat_stats_print_unsupported_revision(self):
        self.chdir_out_dir()
        self.server.logs[_LID_LAT_READ] = _histogram(major=2)
        result = self.assertFails(self.mb('lat-stats-print'))
        self.assertIn('Unsupported io latency histogram revision',
                      result.stdout)
        self.assertNotIn('Bucket', result.stdout)

    # lat-log-print

    def test_lat_log_print(self):
        """Pages are read until one starts with DEADBEEFh."""
        entries = [
            dict(opcode=0x02, sqe=1, cid=0x10, nsid=1, latency=1500,
                 slba=0x1_2345_6789, nlb=7, timestamp=12345),
            dict(opcode=0x01, sqe=2, cid=0x20, nsid=2, latency=2500,
                 slba=0x40, nlb=0, timestamp=_TIMESTAMP_MS),
        ]
        page = b''.join(_high_lat_entry(**e) for e in entries)
        end = struct.pack('<I', 0xDEADBEEF)

        def answer(cmd):
            return page if len(self.server.log_reads()) == 1 else end
        self.server.logs[_LID_HIGH_LAT] = answer
        self.chdir_out_dir()
        out = self.assertOk(self.mb('lat-log-print')).stdout
        lines = out.splitlines()
        self.assertEqual(lines[0], 'Memblaze High Latency Log')
        self.assertEqual(lines[4:], [
            _high_lat_line('12345', 0x02, 1, 0x10, 1, 1500,
                           0x1_2345_6789, 7),
            _high_lat_line('20231114--22:13:20.123 UTC', 0x01, 2, 0x20, 2,
                           2500, 0x40, 0)])
        self.assertEqual(len(self.server.log_reads(_LID_HIGH_LAT)), 2)
        with open(os.path.join(self.out_dir, 'log_c3.csv')) as f:
            self.assertEqual(f.read(), out)

    def test_lat_log_print_read_error(self):
        """A failing read is reported without parsing the buffer."""
        self.server.logs[_LID_HIGH_LAT] = SC_INTERNAL
        self.chdir_out_dir()
        result = self.assertFails(self.mb('lat-log-print'))
        self.assertEqual(len(self.server.log_reads(_LID_HIGH_LAT)), 1)
        self.assertEqual(len(result.stdout.splitlines()), 4)

    # smart-log-add-x

    def test_smart_log_add_x_v0(self):
        self.server.logs[_LID_SMART_ADD] = _smart_log_add_x(0, [
            _item_12(0xAB, 100, _u48(5)),
            _item_12(0x01, 1, _u48(1)),
            _item_12(0xAD, 98, struct.pack('<3H', 1, 9, 5)),
            _item_12(0xE7, 97, struct.pack('<3H', 330, 290, 310)),
            _item_12(0xF0, 96, _u48(6)),
        ])
        out = self.assertOk(self.mb('smart-log-add-x')).stdout
        self.assertEqual(out.splitlines(), [
            'Version: 0', '',
            'Additional Smart Log for NVMe device: nvme0', '',
            '%-12s%-36s%-12s%s' % ('Id', 'Key', 'Normalized', 'Raw'),
            _smart_x_line(0xAB, 'program_fail_count', 100, '5'),
            _smart_x_line(0xAD, 'wear_leveling_count', 98,
                          'min: 1, max: 9, avg: 5'),
            _smart_x_line(0xE7, 'temperature', 97,
                          'max: 57 °C (330 K), min: 17 °C (290 K), '
                          'curr: 37 °C (310 K)'),
            _smart_x_line(0xF0, 'retry_buffer_overflow_counter', 96, '6'),
        ])

    def test_smart_log_add_x_v2(self):
        self.server.logs[_LID_SMART_ADD] = _smart_log_add_x(2, [
            _item_12(0xF0, 96, _u48(6)),
            _item_12(0xEA, 95, bytes([1]) + _u48(7)[:5]),
            _item_12(0xEC, 94, struct.pack('<3H', 50, 60, 10)),
        ])
        lines = self.assertOk(self.mb('smart-log-add-x')).stdout
        self.assertEqual(lines.splitlines()[5:], [
            _smart_x_line(0xF0, 'lifetime_write_amplification', 96, '6'),
            _smart_x_line(0xEA, 'thermal_throttle_status', 95,
                          'throttle status: 1, count: 7'),
            _smart_x_line(0xEC, 'capacitor_capacitance', 94,
                          'current: 50, norminal: 60, threshold: 10'),
        ])

    def test_smart_log_add_x_v3(self):
        self.server.logs[_LID_SMART_ADD] = _smart_log_add_x(3, [
            _item_10(0xD8, 99, struct.pack('<3H', 3, 0, 4)),
            _item_10(0xF6, 98, struct.pack('<IH', 123456, 0)),
            _item_10(0xFA, 97, struct.pack('<3H', 1, 2, 0)),
            _item_10(0xE9, 96, struct.pack('<3H', 1, 2, 0)),
            _item_10(0xD0, 95, _u48(8)),
        ])
        lines = self.assertOk(self.mb('smart-log-add-x')).stdout
        self.assertEqual(lines.splitlines()[5:], [
            _smart_x_line(0xD8, 'inflight_cmds', 99, 'io: 3, admin: 4'),
            _smart_x_line(0xF6, 'dram_cecc_count', 98, '123456'),
            _smart_x_line(0xFA, 'write_throttle_status', 97,
                          'curr: 1, total: 2'),
            _smart_x_line(0xE9, 'firmware_update_count', 96,
                          'without reset: 1, with reset: 2, fail: 0'),
            _smart_x_line(0xD0, 'reallocated_sector_count', 95, '8'),
        ])

    def test_smart_log_add_x_unknown_version(self):
        for version, error in ((1, 'Version 1: N/A'),
                               (7, 'Version 7: Not supported yet')):
            with self.subTest(version=version):
                self.server.logs[_LID_SMART_ADD] = _smart_log_add_x(
                    version, [_item_12(0xAB, 100, _u48(5))])
                result = self.assertFails(self.mb('smart-log-add-x'))
                self.assertIn(error, result.stderr)
                self.assertNotIn('program_fail_count', result.stdout)

    def test_smart_log_add_x_raw_binary(self):
        log = _smart_log_add_x(7, [_item_12(0xAB, 100, _u48(5))])
        self.server.logs[_LID_SMART_ADD] = log
        result = self.assertOk(self.mb('smart-log-add-x', '--raw-binary',
                                       encoding=None))
        self.assertEqual(result.stdout, log)

    # lat-set-feature-x, lat-get-feature-x

    def test_lat_set_feature_x(self):
        """Thresholds are packed in CDW13, one byte each."""
        self.assertOk(self.mb('lat-set-feature-x', '--sel-perf-log=5',
                              '--set-commands-mask=3',
                              '--set-read-threshold=1',
                              '--set-write-threshold=0x102',
                              '--set-trim-threshold=3'))
        cmd, = self.sent_features(OPC_SET_FEATURES, _FID_LAT_FEATURE_X)
        self.assertEqual((cmd.cdw11, cmd.cdw12, cmd.cdw13),
                         (5, 3, 0x030201))

    def test_lat_get_feature_x(self):
        self.server.features[_FID_LAT_FEATURE_X] = Reply(
            result=0b101 | 0b110 << 4 | 4 << 8 | 9 << 16 | 0xFF << 24)
        out = self.assertOk(self.mb('lat-get-feature-x')).stdout
        self.assertEqual(out.splitlines(), [
            'latency statistics enable status = 1',
            'high latency enable status = 0',
            'performance stat enable status = 1',
            'Monitor Read command = 0',
            'Monitor Write command = 1',
            'Monitor Trim command = 1',
            'Threshold for Read = 50ms',
            'Threshold for Write = 100ms',
            'Threshold for Trim = 2560ms',
        ])
        cmd, = self.sent_features(OPC_GET_FEATURES, _FID_LAT_FEATURE_X)
        self.assertEqual(cmd.sel, 0)

    # lat-stats-print-x

    def test_lat_stats_print_x(self):
        self.server.logs[_LID_LAT_STATS_X] = _lat_stats_x()
        out = self.assertOk(self.mb('lat-stats-print-x')).stdout
        lines = out.splitlines()
        self.assertEqual(lines[:3], ['Major Version: 2, Minor Version: 0',
                                     '', 'Latency Statistics Log for '
                                     'NVMe device: nvme0'])
        row = '%-12u%-12s%-12s%-12u'
        for line in (row % (1, '0us', '50us', 100),
                     row % (32, '8s', 'INF', 131),
                     row % (13, '1ms', '5ms', 212),
                     row % (31, '5s', '8s', 330)):
            self.assertIn(line, lines)
        for kind in ('Read', 'Write', 'Trim'):
            self.assertIn(f'Bucket 1-32 IO {kind} Command Data', lines)

    def test_lat_stats_print_x_unknown_version(self):
        for major, minor in ((3, 0), (2, 1)):
            with self.subTest(version=(major, minor)):
                self.server.logs[_LID_LAT_STATS_X] = _lat_stats_x(major,
                                                                  minor)
                result = self.assertFails(self.mb('lat-stats-print-x'))
                self.assertIn('Not supported yet', result.stderr)
                self.assertNotIn('Bucket', result.stdout)

    # lat-log-print-x

    def test_lat_log_print_x(self):
        log = bytearray(4 + 1024 * 64)
        log[:4] = struct.pack('<I', 1)
        log[4:68] = _high_lat_x_entry(1500, 3, 0x02, 0x1234, 1,
                                      0x1_0000_0000, 7, 1)
        self.server.logs[_LID_HIGH_LAT_X] = bytes(log)
        out = self.assertOk(self.mb('lat-log-print-x')).stdout
        lines = out.splitlines()
        self.assertEqual(lines[:3], ['Version: 1', '',
                                     'High Latency Log for NVMe device: '
                                     'nvme0'])
        entry = ('%-24s%-12d%-12d%#-6x' % (_TIMESTAMP_STR, 1500, 3, 2) +
                 '%-6d%-6d%-6d%-12d%-24d' % (0, 0, 0x1234, 1,
                                             0x1_0000_0000) +
                 '%-6d%-6d%-6d%-6d%-6d' % (7, 0, 0, 1, 0))
        self.assertEqual(lines[5:], [entry])

    def test_lat_log_print_x_unknown_version(self):
        self.server.logs[_LID_HIGH_LAT_X] = struct.pack('<I', 2)
        result = self.assertFails(self.mb('lat-log-print-x'))
        self.assertIn('Version 2: Not supported yet', result.stderr)
        self.assertNotIn('Timestamp', result.stdout)

    # perf-stats-print-x

    def test_perf_stats_print_x_v1(self):
        """Entries without read and write IOs are skipped. The average
        latency is per thousand IOs."""
        self.server.logs[_LID_PERF_STATS_X] = _perf_stats_x(1, {
            0: struct.pack('<HHIIHHII', 2, 300, 6000, 40, 0, 0, 0, 0),
            1: struct.pack('<HHIIHHII', 0, 9, 9, 9, 0, 9, 9, 9),
            4: struct.pack('<HHIIHHII', 0, 0, 0, 0, 4, 500, 8000, 90),
        })
        out = self.assertOk(self.mb('perf-stats-print-x')).stdout
        lines = out.splitlines()
        self.assertEqual(lines[:3], ['Version: 1', '',
                                     'Performance Stat log for NVMe '
                                     'device: nvme0'])
        row = '%-8u%-14u%-21u%-22u%-22u%-15u%-22u%-23u%-23u'
        self.assertEqual(lines[4:], [
            f'Timestamp  1: {_TIMESTAMP_STR}',
            '%-8s%-14s%-21s%-22s%-22s%-15s%-22s%-23s%-23s' % (
                'Entry', 'Read-IOs(K)', 'Read-Bandwidth(MiB)',
                'Avg-Read-Latency(us)', 'Max-Read-Latency(us)',
                'Write-IOs(K)', 'Write-Bandwidth(MiB)',
                'Avg-Write-Latency(us)', 'Max-Write-Latency(us)'),
            row % (1, 2, 300, 3, 40, 0, 0, 0, 0),
            row % (5, 0, 0, 0, 0, 4, 500, 2, 90),
            ''])

    def test_perf_stats_print_x_v2(self):
        """Values are scaled by their scale fields."""
        self.server.logs[_LID_PERF_STATS_X] = _perf_stats_x(2, {
            2: struct.pack('<4H4B4H4B', 5, 3, 7, 9, 2, 1, 1, 0,
                           6, 1, 2, 3, 4, 0, 2, 3),
        })
        out = self.assertOk(self.mb('perf-stats-print-x')).stdout
        self.assertEqual(out.splitlines()[-2],
                         '%-8u%-23u%-23u%-23u%-23u%-23u%-23u%-23u%-23u' % (
                             3, 500, 3072, 7000, 9, 6, 1, 2000000, 3))

    def test_perf_stats_print_x_duration_out_of_range(self):
        for duration in ('0', '25'):
            with self.subTest(duration=duration):
                result = self.assertFails(self.mb(
                    'perf-stats-print-x', '--duration', duration))
                self.assertIn('duration must be between 1 and 24',
                              result.stderr)
                self.assertEqual(self.server.commands, [])

    def test_perf_stats_print_x_unknown_version(self):
        self.server.logs[_LID_PERF_STATS_X] = _perf_stats_x(3, {
            0: struct.pack('<HHIIHHII', 2, 300, 6000, 40, 0, 0, 0, 0)})
        result = self.assertFails(self.mb('perf-stats-print-x'))
        self.assertIn('Version 3: Not supported yet', result.stderr)
        self.assertNotIn('Timestamp', result.stdout)

    # device errors

    def test_device_error_fails(self):
        """A command the device fails makes nvme fail, without printing
        the result."""
        self.chdir_out_dir()
        logs, features = self.server.logs, self.server.features
        for table, key, cmd, args, text in (
                (logs, _LID_SMART_ADD, 'smart-log-add', (),
                 'Additional Smart Log'),
                (features, _FID_POWER_MGMT, 'get-pm-status', (), 'value'),
                (features, _FID_POWER_MGMT, 'set-pm-status',
                 ('--value', '3'), 'set-feature:'),
                (features, _FID_CLEAR_ERRORLOG, 'clear-error-log', (),
                 'set-feature:'),
                (features, _FID_LAT_STATS, 'lat-stats', (), 'currently'),
                (features, _FID_LAT_STATS, 'lat-stats', ('--enable',),
                 'Successfully'),
                (logs, _LID_LAT_READ, 'lat-stats-print', (), 'Histogram'),
                (logs, _LID_SMART_ADD, 'smart-log-add-x', (), 'Version'),
                (features, _FID_LAT_FEATURE_X, 'lat-set-feature-x',
                 ('--sel-perf-log=1',), 'successfully'),
                (features, _FID_LAT_FEATURE_X, 'lat-get-feature-x', (),
                 'Threshold'),
                (logs, _LID_LAT_STATS_X, 'lat-stats-print-x', (),
                 'Version'),
                (logs, _LID_HIGH_LAT_X, 'lat-log-print-x', (), 'Version'),
                (logs, _LID_PERF_STATS_X, 'perf-stats-print-x', (),
                 'Version')):
            with self.subTest(cmd=cmd, args=args):
                table[key] = SC_INTERNAL
                try:
                    result = self.assertFails(self.mb(cmd, *args))
                finally:
                    del table[key]
                self.assertNotIn(text, result.stdout)


if __name__ == '__main__':
    main()
