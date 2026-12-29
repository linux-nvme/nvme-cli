#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the ScaleFlux (sfx) plugin commands.

The fixtures are built from the layouts of plugins/scaleflux/sfx-types.h:
the additional SMART log (LID 0xCA) of 12-byte items, the latency
statistics logs (LID 0xC1/0xC3) with a version in their first dwords,
the bad block table (LID 0xC7) of five counts and unaligned 64-bit
entries, the free space context of the vendor Query Capacity command
(opcode 0xD3) and the extended health log (LID 0xC2).

Capacities are in 512-byte sectors, by the IDEMA LBA1-03 formula
(GB - 50) * 1953504 + 97696368, so 960 GB are 1875385008 sectors,
1920 GB 3750748848, 2880 GB 5626112688 and 3840 GB 7501476528.

The Query Capacity opcode 0xD3 is bidirectional. The device returns its
answer in the buffer, which MOCK_BIDIR_READ lets the mock do.

Usage: python3 sfx_mock_test.py <nvme-binary> <mock-lib>
"""

import os
import struct
import sys

from tests.cli.nvme_mock import (CNS_CTRL, CNS_NS, HAVE_JSON, LID_SMART,
                                 NVME_IOCTL_ID, OPC_GET_FEATURES,
                                 SC_INTERNAL, SC_INVALID_FIELD, MockTestCase,
                                 Reply, id_ctrl, id_ns, main, smart_log)

_LID_SMART_ADD = 0xCA
_LID_LAT_READ = 0xC1
_LID_LAT_WRITE = 0xC3
_LID_EXT_HEALTH = 0xC2
_LID_BBT = 0xC7
_LID_PEVENT = 0x0D

_OPC_NS_MGMT = 0x0D
_OPC_QUERY_CAP = 0xD3
_OPC_CHANGE_CAP = 0xD4
_OPC_SET_FEAT = 0xD5
_OPC_GET_FEAT = 0xD6

_NSID_ALL = 0xFFFFFFFF

# IDEMA capacities in sectors
_CAP_960 = 1875385008
_CAP_1920 = 3750748848
_CAP_3840 = 7501476528

# (struct field, item key, normalized, raw) of the additional SMART log
# items with a plain 48-bit raw counter
_SMART_ADD_ITEMS = (
    ('program_fail_cnt', 0xAB, 100, 0x0000_8000_0001),
    ('erase_fail_cnt', 0xAC, 99, 7),
    ('wear_leveling_cnt', 0xAD, 98, None),
    ('e2e_err_cnt', 0xB8, 97, 0),
    ('crc_err_cnt', 0xC7, 96, 2313581831),
    ('timed_workload_media_wear', 0xE2, 95, 2048),
    ('timed_workload_host_reads', 0xE3, 94, 65),
    ('timed_workload_timer', 0xE4, 93, 1234),
    ('thermal_throttle_status', 0xEA, 92, None),
    ('retry_buffer_overflow_cnt', 0xF0, 91, 3),
    ('pll_lock_loss_cnt', 0xF3, 90, 4),
    ('nand_bytes_written', 0xF4, 89, 300),
    ('host_bytes_written', 0xF5, 88, 200),
    ('raid_recover_cnt', 0xF6, 87, 5),
    ('prog_timeout_cnt', 0xF7, 86, 6),
    ('erase_timeout_cnt', 0xF8, 85, 8),
    ('read_timeout_cnt', 0xF9, 84, 9),
    ('read_ecc_cnt', 0xFA, 83, 10),
    ('non_media_crc_err_cnt', 0xFB, 82, 11),
    ('compression_path_err_cnt', 0xFC, 81, 12),
    ('out_of_space_flag', 0xFD, 80, 0),
    ('physical_usage_ratio', 0xFE, 79, 25),
    ('grown_bb', 0xFF, 78, 0xFFFF_FFFF_FFFF),
)


def _item(key, norm, raw6):
    """One 12-byte item: key, 2 reserved, norm, 1 reserved, raw[6],
    1 reserved."""
    return struct.pack('<B2xBx6sx', key, norm, raw6)


def _smart_add_log():
    """The 276-byte additional SMART log of _SMART_ADD_ITEMS, with
    wear leveling min/max/avg 11/22/33 and a thermal throttle status of
    44% and 0x80000055 events."""
    log = b''
    for field, key, norm, raw in _SMART_ADD_ITEMS:
        if field == 'wear_leveling_cnt':
            raw6 = struct.pack('<HHH', 11, 22, 33)
        elif field == 'thermal_throttle_status':
            raw6 = struct.pack('<BIx', 44, 0x8000_0055)
        else:
            raw6 = raw.to_bytes(6, 'little')
        log += _item(key, norm, raw6)
    assert len(log) == 23 * 12
    return log


def _lat_stats_vanda(maj=0, minor=0):
    """A struct sfx_lat_stats_vanda: the version, then 32, 31 and 31
    buckets in groups 1-3 and one each in groups 4-6."""
    return struct.pack('<HH32I31I31I3I', maj, minor,
                       *range(1000, 1032), *range(2000, 2031),
                       *range(3000, 3031), 4000, 5000, 0xFFFF_FFFF)


def _lat_stats_myrtle():
    """A struct sfx_lat_stats_myrtle, version 4.1: 19 groups of 64
    buckets, then the 64-bit average, 4876 bytes."""
    buckets = [g * 100 + i for g in range(1, 20) for i in range(64)]
    return struct.pack('<HH1216IQ', 4, 1, *buckets, 123456789012)


def _bad_block_table():
    """Five counts (MF 2, grown 1, total 3, remap MF 2, remap grown 1)
    and three unaligned 64-bit entries from offset 20."""
    return (struct.pack('<5I', 2, 1, 3, 2, 1) +
            struct.pack('<3Q', 0x1122_3344_5566_7788, 0xA,
                        0xDEAD_BEEF_CAFE))


def _freespace(free=0, phy_space=0, user_space=0, map_unit=0):
    """A struct sfx_freespace_ctx: 11 64-bit fields."""
    return struct.pack('<11Q', free, 0, phy_space, user_space, 0, 0, 0,
                       map_unit, 0, 0, 0)


def _ext_health(**fields):
    """A 152-byte struct extended_health_info_myrtle."""
    offsets = {
        'pcie_rx_correct_errs': ('<I', 8),
        'pcie_rx_uncorrect_errs': ('<I', 12),
        'temp_throttle_info': ('<I', 24),
        'opn': ('32s', 48),
        'total_physical_capability': ('<Q', 80),
        'free_physical_capability': ('<Q', 88),
        'physical_usage_ratio': ('<I', 96),
        'comp_ratio': ('<I', 100),
        'otp_rsa_en': ('<I', 104),
        'power_mw_consumption': ('<I', 108),
    }
    buf = bytearray(152)
    for name, value in fields.items():
        fmt, offset = offsets[name]
        struct.pack_into(fmt, buf, offset, value)
    return bytes(buf)


class SfxTestCase(MockTestCase):

    def setUp(self):
        super().setUp()
        self.env['MOCK_BIDIR_READ'] = '1'

    def sfx(self, *args):
        return self.nvme('sfx', *args)

    def assertFails(self, result):
        self.assertNotEqual(
            result.returncode, 0,
            f'nvme succeeded:\nstdout:\n{result.stdout}\n'
            f'stderr:\n{result.stderr}')
        return result


class TestSmartLogAdd(SfxTestCase):

    def setUp(self):
        super().setUp()
        self.server.logs[_LID_SMART_ADD] = _smart_add_log()

    def test_text_output(self):
        out = self.assertOk(self.sfx('smart-log-add', self.ctrl)).stdout
        for line in (
                'Additional Smart Log for ScaleFlux device:nvme0 '
                'namespace-id:ffffffff',
                'program_fail_count              : 100%       2147483649',
                'wear_leveling                   :  98%       '
                'min: 11, max: 22, avg: 33',
                'crc_error_count                 :  96%       2313581831',
                'thermal_throttle_status         :  92%       '
                '44%, cnt: 2147483733',
                'nand_bytes_written              :  89%       sectors: 300',
                'grown_bb_count                  :  78%       '
                '281474976710655'):
            self.assertIn(line + '\n', out)
        [cmd] = self.server.log_reads(_LID_SMART_ADD)
        self.assertEqual(cmd.nsid, _NSID_ALL)

    def test_json_output(self):
        if not HAVE_JSON:
            self.skipTest('built without json-c')
        out = self.assertOk(
            self.sfx('smart-log-add', self.ctrl, '-o', 'json')).stdout
        log = self.parse_json_output(out, 'sfx smart-log-add')
        self.assertEqual(log['ScaleFlux Smart log'], 'nvme0')
        stats = log['Device stats']
        self.assertEqual(stats['program_fail_count'],
                         {'normalized': 100, 'raw': 2147483649})
        self.assertEqual(stats['crc_error_count'],
                         {'normalized': 96, 'raw': 2313581831})
        self.assertEqual(stats['wear_leveling'],
                         {'normalized': 98,
                          'raw': {'min': 11, 'max': 22, 'avg': 33}})
        self.assertEqual(stats['thermal_throttle_status'],
                         {'normalized': 92,
                          'raw': {'pct': 44, 'cnt': 2147483733}})
        self.assertEqual(stats['grown_bb'],
                         {'normalized': 78, 'raw': 281474976710655})

    def test_namespace_id(self):
        out = self.assertOk(
            self.sfx('smart-log-add', self.ctrl, '-n', '1')).stdout
        self.assertIn('namespace-id:1\n', out)
        [cmd] = self.server.log_reads(_LID_SMART_ADD)
        self.assertEqual(cmd.nsid, 1)

    def test_error_status_fails(self):
        self.server.logs[_LID_SMART_ADD] = SC_INTERNAL
        res = self.assertFails(self.sfx('smart-log-add', self.ctrl))
        self.assertNotIn('program_fail_count', res.stdout)


class TestLatStats(SfxTestCase):

    def test_vanda_read(self):
        self.server.logs[_LID_LAT_READ] = _lat_stats_vanda()
        out = self.assertOk(self.sfx('lat-stats', self.ctrl)).stdout
        self.assertIn('ScaleFlux IO Read Command Latency Statistics\n', out)
        self.assertIn('Major Revision : 0\nMinor Revision : 0\n', out)
        self.assertIn('Group 1: Range is 0-1ms, step is 32us\n'
                      'Bucket  0: 1000\nBucket  1: 1001\n', out)
        self.assertIn('Bucket 31: 1031\n\n'
                      'Group 2: Range is 1-32ms, step is 1ms\n'
                      'Bucket  0: 2000\n', out)
        self.assertIn('Bucket 30: 3030\n\nGroup 4: Range is 1s-2s:\n'
                      'Bucket  0: 4000\n', out)
        self.assertIn('Group 5: Range is 2s-4s:\nBucket  0: 5000\n', out)
        self.assertIn('Group 6: Range is 4s+:\nBucket  0: 4294967295\n',
                      out)
        self.assertEqual(self.server.lids_read(), {_LID_LAT_READ})

    def test_myrtle_write(self):
        self.server.logs[_LID_LAT_WRITE] = _lat_stats_myrtle()
        out = self.assertOk(
            self.sfx('lat-stats', self.ctrl, '--write')).stdout
        self.assertIn('ScaleFlux IO Write Command Latency Statistics\n',
                      out)
        self.assertIn('Major Revision : 4\nMinor Revision : 1\n', out)
        self.assertIn('Group 1: Range is 0us~63us, step 1us\n'
                      'Bucket  0: 100\n', out)
        # the last bucket and the average are past the first 4 KiB
        self.assertIn('Bucket 63: 1963\n\n'
                      'Average latency statistics 123456789012\n', out)
        self.assertEqual(self.server.lids_read(), {_LID_LAT_WRITE})

    def test_unknown_version_fails(self):
        self.server.logs[_LID_LAT_READ] = _lat_stats_vanda(maj=1, minor=0)
        res = self.assertFails(self.sfx('lat-stats', self.ctrl))
        self.assertIn('Invalid Version Maj 1 Min 0', res.stderr)
        self.assertNotIn('Bucket', res.stdout)


class TestGetBadBlock(SfxTestCase):

    def test_table(self):
        self.server.logs[_LID_BBT] = _bad_block_table()
        out = self.assertOk(self.sfx('get-bad-block', self.ctrl)).stdout
        self.assertEqual(out, 'Bad Block Table\n'
                              'MF_BB_COUNT:           2\n'
                              'GROWN_BB_COUNT:        1\n'
                              'TOTAL_BB_COUNT:        3\n'
                              'REMAP_MFBB_COUNT:      2\n'
                              'REMAP_GBB_COUNT:       1\n'
                              'REMAP_MFBB_TABLE [ 0x1122334455667788 0xa ]\n'
                              'REMAP_GBB_TABLE [ 0xdeadbeefcafe ]\n')
        [cmd] = self.server.log_reads(_LID_BBT)
        self.assertEqual(cmd.nsid, _NSID_ALL)
        self.assertEqual(cmd.data_len, 1024 * 1024)
        # NUMD 0x3ffff: NUMDL in cdw10 31:16, NUMDU in cdw11
        self.assertEqual(cmd.cdw10, 0xFFFF_00C7)
        self.assertEqual(cmd.cdw11, 3)

    def test_log_error_fails(self):
        self.server.logs[_LID_BBT] = SC_INTERNAL
        res = self.assertFails(self.sfx('get-bad-block', self.ctrl))
        self.assertNotIn('Bad Block Table', res.stdout)


class TestQueryCap(SfxTestCase):

    def test_capacity(self):
        self.server.admin[_OPC_QUERY_CAP] = _freespace(
            free=_CAP_960, phy_space=_CAP_1920, user_space=_CAP_3840,
            map_unit=1)
        out = self.assertOk(self.sfx('query-cap', self.ctrl)).stdout
        self.assertEqual(out,
                         'logic            capacity: 3840GB(0x1bf1f72b0)\n'
                         'provisioned      capacity: 1920GB(0xdf8fe2b0)\n'
                         'free provisioned capacity:  960GB(0x6fc81ab0)\n'
                         'used provisioned capacity:  960GB(0x6fc7c800)\n'
                         'map_unit                 :0x4K\n')
        [cmd] = self.server.admin_cmds(_OPC_QUERY_CAP)
        self.assertEqual(cmd.nsid, _NSID_ALL)
        self.assertEqual(cmd.data_len, 88)

    def test_error_fails(self):
        self.server.admin[_OPC_QUERY_CAP] = SC_INVALID_FIELD
        res = self.assertFails(self.sfx('query-cap', self.ctrl))
        self.assertNotIn('capacity', res.stdout)


class TestChangeCap(SfxTestCase):

    def setUp(self):
        super().setUp()
        # 1920 GB provisioned, 3840 GB now
        self.server.admin[_OPC_QUERY_CAP] = _freespace(
            phy_space=_CAP_1920, user_space=_CAP_3840)

    def test_shrink_forced(self):
        out = self.assertOk(
            self.sfx('change-cap', self.ctrl, '-c', '2880', '--force')).stdout
        # 5626112688 sectors are 703264086 4K blocks
        self.assertIn('2880G 0B 703264086 4K\n', out)
        [cmd] = self.server.admin_cmds(_OPC_CHANGE_CAP)
        self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11),
                         (_NSID_ALL, 703264086, 0))

    def test_capacity_in_bytes_high_dword(self):
        # 2^35 sectors provisioned (2^32 4K blocks), 2^33 blocks now
        self.server.admin[_OPC_QUERY_CAP] = _freespace(
            phy_space=0x8_0000_0000, user_space=0x10_0000_0000)
        out = self.assertOk(
            self.sfx('change-cap', self.ctrl,
                     '--cap-byte=26388279066624', '--force')).stdout
        self.assertIn('0G 26388279066624B 6442450944 4K\n', out)
        [cmd] = self.server.admin_cmds(_OPC_CHANGE_CAP)
        self.assertEqual((cmd.cdw10, cmd.cdw11), (0x8000_0000, 1))

    def test_shrink_unconfirmed_is_canceled(self):
        res = self.assertOk(self.sfx('change-cap', self.ctrl, '-c', '2880'))
        self.assertIn('Canceled.', res.stderr)
        self.assertEqual(self.server.admin_cmds(_OPC_CHANGE_CAP), [])

    def test_out_of_range_fails(self):
        for gb, msg in (('960', 'less than 1.0 x'),
                        ('15360', 'larger than 4.0 x')):
            with self.subTest(gb=gb):
                res = self.assertFails(self.sfx('change-cap', self.ctrl,
                                                '-c', gb, '--force'))
                self.assertIn(msg, res.stderr)
                self.assertEqual(self.server.admin_cmds(_OPC_CHANGE_CAP),
                                 [])

    def test_query_error_fails(self):
        self.server.admin[_OPC_QUERY_CAP] = SC_INTERNAL
        self.assertFails(self.sfx('change-cap', self.ctrl, '-c', '2880',
                                  '--force'))
        self.assertEqual(self.server.admin_cmds(_OPC_CHANGE_CAP), [])


class TestFeatures(SfxTestCase):

    def test_set_atomic(self):
        # LBA format 1, 4K sectors, in use
        self.server.identify[CNS_NS] = id_ns(lbaf=[(0, 9, 0), (0, 12, 0)],
                                             flbas=1)
        out = self.assertOk(self.sfx('set-feature', self.ctrl, '-f', '1',
                                     '-V', '1')).stdout
        self.assertEqual(out, 'ScaleFlux set-feature:0x1 (ATOMIC), '
                              'value:1\n')
        [cmd] = self.server.admin_cmds(_OPC_SET_FEAT)
        self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11), (1, 1, 1))
        [ident] = self.server.identifies(CNS_NS)
        self.assertEqual(ident.nsid, 1)

    def test_set_atomic_needs_4k_sectors(self):
        self.server.identify[CNS_NS] = id_ns(lbaf=[(0, 9, 0), (0, 12, 0)],
                                             flbas=0)
        res = self.assertFails(self.sfx('set-feature', self.ctrl, '-f', '1',
                                        '-V', '1', '-n', '2'))
        self.assertIn('Please change-sector size to 4K', res.stdout)
        self.assertEqual(self.server.identifies(CNS_NS)[0].nsid, 2)
        self.assertEqual(self.server.admin_cmds(_OPC_SET_FEAT), [])

    def test_set_provisioned_capacity_forced(self):
        out = self.assertOk(self.sfx('set-feature', self.ctrl, '-f', '172',
                                     '-V', '1920', '--force')).stdout
        self.assertEqual(out, 'ScaleFlux set-feature:0xac '
                              '(UPDATE_PROVISION_CAPACITY), value:1920\n')
        [cmd] = self.server.admin_cmds(_OPC_SET_FEAT)
        self.assertEqual((cmd.nsid, cmd.cdw10, cmd.cdw11), (1, 0xAC, 1920))

    def test_set_rejected(self):
        for args in (('-f', '220', '-V', '1'),         # clean card
                     ('-V', '1'),                      # no feature
                     ('-f', '172', '-V', '0')):        # no capacity
            with self.subTest(args=args):
                self.assertFails(self.sfx('set-feature', self.ctrl, *args))
        self.assertEqual(self.server.admin_cmds(_OPC_SET_FEAT), [])

    def test_set_error_status_fails(self):
        self.server.admin[_OPC_SET_FEAT] = SC_INVALID_FIELD
        res = self.assertFails(self.sfx('set-feature', self.ctrl, '-f', '1',
                                        '-V', '0'))
        self.assertNotIn('ScaleFlux set-feature', res.stdout)

    def test_get(self):
        self.server.admin[_OPC_GET_FEAT] = Reply(result=1)
        out = self.assertOk(self.sfx('get-feature', self.ctrl,
                                     '-f', '1')).stdout
        self.assertEqual(out, 'ScaleFlux get-feature:01 (ATOMIC), '
                              'value:1\n')
        [cmd] = self.server.admin_cmds(_OPC_GET_FEAT)
        self.assertEqual((cmd.nsid, cmd.cdw10), (0, 1))

    def test_get_error_status_fails(self):
        self.server.admin[_OPC_GET_FEAT] = SC_INVALID_FIELD
        res = self.assertFails(self.sfx('get-feature', self.ctrl, '-f', '1',
                                        '-n', '3'))
        self.assertNotIn('ScaleFlux get-feature', res.stdout)
        self.assertEqual(self.server.admin_cmds(_OPC_GET_FEAT)[0].nsid, 3)


class TestDumpEvtlog(SfxTestCase):

    # A Persistent Event Log of 16 KiB: the total log length is the
    # 64-bit field at offset 8 of its 512-byte header.
    TLL = 16384

    def setUp(self):
        super().setUp()
        header = struct.pack('<B3xIQ', _LID_PEVENT, 3, self.TLL)
        self.log = (header + bytes(range(256)) * 64)[:self.TLL]
        self.server.logs[_LID_PEVENT] = self.log

    def test_dump_to_file(self):
        path = os.path.join(self.tmp, 'evtlog.bin')
        self.assertOk(self.sfx('dump-evtlog', self.ctrl, '--file=' + path))
        with open(path, 'rb') as f:
            self.assertEqual(f.read(), self.log)
        reads = self.server.log_reads(_LID_PEVENT)
        # release the context, establish it and read the log
        self.assertEqual([c.lsp for c in reads[:2]], [2, 1])
        self.assertEqual({c.lsp for c in reads[2:]}, {0})
        self.assertEqual({c.nsid for c in reads}, {0})

    def test_write_error_fails(self):
        res = self.assertFails(self.sfx('dump-evtlog', self.ctrl,
                                        '--file=/dev/full'))
        self.assertIn('Failed to write evtlog to file', res.stderr)

    def test_log_error_fails(self):
        self.server.logs[_LID_PEVENT] = SC_INTERNAL
        path = os.path.join(self.tmp, 'evtlog.bin')
        self.assertFails(self.sfx('dump-evtlog', self.ctrl,
                                  '--file=' + path))

    def test_parse(self):
        # A packed struct sfx_nvme_evtlog_info of 126 bytes: time_stamp[4],
        # magic1, reverse[10], evt_name[32], magic2, fw_ver[24] (filled,
        # no NUL), bl2_ver[32], code (error 3) and assert_id.
        record = struct.pack('<4HQ10x32sQ24s32sHH', 1, 0, 0, 2,
                             0x474F4C545645, b'EVT', 0x38B0B3ABA9BA,
                             b'FW0123456789012345678901', b'BL2-1.0',
                             0x103, 77)
        assert len(record) == 126
        log = bytearray(self.log)
        log[1000:1000 + len(record)] = record
        self.server.logs[_LID_PEVENT] = bytes(log)
        path = os.path.join(self.tmp, 'evtlog.bin')
        out = os.path.join(self.tmp, 'out.txt')
        self.assertOk(self.sfx('dump-evtlog', self.ctrl, '--file=' + path,
                               '--parse', '--output=' + out))
        with open(out) as f:
            first, rest = f.read().split('\n', 1)
        self.assertRegex(first, r'^\[2-.*\]    event-log:$')
        self.assertEqual(rest,
                         '  > fw_version:         '
                         'FW0123456789012345678901\n'
                         '  > bl2_version:        BL2-1.0\n'
                         '  > error_str:          '
                         '[ERROR][INVALID_FORMAT_CAPACITY]\n'
                         '  > assert_id:          77\n\n')


class TestExpandCap(SfxTestCase):

    def setUp(self):
        super().setUp()
        self.dev_dir = os.path.join(self.tmp, 'dev')
        os.mkdir(self.dev_dir)
        self.env['MOCK_DEV_DIR'] = self.dev_dir

    def add_devs(self, *names):
        for name in names:
            open(os.path.join(self.dev_dir, name), 'w').close()

    def test_namespace_id(self):
        self.add_devs('nvme0', 'nvme0n1', 'nvme0n3')
        self.assertOk(self.sfx('expand-cap', self.ctrl, '--namespace_id=3',
                               '--namespace_size=960',
                               '--namespace_cap=960', '--lbaf=1'))
        [cmd] = self.server.admin_cmds(_OPC_NS_MGMT)
        self.assertEqual((cmd.nsid, cmd.cdw10), (3, 0x0E))
        # 960 GB in 4K blocks: 1875385008 sectors / 8
        self.assertEqual(cmd.data,
                         struct.pack('<QQ10xB5x', 234423126, 234423126, 1))

    def test_nsid_of_namespace_device(self):
        self.add_devs('nvme0', 'nvme0n1', 'nvme0n12')
        self.server.ioctls[NVME_IOCTL_ID] = Reply(status=12)
        self.assertOk(self.sfx('expand-cap', '/dev/nvme0n12',
                               '--namespace_size=100',
                               '--namespace_cap=50', '--units=1'))
        [cmd] = self.server.admin_cmds(_OPC_NS_MGMT)
        self.assertEqual(cmd.nsid, 12)
        self.assertEqual(cmd.data,
                         struct.pack('<QQ10xB5x', 100, 50, 0))

    def test_not_last_namespace_fails(self):
        self.add_devs('nvme0n1', 'nvme0n3')
        res = self.assertFails(self.sfx('expand-cap', self.ctrl, '-n', '1',
                                        '-s', '960', '-c', '960'))
        self.assertIn('not the last one', res.stderr)
        self.assertEqual(self.server.admin_cmds(_OPC_NS_MGMT), [])

    def test_controller_needs_namespace_id(self):
        self.add_devs('nvme0n1')
        res = self.assertFails(self.sfx('expand-cap', self.ctrl,
                                        '-s', '960', '-c', '960'))
        self.assertIn('namespace_id or namespace device required',
                      res.stderr)
        self.assertEqual(self.server.admin_cmds(_OPC_NS_MGMT), [])


def _row(label, value):
    """A line of sfx status, its label padded to 35 columns."""
    return f'{label:<35}{value}\n'


class TestStatus(SfxTestCase):

    def setUp(self):
        super().setUp()
        resource0 = self.write_sysfs_pci_ctrl(vid=0xCC53, did=0x0010)
        pci = os.path.dirname(resource0)
        files = {
            'current_link_speed': '16.0 GT/s PCIe\n',
            'current_link_width': '4\n',
            'numa_node': '0\n',
            'aer_dev_correctable': ''.join(
                f'Cor{i} 0\n' for i in range(8)) + 'TOTAL_ERR_COR 0\n',
            'aer_dev_nonfatal': ''.join(
                f'Nf{i} 0\n' for i in range(18)) + 'TOTAL_ERR_NONFATAL 0\n',
            'aer_dev_fatal': ''.join(
                f'F{i} 0\n' for i in range(18)) + 'TOTAL_ERR_FATAL 0\n',
        }
        for name, text in files.items():
            with open(os.path.join(pci, name), 'w') as f:
                f.write(text)

        self.server.identify[CNS_CTRL] = id_ctrl(
            vid=0xCC53, sn='SFX0001', mn='CSDU5SPC38 MOCK', fr='1.2.3')
        self.server.logs[LID_SMART] = smart_log(temperature=318)
        self.server.logs[_LID_EXT_HEALTH] = _ext_health(
            pcie_rx_correct_errs=0x8000_0001,
            pcie_rx_uncorrect_errs=0xFFFF_FFFF,
            opn=b'CSDU5SPC38',
            total_physical_capability=_CAP_3840,
            free_physical_capability=_CAP_960,
            physical_usage_ratio=25, comp_ratio=250,
            power_mw_consumption=9500)
        self.server.logs[_LID_SMART_ADD] = _smart_add_log()
        self.server.admin[_OPC_QUERY_CAP] = _freespace(
            phy_space=_CAP_1920, user_space=_CAP_3840, map_unit=1)
        self.server.features[0x0A] = Reply(result=0)

    def test_text_output(self):
        out = self.assertOk(self.sfx('status', self.ctrl)).stdout
        for label, value in (
                ('ScaleFlux Drive:', '/dev/nvme0'),
                ('PCIe Vendor ID:', '0xcc53'),
                ('Manufacturer:', 'ScaleFlux'),
                ('OPN:', 'CSDU5SPC38'),
                ('Drive Type:', 'U.2'),
                ('Firmware Revision:', '1.2.3   '),
                ('Temperature:', '45 C'),
                ('Power Consumption:', '9500 mW'),
                ('Atomic Write mode:', 'On'),
                ('Correctable Error Cnt:', '2147483649'),
                ('Uncorrectable Error Cnt:', '4294967295'),
                ('PCIe Link Status:', 'Speed 16.0 GT/s, Width x4'),
                ('PCIe Device Status:', 'Good'),
                ('Provisioned Capacity:', '3840 GB'),
                ('Compression Ratio:', '250%'),
                ('Physical Used Ratio:', '25%'),
                ('Free Physical Space:', '960 GB'),
                ('NUMA Node:', '0'),
                ('Indirection Unit:', '4K'),
                ('Lifetime WAF:', '1.50'),
                ('Critical Warning(s):', 'None')):
            self.assertIn(_row(label, value), out)
        self.assertEqual(self.server.lids_read(),
                         {LID_SMART, _LID_EXT_HEALTH, _LID_SMART_ADD})
        [feat] = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual(feat.fid, 0x0A)

    def test_json_output(self):
        if not HAVE_JSON:
            self.skipTest('built without json-c')
        out = self.assertOk(self.sfx('status', self.ctrl,
                                     '--json-print')).stdout
        stats = self.parse_json_output(out, 'sfx status')['Device stats']
        self.assertEqual(stats['Correctable Error Count'], 2147483649)
        self.assertEqual(stats['Uncorrectable Error Count'], 4294967295)
        self.assertEqual(stats['Provisioned Capacity [GB]'], 3840)
        self.assertEqual(stats['PCIe Link Status']['PCIe Link Speed'],
                         '16.0 GT/s')

    def test_not_scaleflux_fails(self):
        self.write_sysfs_pci_ctrl(vid=0x1B36, did=0x0010)
        res = self.assertFails(self.sfx('status', self.ctrl))
        self.assertIn('Please use on a ScaleFlux device', res.stderr)
        self.assertEqual(self.server.commands, [])


if __name__ == '__main__':
    sys.exit(main())
