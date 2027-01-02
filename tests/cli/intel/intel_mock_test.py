#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the intel plugin commands but smart-log-add.

lat-stats reads a NAND latency statistics log page, a revision and 1216
32-bit bucket counters, or an Optane (revision 1000.0) one, nine 64-bit
counters, whose bucket thresholds are those of Get Features 0xF7.
set-bucket-thresholds sets those, and lat-stats-tracking reads and sets
Feature 0xE2.

Usage: python3 intel_mock_test.py <nvme-binary> <mock-lib>
"""

import json
import struct
import sys

from tests.cli.nvme_mock import (CNS_CTRL, HAVE_JSON, OPC_GET_FEATURES,
                                 OPC_SET_FEATURES, SC_INTERNAL, MockTestCase,
                                 Reply, id_ctrl, main)

_LID_LAT_READ = 0xC1
_LID_LAT_WRITE = 0xC2
_LID_TEMP = 0xC5
_LID_MARKET = 0xDD
_FID_LAT_TRACKING = 0xE2
_FID_THRESHOLDS = 0xF7

_NAND_BUCKETS = 1216
# A counter past 2^31 and one past 2^32
_BIG_NAND = 0x8000_0001
_BIG_OPTANE = (1 << 32) + 5

# The vendor specific area of Identify Controller
_VS = 3072


def _nand_lat_stats(major, minor):
    """A NAND log page: bucket i counts i, but bucket 5, _BIG_NAND."""
    counts = list(range(_NAND_BUCKETS))
    counts[5] = _BIG_NAND
    return struct.pack(f'<HH{_NAND_BUCKETS}I', major, minor, *counts)


def _optane_lat_stats(minor=0):
    """An Optane log page: eight bucket counters and the average
    latency."""
    counts = [_BIG_OPTANE, 1, 2, 3, 4, 5, 6, 7, 1234]
    return struct.pack('<HH9Q', 1000, minor, *counts)


_THRESHOLDS = [0, 10, 20, 50, 100, 2000, 50000, 2000000]


def _rows(out):
    """The bucket rows of the lat-stats table: id -> value."""
    return {int(f[0]): int(f[-1]) for f in map(str.split, out.splitlines())
            if len(f) == 4 and f[0].isdigit()}


class TestIdCtrl(MockTestCase):
    """id-ctrl decodes the Intel vendor specific area."""

    def setUp(self):
        super().setUp()
        ctrl = id_ctrl(vid=0x8086, sn='INTEL1', mn='INTEL MOCK')
        struct.pack_into('B', ctrl, _VS + 3, 5)
        struct.pack_into('4B', ctrl, _VS + 24, 1, 4, 2, 3)
        ctrl[_VS + 28:_VS + 36] = b'BL123456'
        ctrl[_VS + 74:_VS + 82] = bytes(range(1, 9))
        ctrl[_VS + 82:_VS + 86] = b'MB01'
        ctrl[_VS + 86:_VS + 90] = b'MF02'
        self.ctrl_data = ctrl
        self.server.identify[CNS_CTRL] = ctrl

    def test_normal(self):
        out = self.assertOk(self.nvme('intel', 'id-ctrl', self.ctrl)).stdout
        fields = dict(line.split(' : ', 1) for line in out.splitlines()
                      if ' : ' in line)
        fields = {k.strip(): v.strip() for k, v in fields.items()}
        self.assertEqual(fields['ss'], '5')
        self.assertEqual(fields['health'], 'healthy')
        self.assertEqual(
            [fields[k] for k in ('cls', 'nlw', 'scap', 'sstat')],
            ['1', '4', '2', '3'])
        self.assertEqual(fields['bl'], 'BL123456')
        # The WWN is little endian
        self.assertEqual(fields['ww'], '0807060504030201')
        self.assertEqual(fields['mic_bl'], 'MB01')
        self.assertEqual(fields['mic_fw'], 'MF02')

    def test_health(self):
        self.ctrl_data[_VS + 4:_VS + 8] = b'WARN'
        out = self.assertOk(self.nvme('intel', 'id-ctrl', self.ctrl)).stdout
        self.assertRegex(out, r'(?m)^health +: WARN$')

    def test_json(self):
        if not HAVE_JSON:
            self.skipTest('built without json-c')
        out = self.assertOk(self.nvme('intel', 'id-ctrl', self.ctrl,
                                      '--output-format=json')).stdout
        root = json.loads(out)
        self.assertEqual(root['ss'], 5)
        self.assertEqual(root['health'], 'healthy')
        self.assertEqual(root['ww'], '0807060504030201')


class TestMarketName(MockTestCase):

    def setUp(self):
        super().setUp()
        self.log = b'Intel Optane SSD DC P4800X'.ljust(512, b'\0')
        self.server.logs[_LID_MARKET] = self.log

    def test_normal(self):
        out = self.assertOk(self.nvme('intel', 'market-name',
                                      self.ctrl)).stdout
        self.assertIn('Intel Marketing Name Log:\nIntel Optane SSD DC P4800X\n',
                      out)

    def test_raw_binary(self):
        res = self.assertOk(self.nvme('intel', 'market-name', self.ctrl,
                                      '--raw-binary', encoding=None))
        self.assertEqual(res.stdout, self.log)

    def test_error(self):
        self.server.logs[_LID_MARKET] = SC_INTERNAL
        self.assertNotEqual(
            self.nvme('intel', 'market-name', self.ctrl).returncode, 0)


class TestTempStats(MockTestCase):

    def test_normal(self):
        self.server.logs[_LID_TEMP] = (struct.pack('<5Q', 35, 0, 1, 70, 20)
                                       + bytes(40)
                                       + struct.pack('<3Q', 85, 0, 3))
        out = self.assertOk(self.nvme('intel', 'temp-stats',
                                      self.ctrl)).stdout
        fields = {k.strip(): v.strip() for k, v in
                  (line.split(':', 1) for line in out.splitlines()
                   if ':' in line)}
        self.assertEqual(fields['Current temperature'], '35')
        self.assertEqual(fields['Life critical overtemp flag'], '1')
        self.assertEqual(fields['Highest temperature'], '70')
        self.assertEqual(fields['Lowest temperature'], '20')
        self.assertEqual(fields['Max operating temperature'], '85')
        self.assertEqual(fields['Estimated offset'], '3')


class TestLatStats(MockTestCase):

    def lat_stats(self, *args):
        return self.nvme('intel', 'lat-stats', self.ctrl, *args)

    def test_reads_lid_by_direction(self):
        self.server.logs[_LID_LAT_READ] = _nand_lat_stats(4, 0)
        self.server.logs[_LID_LAT_WRITE] = _nand_lat_stats(4, 0)
        self.assertOk(self.lat_stats())
        self.assertEqual(self.server.lids_read(), {_LID_LAT_READ})
        self.server.commands.clear()
        out = self.assertOk(self.lat_stats('--write')).stdout
        self.assertEqual(self.server.lids_read(), {_LID_LAT_WRITE})
        self.assertIn('Intel IO Write Command Latency Statistics', out)

    def test_nand_counters_unsigned(self):
        """Counters past 2^31 aren't printed negative."""
        self.server.logs[_LID_LAT_READ] = _nand_lat_stats(4, 0)
        rows = _rows(self.assertOk(self.lat_stats()).stdout)
        self.assertEqual(len(rows), _NAND_BUCKETS)
        self.assertEqual(rows[5], _BIG_NAND)
        self.assertEqual(rows[1215], 1215)

    def test_nand_revisions(self):
        """Revisions 4.0 to 4.6 have the same layout, in text and JSON."""
        for minor in range(7):
            with self.subTest(minor=minor):
                self.server.logs[_LID_LAT_READ] = _nand_lat_stats(4, minor)
                rows = _rows(self.assertOk(self.lat_stats()).stdout)
                self.assertEqual(rows[5], _BIG_NAND)
                if not HAVE_JSON:
                    continue
                out = self.assertOk(self.lat_stats('--json')).stdout
                stats = json.loads(out)['latstats']
                self.assertEqual(stats['type'], 'read')
                values = stats['values']
                self.assertEqual(len(values), _NAND_BUCKETS)
                self.assertEqual(values[5]['value'], _BIG_NAND)

    def test_unsupported_revision(self):
        for major, minor in ((4, 7), (5, 0), (1000, 1)):
            with self.subTest(revision=f'{major}.{minor}'):
                self.server.logs[_LID_LAT_READ] = struct.pack(
                    '<HH', major, minor)
                self.server.features[_FID_THRESHOLDS] = bytes(32)
                res = self.lat_stats()
                self.assertIn(f'({major}.{minor})', res.stderr)

    def setup_optane(self):
        self.server.logs[_LID_LAT_READ] = _optane_lat_stats()
        self.server.logs[_LID_LAT_WRITE] = _optane_lat_stats()
        self.server.features[_FID_THRESHOLDS] = struct.pack(
            '<8I', *_THRESHOLDS)

    def test_optane(self):
        self.setup_optane()
        out = self.assertOk(self.lat_stats()).stdout
        self.assertEqual(_rows(out),
                         {0: _BIG_OPTANE, 1: 1, 2: 2, 3: 3, 4: 4, 5: 5,
                          6: 6, 7: 7})
        self.assertIn('Average latency since last reset: 1234 us', out)
        self.assertRegex(out, r'(?m)^1 +10\.00us +19\.00us +1 *$')
        self.assertRegex(out, r'(?m)^7 +2\.00s +\+INF +7 *$')
        gets = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual([(c.fid, c.cdw11) for c in gets],
                         [(_FID_THRESHOLDS, 0)])

    def test_optane_write(self):
        self.setup_optane()
        self.assertOk(self.lat_stats('--write'))
        gets = self.server.admin_cmds(OPC_GET_FEATURES)
        self.assertEqual([(c.fid, c.cdw11) for c in gets],
                         [(_FID_THRESHOLDS, 1)])

    def test_optane_json(self):
        """The JSON keeps the 64-bit counters."""
        if not HAVE_JSON:
            self.skipTest('built without json-c')
        self.setup_optane()
        root = json.loads(self.assertOk(self.lat_stats('--json')).stdout)
        values = root['latstats']['values']
        self.assertEqual([v['value'] for v in values],
                         [_BIG_OPTANE, 1, 2, 3, 4, 5, 6, 7])
        self.assertEqual([(v['start'], v['end']) for v in values[:2]],
                         [('0.00us', '9.00us'), ('10.00us', '19.00us')])
        self.assertEqual(
            root['Average latency since last reset']['value in us'], 1234)

    def test_thresholds_error(self):
        self.setup_optane()
        self.server.features[_FID_THRESHOLDS] = SC_INTERNAL
        self.assertNotEqual(self.lat_stats().returncode, 0)

    def test_error(self):
        self.server.logs[_LID_LAT_READ] = SC_INTERNAL
        self.assertNotEqual(self.lat_stats().returncode, 0)


class TestSetBucketThresholds(MockTestCase):

    def setUp(self):
        super().setUp()
        self.server.logs[_LID_LAT_WRITE] = _optane_lat_stats()

    def set_thresholds(self, *args):
        return self.nvme('intel', 'set-bucket-thresholds', self.ctrl, *args)

    def sets(self):
        return [(c.fid, c.cdw11, c.data)
                for c in self.server.admin_cmds(OPC_SET_FEATURES)]

    def test_read(self):
        self.assertOk(self.set_thresholds('--bucket-thresholds=1,2,3'))
        self.assertEqual(self.sets(),
                         [(_FID_THRESHOLDS, 0,
                           struct.pack('<8i', 1, 2, 3, 0, 0, 0, 0, 0))])
        self.assertEqual(self.server.lids_read(), {_LID_LAT_WRITE})

    def test_write(self):
        self.assertOk(self.set_thresholds(
            '--write', '--bucket-thresholds=' +
            ','.join(map(str, _THRESHOLDS))))
        self.assertEqual(self.sets(),
                         [(_FID_THRESHOLDS, 1,
                           struct.pack('<8i', *_THRESHOLDS))])

    def test_too_many(self):
        """A list longer than the eight buckets is rejected, not written
        past the end of the array."""
        res = self.set_thresholds('--bucket-thresholds=' +
                                  ','.join(map(str, range(1, 33))))
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Bucket list is malformed', res.stderr)
        self.assertEqual(self.sets(), [])

    def test_malformed(self):
        res = self.set_thresholds('--bucket-thresholds=1,x')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Bucket list is malformed', res.stderr)
        self.assertEqual(self.sets(), [])

    def test_not_optane(self):
        self.server.logs[_LID_LAT_WRITE] = struct.pack('<HH', 4, 0)
        res = self.set_thresholds('--bucket-thresholds=1,2')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Unsupported command', res.stderr)
        self.assertEqual(self.sets(), [])

    def test_set_error(self):
        self.server.features[_FID_THRESHOLDS] = SC_INTERNAL
        res = self.set_thresholds('--bucket-thresholds=1,2')
        self.assertNotEqual(res.returncode, 0)


class TestLatStatsTracking(MockTestCase):

    def tracking(self, *args):
        return self.nvme('intel', 'lat-stats-tracking', self.ctrl, *args)

    def features(self):
        return [(c.opcode, c.fid, c.cdw11)
                for c in self.server.commands
                if c.opcode in (OPC_GET_FEATURES, OPC_SET_FEATURES)]

    def test_status(self):
        self.server.features[_FID_LAT_TRACKING] = Reply(result=1)
        out = self.assertOk(self.tracking()).stdout
        self.assertIn('Latency Statistics Tracking (FID 0xE2) is currently '
                      '(1).', out)
        self.assertEqual(self.features(),
                         [(OPC_GET_FEATURES, _FID_LAT_TRACKING, 0)])

    def test_enable_disable(self):
        for flag, value in (('--enable', 1), ('--disable', 0)):
            with self.subTest(flag=flag):
                self.server.commands.clear()
                self.assertOk(self.tracking(flag))
                self.assertEqual(self.features(),
                                 [(OPC_SET_FEATURES, _FID_LAT_TRACKING,
                                   value)])

    def test_enable_and_disable(self):
        res = self.tracking('--enable', '--disable')
        self.assertNotEqual(res.returncode, 0)
        self.assertIn('Cannot enable and disable simultaneously', res.stderr)
        self.assertEqual(self.features(), [])

    def test_error(self):
        self.server.features[_FID_LAT_TRACKING] = SC_INTERNAL
        self.assertNotEqual(self.tracking().returncode, 0)
        self.assertNotEqual(self.tracking('--enable').returncode, 0)


if __name__ == '__main__':
    sys.exit(main())