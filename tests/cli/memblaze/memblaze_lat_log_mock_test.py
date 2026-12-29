#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the Memblaze lat-log command.

"nvme memblaze lat-log" sets the Memblaze high latency log feature (FID
E1h). --param takes "p1,p2": p1 is 0 to disable and 1 to enable, p2 is
the latency threshold, 1 to 5000 ms. CDW11 is p1 << 15 | p2. Without
--param the command disables the log ("0,0").

Usage: python3 memblaze_lat_log_mock_test.py <nvme-binary> <mock-lib>
"""

from tests.cli.nvme_mock import OPC_SET_FEATURES, MockTestCase, main

_FID_HIGH_LATENCY = 0xE1


class TestMemblazeLatLog(MockTestCase):
    """Run memblaze lat-log against a simulated controller."""

    def run_lat_log(self, *args):
        return self.nvme('memblaze', 'lat-log', self.ctrl, *args)

    def sent_cdw11(self):
        return [c.cdw11 for c in self.server.admin_cmds(OPC_SET_FEATURES)
                if c.fid == _FID_HIGH_LATENCY]

    def test_default_disables_the_log(self):
        """Without --param, the default "0,0" is sent."""
        result = self.assertOk(self.run_lat_log())
        self.assertEqual(self.sent_cdw11(), [0])
        self.assertIn('Memblaze high latency log', result.stdout)

    def test_enable_with_threshold(self):
        self.assertOk(self.run_lat_log('--param', '1,100'))
        self.assertEqual(self.sent_cdw11(), [1 << 15 | 100])

    def test_threshold_out_of_range_is_refused(self):
        result = self.run_lat_log('--param', '1,5001')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid high io latency threshold 5001',
                      result.stderr)
        self.assertEqual(self.server.admin_cmds(OPC_SET_FEATURES), [])

    def test_switch_other_than_0_or_1_is_refused(self):
        """p1 is a single bit, 2 would set bit 16."""
        result = self.run_lat_log('--param', '2,100')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid on/off value 2', result.stderr)
        self.assertEqual(self.server.admin_cmds(OPC_SET_FEATURES), [])

    def test_threshold_checked_when_disabling(self):
        """A threshold above 32767 would set bit 15, the enable bit."""
        result = self.run_lat_log('--param', '0,40000')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('invalid high io latency threshold 40000',
                      result.stderr)
        self.assertEqual(self.server.admin_cmds(OPC_SET_FEATURES), [])

    def test_disable_with_threshold(self):
        self.assertOk(self.run_lat_log('--param', '0,100'))
        self.assertEqual(self.sent_cdw11(), [100])


if __name__ == '__main__':
    main()
