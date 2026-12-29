#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the HUAWEI list command.

huawei list looks for the namespaces in /dev. With MOCK_DEV_DIR, the
mock lists a directory of the test instead, and opening the
/dev/nvmeXnY names listed there goes to the mocked controller X, so
each test answers the Identify commands of every controller X with
data of its own.

The HUAWEI NS name is the start of the vendor-specific area of
Identify Namespace (offset 384), the array name the start of the one
of Identify Controller (offset 3072). The fixtures are literal bytes
and the expected text is literal too.

Usage: python3 huawei_list_mock_test.py <nvme-binary> <mock-lib>
"""
import os

from tests.cli.nvme_mock import (CNS_CTRL, CNS_NS, NVME_IOCTL_ID,
                                 OPC_IDENTIFY, SC_INVALID_FIELD,
                                 MockTestCase, Reply, id_ctrl, id_ns, main)


_HUAWEI_VID = 0x19e5
_CTRL_VS_OFFSET = 3072
_NS_VS_OFFSET = 384
_NS_NGUID_OFFSET = 104

_NSID = 1
_NGUID = bytes.fromhex('0123456789abcdeffedcba9876543210')
# 4096 byte blocks: 1 TB in all, 200 GB in use
_LBAF_4K = [(0, 12, 0)]
_NSZE = 244140625
_NUSE = 48828125
_USAGE = '200.00  GB /   1.00  TB'


def huawei_ctrl(mn='Huawei OceanStor', vid=0, array_name=b''):
    """An Identify Controller response with a HUAWEI array name."""
    data = id_ctrl(vid=vid, mn=mn)
    data[_CTRL_VS_OFFSET:_CTRL_VS_OFFSET + len(array_name)] = array_name
    return data


def huawei_ns(ns_name=b''):
    """An Identify Namespace response with a HUAWEI NS name."""
    data = id_ns(lbaf=_LBAF_4K, nsze=_NSZE, ncap=_NSZE, nuse=_NUSE)
    data[_NS_NGUID_OFFSET:_NS_NGUID_OFFSET + len(_NGUID)] = _NGUID
    data[_NS_VS_OFFSET:_NS_VS_OFFSET + len(ns_name)] = ns_name
    return data


def row(node, ns_name, array_name, ns_name_len=16):
    """A line of the table, with the column widths of the plugin."""
    return (node.ljust(16) + ' ' + ns_name.ljust(ns_name_len) + ' ' +
            _NGUID.hex().ljust(33) + ' ' + str(_NSID).ljust(9) + ' ' +
            _USAGE.ljust(26) + ' ' + array_name).rstrip()


class TestHuaweiList(MockTestCase):
    """Run huawei list against mocked namespaces in a test /dev."""

    def setUp(self):
        super().setUp()
        self.dev_dir = os.path.join(self.tmp, 'dev')
        os.mkdir(self.dev_dir)
        self.env['MOCK_DEV_DIR'] = self.dev_dir
        # instance -> Identify Controller / Namespace answer
        self.ctrls = {}
        self.nss = {}
        self.server.identify[CNS_CTRL] = lambda c: self.ctrls[c.instance]
        self.server.identify[CNS_NS] = lambda c: self.nss[c.instance]
        self.server.ioctls[NVME_IOCTL_ID] = Reply(status=_NSID)

    def add_device(self, instance, ctrl, ns=None):
        """Add the namespace nvme<instance>n1 to the test /dev."""
        name = f'nvme{instance}n1'
        with open(os.path.join(self.dev_dir, name), 'w'):
            pass
        self.ctrls[instance] = ctrl
        self.nss[instance] = huawei_ns() if ns is None else ns

    def run_list(self, *args):
        return self.nvme('huawei', 'list', *args)

    def table(self, result):
        return [line.rstrip() for line in self.assertOk(result)
                .stdout.splitlines()]

    def assert_identified(self, instances, cns):
        requests = self.server.identifies(cns)
        self.assertEqual([r.instance for r in requests], instances)
        for request in requests:
            self.assertTrue(request.admin)

    def test_non_huawei_device_is_not_listed(self):
        """A device of another vendor is skipped without output."""
        self.add_device(0, id_ctrl(vid=0x1b36, mn='QEMU NVMe Ctrl'))

        result = self.assertOk(self.run_list())

        self.assertEqual(result.stdout, '')
        self.assert_identified([0], CNS_CTRL)
        self.assert_identified([], CNS_NS)
        self.assertEqual(self.server.raw_ioctls, [])

    def test_empty_dev_dir(self):
        """Without namespaces, there is nothing to list."""
        result = self.assertOk(self.run_list())

        self.assertEqual(result.stdout, '')
        self.assertEqual(self.server.commands, [])

    def test_only_namespaces_are_opened(self):
        """Controllers and other device nodes in /dev are skipped."""
        for name in ('nvme5', 'nvme-fabrics', 'sda', '.nvme6n1'):
            with open(os.path.join(self.dev_dir, name), 'w'):
                pass

        result = self.assertOk(self.run_list())

        self.assertEqual(result.stdout, '')
        self.assertEqual(self.server.commands, [])

    def test_huawei_by_model_number(self):
        """A model number with "Huawei" in it makes a HUAWEI device."""
        self.add_device(0, huawei_ctrl(mn='Huawei OceanStor', vid=0x1b36,
                                       array_name=b'OceanStor-A'),
                        huawei_ns(b'LUN-0001'))

        lines = self.table(self.run_list())

        self.assertEqual(lines[2], row('/dev/nvme0n1', 'LUN-0001',
                                       'OceanStor-A'))
        self.assert_identified([0], CNS_CTRL)
        self.assert_identified([0], CNS_NS)
        self.assertEqual(self.server.identifies(CNS_NS)[0].nsid, _NSID)

    def test_huawei_by_vendor_id(self):
        """The HUAWEI PCI vendor ID makes a HUAWEI device too."""
        self.add_device(0, huawei_ctrl(mn='OceanStor Dorado',
                                       vid=_HUAWEI_VID,
                                       array_name=b'OceanStor-A'),
                        huawei_ns(b'LUN-0001'))

        lines = self.table(self.run_list())

        self.assertEqual(lines[2], row('/dev/nvme0n1', 'LUN-0001',
                                       'OceanStor-A'))

    def test_table(self):
        """The table lists the HUAWEI namespaces only, with dashes for
        an empty NS name or array name."""
        self.add_device(0, huawei_ctrl(array_name=b'OceanStor-A'),
                        huawei_ns(b'LUN-0001'))
        self.add_device(1, id_ctrl(vid=0x1b36, mn='QEMU NVMe Ctrl'))
        self.add_device(2, huawei_ctrl(), huawei_ns())

        lines = self.table(self.run_list())

        self.assertEqual(lines, [
            ('Node'.ljust(16) + ' ' + 'NS Name'.ljust(16) + ' ' +
             'Nguid'.ljust(33) + ' ' + 'NS ID'.ljust(9) + ' ' +
             'Usage'.ljust(26) + ' ' + 'Array Name'),
            ' '.join('-' * n for n in (16, 16, 33, 9, 26, 16)),
            row('/dev/nvme0n1', 'LUN-0001', 'OceanStor-A'),
            row('/dev/nvme2n1', '----', '----'),
        ])
        self.assert_identified([0, 1, 2], CNS_CTRL)
        self.assert_identified([0, 2], CNS_NS)

    def test_json(self):
        """-o json lists the same devices as the table."""
        self.add_device(0, huawei_ctrl(array_name=b'OceanStor-A'),
                        huawei_ns(b'LUN-0001'))
        self.add_device(1, id_ctrl(vid=0x1b36, mn='QEMU NVMe Ctrl'))
        self.add_device(2, huawei_ctrl(), huawei_ns())

        result = self.assertOk(self.run_list('-o', 'json'))

        output = self.parse_json_output(result.stdout,
                                        'huawei list -o json')
        self.assertEqual(output, {'Devices': [
            {'DevicePath': '/dev/nvme0n1', 'Index': 0,
             'NS Name': 'LUN-0001', 'Array Name': 'OceanStor-A'},
            {'DevicePath': '/dev/nvme2n1', 'Index': 2,
             'NS Name': '----', 'Array Name': '----'},
        ]})

    def test_columns_fit_the_longest_names(self):
        """The NS Name and Array Name columns fit the longest name of
        any device, not just the one of the first."""
        ns_name = 'Namespace-With-A-Long-Name-0001'
        array_name = 'OceanStor-Array-With-A-Much-Longer-Name-0002'
        self.add_device(0, huawei_ctrl(array_name=b'OceanStor-A'),
                        huawei_ns(b'LUN-0001'))
        self.add_device(1, huawei_ctrl(array_name=array_name.encode()),
                        huawei_ns(ns_name.encode()))

        lines = self.table(self.run_list())

        self.assertEqual(lines[0].index('Nguid'), 16 + 1 + len(ns_name) + 1)
        self.assertEqual(lines[2], row('/dev/nvme0n1', 'LUN-0001',
                                       'OceanStor-A', len(ns_name)))
        self.assertEqual(lines[3], row('/dev/nvme1n1', ns_name, array_name,
                                       len(ns_name)))

    def test_identify_ctrl_error(self):
        """A failing Identify Controller fails the command."""
        self.add_device(0, SC_INVALID_FIELD)

        result = self.run_list()

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assertEqual(self.server.opcodes(), [OPC_IDENTIFY])

    def test_identify_ns_error(self):
        """A failing Identify Namespace fails the command."""
        self.add_device(0, huawei_ctrl(), SC_INVALID_FIELD)

        result = self.run_list()

        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, '')
        self.assert_identified([0], CNS_NS)

    def test_missing_dev_dir(self):
        """A /dev which can't be scanned fails the command cleanly."""
        self.env['MOCK_DEV_DIR'] = os.path.join(self.tmp, 'no-such-dir')

        result = self.run_list()

        self.assertGreater(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('/dev: No such file or directory', result.stderr)
        self.assertEqual(self.server.commands, [])


if __name__ == '__main__':
    main()