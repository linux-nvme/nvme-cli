#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Tests that the NetApp commands decode device data correctly.

These exercise the smdevices/ontapdevices printers end-to-end with
realistic vendor-specific Identify data and a proper ONTAP C2 nsinfo
log, so the label and TLV parsing is covered, not just reached.

Usage: python3 netapp_device_info_mock_test.py <nvme-binary> <mock-lib>
"""

import errno
import json
import struct
import uuid

from tests.cli.nvme_mock import (CNS_CTRL, CNS_NS, CNS_NS_DESC_LIST,
                                 HAVE_JSON, ID_CTRL_SIZE, NVME_IOCTL_ID,
                                 SC_INTERNAL, MockTestCase, Reply, id_ctrl,
                                 id_ns, main)


_DEVICE = '/dev/nvme0n1'
_NSID = 7
_ONTAP_LOG_ID = 0xc2
_ONTAP_C2_LOG_SIZE = 4096

# Offsets of the vendor-specific areas the NetApp plugin reads.
_CTRL_VS = 3072                 # nvme_id_ctrl.vs
_NS_VS = 384                    # nvme_id_ns.vs
_NGUID_OFF = 104                # nvme_id_ns.nguid
_SUBNQN_OFFSET = 768
_SUBNQN_SIZE = 256

# The nsinfo log layout the plugin parses.
_LSP_OFFSET = 16                # low nibble holds the log specific field
_LSP_NSINFO = 0x1
_TLV_START = 32
_TLV_VSERVER = 0x11
_TLV_VOLUME = 0x12
_TLV_NS_NAME = 0x13
_TLV_NS_PATH = 0x14

_UUID = bytes(range(16))
_UUID_STR = str(uuid.UUID(bytes=_UUID))         # 00010203-0405-...-0e0f
_NGUID = bytes(range(0x10, 0x20))
_NGUID_STR = _NGUID.hex()                       # lower case, no separators


def _ucs2(text):
    """The plugin squashes UCS-2 labels to ASCII by taking every second
    byte (src[i * 2 + 1]), so encode the ASCII into those odd bytes."""
    out = bytearray()
    for byte in text.encode('ascii'):
        out += bytes((0, byte))
    return bytes(out)


def sm_controller(array_name, primary):
    """An E-Series Identify Controller: the array label lives in vs[20],
    and bit 0 of vs[0] is the single-LUN-target-access (A vs B) flag."""
    data = id_ctrl(mn='NetApp E-Series', fr='TESTFW')
    data[_CTRL_VS] = 0x1 if primary else 0x0
    label = _ucs2(array_name)
    data[_CTRL_VS + 20:_CTRL_VS + 20 + len(label)] = label
    return data


def sm_namespace(volume_name):
    """An Identify Namespace with the volume label in vs and an NGUID."""
    data = id_ns(lbaf=[(0, 12, 0)], nsze=100, nuse=25)
    label = _ucs2(volume_name)
    data[_NS_VS:_NS_VS + len(label)] = label
    data[_NGUID_OFF:_NGUID_OFF + 16] = _NGUID
    return data


def ontap_controller(subnqn=b'nqn.2014-08.org.nvmexpress:mock.netapp-subsystem'):
    """An ONTAP Identify Controller with a subsystem NQN to parse."""
    data = id_ctrl(mn='NetApp ONTAP Controller', fr='TESTFW')
    data[_SUBNQN_OFFSET:_SUBNQN_OFFSET + _SUBNQN_SIZE] = \
        subnqn.ljust(_SUBNQN_SIZE, b' ')
    return data


def ns_desc_list():
    """An Identify Namespace descriptor list; the plugin copies the 16
    bytes right after the first descriptor header as the UUID."""
    buf = bytearray(ID_CTRL_SIZE)
    buf[0] = 0x03                               # NVME_NIDT_UUID
    buf[1] = 16                                 # NIDL
    buf[4:4 + 16] = _UUID
    return buf


def _tlv(tlv_type, value):
    """One nsinfo TLV: type, reserved, little-endian u16 length in units
    of four bytes, then the value. The value is NUL padded to a multiple
    of four; a NUL also terminates the decoded label."""
    data = bytearray(value.encode('ascii'))
    data += b'\x00' * (-len(data) % 4)
    return bytes((tlv_type, 0)) + struct.pack('<H', len(data) // 4) + bytes(data)


def nsinfo_log(records, lsp=_LSP_NSINFO):
    """A C2 nsinfo log built from (tlv_type, value) records."""
    buf = bytearray(_ONTAP_C2_LOG_SIZE)
    buf[_LSP_OFFSET] = lsp & 0x0f
    off = _TLV_START
    for tlv_type, value in records:
        rec = _tlv(tlv_type, value)
        buf[off:off + len(rec)] = rec
        off += len(rec)
    return buf


def ontap_nsinfo_log(vserver, volume, ns_name, ns_path=None,
                     lsp=_LSP_NSINFO):
    """A C2 nsinfo log with the vserver, volume and namespace name TLVs,
    and the namespace path TLV when @ns_path is given."""
    records = [(_TLV_VSERVER, vserver), (_TLV_VOLUME, volume),
               (_TLV_NS_NAME, ns_name)]
    if ns_path is not None:
        records.append((_TLV_NS_PATH, ns_path))
    return nsinfo_log(records, lsp=lsp)


class TestNetappDeviceInfo(MockTestCase):
    """The NetApp printers must decode the vendor data of a device."""

    def setUp(self):
        super().setUp()
        # The mock library intercepts open()/ioctl() of the device, and
        # stat() of MOCK_NVME_STAT_PATH, so nothing touches a real device
        # of this name. nvme-fuzz seeds records these runs as seeds of the
        # device fuzz target, which only maps the standard /dev/nvme0n1.
        self.env['MOCK_NVME_STAT_PATH'] = _DEVICE
        self.server.ioctls[NVME_IOCTL_ID] = Reply(status=_NSID)
        self.server.identify[CNS_NS] = id_ns(
            lbaf=[(0, 12, 0)], nsze=100, nuse=25)

    def run_netapp(self, command, *args):
        return self.nvme('netapp', command, _DEVICE, *args)

    # -- smdevices (E-Series) ------------------------------------------

    def test_smdevices_decodes_array_and_volume_labels(self):
        self.server.identify[CNS_CTRL] = sm_controller('arr_mock',
                                                       primary=True)
        self.server.identify[CNS_NS] = sm_namespace('vol_mock')

        result = self.assertOk(self.run_netapp('smdevices'))

        self.assertIn('Array Name arr_mock', result.stdout)
        self.assertIn('Volume Name vol_mock', result.stdout)
        self.assertIn('Controller A', result.stdout)
        self.assertIn(f'Volume ID {_NGUID_STR}', result.stdout)

        for args in (('-o', 'column'), ('-v',), ('-v', '-o', 'column')):
            with self.subTest(args=args):
                result = self.assertOk(self.run_netapp('smdevices', *args))
                self.assertIn('arr_mock', result.stdout)
                self.assertIn('vol_mock', result.stdout)
                self.assertIn(_NGUID_STR, result.stdout)
                # the firmware version is only in the verbose output
                if '-v' in args:
                    self.assertIn('TESTFW', result.stdout)

        if HAVE_JSON:
            result = self.assertOk(self.run_netapp('smdevices', '-o', 'json'))
            device = json.loads(result.stdout)['SMdevices'][0]
            self.assertEqual(device['Array_Name'], 'arr_mock')
            self.assertEqual(device['Volume_Name'], 'vol_mock')
            self.assertEqual(device['Volume_ID'], _NGUID_STR)
            self.assertEqual(device['Controller'], 'A')
            self.assertEqual(device['NSID'], _NSID)
            self.assertEqual(device['Version'], 'TESTFW')

    def test_smdevices_reports_secondary_access_state(self):
        self.server.identify[CNS_CTRL] = sm_controller('arr_mock',
                                                       primary=False)
        self.server.identify[CNS_NS] = sm_namespace('vol_mock')

        result = self.assertOk(self.run_netapp('smdevices'))

        self.assertIn('Controller B', result.stdout)

    # -- ontapdevices --------------------------------------------------

    def set_ontap(self, log):
        self.server.identify[CNS_CTRL] = ontap_controller()
        self.server.identify[CNS_NS_DESC_LIST] = ns_desc_list()
        self.server.logs[_ONTAP_LOG_ID] = log

    def test_ontapdevices_decodes_nsinfo_log(self):
        self.set_ontap(ontap_nsinfo_log('vs_mock', 'vol1', 'ns1',
                                        ns_path='/vol/custom/pathZ'))

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Vserver vs_mock', result.stdout)
        self.assertIn('Subsystem netapp-subsystem', result.stdout)
        self.assertIn('Namespace Path /vol/custom/pathZ', result.stdout)
        self.assertIn(f'UUID {_UUID_STR}', result.stdout)

        for args in (('-o', 'column'), ('-v',), ('-v', '-o', 'column')):
            with self.subTest(args=args):
                result = self.assertOk(
                    self.run_netapp('ontapdevices', *args))
                self.assertIn('vs_mock', result.stdout)
                self.assertIn('netapp-subsystem', result.stdout)
                self.assertIn('/vol/custom/pathZ', result.stdout)
                self.assertIn(_UUID_STR, result.stdout)
                # the firmware version is only in the verbose output
                if '-v' in args:
                    self.assertIn('TESTFW', result.stdout)

        if HAVE_JSON:
            result = self.assertOk(
                self.run_netapp('ontapdevices', '-o', 'json'))
            device = json.loads(result.stdout)['ONTAPdevices'][0]
            self.assertEqual(device['Vserver'], 'vs_mock')
            self.assertEqual(device['Subsystem'], 'netapp-subsystem')
            self.assertEqual(device['Namespace_Path'], '/vol/custom/pathZ')
            self.assertEqual(device['UUID'], _UUID_STR)
            self.assertEqual(device['NSID'], _NSID)
            self.assertEqual(device['Version'], 'TESTFW')

    def test_ontapdevices_builds_path_without_path_tlv(self):
        self.set_ontap(ontap_nsinfo_log('vs_mock', 'myvol', 'myns'))

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Namespace Path /vol/myvol/myns', result.stdout)

    def test_ontapdevices_handles_non_nsinfo_log(self):
        self.set_ontap(ontap_nsinfo_log('vs_mock', 'vol1', 'ns1', lsp=0x0))

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn(_DEVICE, result.stdout)

    def test_ontapdevices_reports_missing_vserver_tlv(self):
        # A first TLV of the wrong type: the vserver name is not found.
        self.set_ontap(ontap_nsinfo_log('vs_mock', 'vol1', 'ns1'))
        self.server.logs[_ONTAP_LOG_ID][_TLV_START] = _TLV_VOLUME

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Unable to fetch ONTAP vserver name', result.stderr)

    def test_ontapdevices_reports_truncated_log(self):
        log = bytearray(_ONTAP_C2_LOG_SIZE)
        log[_LSP_OFFSET] = _LSP_NSINFO
        # A vserver TLV whose length runs past the end of the log.
        log[_TLV_START] = _TLV_VSERVER
        struct.pack_into('<H', log, _TLV_START + 2, 0x4000)
        self.set_ontap(log)

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Truncated ONTAP nsinfo log data', result.stderr)

    def test_ontapdevices_reports_missing_volume_tlv(self):
        self.set_ontap(nsinfo_log([(_TLV_VSERVER, 'vs_mock'),
                                   (_TLV_NS_NAME, 'ns1')]))

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Unable to fetch ONTAP volume name', result.stderr)

    def test_ontapdevices_reports_missing_ns_name_tlv(self):
        self.set_ontap(nsinfo_log([(_TLV_VSERVER, 'vs_mock'),
                                   (_TLV_VOLUME, 'vol1'),
                                   (_TLV_NS_PATH, '/vol/x/y')]))

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Unable to fetch ONTAP namespace name', result.stderr)

    def test_ontapdevices_reports_missing_subsystem_name(self):
        # A subnqn with no '.' has no subsystem name to extract.
        self.server.identify[CNS_CTRL] = ontap_controller(subnqn=b'nodotshere')
        self.server.identify[CNS_NS_DESC_LIST] = ns_desc_list()
        self.server.logs[_ONTAP_LOG_ID] = ontap_nsinfo_log(
            'vs_mock', 'vol1', 'ns1')

        result = self.assertOk(self.run_netapp('ontapdevices'))

        self.assertIn('Unable to fetch ONTAP subsystem name', result.stderr)

    # -- get_info failures ---------------------------------------------

    def test_smdevices_reports_identify_ctrl_failure(self):
        self.server.identify[CNS_CTRL] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('smdevices')

        self.assertIn(f'Identify Controller failed to {_DEVICE}',
                      result.stderr)

    def test_smdevices_reports_get_nsid_failure(self):
        self.server.identify[CNS_CTRL] = sm_controller('arr_mock',
                                                       primary=True)
        self.server.ioctls[NVME_IOCTL_ID] = Reply(errno=errno.EIO)

        result = self.run_netapp('smdevices')

        self.assertIn(f'Unable to get nsid for {_DEVICE}', result.stderr)

    def test_smdevices_reports_identify_ns_failure(self):
        self.server.identify[CNS_CTRL] = sm_controller('arr_mock',
                                                       primary=True)
        self.server.identify[CNS_NS] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('smdevices')

        self.assertIn(f'Unable to identify namespace for {_DEVICE}',
                      result.stderr)

    def test_ontapdevices_reports_identify_ctrl_failure(self):
        self.server.identify[CNS_CTRL] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('ontapdevices')

        self.assertIn(f'Identify Controller failed to {_DEVICE}',
                      result.stderr)

    def test_ontapdevices_reports_get_nsid_failure(self):
        self.server.identify[CNS_CTRL] = ontap_controller()
        self.server.ioctls[NVME_IOCTL_ID] = Reply(errno=errno.EIO)

        result = self.run_netapp('ontapdevices')

        self.assertIn(f'Unable to get nsid for {_DEVICE}', result.stderr)

    def test_ontapdevices_reports_identify_ns_failure(self):
        self.server.identify[CNS_CTRL] = ontap_controller()
        self.server.identify[CNS_NS] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('ontapdevices')

        self.assertIn(f'Unable to identify namespace for {_DEVICE}',
                      result.stderr)

    def test_ontapdevices_reports_ns_descs_failure(self):
        self.server.identify[CNS_CTRL] = ontap_controller()
        self.server.identify[CNS_NS_DESC_LIST] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('ontapdevices')

        self.assertIn(
            f'Unable to identify namespace descriptor for {_DEVICE}',
            result.stderr)

    def test_ontapdevices_reports_log_failure(self):
        self.server.identify[CNS_CTRL] = ontap_controller()
        self.server.identify[CNS_NS_DESC_LIST] = ns_desc_list()
        self.server.logs[_ONTAP_LOG_ID] = Reply(status=SC_INTERNAL)

        result = self.run_netapp('ontapdevices')

        self.assertIn(f'Unable to get log page data for {_DEVICE}',
                      result.stderr)


if __name__ == '__main__':
    main()
