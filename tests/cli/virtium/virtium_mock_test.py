#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Hardware-free tests for the virtium plugin.

save-smart-to-vtview-log writes a header with the Identify Controller
data and the Firmware Slot Information log, then one line per SMART
log read; show-identify prints the decoded Identify Controller data.

Usage: python3 virtium_mock_test.py <nvme-binary> <mock-lib>
"""

import glob
import json
import os
import struct

from tests.cli.nvme_mock import (CNS_CTRL, CNS_NS, LID_SMART, NSID_ALL,
                                 NVME_IOCTL_ID, SC_INTERNAL, MockTestCase,
                                 Reply, id_ctrl, id_ns, main)

_LID_FW_SLOT = 0x03
_FW_SLOT_SIZE = 512
_SMART_SIZE = 512

# 1/3600 of an hour is one second: one SMART log entry is written
# before the run time is over.
_ONE_ENTRY = '--run-time=0.0003'


def _smart_log(temperature=310):
    """A SMART log page with a distinct value in each field the plugin
    writes to the log file."""
    buf = bytearray(_SMART_SIZE)
    struct.pack_into('<BHBBB', buf, 0, 0x04, temperature, 95, 10, 3)
    # 128 bit counters, data_units_read above 64 bits
    for offset, value in ((32, (1 << 64) + 5), (48, 6), (64, 7), (80, 8),
                          (96, 9), (112, 10), (128, 11), (144, 12),
                          (160, 13), (176, 14)):
        buf[offset:offset + 16] = value.to_bytes(16, 'little')
    struct.pack_into('<II', buf, 192, 15, 16)
    # sensor 1 is not implemented, sensor 2 is below 0 Celsius
    struct.pack_into('<8H', buf, 200, 300, 0, 250, 301, 302, 303, 304, 305)
    struct.pack_into('<4I', buf, 216, 17, 18, 19, 20)
    return bytes(buf)


def _fw_slot_log():
    buf = bytearray(_FW_SLOT_SIZE)
    buf[0] = 1
    buf[8:16] = b'FW1.0   '
    return bytes(buf)


def _trimmed(ctrl):
    """@ctrl as the plugin stores it, with the trailing spaces of the
    serial and model numbers cleared."""
    buf = bytearray(ctrl)
    for offset, size in ((4, 20), (24, 40)):
        field = bytes(buf[offset:offset + size]).rstrip(b' ')
        buf[offset:offset + size] = field.ljust(size, b'\0')
    return bytes(buf)


class VirtiumTestCase(MockTestCase):

    def setUp(self):
        super().setUp()
        self.ctrl_data = id_ctrl(vid=0x1234, ssvid=0x5678, sn='VT123',
                                 mn='Virtium MOCK', fr='1.0')
        self.server.identify[CNS_CTRL] = self.ctrl_data
        # 2^21 blocks of 512 bytes
        self.server.identify[CNS_NS] = id_ns(nsze=0x200000,
                                             lbaf=[(0, 9, 0)])
        self.server.logs[LID_SMART] = _smart_log()
        self.server.logs[_LID_FW_SLOT] = _fw_slot_log()
        self.server.ioctls[NVME_IOCTL_ID] = Reply(status=1)


class TestVirtiumSaveSmartLog(VirtiumTestCase):

    def setUp(self):
        super().setUp()
        self.log_file = os.path.join(self.tmp, 'vtview.txt')

    def save(self, *args):
        return self.nvme('virtium', 'save-smart-to-vtview-log', self.ns,
                         f'--output-file={self.log_file}', *args)

    def read_lines(self):
        with open(self.log_file) as f:
            return f.read().splitlines()

    def entry(self, line):
        """The fields of a log entry line before its first name/value
        pair, and its name/value pairs."""
        fields = line.split(';')
        self.assertEqual(fields[-1], '')
        pairs = fields[6:-1]
        return fields[:6], dict(zip(pairs[::2], pairs[1::2]))

    def test_header(self):
        self.assertOk(self.save('--run-time=0', '--test-name=burn-in'))

        lines = self.read_lines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('header;'))
        header = json.loads(lines[0][len('header;'):])
        self.assertEqual(header['session']['testName'], 'burn-in')
        self.assertEqual(header['devices'], [{
            'model': 'Virtium MOCK',
            'port': self.ns,
            'SN': 'VT123',
            'type': 'NVMe',
            'identify': _trimmed(self.ctrl_data).hex().upper(),
            'firmwareSlot': _fw_slot_log().hex().upper(),
        }])

        fw = self.server.log_reads(_LID_FW_SLOT)
        self.assertEqual(len(fw), 1)
        self.assertEqual(fw[0].nsid, NSID_ALL)
        self.assertEqual(fw[0].data_len, _FW_SLOT_SIZE)
        self.assertEqual(self.server.log_reads(LID_SMART), [])

    def test_entry(self):
        self.assertOk(self.save(_ONE_ENTRY))

        lines = self.read_lines()
        self.assertEqual(len(lines), 2)
        head, values = self.entry(lines[1])
        self.assertEqual(head[0], 'log')
        self.assertEqual(head[1], 'VT123')
        self.assertTrue(head[2].isdigit())
        self.assertEqual(head[3:], [self.ns, 'Virtium MOCK', '1.0     '])
        expected = {
            'Capacity': '1.073742',
            'Critical_Warning': '4',
            'Temperature': '37',
            'Available_Spare': '95',
            'Available_Spare_Threshold': '10',
            'Percentage_Used': '3',
            'Data_Units_Read': '18446744073709551621',
            'Data_Units_Written': '6',
            'Host_Read_Commands': '7',
            'Host_Write_Commands': '8',
            'Controller_Busy_Time': '9',
            'Power_Cycles': '10',
            'Power_On_Hours': '11',
            'Unsafe_Shutdowns': '12',
            'Media_Errors': '13',
            'Num_Err_Log_Entries': '14',
            'Warning_Temperature_Time': '15',
            'Critical_Composite_Temperature_Time': '16',
            'Temperature_Sensor_0': '27',
            'Temperature_Sensor_1': 'NC',
            'Temperature_Sensor_2': '-23',
            'Temperature_Sensor_7': '32',
            'Thermal_Management_T1_Trans_Count': '17',
            'Thermal_Management_T2_Trans_Count': '18',
            'Thermal_Management_T1_Total_Time': '19',
            'Thermal_Management_T2_Total_Time': '20',
            'NandWrites': '0',
        }
        for name, value in expected.items():
            with self.subTest(name):
                self.assertEqual(values.get(name), value)

        ns = self.server.identifies(CNS_NS)
        self.assertEqual([c.nsid for c in ns], [1])
        smart = self.server.log_reads(LID_SMART)
        self.assertEqual([c.nsid for c in smart], [NSID_ALL])

    def test_temperature_below_zero(self):
        # -40 Celsius, the burn-in example of the command's help
        self.server.logs[LID_SMART] = _smart_log(temperature=233)

        self.assertOk(self.save(_ONE_ENTRY))

        _, values = self.entry(self.read_lines()[1])
        self.assertEqual(values['Temperature'], '-40')

    def test_smart_log_error(self):
        self.server.logs[LID_SMART] = SC_INTERNAL

        result = self.save(_ONE_ENTRY)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cannot read device SMART log', result.stderr)
        self.assertIn('Cannot update driver log', result.stderr)
        lines = self.read_lines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith('header;'))

    def test_identify_error(self):
        self.server.identify[CNS_CTRL] = SC_INTERNAL

        result = self.save('--run-time=0')

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cannot read identify device', result.stderr)
        self.assertFalse(os.path.exists(self.log_file))

    def test_test_name_too_long(self):
        result = self.save('--run-time=0', '--test-name=' + 'x' * 256)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('test name too long', result.stderr)
        self.assertEqual(self.server.identifies(), [])
        self.assertFalse(os.path.exists(self.log_file))

    def test_default_file(self):
        self.chdir_out_dir()

        self.assertOk(self.nvme('virtium', 'save-smart-to-vtview-log',
                                self.ns, '--run-time=0'))

        files = glob.glob('vtView-Smart-log-*.txt')
        self.assertEqual(len(files), 1)
        with open(files[0]) as f:
            header = json.loads(f.readline()[len('header;'):])
        self.assertEqual(header['session']['testName'],
                         'Put the name of your test here')


class TestVirtiumShowIdentify(VirtiumTestCase):

    def test_show_identify(self):
        ctrl = bytearray(self.ctrl_data)
        # 5 RPMB units, a total size of 16 and an access size of 2
        struct.pack_into('<I', ctrl, 312, 5 | 16 << 16 | 2 << 24)
        ctrl[3072:3076] = b'VTUM'
        self.server.identify[CNS_CTRL] = bytes(ctrl)

        result = self.assertOk(self.nvme('virtium', 'show-identify',
                                         self.ctrl))

        for line in ('"PCI Vendor ID":"1234h",',
                     '"PCI Subsystem Vendor ID":"5678h",',
                     '"Serial Number":"VT123",',
                     '"Model Number":"Virtium MOCK",',
                     '"Firmware Revision":"1.0     ",',
                     '"Value":"02100005h",',
                     '"Number of RPMB Units":"5",',
                     '"Authentication Method":"0: HMAC SHA-256",',
                     '"Total Size":"16",',
                     '"Access Size":"2",'):
            with self.subTest(line):
                self.assertIn(line, result.stdout)
        self.assertIn('[00000000] 56 54 55 4D 00 00 00 00', result.stdout)
        self.assertIn('VTUM' + '.' * 28, result.stdout)
        self.assertIn('[000003E0] ', result.stdout)
        self.assertEqual([c.cns for c in self.server.identifies()],
                         [CNS_CTRL])

    def test_error(self):
        self.server.identify[CNS_CTRL] = SC_INTERNAL

        result = self.nvme('virtium', 'show-identify', self.ctrl)

        self.assertNotEqual(result.returncode, 0)
        self.assertIn('Cannot read identify device', result.stderr)


if __name__ == '__main__':
    main()
