#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 SUSE LLC
#
# Authors: Daniel Wagner <dwagner@suse.de>
"""The hand-over from the pre-OS environment to nvme-discoverd.

Each test boots a host (handover.Host): the pre-OS environment connects
the boot paths with the real nvme, as dracut does, and after switch-root
nvme-discoverd takes over in a sandbox. The expectations follow the model
of libnvme/design/PRE-OS.md: the pre-OS environment connects with the
owner pre-os and records what it wanted in pre-os.conf. nvme-discoverd
keeps these connections connected, with their parameters and their
owner, over a loss, a restart, a reload and an exclusion, and never
disconnects them, also not at the shutdown. It never owns them.

Where today's behaviour differs from the model, the test is an expected
failure and says why. It starts to pass when the gap is closed.

Usage: NVME_DISCOVERD=<nvme-discoverd> python3 test_handover.py <nvme>
       <libmock_nvme.so>
"""
import time
import unittest

from handover import DISC_NQN, SC_HOST_PATH_ERROR, Host
from tests.cli.nvme_mock import main

# NBFT-static-ipv4: one TCP boot subsystem, and the firmware's host.
NBFT_TABLE = 'NBFT-static-ipv4'
NBFT_NQN = 'nqn.2022-12.org.nvmexpress.boot.poc:bremer.vagrant-nvmet.subsys02'
NBFT_TRADDR = '192.168.49.10'
NBFT_HOST_TRADDR = '192.168.49.50'
NBFT_HOST_ID = 'e359b7a1-5d03-7747-b3cc-1754b8b819b9'
NBFT_HOST_NQN = ('nqn.2014-08.org.nvmexpress:uuid:'
                 'a1b759e3-035d-4777-b3cc-1754b8b819b9')

IO_NQN = 'nqn.2026-11.org.example:data'
IO_TRADDR = '192.0.2.20'

FC_DC = 'nn-0x200000109b000001:pn-0x100000109b000001'
FC_IO = 'nn-0x200000109b000002:pn-0x100000109b000002'
FC_HOST = 'nn-0x20000090fa000001:pn-0x10000090fa000001'


class HandoverTest(unittest.TestCase):

    def setUp(self):
        self.host = Host()
        self.addCleanup(self.host.close)

    # -- the pre-OS environment ---------------------------------------- #

    def boot_nbft(self, firmware_identity=True):
        """Boot from the NBFT, as dracut runs "nvme connect-all --nbft".
        With @firmware_identity, the host's /etc/nvme/hostnqn is the one
        the firmware has; otherwise the host has its own."""
        host = self.host
        host.fabric.add_target('tcp', NBFT_TRADDR, '4420', NBFT_NQN)
        host.nbft(NBFT_TABLE)
        if firmware_identity:
            (host.base / 'hostnqn').write_text(f'{NBFT_HOST_NQN}\n',
                                               encoding='utf-8')
            (host.base / 'hostid').write_text(f'{NBFT_HOST_ID}\n',
                                              encoding='utf-8')
        res = host.nvme('connect-all', '--nbft',
                        f'--nbft-path={host.sysfs}/sys/firmware/acpi/tables')
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(host.find(NBFT_NQN)), 1)
        host.discoverd_config('[Global]\npre-os = true\n')
        return host.find(NBFT_NQN)[0]

    def fc_fabric(self):
        """An FC DC whose Discovery Log Page lists one I/O subsystem."""
        self.host.fabric.add_target(
            'fc', FC_DC, '', DISC_NQN, host_traddr=FC_HOST,
            dlp=[{'transport': 'fc', 'traddr': FC_IO, 'trsvcid': '',
                  'subsysnqn': IO_NQN}])
        self.host.fabric.add_target('fc', FC_IO, '', IO_NQN,
                                    host_traddr=FC_HOST)

    def boot_fc(self, owner=True):
        """FC boot connections, as dracut's FC kickstart runs connect-all
        for the DC, with the owner pre-os. Without @owner, as an initrd
        of an older dracut does, they have no owner."""
        self.fc_fabric()
        res = self.host.nvme('connect-all', '--transport=fc',
                             f'--traddr={FC_DC}',
                             f'--host-traddr={FC_HOST}',
                             *(['--owner=pre-os'] if owner else []))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(len(self.host.find(IO_NQN)), 1)
        return self.host.find(IO_NQN)[0]

    def configure_io(self, extra=''):
        self.host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        self.host.fabrics_conf(
            f'[Subsystem]\nnqn = {IO_NQN}\n{extra}'
            f'controller = transport=tcp;traddr={IO_TRADDR};trsvcid=4420\n')

    def connect_io(self, *args):
        res = self.host.nvme('connect', '-t', 'tcp', '-a', IO_TRADDR,
                             '-s', '4420', '-n', IO_NQN, *args)
        self.assertEqual(res.returncode, 0, res.stderr)
        return self.host.find(IO_NQN)[0]

    def tracked(self, devname):
        return [c for c in self.host.daemon.dump()
                if c['devname'] == devname]

    # -- A: the hand-over ---------------------------------------------- #

    def test_a1_nbft_adopted(self):
        """The NBFT boot path has the owner pre-os and ctrl_loss_tmo=-1.
        nvme-discoverd keeps it, with that owner, and does not connect it
        again."""
        dev = self.boot_nbft()
        self.assertEqual(self.host.owner(dev), 'pre-os')
        self.assertEqual(self.host.ctrl(dev)['ctrl_loss_tmo'], '-1')
        self.host.start()
        self.assertEqual(self.host.find(NBFT_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'pre-os')
        ctrls = self.tracked(dev)
        self.assertEqual(len(ctrls), 1)
        self.assertTrue(ctrls[0]['pre_os'])
        self.assertEqual(self.host.disconnected, [])

    def test_a1_nbft_firmware_host_identity(self):
        """The boot path connects as the firmware's host, as nvme-cli 2
        did, also when the system has a host NQN of its own. After
        switch-root, nvme-discoverd connects as the NBFT's host too, and
        the kernel makes no second controller to the boot subsystem."""
        dev = self.boot_nbft(firmware_identity=False)
        self.assertEqual(self.host.ctrl(dev)['hostnqn'], NBFT_HOST_NQN)
        self.host.start()
        self.assertEqual(self.host.find(NBFT_NQN), [dev])

    def test_a2_pre_os_disabled(self):
        """With pre-os = false, and with its old name nbft = false, the
        pre-OS paths are not touched."""
        for conf in ('pre-os = false', 'nbft = false'):
            with self.subTest(conf=conf):
                self.host.close()
                self.host = Host()
                self.addCleanup(self.host.close)
                dev = self.boot_nbft()
                self.host.discoverd_config(f'[Global]\n{conf}\n')
                self.host.start()
                self.assertEqual(self.host.find(NBFT_NQN), [dev])
                self.assertEqual(self.host.daemon.dump(), [])
                self.assertEqual(self.host.unit_starts(), [])
                self.assertEqual(self.host.owner(dev), 'pre-os')

    def test_a3_fc_boot_path_kept(self):
        """The FC boot path keeps the owner pre-os. nvme-discoverd learns
        it from the DC in pre-os.conf and does not connect it again."""
        dev = self.boot_fc()
        self.assertEqual(self.host.owner(dev), 'pre-os')
        (conf,) = self.host.pre_os_conf()
        self.assertIn(FC_DC, conf)
        self.host.start()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'pre-os')
        ctrls = self.tracked(dev)
        self.assertEqual(len(ctrls), 1)
        self.assertTrue(ctrls[0]['pre_os'])
        self.assertNotIn(dev, self.host.disconnected)

    def test_a3_fc_boot_path_older_initrd(self):
        """An initrd of an older dracut connects the FC boot path without
        an owner. nvme-discoverd wants it and adopts it with owner
        discoverd, not connecting it again."""
        dev = self.boot_fc(owner=False)
        self.assertIsNone(self.host.owner(dev))
        self.host.start()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'discoverd')
        self.assertEqual(len(self.tracked(dev)), 1)
        self.assertNotIn(dev, self.host.disconnected)

    def test_a4_unwanted_connection_left_alone(self):
        """A connection nvme-discoverd does not want is not touched."""
        self.host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        dev = self.connect_io()
        self.host.start()
        self.host.shutdown()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertIsNone(self.host.owner(dev))
        self.assertEqual(self.host.unit_starts(), [])

    def test_a5_preos_parameters_kept(self):
        """A connection the pre-OS environment made keeps its parameters
        when it is lost, not those of the real root's configuration, and
        its owner."""
        self.configure_io('ctrl-loss-tmo = 60\n')
        dev = self.connect_io('--owner=pre-os', '--ctrl-loss-tmo=-1')
        self.host.start()
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.ctrl(dev)['ctrl_loss_tmo'], '-1')
        self.assertEqual(self.host.owner(dev), 'pre-os')

    def test_a5_preos_default_ctrl_loss_tmo(self):
        """Without a ctrl_loss_tmo, a pre-OS connection gets -1, in the
        initrd and when nvme-discoverd connects it again."""
        self.host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        dev = self.connect_io('--owner=pre-os')
        self.assertEqual(self.host.ctrl(dev)['ctrl_loss_tmo'], '-1')
        self.host.start()
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.ctrl(dev)['ctrl_loss_tmo'], '-1')
        self.assertEqual(self.host.owner(dev), 'pre-os')

    def test_a6_nbft_without_registry(self):
        """An initrd with nvme-cli 2 records no owner. The NBFT boot path
        is still kept as pre-os, not connected again."""
        host = self.host
        host.fabric.add_target('tcp', NBFT_TRADDR, '4420', NBFT_NQN)
        host.nbft(NBFT_TABLE)
        dev = host.plant('tcp', NBFT_TRADDR, '4420', NBFT_NQN,
                         host_traddr=NBFT_HOST_TRADDR,
                         hostnqn=NBFT_HOST_NQN, hostid=NBFT_HOST_ID)
        host.discoverd_config('[Global]\npre-os = true\n')
        host.start()
        self.assertEqual(host.find(NBFT_NQN), [dev])
        self.assertEqual(host.owner(dev), 'pre-os')

    def test_a7_nbft_path_lost_before_switch_root(self):
        """A boot path the initrd connected and lost before switch-root is
        connected again, with owner pre-os. The initrd's registry entry
        has the old name of the owner."""
        host = self.host
        host.fabric.add_target('tcp', NBFT_TRADDR, '4420', NBFT_NQN)
        host.nbft(NBFT_TABLE)
        reg = host.base / 'registry/nvme0'
        reg.mkdir(parents=True)
        (reg / 'owner').write_text('nbft\n', encoding='utf-8')
        host.discoverd_config('[Global]\npre-os = true\n')
        host.start()
        (dev,) = host.find(NBFT_NQN)
        self.assertEqual(host.owner(dev), 'pre-os')
        self.assertEqual(host.ctrl(dev)['hostnqn'], NBFT_HOST_NQN)

    def test_a8_path_failed_at_boot(self):
        """A path the pre-OS environment could not connect is in
        pre-os.conf. nvme-discoverd connects it once the target is back,
        with the owner pre-os and the pre-OS environment's parameters."""
        target = self.host.fabric.add_target('tcp', IO_TRADDR, '4420',
                                             IO_NQN)
        target.reachable = False
        res = self.host.nvme('connect', '-t', 'tcp', '-a', IO_TRADDR,
                             '-s', '4420', '-n', IO_NQN, '--owner=pre-os',
                             '--ctrl-loss-tmo=-1')
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(self.host.find(IO_NQN), [])
        self.assertEqual(len(self.host.pre_os_conf()), 1)
        target.reachable = True
        self.host.start()
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'pre-os')
        self.assertEqual(self.host.ctrl(dev)['ctrl_loss_tmo'], '-1')

    def test_a9_other_owner_skipped(self):
        """A controller another orchestrator owns is not touched."""
        self.configure_io()
        dev = self.connect_io('--owner=stas')
        self.host.start()
        self.host.shutdown()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'stas')
        self.assertEqual(self.host.unit_starts(), [])

    def test_a10_stale_registry_entry(self):
        """The kernel reuses device names. A registry entry the pre-OS
        environment left for nvme0 now names another controller: it is
        no pre-OS path, and the NBFT boot path is connected on its own."""
        host = self.host
        host.fabric.add_target('tcp', NBFT_TRADDR, '4420', NBFT_NQN)
        host.nbft(NBFT_TABLE)
        host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        other = host.plant('tcp', IO_TRADDR, '4420', IO_NQN)
        reg = host.base / 'registry' / other
        reg.mkdir(parents=True)
        (reg / 'owner').write_text('nbft\n', encoding='utf-8')
        host.discoverd_config('[Global]\npre-os = true\n')
        host.start()
        (dev,) = host.find(NBFT_NQN)
        self.assertNotEqual(dev, other)
        self.assertEqual(host.owner(dev), 'pre-os')
        self.assertEqual(self.tracked(other), [])
        self.assertEqual(host.find(IO_NQN), [other])
        host.shutdown()
        self.assertEqual(host.disconnected, [])

    def test_a11_nbft_target_unreachable_at_boot(self):
        """An NBFT path the firmware lists but the pre-OS environment
        could not connect, e.g. an unavailable namespace, is connected
        by nvme-discoverd once the target is back, as pre-os."""
        host = self.host
        target = host.fabric.add_target('tcp', NBFT_TRADDR, '4420',
                                        NBFT_NQN)
        target.reachable = False
        host.nbft(NBFT_TABLE)
        host.nvme('connect-all', '--nbft',
                  f'--nbft-path={host.sysfs}/sys/firmware/acpi/tables')
        self.assertEqual(host.find(NBFT_NQN), [])
        target.reachable = True
        host.discoverd_config('[Global]\npre-os = true\n')
        host.start()
        (dev,) = host.find(NBFT_NQN)
        self.assertEqual(host.owner(dev), 'pre-os')
        self.assertEqual(host.ctrl(dev)['hostnqn'], NBFT_HOST_NQN)
        self.assertEqual(host.ctrl(dev)['ctrl_loss_tmo'], '-1')

    # -- B: the OS environment keeps the boot paths -------------------- #

    def test_b1_restart(self):
        """A restart of nvme-discoverd neither disconnects a boot path nor
        connects it again."""
        dev = self.boot_nbft()
        self.host.start()
        starts = len(self.host.unit_starts())
        self.host.restart()
        self.assertEqual(self.host.find(NBFT_NQN), [dev])
        self.assertEqual(len(self.host.unit_starts()), starts)
        self.assertEqual(self.host.disconnected, [])
        self.assertEqual(len(self.tracked(dev)), 1)

    def test_b1_nbft_path_lost(self):
        """A lost boot path is connected again, with owner pre-os."""
        dev = self.boot_nbft()
        self.host.start()
        self.host.lose(dev)
        (dev,) = self.host.find(NBFT_NQN)
        self.assertEqual(self.host.owner(dev), 'pre-os')
        self.assertEqual(len(self.tracked(dev)), 1)

    def test_b1_multipath_path_lost(self):
        """With two paths to the root subsystem, the one that is lost is
        connected again as pre-os; the other one is not touched: a lost
        path of a multipath root is no "game over", the head stays."""
        host = self.host
        host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        host.fabric.add_target('tcp', '192.0.2.21', '4420', IO_NQN)
        for traddr in (IO_TRADDR, '192.0.2.21'):
            res = host.nvme('connect', '-t', 'tcp', '-a', traddr, '-s',
                            '4420', '-n', IO_NQN, '--owner=pre-os')
            self.assertEqual(res.returncode, 0, res.stderr)
        (first,) = host.find(IO_NQN, IO_TRADDR)
        (second,) = host.find(IO_NQN, '192.0.2.21')
        host.start()
        host.lose(first)
        self.assertEqual(host.find(IO_NQN, '192.0.2.21'), [second])
        (again,) = host.find(IO_NQN, IO_TRADDR)
        self.assertEqual(host.owner(again), 'pre-os')
        self.assertEqual(host.ctrl(again)['ctrl_loss_tmo'], '-1')
        self.assertEqual(host.disconnected, [])

    def test_b1_fc_path_lost(self):
        """FC deletes a controller after dev_loss_tmo, whatever
        ctrl_loss_tmo says. nvme-discoverd connects the lost FC boot path
        again, as pre-os."""
        dev = self.boot_fc()
        self.host.start()
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'pre-os')
        self.assertEqual(len(self.tracked(dev)), 1)

    def test_b1_fc_path_lost_own(self):
        """The same for an FC path nvme-discoverd owns itself: the FC
        kickstart after the loss makes it read the DLP of the connected
        DC again."""
        dev = self.boot_fc(owner=False)
        self.host.start()
        self.assertEqual(self.host.owner(dev), 'discoverd')
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'discoverd')

    def test_b1_fc_path_lost_persistent_dc(self):
        """With a persistent pre-OS DC, which stays connected, the FC
        kickstart after the loss makes nvme-discoverd read its DLP again:
        the DC has no timer to fire."""
        self.fc_fabric()
        res = self.host.nvme('connect-all', '--transport=fc',
                             f'--traddr={FC_DC}', f'--host-traddr={FC_HOST}',
                             '--persistent=force', '--owner=pre-os')
        self.assertEqual(res.returncode, 0, res.stderr)
        (dev,) = self.host.find(IO_NQN)
        self.host.start()
        self.assertEqual(len(self.host.find(DISC_NQN)), 1)
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'pre-os')

    def test_b1_preos_dc_parked(self):
        """A pre-OS DC without persistence is disconnected after its DLP
        is read, as the pre-OS environment did; its I/O controller stays."""
        dev = self.boot_fc()
        self.host.start()
        self.assertEqual(self.host.find(DISC_NQN), [])
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'pre-os')

    def configure_fc(self, extra=''):
        """The FC DC in the fabrics configuration, not the pre-OS
        environment's."""
        self.fc_fabric()
        self.host.fabrics_conf(
            f'[Discovery Controller]\n{extra}'
            f'controller = transport=fc;traddr={FC_DC};'
            f'host-traddr={FC_HOST}\n')

    def test_b7_dc_parked_again(self):
        """A DC with EPCSD=0 is parked after its DLP is read, also after
        a re-check whose reconnect gets the name back that parking freed:
        the old device's remove event is ignored then, and nvme-discoverd
        must not take the new device for it."""
        self.configure_fc()
        self.host.start()
        self.assertEqual(self.host.find(DISC_NQN), [])
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'discoverd')

    def test_b7_fc_path_lost_persistent_dc(self):
        """An FC I/O controller that is deleted (dev_loss_tmo) behind a
        persistent DC, which stays connected and has no timer, is
        connected again: the FC kickstart makes nvme-discoverd read the
        DC's DLP."""
        self.configure_fc('persistent = force\n')
        self.host.start()
        self.assertEqual(len(self.host.find(DISC_NQN)), 1)
        (dev,) = self.host.find(IO_NQN)
        self.host.lose(dev)
        (dev,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(dev), 'discoverd')

    def test_b8_dlp_read_status(self):
        """A Discovery Log Page read that fails with an NVMe status is a
        failed read: the DLP is read again at the next AEN."""
        self.configure_fc('persistent = force\n')
        dc = self.host.fabric.lookup_target(
            {'transport': 'fc', 'traddr': FC_DC, 'nqn': DISC_NQN})
        dc.dlp_status = SC_HOST_PATH_ERROR
        self.host.start()
        (dev,) = self.host.find(DISC_NQN)
        self.assertEqual(self.host.find(IO_NQN), [])
        dc.dlp_status = 0
        self.host.aen(dev)
        (io,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(io), 'discoverd')

    def test_b9_fc_dc_live_after_connect(self):
        """An FC connect can succeed before the DC is live: the kernel
        connects it later and sends "connected". nvme-discoverd reads the
        DLP then."""
        self.configure_fc('persistent = force\n')
        dc = self.host.fabric.lookup_target(
            {'transport': 'fc', 'traddr': FC_DC, 'nqn': DISC_NQN})
        dc.connect_not_live = True
        self.host.start()
        (dev,) = self.host.find(DISC_NQN)
        self.assertEqual(self.host.find(IO_NQN), [])
        self.host.connected(dev)
        (io,) = self.host.find(IO_NQN)
        self.assertEqual(self.host.owner(io), 'discoverd')

    def test_b1_retry_over_restart(self):
        """A pre-OS path that fails to connect is retried, also after a
        restart of nvme-discoverd while it still fails."""
        host = self.host
        target = host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        target.reachable = False
        host.nvme('connect', '-t', 'tcp', '-a', IO_TRADDR, '-s', '4420',
                  '-n', IO_NQN, '--owner=pre-os')
        host.start()
        self.assertEqual(host.find(IO_NQN), [])
        host.restart()
        self.assertEqual(host.find(IO_NQN), [])
        target.reachable = True
        for _ in range(20):
            time.sleep(0.5)
            host.settle()
            if host.find(IO_NQN):
                break
        (dev,) = host.find(IO_NQN)
        self.assertEqual(host.owner(dev), 'pre-os')

    def test_b2_reload_drops_configured_boot_path(self):
        """A configuration reload that drops a connection an initrd made
        without an owner releases it without a disconnect."""
        self.configure_io()
        dev = self.connect_io()
        self.host.start()
        self.assertEqual(self.host.owner(dev), 'discoverd')
        self.host.fabrics_conf('')
        self.host.reload()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertIsNone(self.host.owner(dev))
        self.assertEqual(self.host.loaded_units(), [])
        self.assertEqual(self.host.disconnected, [])

    def test_b2_reload_keeps_preos_path(self):
        """A pre-OS connection the real root's configuration does not
        list stays connected and kept over a reload."""
        self.configure_io()
        dev = self.connect_io('--owner=pre-os')
        self.host.start()
        self.host.fabrics_conf('')
        self.host.reload()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.owner(dev), 'pre-os')
        self.assertEqual(len(self.tracked(dev)), 1)
        self.assertEqual(self.host.disconnected, [])

    def test_b3_exclusion_keeps_nbft_path(self):
        """The exclusion list does not apply to a pre-OS path: an
        exclusion of the boot subsystem neither disconnects it nor stops
        nvme-discoverd from connecting it again."""
        dev = self.boot_nbft()
        self.host.start()
        (self.host.base / 'exclusions.conf').write_text(
            f'[Exclusion]\nnqn = {NBFT_NQN}\n', encoding='utf-8')
        self.host.reload()
        self.assertEqual(self.host.find(NBFT_NQN), [dev])
        self.assertEqual(self.host.disconnected, [])
        self.host.lose(dev)
        (dev,) = self.host.find(NBFT_NQN)
        self.assertEqual(self.host.owner(dev), 'pre-os')

    def test_b4_fc_discovery_storm(self):
        """FC discovery events for a DC that is already known connect its
        I/O controller once."""
        self.fc_fabric()
        self.host.start()
        self.assertEqual(len(self.host.find(IO_NQN)), 1)
        for _ in range(5):
            self.host.fc_discovery(FC_DC, FC_HOST)
        self.assertEqual(len(self.host.find(IO_NQN)), 1)
        io = [c for c in self.host.fabric.connects if c['nqn'] == IO_NQN]
        self.assertEqual(len(io), 1)

    def test_b5_aen_from_preos_dc(self):
        """An AEN from a persistent DC the initrd connected, which has no
        owner, makes nvme-discoverd run connect-all for it. The boot path
        behind it is not connected again."""
        host = self.host
        host.fabric.add_target(
            'tcp', '192.0.2.10', '8009', DISC_NQN,
            dlp=[{'transport': 'tcp', 'traddr': IO_TRADDR,
                  'trsvcid': '4420', 'subsysnqn': IO_NQN}])
        host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        res = host.nvme('connect-all', '-t', 'tcp', '-a', '192.0.2.10',
                        '-s', '8009', '--persistent=force')
        self.assertEqual(res.returncode, 0, res.stderr)
        (dc,) = host.find(DISC_NQN)
        (dev,) = host.find(IO_NQN)
        host.start()
        host.aen(dc)
        starts = [j['unit'] for j in host.unit_starts()]
        self.assertTrue(any('connect-all' in u for u in starts), starts)
        self.assertEqual(host.find(IO_NQN), [dev])
        self.assertEqual(host.find(DISC_NQN), [dc])
        self.assertEqual(host.disconnected, [])

    def test_b6_preos_dc_options(self):
        """What a pre-OS DC lists keeps the options the pre-OS
        environment's connect-all gave it, also when it is lost."""
        host = self.host
        host.fabric.add_target(
            'tcp', '192.0.2.10', '8009', DISC_NQN,
            dlp=[{'transport': 'tcp', 'traddr': IO_TRADDR,
                  'trsvcid': '4420', 'subsysnqn': IO_NQN}])
        host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        res = host.nvme('connect-all', '-t', 'tcp', '-a', '192.0.2.10',
                        '-s', '8009', '--owner=pre-os',
                        '--ctrl-loss-tmo=30')
        self.assertEqual(res.returncode, 0, res.stderr)
        (dev,) = host.find(IO_NQN)
        self.assertEqual(host.ctrl(dev)['ctrl_loss_tmo'], '30')
        host.start()
        host.lose(dev)
        (dev,) = host.find(IO_NQN)
        self.assertEqual(host.owner(dev), 'pre-os')
        self.assertEqual(host.ctrl(dev)['ctrl_loss_tmo'], '30')

    def test_b6_aen_from_preos_dc(self):
        """A path that a pre-OS DC lists after an AEN is connected with
        the owner pre-os too."""
        host = self.host
        dc_target = host.fabric.add_target(
            'tcp', '192.0.2.10', '8009', DISC_NQN,
            dlp=[{'transport': 'tcp', 'traddr': IO_TRADDR,
                  'trsvcid': '4420', 'subsysnqn': IO_NQN}])
        host.fabric.add_target('tcp', IO_TRADDR, '4420', IO_NQN)
        res = host.nvme('connect-all', '-t', 'tcp', '-a', '192.0.2.10',
                        '-s', '8009', '--persistent=force',
                        '--owner=pre-os')
        self.assertEqual(res.returncode, 0, res.stderr)
        (dc,) = host.find(DISC_NQN)
        host.start()
        self.assertEqual(host.owner(dc), 'pre-os')

        other = 'nqn.2026-11.org.example:more'
        host.fabric.add_target('tcp', '192.0.2.21', '4420', other)
        dc_target.dlp.append({'transport': 'tcp', 'traddr': '192.0.2.21',
                              'trsvcid': '4420', 'subsysnqn': other})
        host.aen(dc)
        (dev,) = host.find(other)
        self.assertEqual(host.owner(dev), 'pre-os')
        self.assertEqual(host.ctrl(dev)['ctrl_loss_tmo'], '-1')
        host.shutdown()
        # The DC carries no file system: its unit disconnects it.
        self.assertEqual(host.find(other), [dev])
        self.assertNotIn(dev, host.disconnected)

    # -- C: the shutdown ----------------------------------------------- #

    def test_c1_shutdown_keeps_nbft_path(self):
        """The shutdown does not disconnect the boot path: the
        unit of a pre-OS path has no ExecStop=."""
        dev = self.boot_nbft()
        self.host.start()
        self.host.shutdown()
        self.assertEqual(self.host.find(NBFT_NQN), [dev])

    def test_c1_shutdown_keeps_fc_boot_path(self):
        """The shutdown does not disconnect the FC boot path (#4331)."""
        dev = self.boot_fc()
        self.host.start()
        self.host.shutdown()
        self.assertEqual(self.host.find(IO_NQN), [dev])

    def test_c1_shutdown_keeps_preos_path(self):
        """The shutdown does not disconnect a configured connection of
        the pre-OS environment."""
        self.configure_io()
        dev = self.connect_io('--owner=pre-os')
        self.host.start()
        self.host.shutdown()
        self.assertEqual(self.host.find(IO_NQN), [dev])
        self.assertEqual(self.host.disconnected, [])

    def test_c1_shutdown_disconnects_own_connections(self):
        """What nvme-discoverd connected itself is disconnected at
        shutdown, by its units."""
        self.configure_io()
        self.host.start()
        (dev,) = self.host.find(IO_NQN)
        self.host.shutdown()
        self.assertEqual(self.host.find(IO_NQN), [])
        self.assertIn(dev, self.host.disconnected)



if __name__ == '__main__':
    main()
