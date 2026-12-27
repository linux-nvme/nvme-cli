#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Unit tests for the libnvme Python bindings.

These tests cover object creation, property access, and error handling.
They do not require real NVMe hardware to run.
"""
import errno
import gc
import os
import subprocess
import sys
import tempfile
import unittest
from libnvme3 import nvme


# LIBNVME_REF_DEBUG is read once per process, and an earlier test may have
# caused that already. So these checks run in a child process.
_CHILD_PREAMBLE = '''
import gc
import os
from libnvme3 import nvme


def _drain(fd):
    chunks = []
    while True:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            break
        if not chunk:
            break
        chunks.append(chunk)
    return b''.join(chunks).decode(errors='replace')


_ctx = nvme.GlobalCtx()
_hostnqn, _hostid = nvme.host_get_ids(_ctx)
_ctx.hostnqn = _hostnqn
_ctx.hostid = _hostid
# Created before capturing starts, so only the scenario below shows up.
_host = nvme.Host(_ctx)

_stderr_fd = 2
_saved_fd = os.dup(_stderr_fd)
_read_fd, _write_fd = os.pipe()
os.set_blocking(_read_fd, False)
os.dup2(_write_fd, _stderr_fd)
os.close(_write_fd)

'''


def _run_ref_debug_child(scenario):
    """Run scenario (a snippet using _ctx/_host/_drain from the preamble
    above) as a standalone script, with LIBNVME_REF_DEBUG set, and return
    its CompletedProcess. The snippet should assert its own expectations
    and let an AssertionError fail the child.
    """
    with tempfile.NamedTemporaryFile(
            mode='w', suffix='_ref_debug_child.py', delete=False) as f:
        f.write(_CHILD_PREAMBLE + scenario)
        path = f.name
    try:
        env = dict(os.environ)
        env['LIBNVME_REF_DEBUG'] = '1'
        return subprocess.run([sys.executable, path], env=env,
                               capture_output=True, text=True)
    finally:
        os.unlink(path)


class TestConstants(unittest.TestCase):
    """Verify that well-known constants are accessible and have correct values."""

    def test_disc_subsys_name_is_string(self):
        self.assertIsInstance(nvme.NVME_DISC_SUBSYS_NAME, str)

    def test_disc_subsys_name_value(self):
        self.assertEqual(nvme.NVME_DISC_SUBSYS_NAME, 'nqn.2014-08.org.nvmexpress.discovery')

    def test_log_lid_discovery_is_int(self):
        self.assertIsInstance(nvme.NVME_LOG_LID_DISCOVERY, int)



class TestGlobalCtx(unittest.TestCase):

    def test_creation_no_args(self):
        ctx = nvme.GlobalCtx()
        self.assertIsNotNone(ctx)

    def test_context_manager(self):
        with nvme.GlobalCtx() as ctx:
            self.assertIsNotNone(ctx)

    def test_context_manager_methods_accessible(self):
        with nvme.GlobalCtx() as ctx:
            hosts = list(ctx.hosts())
            self.assertIsInstance(hosts, list)

    def test_hosts_iterator_returns_list(self):
        ctx = nvme.GlobalCtx()
        hosts = list(ctx.hosts())
        self.assertIsInstance(hosts, list)

    def test_refresh_topology_does_not_raise(self):
        ctx = nvme.GlobalCtx()
        ctx.refresh_topology()

    def test_log_level_all_valid_levels(self):
        ctx = nvme.GlobalCtx()
        for level in ('debug', 'info', 'warning', 'err'):
            with self.subTest(level=level):
                ctx.log_level(level)


class TestHost(unittest.TestCase):

    def setUp(self):
        self.ctx = nvme.GlobalCtx()
        (hostnqn, hostid) = nvme.host_get_ids(self.ctx)
        self.ctx.hostnqn = hostnqn
        self.ctx.hostid = hostid

    def tearDown(self):
        self.ctx = None
        gc.collect()

    def test_creation_default(self):
        host = nvme.Host(self.ctx)
        self.assertIsNotNone(host)

    def test_creation_with_explicit_hostnqn(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-creation'
        host = nvme.Host(self.ctx, hostnqn=hostnqn)
        self.assertIsNotNone(host)
        self.assertEqual(host.hostnqn, hostnqn)

    def test_creation_with_hostnqn_and_hostid(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-props'
        hostid = '11111111-2222-3333-4444-555555555555'
        host = nvme.Host(self.ctx, hostnqn=hostnqn, hostid=hostid)
        self.assertEqual(host.hostnqn, hostnqn)
        self.assertEqual(host.hostid, hostid)

    def test_creation_with_hostsymname(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-symname'
        symname = 'my-storage-host'
        host = nvme.Host(self.ctx, hostnqn=hostnqn, hostsymname=symname)
        self.assertEqual(host.hostsymname, symname)

    def test_set_hostsymname(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-set-symname'
        host = nvme.Host(self.ctx, hostnqn=hostnqn)
        host.hostsymname = 'updated-symname'
        self.assertEqual(host.hostsymname, 'updated-symname')

    def test_kxchap_host_key_is_none_by_default(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-kxchap'
        host = nvme.Host(self.ctx, hostnqn=hostnqn)
        self.assertIsNone(host.kxchap_host_key)

    def test_subsystems_iterator_returns_list(self):
        host = nvme.Host(self.ctx)
        subsystems = list(host.subsystems())
        self.assertIsInstance(subsystems, list)

    def test_str_contains_class_name(self):
        host = nvme.Host(self.ctx)
        self.assertIn('nvme.Host', str(host))

    def test_context_manager(self):
        with nvme.Host(self.ctx) as h:
            self.assertIsNotNone(h)

    def test_context_manager_properties_accessible(self):
        hostnqn = 'nqn.2014-08.com.example:test-host-ctx-mgr'
        with nvme.Host(self.ctx, hostnqn=hostnqn) as h:
            self.assertEqual(h.hostnqn, hostnqn)
            self.assertIsNone(h.kxchap_host_key)


class TestCtrl(unittest.TestCase):

    def setUp(self):
        self.ctx = nvme.GlobalCtx()
        (hostnqn, hostid) = nvme.host_get_ids(self.ctx)
        self.ctx.hostnqn = hostnqn
        self.ctx.hostid = hostid
        self.subsysnqn = nvme.NVME_DISC_SUBSYS_NAME

    def tearDown(self):
        self.ctx = None
        gc.collect()

    def _make_loop_ctrl(self):
        return nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'loop',
        })

    def test_creation_loop_transport(self):
        ctrl = self._make_loop_ctrl()
        self.assertIsNotNone(ctrl)

    def test_creation_tcp_transport_with_traddr(self):
        ctrl = nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'tcp',
            'traddr': '192.168.1.1',
            'trsvcid': '4420',
        })
        self.assertIsNotNone(ctrl)

    def test_transport_property(self):
        ctrl = self._make_loop_ctrl()
        self.assertEqual(ctrl.transport, 'loop')

    def test_subsysnqn_property(self):
        ctrl = self._make_loop_ctrl()
        self.assertEqual(ctrl.subsysnqn, self.subsysnqn)

    def test_traddr_property(self):
        ctrl = nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'tcp',
            'traddr': '10.0.0.1',
        })
        self.assertEqual(ctrl.traddr, '10.0.0.1')

    def test_trsvcid_property(self):
        ctrl = nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'tcp',
            'traddr': '10.0.0.1',
            'trsvcid': '8009',
        })
        self.assertEqual(ctrl.trsvcid, '8009')

    def test_connected_returns_false_before_connect(self):
        ctrl = self._make_loop_ctrl()
        self.assertFalse(ctrl.connected)

    def test_name_is_none_before_connect(self):
        ctrl = self._make_loop_ctrl()
        self.assertIsNone(ctrl.name)

    def test_str_contains_transport(self):
        ctrl = self._make_loop_ctrl()
        s = str(ctrl)
        self.assertIn('loop', s)

    def test_context_manager(self):
        with nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'loop',
        }) as c:
            self.assertIsNotNone(c)

    def test_context_manager_properties_accessible(self):
        with nvme.Ctrl(self.ctx, {
            'subsysnqn': self.subsysnqn,
            'transport': 'loop',
        }) as c:
            self.assertEqual(c.transport, 'loop')
            self.assertEqual(c.subsysnqn, self.subsysnqn)
            self.assertFalse(c.connected)

    def test_namespaces_iterator_returns_list(self):
        ctrl = self._make_loop_ctrl()
        nss = list(ctrl.namespaces())
        self.assertIsInstance(nss, list)

    def test_discovery_ctrl_flag_default_false(self):
        ctrl = self._make_loop_ctrl()
        self.assertFalse(ctrl.discovery_ctrl)

    def test_discovery_ctrl_flag_set_and_clear(self):
        ctrl = self._make_loop_ctrl()
        ctrl.discovery_ctrl = True
        self.assertTrue(ctrl.discovery_ctrl)
        ctrl.discovery_ctrl = False
        self.assertFalse(ctrl.discovery_ctrl)

    def test_persistent_flag_default_false(self):
        ctrl = self._make_loop_ctrl()
        self.assertFalse(ctrl.persistent)

    def test_persistent_flag_set(self):
        ctrl = self._make_loop_ctrl()
        ctrl.persistent = True
        self.assertTrue(ctrl.persistent)

    def test_unique_discovery_ctrl_flag(self):
        ctrl = self._make_loop_ctrl()
        ctrl.unique_discovery_ctrl = True
        self.assertTrue(ctrl.unique_discovery_ctrl)

    def test_multiple_ctrls_same_ctx(self):
        """Multiple controllers can be created under the same context."""
        ctrls = [self._make_loop_ctrl() for _ in range(5)]
        self.assertEqual(len(ctrls), 5)
        for c in ctrls:
            self.assertFalse(c.connected)


class TestExceptions(unittest.TestCase):
    """Exception hierarchy exposed via the nvme module."""

    def test_nvme_error_importable(self):
        self.assertTrue(hasattr(nvme, 'NvmeError'))

    def test_connect_error_importable(self):
        self.assertTrue(hasattr(nvme, 'ConnectError'))

    def test_disconnect_error_importable(self):
        self.assertTrue(hasattr(nvme, 'DisconnectError'))

    def test_discover_error_importable(self):
        self.assertTrue(hasattr(nvme, 'DiscoverError'))

    def test_not_connected_error_importable(self):
        self.assertTrue(hasattr(nvme, 'NotConnectedError'))

    def test_subclasses_inherit_from_nvme_error(self):
        for cls in (nvme.ConnectError, nvme.DisconnectError,
                    nvme.DiscoverError, nvme.NotConnectedError):
            with self.subTest(cls=cls):
                self.assertTrue(issubclass(cls, nvme.NvmeError))

    def test_nvme_error_is_exception(self):
        self.assertTrue(issubclass(nvme.NvmeError, Exception))

    def test_nvme_error_has_errno_and_message(self):
        e = nvme.NvmeError(5, 'test message')
        self.assertEqual(e.errno, 5)
        self.assertEqual(e.message, 'test message')

    def test_not_connected_error_no_errno_arg(self):
        e = nvme.NotConnectedError()
        self.assertEqual(e.errno, 0)

    def test_not_connected_error_custom_message(self):
        e = nvme.NotConnectedError("custom msg")
        self.assertEqual(e.message, "custom msg")


class TestCtrlErrorHandling(unittest.TestCase):
    """Error paths that can be exercised without real hardware."""

    def setUp(self):
        self.ctx = nvme.GlobalCtx()
        (hostnqn, hostid) = nvme.host_get_ids(self.ctx)
        self.ctx.hostnqn = hostnqn
        self.ctx.hostid = hostid
        self.ctrl = nvme.Ctrl(self.ctx, {
            'subsysnqn': nvme.NVME_DISC_SUBSYS_NAME,
            'transport': 'loop',
        })

    def tearDown(self):
        self.ctrl = None
        self.ctx = None
        gc.collect()

    def test_disconnect_unconnected_raises_not_connected_error(self):
        with self.assertRaises(nvme.NotConnectedError):
            self.ctrl.disconnect()

    def test_discover_unconnected_raises_not_connected_error(self):
        with self.assertRaises(nvme.NotConnectedError):
            self.ctrl.discover()

    def test_error_message_is_the_errno_text(self):
        # A hostid without a hostnqn fails with -EINVAL from libnvme.
        ctx = nvme.GlobalCtx()
        with self.assertRaises(nvme.NvmeError) as cm:
            nvme.Ctrl(ctx, {
                'subsysnqn': nvme.NVME_DISC_SUBSYS_NAME,
                'transport': 'pcie',
                'hostid': 'c3d4e5f6-0000-4000-8000-000000000003',
            })
        self.assertEqual(cm.exception.errno, -errno.EINVAL)
        self.assertEqual(cm.exception.message, os.strerror(errno.EINVAL))


class TestHostRefCounting(unittest.TestCase):
    """Host objects from ctx.hosts() should hold a real libnvme refcount
    on the underlying C object (issue #3736), not rely on __parent to
    keep the ctx alive.
    """

    def _assert_child_passes(self, scenario):
        result = _run_ref_debug_child(scenario)
        self.assertEqual(result.returncode, 0,
                          msg=result.stdout + result.stderr)

    def test_iterator_refs_and_unrefs_the_host(self):
        self._assert_child_passes('''
hosts = list(_ctx.hosts())
assert len(hosts) == 1, hosts
after_iterate = _drain(_read_fd)

del hosts
gc.collect()
after_drop = _drain(_read_fd)

assert 'ref host=' in after_iterate, after_iterate
assert 'unref host=' in after_drop, after_drop
''')

    def test_iterator_ref_logs_the_real_caller_location(self):
        """The debug log should show this file and a real line number,
        not the placeholder baked into nvme.i.
        """
        self._assert_child_passes('''
list(_ctx.hosts())
after_iterate = _drain(_read_fd)

assert os.path.basename(__file__) in after_iterate, after_iterate
assert 'nvme.i' not in after_iterate, after_iterate
''')

    def test_constructor_ref_logs_the_real_caller_location(self):
        """Same requirement as above, for the Host() constructor path."""
        self._assert_child_passes('''
nvme.Host(_ctx)
after_ctor = _drain(_read_fd)

assert os.path.basename(__file__) in after_ctor, after_ctor
assert 'nvme.i' not in after_ctor, after_ctor
''')

    def test_destructor_unref_logs_gc_marker(self):
        """Destructor runs from GC, so it should log "<gc>" instead of a
        caller location.
        """
        self._assert_child_passes('''
host = nvme.Host(_ctx)
_drain(_read_fd)  # discard the constructor's own ref line
del host
gc.collect()
after_drop = _drain(_read_fd)

assert 'unref host=' in after_drop, after_drop
assert '<gc>' in after_drop, after_drop
''')

    def test_hosts_can_be_called_repeatedly(self):
        # Used to break the SWIG type data after a few calls.
        nqn = ('nqn.2014-08.org.nvmexpress:uuid:'
               '11111111-2222-3333-4444-555555555555')
        ctx = nvme.GlobalCtx()
        keep = nvme.Host(ctx, hostnqn=nqn)
        for _ in range(20):
            for h in ctx.hosts():
                self.assertEqual(h.hostnqn, keep.hostnqn)

    def test_refresh_while_iterating_hosts_terminates(self):
        # A detached host must end the loop, not repeat forever.
        nqn = ('nqn.2014-08.org.nvmexpress:uuid:'
               '11111111-2222-3333-4444-555555555555')
        ctx = nvme.GlobalCtx()
        keep = nvme.Host(ctx, hostnqn=nqn)
        count = 0
        for _ in ctx.hosts():
            count += 1
            if count > 5:
                break
            ctx.refresh_topology()
        self.assertEqual(count, 1)
        self.assertEqual(keep.hostnqn, nqn)


class TestHelperFunctions(unittest.TestCase):
    """Module-level helper functions exposed by the bindings."""

    def setUp(self):
        self.ctx = nvme.GlobalCtx()

    def test_read_hostnqn_returns_string_or_none(self):
        hostnqn = nvme.read_hostnqn(self.ctx)
        self.assertIsInstance(hostnqn, (str, type(None)))

    def test_read_hostid_returns_string_or_none(self):
        hostid = nvme.read_hostid(self.ctx)
        self.assertIsInstance(hostid, (str, type(None)))


if __name__ == '__main__':
    unittest.main()
