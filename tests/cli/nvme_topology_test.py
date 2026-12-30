#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
#
# This file is part of nvme-cli.
# Copyright (c) 2026 Saravanan D <saravanand@crusoe.ai>
"""
Run "nvme show-topology" on the sysfs of a captured nvme-loop subsystem
with two controllers, with per-queue directories as nvme-tcp has them
added to the first one.

Usage: nvme_topology_test.py NVME SYSFS_DATA_DIR
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

NVME = ""
DATA = ""
LOOP = "tree-loop-duplicate.tar.xz"
FABRICS = "sys/devices/virtual/nvme-fabrics/ctl"


class TestTopologyQueues(unittest.TestCase):
    """The per-queue attributes in show-topology --verbose"""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="nvme-topology-test-")
        subprocess.run(["tar", "-xJf", os.path.join(DATA, LOOP),
                        "-C", self.tmp.name], check=True)
        self.ctrl = os.path.join(self.tmp.name, FABRICS, "nvme0")

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def write(self, attr: str, value: str) -> None:
        path = os.path.join(self.ctrl, attr)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path):
            os.unlink(path)
        with open(path, "w", encoding="ascii") as f:
            f.write(value + "\n")

    def add_queues(self) -> None:
        """Queue 3 is not connected, and queue 5 has no valid io_cpu"""
        self.write("queue_count", "6")
        for qid, io_cpu, managed in ((1, 7, 1), (2, 12, 0), (4, -1, 0)):
            self.write(f"queues/{qid}/io_cpu", str(io_cpu))
            self.write(f"queues/{qid}/managed", str(managed))
        self.write("queues/5/io_cpu", "3abc")
        self.write("queues/5/managed", "1")

    def topology(self, *args: str) -> str:
        res = subprocess.run(
            [NVME, f"--set-options=test-sysfs-dir={self.tmp.name}",
             "show-topology", *args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=60, check=False, encoding="utf-8")
        self.assertEqual(res.returncode, 0, res.stderr)
        return res.stdout

    def test_normal(self) -> None:
        """The queues follow the namespaces, for each ranking"""
        for ranking in ("namespace", "ctrl", "multipath"):
            args = ("--verbose", f"--ranking={ranking}")
            with self.subTest(ranking=ranking):
                before = self.topology(*args)
                self.add_queues()
                self.assertEqual(self.topology(*args), before +
                                 " +- nvme0 queues\n"
                                 " \\\n"
                                 "  +- queue 1 io_cpu=7 managed=1\n"
                                 "  +- queue 2 io_cpu=12 managed=0\n"
                                 "  +- queue 4 io_cpu=unbound managed=0\n")
                self.write("queue_count", "1")

    def test_tabular(self) -> None:
        """A table of its own follows the one of the namespaces"""
        args = ("--verbose", "--output-format=tabular")
        before = self.topology(*args)
        self.add_queues()
        out = self.topology(*args)
        self.assertTrue(out.startswith(before), out)
        rows = [line.split() for line in out[len(before):].splitlines()]
        self.assertIn(["Controller", "Queue", "IOCPU", "Managed"], rows)
        self.assertEqual([r for r in rows if r and r[0] == "nvme0"],
                         [["nvme0", "1", "7", "1"],
                          ["nvme0", "2", "12", "0"],
                          ["nvme0", "4", "unbound", "0"]])

    @unittest.skipUnless(os.environ.get("NVME_TEST_JSON", "1") == "1",
                         "nvme without json-c")
    def test_json(self) -> None:
        """Only the controller with queue attributes is listed"""
        args = ("--verbose", "--output-format=json")
        before = json.loads(self.topology(*args))
        self.add_queues()
        doc = json.loads(self.topology(*args))
        subsys = doc[0]["Subsystems"][0]
        self.assertEqual(subsys.pop("Controllers"), [
            {"Name": "nvme0", "Queues": [
                {"QID": 1, "IOCPU": 7, "Managed": True},
                {"QID": 2, "IOCPU": 12, "Managed": False},
                {"QID": 4, "IOCPU": -1, "Managed": False}]}])
        self.assertEqual(doc, before)

    def test_not_verbose(self) -> None:
        """The queues are only shown with --verbose"""
        formats = ["normal", "tabular"]
        if os.environ.get("NVME_TEST_JSON", "1") == "1":
            formats.append("json")
        before = [self.topology(f"--output-format={f}") for f in formats]
        self.add_queues()
        self.assertEqual([self.topology(f"--output-format={f}")
                          for f in formats], before)


if __name__ == "__main__":
    DATA = sys.argv.pop()
    NVME = sys.argv.pop()
    unittest.main(verbosity=2)
