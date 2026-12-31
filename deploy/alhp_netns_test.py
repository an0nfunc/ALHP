#!/usr/bin/env python3
"""Tests for alhp-netns that need no root. `go test ./internal/sandbox` runs them too."""

import importlib.machinery
import importlib.util
import os
import signal
import sys
import tempfile
import types
import unittest
from unittest import mock

sys.dont_write_bytecode = True
_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "alhp-netns")
_loader = importlib.machinery.SourceFileLoader("alhp_netns", _path)
netns = importlib.util.module_from_spec(importlib.util.spec_from_loader("alhp_netns", _loader))
_loader.exec_module(netns)

PID = 4242
SLICE = "/devtools.slice/devtools-alhp.slice"
INSTALL = SLICE + "/makechrootpkg-install-packages.4242.scope"
BUILD = SLICE + "/makechrootpkg-foo.build.4242.scope"
# what devtools makes of a package named _.foo
ODD = SLICE + "/makechrootpkg.foo.build.4242.scope"
OURS = {INSTALL, BUILD, ODD}
NOT_OURS = (
    SLICE + "/makechrootpkg-bar.build.77.scope",
    SLICE + "/makechrootpkg-bar.build.14242.scope",
    SLICE + "/makechrootpkg-foo.4242.build.78.scope",
    SLICE,
    "/system.slice/alhp.service",
    "/system.slice/makechrootpkg-foo.build.4242.scope",
)


class Teardown(unittest.TestCase):
    """Tears down a made-up build: processes in a namespace, a cgroup tree and a clock."""

    def setUp(self):
        self.root = self.enterContext(tempfile.TemporaryDirectory())
        for cgroup in (*OURS, *NOT_OURS):
            os.makedirs(self.root + cgroup, exist_ok=True)
            open(self.root + cgroup + "/cgroup.kill", "w").close()

        self.now = 0.0
        self.list_cost = 0.0
        self.alive = {10, 11}
        self.deadly = {signal.SIGKILL}
        self.calls = []

        def signal_one(pid, signo):
            self.calls.append((pid, signo))
            if signo in self.deadly:
                self.alive.discard(pid)

        def sleep(seconds):
            self.now += seconds

        for name, value in {
            "CGROUP_ROOT": self.root,
            "netns_path": lambda name: self.root,
            "netns_pids": self.netns_pids,
            "_signal": signal_one,
            "stop_pasta": lambda name, budget: self.calls.append("stop_pasta"),
            "delete_netns": lambda name, timeout: self.calls.append("delete_netns"),
            "mark_stuck": lambda name: self.calls.append("mark_stuck"),
            "clear_stuck": lambda name: None,
            "release_claim": lambda name: None,
            "log": lambda msg: self.calls.append("log"),
        }.items():
            self.enterContext(mock.patch.object(netns, name, value))
        self.enterContext(mock.patch.object(netns.time, "monotonic", lambda: self.now))
        self.enterContext(mock.patch.object(netns.time, "sleep", sleep))
        self.enterContext(mock.patch.object(netns.signal, "signal"))
        self.enterContext(mock.patch.object(netns.os, "killpg", self.killpg))

    def netns_pids(self, name):
        self.now += self.list_cost
        return None if self.alive is None else sorted(self.alive)

    def killpg(self, pgid, signo):
        self.assertEqual(self.killed(), set(), "makechrootpkg can still start containers")
        self.calls.append(("group", pgid, signo))

    def teardown(self):
        child = types.SimpleNamespace(pid=PID, wait=lambda timeout: None)
        netns.Teardown("alhp-x")(child=child)

    def killed(self):
        """The cgroups that got a 1 written to their cgroup.kill."""
        found = set()
        for cgroup in (*OURS, *NOT_OURS):
            with open(self.root + cgroup + "/cgroup.kill") as f:
                if f.read() == "1":
                    found.add(cgroup)
        return found

    def test_kills_the_containers_of_this_build_only(self):
        self.teardown()
        self.assertEqual(self.killed(), OURS)
        self.assertIn(("group", PID, signal.SIGKILL), self.calls)
        self.assertIn("delete_netns", self.calls)

    def test_sigterm_comes_first(self):
        self.teardown()
        self.assertEqual(self.calls[:2], [(10, signal.SIGTERM), (11, signal.SIGTERM)])

    def test_kills_even_when_listing_used_up_the_budget(self):
        self.list_cost = netns.TEARDOWN_BUDGET
        self.teardown()
        self.assertEqual(self.killed(), OURS)
        self.assertIn(("group", PID, signal.SIGKILL), self.calls)

    def test_kills_even_when_listing_fails(self):
        self.alive = None
        self.teardown()
        self.assertEqual(self.killed(), OURS)
        # processes may be left in the namespace
        self.assertNotIn("delete_netns", self.calls)
        self.assertLess(self.calls.index("mark_stuck"), self.calls.index("log"))

    def test_kills_a_container_that_left_the_namespace(self):
        self.alive = set()
        self.teardown()
        self.assertEqual(self.killed(), OURS)

    def test_fits_the_time_the_caller_waits(self):
        self.list_cost = netns.LIST_TIMEOUT
        self.deadly = set()
        self.teardown()
        self.assertLess(self.now + netns.REAP_TIMEOUT, 30)

    def test_without_a_child(self):
        self.alive = set()
        netns.Teardown("alhp-x")()
        self.assertEqual(self.killed(), set())


class KillBuild(unittest.TestCase):
    def test_everything_gone_already(self):
        with tempfile.TemporaryDirectory() as root, \
                mock.patch.object(netns, "CGROUP_ROOT", root), \
                mock.patch.object(netns.os, "killpg", side_effect=ProcessLookupError):
            netns.kill_build(PID)


class Log(unittest.TestCase):
    def test_caller_gone(self):
        """A teardown has to go on when the caller has closed the log."""
        read, write = os.pipe()
        os.close(read)
        stderr = os.fdopen(write, "w")
        with mock.patch.object(netns.sys, "stderr", stderr):
            netns.log("x")
        with self.assertRaises(BrokenPipeError):
            stderr.close()


class PastaProcesses(unittest.TestCase):
    def test_never_asks_a_container(self):
        """Reading the cmdline of a process can block for as long as the process wants."""
        path = netns.NETNS_RUN_DIR + "/alhp-x"
        with tempfile.TemporaryDirectory() as proc, mock.patch.object(netns, "PROC", proc):
            for pid, cgroup in {"10": "/system.slice/alhp.service", "11": BUILD + "/payload/\udcff"}.items():
                os.mkdir(proc + "/" + pid)
                with open(proc + "/" + pid + "/cgroup", "wb") as f:
                    f.write(os.fsencode("0::%s\n" % cgroup))
            with open(proc + "/10/cmdline", "w") as f:
                f.write("\0".join(("pasta", "--netns", path, "")))
            os.mkfifo(proc + "/11/cmdline")

            def blocked(*_):
                raise AssertionError("read the cmdline of a container process")
            self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(signal.SIGALRM, blocked))
            signal.alarm(5)
            self.addCleanup(signal.alarm, 0)
            self.assertEqual(netns._pasta_processes(), [(10, path)])


if __name__ == "__main__":
    unittest.main()
