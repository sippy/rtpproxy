"""Check concurrent managed output and reaping without per-child threads."""

import shlex
import signal
import sys
import os
import time
from pathlib import Path
from subprocess import Popen, DEVNULL, run
import tempfile
import threading
import unittest
from unittest.mock import patch

from rptl_run import ManagedProcess, ManagedRtpProxy, StdioRtpProxyClient
from sippy.Core.EventDispatcher import ED2


class ProcessIOTests(unittest.TestCase):
    def setUp(self):
        # Deliver callbacks directly so these tests need no running ED2 loop.
        callbacks = patch.object(ED2, 'callFromThread',
          side_effect=lambda callback, *args: callback(*args))
        callbacks.start()
        self.addCleanup(callbacks.stop)

    def start_child(self, code):
        process = ManagedProcess('test',
          'exec ' + shlex.join([sys.executable, '-c', code]))
        self.addCleanup(process.stop)
        return process

    def completed(self, process, timeout=5):
        self.assertTrue(process._done.wait(timeout), 'child failed to complete')

    def test_many_children_share_one_reader(self):
        children = [self.start_child('import time; time.sleep(60)')
          for _ in range(35)]
        readers = [thread for thread in threading.enumerate()
          if thread.name == 'rptl-process-io']
        self.assertEqual(len(readers), 1)
        # All child supervision is done by that one reader thread.
        self.assertEqual(threading.active_count(), 2)
        for child in children:
            child.signal(signal.SIGTERM)
        for child in children:
            self.completed(child)
            self.assertEqual(child.rc, -signal.SIGTERM)

    def test_fragmented_output_and_final_line(self):
        child = self.start_child('''import os, time
os.write(1, b'first\\r\\n\\n' + b'x' * 70000 + b'\\n\\xe2')
time.sleep(0.1)
os.write(1, b'\\x82\\xac\\ninvalid: \\xff\\nlast')
''')
        self.completed(child)
        self.assertEqual(child.rc, 0)
        self.assertEqual(list(child.lines),
          ['first', '', 'x' * 70000, '\u20ac', 'invalid: \ufffd', 'last'])

    def test_stdout_eof_does_not_block_other_children(self):
        slow = self.start_child('import os, time; os.close(1); time.sleep(60)')
        quick = self.start_child('print("ready")')
        self.completed(quick)
        self.assertEqual(list(quick.lines), ['ready'])
        self.assertFalse(slow._done.is_set())
        slow.signal(signal.SIGKILL)
        self.completed(slow)
        self.assertEqual(slow.rc, -signal.SIGKILL)

    def test_exit_is_delivered_after_queued_output(self):
        callbacks = []
        updates = []
        with patch.object(ED2, 'callFromThread',
          side_effect = lambda callback, *args: callbacks.append((callback, args))):
            child = self.start_child('print("ready")')
            child.on_update = lambda: updates.append((child.rc, list(child.lines)))
            self.completed(child)
            self.assertEqual(child.wait(), 0)
            self.assertIsNone(child.rc)
            for callback, args in callbacks:
                callback(*args)
        self.assertEqual(updates, [(None, ['ready']), (0, ['ready'])])


class RtpProxyExitTests(unittest.TestCase):
    def child(self, code):
        proc = Popen([sys.executable, '-c', code], stdout = DEVNULL,
          stderr = DEVNULL)
        self.addCleanup(self.reap, proc)
        return proc

    @staticmethod
    def reap(proc):
        if proc.poll() is None:
            proc.kill()
        proc.wait()

    @staticmethod
    def wait_for(ready, timeout = 5):
        deadline = time.monotonic() + timeout
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)

    def trapping_child(self, directory):
        # A child with SIGTERM trapped, ready to be signalled: it announces
        # readiness through a file so the handler is installed first.
        ready = Path(directory) / 'ready'
        with patch.dict(os.environ, CHILD_READY = str(ready)):
            proc = self.child('import os, signal, time; '
              'signal.signal(signal.SIGTERM, lambda *a: None); '
              'open(os.environ["CHILD_READY"], "w").close(); '
              'time.sleep(60)')
        self.wait_for(ready)
        self.assertTrue(ready.exists(), 'child failed to become ready')
        return proc

    def client(self, cls, proc):
        client = cls.__new__(cls)
        client.proc = proc
        client.process = ManagedProcess.from_proc('exit-test', proc)
        client.instance_name = 'exit-test'
        client._stderr = None
        client._stdio_sock = None
        return client

    def test_shutdown_records_crashes_and_normal_failures(self):
        for cls in (StdioRtpProxyClient, ManagedRtpProxy):
            for rc in (-signal.SIGSEGV, 1):
                with self.subTest(client = cls.__name__, rc = rc), \
                  tempfile.TemporaryDirectory() as directory:
                    status = Path(directory) / 'status'
                    code = ('import os, resource, signal; '
                      'resource.setrlimit(resource.RLIMIT_CORE, (0, 0)); '
                      'os.kill(os.getpid(), signal.SIGSEGV)' if rc < 0 else
                      'raise SystemExit(1)')
                    proc = self.child(code)
                    self.assertEqual(proc.wait(timeout = 5), rc)
                    with patch.dict(os.environ,
                      RPTL_EXIT_STATUS = str(status)):
                        client = self.client(cls, proc)
                        with self.assertRaises(RuntimeError):
                            client.shutdown(abandon = True)
                    self.assertEqual(status.read_text(), f'{proc.pid} {rc} 0\n')
                    self.assertIsNone(client.proc)

    def test_cleanup_records_deliberate_kill(self):
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / 'status'
            proc = self.child('import time; time.sleep(60)')
            client = self.client(ManagedRtpProxy, proc)
            with patch.dict(os.environ, RPTL_EXIT_STATUS = str(status)):
                client._cleanup()
            self.assertEqual(status.read_text(),
              f'{proc.pid} {-signal.SIGKILL} {int(signal.SIGKILL)}\n')
            self.assertIsNone(client.proc)

    def test_killing_signal_survives_escalation(self):
        # The runner sent TERM, then escalated to KILL, and the reap reports
        # death from the original TERM: a delayed reap of a zombie, for which
        # sending the KILL still succeeded. Both outcomes of the escalation
        # must read as intentional, i.e. rc equals the negated reported
        # signal.
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / 'status'
            proc = self.trapping_child(directory)
            mp = ManagedProcess.from_proc('escalation', proc)
            with patch.dict(os.environ, RPTL_EXIT_STATUS = str(status)):
                mp.signal(signal.SIGTERM)
                with mp._signal_lock:
                    # The escalation: SIGKILL was sent to an already dead
                    # child, so it was recorded, but the child died of the
                    # original SIGTERM. The state is set by hand rather than
                    # through signal(): a real SIGKILL would let the reaper
                    # race the injected _got_exit below.
                    mp.expected_signal = signal.SIGKILL
                    mp.signals_sent.add(signal.SIGKILL)
                mp._got_exit(-signal.SIGTERM)
            self.assertEqual(status.read_text(),
              f'{proc.pid} {-signal.SIGTERM} {int(signal.SIGTERM)}\n')

    def test_external_kill_is_not_reported_as_intentional(self):
        # The child dies of a SIGKILL the runner never sent. The last signal
        # the runner sent is reported, so the harness check
        # (rc < 0 and rc != -signal) still flags it.
        with tempfile.TemporaryDirectory() as directory:
            status = Path(directory) / 'status'
            proc = self.trapping_child(directory)
            mp = ManagedProcess.from_proc('external-kill', proc)
            with patch.dict(os.environ, RPTL_EXIT_STATUS = str(status)):
                mp.signal(signal.SIGTERM)
                mp._got_exit(-signal.SIGKILL)
            self.assertEqual(status.read_text(),
              f'{proc.pid} {-signal.SIGKILL} {int(signal.SIGTERM)}\n')


class ManagedInstanceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix = 'rptl-instance-test.')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.proxy = self.root / 'proxy'
        self.proxy.write_text(f'#!{sys.executable}\n' + '''import os, resource, signal, time
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
mode = os.environ['PROXY_TEST_MODE']
if mode == 'crash':
    os.kill(os.getpid(), signal.SIGSEGV)
elif mode == 'fail':
    raise SystemExit(7)
elif mode == 'hang':
    signal.signal(signal.SIGTERM, lambda *a: None)
    time.sleep(60)
else:
    time.sleep(60)
''')
        self.proxy.chmod(0o755)

    def script(self, transport, commands, mode = 'wait'):
        script = self.root / 'test.rptl'
        script.write_text(f'socket rtpp: {transport}:\n' + commands)
        status = self.root / 'status'
        status.unlink(missing_ok = True)
        result = run([sys.executable,
          str(Path(__file__).with_name('rptl_run.py').resolve()),
          '-s', str(script), '-D', f'RTPPROXY_BIN={self.proxy}'],
          cwd = self.root, env = dict(os.environ,
            PROXY_TEST_MODE = mode, RPTL_EXIT_STATUS = str(status)),
          text = True, capture_output = True, timeout = 30)
        statuses = [list(map(int, line.split()))
          for line in status.read_text().splitlines()]
        return result, statuses

    def test_kill_wait_and_reuse_instance_name(self):
        for transport in ('stdio', 'udp'):
            with self.subTest(transport = transport):
                result, statuses = self.script(transport, '''.kill: rtpp TERM
.wait: rtpp 5 -> RC
.spawn: exec true -> rtpp
.wait: rtpp 5
''')
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("'RC': '-15'", result.stdout)
                self.assertEqual(len(statuses), 2)
                self.assertEqual(statuses[0][1:], [-signal.SIGTERM, signal.SIGTERM])
                self.assertEqual(statuses[1][1:], [0, 0])

    def test_wait_validates_or_captures_instance_exit(self):
        for transport in ('stdio', 'udp'):
            for mode, rc in (('crash', -signal.SIGSEGV), ('fail', 7)):
                for capture in (False, True):
                    with self.subTest(transport = transport, mode = mode,
                      capture = capture):
                        command = '.wait: rtpp 5' + (' -> RC' if capture else '')
                        result, statuses = self.script(transport, command, mode)
                        self.assertEqual(result.returncode == 0, capture, result.stderr)
                        self.assertEqual(statuses[0][1:], [rc, 0])
                        if capture:
                            self.assertIn(f"'RC': '{rc}'", result.stdout)

    def test_crash_is_recorded_when_command_fails_before_wait(self):
        for transport in ('stdio', 'udp'):
            with self.subTest(transport = transport):
                result, statuses = self.script(transport,
                  'rtpp: V\n.wait: rtpp 5\n', 'crash')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(statuses[0][1:], [-signal.SIGSEGV, 0])

    def test_stopped_instance_is_killed_after_the_term_window(self):
        # A live instance and a spawned process that ignore SIGTERM are
        # collected on script failure: the runner waits out the TERM window,
        # escalates to SIGKILL, and both forced terminations read as
        # intentional.
        for transport in ('stdio', 'udp'):
            with self.subTest(transport = transport):
                result, statuses = self.script(transport,
                  '.spawn: trap : TERM; while :; do sleep 1; done -> HANG\n'
                  'rtpp: V\n', 'hang')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(statuses), 2)
                for entry in statuses:
                    self.assertEqual(entry[1:],
                      [-signal.SIGKILL, signal.SIGKILL])


if __name__ == '__main__':
    unittest.main()
