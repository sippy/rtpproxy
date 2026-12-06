import sys, os, getopt, shlex, signal, tempfile, shutil
from collections import deque
from socket import socket, socketpair, AF_UNIX, AF_INET, AF_INET6, \
  SOCK_DGRAM, SOCK_STREAM, SHUT_RDWR
from subprocess import Popen, TimeoutExpired, DEVNULL, PIPE
from threading import Lock

from parsimonious.grammar import Grammar
from parsimonious.nodes import Node, NodeVisitor
from sippy.Rtp_proxy.Client.stream import Rtp_proxy_client_stream
from sippy.Rtp_proxy.Client.Worker.internal import RTPPLWorker_internal

# Define the grammar for the DSL syntax
grammar = Grammar(
    r"""
    program = ws? stmt (ws stmt)* ws?
    stmt = comment / socket / command
    comment = ~r"#[^\r\n]*"
    socket = "socket" ws name ":" ws address (ws1 socket_params)? (ws1 arr ws logfile)?
    command = cmd_name ":" ws action (ws output_spec)?
    name = ~r"[.]?\w+"
    cmd_name = ~r"[.]?\w+|%%\w+%%"
    output_spec = arr ws (trans_spec / var_name)
    var_name = ~r"(?:\w|%%\w+%%)+"
    trans_spec = func_name obra func_arg (comm ws func_arg)* cbra
    func_arg = ~r"[^,)]+"
    func_name = ~r"\w+"
    socket_params = param (ws1 param)*
    param = ~r"(?!->)\S+"
    address = ~r"\S+"
    logfile = ~r"\S+"
    action = ~r"(.(?!->))*"
    ws = ~r"\s*"
    ws1 = ~r"[ \t]+"
    arr = "->"
    comm = ","
    obra = "("
    cbra = ")"
    """
)

class CommandRunner():
    rc = None
    name: str
    spath: str
    outfile: str
    proc = None
    # Set when a command has not been replied to in time, its client worker
    # is then likely to stay blocked waiting for that reply
    stuck = False

    def __init__(self, instance_name, socket_name, outfile, params, variables):
        from sippy.Rtp_proxy.client import Rtp_proxy_client
        self.name = instance_name
        rtpproxy_bin = variables.get('RTPPROXY_BIN', 'rtpproxy')
        rtpproxy_stderr = variables.get('RTPPROXY_STDERR')
        if socket_name == 'stdio:':
            self.rc = StdioRtpProxyClient(params, rtpproxy_bin = rtpproxy_bin,
              rtpproxy_stderr = rtpproxy_stderr, instance_name = self.name)
            self.proc = self.rc.proc
        elif socket_name in ManagedRtpProxy.ctypes:
            self.rc = ManagedRtpProxy(socket_name, params, rtpproxy_bin = rtpproxy_bin,
              rtpproxy_stderr = rtpproxy_stderr, instance_name = self.name)
            self.proc = self.rc.proc
            socket_name = self.rc.spath
        else:
            self.rc = Rtp_proxy_client({'_sip_address': '127.0.0.1'}, spath = socket_name,
              nworkers = 4, no_version_check = True)
        self.spath = socket_name
        # Read-only attributes available to the script as %%NAME.ATTR%%
        self.attrs = {'CTRL': socket_name}
        if isinstance(self.rc, ManagedRtpProxy) and self.rc.port is not None:
            self.attrs['CTRL_HOST'] = self.rc.host
            self.attrs['CTRL_PORT'] = str(self.rc.port)
        if self.proc is not None:
            self.attrs['PID'] = str(self.proc.pid)
        self.outfile = outfile
        if outfile:
            self._outfd = open(outfile, 'w')

    def log(self, response):
        if not self.outfile:
            return
        self._outfd.write(response + '\n')
        self._outfd.flush()

    def shutdown(self, check_exit = True):
        if self.rc is None:
            return
        rc, self.rc = self.rc, None
        if isinstance(rc, (StdioRtpProxyClient, ManagedRtpProxy)):
            rc.shutdown(abandon = self.stuck, check_exit = check_exit)
        elif not self.stuck:
            # Worker threads are daemons, so a stuck client can be left as is
            rc.shutdown()

class StdioRtpProxyClient(Rtp_proxy_client_stream):
    def __init__(self, extra_args, nworkers = 1, rtpproxy_bin = None,
      rtpproxy_stderr = None, instance_name = None):
        if rtpproxy_bin is None:
            rtpproxy_bin = 'rtpproxy'
        self.instance_name = instance_name
        self.worker_class = RTPPLWorker_internal
        cmd = [rtpproxy_bin, '-f', '-s', 'stdio:'] + list(extra_args)
        parent_sock, child_sock = socketpair()
        self._stdio_sock = parent_sock
        self._stderr = None
        try:
            if rtpproxy_stderr is not None:
                self._stderr = open(rtpproxy_stderr, 'w')
            self.proc = Popen(cmd, stdin = child_sock, stdout = child_sock,
              stderr = self._stderr, close_fds = True)
            self.process = ManagedProcess.from_proc(instance_name, self.proc)
            child_sock.close()
            super().__init__({'_sip_address': '127.0.0.1'}, address = parent_sock,
              bind_address = None, nworkers = nworkers, family = AF_UNIX)
        except Exception:
            parent_sock.close()
            child_sock.close()
            if hasattr(self, 'proc') and self.proc is not None:
                self.process.signal(signal.SIGKILL)
                self.process.wait()
            if self._stderr is not None:
                self._stderr.close()
                self._stderr = None
            raise

    def shutdown(self, abandon = False, check_exit = True):
        proc_rc = None
        if self._stdio_sock is not None:
            try:
                # Wake up the worker if it is blocked waiting for a reply
                self._stdio_sock.shutdown(SHUT_RDWR)
            except OSError:
                pass
            self._stdio_sock.close()
            self._stdio_sock = None
        try:
            if not abandon:
                super().shutdown()
        finally:
            if self.proc is not None:
                try:
                    # EOF on the control socket makes rtpproxy exit by itself
                    proc_rc = self.process.wait(timeout = 5.0)
                except TimeoutExpired:
                    self.process.signal(signal.SIGTERM)
                    try:
                        proc_rc = self.process.wait(timeout = 5.0)
                    except TimeoutExpired:
                        self.process.signal(signal.SIGKILL)
                        proc_rc = self.process.wait()
                self.proc = None
            if self._stderr is not None:
                self._stderr.close()
                self._stderr = None
        if check_exit and proc_rc is not None and proc_rc != 0:
            raise RuntimeError(
              F'managed rtpproxy instance "{self.instance_name}" exited with return code {proc_rc}')

class ManagedRtpProxy():
    # Managed rtpproxy instance using control socket of the given type, which
    # is created and bound here and passed to it as an inherited descriptor,
    # rtpproxy determines the type from the descriptor
    ctypes = {
      'udp:': (AF_INET, SOCK_DGRAM, '127.0.0.1'),
      'udp6:': (AF_INET6, SOCK_DGRAM, '::1'),
      'tcp:': (AF_INET, SOCK_STREAM, '127.0.0.1'),
      'tcp6:': (AF_INET6, SOCK_STREAM, '::1'),
      'unix:': (AF_UNIX, SOCK_STREAM, None),
      'cunix:': (AF_UNIX, SOCK_STREAM, None),
    }
    proc = None
    client = None
    tmpdir = None
    host = None
    port = None

    def __init__(self, ctype, extra_args, rtpproxy_bin = None,
      rtpproxy_stderr = None, instance_name = None):
        from sippy.Rtp_proxy.client import Rtp_proxy_client
        self.instance_name = instance_name
        family, stype, host = self.ctypes[ctype]
        self._stderr = None
        csock = socket(family, stype)
        try:
            if family == AF_UNIX:
                # Relative to keep it within the sun_path length limit
                self.tmpdir = tempfile.mkdtemp(prefix = '.rptl_', dir = '.')
                path = os.path.join(os.path.relpath(self.tmpdir), 'ctrl.sock')
                csock.bind(path)
                self.spath = f'{ctype}{path}'
            else:
                csock.bind((host, 0))
                self.host, self.port = host, csock.getsockname()[1]
                self.spath = f'{ctype}{host}:{self.port}'
            if stype == SOCK_STREAM:
                csock.listen(32)
            if rtpproxy_stderr is not None:
                self._stderr = open(rtpproxy_stderr, 'w')
            cmd = [rtpproxy_bin, '-f', '-s', f'fd:{csock.fileno()}'] + \
              list(extra_args)
            # Keep stdout of the runner itself clean
            out = self._stderr if self._stderr is not None else sys.stderr
            self.proc = Popen(cmd, stdin = DEVNULL, stdout = out,
              stderr = self._stderr, pass_fds = (csock.fileno(),))
            self.process = ManagedProcess.from_proc(instance_name, self.proc)
            csock.close()
            self.client = Rtp_proxy_client({'_sip_address': '127.0.0.1'},
              spath = self.spath, nworkers = 1, no_version_check = True)
        except Exception:
            csock.close()
            self._cleanup()
            raise

    def send_command(self, *args, **kwargs):
        return self.client.send_command(*args, **kwargs)

    def _cleanup(self):
        if self.proc is not None:
            self.process.signal(signal.SIGKILL)
            self.process.wait()
            self.proc = None
        if self._stderr is not None:
            self._stderr.close()
            self._stderr = None
        if self.tmpdir is not None:
            shutil.rmtree(self.tmpdir, ignore_errors = True)
            self.tmpdir = None

    def shutdown(self, abandon = False, check_exit = True):
        proc_rc = None
        try:
            if self.client is not None:
                if not abandon:
                    self.client.shutdown()
                self.client = None
        finally:
            if self.proc is not None:
                self.process.signal(signal.SIGTERM)
                try:
                    proc_rc = self.process.wait(timeout = 5.0)
                except TimeoutExpired:
                    self.process.signal(signal.SIGKILL)
                    proc_rc = self.process.wait()
                self.proc = None
            self._cleanup()
        if check_exit and proc_rc is not None and proc_rc != 0:
            raise RuntimeError(
              F'managed rtpproxy instance "{self.instance_name}" exited with return code {proc_rc}')

class ManagedProcess():
    # Shared handle for spawned commands and native managed instances.
    # Spawned commands have their own process group and collected stdout.
    name: str
    cmdline: str
    lines: deque
    rc = None
    on_update = None

    def __init__(self, name, cmdline, python_script = False):
        self.name = name
        self.cmdline = cmdline
        if python_script:
            argv = shlex.split(cmdline)
            if os.environ.get('RPTL_PYSPAWN', '1') == '0':
                # Keep an exec baseline for comparing the prototype.
                cmdline = shlex.join(['exec', sys.executable] + argv)
                self.proc = Popen(['/bin/sh', '-c', cmdline], stdin = DEVNULL,
                  stdout = PIPE, close_fds = True, start_new_session = True)
            else:
                from pyspawn import PythonProcess
                self.proc = PythonProcess(argv)
        else:
            self.proc = Popen(['/bin/sh', '-c', cmdline], stdin = DEVNULL,
              stdout = PIPE, close_fds = True, start_new_session = True)
        self._attach(self.proc, process_group = True)

    @classmethod
    def from_proc(cls, name, proc):
        # Adopt an already launched child whose I/O belongs to its client.
        process = cls.__new__(cls)
        process.name = name
        process.cmdline = shlex.join(proc.args)
        process._attach(proc, process_group = False)
        return process

    def _attach(self, proc, process_group):
        self.proc = proc
        self.pid = proc.pid
        self.process_group = process_group
        self.lines = deque()
        self.rc = None
        self.returncode = None
        self.on_update = None
        self.expected_signal = 0
        self.signals_sent = set()
        self._signal_lock = Lock()
        self.exit_error = None
        from process_io import process_io
        self._done = process_io.register(self)

    def _got_line(self, line):
        self.lines.append(line)
        self._notify()

    def _got_exit(self, rc):
        from sippy.Core.EventDispatcher import ED2
        # This runs when the child is reaped, even after the event loop stops.
        status_path = os.environ.get('RPTL_EXIT_STATUS')
        with self._signal_lock:
            expected_signal = self.expected_signal
            sent_signals = set(self.signals_sent)
        if status_path is not None:
            # A child killed by a signal the runner sent itself is reported
            # with that signal, even when the exit is reaped after an
            # escalation to a further signal. Otherwise the last signal sent
            # by the runner is reported (zero if none), so a death from an
            # external signal never reads as intentional.
            reported = (-rc if rc < 0 and -rc in sent_signals
              else expected_signal)
            try:
                with open(status_path, 'a') as status:
                    status.write(f'{self.pid} {rc} {int(reported)}\n')
            except OSError as ex:
                self.exit_error = ex
        self.returncode = rc
        ED2.callFromThread(self._deliver_exit, rc)

    def _deliver_exit(self, rc):
        # Deliver exit after the stdout callbacks already queued by the reader.
        self.rc = rc
        self._notify()

    def _notify(self):
        if self.on_update is not None:
            self.on_update()

    def signal(self, signum):
        with self._signal_lock:
            if self.proc.returncode is not None:
                return
            try:
                if self.process_group:
                    os.killpg(self.pid, signum)
                else:
                    self.proc.send_signal(signum)
                self.expected_signal = signum
                # send_signal may reap an already dead child without
                # delivering the signal; recording the attempt keeps the
                # intentional-termination rule sound for every death caused
                # by the runner itself.
                self.signals_sent.add(signum)
            except ProcessLookupError:
                pass

    def wait(self, timeout = None):
        if not self._done.wait(timeout):
            raise TimeoutExpired(self.cmdline, timeout)
        if self.exit_error is not None:
            raise self.exit_error
        return self.returncode

    def stop(self):
        self.signal(signal.SIGTERM)
        if not self._done.wait(5.0):
            self.signal(signal.SIGKILL)
            self._done.wait()
        self.wait()

class TransFunction():
    name: str
    args: tuple
    def __init__(self, name, args):
        handlers = {
          'str_split':self.str_split,
          'validate_port':self.validate_port,
          'str_compare':self.str_compare,
          'str_equal':self.str_equal,
          'deref':self.deref,
        }
        self.name = name
        self.args = tuple(args)
        self.handler = handlers[name]

    def str_split(self, srun, res):
        spat, *evars = self.args
        if '\\' in spat:
            spat = spat.encode().decode('unicode_escape')
        res = res.split(spat, len(evars))
        for i, var in enumerate(evars):
            srun.variables[srun.expand_vars(var)] = res[i].strip()

    def str_compare(self, srun, res):
        assert(len(self.args) == 1)
        expected = srun.getvar(srun.expand_vars(self.args[0]))
        if res != expected:
            raise AssertionError(F'"{res}" != "{expected}"')

    def str_equal(self, srun, res):
        assert(len(self.args) == 2)
        expected, output = (srun.expand_vars(arg) for arg in self.args)
        srun.variables[output] = '1' if res == srun.getvar(expected) else '0'

    def deref(self, srun, res):
        # Value is a name of a variable, copy that one
        assert(len(self.args) == 1)
        srun.variables[srun.expand_vars(self.args[0])] = srun.getvar(res)

    def validate_port(self, srun, res):
        ires = int(res)
        assert(ires > 0 and ires <= 65535)
        assert(len(self.args) == 1)
        srun.variables[srun.expand_vars(self.args[0])] = res

class ExceptionInfo():
    exception: Exception
    cmd: CommandRunner
    command: str

class ScriptRunner():
    i_command = 0
    sockets: dict
    procs: dict
    commands: list
    variables: dict
    internal_ops: dict
    ex_info: ExceptionInfo = None
    cur_cmd = None
    cur_command = None
    cmd_tmo = None
    # Default time to wait for a reply from rtpproxy, in seconds
    CMD_TIMEOUT = 2.0

    def __init__(self, commands, variables = None):
        from sippy.Time.Timeout import Timeout
        self.sockets = {}
        self.procs = {}
        self.schedules = []
        self.pending_socket = None
        self.commands = commands
        self.variables = dict(variables) if variables is not None else {}
        self.internal_ops = {
          '.eval':self.handle_eval,
          '.sleep':self.handle_sleep,
          '.echo':self.handle_echo,
          '.include':self.handle_include,
          '.foreach':self.handle_foreach,
          '.exec':self.handle_exec,
          '.spawn':self.handle_spawn,
          '.pyspawn':self.handle_pyspawn,
          '.readline':self.handle_readline,
          '.wait':self.handle_wait,
          '.until':self.handle_until,
          '.kill':self.handle_kill,
          '.close':self.handle_close,
        }
        # Start once the event loop is running, so that breakLoop() works
        Timeout(self.issue_next_cmd, 0.0)

    def fail(self, ex):
        from sippy.Core.EventDispatcher import ED2
        if self.ex_info is not None:
            return
        for frame in self.schedules:
            frame['timer'].cancel()
        if self.cmd_tmo is not None:
            self.cmd_tmo.cancel()
            self.cmd_tmo = None
            self.pending_socket.stuck = True
        ei = ExceptionInfo()
        ei.exception = ex
        ei.cmd = self.cur_cmd
        ei.command = self.cur_command
        self.ex_info = ei
        ED2.breakLoop()

    def guarded(self, func, *args):
        if self.ex_info is not None:
            return
        try:
            func(*args)
        except Exception as ex:
            self.fail(ex)

    def issue_next_cmd(self):
        self.guarded(self._issue_next_cmd)

    def _issue_next_cmd(self):
        from sippy.Core.EventDispatcher import ED2
        while True:
            if self.i_command == len(self.commands):
                if self.schedules:
                    self.finish_schedule_pass()
                    return
                ED2.breakLoop()
                return
            cmd = self.commands[self.i_command]
            self.i_command += 1
            self.cur_cmd = cmd
            self.cur_command = None
            if isinstance(cmd, SocketSpec):
                address = self.expand_vars(cmd.address)
                params = []
                for raw_param in cmd.params:
                    params.extend(shlex.split(self.expand_vars(raw_param)))
                outfile = self.expand_vars(cmd.outfile) if cmd.outfile else None
                if cmd.name in self.procs:
                    raise Exception(F'{cmd.name}: process has been spawned already')
                if cmd.name in self.sockets:
                    self.sockets[cmd.name].shutdown()
                self.sockets[cmd.name] = CommandRunner(cmd.name, address, outfile,
                  params, self.variables)
                continue
            break
        command = self.expand_vars(cmd.action)
        self.cur_command = command
        sname = self.expand_vars(cmd.socket_name)
        if sname.startswith('.'):
            if sname not in self.internal_ops:
                raise Exception(F'{sname}: unknown built-in')
            self.internal_ops[sname](cmd, command)
            return
        if sname not in self.sockets:
            raise Exception(F'{sname}: no such socket')
        socket = self.sockets[sname]
        from sippy.Time.Timeout import Timeout
        timeout = float(self.variables.get('CMD_TIMEOUT', self.CMD_TIMEOUT))
        def on_timeout():
            self.cmd_tmo = None
            socket.stuck = True
            self.fail(TimeoutError(F'no reply from "{sname}" in {timeout} seconds'))
        self.pending_socket = socket
        self.cmd_tmo = Timeout(on_timeout, timeout)
        socket.rc.send_command(command, self.got_result, cmd, command, socket)

    def got_result(self, result, cmd, command, socket, ex=None):
        if self.cmd_tmo is None:
            # Late reply after the timeout
            return
        self.cmd_tmo.cancel()
        self.cmd_tmo = None
        if result is None or ex is not None:
            if ex is None:
                ex = Exception(F'None returned by the proxy "{cmd.socket_name}@{socket.spath}" when executing "{cmd.action}"')
            self.fail(ex)
            return
        self.guarded(self._got_result, result, cmd, socket)

    def _got_result(self, result, cmd, socket):
        socket.log(result)
        if cmd.output_var != None:
            self.setvar(cmd.output_var, result)
        self.issue_next_cmd()

    def getvar(self, name):
        # NAME.ATTR refers to an attribute of socket NAME
        if '.' in name:
            sname, attr = name.split('.', 1)
            if sname not in self.sockets:
                raise Exception(F'{name}: no such socket: {sname}')
            attrs = self.sockets[sname].attrs
            if attr not in attrs:
                raise Exception(F'{name}: socket {sname} has no attribute {attr}, '
                  F'available: {", ".join(sorted(attrs))}')
            return attrs[attr]
        return self.variables[name]

    def expand_vars(self, command):
        orig_command = command
        rval = ''
        while command:
            spos = command.find('%%')
            if spos == -1:
                rval += command
                break
            rval += command[:spos]
            command = command[spos + 2:]
            epos = command.find('%%')
            if epos == -1:
                raise Exception(F'{orig_command}:unbalanced "%%"')
            varname = command[:epos]
            rval += self.getvar(varname)
            command = command[epos + 2:]
        return rval

    def handle_eval(self, cmd, command):
        self.setvar(cmd.output_var, command)
        self.issue_next_cmd()

    def handle_sleep(self, cmd, command):
        from sippy.Time.Timeout import Timeout
        Timeout(self.issue_next_cmd, float(command))

    def handle_foreach(self, cmd, command):
        # .foreach: VAR in VALUE... do FILE
        args = command.split()
        if len(args) < 4 or args[1] != 'in' or args[-2] != 'do':
            raise Exception(F'"{command}": VAR in VALUE... do FILE expected')
        var, values, fname = args[0], args[2:-2], args[-1]
        rules = load_script(os.path.join(cmd.srcdir, fname))
        body = []
        for value in values:
            setter = Command()
            setter.socket_name = '.eval'
            setter.action = value
            setter.output_var = var
            setter.srcdir = cmd.srcdir
            body.append(setter)
            body.extend(rules)
        self.commands[self.i_command:self.i_command] = body
        self.issue_next_cmd()

    def handle_include(self, cmd, command):
        # Paths are relative to the directory of the including script
        spath = os.path.join(cmd.srcdir, command.strip())
        self.commands[self.i_command:self.i_command] = load_script(spath)
        self.issue_next_cmd()

    def _wait_proc(self, mp, check, timeout, what):
        # Call check() each time the process produces a line or exits, until
        # it returns True; fail if timeout expires first. Note that check()
        # proceeds to the next command, which may start waiting on the same
        # process again, so the handler is re-armed only if check() says so.
        from sippy.Time.Timeout import Timeout
        if mp.exit_error is not None:
            raise mp.exit_error
        if check():
            return
        tmo = None
        def on_update():
            mp.on_update = None
            done = True
            try:
                if mp.exit_error is not None:
                    raise mp.exit_error
                done = check()
            finally:
                if not done:
                    mp.on_update = updater
                elif tmo is not None:
                    tmo.cancel()
        def on_timeout():
            mp.on_update = None
            self.fail(TimeoutError(F'timeout waiting for {what} of "{mp.cmdline}"'))
        updater = lambda: self.guarded(on_update)
        mp.on_update = updater
        if timeout is not None:
            tmo = Timeout(on_timeout, timeout)

    def _getproc(self, name):
        if name in self.procs:
            return self.procs[name]
        socket = self.sockets.get(name)
        if socket is not None and socket.proc is not None:
            return socket.rc.process
        raise Exception(F'{name}: no such managed process')

    def _parse_proc_args(self, command):
        args = command.split()
        if len(args) not in (1, 2):
            raise Exception(F'"{command}": NAME [TIMEOUT] expected')
        timeout = float(args[1]) if len(args) == 2 else None
        return (self._getproc(args[0]), timeout)

    def handle_exec(self, cmd, command):
        mp = ManagedProcess(None, command)
        def check():
            if mp.rc is None:
                return False
            if mp.rc != 0:
                for line in mp.lines:
                    sys.stderr.write(line + '\n')
                raise Exception(F'"{command}" exited with return code {mp.rc}')
            output = '\n'.join(mp.lines).strip()
            if cmd.output_var is None:
                if output:
                    sys.stderr.write(output + '\n')
                    sys.stderr.flush()
            else:
                self.setvar(cmd.output_var, output)
            self.issue_next_cmd()
            return True
        self._wait_proc(mp, check, None, 'completion')

    def handle_spawn(self, cmd, command, python_script = False):
        name = cmd.output_var
        if not isinstance(name, str):
            raise Exception('spawn requires "-> NAME" to be specified')
        name = self.expand_vars(name)
        if name in self.procs or name in self.sockets:
            raise Exception(F'{name}: process has been spawned already')
        mp = ManagedProcess(name, command, python_script = python_script)
        self.procs[name] = mp
        self.variables[name] = str(mp.pid)
        self.issue_next_cmd()

    def handle_pyspawn(self, cmd, command):
        self.handle_spawn(cmd, command, python_script = True)

    def handle_readline(self, cmd, command):
        mp, timeout = self._parse_proc_args(command)
        if mp.proc.stdout is None:
            raise Exception(F'{mp.name}: stdout belongs to its control client')
        def check():
            if len(mp.lines) == 0:
                if mp.rc is not None:
                    raise Exception(F'{mp.name}: exited with return code {mp.rc} before printing a line')
                return False
            line = mp.lines.popleft()
            if cmd.output_var is not None:
                self.setvar(cmd.output_var, line)
            self.issue_next_cmd()
            return True
        self._wait_proc(mp, check, timeout, 'output')

    def handle_wait(self, cmd, command):
        mp, timeout = self._parse_proc_args(command)
        def check():
            if mp.rc is None:
                return False
            if mp.name in self.procs:
                del self.procs[mp.name]
            else:
                # The wait below validates (or captures) the exit status.
                self.sockets.pop(mp.name).shutdown(check_exit = False)
            if cmd.output_var is not None:
                self.setvar(cmd.output_var, str(mp.rc))
            elif mp.rc != 0:
                raise Exception(F'{mp.name}: "{mp.cmdline}" exited with return code {mp.rc}')
            self.issue_next_cmd()
            return True
        self._wait_proc(mp, check, timeout, 'exit')

    def handle_kill(self, cmd, command):
        args = command.split()
        if len(args) not in (1, 2):
            raise Exception(F'"{command}": NAME [SIGNAL] expected')
        mp = self._getproc(args[0])
        signum = signal.SIGTERM
        if len(args) == 2:
            sname = args[1].upper()
            if sname.isdigit():
                signum = int(sname)
            else:
                signum = signal.Signals[sname if sname.startswith('SIG') else 'SIG' + sname]
        mp.signal(signum)
        self.issue_next_cmd()

    def handle_until(self, cmd, command):
        # .until: VAR do FILE every INTERVAL TIMEOUT
        from math import isfinite
        from sippy.Time.Timeout import Timeout
        args = command.split()
        if len(args) != 6 or args[1] != 'do' or args[3] != 'every':
            raise ValueError('VAR do FILE every INTERVAL TIMEOUT expected')
        interval, timeout = map(float, args[4:])
        if not all(isfinite(x) and x > 0 for x in (interval, timeout)):
            raise ValueError('until interval and timeout must be positive and finite')
        rules = load_script(os.path.join(cmd.srcdir, args[2]))
        frame = dict(commands=self.commands, index=self.i_command,
          rules=rules, interval=interval, done=args[0])
        self.variables[frame['done']] = '0'

        def on_timeout():
            state = self.getvar(frame['done'])
            self.fail(TimeoutError(F'.until: {command} timed out after '
              F'{timeout} seconds; {frame["done"]}={state!r}; '
              F'last action: {self.cur_command!r}'))

        frame['timer'] = Timeout(lambda: self.guarded(on_timeout), timeout)
        self.schedules.append(frame)
        self.commands, self.i_command = list(rules), 0
        Timeout(self.issue_next_cmd, 0.0)

    def finish_schedule_pass(self):
        from sippy.Time.Timeout import Timeout
        frame = self.schedules[-1]
        if self.getvar(frame['done']) not in ('', '0'):
            frame['timer'].cancel()
            self.schedules.pop()
            self.commands, self.i_command = frame['commands'], frame['index']
            Timeout(self.issue_next_cmd, 0.0)
        else:
            # Discard .include/.foreach expansions from the previous pass.
            self.commands, self.i_command = list(frame['rules']), 0
            Timeout(self.issue_next_cmd, frame['interval'])

    def handle_close(self, cmd, command):
        name = command.strip()
        if name not in self.sockets:
            raise Exception(F'{name}: no such socket')
        self.sockets.pop(name).shutdown()
        self.issue_next_cmd()

    def stop_procs(self):
        leftover = sorted(self.procs.keys())
        for mp in self.procs.values():
            mp.stop()
        self.procs = {}
        return leftover

    def setvar(self, output_var, value):
        if not isinstance(output_var, TransFunction):
            self.variables[self.expand_vars(output_var)] = value
        else:
            try:
                output_var.handler(self, value)
            except Exception as ex:
                raise Exception(F'"{value}" -> {output_var.name}{output_var.args}: failed') from ex

    def handle_echo(self, cmd, command):
        sys.stderr.write(command + '\n')
        sys.stderr.flush()
        self.issue_next_cmd()

class Command():
    socket_name: str
    action: str
    output_var: str = None
    srcdir: str = '.'

    def __str__(self):
        return F'{self.socket_name}: {self.action}'

class SocketSpec():
    name: str
    address: str
    params: list
    outfile: str

    def __init__(self, name, address, params, outfile):
        self.name = name
        self.address = address
        self.params = params
        self.outfile = outfile

    def __str__(self):
        return F'socket {self.name}: {self.address}'

# Define a class to visit the nodes in the parse tree
class DSLVisitor(NodeVisitor):
    def __init__(self, srcdir = '.'):
        self.rules = []
        self.srcdir = srcdir

    def visit_socket(self, node, children):
        _, _, name, _, _, address, params_group, log_group = children
        params = []
        if not isinstance(params_group, Node) and len(params_group) > 0:
            params = self._find_params(params_group) or []
        outfile = None
        if not isinstance(log_group, Node) and len(log_group) > 0:
            outfile = self._find_logfile(log_group)
        self.rules.append(SocketSpec(name.text, address.text, params, outfile))

    def visit_socket_params(self, node, children):
        return node.text.split()

    def _find_params(self, obj):
        if isinstance(obj, list):
            if obj and all(isinstance(x, str) for x in obj):
                return obj
            for item in obj:
                found = self._find_params(item)
                if found is not None:
                    return found
        return None

    def _find_logfile(self, obj):
        if isinstance(obj, Node) and obj.expr_name == 'logfile':
            return obj.text
        if isinstance(obj, list):
            for item in obj:
                found = self._find_logfile(item)
                if found is not None:
                    return found
        return None

    def visit_command(self, node, children):
        cmd = Command()
        socket_name, _, _, action, rest = children
        cmd.socket_name = socket_name.text
        cmd.action = action.text
        cmd.srcdir = self.srcdir
        #print('visit_command', type(rest))
        #print(f"rest: {rest}")

        if not isinstance(rest, Node): # and len(rest) > 0:
            output_spec = rest[0][1]

            var_spec = output_spec[2][0]

            if isinstance(var_spec, TransFunction):
                cmd.output_var = var_spec
            else:
                assert(var_spec.expr_name == 'var_name')
                cmd.output_var = var_spec.text

        self.rules.append(cmd)

    def visit_trans_spec(self, node, children):
        func_name, _, func_arg, *rest = children
        func_args = [func_arg.text]
        if rest:
            for arg_group in rest[0]:
                func_args.append(arg_group[-1].text)
        #print(F'TransFunction({func_name.text}, {func_args})')
        return TransFunction(func_name.text, func_args)

    def generic_visit(self, node, children):
        return children or node

# Define a function to parse the DSL code and return the parse tree
def parse_dsl(dsl_code):
    return grammar.parse(dsl_code)

# Define a function to visit the nodes in the parse tree and execute the DSL commands
def execute_dsl(parse_tree, srcdir = '.'):
    visitor = DSLVisitor(srcdir)
    visitor.visit(parse_tree)
    return visitor.rules

def load_script(spath):
    with open(spath) as f:
        dsl_text = f.read()
    return execute_dsl(parse_dsl(dsl_text), os.path.dirname(spath))

test_dsl = """socket ALICE: /tmp/abc.sock
socket BOB: udp:192.168.221.1:38282
socket CHARLIE: tcp:127.0.0.1:32323 -> CHARLIE.rout
.eval: --CALLID-- -> CALLID
.eval: 0.01 -> ICD
ALICE: U %%CALLID%% 127.0.0.1 12345 from_tag_1 -> PORT
ALICE: U %%CALLID%% 127.0.0.1 12345 from_tag_1 -> str_split(aa, PORT, FOO)
.sleep: %%ICD%%
BOB: U %%CALLID%% 127.0.0.1 54321 from_tag_1 -> PORT_A
.sleep: %%ICD%%
BOB: P[...] %%PORT%% [...]
.sleep: %%ICD%%
BOB: R[...]
.sleep: %%ICD%%
ALICE: L[...] %%PORT_A%% [...] -> PORT
.sleep: %%ICD%%
CHARLIE: U[...] -> PORT_O"""

#ALICE: U %%CALLID%% 127.0.0.1 12345 from_tag_1 -| str_split(aa, PORT, FOO)

def usage(rc = 0):
    sys.stderr.write('usage: rptl_run.py [-s script.rptl] [-S sippy_path] [-D NAME=VALUE ...]\n')
    sys.stderr.flush()
    sys.exit(rc)

if __name__ == '__main__':
    try:
        opts, args = getopt.getopt(sys.argv[1:], 's:S:D:h')
    except getopt.GetoptError:
        usage(2)

    spath = None
    sippy_path = None
    variables = {}
    for o, a in opts:
        if o == '-s':
            spath = a.strip()
            continue
        if o == '-S':
            sippy_path = a.strip()
            continue
        if o == '-D':
            name, sep, value = a.partition('=')
            if not sep or not name:
                usage(2)
            variables[name] = value
            continue
        if o == '-h':
            usage(0)

    if sippy_path != None:
        sys.path.insert(0, sippy_path)

    if spath is not None:
        rs = load_script(spath)
    else:
        rs = execute_dsl(parse_dsl(test_dsl))

    from sippy.Core.EventDispatcher import ED2

    srun = ScriptRunner(rs, variables)
    try:
        ED2.loop()
    finally:
        leftover = srun.stop_procs()
        for socket in srun.sockets.values():
            try:
                socket.shutdown()
            except Exception as ex:
                # Do not let it mask the failure that stopped the script
                if srun.ex_info is None:
                    raise
                sys.stderr.write(F'{socket.name}: {ex}\n')
    if srun.ex_info:
        m = F'Failed action: "{srun.ex_info.cmd}"\n\texpanded: "{srun.ex_info.command}"\n'
        sys.stderr.write(m)
        sys.stderr.flush()
        raise srun.ex_info.exception
    if leftover:
        raise Exception(F'spawned process(es) {", ".join(leftover)} not waited for')
    print(srun.variables)
