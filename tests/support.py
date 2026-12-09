"""Real subprocess supervision and an independent reference model."""
import array
import hashlib
import json
import os
import platform
import signal
import socket
import shutil
import sys
import tempfile
import time

from patricia.protocol import PipeStream, exchange


PYTHON = sys.executable or shutil.which("python3") or os.readlink("/proc/self/exe")


def wait_for(test, seconds=8):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = test()
        if value:
            return value
        time.sleep(0.005)
    raise AssertionError('condition missed its deadline')


def transport():
    try:
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
    except PermissionError:
        return 'inherited-pipes'
    return 'tcp-loopback'


def connect(target):
    if isinstance(target, int):
        return socket.create_connection(('127.0.0.1', target), timeout=5)
    server_read, client_write = os.pipe()
    client_read, server_write = os.pipe()
    try:
        rights = array.array('i', [server_read, server_write])
        target.sendmsg([b'+'], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, rights)])
    except BaseException:
        os.close(client_read)
        os.close(client_write)
        raise
    finally:
        os.close(server_read)
        os.close(server_write)
    return PipeStream(client_read, client_write)


def request(target, obj):
    with connect(target) as stream:
        return exchange(stream, obj)


class Service:
    def __init__(self, path, gates=None, budget=None, expect=True):
        self.path, self.gates = path, gates
        self.pid = None
        self.stdout = tempfile.TemporaryFile()
        self.stderr = tempfile.TemporaryFile()
        cmd = [PYTHON, '-B', '-m', 'patricia', 'serve', '--data-dir', str(path), '--port', '0']
        if budget:
            cmd.extend(['--budget', str(budget)])
        self.cmd = cmd
        env = dict(os.environ)
        env.pop('PATRICIA_TEST_GATES', None)
        if gates:
            gates.mkdir(exist_ok=True)
            env['PATRICIA_TEST_GATES'] = str(gates)
        actions = [(os.POSIX_SPAWN_DUP2, self.stdout.fileno(), 1),
                   (os.POSIX_SPAWN_DUP2, self.stderr.fileno(), 2)]
        self.transport = transport()
        self.broker = None
        listener = None
        if self.transport == 'inherited-pipes':
            self.broker, listener = socket.socketpair(type=socket.SOCK_DGRAM)
            cmd.extend(['--accept-fd', '100'])
            actions.append((os.POSIX_SPAWN_DUP2, listener.fileno(), 100))
        try:
            self.pid = os.posix_spawn(PYTHON, cmd, env, file_actions=actions)
        finally:
            if listener is not None:
                listener.close()
        self.result = None
        if expect:
            try:
                def line():
                    raw = os.pread(self.stdout.fileno(), 8192, 0)
                    if b'\n' in raw:
                        return json.loads(raw.splitlines()[0])
                    if self.poll():
                        raise AssertionError(self.result)
                    return None
                ready = wait_for(line, 15)
                assert ready['event'] == 'ready' and ready['pid'] == self.pid, ready
                assert ready['transport'] == self.transport
                self.port = ready['port']
                self.target = self.broker if self.broker is not None else self.port
            except BaseException:
                self.close(signal.SIGKILL)
                raise

    def poll(self):
        if self.result is not None:
            return self.result
        pid, status, usage = os.wait4(self.pid, os.WNOHANG)
        if not pid:
            return None
        self.result = {'pid': pid, 'exit': os.waitstatus_to_exitcode(status),
                       'peak_rss_kib': usage.ru_maxrss / (1024 if platform.system() == 'Darwin' else 1),
                       'command': self.cmd, 'transport': self.transport}
        if self.broker is not None:
            self.broker.close()
        for name in ('stdout', 'stderr'):
            file = getattr(self, name)
            file.seek(0)
            self.result[name] = file.read().decode(errors='replace')
            file.close()
        print('service ' + json.dumps(self.result), flush=True)
        return self.result

    def close(self, sig=signal.SIGTERM, seconds=13):
        if not self.poll() and sig is not None:
            # Never let a parked test gate turn a graceful shutdown into a watchdog kill.
            if self.gates is not None and self.gates.exists():
                for marker in self.gates.glob('*.release'):
                    marker.touch()
            os.kill(self.pid, sig)
        try:
            return wait_for(self.poll, seconds)
        except AssertionError:
            os.kill(self.pid, signal.SIGKILL)
            wait_for(self.poll)
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def call(self, op, **kwargs):
        return request(self.target, dict(kwargs, op=op))

    def good(self, op, **kwargs):
        reply = self.call(op, **kwargs)
        assert reply['ok'], reply
        return reply

    def arm(self, name):
        for suffix in ('hit', 'release'):
            (self.gates / f'{name}.{suffix}').unlink(missing_ok=True)
        (self.gates / f'{name}.arm').touch()

    def hit(self, name):
        wait_for((self.gates / f'{name}.hit').exists)

    def release(self, name):
        (self.gates / f'{name}.release').touch()

    def await_job(self, token):
        def done():
            job = self.good('status')['compaction']
            assert job['id'] == token
            return job if job['status'] != 'running' else None
        return wait_for(done, 12)

    def start_verify(self):
        reply = self.good('verify')
        assert reply['status'] == 'running', reply
        return reply

    def await_verify(self):
        def settled():
            report = self.good('verify_status')
            assert report['active'] is not None
            return report if not report['active'] else None
        return wait_for(settled, 15)

    def wait_verify_progress(self):
        def touched():
            report = self.good('verify_status')
            return report if report['active'] and report['pages_checked'] else None
        return wait_for(touched, 10)


def key(bits):
    count = (len(bits) + 7) // 8
    number = int(bits or '0', 2) << (count * 8 - len(bits))
    return {'bits': len(bits), 'hex': number.to_bytes(count, 'big').hex()}


def operation(action, bits, payload=''):
    obj = {'op': action, 'prefix': key(bits)}
    if action != 'delete':
        obj['payload'] = payload
    return obj


def answer(model, op, query, limit=64):
    if op == 'scan':
        matches = sorted(bits for bits in model if bits.startswith(query))[:limit]
    else:
        matches = sorted((bits for bits in model if query.startswith(bits)), key=len)
        if op == 'longest':
            matches = matches[-1:]
    return [{'prefix': key(bits), 'payload': model[bits]} for bits in matches]


def hashes(path):
    return {file.name: hashlib.sha256(file.read_bytes()).hexdigest() for file in path.iterdir()}
