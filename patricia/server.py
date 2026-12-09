"""Bounded loopback service and independent shutdown monitor."""
from dataclasses import dataclass, field
from pathlib import Path
import json
import os
import queue
import select
import signal
import socket
import sys
import threading
import time
import traceback

from .protocol import PipeListener, REQUEST, RESPONSE, receive, send
from .store import Damage, Store
from .tree import Reject

READS = {'longest', 'chain', 'scan', 'quota_query'}


def error(code, detail=None):
    reply = {'ok': False, 'error': code}
    if detail is not None:
        reply['detail'] = detail
    return reply


def test_hook():
    directory = os.environ.get('PATRICIA_TEST_GATES')
    if directory is None:
        return lambda name: None
    directory = Path(directory)

    def pause(name):
        if (directory / (name + '.observe')).exists():
            with (directory / (name + '.seen')).open('ab', buffering=0) as file:
                file.write(b'1')
        if (directory / (name + '.error')).exists():
            (directory / (name + '.error')).unlink()
            raise OSError('injected I/O error at ' + name)
        if not (directory / (name + '.arm')).exists():
            return
        try:
            (directory / (name + '.arm')).unlink()
        except FileNotFoundError:
            return
        (directory / (name + '.hit')).touch()
        until = time.monotonic() + 30
        while time.monotonic() < until and not (directory / (name + '.release')).exists():
            time.sleep(0.005)
    return pause


class Watchdog:
    def __init__(self, accept_fd):
        read, self.write = os.pipe()
        parent = os.getpid()
        self.pid = os.fork()
        if self.pid == 0:
            os.close(self.write)
            if accept_fd is not None:
                os.close(accept_fd)
            try:
                if os.read(read, 1):
                    deadline = time.monotonic() + 10
                    while True:
                        ready, _, _ = select.select([read], [], [], max(0, deadline - time.monotonic()))
                        if not ready:
                            if os.getppid() == parent:
                                os.kill(parent, signal.SIGKILL)
                            break
                        if not os.read(read, 4096):
                            break
            finally:
                os._exit(0)
        os.close(read)
        self.armed = False

    def arm(self):
        if not self.armed:
            self.armed = True
            os.write(self.write, b'x')

    def close(self):
        os.close(self.write)
        os.waitpid(self.pid, 0)


@dataclass
class Work:
    req: dict
    deadline: float
    state: object = None
    done: threading.Event = field(default_factory=threading.Event)
    reply: object = None


class Server:
    def __init__(self, args, monitor):
        self.stop = threading.Event()
        self.monitor = monitor
        self.hook = test_hook()
        self.lock = threading.Lock()
        self.sockets = set()
        self.clients = set()
        self.pending = queue.Queue(maxsize=16)
        self.store = Store(args.data_dir, args.budget, self.hook, self.halt)
        self.workers = []

    def halt(self, *_):
        self.monitor.arm()
        self.stop.set()

    def check(self, deadline):
        if self.stop.is_set():
            raise Reject('shutting_down')
        if time.monotonic() >= deadline:
            raise Reject('processing_timeout')

    def failure(self):
        traceback.print_exc(file=sys.stderr)
        self.store.fail()

    def release(self, state):
        if state is not None:
            with self.store.guard:
                self.store.unpin(state)

    def worker(self):
        while True:
            try:
                task = self.pending.get(timeout=0.05)
            except queue.Empty:
                # Serialize the last queue check with admission. A client may
                # have checked stop before shutdown and still be enqueuing.
                with self.lock:
                    if self.stop.is_set() and self.pending.empty():
                        return
                continue
            try:
                self.check(task.deadline)

                def check():
                    self.check(task.deadline)

                if task.state is not None:
                    self.hook('active_read')
                    result = self.store.query(task.req, task.state, check)
                else:
                    result = self.store.control(task.req, check, self.stop)
                task.reply = {'ok': True, **result}
            except Reject as exc:
                task.reply = error(exc.code, exc.detail)
            except Exception:
                self.failure()
            finally:
                try:
                    self.release(task.state)
                except Exception:
                    self.failure()
                task.done.set()

    def client(self, sock, accepted):
        try:
            # One request per connection provides a fixed lifetime and an unambiguous EOF.
            try:
                req = receive(sock, REQUEST, accepted + 3)
                if not isinstance(req, dict) or not isinstance(req.get('op'), str):
                    raise ValueError('expected a request object')
                task = Work(req, time.monotonic() + 10)
                if req['op'] in READS:
                    try:
                        task.state = self.store.admit(req)
                    except (OSError, Damage):
                        self.failure()
                        return
                queued = False
                try:
                    with self.lock:
                        if self.stop.is_set():
                            raise Reject('shutting_down')
                        self.pending.put_nowait(task)
                        queued = True
                    self.hook('request_enqueued')
                except queue.Full:
                    raise Reject('queue_full') from None
                finally:
                    if not queued:
                        self.release(task.state)
                if not task.done.wait(max(0, task.deadline - time.monotonic())):
                    # A writer may already be in its irrevocable disk commit.
                    return
                reply = task.reply
            except Reject as exc:
                reply = error(exc.code)
            except (ValueError, RecursionError):
                reply = error('bad_request')
            except TimeoutError:
                reply = error('receive_timeout')
            if reply is not None and not self.stop.is_set():
                send(sock, reply, RESPONSE, time.monotonic() + 3)
        except (OSError, EOFError):
            pass
        except Exception:
            self.failure()
        finally:
            with self.lock:
                self.sockets.discard(sock)
                self.clients.discard(threading.current_thread())
                sock.close()

    def run(self, port, accept_fd):
        try:
            endpoint = socket.socket() if accept_fd is None else PipeListener(accept_fd)
            with endpoint as listener:
                if accept_fd is None:
                    listener.bind(('127.0.0.1', port))
                    listener.listen(16)
                    listener.settimeout(0.1)
                    port = listener.getsockname()[1]
                else:
                    port = None
                for _ in range(4):
                    worker = threading.Thread(target=self.worker, daemon=True)
                    worker.start()
                    self.workers.append(worker)
                print(json.dumps({'event': 'ready', 'port': port, 'pid': os.getpid(),
                                  'transport': 'tcp-loopback' if accept_fd is None else 'inherited-pipes'}), flush=True)
                while not self.stop.is_set():
                    try:
                        self.store.expire()
                        sock, _ = listener.accept()
                    except socket.timeout:
                        continue
                    with self.lock:
                        if self.stop.is_set() or len(self.sockets) >= 16:
                            sock.close()
                            continue
                        client = threading.Thread(target=self.client, args=(sock, time.monotonic()), daemon=True)
                        self.sockets.add(sock)
                        self.clients.add(client)
                        client.start()
        finally:
            self.halt()
            with self.lock:
                for sock in self.sockets:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                clients = tuple(self.clients)
            for thread in self.workers + list(clients):
                thread.join()
            if self.store.job_thread is not None:
                self.store.job_thread.join()
            os.close(self.store.fd)
        return 1 if self.store.broken else 0


def serve(args):
    monitor = Watchdog(args.accept_fd)
    server = None

    def stop(*_):
        monitor.arm()
        if server is not None:
            server.stop.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server = Server(args, monitor)
        if monitor.armed:
            os.close(server.store.fd)
            return 0
        return server.run(args.port, args.accept_fd)
    except (OSError, Damage, ValueError, RecursionError) as exc:
        code = 'directory_locked' if isinstance(exc, BlockingIOError) else 'recovery_or_service_failure'
        print(json.dumps({'event': 'failed', 'error': code, 'detail': str(exc)}), file=sys.stderr, flush=True)
        return 1
    finally:
        monitor.close()
