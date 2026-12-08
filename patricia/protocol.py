"""Length-prefixed UTF-8 JSON for the service and CLI."""
import array
import json
import os
import select
import socket
import struct
import time

REQUEST = 64 * 1024
RESPONSE = 192 * 1024


def strict_json(raw):
    def mapping(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError('duplicate JSON key')
            result[key] = value
        return result

    def constant(value):
        raise ValueError(f'invalid constant {value}')

    return json.loads(raw.decode('utf-8'), object_pairs_hook=mapping, parse_constant=constant)


def remaining(deadline):
    duration = deadline - time.monotonic()
    if duration <= 0:
        raise TimeoutError('deadline elapsed')
    return duration


def exact(sock, count, deadline):
    data = bytearray()
    while len(data) < count:
        sock.settimeout(remaining(deadline))
        part = sock.recv(count - len(data))
        if not part:
            raise EOFError('incomplete frame')
        data.extend(part)
    return bytes(data)


def receive(sock, limit, deadline):
    size, = struct.unpack('>I', exact(sock, 4, deadline))
    if size > limit:
        raise ValueError('frame too large')
    return strict_json(exact(sock, size, deadline))


def send(sock, obj, limit, deadline):
    body = json.dumps(obj, separators=(',', ':'), allow_nan=False).encode()
    if len(body) > limit:
        raise ValueError('frame too large')
    sock.settimeout(remaining(deadline))
    sock.sendall(struct.pack('>I', len(body)) + body)


def request(port, obj):
    with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
        return exchange(sock, obj)


def exchange(stream, obj):
    send(stream, obj, REQUEST, time.monotonic() + 3)
    return receive(stream, RESPONSE, time.monotonic() + 16)


class PipeStream:
    """Framed stream over a pair of inherited, unidirectional pipes."""
    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.timeout = 3
        self.stopped = False
        os.set_blocking(reader, False)
        os.set_blocking(writer, False)

    def settimeout(self, seconds):
        self.timeout = seconds

    def wait(self, fd, reading, deadline):
        while not self.stopped:
            ready = select.select([fd] if reading else [], [] if reading else [fd], [],
                                  min(0.05, remaining(deadline)))
            if ready[0] or ready[1]:
                return
        raise EOFError('stream stopped')

    def recv(self, count):
        until = time.monotonic() + self.timeout
        self.wait(self.reader, True, until)
        return os.read(self.reader, count)

    def sendall(self, data):
        until = time.monotonic() + self.timeout
        view = memoryview(data)
        while view:
            self.wait(self.writer, False, until)
            try:
                view = view[os.write(self.writer, view):]
            except BlockingIOError:
                continue

    def shutdown(self, how):
        if how == socket.SHUT_WR:
            os.close(self.writer)
            self.writer = None
        else:
            self.stopped = True

    def close(self):
        for fd in (self.reader, self.writer):
            if fd is not None:
                os.close(fd)
        self.reader = self.writer = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()


class PipeListener:
    """Accept pipe endpoints from an inherited local supervisor socket."""
    RIGHTS = array.array('i').itemsize * 2

    def __init__(self, fd):
        self.control = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM, 0, fileno=fd)
        self.control.settimeout(0.1)

    def accept(self):
        data, entries, flags, _ = self.control.recvmsg(1, socket.CMSG_SPACE(self.RIGHTS))
        fds = array.array('i')
        for level, code, value in entries:
            if (level, code) == (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                fds.frombytes(value)
        if data == b'+' and len(fds) == 2 and not flags & socket.MSG_CTRUNC:
            for fd in fds:
                os.set_inheritable(fd, False)
            return PipeStream(*fds), None
        for fd in fds:
            os.close(fd)
        raise ValueError('invalid inherited stream')

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.control.close()
