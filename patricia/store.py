"""Immutable page segments, a commit WAL, and snapshot lifetime management."""
from collections import Counter, OrderedDict
from dataclasses import asdict, dataclass
from pathlib import Path
import base64
import fcntl
import hashlib
import hmac
import itertools
import json
import os
import re
import secrets
import struct
import threading
import time
import traceback
import zlib

from .tree import Node, Reject, ancestors, edit, encode, payload, prefix, scan

PAGE = 4096
DISK = 256 * 1024 * 1024
META = 4096
WAL_LIMIT = 2 * META
SEGMENTS = 1024
HEADER = struct.Struct('>4sII')
REF = struct.Struct('>16sQ')
GEN = re.compile(r'[0-9a-f]{32}')


class Damage(Exception):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def frame(tag, body):
    size = struct.pack('>I', len(body))
    return HEADER.pack(tag, len(body), zlib.crc32(tag + size + body)) + body


def unpack(data, tag, limit, tail=False):
    if len(data) < HEADER.size:
        if tail and (data.startswith(tag) or tag.startswith(data)):
            if len(data) >= 8 and int.from_bytes(data[4:8], 'big') > limit - HEADER.size:
                raise Damage('invalid partial frame length')
            return None, 0
        raise Damage('short frame header')
    magic, length, crc = HEADER.unpack_from(data)
    if magic != tag or length > limit - HEADER.size:
        raise Damage('invalid frame header')
    end = HEADER.size + length
    if end > len(data):
        if tail:
            return None, 0
        raise Damage('short frame body')
    body = data[HEADER.size:end]
    if zlib.crc32(data[:8] + body) != crc:
        raise Damage('frame checksum mismatch')
    return body, end


def ref_bytes(ref):
    return b'\0' * REF.size if ref is None else REF.pack(bytes.fromhex(ref[0]), ref[1])


def decode_ref(data):
    gen, offset = REF.unpack(data)
    if not any(gen):
        if offset:
            raise Damage('invalid null reference')
        return None
    return gen.hex(), offset


def node_body(node):
    key = encode(node.edge)
    return bytes([key['bits']]) + bytes.fromhex(key['hex']) + b''.join(
        ref_bytes(ref) for ref in (node.value, node.zero, node.one))


def decode_node(body):
    if not body:
        raise Damage('empty node')
    end = 1 + (body[0] + 7) // 8
    if len(body) != end + 3 * REF.size:
        raise Damage('invalid node length')
    try:
        edge = prefix({'bits': body[0], 'hex': body[1:end].hex()})
    except Reject as exc:
        raise Damage('invalid compressed edge') from exc
    refs = [decode_ref(body[i:i+REF.size]) for i in range(end, len(body), REF.size)]
    return Node(edge, *refs)


@dataclass(frozen=True)
class State:
    seq: int
    version: int
    root: tuple | None
    keys: int


def decode_state(obj):
    if not isinstance(obj, dict) or set(obj) != {'seq', 'version', 'root', 'keys'}:
        raise Damage('invalid root record')
    seq, version, keys, root = (obj[k] for k in ('seq', 'version', 'keys', 'root'))
    if (any(type(n) is not int for n in (seq, version, keys))
            or not 0 <= version <= seq < 2**63 or not 0 <= keys <= 32768):
        raise Damage('invalid version or cardinality')
    if seq == 0:
        if root is not None or keys:
            raise Damage('invalid initial root')
    elif (not isinstance(root, list) or len(root) != 2 or not isinstance(root[0], str)
          or not GEN.fullmatch(root[0]) or root[0] == '0'*32
          or type(root[1]) is not int or not 0 <= root[1] < DISK):
        raise Damage('invalid root reference')
    return State(seq, version, tuple(root) if root else None, keys)


def write_all(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise OSError('short write')
        view = view[written:]


class Pages:
    def __init__(self, store, check):
        self.store = store
        self.check = check
        self.nodes = self.values = self.misses = 0

    def get(self, ref, tag):
        self.check()
        key = (ref, tag)
        with self.store.cache_lock:
            cached = self.store.cache.get(key)
            if cached is not None:
                self.store.cache.move_to_end(key)
                return cached
        self.misses += 1
        gen, offset = ref
        with open(self.store.segment(gen), 'rb', buffering=0) as file:
            file.seek(offset)
            header = file.read(HEADER.size)
            if len(header) != HEADER.size:
                raise Damage('missing committed page')
            length = HEADER.unpack(header)[1]
            if length > PAGE - HEADER.size:
                raise Damage('oversized page')
            raw, _ = unpack(header + file.read(length), tag, PAGE)
        result = decode_node(raw) if tag == b'PTN1' else raw
        if tag == b'PTV1' and len(result) > 512:
            raise Damage('oversized stored payload')
        with self.store.cache_lock:
            self.store.cache[key] = result
            if len(self.store.cache) > 1024:
                self.store.cache.popitem(last=False)
        return result

    def node(self, ref):
        if ref is None:
            return Node('')
        if isinstance(ref, Node):
            return ref
        self.nodes += 1
        return self.get(ref, b'PTN1')

    def value(self, ref):
        self.values += 1
        return self.get(ref, b'PTV1')

    def item(self, key, ref):
        return {'prefix': encode(key), 'payload': base64.b64encode(self.value(ref)).decode()}


class AuditPages:
    """Read every page straight from disk; the shared cache can never validate storage."""
    def __init__(self, store, check, visit, progress):
        self.store, self.check, self.visit = store, check, visit
        self.progress = progress
        self.nodes = self.values = 0

    def read_page(self, ref, tag):
        self.check()
        gen, offset = ref
        if gen not in self.store.segments or not 0 <= offset < self.store.segments[gen]:
            raise Damage('reference outside committed segment')
        path = self.store.segment(gen)
        with open(path, 'rb', buffering=0) as file:
            file.seek(offset)
            header = file.read(HEADER.size)
            if len(header) != HEADER.size:
                raise Damage('missing committed page')
            magic, length, _ = HEADER.unpack(header)
            if magic != tag or length > PAGE - HEADER.size:
                raise Damage('invalid page header')
            if offset + HEADER.size + length > self.store.segments[gen]:
                raise Damage('page overruns committed segment')
            # Checksum failures are Damage verdicts; raw OSError stays an
            # inconclusive read so callers never mistake an I/O fault for corruption.
            raw, _ = unpack(header + file.read(length), tag, PAGE)
        self.visit((gen, offset))
        return raw

    def node(self, ref):
        if ref is None:
            return Node('')
        self.nodes += 1
        node = decode_node(self.read_page(ref, b'PTN1'))
        with self.store.guard:
            self.progress['nodes'] += 1
        return node

    def value(self, ref):
        self.values += 1
        raw = self.read_page(ref, b'PTV1')
        if len(raw) > 512:
            raise Damage('oversized stored payload')
        with self.store.guard:
            self.progress['payloads'] += 1
        return raw


class Candidate:
    def __init__(self, store, gen, allowance):
        self.store, self.gen, self.allowance = store, gen, allowance
        self.offset = 0
        self.file = None

    def put(self, tag, body):
        data = frame(tag, body)
        if len(data) > PAGE or self.offset + len(data) > self.allowance:
            raise Reject('capacity')
        offset = self.offset
        self.file.write(data)
        self.offset += len(data)
        return self.gen, offset

    def save(self, node, pages, copy=False):
        pages.check()
        if isinstance(node, tuple):
            if not copy:
                return node
            node = pages.node(node)
        value = node.value
        if isinstance(value, tuple) and copy:
            value = pages.value(value)
        if isinstance(value, bytes):
            value = self.put(b'PTV1', value)
        zero, one = (self.save(child, pages, copy) if child is not None else None
                     for child in (node.zero, node.one))
        return self.put(b'PTN1', node_body(Node(node.edge, value, zero, one)))

    def build(self, root, pages, copy=False):
        with open(self.store.segment(self.gen), 'xb') as self.file:
            ref = self.save(pages.node(root) if root is None else root, pages, copy)
            self.file.flush()
            os.fsync(self.file.fileno())
        self.store.sync_dir()
        return ref


class Store:
    def __init__(self, directory, budget, hook, fatal):
        self.path = Path(directory)
        self.path.mkdir(parents=True, exist_ok=True)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        self.budget, self.hook, self.fatal = budget, hook, fatal
        self.guard = threading.RLock()
        self.writer = threading.Lock()
        self.cache_lock = threading.Lock()
        self.cache = OrderedDict()
        self.views = {}
        self.pins = Counter()
        self.generations = {}
        self.segments = {}
        self.reserved = {}
        self.secret = secrets.token_bytes(32)
        self.job = None
        self.job_thread = None
        self.audit = None
        self.audit_thread = None
        self.quarantined = False
        self.broken = False
        try:
            fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.recover()
        except BaseException:
            os.close(self.fd)
            raise

    def segment(self, gen):
        return self.path / (gen + '.pages')

    def sync_dir(self):
        os.fsync(self.fd)

    def manifest(self, state):
        with open(self.path / 'root.next', 'xb') as file:
            file.write(frame(b'PTR1', canonical(asdict(state))))
            file.flush()
            os.fsync(file.fileno())
        os.replace(self.path / 'root.next', self.path / 'root')
        self.sync_dir()

    def clear_wal(self):
        with open(self.path / 'wal', 'r+b') as file:
            file.truncate(0)
            os.fsync(file.fileno())

    def reachable(self, state):
        pages = Pages(self, lambda: None)
        seen, gens = set(), set()
        count = 0

        def visit(ref, depth, bit=None):
            nonlocal count
            if ref in seen or len(seen) >= 65537:
                raise Damage('invalid node ownership')
            seen.add(ref)
            gens.add(ref[0])
            node = pages.node(ref)
            if bit is None and node.edge or bit is not None and not node.edge.startswith(bit):
                raise Damage('invalid branch edge')
            depth += len(node.edge)
            if depth > 128 or bit is not None and node.value is None and (node.zero is None or node.one is None):
                raise Damage('invalid compression or depth')
            if node.value is not None:
                pages.value(node.value)
                gens.add(node.value[0])
                count += 1
            for child_bit, child in (('0', node.zero), ('1', node.one)):
                if child is not None:
                    visit(child, depth, child_bit)

        if state.root:
            visit(state.root, 0)
        if count != state.keys:
            raise Damage('invalid key count')
        return gens

    def audit_walk(self, state, pages):
        """Validate every reachable node and payload of one committed state from disk."""
        seen = set()
        count = 0

        def visit(ref, depth, bit=None):
            nonlocal count
            if ref in seen or len(seen) >= 65537:
                raise Damage('invalid node ownership')
            seen.add(ref)
            node = pages.node(ref)
            if bit is None and node.edge or bit is not None and not node.edge.startswith(bit):
                raise Damage('invalid branch edge')
            depth += len(node.edge)
            if depth > 128 or bit is not None and node.value is None and (node.zero is None or node.one is None):
                raise Damage('invalid compression or depth')
            if node.value is not None:
                pages.value(node.value)
                count += 1
            for child_bit, child in (('0', node.zero), ('1', node.one)):
                if child is not None:
                    if (not isinstance(child, tuple) or len(child) != 2 or not isinstance(child[0], str)
                            or not GEN.fullmatch(child[0]) or child[0] == '0' * 32
                            or type(child[1]) is not int):
                        raise Damage('invalid child reference')
                    visit(child, depth, child_bit)

        if state.root:
            if (not isinstance(state.root, tuple) or len(state.root) != 2
                    or not GEN.fullmatch(state.root[0]) or state.root[0] == '0' * 32):
                raise Damage('invalid root reference')
            visit(state.root, 0)
        if count != state.keys:
            raise Damage('invalid key count')
        return len(seen), count

    def read_bounded(self, name, limit):
        with open(self.path / name, 'rb') as file:
            data = file.read(limit + 1)
        if len(data) > limit:
            raise Damage(f'oversized {name}')
        return data

    def recover(self):
        names = {file.name for file in self.path.iterdir()}
        for name in names:
            file = self.path / name
            if file.is_symlink() or not file.is_file():
                raise Damage(f'unexpected directory entry: {name}')
            if name in {'root', 'root.next', 'wal'}:
                continue
            if not name.endswith('.pages') or not GEN.fullmatch(name[:-6]):
                raise Damage(f'unexpected file: {name}')
            self.segments[name[:-6]] = file.stat().st_size
        if not names:
            self.state = State(0, 0, None, 0)
            with open(self.path / 'wal', 'xb') as file:
                os.fsync(file.fileno())
            self.manifest(self.state)
            parent_fd = os.open(self.path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(parent_fd)
            finally:
                os.close(parent_fd)
            self.generations[self.state] = set()
            return
        if len(self.segments) > SEGMENTS:
            raise Damage('too many segment files')
        if not {'root', 'wal'} <= names:
            raise Damage('missing root or WAL')
        raw = self.read_bounded('root', META)
        body, end = unpack(raw, b'PTR1', META)
        if end != len(raw):
            raise Damage('trailing manifest bytes')
        state = decode_state(json.loads(body))
        gens = self.reachable(state)
        wal = self.read_bounded('wal', WAL_LIMIT)
        pos = 0
        while pos < len(wal):
            body, used = unpack(wal[pos:], b'PTW1', META, tail=True)
            if body is None:
                break
            record = json.loads(body)
            if not isinstance(record, dict) or set(record) != {'parent', 'commit'}:
                raise Damage('invalid WAL record')
            parent, commit = decode_state(record['parent']), decode_state(record['commit'])
            if (commit.seq != parent.seq + 1 or commit.version not in (parent.version, parent.version + 1)
                    or commit.version == parent.version and commit.keys != parent.keys
                    or commit.root == parent.root or (commit.version == parent.version and parent.root
                                                      and commit.root[0] == parent.root[0])):
                raise Damage('invalid WAL sequence')
            if pos == 0 and commit == state:
                self.reachable(parent)
            elif parent == state:
                state, gens = commit, self.reachable(commit)
            else:
                raise Damage('WAL root mismatch')
            pos += used
        # No mutation until every complete record and every committed root is verified.
        if 'root.next' in names:
            (self.path / 'root.next').unlink()
            self.sync_dir()
        if state != decode_state(json.loads(raw[HEADER.size:])):
            self.manifest(state)
        if wal:
            self.clear_wal()
        self.state = state
        self.generations[state] = gens
        self.collect()

    def fail(self):
        with self.guard:
            self.broken = True
            self.fatal()

    def usage(self):
        paths = list(self.path.iterdir())
        logical = physical = 0
        for file in paths:
            try:
                stat = file.stat()
            except FileNotFoundError:
                continue
            logical += stat.st_size
            physical += stat.st_blocks * 512
        held = sum(max(0, amount - self.segment(gen).stat().st_size)
                   if self.segment(gen).exists() else amount for gen, amount in self.reserved.items())
        return logical, physical, held

    def reserve(self, allowance, headroom=0):
        logical = sum(self.segments.values())
        if len(self.segments) + len(self.reserved) >= SEGMENTS - bool(headroom):
            raise Reject('capacity')
        # Each in-flight candidate owns its metadata allowance as well as its pages.
        if logical + sum(self.reserved.values()) + allowance + 3 * META + headroom > self.budget:
            raise Reject('capacity')
        gen = secrets.token_hex(16)
        self.reserved[gen] = allowance + 2 * META
        return Candidate(self, gen, allowance)

    def collect(self):
        if self.broken:
            return
        alive = {self.state, *self.pins, *(state for state, _ in self.views.values())}
        for state in self.generations.keys() - alive:
            del self.generations[state]
        keep = set(self.reserved)
        for state in alive:
            keep.update(self.generations[state])
        dead = self.segments.keys() - keep
        for gen in dead:
            self.segment(gen).unlink()
            del self.segments[gen]
        if dead:
            with self.cache_lock:
                for key in list(self.cache):
                    if key[0][0] in dead:
                        del self.cache[key]
            self.sync_dir()

    def discard(self, candidate):
        self.segment(candidate.gen).unlink(missing_ok=True)
        self.sync_dir()
        del self.reserved[candidate.gen]

    def publish(self, parent, state, candidate, stage, gens):
        record = frame(b'PTW1', canonical({'parent': asdict(parent), 'commit': asdict(state)}))
        with open(self.path / 'wal', 'ab', buffering=0) as file:
            write_all(file.fileno(), record)
            os.fsync(file.fileno())
        self.hook(stage + '_wal')
        self.manifest(state)
        self.hook(stage + '_rotation')
        self.clear_wal()
        with self.guard:
            self.segments[candidate.gen] = candidate.offset
            del self.reserved[candidate.gen]
            self.generations[state] = gens | {candidate.gen}
            self.state = state
            self.collect()
        # The new root is durable and published to reads; only the reply remains.
        self.hook(stage + '_published')

    def lock_writer(self, check):
        while True:
            check()
            if self.writer.acquire(timeout=0.05):
                return

    @staticmethod
    def compact_bound(keys):
        return (2 * keys + 1) * (HEADER.size + 1 + 16 + 3 * REF.size) + keys * (HEADER.size + 512)

    def start_audit(self, stop):
        with self.guard:
            if self.audit_thread is not None and self.audit_thread.is_alive():
                raise Reject('verify_busy')
            target = self.state
            self.pins[target] += 1
            record = {'id': secrets.token_hex(12), 'status': 'running',
                      'version': target.version, 'sequence': target.seq,
                      'keys_total': target.keys, 'nodes_checked': 0, 'payloads_checked': 0,
                      'pages_checked': 0, 'generations_checked': [], 'detail': None,
                      'found_corrupt': False, 'incomplete': False}
            self.audit = record
            self.audit_thread = threading.Thread(
                target=self.run_audit, args=(target, record, stop), daemon=True)
            self.audit_thread.start()
            return self.audit_snapshot()

    def run_audit(self, target, record, stop):
        def check():
            if stop.is_set() or self.broken:
                raise Reject('cancelled')

        visited = set()
        try:
            self.hook('audit_start')
            progress = {'nodes': 0, 'payloads': 0}

            def visit(page_ref):
                visited.add(page_ref)
                with self.guard:
                    record['pages_checked'] = len(visited)
                    record['generations_checked'] = sorted({ref[0] for ref in visited})
                    record['nodes_checked'] = progress['nodes']
                    record['payloads_checked'] = progress['payloads']
                # Pause after progress is observable so another connection can
                # poll pages_checked while the audit is held inside this window.
                self.hook('audit_page')

            pages = AuditPages(self, check, visit, progress)
            nodes, payloads = self.audit_walk(target, pages)
            with self.guard:
                record['status'] = 'passed'
                record['nodes_checked'] = nodes
                record['payloads_checked'] = payloads
                record['pages_checked'] = len(visited)
                record['generations_checked'] = sorted({ref[0] for ref in visited})
            self.hook('audit_done')
        except Reject:
            with self.guard:
                record['status'] = 'incomplete'
                record['incomplete'] = True
                record['detail'] = 'audit stopped before reaching a conclusion'
        except Damage as exc:
            with self.guard:
                record['status'] = 'corrupt'
                record['found_corrupt'] = True
                record['detail'] = str(exc)
                # Only damage to the state still current stops the healthy write path.
                if self.state == target:
                    self.quarantined = True
        except OSError as exc:
            with self.guard:
                record['status'] = 'incomplete'
                record['incomplete'] = True
                record['detail'] = 'storage error without a damage verdict: ' + str(exc)
        finally:
            with self.guard:
                self.unpin(target)

    def audit_snapshot(self):
        with self.guard:
            if self.audit is None:
                return {'active': False, 'status': 'idle', 'quarantined': self.quarantined,
                        'current_version': self.state.version, 'current_sequence': self.state.seq,
                        'current_checked': False}
            record = dict(self.audit)
            record['active'] = record['status'] == 'running'
            record['quarantined'] = self.quarantined
            record['current_version'] = self.state.version
            record['current_sequence'] = self.state.seq
            # Only a full verdict (pass or confirmed corruption) on exactly this
            # logical version AND physical sequence counts as checked. An old
            # physical state never covers a new one even at the same version.
            record['current_checked'] = (
                record['status'] in ('passed', 'corrupt')
                and record['version'] == self.state.version
                and record['sequence'] == self.state.seq)
            return record

    def batch(self, req, check):
        ops, version = req.get('ops'), req.get('version')
        if type(version) is not int or not 0 <= version < 2**63 or not isinstance(ops, list) or not 1 <= len(ops) <= 32:
            raise Reject('bad_batch')
        with self.guard:
            if self.quarantined:
                raise Reject('index_corrupt')
        operations = []
        for op in ops:
            if not isinstance(op, dict) or op.get('op') not in ('insert', 'replace', 'delete'):
                raise Reject('bad_batch')
            act = op['op']
            operations.append((act, prefix(op.get('prefix')), None if act == 'delete' else payload(op.get('payload'))))
        self.lock_writer(check)
        try:
            check()
            with self.guard:
                parent = self.state
                if parent.version != version:
                    raise Reject('conflict')
                if parent.seq == 2**63 - 1:
                    raise Reject('capacity')
                inherited = self.generations[parent]
            root, keys = parent.root, parent.keys
            pages = Pages(self, check)
            for act, key, value in operations:
                check()
                root = edit(root or Node(''), key, act, value, pages.node, root=True)
                keys += (act == 'insert') - (act == 'delete')
                if keys > 32768:
                    raise Reject('capacity')
            def size(ref):
                if not isinstance(ref, Node):
                    return 0
                value_size = HEADER.size + len(ref.value) if isinstance(ref.value, bytes) else 0
                return (HEADER.size + 1 + (len(ref.edge) + 7) // 8 + 3 * REF.size
                        + value_size + size(ref.zero) + size(ref.one))
            with self.guard:
                candidate = self.reserve(size(root), headroom=self.compact_bound(keys))
            try:
                ref = candidate.build(root, pages)
                self.hook('batch_candidate')
                check()
            except Reject:
                with self.guard:
                    self.discard(candidate)
                raise
            state = State(parent.seq + 1, parent.version + 1, ref, keys)
            self.publish(parent, state, candidate, 'batch', inherited)
            return {'version': state.version}
        except (OSError, Damage):
            self.fail()
            raise
        finally:
            self.writer.release()

    def compact(self, deadline, stopped):
        with self.guard:
            if self.quarantined:
                raise Reject('index_corrupt')
            if self.job_thread is not None and self.job_thread.is_alive():
                raise Reject('compaction_busy')
            self.job = {'id': secrets.token_hex(12), 'status': 'running'}

            def check():
                if time.monotonic() >= deadline or stopped.is_set() or self.broken:
                    raise Reject('cancelled')

            self.job_thread = threading.Thread(target=self.run_compaction, args=(check,), daemon=True)
            self.job_thread.start()
            return dict(self.job)

    def run_compaction(self, check):
        status = 'cancelled'
        candidate = None
        parent = None
        try:
            for _ in range(2):
                check()
                with self.guard:
                    parent = self.state
                    self.pins[parent] += 1
                    if parent.seq == 2**63 - 1:
                        raise Reject('capacity')
                    candidate = self.reserve(self.compact_bound(parent.keys))
                ref = candidate.build(parent.root, Pages(self, check), copy=True)
                self.hook('compact_candidate')
                self.lock_writer(check)
                try:
                    check()
                    if self.state == parent:
                        state = State(parent.seq + 1, parent.version, ref, parent.keys)
                        self.publish(parent, state, candidate, 'compact', set())
                        candidate = None
                        status = 'done'
                        break
                    status = 'compaction_conflict'
                except (OSError, Damage):
                    self.fail()
                    raise
                finally:
                    self.writer.release()
                with self.guard:
                    self.discard(candidate)
                    candidate = None
                    self.unpin(parent)
                    parent = None
        except Reject as exc:
            status = exc.code
        except (OSError, Damage):
            traceback.print_exc()
            status = 'io_failure'
            self.fail()
        finally:
            try:
                with self.guard:
                    if candidate is not None and not self.broken:
                        self.discard(candidate)
                    if parent is not None:
                        self.unpin(parent)
                    self.job['status'] = status
            except OSError:
                self.fail()

    def unpin(self, state):
        self.pins[state] -= 1
        if not self.pins[state]:
            del self.pins[state]
        self.collect()

    def expire(self):
        with self.guard:
            now = time.monotonic()
            expired = [token for token, (_, until) in self.views.items() if until <= now]
            for token in expired:
                del self.views[token]
            if expired:
                self.collect()

    def admit(self, req):
        with self.guard:
            self.expire()
            token = req.get('view')
            if 'view' in req:
                if not isinstance(token, str) or token not in self.views:
                    raise Reject('invalid_view')
                state = self.views[token][0]
            else:
                if req['op'] == 'scan':
                    raise Reject('view_required')
                state = self.state
            self.pins[state] += 1
            return state

    def cursor(self, token, query, key):
        signature = hmac.digest(self.secret, canonical([token, query, key]), 'sha256').hex()
        return key + '.' + signature

    def query(self, req, state, check):
        op = req['op']
        key = prefix(req.get('prefix'))
        pages = Pages(self, check)
        if op == 'scan':
            limit, cursor = req.get('limit', 64), req.get('cursor')
            if type(limit) is not int or not 1 <= limit <= 64:
                raise Reject('bad_limit')
            after = None
            if cursor is not None:
                if not isinstance(cursor, str) or not re.fullmatch(r'[01]{0,128}\.[0-9a-f]{64}', cursor):
                    raise Reject('invalid_cursor')
                after = cursor.split('.')[0]
                if not hmac.compare_digest(cursor, self.cursor(req['view'], key, after)):
                    raise Reject('invalid_cursor')
            found = list(itertools.islice(scan(state.root, key, after, pages.node), limit + 1))
            next_cursor = self.cursor(req['view'], key, found[limit-1][0]) if len(found) > limit else None
            result = {'items': [pages.item(*hit) for hit in found[:limit]], 'cursor': next_cursor}
        else:
            hits = ancestors(state.root, key, pages.node, pages.item, op == 'longest')
            result = {'item': hits[0] if hits else None} if op == 'longest' else {'items': hits}
        return dict(result, version=state.version,
                    access={'nodes': pages.nodes, 'payloads': pages.values, 'cache_misses': pages.misses})

    def control(self, req, check, stop):
        op = req['op']
        if op == 'batch':
            return self.batch(req, check)
        with self.guard:
            check()
            self.expire()
            if op == 'open_view':
                if len(self.views) >= 16:
                    raise Reject('view_capacity')
                token = secrets.token_hex(24)
                self.views[token] = self.state, time.monotonic() + 60
                return {'view': token, 'version': self.state.version}
            if op == 'close_view':
                token = req.get('view')
                if not isinstance(token, str) or token not in self.views:
                    raise Reject('invalid_view')
                del self.views[token]
                self.collect()
                return {}
            if op == 'compact':
                return self.compact(time.monotonic() + 10, stop)
            if op == 'verify':
                return self.start_audit(stop)
            if op == 'verify_status':
                return self.audit_snapshot()
            if op == 'status':
                logical, physical, reserved = self.usage()
                return {'version': self.state.version, 'sequence': self.state.seq, 'keys': self.state.keys,
                        'root_generation': self.state.root[0] if self.state.root else None,
                        'segments': dict(self.segments), 'logical_bytes': logical, 'physical_bytes': physical,
                        'reserved_bytes': reserved, 'budget_bytes': self.budget, 'views': len(self.views),
                        'pinned_reads_and_jobs': sum(self.pins.values()), 'compaction': self.job,
                        'quarantined': self.quarantined, 'verify': self.audit_snapshot()}
            raise Reject('bad_op')
