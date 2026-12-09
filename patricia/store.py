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

from .quota import count_usage, over_limits, parse_quotas, quota_entries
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
    quotas: tuple = ()


def decode_quotas(raw):
    if raw is None:
        # Directories written by the pre-quota baseline carry no quota field.
        return ()
    if not isinstance(raw, list) or len(raw) > 16:
        raise Damage('invalid quota configuration')
    quotas = []
    seen = set()
    for item in raw:
        if not isinstance(item, list) or len(item) != 2:
            raise Damage('invalid quota entry')
        bits, limit = item
        if (type(bits) is not str or not re.fullmatch(r'[01]{0,128}', bits)
                or type(limit) is not int or not 0 <= limit <= 32768):
            raise Damage('invalid quota entry')
        if bits in seen:
            raise Damage('duplicate persisted quota prefix')
        seen.add(bits)
        quotas.append((bits, limit))
    return tuple(sorted(quotas))


def decode_state(obj):
    if not isinstance(obj, dict) or not {'seq', 'version', 'root', 'keys'} <= set(obj) \
            or not set(obj) <= {'seq', 'version', 'root', 'keys', 'quotas'}:
        raise Damage('invalid root record')
    seq, version, keys, root = (obj[k] for k in ('seq', 'version', 'keys', 'root'))
    if (any(type(n) is not int for n in (seq, version, keys))
            or not 0 <= version <= seq < 2**63 or not 0 <= keys <= 32768):
        raise Damage('invalid version or cardinality')
    quotas = decode_quotas(obj.get('quotas'))
    if seq == 0:
        if root is not None or keys:
            raise Damage('invalid initial root')
    elif root is None:
        # Quota-only replacements on a tree that is still empty keep the null root.
        if keys != 0:
            raise Damage('invalid root reference')
    elif (not isinstance(root, list) or len(root) != 2 or not isinstance(root[0], str)
          or not GEN.fullmatch(root[0]) or root[0] == '0'*32
          or type(root[1]) is not int or not 0 <= root[1] < DISK):
        raise Damage('invalid root reference')
    return State(seq, version, tuple(root) if root else None, keys, quotas)


def valid_transition(parent, commit):
    """Validate one WAL parent->commit step, including quota-only commits."""
    if commit.seq != parent.seq + 1:
        return False
    if commit.version not in (parent.version, parent.version + 1):
        return False
    if commit.version == parent.version:
        # Compaction republished the same logical state under a new physical root.
        if commit.keys != parent.keys or commit.quotas != parent.quotas:
            return False
        if parent.root is None or commit.root is None:
            return commit.root != parent.root
        return commit.root[0] != parent.root[0]
    # The logical version advanced by exactly one.
    if commit.root == parent.root and commit.keys == parent.keys:
        # Quota-only replacement leaves the tree untouched; the configuration
        # may change, stay identical (re-replacement), or be cancelled to empty.
        return True
    # A data batch moves to a fresh root generation and carries quotas unchanged.
    return commit.root != parent.root and commit.quotas == parent.quotas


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
            if not valid_transition(parent, commit):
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

    def publish_config(self, parent, state):
        """Durably replace the whole quota configuration (a root-only commit).

        The tree root and key count are unchanged; the WAL/root frames carry
        the new State including its quota tuple.
        """
        self.hook('quota_prepare')
        record = frame(b'PTW1', canonical({'parent': asdict(parent), 'commit': asdict(state)}))
        with open(self.path / 'wal', 'ab', buffering=0) as file:
            write_all(file.fileno(), record)
            os.fsync(file.fileno())
        self.hook('quota_wal')
        self.manifest(state)
        self.hook('quota_rotation')
        self.clear_wal()
        with self.guard:
            self.generations[state] = self.generations[parent]
            self.state = state
            self.collect()

    def quota_set(self, req, check):
        version = req.get('version')
        if type(version) is not int or not 0 <= version < 2**63:
            raise Reject('bad_batch', 'expected version must be a non-negative integer')
        quotas = parse_quotas(req.get('quotas'))
        self.lock_writer(check)
        try:
            check()
            with self.guard:
                parent = self.state
                if parent.version != version:
                    raise Reject('conflict')
                if parent.seq == 2**63 - 1:
                    raise Reject('capacity')
            # Occupancy is measured against the committed snapshot named by the
            # expected version; the writer lock makes this and the commit atomic
            # with respect to batches and other quota replacements.
            pages = Pages(self, check)
            used = count_usage(parent.root, quotas, pages.node)
            for index, (bits, limit) in enumerate(quotas):
                if used[index] > limit:
                    row = quota_entries(quotas, used)[index]
                    raise Reject('quota_below_occupancy', {'range': row, 'ranges': [row]})
            state = State(parent.seq + 1, parent.version + 1, parent.root, parent.keys, quotas)
            self.publish_config(parent, state)
            return {'version': state.version, 'quotas': quota_entries(quotas, used)}
        except (OSError, Damage):
            self.fail()
            raise
        finally:
            self.writer.release()

    def lock_writer(self, check):
        while True:
            check()
            if self.writer.acquire(timeout=0.05):
                return

    @staticmethod
    def compact_bound(keys):
        return (2 * keys + 1) * (HEADER.size + 1 + 16 + 3 * REF.size) + keys * (HEADER.size + 512)

    def batch(self, req, check):
        ops, version = req.get('ops'), req.get('version')
        if type(version) is not int or not 0 <= version < 2**63 or not isinstance(ops, list) or not 1 <= len(ops) <= 32:
            raise Reject('bad_batch')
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
            # Quotas are adjudicated against the complete post-batch key set,
            # so adding before deleting inside one batch is allowed.  The
            # reject happens before any candidate is written: the whole batch,
            # including out-of-range edits, is discarded.
            if parent.quotas:
                usage = count_usage(root, parent.quotas, pages.node)
                over = over_limits(parent.quotas, usage)
                if over:
                    raise Reject('quota_exceeded', {'ranges': over})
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
            state = State(parent.seq + 1, parent.version + 1, ref, keys, parent.quotas)
            self.publish(parent, state, candidate, 'batch', inherited)
            return {'version': state.version}
        except (OSError, Damage):
            self.fail()
            raise
        finally:
            self.writer.release()

    def compact(self, deadline, stopped):
        with self.guard:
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
                        state = State(parent.seq + 1, parent.version, ref, parent.keys, parent.quotas)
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
        pages = Pages(self, check)
        if op == 'quota_query':
            # ``state`` is the pinned snapshot for this request (or the current
            # state), so config and every occupancy row share one version.
            used = count_usage(state.root, state.quotas, pages.node)
            return {'version': state.version,
                    'quotas': quota_entries(state.quotas, used),
                    'access': {'nodes': pages.nodes, 'payloads': pages.values,
                               'cache_misses': pages.misses}}
        key = prefix(req.get('prefix'))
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
        if op == 'quota_set':
            return self.quota_set(req, check)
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
            if op == 'status':
                logical, physical, reserved = self.usage()
                return {'version': self.state.version, 'sequence': self.state.seq, 'keys': self.state.keys,
                        'root_generation': self.state.root[0] if self.state.root else None,
                        'segments': dict(self.segments), 'logical_bytes': logical, 'physical_bytes': physical,
                        'reserved_bytes': reserved, 'budget_bytes': self.budget, 'views': len(self.views),
                        'pinned_reads_and_jobs': sum(self.pins.values()), 'compaction': self.job}
            raise Reject('bad_op')
