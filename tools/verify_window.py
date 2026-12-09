#!/usr/bin/env python3
"""Fixed-input window-switch acceptance and resource measurement.

Runs one warmup and three measured rounds of the deterministic 2048-key scenario
through the real service and the public request CLI with a fixed 3,400,000 byte
budget, samples the peak logical length of every managed file across the
advance-10 -> advance-20 interval, checks the 1,350,000 byte post-compaction
checkpoint, verifies all key sequences and fallback semantics against an
independent oracle, and exercises SIGKILL recovery at the new durability
boundaries plus old-format directory opening.

The last stdout line is a single ``systems-window-v1`` JSON report; with
``--report-dir`` the same document is written to ``window.json``.
"""
import argparse
import json
import os
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

from support import PYTHON, Service, key  # noqa: E402
import window_scenario as ws  # noqa: E402

WARMUP = 1
REPETITIONS = 3
WINDOW_KIND = 'systems-window-v1'


def serialized(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def environment():
    limits = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / name
        limits[name] = path.read_text().strip() if path.is_file() else 'unknown'

    def read(name):
        try:
            return int((Path('/sys/fs/cgroup') / name).read_text().strip())
        except (OSError, ValueError):
            return None

    return {'os': platform.system(), 'release': platform.release(),
            'architecture': platform.machine(), 'python': platform.python_version(),
            'cgroup_limits': limits,
            'cgroup_pids_current': read('pids.current'),
            'cgroup_memory_current': read('memory.current'),
            'budget_bytes': ws.BUDGET_BYTES,
            'peak_quota_bytes': ws.PEAK_QUOTA_BYTES,
            'checkpoint_limit_bytes': ws.CHECKPOINT_LOGICAL_LIMIT}


class CliClient:
    """Two logical clients (reader/maintainer), each request is a real CLI process."""

    def __init__(self, port, request_path, role):
        self.port = port
        self.request_path = request_path
        self.role = role
        self.wire_requests = 0
        self.latencies = []
        self.errors = []

    def call(self, obj, timeout=40):
        self.request_path.write_text(json.dumps(obj))
        started = time.perf_counter()
        proc = subprocess.run(
            [PYTHON, '-B', '-m', 'patricia', 'request', '--port', str(self.port),
             '--input', str(self.request_path)],
            capture_output=True, text=True, timeout=timeout, cwd=ROOT)
        latency = time.perf_counter() - started
        self.wire_requests += 1
        self.latencies.append(latency)
        try:
            reply = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise AssertionError(
                f'{self.role}: CLI produced no JSON (rc={proc.returncode}): '
                f'stdout={proc.stdout[:500]!r} stderr={proc.stderr[:800]!r}') from exc
        reply['_cli_rc'] = proc.returncode
        if proc.returncode == 3:
            self.errors.append({'op': obj.get('op'), 'error': reply.get('error'),
                                'detail': reply.get('detail'), 'latency': latency})
        return reply

    def good(self, obj):
        reply = self.call(obj)
        assert reply.get('ok') and reply['_cli_rc'] == 0, (self.role, obj.get('op'), reply)
        return reply


def via_call(client):
    return lambda op, **kwargs: client.call({'op': op, **kwargs})


class DirectorySampler(threading.Thread):
    """Polls the managed directory's logical file-length sum and cgroup usage."""

    def __init__(self, db, interval=0.001):
        super().__init__(daemon=True)
        self.db = db
        self.interval = interval
        self.stop_event = threading.Event()
        self.peak_total = 0
        self.window_peak = 0
        self.window_active = False
        self.pids_peak = 0
        self.memory_peak = 0
        self._tick = 0

    def current_total(self):
        total = 0
        for entry in self.db.iterdir():
            try:
                if entry.is_file():
                    total += entry.stat().st_size
            except FileNotFoundError:
                pass
        return total

    def sample_now(self):
        total = self.current_total()
        if total > self.peak_total:
            self.peak_total = total
        if self.window_active and total > self.window_peak:
            self.window_peak = total
        return total

    def start_window(self):
        self.window_peak = 0
        self.window_active = True
        self.sample_now()

    def stop_window(self):
        self.sample_now()
        self.window_active = False

    def run(self):
        while not self.stop_event.is_set():
            try:
                total = self.current_total()
                if total > self.peak_total:
                    self.peak_total = total
                if self.window_active and total > self.window_peak:
                    self.window_peak = total
                self._tick += 1
                if self._tick % 100 == 0:
                    try:
                        self.pids_peak = max(
                            self.pids_peak,
                            int((Path('/sys/fs/cgroup/pids.current')).read_text()))
                        self.memory_peak = max(
                            self.memory_peak,
                            int((Path('/sys/fs/cgroup/memory.current')).read_text()))
                    except OSError:
                        pass
            except FileNotFoundError:
                pass
            self.stop_event.wait(self.interval)

    def stop(self):
        self.stop_event.set()
        self.join(3)


def await_compaction(client, token, deadline_s=60):
    deadline = time.monotonic() + deadline_s
    while time.monotonic() < deadline:
        status = client.good({'op': 'status'})
        job = status.get('compaction')
        if job and job.get('id') == token and job.get('status') != 'running':
            return job, status
        time.sleep(0.1)
    raise AssertionError(f'compaction {token} did not finish')


def run_round(index, warmup, work_root):
    round_dir = work_root / f'round-{index}'
    round_dir.mkdir(parents=True, exist_ok=True)
    db = round_dir / 'index'
    checks = []

    def check(name, passed, detail=None):
        checks.append({'name': name, 'passed': bool(passed), 'detail': detail})
        assert passed, f'round {index} {name}: {detail}'

    sampler = DirectorySampler(db)
    sampler.start()
    service = Service(db, budget=ws.BUDGET_BYTES)
    reader = CliClient(service.port, round_dir / 'reader-request.json', 'reader')
    maintainer = CliClient(service.port, round_dir / 'maintainer-request.json', 'maintainer')
    row = {'round': index, 'warmup': warmup, 'checks': checks}
    try:
        setup_started = time.perf_counter()
        version = 0
        for batch_index, ops in enumerate(ws.setup_batches()):
            reply = maintainer.good({'op': 'batch', 'version': version, 'ops': ops})
            version = reply['version']
            if batch_index % 16 == 15:
                sampler.sample_now()
        check('64 ascending batches reach version 64', version == 64, version)
        reply = maintainer.good({'op': 'batch', 'version': 64, 'ops': [ws.empty_prefix_op()]})
        check('empty permanent prefix reaches version 65', reply.get('version') == 65, reply)
        version = 65
        status = maintainer.good({'op': 'status'})
        check('initial status tick 0 version 65 keys 2049',
              (status['version'], status['tick'], status['keys']) == (65, 0, ws.N_RECORDS + 1),
              {k: status.get(k) for k in ('version', 'tick', 'keys')})
        row['setup_seconds'] = time.perf_counter() - setup_started

        # Reader opens the v65 view and reads the first page, keeping the cursor.
        view = reader.good({'op': 'open_view'})
        check('reader view pinned at version 65 tick 0',
              (view['version'], view['tick']) == (ws.READER_OPEN_VERSION, 0), view)
        view_token = view['view']
        first_page = reader.good({'op': 'scan', 'view': view_token, 'prefix': key(''), 'limit': 64})
        check('first page has 64 items and a cursor',
              first_page['version'] == 65 and len(first_page['items']) == 64 and bool(first_page['cursor']),
              {'n': len(first_page['items']), 'cursor': bool(first_page['cursor'])})
        first_items = first_page['items']
        old_cursor = first_page['cursor']
        # A query on the not-yet-advanced window completes against the open snapshot.
        pre_query = reader.good({'op': 'chain', 'prefix': key(ws.bits_for(ws.N_RECORDS - 1))})
        check('pre-advance reader query serves version 65', pre_query['version'] == 65,
              pre_query.get('version'))

        # Measurement interval: advance-10 request initiation -> advance-20 confirmation.
        sampler.start_window()
        window_started = time.perf_counter()
        adv10 = maintainer.call({'op': 'advance', 'version': 65, 'target': ws.ADVANCE10_TICK})
        adv10_acked = time.perf_counter()
        check('advance 10 confirmed at version 66 with 256 expirations',
              adv10.get('_cli_rc') == 0 and adv10.get('ok')
              and (adv10.get('version'), adv10.get('tick'), adv10.get('expired'))
              == (ws.ADVANCE10_VERSION, ws.ADVANCE10_TICK, ws.ADVANCE10_EXPIRED), adv10)

        # The old reader drains its complete opening result with the preserved cursor.
        old_items = list(first_items)
        cursor = old_cursor
        old_pages = 1
        while cursor is not None:
            page = reader.good({'op': 'scan', 'view': view_token, 'prefix': key(''),
                                'cursor': cursor, 'limit': 64})
            check('old cursor page stays at version 65 tick 0',
                  (page['version'], page['tick']) == (65, 0),
                  {'version': page.get('version'), 'tick': page.get('tick')})
            old_items.extend(page['items'])
            cursor = page['cursor']
            old_pages += 1
        expected_old = ws.expected_sequence(0)
        check('old cursor读完旧结果 equals independent v65 sequence (2049)',
              old_items == expected_old and len(old_items) == ws.N_RECORDS + 1,
              {'actual': len(old_items), 'expected': len(expected_old), 'pages': old_pages})

        # New view at version 66 checks the complete post-advance sequence.
        view2 = reader.good({'op': 'open_view'})
        check('new view at version 66 tick 10',
              (view2['version'], view2['tick']) == (66, 10), view2)
        v66_items, v66_version, v66_tick, v66_pages = ws.scan_all(
            via_call(reader), view2['view'], limit=64)
        expected_v66 = ws.expected_sequence(10)
        check('new view full sequence at tick 10 matches oracle (1793)',
              (v66_version, v66_tick, v66_items) == (66, 10, expected_v66)
              and len(v66_items) == 1793,
              {'n': len(v66_items), 'expected': len(expected_v66), 'pages': v66_pages})

        # Expired keys: longest/chain fall back to the permanent empty ancestor.
        for n in (0, 8, 1024, 2040):
            q = key(ws.bits_for(n))
            longest = reader.good({'op': 'longest', 'prefix': q})
            check(f'expired n={n} longest falls back to empty prefix',
                  longest['item'] == {'prefix': key(''), 'payload': ''}, longest['item'])
            chain = reader.good({'op': 'chain', 'prefix': q})
            check(f'expired n={n} chain skips expired rule',
                  chain['items'] == [{'prefix': key(''), 'payload': ''}], chain['items'])
            extended = (ws.bits_for(n) + '111')[:128]
            longest_ext = reader.good({'op': 'longest', 'prefix': key(extended)})
            check(f'expired n={n} extended query falls back',
                  longest_ext['item'] == {'prefix': key(''), 'payload': ''}, longest_ext['item'])

        # Rules with expiry 20 are still valid at tick 10 and chain includes both ancestors.
        for n in (1, 9, 2041):
            q = key(ws.bits_for(n))
            longest = reader.good({'op': 'longest', 'prefix': q})
            check(f'future-expiry n={n} still matched at tick 10',
                  longest['item'] == {'prefix': key(ws.bits_for(n)),
                                     'payload': ws.payload_b64(n)}, longest['item'])
            chain = reader.good({'op': 'chain', 'prefix': q})
            check(f'future-expiry n={n} chain is empty ancestor plus self',
                  chain['items'] == [{'prefix': key(''), 'payload': ''},
                                     {'prefix': key(ws.bits_for(n)),
                                      'payload': ws.payload_b64(n)}], chain['items'])

        # Re-insert key 0 as a permanent single-byte ff rule -> version 67.
        reinsert = maintainer.good({'op': 'batch', 'version': 66, 'ops': [
            {'op': 'insert', 'prefix': key(ws.bits_for(0)), 'payload': ws.ff_payload_b64()}]})
        check('reinsert key 0 permanent confirms version 67', reinsert.get('version') == 67, reinsert)

        # One online compaction while both views pin older roots.
        job_id = maintainer.good({'op': 'compact'})['id']
        job, _ = await_compaction(maintainer, job_id)
        check('online compaction completes done', job.get('status') == 'done', job)

        # Release every pinned view, then read the space checkpoint before advance 20.
        reader.good({'op': 'close_view', 'view': view_token})
        reader.good({'op': 'close_view', 'view': view2['view']})
        checkpoint = maintainer.good({'op': 'status'})
        checkpoint_logical = checkpoint['logical_bytes']
        check('v67 checkpoint version 67 tick 10',
              (checkpoint['version'], checkpoint['tick']) == (ws.REINSERT_VERSION, 10),
              {k: checkpoint.get(k) for k in ('version', 'tick', 'keys')})
        check(f'v67 logical_bytes {checkpoint_logical} <= {ws.CHECKPOINT_LOGICAL_LIMIT}',
              checkpoint_logical <= ws.CHECKPOINT_LOGICAL_LIMIT, checkpoint_logical)
        check('post-release compaction leaves a single segment', len(checkpoint['segments']) == 1,
              len(checkpoint['segments']))

        # Advance to 20 closes the measurement interval at confirmation.
        adv20 = maintainer.call({'op': 'advance', 'version': 67, 'target': ws.ADVANCE20_TICK})
        window_ended = time.perf_counter()
        check('advance 20 confirmed at version 68 with 256 expirations',
              adv20.get('_cli_rc') == 0 and adv20.get('ok')
              and (adv20.get('version'), adv20.get('tick'), adv20.get('expired'))
              == (ws.ADVANCE20_VERSION, ws.ADVANCE20_TICK, ws.ADVANCE20_EXPIRED), adv20)
        sampler.stop_window()
        window_peak = sampler.window_peak
        window_seconds = window_ended - window_started
        check(f'window peak logical {window_peak} <= quota {ws.PEAK_QUOTA_BYTES}',
              window_peak <= ws.PEAK_QUOTA_BYTES, window_peak)

        # Post-advance-20 full verification with a fresh view and independent oracle.
        view3 = reader.good({'op': 'open_view'})
        check('final view at version 68 tick 20', (view3['version'], view3['tick']) == (68, 20), view3)
        v68_items, v68_version, v68_tick, v68_pages = ws.scan_all(
            via_call(reader), view3['view'], limit=64)
        expected_v68 = ws.expected_sequence(20, n0_payload=ws.ff_payload_b64())
        check('final full sequence at tick 20 matches oracle (1538, n0=ff)',
              (v68_version, v68_tick, v68_items) == (68, 20, expected_v68)
              and len(v68_items) == 1538,
              {'n': len(v68_items), 'expected': len(expected_v68), 'pages': v68_pages})
        check('reinserted key 0 new ff payload readable',
              reader.good({'op': 'longest', 'prefix': key(ws.bits_for(0))})['item']['payload']
              == ws.ff_payload_b64())
        for n in (1, 9, 2041):
            check(f'n={n} expiry-20 rule now falls back',
                  reader.good({'op': 'longest', 'prefix': key(ws.bits_for(n))})['item']
                  == {'prefix': key(''), 'payload': ''})
        for n in (2, 3, 4, 5, 6, 7, 10, 127, 2047):
            item = reader.good({'op': 'longest', 'prefix': key(ws.bits_for(n))})['item']
            check(f'permanent n={n} payload intact', item is not None
                  and item['payload'] == ws.payload_b64(n), item)
        reader.good({'op': 'close_view', 'view': view3['view']})
        final_status = maintainer.good({'op': 'status'})
        check('final status version 68 tick 20 keys 1538',
              (final_status['version'], final_status['tick'], final_status['keys']) == (68, 20, 1538),
              {k: final_status.get(k) for k in ('version', 'tick', 'keys')})

        all_latencies = reader.latencies + maintainer.latencies
        max_latency = max(all_latencies)
        check('all CLI requests confirmed (no result_unknown) and under 15s wall',
              not reader.errors and not maintainer.errors and max_latency < 15,
              {'max_latency': max_latency, 'reader_errors': reader.errors,
               'maintainer_errors': maintainer.errors})

        row.update({
            'window_seconds': window_seconds,
            'window_peak_logical_bytes': window_peak,
            'directory_peak_logical_bytes': sampler.peak_total,
            'checkpoint_logical_bytes': checkpoint_logical,
            'cli_wire_requests': reader.wire_requests + maintainer.wire_requests,
            'reader_wire_requests': reader.wire_requests,
            'maintainer_wire_requests': maintainer.wire_requests,
            'max_cli_latency_seconds': max_latency,
            'sampler_pids_current_peak': sampler.pids_peak,
            'sampler_memory_current_peak_bytes': sampler.memory_peak,
            'adv10_reply': {k: adv10.get(k) for k in ('version', 'tick', 'expired')},
            'adv20_reply': {k: adv20.get(k) for k in ('version', 'tick', 'expired')},
            'checks_passed': all(c['passed'] for c in checks),
        })
        service_info = service.close()
        row['service_exit'] = service_info['exit']
        row['service_peak_rss_kib'] = service_info.get('peak_rss_kib')
        check('service shuts down cleanly exit 0', service_info['exit'] == 0,
              service_info.get('exit'))
        return row
    finally:
        sampler.stop()
        try:
            if service.poll() is None:
                service.close()
        except Exception:
            pass


def run_recovery_matrix(work_root):
    """SIGKILL at the new candidate/WAL boundaries for expiry batches and advances."""
    root = work_root / 'recovery'
    root.mkdir(parents=True, exist_ok=True)
    branches = []
    for gate in ('batch_candidate', 'batch_wal', 'advance_candidate', 'advance_wal'):
        name = gate.replace('_', '-')
        db = root / name
        gates = root / ('gates-' + name)
        detail = {'gate': gate, 'passed': False}
        with Service(db, gates=gates) as service:
            service.good('batch', version=0, ops=ws.recovery_seed_ops())
            pool = ThreadPoolExecutor(1)
            try:
                service.arm(gate)
                if gate.startswith('batch'):
                    future = pool.submit(service.call, 'batch', version=1, ops=[
                        {'op': 'insert', 'prefix': key('0101'), 'payload': 'ZQ==',
                         'expires_at': 20}])
                else:
                    future = pool.submit(service.call, 'advance', version=1, target=5)
                service.hit(gate)
                killed = service.close(signal.SIGKILL)
                detail['kill_exit'] = killed['exit']
                assert killed['exit'] == -signal.SIGKILL, killed
                try:
                    future.result(5)
                    raise AssertionError('killed client should lose its connection')
                except (EOFError, OSError):
                    pass
            finally:
                pool.shutdown(wait=False)

        with Service(db) as recovered:
            status = recovered.good('status')
            view = recovered.good('open_view')['view']
            items, _, _, _ = ws.scan_all(recovered.good, view)
            if gate.endswith('candidate'):
                assert (status['version'], status['tick']) == (1, 0), status
                assert items == ws.recovery_model(0), items
                detail['recovered'] = {'version': 1, 'tick': 0, 'keys': status['keys']}
            elif gate == 'batch_wal':
                assert (status['version'], status['tick']) == (2, 0), status
                assert items == ws.recovery_model(0) + [
                    {'prefix': key('0101'), 'payload': 'ZQ=='}], items
                detail['recovered'] = {'version': 2, 'tick': 0, 'keys': status['keys']}
            else:
                assert (status['version'], status['tick']) == (2, 5), status
                assert items == ws.recovery_model(5), items
                detail['recovered'] = {'version': 2, 'tick': 5, 'keys': status['keys']}

            base_version = status['version']
            added = recovered.good('batch', version=base_version, ops=[
                {'op': 'insert', 'prefix': key('0110'), 'payload': 'Gg=='}])
            assert added['version'] == base_version + 1, added
            assert recovered.good('longest', prefix=key('0110'))['item'] == \
                {'prefix': key('0110'), 'payload': 'Gg=='}
            recovered.close()

        with Service(db) as restarted:
            status = restarted.good('status')
            assert status['version'] == base_version + 1, status
            view = restarted.good('open_view')['view']
            items, _, _, _ = ws.scan_all(restarted.good, view)
            assert {'prefix': key('0110'), 'payload': 'Gg=='} in items
            version, tick = status['version'], status['tick']
            if tick == 0:
                first = restarted.good('advance', version=version, target=5)
                assert (first['version'], first['tick'], first['expired']) == (version + 1, 5, 1), first
                version += 1
                assert restarted.good('longest', prefix=key('0001'))['item']['payload'] == 'YQ=='
                second = restarted.good('advance', version=version, target=10)
                assert (second['version'], second['tick'], second['expired']) == (version + 1, 10, 2), second
            else:
                assert tick == 5
                second = restarted.good('advance', version=version, target=10)
                assert (second['version'], second['tick'], second['expired']) == (version + 1, 10, 2), second
            view = restarted.good('open_view')['view']
            items, _, _, _ = ws.scan_all(restarted.good, view)
            expected = [{'prefix': key(''), 'payload': ''},
                        {'prefix': key('0010'), 'payload': 'Yg=='},
                        {'prefix': key('0100'), 'payload': 'ZA=='}]
            if gate == 'batch_wal':
                expected.append({'prefix': key('0101'), 'payload': 'ZQ=='})
            expected.append({'prefix': key('0110'), 'payload': 'Gg=='})
            assert items == expected, (gate, items, expected)
            detail['final'] = {'version': restarted.good('status')['version'], 'tick': 10}
        detail['passed'] = True
        branches.append(detail)
    return {'kind': 'sigkill_window_boundaries', 'branches': branches,
            'passed': all(b['passed'] for b in branches)}


def run_old_format_check(work_root):
    """Craft a baseline-schema directory (no tick field, legacy node bodies)."""
    from patricia.store import canonical, frame, node_body
    from patricia.tree import Node
    db = work_root / 'old-format-dir' / 'index'
    db.mkdir(parents=True, exist_ok=True)
    gen = 'd' * 32
    segment = db / (gen + '.pages')
    payload_frame = frame(b'PTV1', b'old')
    segment.write_bytes(payload_frame)
    key_offset = len(payload_frame)
    key_frame = frame(b'PTN1', node_body(Node(edge='01', value=(gen, 0))))
    with segment.open('ab') as handle:
        handle.write(key_frame)
    root_offset = key_offset + len(key_frame)
    root_frame = frame(b'PTN1', node_body(Node(edge='', zero=(gen, key_offset))))
    with segment.open('ab') as handle:
        handle.write(root_frame)
    (db / 'root').write_bytes(frame(b'PTR1', canonical(
        {'seq': 1, 'version': 1, 'root': [gen, root_offset], 'keys': 1})))
    (db / 'wal').write_bytes(b'')
    with Service(db) as service:
        status = service.good('status')
        assert (status['version'], status['tick'], status['keys']) == (1, 0, 1), status
        assert service.good('longest', prefix=key('01'))['item']['payload'] == 'b2xk'  # base64('old')
        service.good('batch', version=1, ops=[
            {'op': 'insert', 'prefix': key('10'), 'payload': 'Yg==', 'expires_at': 3}])
        advanced = service.good('advance', version=2, target=3)
        assert (advanced['version'], advanced['tick'], advanced['expired']) == (3, 3, 1), advanced
        assert service.good('longest', prefix=key('01'))['item']['payload'] == 'b2xk'
    return {'kind': 'legacy_format_open', 'passed': True,
            'detail': 'baseline PTR1/PTW1/PTN1 schema without tick opens at tick 0; new window ops work'}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--work-dir', type=Path, help='keep run directories here (default: temp)')
    args = parser.parse_args()
    os.chdir(ROOT)
    report = {'kind': WINDOW_KIND, 'command': [PYTHON, '-B', 'tools/verify_window.py', *sys.argv[1:]],
              'input': {'records': ws.N_RECORDS, 'width': ws.WIDTH, 'batch_keys': ws.BATCH_KEYS,
                        'payload_repeat': ws.PAYLOAD_REPEAT,
                        'expiry_rules': {f'n%8=={ws.EXPIRY_FIRST_MOD}': ws.EXPIRY_FIRST_TICK,
                                         f'n%8=={ws.EXPIRY_SECOND_MOD}': ws.EXPIRY_SECOND_TICK},
                        'budget_bytes': ws.BUDGET_BYTES, 'warmup': WARMUP, 'repetitions': REPETITIONS,
                        'random_input': False},
              'environment': environment(), 'rounds': [], 'checks': [], 'failure': None}
    if args.work_dir:
        work_root = args.work_dir
        work_root.mkdir(parents=True, exist_ok=True)
        cleanup_work = False
    else:
        work_root = Path(tempfile.mkdtemp(prefix='patricia-window-'))
        cleanup_work = True
    failure = None
    try:
        for i in range(WARMUP + REPETITIONS):
            row = run_round(i, i < WARMUP, work_root)
            report['rounds'].append(row)
        measured = [r for r in report['rounds'] if not r['warmup']]
        peak_max = max(r['window_peak_logical_bytes'] for r in measured)
        checkpoint_max = max(r['checkpoint_logical_bytes'] for r in measured)
        report['measurements'] = {
            'window_peak_logical_bytes_max': peak_max,
            'checkpoint_logical_bytes_max': checkpoint_max,
            'window_seconds_mean': sum(r['window_seconds'] for r in measured) / len(measured),
            'max_cli_latency_seconds': max(r['max_cli_latency_seconds'] for r in measured),
            'service_peak_rss_kib_max': max(r['service_peak_rss_kib'] for r in measured),
        }
        assert peak_max <= ws.PEAK_QUOTA_BYTES, (peak_max, ws.PEAK_QUOTA_BYTES)
        assert checkpoint_max <= ws.CHECKPOINT_LOGICAL_LIMIT, checkpoint_max
        assert all(r['checks_passed'] and r['service_exit'] == 0 for r in report['rounds'])
        report['checks'].append({'name': 'fixed window scenario: sequences, cursors, fallback, versions',
                                 'passed': True})
        report['recovery'] = run_recovery_matrix(work_root)
        assert report['recovery']['passed']
        report['checks'].append({'name': 'SIGKILL recovery at expiry-batch and advance candidate/WAL boundaries',
                                 'passed': True, 'branches': len(report['recovery']['branches'])})
        report['old_format'] = run_old_format_check(work_root)
        report['checks'].append({'name': 'legacy on-disk directory opens at tick 0', 'passed': True})
    except Exception:
        failure = traceback.format_exc()
        report['failure'] = failure
    finally:
        if cleanup_work and failure is None:
            shutil.rmtree(work_root, ignore_errors=True)
    report['exit_status'] = int(failure is not None)
    report['report_sha256'] = hashlib_sha(serialized(report))
    line = serialized(report).decode()
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'window.json').write_text(line + '\n')
    print(line, flush=True)
    return int(failure is not None)


def hashlib_sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    sys.exit(main())
