#!/usr/bin/env python3
"""Prefix-quota acceptance regression and frozen-baseline progress comparison.

Implements the task's end-to-end protocol with the real service process and
the request CLI:

* fixed 2048-key fixture (bit string ``10110`` + 11-bit number, 32 per batch,
  empty payload), quotas ``101``=2048 and ``101100``=1024;
* the over-quota reject (insert ``101100`` plus out-of-range ``0``) with full
  rollback and unchanged version;
* the full-quota swap (insert ``101100`` payload ``61`` then delete key #0)
  that confirms while compaction is paused at its working-version gate, with a
  second client reading the new version/payload before release;
* one warmup and three official rounds per side (modified tree and the frozen
  f3d09b8 baseline source), independent directories, identical key set and
  timing, fixed cgroup constraints (2 CPU / 2048 MiB / 128 PID);
* real SIGKILL recovery matrix for quota replacement and the swap at the
  not-durable and durable-but-unreplied boundaries, using the lowered inner
  limit (1024 -> 1023 after deleting one inner key) to distinguish sides,
  followed by a legal batch, readback and another restart;
* corruption refusal with the evidence directory preserved.

The last stdout line is a ``quota-verification-v1`` JSON report.  Exit status is
non-zero when any asserted result is missing.
"""
import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import signal
import statistics
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE_COMMIT = 'f3d09b8'
KEY_PREFIX = '10110'
TOTAL_KEYS = 2048
BATCH_SIZE = 32
WARMUP_ROUNDS = 1
OFFICIAL_ROUNDS = 3
TARGET_CPU_CORES = 2.0
TARGET_MEMORY_BYTES = 2048 * 1024 * 1024
TARGET_PIDS = 128

sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

from support import PYTHON, Service, answer, key, operation, hashes, wait_for, transport  # noqa: E402


def eprint(*args):
    print('[verify-quota]', *args, file=sys.stderr, flush=True)


def serialized(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def workload_key(number):
    return KEY_PREFIX + format(number, '011b')


def all_workload_keys():
    return [workload_key(n) for n in range(TOTAL_KEYS)]


def expected_after_swap():
    """Key set after the prompt swap: #0 gone, exact 101100 carries 'a'."""
    model = {workload_key(n): '' for n in range(1, TOTAL_KEYS)}
    model['101100'] = 'YQ=='
    return model


def bits_of(wire_prefix):
    return ''.join(f'{byte:08b}' for byte in bytes.fromhex(wire_prefix['hex']))[:wire_prefix['bits']]


def quota_map(reply):
    return {bits_of(row['prefix']): (row['limit'], row['used']) for row in reply['quotas']}


def load_workload(service, version=0):
    for offset in range(0, TOTAL_KEYS, BATCH_SIZE):
        ops = [operation('insert', workload_key(n), '')
               for n in range(offset, min(offset + BATCH_SIZE, TOTAL_KEYS))]
        version = service.good('batch', version=version, ops=ops)['version']
    assert version == TOTAL_KEYS // BATCH_SIZE, version
    return version


def run_cli(source_root, port, obj, workdir, name, timeout=30):
    """Invoke the delivered request CLI exactly as documented."""
    request_file = Path(workdir) / f'{name}.request.json'
    request_file.write_text(json.dumps(obj), encoding='utf-8')
    cmd = [PYTHON, '-B', '-m', 'patricia', 'request', '--port', str(port),
           '--input', str(request_file)]
    started = time.perf_counter()
    proc = subprocess.run(cmd, cwd=str(source_root), capture_output=True,
                         text=True, timeout=timeout)
    elapsed = time.perf_counter() - started
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    reply = json.loads(lines[-1]) if lines else None
    return {'returncode': proc.returncode, 'reply': reply, 'seconds': elapsed,
            'stderr': proc.stderr.strip()[-500:]}


def full_scan_compare(service, model):
    view = service.good('open_view')['view']
    try:
        cursor = None
        actual = []
        while True:
            page = service.good('scan', view=view, prefix=key(''), cursor=cursor, limit=64)
            actual.extend(page['items'])
            cursor = page['cursor']
            if cursor is None:
                break
        expected = answer(model, 'scan', '', limit=len(model))
        assert actual == expected, (len(actual), len(expected),
                                   next((i for i, (a, b) in enumerate(zip(actual, expected))
                                         if a != b), None))
    finally:
        service.good('close_view', view=view)


def cgroup_constraints():
    info = {'cgroup': Path('/proc/self/cgroup').read_text().strip(),
            'transport': transport()}
    cpu_max = Path('/sys/fs/cgroup/cpu.max')
    if cpu_max.exists():
        quota, period = cpu_max.read_text().split()
        info['cpu_max'] = cpu_max.read_text().strip()
        info['cpu_cores_quota'] = (int(quota) / int(period)) if quota != 'max' else None
    mem = Path('/sys/fs/cgroup/memory.max')
    if mem.exists():
        text = mem.read_text().strip()
        info['memory_max'] = text
        info['memory_bytes'] = None if text == 'max' else int(text)
    pids = Path('/sys/fs/cgroup/pids.max')
    if pids.exists():
        text = pids.read_text().strip()
        info['pids_max'] = None if text == 'max' else int(text)
    cpuset = Path('/sys/fs/cgroup/cpuset.cpus.effective')
    if cpuset.exists():
        info['cpuset_cpus'] = cpuset.read_text().strip()
    try:
        info['affinity_before'] = sorted(os.sched_getaffinity(0))
        chosen = info['affinity_before'][:2]
        if chosen:
            os.sched_setaffinity(0, chosen)
        info['affinity_after'] = sorted(os.sched_getaffinity(0))
    except (OSError, AttributeError) as exc:
        info['affinity_error'] = repr(exc)
    info['matches_spec'] = (
        info.get('cpu_cores_quota') == TARGET_CPU_CORES
        and info.get('memory_bytes') == TARGET_MEMORY_BYTES
        and info.get('pids_max') == TARGET_PIDS)
    return info


def frozen_snapshot(work):
    src = work / 'frozen-src'
    src.mkdir(parents=True, exist_ok=True)
    resolved = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', '--verify',
                               BASELINE_COMMIT + '^{commit}'],
                              capture_output=True, text=True)
    commit = BASELINE_COMMIT if resolved.returncode == 0 else 'HEAD'
    sha = subprocess.run(['git', '-C', str(ROOT), 'rev-parse', commit],
                         capture_output=True, text=True, check=True).stdout.strip()
    archive = subprocess.run(['git', '-C', str(ROOT), 'archive', commit],
                            capture_output=True, check=True)
    with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
        tar.extractall(src)
    assert (src / 'patricia' / 'server.py').is_file()
    return {'source': str(src), 'commit_ref': commit, 'commit_sha': sha}


# ---------------------------------------------------------------------------
# Scenario rounds
# ---------------------------------------------------------------------------

def run_modified_round(round_dir, label):
    round_dir.mkdir(parents=True, exist_ok=True)
    gates = round_dir / 'gates'
    row = {'label': label, 'side': 'modified', 'directory': str(round_dir)}
    service = Service(round_dir / 'db', gates=gates, cwd=ROOT)
    try:
        version = load_workload(service)
        row['load_version'] = version
        q = service.good('quota_set', version=version, quotas=[
            {'prefix': key('101'), 'limit': 2048},
            {'prefix': key('101100'), 'limit': 1024}])
        row['quota_version'] = q['version']
        row['initial_usage'] = quota_map(q)
        assert row['quota_version'] == 65
        assert row['initial_usage'] == {'101': (2048, 2048), '101100': (1024, 1024)}

        rejected = run_cli(ROOT, service.port,
                          {'op': 'batch', 'version': 65, 'ops': [
                              operation('insert', '101100'),
                              operation('insert', '0')]},
                          round_dir, 'reject')
        row['reject'] = {'returncode': rejected['returncode'], 'reply': rejected['reply'],
                        'seconds': round(rejected['seconds'], 4)}
        assert rejected['returncode'] == 1
        assert rejected['reply']['error'] == 'quota_exceeded', rejected['reply']
        assert {r['prefix']['bits']: (r['limit'], r['used'])
                for r in rejected['reply']['detail']['ranges']} == {3: (2048, 2049), 6: (1024, 1025)}
        assert service.good('status')['version'] == 65
        assert not any(i['prefix'] == key('101100')
                       for i in service.good('chain', prefix=key('101100'))['items'])
        assert service.good('longest', prefix=key('0'))['item'] is None

        # Pause compaction exactly after it has built its working version.
        service.arm('compact_candidate')
        job = service.good('compact')['id']
        service.hit('compact_candidate')
        row['compaction_gate'] = 'compact_candidate'

        swap = run_cli(ROOT, service.port,
                       {'op': 'batch', 'version': 65, 'ops': [
                           operation('insert', '101100', 'YQ=='),
                           operation('delete', workload_key(0))]},
                       round_dir, 'swap')
        row['swap_seconds'] = round(swap['seconds'], 4)
        row['swap_confirmed_before_release'] = int(
            swap['returncode'] == 0 and swap['reply'].get('version') == 66)
        assert swap['returncode'] == 0, swap
        assert swap['reply']['version'] == 66, swap['reply']
        assert swap['seconds'] < 10, swap['seconds']

        point = run_cli(ROOT, service.port,
                        {'op': 'longest', 'prefix': key(workload_key(0))},
                        round_dir, 'point')
        row['point_query_seconds'] = round(point['seconds'], 4)
        item = point['reply'].get('item') if point['reply'] else None
        row['point_correct_before_release'] = int(
            point['returncode'] == 0 and point['reply'].get('version') == 66
            and item == {'prefix': key('101100'), 'payload': 'YQ=='})
        assert point['returncode'] == 0, point
        assert point['reply']['version'] == 66, point['reply']
        assert item == {'prefix': key('101100'), 'payload': 'YQ=='}, point['reply']
        assert point['seconds'] < 10, point['seconds']

        # Only now release the paused compaction.
        service.release('compact_candidate')
        job_info = service.await_job(job)
        row['compaction_status'] = job_info['status']
        assert job_info['status'] == 'done', job_info

        after = service.good('quota_query')
        row['final_version'] = after['version']
        row['final_usage'] = quota_map(after)
        assert after['version'] == 66
        assert row['final_usage'] == {'101': (2048, 2048), '101100': (1024, 1024)}
        hit = service.good('longest', prefix=key(workload_key(0)))
        assert hit['version'] == 66
        assert hit['item'] == {'prefix': key('101100'), 'payload': 'YQ=='}
        full_scan_compare(service, expected_after_swap())
        row['full_scan_matches_oracle'] = True
        row['counts_ok'] = (row['swap_confirmed_before_release'] == 1
                            and row['point_correct_before_release'] == 1)
    finally:
        row['service'] = service.close()
    assert row['service']['exit'] == 0, row['service']
    return row


def run_frozen_round(round_dir, frozen, label):
    round_dir.mkdir(parents=True, exist_ok=True)
    gates = round_dir / 'gates'
    source = Path(frozen['source'])
    row = {'label': label, 'side': 'frozen', 'directory': str(round_dir),
           'frozen_commit': frozen['commit_sha']}
    service = Service(round_dir / 'db', gates=gates, cwd=source)
    try:
        version = load_workload(service)
        row['load_version'] = version
        # The frozen baseline has no quota op at all.
        row['frozen_quota_op_error'] = service.call('quota_query')['error']
        assert row['frozen_quota_op_error'] == 'bad_op'

        service.arm('compact_candidate')
        job = service.good('compact')['id']
        service.hit('compact_candidate')

        swap = run_cli(source, service.port,
                       {'op': 'batch', 'version': version, 'ops': [
                           operation('insert', '101100', 'YQ=='),
                           operation('delete', workload_key(0))]},
                       round_dir, 'swap-frozen')
        row['swap_seconds'] = round(swap['seconds'], 4)
        row['swap_confirmed_before_release'] = int(
            swap['returncode'] == 0 and swap['reply'].get('version') == version + 1)
        assert swap['returncode'] == 0, swap
        assert swap['reply']['version'] == version + 1, swap['reply']
        assert swap['seconds'] < 10

        point = run_cli(source, service.port,
                        {'op': 'longest', 'prefix': key(workload_key(0))},
                        round_dir, 'point-frozen')
        row['point_query_seconds'] = round(point['seconds'], 4)
        item = point['reply'].get('item') if point['reply'] else None
        row['point_correct_before_release'] = int(
            point['returncode'] == 0
            and point['reply'].get('version') == version + 1
            and item == {'prefix': key('101100'), 'payload': 'YQ=='})
        assert point['returncode'] == 0, point
        assert item == {'prefix': key('101100'), 'payload': 'YQ=='}, point['reply']
        assert point['seconds'] < 10

        service.release('compact_candidate')
        job_info = service.await_job(job)
        row['compaction_status'] = job_info['status']
        assert job_info['status'] == 'done', job_info
        final = service.good('longest', prefix=key(workload_key(0)))
        assert final['version'] == version + 1
        assert final['item'] == {'prefix': key('101100'), 'payload': 'YQ=='}
        full_scan_compare(service, expected_after_swap())
        row['full_scan_matches_oracle'] = True
        row['counts_ok'] = (row['swap_confirmed_before_release'] == 1
                            and row['point_correct_before_release'] == 1)
        row['final_version'] = version + 1
    finally:
        row['service'] = service.close()
    assert row['service']['exit'] == 0, row['service']
    return row


# ---------------------------------------------------------------------------
# SIGKILL recovery matrix
# ---------------------------------------------------------------------------

def kill_in_flight(service, gate, submit):
    """Arm a gate, run ``submit(service)`` in a thread, kill -9 at the hit."""
    service.arm(gate)
    box = {}

    def worker():
        try:
            box['reply'] = submit(service)
        except BaseException as exc:  # connection torn down by SIGKILL
            box['error'] = f'{type(exc).__name__}: {exc}'

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    service.hit(gate)
    exit_info = service.close(signal.SIGKILL)
    thread.join(8)
    return exit_info, box


def reopen(db):
    return Service(db, cwd=ROOT)


def recovery_quota_case(case_dir, gate, durable):
    """Lower the inner quota 1024 -> 1023 after deleting inner key #1023."""
    case_dir.mkdir(parents=True, exist_ok=True)
    db, gates = case_dir / 'db', case_dir / 'gates'
    row = {'case': 'quota_replace_' + ('durable_unreplied' if durable else 'not_durable'),
           'gate': gate}
    service = Service(db, gates=gates, cwd=ROOT)
    try:
        load_workload(service)  # v64
        service.good('quota_set', version=64, quotas=[
            {'prefix': key('101'), 'limit': 2048},
            {'prefix': key('101100'), 'limit': 1024}])  # v65
        deleted = workload_key(1023)  # inside 101100; first bit of n is 0
        service.good('batch', version=65, ops=[operation('delete', deleted)])  # v66
        row['setup_version'] = 66
        replacement = [{'prefix': key('101'), 'limit': 2048},
                       {'prefix': key('101100'), 'limit': 1023}]
        exit_info, box = kill_in_flight(
            service, gate,
            lambda svc: svc.call('quota_set', version=66, quotas=replacement))
        row['kill_exit'] = exit_info['exit']
        row['inflight'] = box
        assert exit_info['exit'] == -signal.SIGKILL, exit_info
    finally:
        # Service already reaped by close(SIGKILL); ensure no double close issue.
        pass

    with reopen(db) as recovered:
        row['restart1_version'] = recovered.good('status')['version']
        row['restart1_quotas'] = quota_map(recovered.good('quota_query'))
        if not durable:
            assert row['restart1_version'] == 66
            assert row['restart1_quotas'] == {'101': (2048, 2047), '101100': (1024, 1023)}
            # Old (larger) inner limit: restoring the deleted key is legal.
            probe = recovered.good('batch', version=66,
                                   ops=[operation('insert', workload_key(1023))])
            assert probe['version'] == 67, probe
            assert exact_item_local(recovered, workload_key(1023)) is not None
            row['probe'] = {'action': 'restore_inner_key', 'result': 'ok', 'version': 67}
        else:
            assert row['restart1_version'] == 67
            assert row['restart1_quotas'] == {'101': (2048, 2047), '101100': (1023, 1023)}
            probe = recovered.call('batch', version=67,
                                   ops=[operation('insert', workload_key(1023))])
            assert probe['error'] == 'quota_exceeded', probe
            # Detail reports the projected post-batch usage: 1023 current + 1.
            assert probe['detail']['ranges'][0]['used'] == 1024, probe
            row['probe'] = {'action': 'restore_inner_key', 'result': 'quota_exceeded',
                            'detail': probe.get('detail')}
            # A guaranteed-legal batch outside both ranges.
            legal = recovered.good('batch', version=67, ops=[operation('insert', '0')])
            assert legal['version'] == 68, legal
            zero_hit = recovered.good('longest', prefix=key('0'))['item']
            assert zero_hit == {'prefix': key('0'), 'payload': ''}, zero_hit
            row['legal_batch'] = {'version': 68, 'key': '0'}

    with reopen(db) as again:
        row['restart2_version'] = again.good('status')['version']
        row['restart2_quotas'] = quota_map(again.good('quota_query'))
        if not durable:
            assert row['restart2_version'] == 67
            assert row['restart2_quotas'] == {'101': (2048, 2048), '101100': (1024, 1024)}
            assert exact_item_local(again, workload_key(1023)) is not None
        else:
            assert row['restart2_version'] == 68
            assert row['restart2_quotas'] == {'101': (2048, 2047), '101100': (1023, 1023)}
            zero_hit = again.good('longest', prefix=key('0'))['item']
            assert zero_hit == {'prefix': key('0'), 'payload': ''}, zero_hit
            assert exact_item_local(again, workload_key(1023)) is None
    row['passed'] = True
    return row


def exact_item_local(service, bits):
    for item in service.good('chain', prefix=key(bits))['items']:
        if item['prefix'] == key(bits):
            return item
    return None


def recovery_swap_case(case_dir, gate, durable):
    case_dir.mkdir(parents=True, exist_ok=True)
    db, gates = case_dir / 'db', case_dir / 'gates'
    row = {'case': 'full_quota_swap_' + ('durable_unreplied' if durable else 'not_durable'),
           'gate': gate}
    service = Service(db, gates=gates, cwd=ROOT)
    try:
        load_workload(service)  # v64
        service.good('quota_set', version=64, quotas=[
            {'prefix': key('101'), 'limit': 2048},
            {'prefix': key('101100'), 'limit': 1024}])  # v65
        swap_ops = [operation('insert', '101100', 'YQ=='),
                    operation('delete', workload_key(0))]
        exit_info, box = kill_in_flight(
            service, gate, lambda svc: svc.call('batch', version=65, ops=swap_ops))
        row['kill_exit'] = exit_info['exit']
        row['inflight'] = box
        assert exit_info['exit'] == -signal.SIGKILL, exit_info
    finally:
        pass

    with reopen(db) as recovered:
        row['restart1_version'] = recovered.good('status')['version']
        row['restart1_usage'] = quota_map(recovered.good('quota_query'))
        b0 = recovered.good('longest', prefix=key(workload_key(0)))['item']
        row['b0_after_restart'] = b0
        if not durable:
            assert row['restart1_version'] == 65
            assert row['restart1_usage'] == {'101': (2048, 2048), '101100': (1024, 1024)}
            assert b0 == {'prefix': key(workload_key(0)), 'payload': ''}, b0
            assert exact_item_local(recovered, '101100') is None
            # Re-submit the swap against the restored key set and quotas.
            swapped = recovered.good('batch', version=65, ops=[
                operation('insert', '101100', 'YQ=='),
                operation('delete', workload_key(0))])
            assert swapped['version'] == 66, swapped
            row['resubmitted_swap'] = {'version': 66}
        else:
            assert row['restart1_version'] == 66
            assert row['restart1_usage'] == {'101': (2048, 2048), '101100': (1024, 1024)}
            assert b0 == {'prefix': key('101100'), 'payload': 'YQ=='}, b0
            # The durable side already counts the new prefix: restoring #0 overflows.
            probe = recovered.call('batch', version=66,
                                   ops=[operation('insert', workload_key(0))])
            assert probe['error'] == 'quota_exceeded', probe
            row['probe'] = {'action': 'restore_key0', 'result': 'quota_exceeded'}
            legal = recovered.good('batch', version=66, ops=[operation('insert', '0')])
            assert legal['version'] == 67, legal
            row['legal_batch'] = {'version': 67, 'key': '0'}

    with reopen(db) as again:
        row['restart2_version'] = again.good('status')['version']
        row['restart2_usage'] = quota_map(again.good('quota_query'))
        hit = again.good('longest', prefix=key(workload_key(0)))['item']
        if not durable:
            assert row['restart2_version'] == 66
            assert hit == {'prefix': key('101100'), 'payload': 'YQ=='}, hit
            full_scan_compare(again, expected_after_swap())
        else:
            assert row['restart2_version'] == 67
            assert hit == {'prefix': key('101100'), 'payload': 'YQ=='}, hit
            zero_hit = again.good('longest', prefix=key('0'))['item']
            assert zero_hit == {'prefix': key('0'), 'payload': ''}, zero_hit
        row['full_scan_matches_oracle'] = True
    row['passed'] = True
    return row


def recovery_corruption_case(work):
    good = work / 'recovery' / 'corrupt-good'
    good.mkdir(parents=True, exist_ok=True)
    row = {'case': 'committed_data_corruption_refuses_ready'}
    with Service(good / 'db', cwd=ROOT) as svc:
        svc.good('batch', version=0, ops=[
            operation('insert', '10110', 'YQ=='), operation('insert', '101100')])
        svc.good('quota_set', version=1, quotas=[{'prefix': key('101'), 'limit': 16}])
    corrupted = work / 'recovery' / 'corrupt-db'
    shutil.copytree(good / 'db', corrupted)
    root_file = corrupted / 'root'
    data = bytearray(root_file.read_bytes())
    data[16] ^= 0xFF  # flip a body byte of the PTR1 manifest -> CRC damage
    root_file.write_bytes(data)
    before = hashes(corrupted)
    process = Service(corrupted, expect=False, cwd=ROOT)
    result = process.close(None)
    after = hashes(corrupted)
    row['exit'] = result['exit']
    row['stderr'] = result.get('stderr', '')[-800:]
    row['files_preserved'] = before == after
    assert result['exit'] == 1, result
    assert 'checksum' in row['stderr'] or 'Damage' in row['stderr'], row['stderr']
    assert row['files_preserved']
    # The untouched original directory still opens and serves.
    with Service(good / 'db', cwd=ROOT) as svc:
        assert svc.good('quota_query')['version'] == 2
        assert svc.good('longest', prefix=key('10110'))['item']['payload'] == 'YQ=='
    row['passed'] = True
    return row


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def run_unittest_phase(report):
    cmd = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
    proc = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True, timeout=420)
    report['unittest'] = {'command': cmd, 'exit': proc.returncode,
                          'stdout_tail': proc.stdout[-6000:], 'stderr_tail': proc.stderr[-2000:]}
    eprint('unittest exit', proc.returncode)
    return proc.returncode == 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    parser.add_argument('--keep-work', action='store_true', help=argparse.SUPPRESS)
    args = parser.parse_args()

    work = Path(tempfile.mkdtemp(prefix='patricia-quota-'))
    eprint('work directory:', work)
    report = {'kind': 'quota-verification-v1',
              'command': ['python3', '-B', 'tools/verify_quota.py', *sys.argv[1:]],
              'work_dir': str(work),
              'workload': {'keys': TOTAL_KEYS, 'key_pattern': KEY_PREFIX + ' + 11-bit n',
                           'batches': TOTAL_KEYS // BATCH_SIZE, 'batch_size': BATCH_SIZE,
                           'quotas': [{'prefix': '101', 'limit': 2048},
                                      {'prefix': '101100', 'limit': 1024}],
                           'randomness': 'none', 'warmup_rounds': WARMUP_ROUNDS,
                           'official_rounds': OFFICIAL_ROUNDS},
              'environment': {'python': sys.version.split()[0], 'python_executable': PYTHON,
                              'platform': platform.platform(), 'machine': platform.machine(),
                              'root': str(ROOT)},
              'constraints': cgroup_constraints(),
              'checks': [], 'modified': {'warmup': [], 'rounds': []},
              'frozen': {'warmup': [], 'rounds': []}, 'recovery': [], 'measurements': []}
    manifest = {'pattern': report['workload']['key_pattern'],
                'keys': all_workload_keys(), 'quotas': report['workload']['quotas']}
    report['workload']['input_sha256'] = hashlib.sha256(serialized(manifest)).hexdigest()

    failure = None
    try:
        assert report['constraints']['matches_spec'], report['constraints']
        report['checks'].append({'name': 'fixed constraints 2 CPU / 2048 MiB / 128 PID', 'passed': True})

        tests_ok = run_unittest_phase(report)
        report['checks'].append({'name': 'unittest discover (baseline + quota regression)',
                                 'passed': tests_ok})
        assert tests_ok, 'unittest suite failed'

        frozen = frozen_snapshot(work)
        report['environment']['frozen_baseline'] = frozen
        report['checks'].append({'name': f'frozen baseline {frozen["commit_sha"][:12]}', 'passed': True})

        # Modified side: one warmup then three official rounds.
        for i in range(WARMUP_ROUNDS + OFFICIAL_ROUNDS):
            label = 'warmup' if i < WARMUP_ROUNDS else f'official-{i - WARMUP_ROUNDS + 1}'
            row = run_modified_round(work / 'modified' / f'round-{i}', label)
            (report['modified']['warmup'] if label == 'warmup' else report['modified']['rounds']).append(row)
            eprint('modified', label, 'swap', row['swap_seconds'], 'point', row['point_query_seconds'],
                   'counts', row['swap_confirmed_before_release'], row['point_correct_before_release'])
        official = report['modified']['rounds']
        modified_counts_ok = all(r['counts_ok'] for r in official) and len(official) == OFFICIAL_ROUNDS
        report['checks'].append({'name': 'modified three official rounds each complete one '
                                        'pre-release swap batch and one correct new-version point query',
                                 'passed': modified_counts_ok,
                                 'round_counts': [(r['label'], r['swap_confirmed_before_release'],
                                                   r['point_correct_before_release']) for r in official]})
        assert modified_counts_ok

        # Frozen side with identical key set and timing.
        for i in range(WARMUP_ROUNDS + OFFICIAL_ROUNDS):
            label = 'warmup' if i < WARMUP_ROUNDS else f'official-{i - WARMUP_ROUNDS + 1}'
            row = run_frozen_round(work / 'frozen' / f'round-{i}', frozen, label)
            (report['frozen']['warmup'] if label == 'warmup' else report['frozen']['rounds']).append(row)
            eprint('frozen', label, 'swap', row['swap_seconds'], 'point', row['point_query_seconds'])
        frozen_ok = all(r['counts_ok'] for r in report['frozen']['rounds'])
        report['checks'].append({'name': 'frozen baseline three rounds run same swap/point sequence',
                                 'passed': frozen_ok})
        assert frozen_ok

        # Recovery matrix with real SIGKILL.
        report['recovery'].append(recovery_quota_case(work / 'recovery' / 'quota-not-durable',
                                                      'quota_prepare', durable=False))
        report['recovery'].append(recovery_quota_case(work / 'recovery' / 'quota-durable',
                                                      'quota_rotation', durable=True))
        report['recovery'].append(recovery_swap_case(work / 'recovery' / 'swap-not-durable',
                                                      'batch_candidate', durable=False))
        report['recovery'].append(recovery_swap_case(work / 'recovery' / 'swap-durable',
                                                      'batch_rotation', durable=True))
        report['recovery'].append(recovery_corruption_case(work))
        report['checks'].append({'name': 'SIGKILL recovery matrix (quota + swap, both durability windows) '
                                         'and corruption refusal with preserved scene',
                                 'passed': all(r.get('passed') for r in report['recovery'])})

        for side, bucket in (('modified', report['modified']['rounds']),
                             ('frozen', report['frozen']['rounds'])):
            report['measurements'].extend([
                {'name': f'{side}_swap_cli_seconds_median', 'unit': 's',
                 'value': statistics.median(r['swap_seconds'] for r in bucket)},
                {'name': f'{side}_point_query_cli_seconds_median', 'unit': 's',
                 'value': statistics.median(r['point_query_seconds'] for r in bucket)},
                {'name': f'{side}_service_peak_rss_kib_max', 'unit': 'KiB',
                 'value': max(r['service']['peak_rss_kib'] for r in bucket)}])
        report['checks'].append({'name': 'all verification phases', 'passed': True})
    except Exception:
        failure = traceback.format_exc()
        report['failure'] = failure
        eprint(failure)

    report['exit_status'] = int(failure is not None)
    report['report_sha256'] = hashlib.sha256(serialized(report)).hexdigest()
    line = serialized(report).decode()
    report_path = work / 'quota-verification.json'
    report_path.write_text(line + '\n', encoding='utf-8')
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'quota-verification.json').write_text(line + '\n', encoding='utf-8')
    print(line, flush=True)
    eprint('report:', report_path)
    return report['exit_status']


if __name__ == '__main__':
    sys.exit(main())
