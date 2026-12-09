#!/usr/bin/env python3
"""Online verification under controlled concurrency and resource limits.

Two frozen-start scenarios, a warm-up plus three measured rounds each, fixed
request order and no random input:

  * verify  - an audit held in a controlled window while a durable batch and a
              correct point query complete, then released and coverage checked.
  * compact - the existing background compaction's controlled window as the
              concurrency progress reference.

Each round uses a fresh empty directory and records how many durable batches
and correct point queries succeeded *before* the background work finished.
Runs under the same Python, local file system and transport mode, constrained
to 2 CPUs, 2048 MiB and 128 PIDs (cgroup v2 when privileged; prlimit fallback).
"""
import argparse
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

import patricia
from support import PYTHON, Service, key, operation, transport

# The exact resource envelope requested for the run.
LIMITS = {'cpus': 2, 'memory_mib': 2048, 'pids': 128}
WARMUP, REPETITIONS = 1, 3
A, B = 'YQ==', 'Yg=='


def serialized(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def cgroup_limiter():
    """Create a private cgroup v2 group with the requested limits if permitted."""
    root = Path('/sys/fs/cgroup')
    if not (root / 'cgroup.controllers').exists():
        return None, 'cgroup v2 unavailable'
    group = root / ('patricia-verify-' + str(os.getpid()))
    try:
        group.mkdir()
    except OSError as exc:
        return None, f'cgroup not delegated: {exc}'
    (group / 'cpu.max').write_text(f"{LIMITS['cpus'] * 100000} 100000")
    (group / 'memory.max').write_text(str(LIMITS['memory_mib'] * 1024 * 1024))
    (group / 'pids.max').write_text(str(LIMITS['pids']))

    def enter(pid):
        (group / 'cgroup.procs').write_text(str(pid))

    def cleanup():
        try:
            group.rmdir()
        except OSError:
            pass
    return (enter, cleanup), f"cgroup v2 {group.name}: cpu.max={LIMITS['cpus']*100000}/100000 " \
                             f"memory.max={LIMITS['memory_mib']}MiB pids.max={LIMITS['pids']}"


def prlimit_prefix():
    """Fallback envelope using per-process POSIX resource limits."""
    memory_bytes = LIMITS['memory_mib'] * 1024 * 1024
    return (['prlimit',
             f'--as={memory_bytes}',
             f'--nproc={LIMITS["pids"]}'],
            'prlimit fallback (AS + NPROC); cpu count not namespace-isolated, '
            f'host has {os.cpu_count()} CPUs')


def fixed_initial_batches(service):
    """From an empty directory: empty prefix with empty payload, then 01/0x61."""
    reply = service.good('batch', version=0, ops=[
        operation('insert', '', ''), operation('insert', '01', A)])
    assert reply['version'] == 1, reply


def concurrent_window(service, mode, outcomes):
    """Freeze the chosen background work, then run the fixed write/read sequence."""
    gate = 'audit_page' if mode == 'verify' else 'compact_candidate'
    service.arm(gate)
    if mode == 'verify':
        service.start_verify()
    else:
        job = service.good('compact')['id']
    service.hit(gate)
    if mode == 'verify':
        service.wait_verify_progress()

    # Deterministic order: the version-1 insert of 100/0x62, then a longest read.
    write_reply = service.call('batch', version=1, ops=[operation('insert', '100', B)])
    read_reply = service.call('longest', prefix=key('100'))
    durable = bool(write_reply.get('ok') and write_reply.get('version') == 2)
    correct = bool(read_reply.get('ok') and read_reply.get('item')
                   == {'prefix': key('100'), 'payload': B} and read_reply.get('version') == 2)

    # Both must land while the background work is still unfinished.
    parked = service.good('verify_status' if mode == 'verify' else 'status')
    still_pending = parked['active'] if mode == 'verify' else parked['compaction']['status'] == 'running'
    outcomes['durable_before_background_done'] = int(durable and still_pending)
    outcomes['correct_point_reads_before_background_done'] = int(correct and still_pending)

    service.release(gate)
    if mode == 'verify':
        report = service.await_verify()
        outcomes['verify_status'] = report['status']
        outcomes['covered_version'] = report['version']
        outcomes['covered_sequence'] = report['sequence']
        outcomes['historical_verdict'] = not report['current_checked']
        # After the window the audit covers only the older physical state.
        assert report['status'] == 'passed', report
        assert (report['version'], report['sequence']) == (1, 1), report
        service.start_verify()
        current = service.await_verify()
        assert current['status'] == 'passed' and current['current_checked'], current
        assert (current['version'], current['sequence']) == (2, 2), current
        outcomes['current_verdict'] = {'version': current['version'], 'sequence': current['sequence']}
    else:
        outcomes['compaction_status'] = service.await_job(job)['status']
        status = service.good('status')
        assert (status['version'], status['sequence']) == (2, 3), status
        # A full audit on the post-compaction state closes the reference round.
        service.start_verify()
        verdict = service.await_verify()
        assert verdict['status'] == 'passed' and verdict['current_checked'], verdict
        outcomes['current_verdict'] = {'version': verdict['version'], 'sequence': verdict['sequence']}
    # Final state is identical regardless of which background work led the round.
    assert service.good('longest', prefix=key('100'))['item']['payload'] == B


def run_round(path, mode, limiter):
    path.mkdir()
    enter = limiter[0] if limiter else None
    service = Service(path / 'db', gates=path / 'gates')
    if enter is not None:
        try:
            enter(service.pid)
        except OSError as exc:
            service.close()
            raise RuntimeError(f'cannot move service into limited cgroup: {exc}') from exc
    outcomes = {'mode': mode}
    start = time.perf_counter()
    try:
        fixed_initial_batches(service)
        concurrent_window(service, mode, outcomes)
    finally:
        outcomes['duration_seconds'] = time.perf_counter() - start
        outcomes['service'] = service.close()
    assert outcomes['service']['exit'] == 0
    return outcomes


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    cgroup, cgroup_note = cgroup_limiter()
    if cgroup is None:
        fallback, cgroup_note = prlimit_prefix()
    else:
        fallback = []
    report = {
        'kind': 'online-verify-v1',
        'command': [PYTHON, '-B', 'tools/verify_online.py', *sys.argv[1:]],
        'environment': {
            'os': platform.system(), 'release': platform.release(),
            'architecture': platform.machine(), 'python': platform.python_version(),
            'transport': transport(), 'module_path': str(Path(patricia.__file__).resolve()),
            'file_system': 'local temp directory on the host root file system',
            'resource_limits_requested': LIMITS, 'resource_limiter': cgroup_note},
        'scenarios': [], 'measurements': [], 'failure': None}
    try:
        with tempfile.TemporaryDirectory(prefix='patricia-online-') as tmp:
            root = Path(tmp)
            for mode in ('verify', 'compact'):
                rows = []
                for index in range(WARMUP + REPETITIONS):
                    row = run_round(root / f'{mode}-round-{index}', mode, cgroup)
                    row.update({'round': index, 'warmup': index < WARMUP})
                    rows.append(row)
                report['scenarios'].append({'mode': mode, 'rounds': rows})
                measured = [r for r in rows if not r['warmup']]
                report['measurements'].append({
                    'scenario': mode,
                    'durable_batches_before_background_done_per_round':
                        [r['durable_before_background_done'] for r in measured],
                    'correct_point_reads_before_background_done_per_round':
                        [r['correct_point_reads_before_background_done'] for r in measured],
                    'mean_duration_seconds': statistics.mean(r['duration_seconds'] for r in measured),
                    'peak_rss_kib': max(r['service']['peak_rss_kib'] for r in measured)})
            # Every measured round must show one durable batch and one correct
            # point read before the background work completed.
            for measurement in report['measurements']:
                assert all(value == 1 for value in
                           measurement['durable_batches_before_background_done_per_round']), measurement
                assert all(value == 1 for value in
                           measurement['correct_point_reads_before_background_done_per_round']), measurement
    except Exception:
        import traceback
        report['failure'] = traceback.format_exc()
    finally:
        if cgroup is not None:
            cgroup[1]()
    report['exit_status'] = int(report['failure'] is not None)
    line = serialized(report).decode()
    if args.report_dir:
        args.report_dir.mkdir(parents=True, exist_ok=True)
        (args.report_dir / 'online_verify.json').write_text(line + '\n')
    print(line, flush=True)
    return report['exit_status']


if __name__ == '__main__':
    sys.exit(main())
