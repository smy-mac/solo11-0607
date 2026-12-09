#!/usr/bin/env python3
"""Offline process verification and mixed-load measurement."""
import argparse
import base64
from collections import defaultdict
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time
import traceback

ROOT = Path(__file__).resolve().parents[1]
WORKLOAD = {'records': 2048, 'concurrency': 4, 'warmup': 1, 'repetitions': 3,
            'seed': 49173, 'operations_per_client': 240}
sys.path[:0] = [str(ROOT), str(ROOT / 'tests')]

import patricia
from support import PYTHON, Service, answer, key, operation, request, transport
import window_scenario as window_spec

# Loaded in the supervisor, then in each fresh Python interpreter via sitecustomize.
OFFLINE = '''import socket
import sys


def guard(event, args):
    if event in ('socket.connect', 'socket.bind', 'socket.sendto', 'socket.getaddrinfo'):
        host = args[0] if event == 'socket.getaddrinfo' else args[1]
        if isinstance(host, tuple):
            host = host[0]
        if host not in ('127.0.0.1', '::1'):
            raise PermissionError('baseline permits numeric loopback addresses only')
    if event in ('socket.gethostbyname', 'socket.gethostbyaddr', 'socket.getnameinfo'):
        raise PermissionError('baseline disables name resolution')
    if event == 'socket.__new__' and args[1] not in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
        raise PermissionError('baseline disallows non-IP network sockets')


sys.addaudithook(guard)
'''


def serialized(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def workload():
    import random
    rng = random.Random(WORKLOAD['seed'])
    initial = {'': '', '1'*128: 'AA=='}
    while len(initial) < WORKLOAD['records']:
        width = rng.randrange(5, 129)
        bits = f'{rng.getrandbits(width):0{width}b}'
        initial.setdefault(bits, base64.b64encode(rng.randbytes(24)).decode())
    keys = sorted(initial)
    clients = []
    for index in range(4):
        plan = []
        for round_number in range(WORKLOAD['operations_per_client']):
            if index < 2:
                bits = rng.choice(keys)
                op = ('longest', 'chain', 'scan')[round_number % 3]
                query = bits[:rng.randrange(len(bits) + 1)] if op == 'scan' else (bits + '01101')[:128]
                plan.append([op, query, 7])
            else:
                partition = keys[index-2::2]
                chosen = rng.sample(partition, 2)
                plan.append([(bits, base64.b64encode(rng.randbytes(32)).decode()) for bits in chosen])
        clients.append(plan)
    return {'initial': sorted(initial.items()), 'plans': clients, 'compact_after_operations': 120}


def client(index, plan, port, start, midpoint, compacted, write_barrier, output):
    try:
        with open(output.with_suffix('.stdout'), 'wb') as stdout, open(output.with_suffix('.stderr'), 'wb') as stderr:
            os.dup2(stdout.fileno(), 1)
            os.dup2(stderr.fileno(), 2)
            log = []
            wire = 0

            def call(op, **kwargs):
                nonlocal wire
                wire += 1
                return request(port, dict(kwargs, op=op))

            def good(op, **kwargs):
                reply = call(op, **kwargs)
                assert reply['ok'], reply
                return reply

            start.wait(20)
            for i, item in enumerate(plan):
                if i == 120:
                    midpoint.wait(30)
                    if index >= 2:
                        assert compacted.wait(20), 'compaction did not finish'
                if index < 2:
                    op, query, limit = item
                    args = {'prefix': key(query)}
                    if op == 'scan':
                        view = good('open_view')
                        reply = good(op, **args, view=view['view'], limit=limit)
                        assert reply['version'] == view['version']
                        good('close_view', view=view['view'])
                    else:
                        reply = good(op, **args)
                    log.append(reply)
                else:
                    base = good('status')['version']
                    write_barrier.wait(20)
                    reply = call('batch', version=base, ops=[operation('replace', bits, raw) for bits, raw in item])
                    write_barrier.wait(20)
                    log.append({'base': base, 'reply': reply})
            output.write_bytes(serialized({'wire': wire, 'operations': log}))
            print(json.dumps({'client': index, 'logical_operations': len(log), 'wire_requests': wire}), flush=True)
    except BaseException:
        traceback.print_exc()
        raise


def verify_replay(manifest, logs, service, initial_version):
    snapshots = defaultdict(list)
    changes = {}
    rejected = 0
    for index, content in enumerate(logs):
        plan = manifest['plans'][index]
        entries = content['operations']
        assert len(entries) == len(plan)
        for i, (item, entry) in enumerate(zip(plan, entries)):
            if index < 2:
                snapshots[entry['version']].append((item, entry))
            else:
                assert entry['base'] == initial_version + i, entry
                reply = entry['reply']
                if reply['ok']:
                    version = reply['version']
                    assert version == entry['base'] + 1 and version not in changes
                    changes[version] = item
                else:
                    assert reply['error'] == 'conflict', reply
                    rejected += 1
    size = WORKLOAD['operations_per_client']
    final_version = initial_version + size
    assert rejected == size and set(changes) == set(range(initial_version + 1, final_version + 1))
    assert set(snapshots) <= set(range(initial_version, final_version + 1))
    expected = dict(manifest['initial'])
    for version in range(initial_version, final_version + 1):
        expected.update(changes.get(version, ()))
        for (op, query, limit), reply in snapshots[version]:
            hits = answer(expected, op, query, limit)
            actual = [reply['item']] if op == 'longest' and reply['item'] is not None else (
                [] if op == 'longest' else reply['items'])
            assert actual == hits, (op, query, version, actual, hits)
            assert reply['access']['payloads'] == len(hits)
            if op == 'scan':
                assert bool(reply['cursor']) == (len(answer(expected, op, query, limit + 1)) > limit)
    assert service.good('status')['version'] == final_version
    view = service.good('open_view')['view']
    cursor = None
    actual = []
    for _ in range((len(expected) + 63) // 64):
        page = service.good('scan', view=view, prefix=key(''), cursor=cursor)
        assert page['version'] == final_version
        actual.extend(page['items'])
        cursor = page['cursor']
        if cursor is None:
            break
    service.good('close_view', view=view)
    assert cursor is None and actual == answer(expected, 'scan', '', len(expected))
    return len(changes), rejected


def run_round(path, manifest, report):
    path.mkdir()
    context = multiprocessing.get_context('fork')
    start, midpoint = context.Barrier(5), context.Barrier(5)
    compacted, write_barrier = context.Event(), context.Barrier(2)
    processes = []
    service = Service(path / 'db')
    try:
        initial = manifest['initial']
        version = 0
        for offset in range(0, len(initial), 32):
            version = service.good('batch', version=version, ops=[
                operation('insert', bits, raw) for bits, raw in initial[offset:offset+32]])['version']
        assert version == 64
        for index, plan in enumerate(manifest['plans']):
            process = context.Process(target=client, args=(index, plan, service.target, start, midpoint,
                                                          compacted, write_barrier, path / f'client-{index}.json'))
            process.start()
            processes.append(process)
        begin = time.perf_counter()
        start.wait(20)
        midpoint.wait(30)
        job = service.good('compact')['id']
        assert service.await_job(job)['status'] == 'done'
        compacted.set()
        deadline = time.monotonic() + 45
        for process in processes:
            process.join(max(0, deadline - time.monotonic()))
            assert process.exitcode == 0, process.exitcode
        duration = time.perf_counter() - begin
        logs = [json.loads((path / f'client-{i}.json').read_bytes()) for i in range(4)]
        commits, rejects = verify_replay(manifest, logs, service, version)
        count = sum(len(entry['operations']) for entry in logs)
        report.update({'duration_seconds': duration, 'throughput_ops_per_second': count / duration,
                       'logical_operations': count, 'client_wire_requests': sum(entry['wire'] for entry in logs),
                       'initialization_commits': version, 'commits': commits, 'conflicts': rejects,
                       'compaction_jobs': 1})
    finally:
        for process in processes:
            if process.is_alive():
                process.kill()
            process.join(5)
        report['clients'] = [{'exit': process.exitcode, **{
            name: (path / f'client-{i}.{name}').read_text(errors='replace')
            for name in ('stdout', 'stderr') if (path / f'client-{i}.{name}').exists()}}
            for i, process in enumerate(processes)]
        report['service'] = service.close()
    assert report['service']['exit'] == 0


def environment():
    limits = {}
    for name in ('cpu.max', 'memory.max', 'pids.max'):
        path = Path('/sys/fs/cgroup') / name
        limits[name] = path.read_text().strip() if path.is_file() else 'unknown'
    return {'os': platform.system(), 'release': platform.release(), 'architecture': platform.machine(),
            'hostname': platform.node(), 'python': platform.python_version(),
            'image': os.environ.get('BASELINE_IMAGE_ID', 'unknown'), 'cgroup': limits,
            'network': 'Python audit policy permits numeric loopback only; network namespace isolation unknown',
            'target_mac_performance': 'unknown', 'transport': transport(), 'module_path': str(Path(patricia.__file__).resolve())}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--report-dir', type=Path)
    args = parser.parse_args()
    command = ['python3', '-B', 'tools/verify_baseline.py', *sys.argv[1:]]
    report = {'kind': 'systems-baseline-v1', 'workload': dict(WORKLOAD), 'command': command,
              'environment': environment(), 'checks': [], 'measurements': [], 'rounds': [],
              'measurement_scope': {'throughput': 'logical client operations including rejected writes, from start barrier through client exits, including compaction and excluding initialization and replay; mean of three measured rounds',
                                    'peak_rss': 'maximum of three measured service PID lifetime highs from direct wait4; Linux KiB or Darwin bytes divided by 1024; excludes watchdog, clients and supervisor'}}
    failure = None
    with tempfile.TemporaryDirectory(prefix='patricia-baseline-') as tmp:
        path = Path(tmp)
        try:
            assert Path(patricia.__file__).resolve().is_relative_to(ROOT)
            assert platform.system() in ('Linux', 'Darwin')
            (path / 'sitecustomize.py').write_text(OFFLINE)
            os.environ['PYTHONPATH'] = str(path)
            os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
            exec(compile(OFFLINE, 'sitecustomize.py', 'exec'), {})
            manifest = workload()
            report['workload']['input_sha256'] = hashlib.sha256(serialized(manifest)).hexdigest()
            test_cmd = [PYTHON, '-B', '-m', 'unittest', 'discover', '-s', 'tests', '-v']
            test = subprocess.run(test_cmd, cwd=ROOT, capture_output=True, text=True, timeout=300)
            report['tests'] = {'command': test_cmd, 'exit': test.returncode,
                               'stdout': test.stdout, 'stderr': test.stderr}
            report['checks'].append({'name': 'normal requests, capacity and corruption protection, concurrent snapshots and compaction, SIGKILL recovery and shutdown, tick expiry and window advance',
                                     'passed': test.returncode == 0})
            assert test.returncode == 0, 'system tests failed'
            try:
                for i in range(WORKLOAD['warmup'] + WORKLOAD['repetitions']):
                    row = {'round': i, 'warmup': i < WORKLOAD['warmup']}
                    report['rounds'].append(row)
                    run_round(path / f'round-{i}', manifest, row)
            except Exception:
                report['checks'].append({'name': 'four-process mixed load and independent version replay', 'passed': False})
                raise
            report['checks'].append({'name': 'four-process mixed load and independent version replay', 'passed': True})
            measured = [row for row in report['rounds'] if not row['warmup']]
            report['measurements'] = [
                {'name': 'throughput', 'unit': 'ops/s', 'value': statistics.mean(row['throughput_ops_per_second'] for row in measured)},
                {'name': 'peak_rss', 'unit': 'KiB', 'value': max(row['service']['peak_rss_kib'] for row in measured)}]
            assert all(m['value'] > 0 for m in report['measurements'])
            # The tick-window acceptance entry: fixed 2048-key switch, 1 warmup +
            # 3 measured rounds under the 3,400,000 byte budget, space caps,
            # cursor/snapshot semantics, compaction reclamation and SIGKILL branches.
            window_report_dir = path / 'window-report'
            window_cmd = [PYTHON, '-B', str(ROOT / 'tools' / 'verify_window.py'),
                          '--report-dir', str(window_report_dir)]
            window = subprocess.run(window_cmd, cwd=ROOT, capture_output=True, text=True, timeout=900)
            report['window_verify'] = {'command': window_cmd, 'exit': window.returncode,
                                       'stdout_tail': window.stdout[-4000:],
                                       'stderr_tail': window.stderr[-4000:]}
            window_path = window_report_dir / 'window.json'
            if window_path.exists():
                window_report = json.loads(window_path.read_text())
                report['window'] = {
                    'exit_status': window_report.get('exit_status'),
                    'measurements': window_report.get('measurements'),
                    'rounds': [{k: row.get(k) for k in ('round', 'warmup', 'window_peak_logical_bytes',
                                                        'checkpoint_logical_bytes', 'window_seconds',
                                                        'cli_wire_requests', 'max_cli_latency_seconds',
                                                        'service_peak_rss_kib', 'service_exit', 'checks_passed')}
                               for row in window_report.get('rounds', [])],
                    'recovery_passed': window_report.get('recovery', {}).get('passed'),
                    'old_format_passed': window_report.get('old_format', {}).get('passed'),
                    'checks': window_report.get('checks', []),
                    'failure': window_report.get('failure')}
            assert window.returncode == 0 and window_path.exists(), (
                'window verification failed', window.stderr[-4000:], window.stdout[-4000:])
            assert report['window']['measurements']['window_peak_logical_bytes_max'] <= window_spec.BUDGET_BYTES
            assert report['window']['measurements']['checkpoint_logical_bytes_max'] <= window_spec.CHECKPOINT_LOGICAL_LIMIT
            report['checks'].append({'name': 'fixed tick-window switch with budget and SIGKILL recovery '
                                            '(tools/verify_window.py)', 'passed': True})
        except Exception:
            failure = traceback.format_exc()
            report['failure'] = failure
            report['checks'].append({'name': 'baseline or window phase', 'passed': False})
        report['exit_status'] = int(failure is not None)
        report['report_sha256'] = hashlib.sha256(serialized(report)).hexdigest()
        line = serialized(report).decode()
        if args.report_dir:
            args.report_dir.mkdir(parents=True, exist_ok=True)
            (args.report_dir / 'baseline.json').write_text(line + '\n')
        print(line, flush=True)
    return int(failure is not None)


if __name__ == '__main__':
    os.chdir(ROOT)
    sys.exit(main())
