"""Regression tests for tick-based expiry, durable window advance and recovery."""
import json
import shutil
import signal
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from support import PYTHON, Service, connect, hashes, key
import window_scenario as ws
from patricia.store import canonical, frame, node_body
from patricia.tree import Node

ROOT = Path(__file__).resolve().parents[1]


def cli_request(service, obj, request_path):
    """Drive the public request CLI; fall back to inherited pipes like System tests."""
    request_path.write_text(json.dumps(obj))
    cmd = [PYTHON, '-B', '-m', 'patricia', 'request', '--input', str(request_path)]
    if service.port is None:
        with connect(service.target) as stream:
            fds = (stream.reader, stream.writer)
            return subprocess.run(cmd + ['--stream-fds', *map(str, fds)], pass_fds=fds,
                                  capture_output=True, text=True, timeout=30, cwd=ROOT)
    return subprocess.run(cmd + ['--port', str(service.port)], capture_output=True,
                          text=True, timeout=30, cwd=ROOT)


def cli_json(service, obj, request_path):
    result = cli_request(service, obj, request_path)
    try:
        return result.returncode, json.loads(result.stdout), result.stderr
    except json.JSONDecodeError:
        return result.returncode, None, result.stderr + result.stdout


class WindowSemantics(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.db = self.base / 'index'
        self.req = self.base / 'request.json'

    def test_advance_expiry_fallback_views_restart_and_zero_expiry(self):
        with Service(self.db) as service:
            self.assertEqual(service.good('batch', version=0, ops=ws.recovery_seed_ops())['version'], 1)
            status = service.good('status')
            self.assertEqual((status['version'], status['tick'], status['keys']), (1, 0, 6))

            # Every rejection is explicit and leaves tick/version/rules untouched.
            self.assertEqual(service.call('advance', version=99, target=5)['error'], 'conflict')
            self.assertEqual(service.call('advance', version=1, target=0)['error'], 'bad_tick')
            self.assertEqual(service.call('advance', version=1, target=-1)['error'], 'bad_tick')
            self.assertEqual(service.call('advance', version=1, target=2**63)['error'], 'bad_tick')
            self.assertEqual(service.call('advance', version=1, target='5')['error'], 'bad_tick')
            self.assertEqual(service.call('advance', version='1', target=5)['error'], 'bad_advance')
            self.assertEqual(service.call('batch', version=1, ops=[
                {'op': 'insert', 'prefix': key('0101'), 'payload': 'ZQ==', 'expires_at': 0}])['error'],
                'bad_tick')
            self.assertEqual(service.call('batch', version=1, ops=[
                {'op': 'insert', 'prefix': key('0101'), 'payload': 'ZQ==', 'expires_at': -2}])['error'],
                'bad_tick')
            status = service.good('status')
            self.assertEqual((status['version'], status['tick'], status['keys']), (1, 0, 6))
            # The rejected write is absent; the permanent empty prefix still answers.
            self.assertEqual(service.good('longest', prefix=key('0101'))['item'],
                             {'prefix': key(''), 'payload': ''})

            old_view = service.good('open_view')
            self.assertEqual((old_view['version'], old_view['tick']), (1, 0))
            first = service.good('scan', view=old_view['view'], prefix=key(''), limit=2)
            self.assertEqual([i['prefix'] for i in first['items']], [key(''), key('0000')])
            self.assertTrue(first['cursor'])

            advanced = service.good('advance', version=1, target=5)
            self.assertEqual(advanced, {'ok': True, 'version': 2, 'tick': 5,
                                        'expired': 1, 'expired_keys': 1})
            status = service.good('status')
            self.assertEqual((status['version'], status['tick'], status['keys']), (2, 5, 5))

            # The pinned view keeps the complete opening snapshot and its cursor works.
            cursor = first['cursor']
            old_items = list(first['items'])
            while cursor:
                page = service.good('scan', view=old_view['view'], prefix=key(''),
                                    cursor=cursor, limit=2)
                self.assertEqual((page['version'], page['tick']), (1, 0))
                old_items.extend(page['items'])
                cursor = page['cursor']
            self.assertEqual(old_items, ws.recovery_model(0))
            service.good('close_view', view=old_view['view'])

            new_view = service.good('open_view')
            self.assertEqual((new_view['version'], new_view['tick']), (2, 5))
            items, version, tick, _ = ws.scan_all(service.good, new_view['view'], limit=5)
            self.assertEqual((version, tick), (2, 5))
            self.assertEqual(items, ws.recovery_model(5))

            # Expired key falls back to the permanent empty ancestor; due-at-10 rules live yet.
            self.assertEqual(service.good('longest', prefix=key('0000'))['item'],
                             {'prefix': key(''), 'payload': ''})
            self.assertEqual(service.good('chain', prefix=key('0000'))['items'],
                             [{'prefix': key(''), 'payload': ''}])
            self.assertEqual(service.good('longest', prefix=key('0011'))['item']['payload'], 'Yw==')
            self.assertEqual([i['payload'] for i in service.good('chain', prefix=key('0001'))['items']],
                             ['', 'YQ=='])

            # Re-insertion installs a fresh permanent rule; the old expiry cannot return.
            reinsert = service.good('batch', version=2, ops=[
                {'op': 'insert', 'prefix': key('0000'), 'payload': ws.ff_payload_b64()}])
            self.assertEqual(reinsert['version'], 3)
            self.assertEqual(service.good('longest', prefix=key('0000'))['item']['payload'], '/w==')

            # An advance with zero expirations still bumps the logical version and tick.
            zero = service.good('advance', version=3, target=7)
            self.assertEqual((zero['version'], zero['tick'], zero['expired']), (4, 7, 0))
            second = service.good('advance', version=4, target=10)
            self.assertEqual((second['version'], second['tick'], second['expired']), (5, 10, 2))

            final_view = service.good('open_view')['view']
            final_items, _, _, _ = ws.scan_all(service.good, final_view, limit=4)
            self.assertEqual(final_items, [
                {'prefix': key(''), 'payload': ''},
                {'prefix': key('0000'), 'payload': ws.ff_payload_b64()},
                {'prefix': key('0010'), 'payload': 'Yg=='},
                {'prefix': key('0100'), 'payload': 'ZA=='},
            ])

        # Restart with the original directory: tick, version and rules are durable.
        with Service(self.db) as recovered:
            status = recovered.good('status')
            self.assertEqual((status['version'], status['tick'], status['keys']), (5, 10, 4))
            view = recovered.good('open_view')['view']
            items, _, _, _ = ws.scan_all(recovered.good, view, limit=4)
            self.assertEqual(items, [
                {'prefix': key(''), 'payload': ''},
                {'prefix': key('0000'), 'payload': ws.ff_payload_b64()},
                {'prefix': key('0010'), 'payload': 'Yg=='},
                {'prefix': key('0100'), 'payload': 'ZA=='},
            ])
            advanced = recovered.good('advance', version=5, target=11)
            self.assertEqual((advanced['version'], advanced['tick'], advanced['expired']), (6, 11, 0))

    def test_compaction_preserves_tick_future_expiry_and_reclaims_old_space(self):
        db = self.base / 'compact'
        with Service(db) as service:
            service.good('batch', version=0, ops=ws.recovery_seed_ops())
            seed_gen = service.good('status')['root_generation']
            old_view = service.good('open_view')['view']
            self.assertEqual(service.good('advance', version=1, target=5)['expired'], 1)
            job = service.good('compact')['id']
            self.assertEqual(service.await_job(job)['status'], 'done')
            status = service.good('status')
            self.assertEqual((status['version'], status['tick']), (2, 5))
            self.assertEqual(len(status['segments']), 2, status['segments'])
            coexist_bytes = status['logical_bytes']
            self.assertTrue((db / (seed_gen + '.pages')).exists())

            service.good('close_view', view=old_view)
            status = service.good('status')
            self.assertEqual(len(status['segments']), 1)
            self.assertLess(status['logical_bytes'], coexist_bytes)
            self.assertFalse((db / (seed_gen + '.pages')).exists())

            # Future expiry points survived the online reorganization.
            advanced = service.good('advance', version=2, target=10)
            self.assertEqual((advanced['version'], advanced['tick'], advanced['expired']), (3, 10, 2))
            self.assertEqual(service.good('longest', prefix=key('0001'))['item'],
                             {'prefix': key(''), 'payload': ''})
            self.assertEqual(service.good('longest', prefix=key('0010'))['item']['payload'], 'Yg==')

    def test_batch_and_advance_same_expected_version_compete_once(self):
        with Service(self.db) as service:
            barrier = __import__('threading').Barrier(2, timeout=5)

            def batch_call():
                barrier.wait()
                return service.call('batch', version=0, ops=[
                    {'op': 'insert', 'prefix': key('111'), 'payload': ''}])

            def advance_call():
                barrier.wait()
                return service.call('advance', version=0, target=10)

            with ThreadPoolExecutor(2) as pool:
                batch_future = pool.submit(batch_call)
                advance_future = pool.submit(advance_call)
                replies = [batch_future.result(8), advance_future.result(8)]
            ok = [r for r in replies if r.get('ok')]
            rejected = [r for r in replies if not r.get('ok')]
            self.assertEqual(len(ok), 1, replies)
            self.assertEqual(len(rejected), 1)
            self.assertEqual(rejected[0]['error'], 'conflict')

            status = service.good('status')
            self.assertEqual(status['version'], 1)
            batch_won = replies[0].get('ok')
            if batch_won:
                self.assertEqual(status['tick'], 0)
                self.assertEqual(service.good('longest', prefix=key('111'))['item']['prefix'], key('111'))
                nxt = service.good('advance', version=1, target=1)
                self.assertEqual((nxt['version'], nxt['tick']), (2, 1))
            else:
                self.assertEqual(status['tick'], 10)
                view = service.good('open_view')['view']
                items, _, _, _ = ws.scan_all(service.good, view)
                self.assertEqual(items, [])
                nxt = service.good('batch', version=1, ops=[
                    {'op': 'insert', 'prefix': key('100'), 'payload': ''}])
                self.assertEqual(nxt['version'], 2)

    def test_cli_supports_expires_at_and_advance(self):
        with Service(self.db) as service:
            rc, reply, stderr = cli_json(service, {'op': 'batch', 'version': 0, 'ops': [
                {'op': 'insert', 'prefix': key('00'), 'payload': 'YQ==', 'expires_at': 5}]}, self.req)
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(reply, {'ok': True, 'version': 1})

            rc, reply, stderr = cli_json(service, {'op': 'advance', 'version': 1, 'target': 5}, self.req)
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(reply, {'ok': True, 'version': 2, 'tick': 5, 'expired': 1,
                                     'expired_keys': 1})

            rc, reply, _ = cli_json(service, {'op': 'advance', 'version': 2, 'target': 5}, self.req)
            self.assertEqual(rc, 1)
            self.assertEqual(reply, {'ok': False, 'error': 'bad_tick'})

            # The expire_at alias is accepted as well.
            rc, reply, stderr = cli_json(service, {'op': 'batch', 'version': 2, 'ops': [
                {'op': 'insert', 'prefix': key('01'), 'payload': 'Yg==', 'expire_at': 9}]}, self.req)
            self.assertEqual(rc, 0, stderr)
            rc, reply, stderr = cli_json(service, {'op': 'advance', 'version': 3, 'target': 9}, self.req)
            self.assertEqual(rc, 0, stderr)
            self.assertEqual(reply['expired'], 1)

            self.req.write_text('{not valid json')
            result = subprocess.run([PYTHON, '-B', '-m', 'patricia', 'request',
                                     '--port', str(service.port), '--input', str(self.req)],
                                    capture_output=True, text=True, timeout=20, cwd=ROOT)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(json.loads(result.stdout)['error'], 'invalid_input')


class RecoveryKillMatrix(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def _branch(self, name, gate):
        db = self.base / name
        gates = self.base / ('gates-' + name)
        batch_wal = gate == 'batch_wal'
        advance_wal = gate == 'advance_wal'
        with Service(db, gates=gates) as service:
            self.assertEqual(service.good('batch', version=0, ops=ws.recovery_seed_ops())['version'], 1)
            pool = ThreadPoolExecutor(1)
            try:
                service.arm(gate)
                if gate.startswith('batch'):
                    task = pool.submit(service.call, 'batch', version=1, ops=[
                        {'op': 'insert', 'prefix': key('0101'), 'payload': 'ZQ==', 'expires_at': 20}])
                else:
                    task = pool.submit(service.call, 'advance', version=1, target=5)
                service.hit(gate)
                info = service.close(signal.SIGKILL)
                self.assertEqual(info['exit'], -signal.SIGKILL)
                with self.assertRaises((EOFError, OSError)):
                    task.result(5)
            finally:
                pool.shutdown(wait=False)

        with Service(db) as recovered:
            status = recovered.good('status')
            view = recovered.good('open_view')['view']
            items, _, _, _ = ws.scan_all(recovered.good, view)
            if gate.endswith('candidate'):
                # Nothing durable happened: original tick/version/rules.
                self.assertEqual((status['version'], status['tick']), (1, 0))
                self.assertEqual(items, ws.recovery_model(0))
                if gate.startswith('batch'):
                    # The gated expiry batch never committed; empty prefix is the fallback.
                    self.assertEqual(recovered.good('longest', prefix=key('0101'))['item'],
                                     {'prefix': key(''), 'payload': ''})
            elif batch_wal:
                # The expiry-bearing batch's WAL commit is durable; the reply was lost.
                self.assertEqual((status['version'], status['tick']), (2, 0))
                self.assertEqual(items, ws.recovery_model(0) + [
                    {'prefix': key('0101'), 'payload': 'ZQ=='}])
            else:
                # The advance's WAL commit is durable with tick 5 and one expiry.
                self.assertEqual((status['version'], status['tick']), (2, 5))
                self.assertEqual(items, ws.recovery_model(5))

            base_version = status['version']
            added = recovered.good('batch', version=base_version, ops=[
                {'op': 'insert', 'prefix': key('0110'), 'payload': 'Gg=='}])
            self.assertEqual(added['version'], base_version + 1)
            self.assertEqual(recovered.good('longest', prefix=key('0110'))['item'],
                             {'prefix': key('0110'), 'payload': 'Gg=='})
            recovered.close()

        with Service(db) as restarted:
            status = restarted.good('status')
            self.assertEqual(status['version'], base_version + 1)
            view = restarted.good('open_view')['view']
            items, _, _, _ = ws.scan_all(restarted.good, view)
            self.assertIn({'prefix': key('0110'), 'payload': 'Gg=='}, items)

            version, tick = status['version'], status['tick']
            if tick == 0:
                first = restarted.good('advance', version=version, target=5)
                self.assertEqual((first['version'], first['tick'], first['expired']),
                                 (version + 1, 5, 1))
                version += 1
                # Rules carrying expiry point 10 must still be readable after one window.
                self.assertEqual(restarted.good('longest', prefix=key('0001'))['item']['payload'], 'YQ==')
                second = restarted.good('advance', version=version, target=10)
                self.assertEqual((second['version'], second['tick'], second['expired']),
                                 (version + 1, 10, 2))
            else:
                self.assertEqual(tick, 5)
                second = restarted.good('advance', version=version, target=10)
                self.assertEqual((second['version'], second['tick'], second['expired']),
                                 (version + 1, 10, 2))

            view = restarted.good('open_view')['view']
            items, _, _, _ = ws.scan_all(restarted.good, view)
            expected = [
                {'prefix': key(''), 'payload': ''},
                {'prefix': key('0010'), 'payload': 'Yg=='},
                {'prefix': key('0100'), 'payload': 'ZA=='},
            ]
            if batch_wal:
                expected.append({'prefix': key('0101'), 'payload': 'ZQ=='})
            expected.append({'prefix': key('0110'), 'payload': 'Gg=='})
            self.assertEqual(items, expected)

    def test_all_kill_branches(self):
        for gate in ('batch_candidate', 'batch_wal', 'advance_candidate', 'advance_wal'):
            with self.subTest(gate=gate):
                self._branch(gate.replace('_', '-'), gate)


class LegacyAndDamage(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)

    def test_old_format_directory_opens_and_then_supports_windows(self):
        db = self.base / 'old-format'
        db.mkdir(parents=True)
        gen = 'c' * 32
        segment = db / (gen + '.pages')
        # Legacy layout: PTV1 payload page, then the valued key node (old body
        # without an expiry trailer), then the empty-edge root sentinel page.
        payload_frame = frame(b'PTV1', b'a')
        segment.write_bytes(payload_frame)
        key_offset = len(payload_frame)
        key_frame = frame(b'PTN1', node_body(Node(edge='01', value=(gen, 0))))
        with segment.open('ab') as handle:
            handle.write(key_frame)
        root_offset = key_offset + len(key_frame)
        root_frame = frame(b'PTN1', node_body(Node(edge='', zero=(gen, key_offset))))
        with segment.open('ab') as handle:
            handle.write(root_frame)
        root_record = {'seq': 1, 'version': 1, 'root': [gen, root_offset], 'keys': 1}
        (db / 'root').write_bytes(frame(b'PTR1', canonical(root_record)))
        (db / 'wal').write_bytes(b'')

        with Service(db) as service:
            status = service.good('status')
            self.assertEqual((status['version'], status['tick'], status['keys']), (1, 0, 1))
            self.assertEqual(status['root_generation'], gen)
            self.assertEqual(service.good('longest', prefix=key('01'))['item'],
                             {'prefix': key('01'), 'payload': 'YQ=='})
            view = service.good('open_view')['view']
            items, _, _, _ = ws.scan_all(service.good, view)
            self.assertEqual(items, [{'prefix': key('01'), 'payload': 'YQ=='}])

            service.good('batch', version=1, ops=[
                {'op': 'insert', 'prefix': key('10'), 'payload': 'Yg==', 'expires_at': 3}])
            advanced = service.good('advance', version=2, target=3)
            self.assertEqual((advanced['version'], advanced['tick'], advanced['expired']), (3, 3, 1))
            self.assertIsNone(service.good('longest', prefix=key('10'))['item'])
            self.assertEqual(service.good('longest', prefix=key('01'))['item']['payload'], 'YQ==')

    def test_corrupt_expiry_page_refuses_and_preserves_scene(self):
        db = self.base / 'corrupt'
        with Service(db) as service:
            service.good('batch', version=0, ops=[
                {'op': 'insert', 'prefix': key('0000'), 'payload': 'EA==', 'expires_at': 5},
                {'op': 'insert', 'prefix': key('0010'), 'payload': 'Yg=='},
            ])
        bad = self.base / 'bad-copy'
        shutil.copytree(db, bad)
        pages = sorted(bad.glob('*.pages'))
        self.assertTrue(pages)
        data = bytearray(pages[0].read_bytes())
        data[8] ^= 0xFF  # corrupt the stored CRC of the first frame
        pages[0].write_bytes(data)
        before = hashes(bad)
        process = Service(bad, expect=False)
        result = process.close(None)
        self.assertEqual(result['exit'], 1)
        self.assertIn('checksum', result['stderr'])
        self.assertEqual(hashes(bad), before)


if __name__ == '__main__':
    unittest.main()
