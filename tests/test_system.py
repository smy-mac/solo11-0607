from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest

from support import PYTHON, Service, answer, connect, hashes, key, operation, wait_for


class System(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.db = self.base / 'index'
        self.gates = self.base / 'gates'

    def compare(self, service, model, version):
        view = service.good('open_view')['view']
        cursor = None
        entries = []
        while True:
            page = service.good('scan', view=view, prefix=key(''), cursor=cursor, limit=2)
            self.assertEqual(page['version'], version)
            self.assertLessEqual(page['access']['nodes'], 2 * 129 + 6)
            self.assertEqual(page['access']['payloads'], len(page['items']))
            entries.extend(page['items'])
            cursor = page['cursor']
            if cursor is None:
                break
            self.assertLessEqual(len(entries), len(model))
        self.assertEqual(entries, answer(model, 'scan', ''))
        service.good('close_view', view=view)

    def test_tree_cli_cursor_and_atomicity(self):
        model = {'': '', '001001': 'YQ==', '001': 'Yg==', '001011': 'Yw==', '1'*128: 'ZA=='}
        with Service(self.db) as service:
            file = self.base / 'request.json'
            file.write_text(json.dumps({'op': 'batch', 'version': 0, 'ops': [
                operation('insert', bits, value) for bits, value in model.items()]}))
            cmd = [PYTHON, '-B', '-m', 'patricia', 'request', '--input', str(file)]
            if service.port is None:
                with connect(service.target) as stream:
                    fds = (stream.reader, stream.writer)
                    result = subprocess.run(cmd + ['--stream-fds', *map(str, fds)], pass_fds=fds,
                                            capture_output=True, text=True, timeout=20)
            else:
                result = subprocess.run(cmd + ['--port', str(service.port)], capture_output=True,
                                        text=True, timeout=20)
            print('cli', result)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(result.stdout)['version'], 1)
            self.compare(service, model, 1)
            for bits in ('', '0010011', '00100', '001011', '101', '1'*128):
                for op in ('longest', 'chain'):
                    result = service.good(op, prefix=key(bits))
                    hits = answer(model, op, bits)
                    self.assertEqual(result['item'] if op == 'longest' else result['items'],
                                     (hits[0] if hits else None) if op == 'longest' else hits)
            one = service.good('open_view')['view']
            two = service.good('open_view')['view']
            first = service.good('scan', view=one, prefix=key('00'), limit=1)
            self.assertEqual(first['items'], answer(model, 'scan', '00', 1))
            cursor = first['cursor']
            self.assertTrue(cursor)
            for token, query, position in ((two, '00', cursor), (one, '0', cursor), (one, '00', cursor + 'x')):
                self.assertEqual(service.call('scan', view=token, prefix=key(query), cursor=position)['error'], 'invalid_cursor')
            inner = service.good('scan', view=one, prefix=key('00100'))
            self.assertEqual(inner['items'], answer(model, 'scan', '00100'))
            self.assertEqual(service.call('longest', prefix={'bits': 1, 'hex': '81'})['error'], 'bad_prefix')
            self.assertEqual(service.call('batch', version=1, ops=[operation('replace', '', 'YR==')])['error'], 'bad_payload')
            self.assertEqual(service.call('batch', version=1, ops=[operation('delete', ''), operation('delete', '')])['error'], 'missing_key')
            self.compare(service, model, 1)
            self.assertEqual(service.good('batch', version=1, ops=[operation('insert', '10'), operation('replace', '10'),
                                  operation('delete', '10'), operation('delete', '001001'), operation('delete', '001')])['version'], 2)
            del model['001001'], model['001']
            self.assertEqual(service.good('longest', prefix=key('001001'))['item'], answer(model, 'longest', '001001')[0])
            self.compare(service, model, 2)
            service.good('close_view', view=one)
            self.assertEqual(service.call('scan', view=one, prefix=key('00'), cursor=cursor)['error'], 'invalid_view')
            self.assertEqual(service.good('scan', view=two, prefix=key('001'))['version'], 1)
        with Service(self.db) as service:
            self.assertEqual(service.call('scan', view=two, prefix=key(''))['error'], 'invalid_view')
            self.compare(service, model, 2)

    def test_competition_compaction_and_active_reader(self):
        with Service(self.db, self.gates) as service, ThreadPoolExecutor(4) as pool:
            service.good('batch', version=0, ops=[operation('insert', ''), operation('insert', '01', 'YQ==')])
            view = service.good('open_view')['view']
            first = service.good('scan', prefix=key(''), view=view, limit=1)
            original = set(service.good('status')['segments'])
            service.arm('compact_candidate')
            job = service.good('compact')['id']
            service.hit('compact_candidate')
            barrier = threading.Barrier(2, timeout=5)
            def contender(bits):
                barrier.wait()
                return service.call('batch', version=1, ops=[operation('insert', bits)])
            left, right = (pool.submit(contender, bits) for bits in ('100', '110'))
            replies = [left.result(8), right.result(8)]
            self.assertEqual(sum(r['ok'] for r in replies), 1)
            self.assertEqual(next(r['error'] for r in replies if not r['ok']), 'conflict')
            service.arm('active_read')
            read = pool.submit(service.good, 'scan', view=view, prefix=key(''), cursor=first['cursor'], limit=1)
            service.hit('active_read')
            service.good('close_view', view=view)
            service.release('compact_candidate')
            self.assertEqual(service.await_job(job)['status'], 'done')
            current = service.good('status')
            self.assertEqual((current['version'], current['sequence']), (2, 3))
            self.assertTrue(original <= set(current['segments']))
            self.assertTrue(all((self.db / (g + '.pages')).exists() for g in original))
            held_bytes = current['logical_bytes']
            service.release('active_read')
            old = read.result(8)
            self.assertEqual((old['version'], old['items'], old['cursor']), (1, answer({'01': 'YQ=='}, 'scan', ''), None))
            final = service.good('status')
            self.assertEqual(len(final['segments']), 1)
            self.assertLess(final['logical_bytes'], held_bytes)
            self.assertTrue(all(not (self.db / (g + '.pages')).exists() for g in original))
            winner = '100' if replies[0]['ok'] else '110'
            self.compare(service, {'': '', '01': 'YQ==', winner: ''}, 2)

    def test_capacity_directory_lock_and_request_eof(self):
        with Service(self.db, budget=16384) as service:
            before = hashes(self.db)
            result = service.call('batch', version=0, ops=[operation('insert', f'{n:08b}', 'YQ==') for n in range(32)])
            self.assertEqual(result['error'], 'capacity')
            self.assertEqual(hashes(self.db), before)
            second = Service(self.db, expect=False)
            stopped = second.close(None)
            self.assertEqual(stopped['exit'], 1)
            self.assertIn('directory_locked', stopped['stderr'])
            self.assertEqual(hashes(self.db), before)
            views = [service.good('open_view')['view'] for _ in range(16)]
            self.assertEqual(service.call('open_view')['error'], 'view_capacity')
            service.good('close_view', view=views[0])
            service.good('open_view')
            with connect(service.target) as conn:
                conn.sendall(struct.pack('>I', 30) + b'{')
                conn.shutdown(socket.SHUT_WR)
                self.assertEqual(conn.recv(1), b'')
            with connect(service.target) as conn:
                start = time.monotonic()
                conn.sendall(b'\x00')
                time.sleep(1)
                conn.sendall(b'\x00')
                time.sleep(1)
                conn.sendall(b'\x00')
                self.assertTrue(conn.recv(4096))
                self.assertLess(time.monotonic() - start, 3.8)
            service.good('status')

    def test_shutdown_with_queued_writer_active_reader_and_eof(self):
        service = Service(self.db, self.gates)
        self.addCleanup(service.close)
        service.arm('batch_candidate')
        service.arm('active_read')
        with ThreadPoolExecutor(5) as pool:
            first = pool.submit(service.call, 'batch', version=0, ops=[operation('insert', '')])
            service.hit('batch_candidate')
            read = pool.submit(service.call, 'longest', prefix=key(''))
            service.hit('active_read')
            (self.gates / 'request_enqueued.observe').touch()
            queued = [pool.submit(service.call, 'batch', version=0, ops=[operation('insert', '0')]) for _ in range(3)]
            seen = self.gates / 'request_enqueued.seen'
            wait_for(lambda: seen.exists() and seen.stat().st_size == 3)
            with connect(service.target) as partial:
                partial.sendall(b'\x00')
                started = time.monotonic()
                os.kill(service.pid, signal.SIGTERM)
                try:
                    self.assertEqual(partial.recv(1), b'')
                except ConnectionResetError:
                    # Closing a TCP socket with unread data may send a reset.
                    pass
                service.release('batch_candidate')
                service.release('active_read')
                self.assertEqual(service.close(None)['exit'], 0)
                self.assertLess(time.monotonic() - started, 10)
            for future in [first, read, *queued]:
                try:
                    self.assertFalse(future.result(3)['ok'])
                except (EOFError, OSError):
                    pass
        with Service(self.db) as recovered:
            self.compare(recovered, {}, 0)

    def test_watchdog_kills_stalled_shutdown(self):
        with Service(self.db, self.gates) as service, ThreadPoolExecutor(1) as pool:
            service.arm('active_read')
            blocked = pool.submit(service.call, 'longest', prefix=key(''))
            service.hit('active_read')
            start = time.monotonic()
            self.assertEqual(service.close()['exit'], -signal.SIGKILL)
            self.assertLess(time.monotonic() - start, 12)
            with self.assertRaises((EOFError, OSError)):
                blocked.result(3)

    def test_sigkill_at_durable_boundaries(self):
        for gate in ('batch_candidate', 'batch_wal', 'batch_rotation', 'compact_candidate', 'compact_wal', 'compact_rotation'):
            with self.subTest(gate=gate):
                db = self.base / gate
                with Service(db, self.gates) as service, ThreadPoolExecutor(1) as pool:
                    service.good('batch', version=0, ops=[operation('insert', '0', 'YQ==')])
                    old = service.good('status')['root_generation']
                    service.arm(gate)
                    if gate.startswith('batch'):
                        task = pool.submit(service.call, 'batch', version=1, ops=[operation('insert', '1', 'Yg==')])
                    else:
                        service.good('compact')
                        task = None
                    service.hit(gate)
                    self.assertEqual(service.close(signal.SIGKILL)['exit'], -signal.SIGKILL)
                    if task:
                        with self.assertRaises((EOFError, OSError)):
                            task.result(3)
                model, version = {'0': 'YQ=='}, 1
                if gate in ('batch_wal', 'batch_rotation'):
                    model['1'], version = 'Yg==', 2
                with Service(db) as service:
                    self.compare(service, model, version)
                    if gate.startswith('compact'):
                        self.assertEqual(service.good('status')['root_generation'] == old, gate == 'compact_candidate')
                    self.assertEqual(service.good('batch', version=version, ops=[operation('insert', '111')])['version'], version + 1)
                    model['111'] = ''
                    self.compare(service, model, version + 1)
                with Service(db) as service:
                    self.compare(service, model, version + 1)

    def test_ambiguous_io_halts_and_replays(self):
        with Service(self.db, self.gates) as service:
            service.good('batch', version=0, ops=[operation('insert', '10')])
            (self.gates / 'batch_wal.error').touch()
            with self.assertRaises((EOFError, OSError)):
                service.call('batch', version=1, ops=[operation('insert', '11', 'YQ==')])
            exit_info = service.close(None)
            self.assertEqual(exit_info['exit'], 1)
            self.assertIn('injected I/O error', exit_info['stderr'])
            self.assertGreater((self.db / 'wal').stat().st_size, 0)
        with Service(self.db) as service:
            self.compare(service, {'10': '', '11': 'YQ=='}, 2)
            service.good('batch', version=2, ops=[operation('delete', '10')])
        with Service(self.db) as service:
            self.compare(service, {'11': 'YQ=='}, 3)

    def test_torn_wal_and_corruption_preservation(self):
        with Service(self.db) as service:
            service.good('batch', version=0, ops=[operation('insert', '101', 'YQ==')])
        wal = self.db / 'wal'
        with wal.open('ab') as file:
            file.write(b'PTW1\x00\x00')
            file.flush()
            os.fsync(file.fileno())
        with Service(self.db) as service:
            self.compare(service, {'101': 'YQ=='}, 1)
            self.assertEqual(wal.stat().st_size, 0)
            service.good('batch', version=1, ops=[operation('insert', '111')])
        bad_page = self.base / 'bad-page'
        import shutil
        shutil.copytree(self.db, bad_page)
        page = sorted(bad_page.glob('*.pages'))[0]
        data = bytearray(page.read_bytes())
        data[8] ^= 255
        page.write_bytes(data)
        # Leave a provably torn tail and orphan beside damage to detect premature cleanup.
        (bad_page / 'wal').write_bytes(b'PTW1\x00')
        (bad_page / ('f'*32 + '.pages')).write_bytes(b'candidate')
        (bad_page / 'root.next').write_bytes(b'incomplete checkpoint')
        wal.write_bytes(struct.pack('>4sII', b'PTW1', 2, 0) + b'{}')
        for directory in (self.db, bad_page):
            before = hashes(directory)
            process = Service(directory, expect=False)
            result = process.close(None)
            self.assertEqual(result['exit'], 1)
            self.assertIn('checksum', result['stderr'])
            self.assertEqual(hashes(directory), before)


if __name__ == '__main__':
    unittest.main()
