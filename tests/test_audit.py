"""Online verification: progress, corruption verdicts, snapshots and recovery."""
from pathlib import Path
import hashlib
import json
import shutil
import signal
import subprocess
import tempfile
import threading
import time
import unittest

from support import PYTHON, Service, connect, hashes, key, operation, wait_for

A = 'YQ=='  # single byte 0x61
B = 'Yg=='  # single byte 0x62


def payload_frames(path):
    """Return (file, offset) pairs of PTV1 payload frames across segment files."""
    frames = []
    for page in sorted(path.glob('*.pages')):
        data = page.read_bytes()
        pos = 0
        while pos < len(data):
            tag = data[pos:pos + 4]
            length = int.from_bytes(data[pos + 4:pos + 8], 'big')
            if tag == b'PTV1':
                frames.append((page, pos + 8))
            pos += 8 + length
    return frames


def flip_byte(path, offset):
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(data)


def durable_scene(path):
    """Immutable segments and the manifest; the WAL is a transient journal."""
    return {file.name: hashlib.sha256(file.read_bytes()).hexdigest()
            for file in path.iterdir() if file.name != 'wal'}


class Audit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.db = self.base / 'index'
        self.gates = self.base / 'gates'
        self.gates.mkdir(parents=True, exist_ok=True)

    def initial_batch(self, service):
        return service.good('batch', version=0, ops=[
            operation('insert', '', ''), operation('insert', '01', A)])

    def test_empty_index_reaches_a_complete_verdict(self):
        with Service(self.db) as service:
            self.assertEqual(service.good('status')['keys'], 0)
            report = service.start_verify()
            self.assertEqual((report['version'], report['sequence'], report['keys_total']), (0, 0, 0))
            settled = service.await_verify()
            self.assertEqual(settled['status'], 'passed')
            self.assertTrue(settled['current_checked'])
            self.assertEqual((settled['nodes_checked'], settled['payloads_checked']), (0, 0))
            # The CLI must be able to start and query verification too.
            request = self.base / 'verify.json'
            request.write_text(json.dumps({'op': 'verify'}))
            cmd = [PYTHON, '-B', '-m', 'patricia', 'request', '--input', str(request)]
            if service.port is None:
                with connect(service.target) as stream:
                    fds = (stream.reader, stream.writer)
                    result = subprocess.run(cmd + ['--stream-fds', *map(str, fds)], pass_fds=fds,
                                            capture_output=True, text=True, timeout=20)
            else:
                result = subprocess.run(cmd + ['--port', str(service.port)], capture_output=True,
                                        text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result)
            self.assertEqual(json.loads(result.stdout)['status'], 'running')
            self.assertEqual(service.await_verify()['status'], 'passed')

    def test_verify_busy_and_idle_status(self):
        with Service(self.db, self.gates) as service:
            idle = service.good('verify_status')
            self.assertEqual((idle['active'], idle['status'], idle['current_checked']),
                             (False, 'idle', False))
            service.arm('audit_page')
            self.initial_batch(service)
            first = service.start_verify()
            service.hit('audit_page')
            busy = service.call('verify')
            self.assertEqual(busy['ok'], False)
            self.assertEqual(busy['error'], 'verify_busy')
            progress = service.good('verify_status')
            self.assertEqual(progress['id'], first['id'])
            self.assertTrue(progress['active'])
            self.assertGreaterEqual(progress['pages_checked'], 1)
            service.release('audit_page')
            settled = service.await_verify()
            self.assertEqual(settled['status'], 'passed')
            # After completion a new verification may start.
            second = service.start_verify()
            self.assertNotEqual(second['id'], first['id'])
            self.assertEqual(service.await_verify()['status'], 'passed')

    def test_online_progress_while_writes_and_reads_commit(self):
        with Service(self.db, self.gates) as service:
            self.initial_batch(service)
            service.arm('audit_page')
            service.start_verify()
            service.hit('audit_page')
            service.wait_verify_progress()
            results = {}

            def write():
                results['write'] = service.call('batch', version=1,
                                                ops=[operation('insert', '100', B)])

            def read_back():
                results['read'] = service.call('longest', prefix=key('100'))

            # Hold the write just after the durable root is published so the
            # read observes the committed version while both requests are still
            # outstanding; both complete inside the normal request deadlines.
            service.arm('batch_published')
            writer = threading.Thread(target=write)
            writer.start()
            service.hit('batch_published')
            reader = threading.Thread(target=read_back)
            reader.start()
            time.sleep(0.15)
            service.release('batch_published')
            writer.join(10)
            reader.join(10)
            self.assertFalse(writer.is_alive() or reader.is_alive())
            self.assertEqual(results['write'], {'ok': True, 'version': 2})
            self.assertEqual(results['read']['ok'], True)
            self.assertEqual(results['read']['item'], {'prefix': key('100'), 'payload': B})
            self.assertEqual(results['read']['version'], 2)
            # The audit never finished while either request was outstanding.
            self.assertTrue(service.good('verify_status')['active'])
            service.release('audit_page')
            report = service.await_verify()
            self.assertEqual(report['status'], 'passed', report)
            # Coverage is the historical state: version 1 / sequence 1, never version 2.
            self.assertEqual((report['version'], report['sequence']), (1, 1))
            self.assertFalse(report['current_checked'])
            status = service.good('status')
            self.assertEqual((status['version'], status['sequence']), (2, 2))
            # A fresh audit now covers the current physical state.
            service.start_verify()
            current = service.await_verify()
            self.assertEqual(current['status'], 'passed')
            self.assertEqual((current['version'], current['sequence']), (2, 2))
            self.assertTrue(current['current_checked'])

    def test_same_version_new_physical_sequence_is_not_covered(self):
        with Service(self.db, self.gates) as service:
            self.initial_batch(service)
            service.arm('audit_page')
            service.start_verify()
            service.hit('audit_page')
            job = service.good('compact')['id']
            # Compaction cannot reclaim while the audit pins the old root.
            service.release('audit_page')
            self.assertEqual(service.await_job(job)['status'], 'done')
            report = service.await_verify()
            self.assertEqual(report['status'], 'passed')
            self.assertEqual((report['version'], report['sequence']), (1, 1))
            status = service.good('status')
            self.assertEqual((status['version'], status['sequence']), (1, 2))
            # Same logical version, newer physical sequence: the old verdict is stale.
            self.assertFalse(service.good('verify_status')['current_checked'])
            service.start_verify()
            current = service.await_verify()
            self.assertEqual((current['version'], current['sequence']), (1, 2))
            self.assertTrue(current['current_checked'])

    def test_current_state_corruption_quarantines_and_recovery_preserves_scene(self):
        copy = self.base / 'copy'
        with Service(self.db) as service:
            self.initial_batch(service)
            # Warm the cache with an ordinary query that decodes the 01 payload.
            self.assertEqual(service.good('longest', prefix=key('01'))['item']['payload'], A)
        # Start from a healthy copy; the damage is introduced while it is online,
        # with no write or compaction in between.
        shutil.copytree(self.db, copy)
        gates = self.base / 'gates-copy'
        with Service(copy, gates) as service:
            self.assertEqual(service.good('longest', prefix=key('01'))['item']['payload'], A)
            page, offset = payload_frames(copy)[0]
            flip_byte(page, offset)
            # Snapshot after the deliberate damage: preservation means the service
            # neither repairs the byte nor rewrites any durable file or manifest.
            damaged = durable_scene(copy)
            service.start_verify()
            report = service.await_verify()
            self.assertEqual(report['status'], 'corrupt', report)
            self.assertTrue(report['found_corrupt'])
            self.assertTrue(report['current_checked'])
            self.assertTrue(service.good('verify_status')['quarantined'])
            # Further batches and compactions are refused while reads stay available.
            self.assertEqual(service.call('batch', version=1,
                                          ops=[operation('insert', '100', B)])['error'], 'index_corrupt')
            self.assertEqual(service.call('compact')['error'], 'index_corrupt')
            stopped = service.close(signal.SIGTERM)
            self.assertEqual(stopped['exit'], 0)
        # The audit never mutates storage; the damaged segment is preserved.
        self.assertEqual(durable_scene(copy), damaged)
        # A normal start over the damaged directory refuses readiness.
        failed = Service(copy, expect=False)
        result = wait_for(failed.poll, 15)
        self.assertEqual(result['exit'], 1)
        self.assertIn('checksum', result['stderr'])
        self.assertEqual(durable_scene(copy), damaged)

    def test_old_view_damage_never_blocks_the_healthy_current_index(self):
        with Service(self.db, self.gates) as service:
            self.initial_batch(service)
            service.arm('audit_page')
            service.start_verify()
            service.hit('audit_page')
            view = service.good('open_view')
            old_generations = set(service.good('status')['segments'])
            # Overlapping compaction confirms while the audit keeps the old view.
            job = service.good('compact')['id']
            self.assertEqual(service.await_job(job)['status'], 'done')
            middle = service.good('status')
            self.assertEqual((middle['version'], middle['sequence']), (1, 2))
            # The audit pins the old generations, so they must still be on disk.
            self.assertTrue(old_generations <= set(middle['segments']))
            # Damage one byte inside an old-copy-only payload page. The audit has
            # only read its root node so far; payload pages are still unvisited.
            old_files = [p for p in sorted(self.db.glob('*.pages')) if p.name[:-6] in old_generations]
            old_payloads = [(file, offset) for file in old_files for (page, offset) in payload_frames(self.db)
                            if page == file]
            self.assertTrue(old_payloads)
            target, offset = old_payloads[0]
            flip_byte(target, offset)
            service.release('audit_page')
            report = service.await_verify()
            self.assertEqual(report['status'], 'corrupt', report)
            self.assertEqual((report['version'], report['sequence']), (1, 1))
            self.assertFalse(report['current_checked'])
            # The healthy current index keeps accepting writes; reads stay correct.
            self.assertFalse(service.good('verify_status')['quarantined'])
            self.assertEqual(service.good('batch', version=1,
                                          ops=[operation('insert', '100', B)])['version'], 2)
            self.assertEqual(service.good('longest', prefix=key('100'))['item']['payload'], B)
            # The old, damaged verdict must not masquerade as a current pass.
            self.assertFalse(service.good('verify_status')['current_checked'])
            service.good('close_view', view=view['view'])
            service.start_verify()
            current = service.await_verify()
            self.assertEqual(current['status'], 'passed', current)
            self.assertTrue(current['current_checked'])
            # Once the old view and audit are gone, unreclaimed old space is collectible.
            status = service.good('status')
            self.assertFalse(old_generations & set(status['segments']))
            # The operator can still commit another batch and read it back.
            self.assertEqual(service.good('batch', version=2,
                                          ops=[operation('insert', '111')])['version'], 3)
            self.assertEqual(service.good('longest', prefix=key('111'))['version'], 3)

    def test_sigkill_keeps_commits_and_never_reports_interrupted_audit(self):
        copy = self.base / 'copy'
        with Service(self.db, self.gates) as service:
            self.initial_batch(service)
            service.arm('audit_page')
            service.start_verify()
            service.hit('audit_page')
            self.assertEqual(service.good('batch', version=1,
                                          ops=[operation('insert', '100', B)])['version'], 2)
            self.assertEqual(service.close(signal.SIGKILL)['exit'], -signal.SIGKILL)
        with Service(self.db) as service:
            self.assertEqual(service.good('longest', prefix=key('100'))['item']['payload'], B)
            # The interrupted in-memory audit is gone; it is never reported as passed.
            idle = service.good('verify_status')
            self.assertEqual(idle['status'], 'idle')
            self.assertFalse(idle['current_checked'])
            service.start_verify()
            self.assertEqual(service.await_verify()['status'], 'passed')
            self.assertEqual(service.good('batch', version=2,
                                          ops=[operation('insert', '111')])['version'], 3)
            self.assertEqual(service.good('longest', prefix=key('111'))['item']['payload'], '')
        with Service(self.db) as again:
            self.assertEqual(again.good('longest', prefix=key('111'))['version'], 3)
            again.start_verify()
            self.assertEqual(again.await_verify()['status'], 'passed')

    def test_injected_io_error_is_incomplete_and_audit_is_read_only(self):
        with Service(self.db, self.gates) as service:
            self.initial_batch(service)
            before = hashes(self.db)
            (self.gates / 'audit_page.error').touch()
            service.start_verify()
            report = service.await_verify()
            self.assertEqual(report['status'], 'incomplete', report)
            self.assertTrue(report['incomplete'])
            self.assertFalse(report['found_corrupt'])
            self.assertFalse(report['current_checked'])
            # A later healthy run still reaches a full pass; nothing on disk changed.
            service.start_verify()
            self.assertEqual(service.await_verify()['status'], 'passed')
            self.assertEqual(hashes(self.db), before)
            # Normal writes remain available after an inconclusive run.
            self.assertEqual(service.good('batch', version=1,
                                          ops=[operation('insert', '100', B)])['version'], 2)


if __name__ == '__main__':
    unittest.main()
