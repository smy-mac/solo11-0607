"""Regression tests for persistent prefix quotas.

Covers the distinguishable rejection codes, key-count accounting (exact key,
descendants, empty payload, ancestor exclusion, nested overlap), end-of-batch
adjudication with whole-batch rollback, version competition with batches,
persistence across restart/compaction, SIGKILL recovery at the durable quota
boundary, and opening a directory written by the pre-quota baseline.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import io
import os
import shutil
import signal
import subprocess
import tarfile
import tempfile
import unittest

from support import PYTHON, Service, key, operation, wait_for

ROOT = Path(__file__).resolve().parents[1]
BASELINE_COMMIT = 'f3d09b8'


def bits_of(prefix):
    return ''.join(f'{byte:08b}' for byte in bytes.fromhex(prefix['hex']))[:prefix['bits']]


def quota_map(reply):
    return {bits_of(row['prefix']): (row['limit'], row['used']) for row in reply['quotas']}


def exact_item(service, bits):
    """Return the stored exact key at ``bits`` (chain only contains ancestors)."""
    for item in service.good('chain', prefix=key(bits))['items']:
        if item['prefix'] == key(bits):
            return item
    return None


def workload_key(number):
    """10110 + 11-bit number (the task's fixed 2048-key fixture)."""
    return '10110' + format(number, '011b')


def load_workload(service, version=0):
    for offset in range(0, 2048, 32):
        ops = [operation('insert', workload_key(n), '') for n in range(offset, offset + 32)]
        version = service.good('batch', version=version, ops=ops)['version']
    assert version == 64, version
    return version


class Quota(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.db = self.base / 'index'
        self.gates = self.base / 'gates'

    def test_query_empty_and_distinguishable_rejections(self):
        with Service(self.db, cwd=ROOT) as svc:
            empty = svc.good('quota_query')
            self.assertEqual(empty['version'], 0)
            self.assertEqual(empty['quotas'], [])

            svc.good('batch', version=0, ops=[
                operation('insert', '1010'), operation('insert', '1011'),
                operation('insert', '1100')])

            configured = svc.good('quota_set', version=1, quotas=[
                {'prefix': key(''), 'limit': 3},
                {'prefix': key('101'), 'limit': 2},
                {'prefix': key('110'), 'limit': 1}])
            self.assertEqual(configured['version'], 2)
            self.assertEqual(quota_map(configured),
                             {'': (3, 3), '101': (2, 2), '110': (1, 1)})
            # Query returns config and occupancy at one version.
            queried = svc.good('quota_query')
            self.assertEqual(queried['version'], 2)
            self.assertEqual(quota_map(queried),
                             {'': (3, 3), '101': (2, 2), '110': (1, 1)})

            dup = svc.call('quota_set', version=2, quotas=[
                {'prefix': key('101'), 'limit': 2},
                {'prefix': key('101'), 'limit': 5}])
            self.assertEqual(dup['error'], 'quota_duplicate', dup)

            for bad_quotas in (
                    [{'prefix': key('101'), 'limit': 32769}],
                    [{'prefix': key('101'), 'limit': -1}],
                    [{'prefix': key('101'), 'limit': True}],
                    [{'prefix': {'bits': 1, 'hex': '81'}, 'limit': 1}],
                    [{'prefix': key(f'{i:05b}'), 'limit': 0} for i in range(17)],
                    {'prefix': key('101'), 'limit': 1},
                    [{'prefix': key('101')}],
                    [{'prefix': key('101'), 'limit': 1, 'extra': 1}]):
                rejected = svc.call('quota_set', version=2, quotas=bad_quotas)
                self.assertEqual(rejected['error'], 'bad_quota', (bad_quotas, rejected))

            stale = svc.call('quota_set', version=1, quotas=[])
            self.assertEqual(stale['error'], 'conflict', stale)

            below = svc.call('quota_set', version=2,
                             quotas=[{'prefix': key('101'), 'limit': 1}])
            self.assertEqual(below['error'], 'quota_below_occupancy', below)
            self.assertEqual(below['detail']['ranges'][0],
                             {'prefix': key('101'), 'limit': 1, 'used': 2})

            # Rejected replacement changed nothing.
            self.assertEqual(quota_map(svc.good('quota_query')),
                             {'': (3, 3), '101': (2, 2), '110': (1, 1)})
            self.assertEqual(svc.good('status')['version'], 2)

            # Empty config cancels every limit and advances the version.
            cancelled = svc.good('quota_set', version=2, quotas=[])
            self.assertEqual(cancelled['version'], 3)
            self.assertEqual(cancelled['quotas'], [])
            self.assertEqual(svc.good('quota_query')['quotas'], [])
            self.assertEqual(svc.good('batch', version=3,
                                      ops=[operation('insert', '10100')])['version'], 4)

    def test_batch_legality_first_then_end_state_quota(self):
        with Service(self.db, cwd=ROOT) as svc:
            svc.good('batch', version=0, ops=[
                operation('insert', '1010'), operation('insert', '1011')])
            svc.good('quota_set', version=1, quotas=[{'prefix': key('101'), 'limit': 2}])

            # An illegal operation in original order is reported before quota.
            illegal = svc.call('batch', version=2, ops=[
                operation('insert', '1010'), operation('insert', '10100')])
            self.assertEqual(illegal['error'], 'exists', illegal)
            self.assertEqual(svc.good('status')['version'], 2)
            self.assertIsNone(exact_item(svc, '10100'))

            # All ops legal but the post-batch set is over quota: whole reject.
            over = svc.call('batch', version=2, ops=[operation('insert', '10100')])
            self.assertEqual(over['error'], 'quota_exceeded', over)
            self.assertEqual(over['detail']['ranges'][0]['used'], 3)
            self.assertIsNone(exact_item(svc, '10100'))

            # Add the range prefix itself and delete one descendant in one batch:
            # end usage stays at the limit; the deleted address falls back.
            swap = svc.good('batch', version=2, ops=[
                operation('insert', '101', 'YQ=='),
                operation('delete', '1010')])
            self.assertEqual(swap['version'], 3)
            qm = quota_map(svc.good('quota_query'))
            self.assertEqual(qm['101'], (2, 2))
            hit = svc.good('longest', prefix=key('1010'))
            self.assertEqual(hit['item'], {'prefix': key('101'), 'payload': 'YQ=='})

    def test_prompt_2048_fixture_reject_swap_and_fallback(self):
        with Service(self.db, cwd=ROOT) as svc:
            load_workload(svc)
            q = svc.good('quota_set', version=64, quotas=[
                {'prefix': key('101'), 'limit': 2048},
                {'prefix': key('101100'), 'limit': 1024}])
            self.assertEqual(q['version'], 65)
            self.assertEqual(quota_map(q), {'101': (2048, 2048), '101100': (1024, 1024)})

            # Inserting the inner prefix itself plus an out-of-range key overflows.
            rejected = svc.call('batch', version=65, ops=[
                operation('insert', '101100'),
                operation('insert', '0')])
            self.assertEqual(rejected['error'], 'quota_exceeded', rejected)
            self.assertEqual({row['prefix']['bits']: (row['limit'], row['used'])
                              for row in rejected['detail']['ranges']},
                             {3: (2048, 2049), 6: (1024, 1025)})
            self.assertEqual(svc.good('status')['version'], 65)
            self.assertIsNone(svc.good('longest', prefix=key('101100'))['item'])
            self.assertIsNone(svc.good('longest', prefix=key('0'))['item'])

            # Full quota: add the prefix key with payload 0x61, delete key #0.
            swapped = svc.good('batch', version=65, ops=[
                operation('insert', '101100', 'YQ=='),
                operation('delete', workload_key(0))])
            self.assertEqual(swapped['version'], 66)
            qm = quota_map(svc.good('quota_query'))
            self.assertEqual(qm, {'101': (2048, 2048), '101100': (1024, 1024)})
            hit = svc.good('longest', prefix=key(workload_key(0)))
            self.assertEqual(hit['version'], 66)
            self.assertEqual(hit['item'], {'prefix': key('101100'), 'payload': 'YQ=='})

        # Reopen the same directory: versions, quotas, keys and payload survive.
        with Service(self.db, cwd=ROOT) as svc:
            self.assertEqual(svc.good('status')['version'], 66)
            self.assertEqual(quota_map(svc.good('quota_query')),
                             {'101': (2048, 2048), '101100': (1024, 1024)})
            hit = svc.good('longest', prefix=key(workload_key(0)))
            self.assertEqual(hit['item'], {'prefix': key('101100'), 'payload': 'YQ=='})
            # Key #0 is gone; its original address falls back to 101100.
            self.assertEqual(svc.good('chain', prefix=key(workload_key(0)))['items'][-1],
                             {'prefix': key('101100'), 'payload': 'YQ=='})

    def test_quota_survives_compaction(self):
        with Service(self.db, self.gates, cwd=ROOT) as svc:
            svc.good('batch', version=0, ops=[operation('insert', '1010', 'YQ=='),
                                             operation('insert', '1011')])
            svc.good('quota_set', version=1, quotas=[{'prefix': key('101'), 'limit': 2}])
            job = svc.good('compact')['id']
            self.assertEqual(svc.await_job(job)['status'], 'done')
            qq = svc.good('quota_query')
            self.assertEqual(qq['version'], 2)
            self.assertEqual(quota_map(qq), {'101': (2, 2)})
            self.assertEqual(svc.good('longest', prefix=key('1010'))['item'],
                             {'prefix': key('1010'), 'payload': 'YQ=='})

    def test_quota_and_batch_compete_on_expected_version(self):
        with Service(self.db, cwd=ROOT) as svc, ThreadPoolExecutor(2) as pool:
            svc.good('batch', version=0, ops=[operation('insert', '101')])
            quota_future = pool.submit(
                svc.call, 'quota_set', version=1,
                quotas=[{'prefix': key('101'), 'limit': 1}])
            batch_future = pool.submit(
                svc.call, 'batch', version=1, ops=[operation('insert', '110')])
            replies = [quota_future.result(10), batch_future.result(10)]
            self.assertEqual(sum(bool(r['ok']) for r in replies), 1, replies)
            self.assertEqual(next(r for r in replies if not r['ok'])['error'], 'conflict')
            current = svc.good('status')['version']
            self.assertEqual(current, 2)
            # The loser re-reads and resubmits against the new version/state.
            if replies[0]['ok']:
                retry = svc.call('batch', version=2, ops=[operation('insert', '110')])
                self.assertTrue(retry['ok'], retry)
            else:
                retry = svc.call('quota_set', version=2,
                                 quotas=[{'prefix': key('101'), 'limit': 1}])
                self.assertTrue(retry['ok'], retry)
            self.assertEqual(svc.good('status')['version'], 3)

    def test_quota_sigkill_at_durable_quota_boundary(self):
        db = self.base / 'kill-quota'
        with Service(db, self.gates, cwd=ROOT) as svc:
            svc.good('batch', version=0, ops=[
                operation('insert', '1010'), operation('insert', '1011')])
            svc.good('quota_set', version=1, quotas=[{'prefix': key('101'), 'limit': 2}])
            svc.good('batch', version=2, ops=[operation('delete', '1011')])
            svc.arm('quota_rotation')
            with ThreadPoolExecutor(1) as pool:
                future = pool.submit(svc.call, 'quota_set', version=3,
                                     quotas=[{'prefix': key('101'), 'limit': 1}])
                svc.hit('quota_rotation')
                self.assertEqual(svc.close(signal.SIGKILL)['exit'], -signal.SIGKILL)
                with self.assertRaises((EOFError, OSError)):
                    future.result(5)
        with Service(db, cwd=ROOT) as recovered:
            self.assertEqual(recovered.good('status')['version'], 4)
            self.assertEqual(quota_map(recovered.good('quota_query')), {'101': (1, 1)})
            # The lowered limit is effective: restoring the deleted key overflows.
            probe = recovered.call('batch', version=4, ops=[operation('insert', '1011')])
            self.assertEqual(probe['error'], 'quota_exceeded', probe)
            # A legal batch outside every range proceeds.
            self.assertEqual(recovered.good('batch', version=4,
                                            ops=[operation('insert', '0')])['version'], 5)
            self.assertEqual(recovered.good('longest', prefix=key('0'))['item']['prefix'],
                             key('0'))
        with Service(db, cwd=ROOT) as recovered:
            self.assertEqual(recovered.good('status')['version'], 5)
            self.assertEqual(quota_map(recovered.good('quota_query')), {'101': (1, 1)})
            self.assertEqual(recovered.good('longest', prefix=key('0'))['item']['prefix'],
                             key('0'))

    def test_quota_on_empty_directory_persists_across_restart(self):
        db = self.base / 'empty-quota'
        with Service(db, cwd=ROOT) as svc:
            # First request on a brand-new directory is a quota replacement at v0.
            first = svc.good('quota_set', version=0,
                             quotas=[{'prefix': key('101'), 'limit': 10}])
            self.assertEqual(first['version'], 1)
            self.assertEqual(quota_map(first), {'101': (10, 0)})
            # Re-replacing with identical content still advances the version.
            again = svc.good('quota_set', version=1,
                             quotas=[{'prefix': key('101'), 'limit': 10}])
            self.assertEqual(again['version'], 2)
            # Quota accounting works once keys exist.
            svc.good('batch', version=2, ops=[
                operation('insert', '1010'), operation('insert', '1011')])
            qq = svc.good('quota_query')
            self.assertEqual(qq['version'], 3)
            self.assertEqual(quota_map(qq), {'101': (10, 2)})
        with Service(db, cwd=ROOT) as svc:
            self.assertEqual(svc.good('status')['version'], 3)
            self.assertEqual(quota_map(svc.good('quota_query')), {'101': (10, 2)})
            # Cancelling on the empty-root history also persists.
            self.assertEqual(svc.good('quota_set', version=3, quotas=[])['version'], 4)
        with Service(db, cwd=ROOT) as svc:
            self.assertEqual(svc.good('status')['version'], 4)
            self.assertEqual(svc.good('quota_query')['quotas'], [])
            self.assertEqual(svc.good('longest', prefix=key('1010'))['item'],
                             {'prefix': key('1010'), 'payload': ''})

    @unittest.skipUnless(shutil.which('git'), 'git required to build the frozen baseline')
    def test_directory_from_baseline_opens_without_quotas(self):
        legacy_src = self.base / 'baseline-src'
        archive = subprocess.run(['git', '-C', str(ROOT), 'archive', BASELINE_COMMIT],
                                 capture_output=True, check=True)
        with tarfile.open(fileobj=io.BytesIO(archive.stdout)) as tar:
            tar.extractall(legacy_src)
        legacy_db = self.base / 'legacy-index'
        with Service(legacy_db, cwd=legacy_src) as old:
            self.assertEqual(old.transport, 'tcp-loopback')
            old.good('batch', version=0, ops=[
                operation('insert', '1010', 'YQ=='), operation('insert', '1100')])
            old.close()
        # New code opens the old directory: no quota configuration is implied.
        with Service(legacy_db, cwd=ROOT) as upgraded:
            qq = upgraded.good('quota_query')
            self.assertEqual(qq['version'], 1)
            self.assertEqual(qq['quotas'], [])
            self.assertEqual(upgraded.good('longest', prefix=key('1010'))['item'],
                             {'prefix': key('1010'), 'payload': 'YQ=='})
            # Online quota configuration then works and persists.
            upgraded.good('quota_set', version=1,
                          quotas=[{'prefix': key('101'), 'limit': 1}])
        with Service(legacy_db, cwd=ROOT) as reopened:
            self.assertEqual(reopened.good('status')['version'], 2)
            self.assertEqual(quota_map(reopened.good('quota_query')), {'101': (1, 1)})
            self.assertEqual(reopened.good('longest', prefix=key('1010'))['item'],
                             {'prefix': key('1010'), 'payload': 'YQ=='})


if __name__ == '__main__':
    unittest.main()
