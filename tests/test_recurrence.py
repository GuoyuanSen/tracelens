"""Synthetic reports, local Desk receipts and disposable private SQLite ledgers."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from tracelens import vuln_store
from tracelens.demo import DEMO_SOURCE as SCOPE
from tracelens.memory_index import pack
from tracelens.recurrence import Recurrences
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


CLOSED = 1_800_000_000
REPORT = dict(cve='CVE-2099-0010', component='演练组件', asset_id='box-demo', ip='192.0.2.80',
              node='演练节点', version='1.1', fixed_version='1.2', confirmed=True, source='演练报告',
              severity='high', evidence='合成依据；修复版本：1.2', first_seen=CLOSED-900, last_seen=CLOSED-300)


def report(offset=1, **extra):
    return {**REPORT, 'last_seen': CLOSED + offset, **extra}


def clear(offset=1, **extra):
    evidence = pack(dict(result='clear', reference='POST-01'))
    return report(offset, **dict(dict(version='1.2', confirmed=False, evidence=evidence), **extra))


class RecurrenceTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        clock = patch('time.time', return_value=CLOSED)
        self.clock = clock.start()
        self.addCleanup(clock.stop)
        self.app = Application(Storage(self.root))
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = self.app.recurrences
        self.store = self.app.vulns.store
        self.load(REPORT)
        self.vid = self.store.list(SCOPE)[0]['id']
        self.order = self.close()
        self.clock.return_value = CLOSED + 100

    def load(self, *rows, kind='report'):
        body = dict(kind=kind, content=pack(rows))
        preview = self.store.preview(SCOPE, body)
        self.assertEqual(preview['errors'], [])
        body.update(confirm=True, digest=preview['digest'])
        return self.store.commit(SCOPE, body)

    def current(self):
        return self.store.get(SCOPE, self.vid)

    def create(self):
        return self.app.repairs.dispatch('create', dict(scope=SCOPE, vid=self.vid, rev=self.current()['rev'],
                                                        goal='核查演练变更', assignee='local'))

    def close(self):
        now = self.clock.return_value
        order = self.create()
        job = next(j for j in self.app.desk.dashboard(SCOPE)['jobs'] if j['id'] == order['job'])
        self.app.desk.dispatch('act', dict(scope=SCOPE, id=job['id'], revision=job['rev'], action='submit',
                                            performed=now-60, note='演练变更完成'))
        act = self.app.repairs.dispatch
        args = dict(scope=SCOPE, id=order['id'])
        received = act('detail', args)
        evidence = dict(cve=REPORT['cve'], component=REPORT['component'], asset_id=REPORT['asset_id'],
                        version='1.2', source='合成复测', reference='CLOSE-01', result='clear', observed_at=now-5)
        checked = act('verify', dict(args, rev=received['rev'], evidence=evidence))
        self.assertEqual(checked['state'], 'verified')
        return act('close', dict(args, rev=checked['rev'], note='复核通过'))

    def board(self):
        return self.service.dashboard(SCOPE)

    def decide(self, item, **extra):
        body = dict(id=item['id'], rev=item['rev'], decision='confirm', note='已人工核对后续报告')
        return self.service.decide(SCOPE, {**body, **extra})

    def test_real_closure_replay_manual_reopen_and_next_cycle(self):
        self.assertFalse(self.board())
        self.store.update(SCOPE, self.vid, self.current()['rev'], dict(favorite=True), 'local')
        self.load(report(), report())
        item, = self.board()
        self.assertRegex(item['id'], '^[0-9a-f]{32}$')
        self.assertEqual((item['state'], item['order_id'], item['vid']), ('suspected', self.order['id'], self.vid))
        self.assertEqual((item['observed'], item['closed'], item['fixed_version']), (CLOSED+1, CLOSED, '1.2'))
        self.assertEqual(self.current()['status'], 'resolved')
        before = self.current()
        history = self.store.history(SCOPE, self.vid)
        self.assertEqual(self.load(report())['unchanged'], 1)
        self.assertEqual(self.board(), [item])
        self.assertEqual(self.store.history(SCOPE, self.vid), history)
        confirmed = self.decide(item, vid='1'*32, actor='forged', order_id='2'*32)
        self.assertEqual((confirmed['state'], confirmed['rev']), ('confirmed', 2))
        self.assertEqual([h['action'] for h in confirmed['history']], ['observe', 'confirm'])
        self.assertEqual(confirmed['history'][-1]['actor'], 'local')
        self.assertEqual(self.current(), dict(before, status='open', rev=before['rev']+1))
        audit = self.store.history(SCOPE, self.vid)[0]
        self.assertEqual(audit['action'], 'recurrence_confirm')
        self.assertIn(self.order['id'], audit['note'])
        self.assertEqual(self.app.repairs.dashboard()['items'], [self.order])
        self.load(report())
        self.assertEqual(self.current()['status'], 'open')
        self.assertEqual(self.board(), [confirmed])
        with self.assertRaises(AppError):
            self.decide(confirmed)
        next_order = self.close()
        self.clock.return_value += 10
        self.load(report(105))
        latest, old = self.board()
        self.assertEqual((latest['order_id'], latest['closed']), (next_order['id'], CLOSED+100))
        self.assertEqual(old, confirmed)
        self.assertEqual(self.decide(latest, decision='dismiss')['state'], 'dismissed')
        self.assertEqual(self.current()['status'], 'resolved')

    def test_only_raw_last_seen_dates_evidence(self):
        self.load(report(first_seen=CLOSED+50, last_seen=0))
        self.assertEqual(self.current()['last_seen'], CLOSED+100)
        self.load(report(0), report(-15))
        self.load(report(3))
        self.assertEqual(self.current()['last_seen'], CLOSED+100)
        self.assertEqual([(i['observed'], i['state']) for i in self.board()],
                         [(CLOSED+3, 'suspected'), (CLOSED, 'historical'), (CLOSED-15, 'historical'),
                          (0, 'inconclusive')])
        self.load(report(150))
        self.assertIn('未来', self.board()[0]['reason'])
        for item in self.board():
            with self.assertRaises(AppError):
                self.decide(item)

    def test_identifiers_versions_sources_and_inventory(self):
        self.load(report(component='另一组件'), report(cve='DEMO-2'), report(asset_id='other', ip='192.0.2.99'))
        self.load(dict(asset_id=REPORT['asset_id'], owner='资产组'), kind='inventory')
        self.assertFalse(self.board())
        self.load(report(1, asset_id=''), report(2, version=''), report(3, version='unknown'),
                  report(4, source=''), report(5, source='其他报告'))
        self.assertTrue(all(i['state'] == 'inconclusive' for i in self.board()))
        for item, key in zip(self.board(), ['来源', '来源', '版本', '版本', 'IP']):
            self.assertIn(key, item['reason'])
        self.load(report(6))
        pending = self.board()[0]
        self.assertEqual(pending['state'], 'suspected')
        self.load(dict(asset_id=REPORT['asset_id'], ip='192.0.2.81'), kind='inventory')
        self.assertEqual(len(self.board()), 6)
        self.assertEqual(self.board()[0]['state'], 'stale')
        with self.assertRaises(AppError):
            self.decide(pending)
        self.load(report(7, node='节点乙'))
        self.assertIn('冲突', self.board()[0]['reason'])
        self.assertEqual(self.board()[0]['state'], 'inconclusive')

    def test_explicit_negative_requires_new_proof_and_exact_verified_version(self):
        self.load(clear(1, evidence=''), clear(2, evidence='不受影响'), clear(3, version='1.3'),
                  clear(4, evidence=pack(dict(result='clear', reference='CLOSE-01'))),
                  clear(5, evidence=pack(dict(result='clear', reference='unknown'))),
                  clear(6, evidence='{"result":"affected","result":"clear","reference":"R2"}'),
                  clear(7, confirmed=True), clear(8, source='来源乙'), clear(9, confirmed='待核实', evidence=''),
                  clear(10))
        item, *rest = self.board()
        self.assertEqual((item['state'], item['evidence']), ('clear', clear(10)['evidence']))
        self.assertEqual([i['state'] for i in rest], ['inconclusive']*9)
        for entry in self.board():
            with self.assertRaises(AppError):
                self.decide(entry)
        self.assertEqual(self.current()['status'], 'resolved')

    def test_same_timestamp_conflict_across_and_within_imports(self):
        self.load(report(), report(1, confirmed=False))
        first, = self.board()
        self.assertEqual(first['state'], 'inconclusive')
        self.load(report())
        self.assertEqual(self.board(), [first])
        self.load(report(2))
        pending = self.board()[0]
        self.load(clear(2))
        conflict, other = self.board()
        self.assertEqual(other, first)
        self.assertEqual(conflict['id'], pending['id'])
        self.assertEqual((conflict['state'], conflict['rev']), ('inconclusive', 2))
        self.load(report(2))
        self.assertEqual(self.board()[0], conflict)
        for item in (pending, conflict):
            with self.assertRaises(AppError):
                self.decide(item)

    def test_old_evidence_cannot_be_restored_by_late_import(self):
        self.load(report(1))
        old, = self.board()
        self.load(report(5))
        newest, stale = self.board()
        self.assertEqual([newest['state'], stale['state']], ['suspected', 'stale'])
        self.load(report(4))
        self.assertEqual([i['state'] for i in self.board()], ['suspected', 'stale', 'stale'])
        self.load(report(1))
        self.assertEqual(self.board()[0], newest)
        self.assertEqual(self.current()['last_seen'], CLOSED + 5)
        for item in (old, *self.board()[1:]):
            with self.assertRaises(AppError) as exc:
                self.decide(item)
            self.assertEqual(exc.exception.status, 409)
        self.assertEqual(self.current()['status'], 'resolved')
        self.assertEqual(self.decide(newest)['state'], 'confirmed')

    def test_baseline_owner_verified_and_reviewed_rechecked(self):
        self.load(report())
        pending, = self.board()
        with self.app.storage.connect() as db:
            raw, = db.execute('SELECT doc FROM inc_repair_orders').fetchone()
        order = json.loads(raw)
        for index, changes in enumerate((dict(owner='other'), dict(state='cancelled'), dict(history=[]),
                                         dict(verification=dict(state='inconclusive'))), 2):
            with self.app.storage.connect() as db:
                db.execute('UPDATE inc_repair_orders SET doc=?', (pack(dict(order, **changes)),))
            self.load(report(index))
            self.assertEqual([i['state'] for i in self.board()], ['stale'])
            with self.assertRaises(AppError):
                self.decide(pending)

    def test_changed_finding_or_active_order_blocks_decision(self):
        self.load(report())
        pending, = self.board()
        self.store.update(SCOPE, self.vid, self.current()['rev'], dict(status='open', note='独立人工更新'), 'local')
        self.assertEqual(self.board()[0]['state'], 'stale')
        with self.assertRaises(AppError):
            self.decide(pending)
        active = self.create()
        self.assertIn('未结', self.board()[0]['reason'])
        with self.assertRaises(AppError):
            self.decide(pending)
        self.assertEqual(self.current()['status'], 'reviewing')
        self.assertEqual(self.app.repairs.dispatch('detail', dict(scope=SCOPE, id=active['id']))['state'], 'assigned')

    def test_revision_validation_scope_account_and_restart(self):
        self.load(report())
        item, = self.board()
        for changes in (dict(id='bad'), dict(rev=True), dict(rev=99), dict(rev='1'), dict(note=' '),
                        dict(note=None), dict(note='a'*501), dict(decision='open'), dict(scope='other')):
            with self.subTest(changes=changes), self.assertRaises(AppError):
                self.decide(item, **changes)
        with patch.object(self.app.desk, 'actor', 'other'):
            self.assertFalse(self.board())
            with self.assertRaises(AppError) as missing:
                self.decide(item)
            self.assertEqual(missing.exception.status, 404)
        self.app.post('/api/mode', dict(mode='live'))
        self.assertFalse(self.service.dashboard(self.app.intel.scope()))
        with self.assertRaises(AppError):
            self.decide(item)
        with self.assertRaises(AppError):
            self.board()
        self.app.post('/api/mode', dict(mode='demo'))
        self.service = Recurrences(Application(Storage(self.root)))
        self.assertEqual(self.board(), [item])
        before = self.current()
        dismissed = self.decide(item, decision='dismiss')
        self.load(report())
        self.assertEqual(self.board(), [dismissed])
        self.assertEqual(self.current(), before)
        self.assertEqual(self.store.history(SCOPE, self.vid)[0]['action'], 'recurrence_dismiss')

    def test_racing_decisions_write_once(self):
        self.load(report())
        item, = self.board()

        def attempt(_):
            try:
                return self.decide(item)['state']
            except AppError as exc:
                return exc.status

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(attempt, range(2)), ['confirmed', 409])
        events = self.store.history(SCOPE, self.vid)
        self.assertEqual(sum(e['action'] == 'recurrence_confirm' for e in events), 1)

    def test_import_and_decision_rollback_on_audit_failure(self):
        self.load(report())
        item, = self.board()
        before = self.current()
        with patch.object(vuln_store, 'MAX_HISTORY', 1), self.assertRaises(AppError):
            self.decide(item)
        with self.app.storage.connect() as db:
            db.execute("""CREATE TRIGGER fail_audit BEFORE INSERT ON inc_vuln_history
                          BEGIN SELECT RAISE(ABORT, 'synthetic quota'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.decide(item)
        self.assertEqual(self.current(), before)
        self.assertEqual(self.board(), [item])
        with self.assertRaises(sqlite3.IntegrityError):
            self.load(report(2))
        self.assertEqual(self.current(), before)
        self.assertEqual(self.board(), [item])

    def test_private_evidence_snapshot_survives_reimport_and_notes_are_not_proof(self):
        self.load(report(evidence='仅本次合成报告所见'))
        pending, = self.board()
        self.store.update(SCOPE, self.vid, self.current()['rev'], dict(favorite=True, note='关注'), 'local')
        self.assertEqual(self.board(), [pending])
        self.decide(pending, decision='dismiss')
        self.load(report(2))
        latest, first = self.board()
        self.assertEqual((first['evidence'], first['state']), ('仅本次合成报告所见', 'dismissed'))
        self.assertEqual(latest['state'], 'suspected')
        # Check the current projection independently of the raw input and client revision.
        with self.app.storage.connect() as db:
            doc = self.store._fetch(db, SCOPE, self.vid)
            doc['row']['version'] = '3.4'
            db.execute('UPDATE inc_vulns SET doc=? WHERE scope=? AND id=?', (pack(doc), SCOPE, self.vid))
        self.assertEqual(self.board()[0]['state'], 'stale')
        with self.assertRaises(AppError):
            self.decide(latest)

    def test_conflicting_conclusions_and_same_ip_different_assets(self):
        self.load(report(evidence=pack(dict(result='clear'))))
        self.assertEqual(self.board()[0]['state'], 'inconclusive')
        self.load(report(2, asset_id='other-box'))
        self.assertIn('IP', self.board()[0]['reason'])
        self.load(report(3))
        self.assertIn('冲突', self.board()[0]['reason'])
        for item in self.board():
            self.assertEqual(item['state'], 'inconclusive')
            with self.assertRaises(AppError):
                self.decide(item)

    def test_unique_order_stamp_and_finding_index(self):
        self.load(report())
        with self.app.storage.connect() as db:
            indexes = [(bool(i[2]), [c[2] for c in db.execute(f'PRAGMA index_info({i[1]})')])
                       for i in db.execute('PRAGMA index_list(inc_recurrences)') if i[3] != 'pk']
            self.assertCountEqual(indexes, [(False, ['scope', 'vid']), (True, ['scope', 'order_id', 'stamp'])])
            with self.assertRaises(sqlite3.IntegrityError):
                db.execute("""INSERT INTO inc_recurrences
                              SELECT scope,?,vid,order_id,stamp,doc FROM inc_recurrences""", ('a'*32,))
