"""Only synthetic, already-reported findings and disposable, file-backed SQLite databases."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens import vuln_store
from tracelens.vuln_store import FIELDS, VulnStore

SCOPE = 'source-one'
INVENTORY = dict(kind='inventory', source='台账甲', content=(
    '\ufeff资产编号,资产IP,资产名称,采集节点,负责人,重要性,暴露面,漏洞编号,已确认\r\n'
    'SYS-1,192.0.2.1,示例一,节点甲,李甲,高,公网,IGNORE-1,是\r\n'))
REPORT = dict(kind='report', source='报告甲', content=(
    'CVE ID,漏洞名称,资产ID,组件名,组件版本,风险等级,CVSS评分,确认受影响,修复版本,公告链接,缓解措施,依据\r\n'
    'cve-2025-12345,"合成,样例",SYS-1,lib-demo,1.0,高危,8.2,是,2.0,https://example.test/a,按公告复核,"附件一\n第二行"\r\n'))


def records(*items, kind='report', **kwargs):
    return dict(kind=kind, content=json.dumps(items, ensure_ascii=False), **kwargs)


def finding(**extra):
    return dict({'cve': 'TEST-1', 'asset_id': 'SYS-1', 'component': 'demo', 'version': '1.0'}, **extra)


class VulnStoreTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.storage = Storage(tmp.name)
        self.app = SimpleNamespace(storage=self.storage, desk=SimpleNamespace(actor='member1'))
        self.store = VulnStore(self.app)

    def prepared(self, body, scope=SCOPE):
        preview = self.store.preview(scope, body)
        self.assertEqual(preview['errors'], [])
        self.assertRegex(preview['digest'], r'^[0-9a-f]{64}$')
        return dict(body, confirm=True, digest=preview['digest'])

    def put(self, body, scope=SCOPE):
        return self.store.commit(scope, self.prepared(body, scope))

    def only(self, scope=SCOPE):
        row, = self.store.list(scope)
        return row

    def test_inventory_first_csv_aliases_evidence_and_persistence(self):
        self.assertEqual(self.put(INVENTORY), dict(created=1, updated=0, unchanged=0))
        self.assertEqual(self.store.list(SCOPE), [])
        p = self.store.preview(SCOPE, REPORT)
        self.assertEqual(self.store.list(SCOPE), [])
        self.assertEqual(p['mapping']['cve'], 'CVE ID')
        self.assertIn('修复版本', p['columns'])
        self.assertEqual((p['created'], p['updated'], p['total']), (1, 0, 1))
        self.store.commit(SCOPE, dict(REPORT, mapping=p['mapping'], digest=p['digest'], confirm=True))
        row = self.only()
        self.assertRegex(row['id'], '^[0-9a-f]{32}$')
        self.assertEqual(row['id'], p['items'][0]['id'])
        self.assertEqual(set(row), set(FIELDS) | {'id', 'rev', 'status', 'favorite'})
        self.assertEqual((row['cve'], row['title'], row['ip'], row['node'], row['owner']),
                         ('CVE-2025-12345', '合成,样例', '192.0.2.1', '节点甲', '李甲'))
        self.assertEqual((row['criticality'], row['exposure'], row['severity'], row['cvss']),
                         ('high', 'external', 'high', 8.2))
        self.assertEqual((row['status'], row['confirmed'], row['favorite'], row['rev']), ('open', True, False, 1))
        self.assertEqual((row['source'], row['fixed_version'], row['mitigation']), ('报告甲', '2.0', '按公告复核'))
        for evidence in ('报告甲', '台账甲', '1.0', '附件一\n第二行'):
            self.assertIn(evidence, row['evidence'])
        self.assertEqual(VulnStore(self.app).get(SCOPE, row['id']), row)
        event, = self.store.history(SCOPE, row['id'])
        self.assertEqual(set(event), {'at', 'actor', 'action', 'note'})
        self.assertEqual((event['actor'], event['action']), ('member1', 'import'))
        self.assertIn('SHA256', event['note'])

    def test_english_inventory_fields_and_explicit_owner_removal(self):
        asset = dict(id='SYS-1', name='sample-asset', owner='original', public=False)
        self.put(records(asset, kind='inventory'))
        self.put(REPORT)
        row = self.only()
        self.assertEqual((row['asset_name'], row['owner'], row['exposure']), ('sample-asset', 'original', 'internal'))
        self.store.update(SCOPE, row['id'], 1, {'owner': ''}, 'member1')
        self.put(records(dict(asset, owner='replacement'), kind='inventory'))
        self.assertEqual(self.only()['owner'], '')
        self.assertEqual(self.only()['rev'], 2)

    def test_json_mapping_ignores_workflow_columns_and_limits_samples(self):
        data = [{'issue': 'demo-' + str(i), 'endpoint': 'asset' + str(i), 'software': 'sample',
                 'cvssScore': 0, 'favorite': True, 'status': 'resolved', 'rev': 400, 'actor': 'fake',
                 'assetIP': '2001:0db8::' + str(i + 1)} for i in range(12)]
        b = dict(kind='report', content=json.dumps({'items': data}))
        invalid = self.store.preview(SCOPE, b)
        self.assertTrue(invalid['errors'])
        self.assertIn('issue', invalid['columns'])
        b['mapping'] = {'cve': 'issue', 'asset_id': 'endpoint'}
        p = self.store.preview(SCOPE, b)
        self.assertEqual((len(p['items']), p['created'], p['total']), (10, 12, 12))
        self.put(b)
        row = next(i for i in self.store.list(SCOPE) if i['cve'] == 'DEMO-0')
        self.assertEqual((row['ip'], row['component'], row['cvss']), ('2001:db8::1', 'sample', 0.0))
        self.assertEqual((row['status'], row['confirmed'], row['favorite'], row['rev']), ('pending', False, False, 1))
        self.assertEqual(self.store.history(SCOPE, row['id'])[0]['actor'], 'member1')

    def test_duplicate_report_and_manual_values_survive_new_versions_and_inventory(self):
        original = finding(first_seen=100, last_seen=200, confirmed=True, owner='auto')
        self.assertEqual(self.put(records(original, original)), dict(created=1, updated=0, unchanged=1))
        key = self.only()['id']
        changed = self.store.update(SCOPE, key, 1, dict(status='resolved', note='已复核', owner='人工', favorite=True), 'a')
        self.assertEqual(changed['rev'], 2)
        with patch('tracelens.vuln_store.time.time', return_value=1900000000):
            self.assertEqual(self.put(records(original))['unchanged'], 1)
        self.assertEqual(self.only(), changed)
        new = records(dict(original, version='2.0', owner='auto2', first_seen=150, last_seen=250), source='二次报告')
        self.assertEqual(self.put(new), dict(created=0, updated=1, unchanged=0))
        self.put(INVENTORY)
        row = self.only()
        self.assertEqual((row['rev'], row['id'], row['version'], row['first_seen'], row['last_seen']),
                         (4, key, '2.0', 100, 250))
        self.assertEqual((row['status'], row['owner'], row['favorite'], row['node']), ('resolved', '人工', True, '节点甲'))
        self.assertEqual(self.put(INVENTORY)['unchanged'], 1)
        self.assertEqual(self.put(new)['unchanged'], 1)
        history = self.store.history(SCOPE, key)
        self.assertEqual([x['action'] for x in history], ['inventory', 'import', 'update', 'import'])
        self.assertIn('已复核', history[2]['note'])
        self.assertIn('1.0', history[-1]['note'])
        self.assertIn('二次报告', history[1]['note'])
        self.assertIn('台账甲', history[0]['note'])

    def test_duplicate_rows_preserve_observation_window_and_review(self):
        newest = finding(ip='192.0.2.1', version='2.0', first_seen=150, last_seen=200)
        oldest = finding(ip='192.0.2.2', version='1.0', first_seen=50, last_seen=100)
        body = records(newest, oldest)
        self.put(body)
        row = self.only()
        self.assertEqual((row['first_seen'], row['last_seen'], row['version']), (50, 200, '2.0'))
        self.assertIn('身份冲突', row['evidence'])
        updated = self.store.update(SCOPE, row['id'], 1, dict(status='reviewing', note='复核多条来源'), 'a')
        self.assertEqual(self.put(body), dict(created=0, updated=0, unchanged=2))
        self.assertEqual(self.only(), updated)

    def test_unknown_id_does_not_link_to_a_placeholder_in_inventory(self):
        self.put(records(dict(asset_id='unknown', ip='192.0.2.1', owner='甲'), kind='inventory'))
        self.put(records(finding(asset_id='unknown', ip='192.0.2.1', confirmed=True)))
        row = self.only()
        self.assertEqual((row['asset_id'], row['owner'], row['status']), ('', '', 'pending'))

    def test_independent_components_and_stable_assets(self):
        self.put(records(finding(), finding(component='other'), finding(cve='TEST-2'), finding(asset_id='SYS-2')))
        self.assertEqual(len(self.store.list(SCOPE)), 4)
        self.assertEqual(self.put(records(finding(component='DEMO', version='1.1')))['updated'], 1)
        self.assertEqual(len(self.store.list(SCOPE)), 4)

    def test_no_ip_only_join_and_conflicts_in_either_import_order(self):
        self.put(INVENTORY)
        self.put(records(finding(asset_id='', ip='192.0.2.1', confirmed=True)))
        weak = self.only()
        self.assertEqual((weak['asset_id'], weak['owner'], weak['status']), ('', '', 'pending'))
        for index, fields in enumerate((dict(ip='192.0.2.2'), dict(node='节点乙'),
                                        dict(ip='192.0.2.1', asset_id='SYS-2'))):
            for late in (True, False):
                scope = f's-{index}-{late}'
                report = records(finding(confirmed=True, **fields))
                self.put(report if late else INVENTORY, scope)
                self.put(INVENTORY if late else report, scope)
                row = self.only(scope)
                self.assertEqual((row['status'], row['confirmed'], row['owner']), ('pending', False, ''))
                self.assertIn('身份冲突', row['evidence'])

    def test_new_contradiction_requires_review_and_does_not_revert_a_fresh_decision(self):
        self.put(INVENTORY)
        self.put(REPORT)
        key = self.only()['id']
        self.store.update(SCOPE, key, 1, dict(status='accepted', note='先前确认'), 'a')
        conflict = records(finding(asset_id='SYS-2', ip='192.0.2.1', confirmed=True))
        self.put(conflict)
        self.assertTrue(all(r['status'] == 'pending' for r in self.store.list(SCOPE)))
        row = self.store.update(SCOPE, key, 3, {'favorite': True}, 'a')
        self.assertEqual(row['status'], 'pending')
        self.store.update(SCOPE, key, 4, dict(status='reviewing', note='复核冲突'), 'a')
        self.put(REPORT)
        self.assertEqual(self.store.get(SCOPE, key)['status'], 'reviewing')
        self.assertEqual(self.store.get(SCOPE, key)['rev'], 5)

    def test_scope_isolation_preview_binding_and_stale_revision(self):
        self.put(INVENTORY)
        b = self.prepared(REPORT)
        for override in (dict(confirm=1), dict(confirm=False), dict(digest='wrong'), dict(source='changed'),
                         dict(content=REPORT['content'] + '\n'), dict(mapping={'version': ''})):
            with self.subTest(override=override), self.assertRaises(AppError):
                self.store.commit(SCOPE, dict(b, **override))
        with self.assertRaises(AppError):
            self.store.commit('other', b)
        self.assertEqual(self.store.list(SCOPE), [])
        self.store.commit(SCOPE, b)
        key = self.only()['id']
        self.assertEqual(self.store.list('other'), [])
        self.put(REPORT, 'other')
        self.assertEqual(self.only('other')['owner'], '')
        for method, args in [(self.store.get, ()), (self.store.history, ()),
                             (self.store.log, (1, 'a', 'log', '备注')), (self.store.update, (1, {'owner': 'a'}, 'a'))]:
            with self.assertRaises(AppError) as error:
                method('other', key, *args)
            self.assertEqual(error.exception.status, 404)
        pending = self.prepared(REPORT)
        self.store.update(SCOPE, key, 1, dict(owner='new'), 'a')
        with self.assertRaises(AppError) as error:
            self.store.commit(SCOPE, pending)
        self.assertEqual(error.exception.status, 409)
        self.assertEqual(self.only()['owner'], 'new')

    def test_audit_validation_and_atomic_competing_updates(self):
        self.put(REPORT)
        key = self.only()['id']
        for changes in ({'confirmed': False}, {'status': 'resolved', 'note': ' '}, {'status': []},
                        {'favorite': 1}, {'owner': None}, {'note': 'x\x00'}, {'status': 'unsupported'}):
            with self.assertRaises(AppError):
                self.store.update(SCOPE, key, 1, changes, 'a')
        with self.assertRaises(AppError):
            self.store.update(SCOPE, key, True, {'owner': 'user'}, 'a')
        self.store.log(SCOPE, key, 1, 'a', 'export', '已导出')
        self.assertEqual(self.only()['rev'], 1)

        def update(actor):
            try:
                return self.store.update(SCOPE, key, 1, dict(owner=actor), actor)['rev']
            except AppError as exc:
                return exc.status
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertCountEqual(pool.map(update, ['member1', 'member2']), [2, 409])
        with self.assertRaises(AppError):
            self.store.log(SCOPE, key, 1, 'a', 'export', '过期')
        events = self.store.history(SCOPE, key)
        self.assertEqual([e['action'] for e in events], ['update', 'export', 'import'])
        self.assertEqual(events[0]['actor'], self.only()['owner'])

    def test_cyclonedx_only_explicit_references_no_component_inference(self):
        bom = {'bomFormat': 'CycloneDX', 'metadata': {'component': {'name': 'sample',
                'properties': [{'name': 'asset_id', 'value': 'SYS-1'}]}},
               'components': [{'bom-ref': 'a', 'name': 'alone', 'version': '0.1', 'components': [
                   {'bom-ref': 'b', 'name': 'reported', 'version': '1.0'}]}]}

        def body():
            return dict(kind='cyclonedx', content=json.dumps(bom))
        self.assertEqual(self.store.preview(SCOPE, body())['total'], 0)
        self.assertEqual(self.store.list(SCOPE), [])
        v = {'id': 'SYN-100', 'affects': [{'ref': 'b'}], 'ratings': [{'severity': 'critical', 'score': 9.9}],
             'source': {'name': 'sample'}, 'advisories': [{'url': 'https://example.test/notice'}],
             'recommendation': '按公告评估'}
        bom['vulnerabilities'] = [v]
        self.put(body())
        row = self.only()
        self.assertEqual((row['cve'], row['component'], row['version'], row['cvss']), ('SYN-100', 'reported', '1.0', 9.9))
        self.assertEqual((row['severity'], row['asset_id'], row['status']), ('critical', 'SYS-1', 'pending'))
        self.assertIn('affects.ref=b', row['evidence'])
        v['analysis'] = {'state': 'exploitable'}
        self.assertEqual(self.put(body())['updated'], 1)
        self.assertTrue(self.only()['confirmed'])
        for affects in ([], [{}], [{'ref': 'absent'}], [{'ref': 'a'}, {'ref': 'absent'}]):
            v['affects'] = affects
            self.assertTrue(self.store.preview(SCOPE, body())['errors'])
        v['affects'] = [{'ref': 'a'}]
        bom['components'].append({'bom-ref': 'a', 'name': 'ambiguous'})
        self.assertTrue(self.store.preview(SCOPE, body())['errors'])
        self.assertEqual(self.only()['component'], 'reported')

    def test_distinct_cyclonedx_refs_with_same_name_do_not_collapse(self):
        bom = dict(bomFormat='CycloneDX', metadata={'component': {'name': 'app'}},
                   components=[{'bom-ref': 'one', 'name': 'demo', 'version': '1.0'},
                               {'bom-ref': 'two', 'name': 'demo', 'version': '2.0'}],
                   vulnerabilities=[{'id': 'SYN-1', 'affects': [{'ref': 'one'}, {'ref': 'two'}]}])
        b = dict(kind='cyclonedx', content=json.dumps(bom))
        self.assertEqual(self.put(b)['created'], 2)
        self.assertEqual(self.put(b)['unchanged'], 2)
        self.assertCountEqual([row['version'] for row in self.store.list(SCOPE)], ['1.0', '2.0'])

    def test_invalid_files_are_atomic_and_do_not_echo_values(self):
        bad = [dict(REPORT, content=text) for text in (
            '', 'ip,cve,cve\n192.0.2.1,A,B', 'cve,ip\nTEST-1', 'cve,ip\n"missing quote,192.0.2.1',
            '[{"ip":"192.0.2.1","cve":"A","cve":"B"}]', '{}', '{', '[' * 2000, 'x' * 1048577)]
        bad.extend([dict(REPORT, mapping=m) for m in ([], {'id': '资产ID'}, {'ip': '不存在'},
                                                     {'ip': '资产ID', 'asset_id': '资产ID'})])
        for fields in (dict(cvss='NaN'), dict(cvss=10.1), dict(cvss=-1), dict(ip='invalid-private-value'),
                       dict(cve=''), dict(cve='CVE-2024-1'), dict(asset_id=''), dict(confirmed='maybe'),
                       dict(severity=[]), dict(advisory='http://example.test'), dict(advisory='https://u:p@example.test'),
                       dict(advisory='https://[invalid'), dict(owner='\x00'), dict(first_seen=30, last_seen=1)):
            bad.append(records(finding(), finding(**fields)))
        for i, b in enumerate(bad):
            with self.subTest(i=i):
                preview = self.store.preview(SCOPE, b)
                self.assertTrue(preview['errors'])
                self.assertNotIn('invalid-private-value', str(preview['errors']))
                self.assertFalse(preview['digest'])
                with self.assertRaises(AppError):
                    self.store.commit(SCOPE, dict(b, confirm=True, digest=preview['digest']))
        self.assertEqual(self.store.list(SCOPE), [])

    def test_workspace_caps_cover_all_sources_and_concurrent_commits(self):
        with patch.object(vuln_store, 'MAX_ROWS', 1):
            prepared = [(scope, self.prepared(REPORT, scope)) for scope in ('s1', 's2')]

            def attempt(args):
                try:
                    return self.store.commit(*args)['created']
                except AppError as exc:
                    return exc.status
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertCountEqual(pool.map(attempt, prepared), [1, 409])
            self.assertEqual(len(self.store.list('s1')) + len(self.store.list('s2')), 1)
            self.assertTrue(self.store.preview(SCOPE, REPORT)['errors'])
        self.put(INVENTORY)
        with patch.object(vuln_store, 'MAX_ASSETS', 1):
            self.assertTrue(self.store.preview('other', INVENTORY)['errors'])
            self.assertEqual(self.put(INVENTORY)['unchanged'], 1)
        self.put(REPORT)
        with patch.object(vuln_store, 'MAX_HISTORY', 1):
            with self.assertRaises(AppError):
                self.store.update(SCOPE, self.only()['id'], 1, dict(owner='new'), 'member1')
            self.assertEqual(self.only()['rev'], 1)

    def test_database_audit_failure_rolls_back_whole_write(self):
        self.put(REPORT)
        original = self.only()
        with self.storage.connect() as db:
            db.execute("""CREATE TRIGGER stop_audit BEFORE INSERT ON inc_vuln_history
                        BEGIN SELECT RAISE(ABORT, 'quota'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.put(INVENTORY)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.update(SCOPE, original['id'], 1, dict(owner='new'), 'member1')
        self.assertEqual(self.only(), original)
        self.assertEqual(self.store.preview(SCOPE, INVENTORY)['created'], 1)
        self.assertEqual(len(self.store.history(SCOPE, original['id'])), 1)

    def test_postgres_private_upgrade_specs_match_sqlite(self):
        schema = json.loads(Path(vuln_store.__file__).with_name('pgschema.json').read_text())
        with self.storage.connect() as db:
            for name in ('inc_vulns', 'inc_vuln_assets', 'inc_vuln_history'):
                spec = schema[name]
                self.assertFalse(spec['shared'])
                info = db.execute(f'PRAGMA table_info({name})').fetchall()
                self.assertEqual(spec['columns'], [c[1] for c in info])
                self.assertEqual(spec['types'], [c[2] for c in info])
                self.assertEqual(spec['pk'], [c[1] for c in info if c[5]])
                self.assertEqual(spec['required'], [c[1] for c in info if c[3]])
                indexes = [[bool(i[2]), [c[2] for c in db.execute(f'PRAGMA index_info({i[1]})')]]
                           for i in db.execute(f'PRAGMA index_list({name})') if i[3] != 'pk']
                self.assertEqual(spec['indexes'], indexes)
