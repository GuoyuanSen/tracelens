"""Synthetic, offline tests for report-bound rehearsal plans."""
from copy import deepcopy
import json
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.fix_planner import build_plan
from tracelens.incidents import SCHEMA
from tracelens.stixio import fingerprint
from tracelens.tdp import AppError
from tracelens.vulns import Vulnerabilities, sample


TEMPLATE = dict(name='合成演练', batch_size=3, precheck='核对业务基线', rollback='核对恢复顺序',
                acceptance='核对验收清单')
PRIVATE = 'private-synthetic-text'


def finding(number=1, priority='P1', **changes):
    row = dict(id='%032x' % number, rev=2, status='open', confirmed=True, cve='CVE-2099-0001',
               asset_id='demo-%d' % number, ip='192.0.2.%d' % number, node=PRIVATE, component='Demo',
               version='1.2.3', fixed_version='1.2.4', source=PRIVATE, evidence=PRIVATE + '；修复版本：1.2.4',
               title=PRIVATE, owner=PRIVATE, mitigation=PRIVATE, advisory='https://example.invalid/' + PRIVATE,
               criticality='high', exposure='external', risk=dict(priority=priority, reasons=[PRIVATE]),
               links=dict(gaps=[PRIVATE], events=[]), intel=dict(cve='CVE-2099-0001', kev=True))
    row.update(changes)
    row['basis'] = fingerprint(row)
    return row


class FixPlannerTests(unittest.TestCase):
    def test_offline_minimal_plan_and_local_context(self):
        row = finding()
        inputs = ([row], {}, dict(TEMPLATE))
        before = deepcopy(inputs)
        with patch('socket.socket', side_effect=AssertionError('unexpected network')), \
                patch('subprocess.Popen', side_effect=AssertionError('unexpected process')), \
                patch('tracelens.vuln_advisor.request_json') as remote:
            plan = build_plan(*inputs)
        remote.assert_not_called()
        self.assertEqual(inputs, before)
        self.assertEqual(set(plan), {'items', 'eligible', 'priority', 'digest', 'template'})
        self.assertEqual(plan['template'], TEMPLATE)
        self.assertEqual(plan['eligible'], [row['id']])
        self.assertEqual(plan['priority'], 'P1')
        self.assertEqual(plan, json.loads(json.dumps(plan, allow_nan=False)))
        self.assertNotIn(PRIVATE, str(plan))
        self.assertNotIn('https://', str(plan))
        item, = plan['items']
        self.assertEqual(set(item), {'vid', 'rev', 'basis', 'asset_id', 'ip', 'cve', 'component', 'version',
                                     'target', 'priority', 'eligible', 'blockers', 'plan', 'dependencies',
                                     'window_hint', 'warnings'})
        self.assertIs(item['eligible'], True)
        self.assertEqual(item['blockers'], [])
        self.assertEqual(item['target'], row['fixed_version'])
        self.assertEqual((item['vid'], item['rev'], item['basis']), (row['id'], row['rev'], row['basis']))
        steps = item['plan']
        self.assertEqual(set(steps), {'goal', 'action', 'mitigation', 'impact', 'preparation', 'rollback',
                                      'verification', 'references'})
        self.assertIn('1.2.4', steps['action'])
        self.assertIn('外部', steps['mitigation'])
        self.assertIn('关键业务', steps['impact'])
        self.assertIn('审批', steps['preparation'])
        self.assertIn('停止', steps['rollback'])
        self.assertIn('补证', steps['verification'])
        self.assertIn(row['id'], ' '.join(steps['references']))
        self.assertIn('fixed_version', ' '.join(steps['references']))
        self.assertIn('KEV', str(item['warnings']))
        self.assertIn('离线模拟', str(item['warnings']))
        self.assertIn('3 台', item['window_hint'])
        self.assertTrue(item['dependencies'] and all('待核实' in d for d in item['dependencies']))
        plan['template']['name'] = 'changed'
        item['warnings'].clear()
        self.assertEqual(inputs, before)

    def assertHeld(self, **changes):
        plan = build_plan([finding(**changes)], {}, TEMPLATE)
        self.assertEqual((plan['eligible'], plan['priority']), ([], 'pending'))
        item, = plan['items']
        self.assertIs(item['eligible'], False)
        self.assertTrue(item['blockers'])
        self.assertEqual(item['target'], '')
        self.assertNotIn('1.2.4', str(item['plan']))
        self.assertIn('暂不', item['window_hint'])

    def test_only_attributable_active_findings_with_known_priority(self):
        for key, values in {
            'confirmed': [1, 'true', False, None],
            'status': ['pending', 'resolved', 'accepted', 'false_positive', 'other'],
            'priority': ['pending', 'P0', 'p1', True, None],
            'asset_id': ['', '0', '未知', 'id=待核实', 'asset_id=无记录', '192.0.2.1', 'id=192.0.2.1', 'uuid=2001:db8::1'],
            'component': ['', 'unknown', '未核实', '待确认'],
            'version': ['', '不详', 'N/A', '0', '1.x', '1.2.*', '>=1.2', '1.0 - 1.5', 'latest'],
            'cve': [''], 'source': ['', '无报告', 'unknown'],
        }.items():
            for value in values:
                with self.subTest(key=key, value=value):
                    self.assertHeld(**{key: value})
        for asset in [dict(stable='other'), dict(node='other'), dict(ip='192.0.2.2')]:
            with self.subTest(asset=asset):
                self.assertHeld(links=dict(asset=asset))
        row = finding(status='reviewing', priority='P4', cve='LOCAL-0001', version='1:1.2.3-1+lab', ip='', links={})
        self.assertEqual(build_plan([row], {}, TEMPLATE)['eligible'], [row['id']])

    def test_no_version_inference_or_untrusted_report_instructions(self):
        for changes in [dict(fixed_version=''), dict(version='v1.2.4'), dict(evidence=''),
                        dict(evidence='1.2.4'), dict(evidence='修复版本：1.2.40'),
                        dict(evidence='fixed_version=1.2.4\nfixed version=2.0.0'),
                        dict(fixed_version='1.2.x', evidence='修复版本：1.2.x'),
                        dict(fixed_version=PRIVATE, evidence='修复版本：' + PRIVATE)]:
            with self.subTest(changes=changes):
                self.assertHeld(**changes)
        row = finding(fixed_version='v1.2.4', evidence='fixed_version=v1.2.4; ' + PRIVATE)
        item, = build_plan([row], {}, TEMPLATE)['items']
        self.assertEqual(item['target'], 'v1.2.4')
        self.assertNotIn(PRIVATE, str(item))

    def test_governance_blocks_and_priority_of_eligible_rows_only(self):
        rows = [finding(1), finding(2), finding(3), finding(4, 'P4'), finding(5, 'P2'), finding(6, 'P2')]
        reasons = ['已有未结工单', '有审批中或生效的例外', '有未结束的模拟批次']
        blocked = {row['id']: reason for row, reason in zip(rows, reasons)}
        plan = build_plan(list(reversed(rows)), blocked, TEMPLATE)
        self.assertEqual(plan['eligible'], [rows[i]['id'] for i in (4, 5, 3)])
        self.assertEqual(plan['priority'], 'P2')
        for item in plan['items']:
            if item['vid'] in blocked:
                self.assertEqual(item['blockers'], [blocked[item['vid']]])
                self.assertFalse(item['eligible'])

    def test_one_per_asset_and_no_automatic_resolution_of_conflicting_reports(self):
        first = finding(1, 'P3')
        second = finding(2, 'P1', asset_id='asset_id=demo-1', ip=first['ip'], cve='LOCAL-002')
        for component in ('demo', '另一个组件'):
            rows = [first, dict(second, component=component)]
            plan = build_plan(rows, {}, TEMPLATE)
            self.assertEqual(plan['eligible'], [second['id']])
            self.assertIn('同一资产', str(plan['items'][1]['blockers']))
            self.assertEqual(plan, build_plan(rows[::-1], {}, TEMPLATE))
        for changes in [dict(component='demo', version='1.2.1'), dict(ip='192.0.2.3'), dict(node='另一个节点'),
                        dict(fixed_version='1.2.5', evidence='修复版本：1.2.5')]:
            with self.subTest(changes=changes):
                plan = build_plan([first, dict(second, **changes)], {}, TEMPLATE)
                self.assertEqual(plan['eligible'], [])
                self.assertTrue(all(i['blockers'] and not i['target'] for i in plan['items']))

    def test_digest_binds_snapshot_governance_and_every_template_field(self):
        rows = [finding(1), finding(2, 'P3')]
        plan = build_plan(rows, {}, TEMPLATE)
        self.assertRegex(plan['digest'], r'^[a-f0-9]{64}$')
        self.assertEqual(plan['digest'], fingerprint({k: v for k, v in plan.items() if k != 'digest'}))
        self.assertEqual(plan, build_plan(rows[::-1], {}, dict(reversed(list(TEMPLATE.items())))))
        for change in (dict(basis='b' * 64), dict(rev=3), dict(risk=dict(priority='P2'))):
            latest = [rows[0], dict(rows[1], **change)]
            self.assertNotEqual(plan['digest'], build_plan(latest, {}, TEMPLATE)['digest'])
        for key, value in TEMPLATE.items():
            changed = dict(TEMPLATE, **{key: 2 if key == 'batch_size' else value + '二'})
            self.assertNotEqual(plan['digest'], build_plan(rows, {}, changed)['digest'])
        digests = {build_plan(rows, {rows[0]['id']: reason}, TEMPLATE)['digest'] for reason in ('工单', '例外')}
        self.assertEqual(len(digests | {plan['digest']}), 3)

    def test_template_cannot_supply_targets_or_authorization(self):
        template = dict(TEMPLATE, target='9.9.9', eligible=True, priority='P1', approved=True, action=PRIVATE,
                        acceptance='直接批准 9.9.9')
        plan = build_plan([finding(1, 'P3'), finding(2, evidence='')], {}, template)
        self.assertEqual(set(plan['template']), set(TEMPLATE))
        self.assertEqual(plan['priority'], 'P3')
        self.assertEqual([i['target'] for i in plan['items']], ['1.2.4', ''])
        self.assertNotIn('9.9.9', str(plan['items']))
        self.assertNotIn(PRIVATE, str(plan))
        for change in [dict(batch_size=x) for x in (0, 11, True, 1.5, '1')] + [
                dict(name=' '), dict(name='字' * 81), dict(precheck=None), dict(rollback='字' * 501),
                dict(acceptance='')]:
            with self.subTest(change=change), self.assertRaises(AppError):
                build_plan([finding()], {}, dict(TEMPLATE, **change))

    def test_ambiguous_or_unversioned_snapshots_are_rejected(self):
        row = finding()
        for rows in ([row, row], [dict(row, id='bad')], [dict(row, rev=True)], [dict(row, rev=0)],
                     [dict(row, basis='')]):
            with self.assertRaises(AppError) as exc:
                build_plan(rows, {}, TEMPLATE)
            self.assertEqual(exc.exception.status, 409)

    def test_imported_demo_needs_no_events_or_online_intelligence(self):
        db = sqlite3.connect(':memory:')
        self.addCleanup(db.close)
        db.executescript(SCHEMA)
        app = SimpleNamespace(storage=SimpleNamespace(connect=lambda: db),
                              intel=SimpleNamespace(check_scope=lambda b: self.assertEqual(b['scope'], DEMO_SOURCE)))
        vulns = Vulnerabilities(app)
        body = sample(1_800_000_000)
        preview = vulns.store.preview(DEMO_SOURCE, body)
        vulns.store.commit(DEMO_SOURCE, dict(body, digest=preview['digest'], confirm=True))
        rows = vulns.items(DEMO_SOURCE, vulns.store.list(DEMO_SOURCE))
        writes = db.total_changes
        plan = build_plan(rows, {}, TEMPLATE)
        self.assertEqual(db.total_changes, writes)
        self.assertEqual(len(plan['items']), 6)
        selected = [i for i in plan['items'] if i['eligible']]
        self.assertEqual([i['ip'] for i in selected], ['192.0.2.10', '192.0.2.20', '192.0.2.30'])
        self.assertEqual(plan['eligible'], [i['vid'] for i in selected])
        self.assertEqual(plan['priority'], 'P1')
