"""Private remediation orders and minimal cross-account handoffs in disposable Team."""
import json
import time
import unittest

import test_postgres
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresRepairs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        self.f = test_postgres.PostgresTests()
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()

    def test_delegated_receipt_never_exposes_private_finding_or_grants_close(self):
        f = self.f
        alice = f.login('alice', f.east)
        other = f.login('alice', f.south)
        bob = f.login('bob', f.east)
        for session in (alice, other, bob):
            f.call('/api/mode', session, dict(mode='demo'))
        data = dict(scope=DEMO_SOURCE)
        f.call('/api/vulns/demo', alice, dict(data, confirm=True))
        row = next(r for r in f.call('/api/vulns', alice)[1]['items'] if r['fixed_version'] and r['confirmed'])
        create = dict(data, vid=row['id'], rev=row['rev'], assignee='bob', goal='变更单 CHG-008', minutes=60)
        f.call('/api/repairs/create', bob, create, status=403)
        self.assertNotIn('bob', f.call('/api/repairs', alice)[1]['members'])
        member = next(u for u in f.call('/api/identity', alice)[1]['members'] if u['name']=='bob')
        f.call('/api/identity/member', alice, dict(member='bob', roles=['analyst'], unit='SOC',
               profile='operator', rev=member['rev'], revision=member['revision']))
        bob = f.login('bob', f.east)
        self.assertIn('bob', f.call('/api/repairs', alice)[1]['members'])
        order = f.call('/api/repairs/create', alice, create)[1]
        key = dict(data, id=order['id'])
        for session in (bob, other):
            self.assertFalse(f.call('/api/repairs', session)[1]['items'])
            f.call('/api/repairs/detail', session, key, status=404)
            f.call('/api/repairs/close', session, dict(key, rev=order['rev'], note='不允许'), status=404)
        self.assertFalse(f.call('/api/desk', other)[1]['jobs'])
        job = next(j for j in f.call('/api/desk', bob)[1]['jobs'] if j['id']==order['job'])
        self.assertEqual(job['due'], order['due'])
        label = json.dumps(job, ensure_ascii=False)
        for value in (row['id'], row['asset_id'], row['ip'], row['title'], row['cve'], order['id']):
            self.assertNotIn(value, label)
        performed = int(time.time())
        f.call('/api/desk/act', bob, dict(data, id=job['id'], action='submit', revision=job['rev'],
               performed=performed, note='已办理 CHG-008'))
        received = f.call('/api/repairs/detail', alice, key)[1]
        self.assertEqual(received['state'], 'submitted')
        self.assertEqual(received['assignee'], 'bob')
        self.assertEqual(received['performed'], performed)
        # The receipt alone cannot close either the order or the source finding.
        f.call('/api/repairs/close', alice, dict(key, rev=received['rev'], note='未复测'), status=409)
        time.sleep(1.05)
        evidence = dict(asset_id=row['asset_id'], cve=row['cve'], component=row['component'],
                        version=row['fixed_version'], observed_at=int(time.time()), result='clear',
                        source='演练复测报告', reference='QA-008')
        review = f.call('/api/repairs/verify', alice, dict(key, rev=received['rev'], evidence=evidence))[1]
        self.assertEqual(review['state'], 'verified')
        closed = f.call('/api/repairs/close', alice, dict(key, rev=review['rev'], note='复测记录一致'))[1]
        self.assertEqual(closed['state'], 'closed')
        detail = f.call('/api/vulns/detail', alice, dict(data, id=row['id']))[1]['item']
        self.assertEqual(detail['status'], 'resolved')
        self.assertFalse(detail['repair_id'])
        self.assertEqual(detail['last_repair_id'],order['id'])
        self.assertEqual(f.call('/api/repairs', alice)[1]['stats']['met'], 1)
        for session in (bob, other):
            self.assertEqual(f.call('/api/repairs', session)[1]['stats']['total'], 0)
