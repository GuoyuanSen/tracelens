"""End-to-end Team authorization in a disposable PostgreSQL cluster."""
import json
import time
import unittest

import test_postgres
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresGovernance(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def test_approval_recheck_and_tenant_isolation(self):
        f = test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        author = f.login('alice', f.east)
        other = f.login('alice', f.south)

        def grant(roles):
            member = next(u for u in f.call('/api/identity', author)[1]['members'] if u['name'] == 'bob')
            f.call('/api/identity/member', author, dict(member='bob', roles=roles, unit='SOC',
                   profile='operator', rev=member['rev'], revision=member['revision']))

        grant(['reviewer'])
        reviewer = f.login('bob', f.east)
        for session in (author, other, reviewer):
            f.call('/api/mode', session, dict(mode='demo'))
        data = dict(scope=DEMO_SOURCE)
        f.call('/api/vulns/demo', author, dict(data, confirm=True))
        f.call('/api/governance/demo', author, dict(data, confirm=True))
        rows = f.call('/api/vulns', author)[1]['items']
        row = next(r for r in rows if r['cve'] == 'CVE-2099-0003')
        now = int(time.time())
        request = dict(data, vid=row['id'], rev=row['rev'], kind='accept',
                       responsible='服务组', reason='按变更日历安排升级', controls='限制访问并每日核查',
                       reviewers=['bob'], until=now+86400, review_at=now+3600)
        grant_path = '/api/governance/apply'
        f.call(grant_path, author, dict(request, reviewers=['alice']), status=403)
        high = next(r for r in rows if r['risk']['priority'] == 'P1')
        f.call(grant_path, author, dict(request, vid=high['id'], rev=high['rev']), status=400)
        ex = f.call(grant_path, author, request)[1]
        for session in (reviewer, other):
            view = f.call('/api/governance', session)[1]
            self.assertEqual((view['exceptions'], view['recurrences']), ([], []))
        self.assertFalse(f.call('/api/desk', other)[1]['jobs'])
        job = next(j for j in f.call('/api/desk', reviewer)[1]['jobs'] if j['id'] == ex['job'])
        shared = json.dumps(job, ensure_ascii=False)
        for field in ('id', 'asset_id', 'title', 'cve', 'ip'):
            self.assertNotIn(row[field], shared)
        vote = dict(data, id=job['id'], revision=job['rev'], action='approve', note='已核对复核窗口')
        f.call('/api/desk/act', reviewer, vote)
        board = f.call('/api/governance', author)[1]
        self.assertEqual(board['exceptions'][0]['state'], 'active')
        self.assertEqual(board['recurrences'][0]['state'], 'suspected')
        grant(['analyst'])
        grant(['reviewer'])
        board = f.call('/api/governance', author)[1]
        self.assertEqual(board['exceptions'][0]['state'], 'invalidated')
        detail = f.call('/api/vulns/detail', author, dict(data, id=row['id']))[1]['item']
        self.assertEqual(detail['status'], 'open')
