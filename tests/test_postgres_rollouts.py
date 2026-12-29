"""Use the disposable Team fixture to check cross-account and cross-tenant boundaries."""
import json
import unittest

import test_postgres
from test_rollouts import confirm, selection
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresRollouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def test_private_plans_scoped_approval_and_revocation(self):
        f = test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        owner = f.login('alice', f.east)
        other = f.login('alice', f.south)

        def grant(roles):
            bob = next(u for u in f.call('/api/identity', owner)[1]['members'] if u['name']=='bob')
            f.call('/api/identity/member', owner, dict(member='bob', roles=roles, unit='SOC',
                   profile='operator', rev=bob['rev'], revision=bob['revision']))

        def board(session):
            return f.call('/api/rollouts', session)[1]

        grant(['reviewer'])
        reviewer = f.login('bob', f.east)
        for session in (owner, other, reviewer):
            f.call('/api/mode', session, dict(mode='demo'))
        data = dict(scope=DEMO_SOURCE)
        f.call('/api/vulns/demo', owner, dict(data, confirm=True))
        rows = f.call('/api/vulns', owner)[1]['items']
        row = next(r for r in rows if r['cve']=='CVE-2099-0003')
        high = next(r for r in rows if r['risk']['priority']=='P1')
        request = dict(data, **selection([row['id']]))
        f.call('/api/rollouts/preview', reviewer, request, status=403)
        f.call('/api/rollouts/preview', other, request, status=404)
        f.call('/api/rollouts/save_template', owner, dict(data, template=request['template']))
        for record, voters, expected in ((high, ['bob'], 400), (row, ['alice'], 403), (row, ['bob'], 200)):
            args = dict(data, **selection([record['id']]))
            plan = f.call('/api/rollouts/preview', owner, args)[1]
            run = f.call('/api/rollouts/create', owner, dict(args, **confirm(plan, voters)), status=expected)[1]
        key = dict(data, id=run['id'], rev=run['rev'])
        for session in (reviewer, other):
            view = board(session)
            self.assertEqual((view['runs'], view['templates']), ([], []))
            f.call('/api/rollouts/export', session, key, status=404)
        self.assertFalse(f.call('/api/desk', other)[1]['jobs'])
        job = next(j for j in f.call('/api/desk', reviewer)[1]['jobs'] if j['id']==run['job'])
        shared = json.dumps(job, ensure_ascii=False)
        for private in (row['asset_id'], row['id'], row['cve'], row['ip'], run['name'],
                        request['template']['precheck'], plan['digest']):
            self.assertNotIn(private, shared)
        f.call('/api/desk/act', reviewer, dict(data, id=job['id'], action='approve', revision=job['rev']))
        approved = board(owner)['runs'][0]
        self.assertEqual(approved['state'], 'ready')
        grant(['analyst'])
        grant(['reviewer'])
        f.call('/api/rollouts/step', owner, dict(key, rev=approved['rev'], scenario='pass'), status=409)
        view = board(owner)
        self.assertEqual(view['runs'][0]['state'], 'invalidated')
        self.assertEqual(view['metrics']['attempted'], 0)
        self.assertFalse(f.call('/api/repairs', owner)[1]['items'])
