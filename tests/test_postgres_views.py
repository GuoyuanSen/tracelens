"""Exercise the public Team routes with real database policies and notice sequences."""
import json
import unittest

import test_postgres
from tracelens.demo import DEMO_SOURCE


@unittest.skipUnless(test_postgres.ENABLED, 'requires a disposable PostgreSQL instance')
class PostgresViews(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        test_postgres.PostgresTests.setUpClass()
        cls.addClassCleanup(test_postgres.PostgresTests.tearDownClass)

    def setUp(self):
        f = self.f = test_postgres.PostgresTests()
        self.addCleanup(f.doCleanups)
        f.setUp()
        self.owner = f.login('alice', f.east)
        self.neighbor = f.login('bob', f.east)
        self.other = f.login('alice', f.south)
        for session in (self.owner, self.neighbor, self.other):
            f.call('/api/mode', session, dict(mode='demo'))

    def test_saved_views_are_scoped_to_table_account_and_tenant(self):
        f = self.f
        for table, route, columns in (
                ('library', '/api/workspace/library', ['method', 'updated']),
                ('repairs', '/api/repairs', ['priority', 'state'])):
            original = f.call(route, self.owner)[1]
            self.assertFalse(original['views'])
            settings = dict(sort=columns[-1], desc=True, size=20, columns=columns, pin=columns[0])
            if table == 'library':
                settings['keyword'] = 'transient-query-123'
            request = dict(scope=DEMO_SOURCE, table=table, view_key=original['view_key'],
                           name='本周复核', settings=settings)
            f.call('/api/workspace/save-view', self.owner, request)
            result = f.call(route, self.owner)[1]['views']
            self.assertEqual(result[0]['settings']['pin'], columns[0])
            self.assertNotIn('transient-query-123', json.dumps(result))
            for session in (self.neighbor, self.other):
                self.assertFalse(f.call(route, session)[1]['views'])
                f.call('/api/workspace/save-view', session, request, status=409)

    def test_partial_notification_match_rolls_back(self):
        f = self.f
        scope = dict(scope=DEMO_SOURCE)
        f.call('/api/vulns/demo', self.owner, dict(scope, confirm=True))
        row = next(r for r in f.call('/api/vulns', self.owner)[1]['items'] if r['fixed_version'] and r['confirmed'])
        f.call('/api/repairs/create', self.owner, dict(scope, vid=row['id'], rev=row['rev'],
               assignee='alice', goal='CHG-312', minutes=120))

        def notices():
            return {n['seq']: n['seen'] for n in f.call('/api/desk', self.owner)[1]['notices']}

        values = notices()
        self.assertTrue(values)
        key = next(iter(values))
        action = dict(scope, seen=not values[key], seqs=[key])
        f.call('/api/desk/seen', self.owner, dict(action, seqs=[key, max(values)+1]), status=409)
        self.assertEqual(notices(), values)
        for session in (self.neighbor, self.other):
            f.call('/api/desk/seen', session, action, status=409)
        self.assertEqual(notices(), values)
        f.call('/api/desk/seen', self.owner, action)
        self.assertEqual(notices()[key], action['seen'])
