"""Private diagnostics contract, with no dependency on a running cluster."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest.mock import patch

from tracelens.observability import HTTP_BUCKETS, Telemetry, snapshot


class Sample:
    def execute(self,query,params=None):
        if 'FROM cluster_nodes' in query:
            return [('web',2,0,0),('worker',3,1,6)]
        if 'GROUP BY state' in query:
            return [('running',1),('review',2),('queued',4)]
        if 'cluster_history' in query:
            return [('done',8),('takeover',1)]
        return SimpleNamespace(fetchone=lambda:(121,1))


class ObservabilityTests(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root=Path(folder.name)
        self.token=self.root/'key'
        self.token.write_text('a'*48)
        self.controller=SimpleNamespace(role='worker',name='private-node',draining=False,
            stop_event=threading.Event(),pulse=SimpleNamespace(is_alive=lambda:True),db=None)
        self.service=Telemetry(self.controller,token_file=self.token)

    def request(self,path='/metrics',token=None,method='GET'):
        response=[]
        env={'PATH_INFO':path,'REQUEST_METHOD':method}
        if token:
            env['HTTP_AUTHORIZATION']='Bearer '+token
        body=b''.join(self.service(env,lambda status,headers:response.extend([int(status[:3]),dict(headers)])))
        self.assertEqual(response[1]['Cache-Control'],'no-store')
        return response[0],body.decode()

    def test_metrics_opt_in_and_authorization(self):
        self.assertEqual(self.request()[0],401)
        self.assertEqual(self.request(token='b'*48)[0],401)
        self.assertEqual(self.request(method='POST')[0],405)
        self.assertEqual(self.request('/metrics/')[0],404)
        self.service=Telemetry(self.controller)
        self.assertEqual(self.request(token='a'*48)[0],404)

    def test_projected_bearer_rotation_fails_closed(self):
        self.assertEqual(self.request(token='a'*48)[0],200)
        self.token.write_text('b'*48)
        self.assertEqual(self.request(token='a'*48)[0],401)
        self.assertEqual(self.request(token='b'*48)[0],200)
        self.token.write_text('bad')
        self.assertEqual(self.request(token='bad')[0],503)
        self.token.unlink()
        self.assertEqual(self.request(token='b'*48)[0],503)

    def test_liveness_is_independent_of_database(self):
        self.assertEqual(self.request('/live')[0],200)
        self.assertEqual(self.request('/ready')[0],503)
        code,metrics=self.request(token='a'*48)
        self.assertEqual(code,200)
        self.assertIn('tracelens_database_up 0',metrics)
        self.assertNotIn('tracelens_cluster_jobs',metrics)
        self.controller.stop_event.set()
        self.assertEqual(self.request('/live')[0],503)

    def test_histograms_are_cumulative_and_labels_are_bounded(self):
        self.controller.role='web'
        self.service.observe('204 OK',.01)
        self.service.observe('500 private details',1.25)
        self.service.observe('/api/tenants/acme',3)
        text=self.service.render().decode()
        self.assertNotIn('acme',text)
        self.assertNotIn('private',text)
        self.assertNotIn('a'*48,text)
        self.assertIn('http_requests_total{code_class="5xx"} 1',text)
        self.assertIn('http_requests_total{code_class="other"} 1',text)
        self.assertIn('duration_seconds_count 3',text)
        self.assertIn('bucket{le="0.025"} 1',text)
        self.assertIn('bucket{le="+Inf"} 3',text)
        self.assertEqual(text.count('_bucket{'),len(HTTP_BUCKETS)+1)
        self.assertEqual(self.service.summary()['errors'],1)

    def test_cluster_aggregates_and_readiness(self):
        fields=snapshot(Sample(),16)
        self.assertEqual(fields['nodes']['worker'],[3,1,6])
        self.assertEqual(fields['oldest'],121)
        self.assertEqual(fields['jobs']['failed'],0)
        self.controller.draining=True
        self.assertFalse(self.service.ready(False))
        self.controller.draining=False
        self.assertTrue(self.service.ready(False))

    def test_termination_gate_and_concurrent_requests(self):
        self.service.port=9109
        with patch('tracelens.observability.BUSY',self.root/'busy'),patch('tracelens.observability.DRAIN',self.root/'drain'):
            with self.service.inflight():
                with self.service.inflight():
                    self.assertTrue((self.root/'busy').exists())
                self.assertTrue((self.root/'busy').exists())
                (self.root/'drain').touch()
                self.assertTrue(self.service.is_terminating())
                self.assertFalse(self.service.ready(False))
            self.assertFalse((self.root/'busy').exists())

    def test_reject_invalid_port_or_short_token(self):
        with self.assertRaises(ValueError):
            Telemetry(self.controller,port=65536)
        self.token.write_text('short')
        with self.assertRaises(ValueError):
            Telemetry(self.controller,token_file=self.token)
