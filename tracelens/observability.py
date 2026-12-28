"""Internal Kubernetes probes and bounded, tenant-free Prometheus metrics."""
from collections import Counter
from contextlib import contextmanager
import hmac
import os
from pathlib import Path
import socket
import sys
import threading
import time

from . import __version__
from .cluster_state import NOW, OFFLINE

DRAIN=Path('/tmp/tracelens-terminating')
BUSY=Path('/run/tracelens/busy' if os.getenv('TEAM_CLUSTER_ROLE')=='web' else '/tmp/tracelens-busy')
HTTP_BUCKETS=(.025,.05,.1,.25,.5,1,2.5,5,10,30,60,180)
RESULTS=('2xx','3xx','4xx','5xx','other')
STATES=('queued','running','retry','parked','review','failed')


def snapshot(conn, offline):
    """Fixed projections only. No identity, tenant, queue document or request data."""
    nodes={r:[0,0,0] for r in ('web','worker')}
    for role,online,draining,slots in conn.execute(f"""
        SELECT role,count(*) FILTER(WHERE NOT draining),count(*) FILTER(WHERE draining),
               coalesce(sum(slots) FILTER(WHERE NOT draining),0)
          FROM cluster_nodes WHERE heartbeat>{NOW}-%s GROUP BY role""",(offline,)):
        if role in nodes:
            nodes[role]=[online,draining,int(slots)]
    jobs=dict.fromkeys(STATES,0)
    for state,n in conn.execute("""SELECT state,count(*) FROM cluster_jobs WHERE state=ANY(%s)
                                    GROUP BY state""",(list(STATES),)):
        jobs[state]=n
    age,expired=conn.execute(f"""SELECT
        coalesce(max({NOW}-due) FILTER (WHERE state IN ('queued','retry') AND due<={NOW}),0),
        count(*) FILTER (WHERE state='running' AND expires<={NOW})
        FROM cluster_jobs WHERE state IN ('queued','retry','running')""").fetchone()
    changes=dict(conn.execute(f"""SELECT action,count(*) FROM cluster_history
         WHERE at>={NOW}-3600 AND action IN ('takeover','done','failed') GROUP BY action"""))
    return dict(nodes=nodes,jobs=jobs,oldest=int(age),expired=expired,
                events={k:changes.get(k,0) for k in ('takeover','done','failed')})


class Telemetry:
    def __init__(self,controller,port=0,token_file=''):
        self.node=controller
        self.port=int(port)
        self.token_file=token_file
        self.lock=threading.Lock()
        self.counts=Counter()
        self.buckets=Counter()
        self.duration=0.0
        self.active_requests=0
        self.last_scrape=0
        self.server=None
        self.thread=None
        self.terminating=False
        self.started=time.monotonic()
        if self.port and not 1024<=self.port<=65535:
            raise ValueError('Invalid diagnostics port')
        if token_file:
            self.token()

    def token(self):
        value=Path(self.token_file).read_bytes().strip()
        if len(value)<32 or len(value)>512 or not value.isascii() or any(c<=32 or c>=127 for c in value):
            raise ValueError('Expected a printable metrics bearer token of 32-512 bytes')
        return b'Bearer '+value

    def observe(self,status,elapsed):
        category=str(status)[0]+'xx'
        with self.lock:
            self.counts[category if category in RESULTS else 'other']+=1
            self.duration+=elapsed
            for bound in HTTP_BUCKETS:
                if elapsed<=bound:
                    self.buckets[bound]+=1

    def summary(self):
        with self.lock:
            return dict(enabled=bool(self.port and self.token_file),last=self.last_scrape,
                        requests=sum(self.counts.values()),errors=self.counts['5xx'],
                        uptime=int(time.monotonic()-self.started))

    def render(self):
        lines=[]
        def descriptor(metric,help_text,kind='gauge'):
            name='tracelens_'+metric
            lines.extend([f'# HELP {name} {help_text}',f'# TYPE {name} {kind}'])
            return name
        def gauge(metric,help_text,value):
            lines.append(descriptor(metric,help_text)+' '+str(value))
        name=descriptor('build_info','Running TraceLens build and process type.')
        lines.append(f'{name}{{version="{__version__}",role="{self.node.role}"}} 1')
        with self.lock:
            counts=self.counts.copy()
            buckets=self.buckets.copy()
            duration=self.duration
        if self.node.role=='web':
            name=descriptor('http_requests_total','Web responses by HTTP status class.','counter')
            for code in RESULTS:
                lines.append(f'{name}{{code_class="{code}"}} {counts[code]}')
            name=descriptor('http_request_duration_seconds','Web request handling latency in seconds.','histogram')
            count=sum(counts.values())
            for bound in HTTP_BUCKETS:
                lines.append(f'{name}_bucket{{le="{bound}"}} {buckets[bound]}')
            lines.extend([f'{name}_bucket{{le="+Inf"}} {count}',f'{name}_count {count}',f'{name}_sum {duration:.6f}'])
        try:
            with self.node.db.pool.connection(timeout=2) as conn:
                conn.execute("SET LOCAL statement_timeout='2000ms'")
                data=snapshot(conn,OFFLINE)
        except Exception:
            data=None
        gauge('database_up','Whether the database and cluster snapshot are available.',int(data is not None))
        gauge('process_ready','Whether the process is ready for work.',int(data is not None and self.ready(False)))
        if data is not None:
            name=descriptor('cluster_nodes','Cluster-wide healthy processes by role and state.')
            for role,(active,draining,_) in data['nodes'].items():
                lines.append(f'{name}{{role="{role}",state="active"}} {active}')
                lines.append(f'{name}{{role="{role}",state="draining"}} {draining}')
            name=descriptor('cluster_jobs','Cluster-wide scheduler records by state.')
            for state,n in data['jobs'].items():
                lines.append(f'{name}{{state="{state}"}} {n}')
            gauge('cluster_worker_slots','Configured slots on online workers accepting jobs.',data['nodes']['worker'][2])
            gauge('cluster_oldest_wait_seconds','Age of the oldest due queued task.',data['oldest'])
            gauge('cluster_expired_leases','Running tasks with expired execution leases.',data['expired'])
            name=descriptor('cluster_events_last_hour','Retained scheduler events in the last hour.')
            for event,n in data['events'].items():
                lines.append(f'{name}{{event="{event}"}} {n}')
        with self.lock:
            self.last_scrape=int(time.time())
        return ('\n'.join(lines)+'\n').encode('ascii')

    def ready(self,check_db=True):
        if self.is_terminating() or self.node.draining or self.node.stop_event.is_set():
            return False
        if self.node.role=='web':
            try:
                with socket.socket(socket.AF_UNIX) as sock:
                    sock.settimeout(.6)
                    sock.connect('/run/tracelens/http.sock')
            except OSError:
                return False
        if not check_db:
            return True
        try:
            with self.node.db.pool.connection(timeout=1) as conn:
                conn.execute("SET LOCAL statement_timeout='1000ms'")
                return bool(conn.execute(f"""SELECT 1 FROM cluster_nodes WHERE name=%s AND boot=%s
                    AND heartbeat>{NOW}-%s AND NOT draining""",(self.node.name,self.node.boot,OFFLINE)).fetchone())
        except Exception:
            return False

    def __call__(self,env,start):
        path=env.get('PATH_INFO','')
        def respond(status,body=b'',extra=()):
            start(status,[('Content-Type','text/plain; version=0.0.4; charset=utf-8'),
                          ('Cache-Control','no-store'),('Content-Length',str(len(body))),*extra])
            return [body]
        if env.get('REQUEST_METHOD')!='GET':
            return respond('405 Method Not Allowed')
        if path=='/live':
            alive=self.node.pulse is not None and self.node.pulse.is_alive() and not self.node.stop_event.is_set()
            return respond('200 OK' if alive else '503 Service Unavailable')
        if path=='/ready':
            return respond('200 OK' if self.ready() else '503 Service Unavailable')
        if path!='/metrics' or not self.token_file:
            return respond('404 Not Found')
        try:
            expected=self.token()
        except (OSError,ValueError):
            return respond('503 Service Unavailable')
        if not hmac.compare_digest(env.get('HTTP_AUTHORIZATION','').encode(),expected):
            return respond('401 Unauthorized',extra=[('WWW-Authenticate','Bearer')])
        return respond('200 OK',self.render())

    def is_terminating(self):
        if self.port and not self.terminating and DRAIN.exists():
            self.terminating=True
        return self.terminating

    @contextmanager
    def inflight(self):
        with self.lock:
            self.active_requests+=1
            if self.active_requests==1:
                self.mark_busy(True)
        try:
            yield
        finally:
            with self.lock:
                self.active_requests-=1
                if self.active_requests==0:
                    self.mark_busy(False)

    def mark_busy(self,busy):
        if self.port:
            if busy:
                BUSY.touch(mode=0o600)
            else:
                BUSY.unlink(missing_ok=True)

    def start(self):
        if not self.port:
            return
        from waitress import create_server
        DRAIN.unlink(missing_ok=True)
        BUSY.unlink(missing_ok=True)
        self.server=create_server(self,host='0.0.0.0',port=self.port,threads=3,connection_limit=32,
                                  max_request_body_size=1024,channel_timeout=10,expose_tracebacks=False)
        self.thread=threading.Thread(target=self.server.run,name='diagnostics',daemon=True)
        self.thread.start()

    def stop(self):
        if self.server:
            self.server.close()


def drain(seconds):
    """Local lifecycle hook. No administrative HTTP endpoints are exposed."""
    DRAIN.touch(mode=0o600)
    deadline=time.monotonic()+seconds
    time.sleep(min(seconds,5))
    while BUSY.exists() and time.monotonic()<deadline:
        time.sleep(.4)


if __name__=='__main__':
    if len(sys.argv)!=3 or sys.argv[1]!='drain' or not 5<=int(sys.argv[2])<=3600:
        raise SystemExit('Usage: python -m tracelens.observability drain SECONDS')
    drain(int(sys.argv[2]))
