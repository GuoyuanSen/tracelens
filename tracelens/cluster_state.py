"""Persistent coordination data for the optional PostgreSQL cluster deployment."""
from contextlib import contextmanager
from contextvars import ContextVar
import hashlib
import json
from .tdp import AppError

# All clocks used for election and leases are database clocks.
OFFLINE=16
NOW="floor(extract(epoch FROM clock_timestamp()))::bigint"
SCOPE="nullif(current_setting('tl.tenant',true),'')"
SUBJECT="nullif(current_setting('tl.account',true),'')"
IDENTITY_TX=ContextVar('identity_tx',default=None)
CURRENT=ContextVar('cluster_claim',default=None)


def install(conn):
    """Additive upgrade, executed by the one-shot owner job under the schema lock."""
    conn.execute('SET LOCAL search_path=tl,pg_catalog')
    if conn.execute("SELECT to_regclass('tl.cluster_schema')").fetchone()[0]:
        if conn.execute('SELECT revision FROM cluster_schema').fetchone()!=(1,):
            raise RuntimeError('Unknown cluster schema revision')
        conn.execute('GRANT DELETE ON cluster_history TO tl_runtime')
        conn.execute('ALTER TABLE cluster_nodes ADD COLUMN IF NOT EXISTS ephemeral boolean NOT NULL DEFAULT false')
        return
    conn.execute("""
        CREATE TABLE cluster_schema(revision int PRIMARY KEY);
        INSERT INTO cluster_schema VALUES(1);
        GRANT SELECT ON cluster_schema TO tl_runtime;
        CREATE TABLE shared_sessions(
            digest text PRIMARY KEY,tenant_id text NOT NULL REFERENCES tenants(slug),
            account_id text NOT NULL,doc jsonb NOT NULL,deadline bigint NOT NULL,policy text NOT NULL);
        CREATE INDEX session_scope ON shared_sessions(tenant_id,account_id);
        CREATE INDEX session_expiry ON shared_sessions(deadline);
        CREATE TABLE login_flows(
            digest text PRIMARY KEY,tenant_id text NOT NULL REFERENCES tenants(slug),browser text UNIQUE NOT NULL,
            policy text NOT NULL,expires bigint NOT NULL,doc jsonb NOT NULL);
        CREATE TABLE login_limits(key text PRIMARY KEY, reset_at bigint NOT NULL, hits integer NOT NULL);
        CREATE TABLE transient_state(
            tenant_id text DEFAULT current_setting('tl.tenant') NOT NULL REFERENCES tenants(slug),
            account_id text DEFAULT current_setting('tl.account') NOT NULL,
            key text NOT NULL,expires bigint NOT NULL,doc jsonb NOT NULL,
            PRIMARY KEY(tenant_id,account_id,key));
        CREATE TABLE cluster_nodes(
            name text PRIMARY KEY,role text NOT NULL,boot text NOT NULL,version text NOT NULL,
            heartbeat bigint NOT NULL,draining boolean NOT NULL DEFAULT false,slots int NOT NULL,
            started bigint NOT NULL,ephemeral boolean NOT NULL DEFAULT false);
        CREATE TABLE cluster_jobs(
            id text PRIMARY KEY,tenant_id text NOT NULL REFERENCES tenants(slug),
            account_id text NOT NULL,kind text NOT NULL,work_key text NOT NULL,
            state text NOT NULL DEFAULT 'queued',priority int NOT NULL,created bigint NOT NULL,
            due bigint NOT NULL,updated bigint NOT NULL,owner text,boot text,
            generation bigint NOT NULL DEFAULT 0,attempts int NOT NULL DEFAULT 0,
            expires bigint NOT NULL DEFAULT 0,external boolean NOT NULL DEFAULT false,
            detail text NOT NULL DEFAULT '',attempt_limit int NOT NULL DEFAULT 4,
            UNIQUE(tenant_id,account_id,work_key));
        CREATE INDEX job_ready ON cluster_jobs(state,due,priority DESC);
        CREATE INDEX job_workspace ON cluster_jobs(tenant_id,account_id,state);
        CREATE TABLE cluster_history(seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            at bigint NOT NULL,actor text NOT NULL,action text NOT NULL,ref text NOT NULL,detail text NOT NULL);
        CREATE TABLE cluster_payload(
            tenant_id text DEFAULT current_setting('tl.tenant') NOT NULL REFERENCES tenants(slug),
            account_id text DEFAULT current_setting('tl.account') NOT NULL,
            id text PRIMARY KEY REFERENCES cluster_jobs(id) ON DELETE CASCADE,
            doc jsonb NOT NULL, checkpoints jsonb NOT NULL DEFAULT '{}');
        CREATE TABLE cluster_settings(id integer PRIMARY KEY,revision bigint NOT NULL,lease int NOT NULL,
            retries int NOT NULL,timeout int NOT NULL);
        INSERT INTO cluster_settings VALUES(1,1,30,3,1800);
        GRANT SELECT,INSERT,UPDATE,DELETE ON cluster_nodes,cluster_jobs,login_limits TO tl_runtime;
        GRANT SELECT,INSERT,DELETE ON cluster_history TO tl_runtime;
        GRANT SELECT,UPDATE ON cluster_settings TO tl_runtime;
    """)
    for name in ('shared_sessions','login_flows','transient_state','cluster_payload'):
        account=name in ('transient_state','cluster_payload')
        scope='tenant_id='+SCOPE+(' AND account_id='+SUBJECT if account else '')
        conn.execute(f'ALTER TABLE {name} ENABLE ROW LEVEL SECURITY')
        conn.execute(f'ALTER TABLE {name} FORCE ROW LEVEL SECURITY')
        conn.execute(f'CREATE POLICY scoped ON {name} USING ({scope}) WITH CHECK ({scope})')
        conn.execute(f'GRANT SELECT,INSERT,UPDATE,DELETE ON {name} TO tl_runtime')
    # Resolving a cookie can only reveal the row with the exact credential digest.
    for name,key in (('shared_sessions','digest'),('login_flows','browser')):
        conn.execute(f"""CREATE POLICY route ON {name} FOR SELECT USING
            ({key}=nullif(current_setting('tl.lookup',true),''))""")


def locate(database,digest,login=False):
    table,key=('login_flows','browser') if login else ('shared_sessions','digest')
    with database.raw() as conn:
        conn.execute("SELECT set_config('tl.lookup',%s,true)",(digest,))
        row=conn.execute(f"SELECT tenant_id FROM {table} WHERE {key}=%s",(digest,)).fetchone()
    return row[0] if row else None


def clear_access(conn,slug):
    conn.execute("SELECT set_config('tl.tenant',%s,true)",(slug,))
    conn.execute("DELETE FROM shared_sessions WHERE tenant_id=%s",(slug,))
    conn.execute("DELETE FROM login_flows WHERE tenant_id=%s",(slug,))


@contextmanager
def identity_tx(db):
    token=IDENTITY_TX.set(db)
    try:
        yield
    finally:
        IDENTITY_TX.reset(token)


class Sessions:
    """Only token digests leave the browser authentication code."""
    def __init__(self,space,identity):
        self.db,self.slug,self.ids=space.db,space.slug,identity

    @contextmanager
    def use(self):
        active=IDENTITY_TX.get()
        if active is not None and active.tenant==self.slug:
            yield active.db
        else:
            with self.db.connect(self.slug) as tx:
                yield tx.db

    def items(self):
        with self.use() as conn:
            return conn.execute('SELECT digest,doc FROM shared_sessions WHERE policy=%s',(self.ids.policy,)).fetchall()

    def values(self):
        return [v for _,v in self.items()]

    def __len__(self):
        with self.use() as conn:
            return conn.execute('SELECT count(*) FROM shared_sessions').fetchone()[0]

    def __setitem__(self,key,session):
        with self.use() as conn:
            conn.execute('INSERT INTO shared_sessions VALUES(%s,%s,%s,%s,%s,%s)',
                (key,self.slug,session['user'],json.dumps(session),min(session['end'],session['seen']+self.ids.idle),self.ids.policy))

    def get(self,key):
        with self.use() as conn:
            row=conn.execute('SELECT doc FROM shared_sessions WHERE digest=%s AND policy=%s',(key,self.ids.policy)).fetchone()
            return row[0] if row else None

    def touch(self,key,now):
        with self.use() as conn:
            updated=conn.execute("""UPDATE shared_sessions SET
                doc=jsonb_set(doc,'{seen}',to_jsonb(%s::bigint)),deadline=least((doc->>'end')::bigint,%s)
                WHERE digest=%s AND deadline>%s AND policy=%s""",
                (now,now+self.ids.idle,key,now,self.ids.policy))
            if not updated.rowcount:
                raise AppError('会话已结束。',401)

    def pop(self,key,default=None):
        with self.use() as conn:
            row=conn.execute('DELETE FROM shared_sessions WHERE digest=%s RETURNING doc',(key,)).fetchone()
            return row[0] if row else default

    def __delitem__(self,key):
        self.pop(key)

    def clear(self):
        with self.use() as conn:
            conn.execute('DELETE FROM shared_sessions')

    def expire(self,now):
        with self.use() as conn:
            rows=conn.execute("""DELETE FROM shared_sessions WHERE deadline<=%s OR policy<>%s
                RETURNING account_id,doc->>'method'""",(now,self.ids.policy)).fetchall()
            for user,method in rows:
                self.ids.event(IDENTITY_TX.get(),user,'expire',detail=method)

    def limit(self,client):
        key=hashlib.sha256(client.encode()).hexdigest()
        with self.use() as conn:
            hits=conn.execute(f"""INSERT INTO login_limits VALUES(%s,{NOW}+60,1)
                ON CONFLICT(key) DO UPDATE SET
                  hits=CASE WHEN login_limits.reset_at<={NOW} THEN 1 ELSE login_limits.hits+1 END,
                  reset_at=CASE WHEN login_limits.reset_at<={NOW} THEN {NOW}+60 ELSE login_limits.reset_at END
                RETURNING hits""",(key,)).fetchone()[0]
        if hits>25:
            raise AppError('登录过于频繁，请稍后重试。',429)

    def begin(self,key,value):
        expires,browser,nonce,verifier,meta=value
        with self.use() as conn:
            conn.execute(f'DELETE FROM login_flows WHERE expires<={NOW}')
            if conn.execute('SELECT count(*) FROM login_flows').fetchone()[0]>=512:
                raise AppError('登录请求过多。',429)
            conn.execute('INSERT INTO login_flows VALUES(%s,%s,%s,%s,%s,%s)',
                        (key,self.slug,browser,self.ids.policy,int(expires),json.dumps([nonce,verifier,meta])))

    def consume(self,key,browser):
        with self.use() as conn:
            row=conn.execute(f"""DELETE FROM login_flows WHERE digest=%s AND browser=%s
                AND expires>{NOW} AND policy=%s RETURNING doc""",(key,browser,self.ids.policy)).fetchone()
        if not row:
            raise AppError('登录已失效。',403)
        return row[0]


class Temporary:
    """TTL-bound tenant/workspace state, including single-use AI consent tickets."""
    def __init__(self,store):
        self.store=store

    def put(self,key,value,ttl=300):
        with self.store.connect() as tx:
            fence(tx.db)
            tx.db.execute(f"DELETE FROM transient_state WHERE expires<={NOW}")
            tx.db.execute(f"""INSERT INTO transient_state(key,doc,expires) VALUES(%s,%s,{NOW}+%s)
                ON CONFLICT(tenant_id,account_id,key) DO UPDATE SET doc=excluded.doc,expires=excluded.expires""",
                (key,json.dumps(value),ttl))

    def get(self,key,consume=False):
        with self.store.connect() as tx:
            q='DELETE FROM transient_state' if consume else 'SELECT doc FROM transient_state'
            if consume:
                fence(tx.db)
            row=tx.db.execute(q+f' WHERE key=%s AND expires>{NOW}'+(' RETURNING doc' if consume else ''),(key,)).fetchone()
            return row[0] if row else None

    def decide(self,key,choice):
        with self.store.connect() as tx:
            row=tx.db.execute(f"""UPDATE transient_state SET doc=%s
                WHERE key=%s AND doc='"waiting"'::jsonb AND expires>{NOW} RETURNING key""",
                (json.dumps(choice),key)).fetchone()
            if not row:
                raise AppError('该请求已处理或超时。',409)


class LostLease(BaseException):
    """Exit a worker immediately. Business error handlers must not publish a stale failure."""


def fence(conn):
    job=CURRENT.get()
    if not job:
        return
    if job.revision is not None and not conn.execute(
            "SELECT 1 FROM iam_users WHERE name=%s AND enabled=1 AND rev=%s",
            (job.info['account_id'],job.revision)).fetchone():
        raise LostLease()
    if not conn.execute(f"""SELECT 1 FROM cluster_jobs j JOIN tenants t ON t.slug=j.tenant_id
        WHERE j.id=%s AND j.generation=%s AND j.boot=%s AND j.state='running' AND t.enabled
        AND j.expires>{NOW}
        AND EXISTS (SELECT 1 FROM cluster_nodes n WHERE n.name=j.owner AND n.boot=j.boot)
        FOR UPDATE OF j""",job.guard).fetchone():
        raise LostLease()


def external(start=True):
    job=CURRENT.get()
    if job:
        job.effect(start)
