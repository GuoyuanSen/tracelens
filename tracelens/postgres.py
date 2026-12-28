"""PostgreSQL Team backend. The migration role owns schema objects. The web role never does."""
from contextlib import contextmanager
from decimal import Decimal
import json
import os
from pathlib import Path
import re
import sqlite3
import threading

import psycopg
from psycopg import sql
from psycopg_pool import ConnectionPool

from .storage import Storage
from . import cluster_state, saas
from .tdp import AppError

TABLES = json.loads(Path(__file__).with_name('pgschema.json').read_text())
AUTO = {**dict.fromkeys(('iam_events','connector_log','mcp_audit'),'id'),
        **dict.fromkeys(('events','model_calls','workspace_log','exchange_audit','intel_records'),'seq')}
TENANT = "nullif(current_setting('tl.tenant',true),'')"
ACCOUNT = "nullif(current_setting('tl.account',true),'')"
TYPES = {'INTEGER':'bigint','TEXT':'text','BLOB':'bytea'}
VERSION = 1
FIRST = 4294967296


def credentials(admin=False):
    name = 'POSTGRES_PASSWORD' if admin else 'TEAM_DB_PASSWORD'
    path = os.environ.get(name+'_FILE')
    password = Path(path).read_text().strip() if path else os.environ.get(name,'')
    if not password:
        raise ValueError('Missing '+name)
    return dict(host=os.getenv('TEAM_DB_HOST','db'),port=int(os.getenv('TEAM_DB_PORT','5432')),
                dbname=os.getenv('TEAM_DB_NAME','tracelens'),connect_timeout=8,
                user=os.getenv('TEAM_DB_OWNER','postgres') if admin else 'tl_runtime',
                password=password,sslmode=os.getenv('TEAM_DB_SSLMODE','prefer'))


def keys(spec):
    return ['tenant_id'] if spec['shared'] else ['tenant_id','account_id']


def policy(db, name, private):
    check = 'tenant_id='+TENANT
    if private:
        check += ' AND account_id='+ACCOUNT
    check += ' AND tenant_id IN (SELECT slug FROM tenants WHERE enabled)'
    db.execute(f'ALTER TABLE {name} ENABLE ROW LEVEL SECURITY')
    db.execute(f'ALTER TABLE {name} FORCE ROW LEVEL SECURITY')
    db.execute(f'CREATE POLICY scope ON {name} USING ({check}) WITH CHECK ({check})')
    db.execute(f'GRANT SELECT,INSERT,UPDATE,DELETE ON {name} TO tl_runtime')


def install_tables(db,upgrade=False):
    for name,spec in TABLES.items():
        if upgrade and (not name.startswith('inc_') or db.execute('SELECT to_regclass(%s)',('tl.'+name,)).fetchone()[0]):
            continue
        columns=[]
        for col,kind in zip(spec['columns'],spec['types']):
            field=col+' '+TYPES[kind]
            if col==AUTO.get(name):
                field+=" DEFAULT nextval('tl.item_order')"
            elif col in spec['defaults']:
                field+=' DEFAULT '+spec['defaults'][col]
            if col in spec['required']:
                field+=' NOT NULL'
            columns.append(field)
        columns.extend(["rowid bigint DEFAULT nextval('tl.item_order') NOT NULL",
                        f'tenant_id text DEFAULT {TENANT} NOT NULL REFERENCES tenants(slug)'])
        if not spec['shared']:
            columns.append(f'account_id text DEFAULT {ACCOUNT} NOT NULL')
        columns.append('PRIMARY KEY('+','.join(keys(spec)+spec['pk'])+')')
        db.execute(f"CREATE TABLE {name} ("+','.join(columns)+')')
        for unique,fields in spec['indexes']:
            index=','.join(keys(spec)+fields)
            db.execute('CREATE '+('UNIQUE ' if unique else '')+f'INDEX ON {name}({index})')
        policy(db,name,not spec['shared'])
        if not name.startswith('iam_') and name not in ('members','investigation_lease','mcp_audit'):
            db.execute(f'CREATE TRIGGER meter AFTER INSERT OR UPDATE OR DELETE ON {name} FOR EACH ROW EXECUTE FUNCTION charge()')


def install(admin, password):
    """Run only from a one-shot initializer, using a dedicated database."""
    with psycopg.connect(**admin) as db:
        db.execute('SELECT pg_advisory_xact_lock(77621319)')
        if db.execute("SELECT to_regclass('tl.schema_version')").fetchone()[0]:
            if db.execute('SELECT version FROM tl.schema_version').fetchone()!=(VERSION,):
                raise RuntimeError('Unsupported schema version')
            db.execute("SET LOCAL search_path=tl,pg_catalog")
            install_tables(db,upgrade=True)
            cluster_state.install(db)
            saas.install(db)
            return
        if db.execute("SELECT 1 FROM pg_roles WHERE rolname='tl_runtime'").fetchone():
            raise RuntimeError('Use a dedicated PostgreSQL cluster with no pre-existing tl_runtime role')
        db.execute(sql.SQL("CREATE ROLE tl_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD {}").format(sql.Literal(password)))
        db.execute("CREATE SCHEMA tl")
        db.execute("SET LOCAL search_path=tl,pg_catalog")
        db.execute("""
            REVOKE CREATE ON SCHEMA public FROM PUBLIC;
            GRANT USAGE ON SCHEMA tl TO tl_runtime;
            CREATE TABLE schema_version(version integer PRIMARY KEY);
            GRANT SELECT ON schema_version TO tl_runtime;
            CREATE TABLE tenants(slug text PRIMARY KEY,label text NOT NULL,enabled boolean NOT NULL DEFAULT true,
                member_limit integer NOT NULL CHECK(member_limit>0), max_bytes bigint NOT NULL CHECK(max_bytes>0),
                agents integer NOT NULL CHECK(agents>0), used_bytes bigint NOT NULL DEFAULT 0,
                revision bigint NOT NULL DEFAULT 1, created bigint NOT NULL);
            CREATE TABLE directory(tenant_id text REFERENCES tenants(slug),name text NOT NULL,
                admin boolean NOT NULL,PRIMARY KEY(tenant_id,name));
            CREATE TABLE tenant_events(seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
                at bigint NOT NULL,actor text NOT NULL,action text NOT NULL,target text NOT NULL,detail text NOT NULL);
            GRANT SELECT,INSERT,UPDATE ON tenants,directory TO tl_runtime;
            GRANT SELECT,INSERT ON tenant_events TO tl_runtime;
            CREATE TABLE workspace_registry(tenant_id text REFERENCES tenants(slug),account_id text NOT NULL,
                PRIMARY KEY(tenant_id,account_id));
            CREATE TABLE worker_slots(tenant_id text REFERENCES tenants(slug),account_id text NOT NULL,
                until_at bigint NOT NULL,PRIMARY KEY(tenant_id,account_id));
            CREATE SEQUENCE item_order START 4294967296;
            GRANT USAGE ON SEQUENCE item_order TO tl_runtime;
            CREATE FUNCTION charge() RETURNS trigger LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
            DECLARE delta bigint := 0; space text;
            BEGIN
              IF TG_OP <> 'INSERT' THEN
                delta := -octet_length(to_jsonb(OLD)::text);
                space := OLD.tenant_id;
              END IF;
              IF TG_OP <> 'DELETE' THEN
                delta := delta + octet_length(to_jsonb(NEW)::text);
                space := NEW.tenant_id;
              END IF;
              IF delta <> 0 THEN
                UPDATE tenants SET used_bytes=used_bytes+delta
                  WHERE slug=space AND enabled AND (delta<0 OR used_bytes+delta<=max_bytes);
                IF NOT FOUND THEN RAISE EXCEPTION 'tenant storage limit' USING ERRCODE='TL001'; END IF;
              END IF;
              RETURN NULL;
            END $$;
            CREATE FUNCTION slots() RETURNS trigger LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
            DECLARE capacity integer;
            BEGIN
              IF TG_OP='DELETE' THEN
                DELETE FROM worker_slots WHERE tenant_id=OLD.tenant_id AND account_id=OLD.account_id;
              ELSE
                SELECT agents INTO capacity FROM tenants WHERE slug=NEW.tenant_id FOR UPDATE;
                INSERT INTO worker_slots VALUES(NEW.tenant_id,NEW.account_id,NEW.expires)
                  ON CONFLICT(tenant_id,account_id) DO UPDATE SET until_at=excluded.until_at;
                IF (SELECT count(*) FROM worker_slots WHERE until_at>extract(epoch FROM clock_timestamp())) > capacity THEN
                  RAISE EXCEPTION 'agent limit' USING ERRCODE='TL002';
                END IF;
              END IF;
              RETURN NULL;
            END $$;
            CREATE FUNCTION dirty() RETURNS trigger LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
            BEGIN
              INSERT INTO mem_dirty(cid) VALUES (NEW.id) ON CONFLICT DO NOTHING;
              RETURN NULL;
            END $$;
        """)
        policy(db,'worker_slots',False)
        policy(db,'workspace_registry',False)
        db.execute('INSERT INTO schema_version VALUES (%s)',(VERSION,))
        install_tables(db)
        db.execute("""
          CREATE TRIGGER lease AFTER INSERT OR UPDATE OR DELETE ON investigation_lease FOR EACH ROW EXECUTE FUNCTION slots();
          CREATE TRIGGER changes AFTER INSERT OR UPDATE OF document ON cases FOR EACH ROW EXECUTE FUNCTION dirty();
          CREATE FUNCTION seats() RETURNS trigger LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
          DECLARE capacity integer;
          BEGIN
            SELECT member_limit INTO capacity FROM tenants WHERE slug=NEW.tenant_id FOR UPDATE;
            IF (SELECT count(*) FROM iam_users WHERE enabled=1)>capacity THEN
              RAISE EXCEPTION 'member limit' USING ERRCODE='TL003';
            END IF;
            RETURN NULL;
          END $$;
          CREATE TRIGGER membership AFTER INSERT OR UPDATE OF enabled ON iam_users FOR EACH ROW EXECUTE FUNCTION seats();
        """)
        cluster_state.install(db)
        saas.install(db)

def bind(db, tenant, account=''):
    # Parameterized transaction-local settings disappear on commit and rollback.
    db.execute("SELECT set_config('tl.tenant',%s,true),set_config('tl.account',%s,true)",(tenant,account))
    if not db.execute('''SELECT 1 FROM tenants t WHERE slug=%s AND enabled AND NOT EXISTS(
            SELECT 1 FROM saas_contracts c WHERE c.tenant_id=t.slug AND c.until_at<=extract(epoch FROM clock_timestamp()))
            ''',(tenant,)).fetchone():
        raise AppError('租户未启用或不存在。',403)


class Database:
    def __init__(self, params, size=24):
        self.clustered=False
        self.pool=ConnectionPool(kwargs=dict(params,options='-c search_path=tl,pg_catalog -c lock_timeout=8000'),
                                 min_size=1,max_size=size,timeout=10,open=False)
        self.pool.open(wait=True,timeout=15)
        with self.raw() as db:
            ok=db.execute("""SELECT current_user='tl_runtime' AND NOT rolsuper AND NOT rolbypassrls
                AND NOT rolcreaterole AND NOT rolcreatedb AND NOT EXISTS
                (SELECT 1 FROM pg_auth_members WHERE member=r.oid)
                FROM pg_roles r WHERE rolname=current_user""").fetchone()
            if ok!=(True,) or db.execute('SELECT version FROM schema_version').fetchone()!=(VERSION,):
                raise RuntimeError('Invalid PostgreSQL runtime role or schema')
            protected={r[0] for r in db.execute("""SELECT relname FROM pg_class WHERE relnamespace='tl'::regnamespace
               AND relrowsecurity AND relforcerowsecurity AND relowner<>current_user::regrole""")}
            if not (set(TABLES)|{'saas_usage'}).issubset(protected):
                raise RuntimeError('Missing forced row security')

    @contextmanager
    def raw(self):
        try:
            with self.pool.connection() as db:
                yield db
        except psycopg.Error as exc:
            reason={'TL001':'租户存储空间不足。','TL002':'已达到租户并行调查上限。','TL003':'已达到租户成员上限。'}
            if exc.sqlstate=='TL004':
                raise AppError('订阅已到期或租户已停用。',403) from None
            if exc.sqlstate=='TL005':
                label={'cases':'调查档案','playbooks':'剧本执行','models':'模型请求'}.get(exc.diag.message_detail,'资源')
                raise AppError('本月'+label+'额度已用完，请联系租户管理员。',429) from None
            if exc.sqlstate in reason:
                raise AppError(reason[exc.sqlstate],409) from None
            if isinstance(exc,psycopg.errors.UniqueViolation):
                raise AppError('记录已存在或已被其他操作更新。',409) from None
            raise

    @contextmanager
    def connect(self, tenant, account='', named=False):
        with self.raw() as db:
            bind(db,tenant,account)
            tx=Transaction(db,tenant,account,named)
            tx.clustered=self.clustered
            yield tx


class Record(dict):
    def __getitem__(self,key):
        if isinstance(key,(int,slice)):
            return tuple(self.values())[key]
        return super().__getitem__(key)


class Result:
    def __init__(self, cursor=None, named=False, returning=False):
        self.cursor=cursor
        self.rowcount=cursor.rowcount if cursor else 0
        self.lastrowid=cursor.fetchone()[0] if returning and self.rowcount else None
        self.named=named
        self.fields=[c.name for c in cursor.description] if cursor and cursor.description else []

    def convert(self,row):
        if row is None:
            return None
        pairs=[(k,int(v) if isinstance(v,Decimal) else v) for k,v in zip(self.fields,row)
               if k not in ('tenant_id','account_id','rowid')]
        return Record(pairs) if self.named else tuple(v for k,v in pairs)

    def fetchone(self):
        return self.convert(self.cursor.fetchone())

    def fetchall(self):
        return list(self)

    def __iter__(self):
        for row in self.cursor:
            yield self.convert(row)


def statement(query):
    """Translate only the small fixed SQL dialect used by the bundled repositories.
    Scope keys are defaults on writes and enforced by PostgreSQL policies on every read and write.
    """
    q=query.strip().rstrip(';').replace('desk.','')
    q=q.replace('instr(s.search_text,?)','strpos(s.search_text,?)>0').replace('instr(lower(d.body),?)','strpos(lower(d.body),?)>0')
    q=re.sub(r"sum\((status='[a-z]+')\)",r"sum((\1)::integer)",q)
    m=re.match(r'INSERT(?: OR (IGNORE|REPLACE))? INTO (\w+)\b',q,re.I)
    returning=False
    if m:
        mode,name=m.groups()
        spec=TABLES[name]
        q='INSERT INTO '+name+q[m.end():]
        conflict=','.join(keys(spec)+spec['pk'])
        if mode=='IGNORE':
            q+=' ON CONFLICT DO NOTHING'
        elif mode=='REPLACE':
            updates=[f'{c}=excluded.{c}' for c in spec['columns'] if c not in spec['pk']]
            q+=' ON CONFLICT ('+conflict+') DO UPDATE SET '+','.join(updates+['rowid=excluded.rowid'])
        elif 'ON CONFLICT' in q:
            q=re.sub(r'ON CONFLICT\([^)]+\)','ON CONFLICT('+conflict+')',q)
        if name in AUTO:
            q+=' RETURNING '+AUTO[name]
            returning=True
    return q.replace('%','%%').replace('?','%s'),returning


def args(values):
    return tuple(int(x) if type(x) is bool else x for x in values)


class Transaction:
    """A single transaction also covers human approvals and the workspace lease."""
    def __init__(self, db, tenant, account, named):
        self.db,self.tenant,self.account=db,tenant,account
        self.row_factory=named

    def execute(self,query,params=()):
        command=query.strip().upper()
        if command=='BEGIN IMMEDIATE':
            self.db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,1))',(self.tenant,))
            return Result()
        if command=='BEGIN' or command.startswith(('CREATE TABLE IF NOT EXISTS','CREATE INDEX IF NOT EXISTS','ATTACH DATABASE')):
            return Result()
        if command.startswith('CREATE VIRTUAL TABLE'):
            raise sqlite3.OperationalError('Use portable search')
        if command.startswith(('INSERT','UPDATE','DELETE')):
            cluster_state.fence(self.db)
        q,returning=statement(query)
        return Result(self.db.execute(q,args(params)),self.row_factory,returning)

    def executemany(self,query,rows):
        cluster_state.fence(self.db)
        q,_=statement(query)
        with self.db.cursor() as cur:
            cur.executemany(q,(args(row) for row in rows))

    def executescript(self,script):
        # DDL lives in the versioned initializer, including the case-index trigger.
        if 'CREATE TABLE IF NOT EXISTS connector_state' in script:
            self.execute("INSERT OR IGNORE INTO connector_state VALUES (1,'primary')")
            self.execute('INSERT OR IGNORE INTO connector_flags VALUES (1,0)')

    def commit(self):
        self.db.commit()
        bind(self.db,self.tenant,self.account)

    def rollback(self):
        self.db.rollback()
        bind(self.db,self.tenant,self.account)


class PgStorage(Storage):
    def __init__(self, space, account, managed):
        self.space,self.account,self.managed=space,account,managed
        self.cluster=space.cluster
        self.transient=cluster_state.Temporary(self) if self.cluster else None
        self.directory=space.root/account
        self.lock=threading.RLock()
        with self.connect() as db:
            db.db.execute('INSERT INTO workspace_registry VALUES(%s,%s) ON CONFLICT DO NOTHING',(space.slug,account))

    def connect(self):
        if not self.space.active:
            raise AppError('当前租户的工作区已关闭。',403)
        return self.space.db.connect(self.space.slug,self.account)

    def prior_step(self,key):
        job=cluster_state.CURRENT.get()
        if job:
            saved=job.checkpoint(key)
            if saved:
                return self.get(saved)
        return None

    def remember_step(self,db,key,case_id):
        job=cluster_state.CURRENT.get()
        if job and job.info['kind'] in ('agent','collab','playbook'):
            job.checkpoint(key,case_id,db)

    def setting(self, name, default):
        if name in self.space.settings:
            value=self.space.settings[name]
            return value if isinstance(value,str) else json.dumps(value)
        return super().setting(name,default) if self.space.slug=='default' else default

    def read_document(self):
        with self.connect() as db:
            row=db.execute('SELECT doc FROM workspace_config WHERE id=1').fetchone()
            return json.loads(row[0]) if row else {}

    def write_document(self,data):
        with self.connect() as db:
            db.execute('INSERT OR REPLACE INTO workspace_config VALUES(1,?)',(json.dumps(data),))


if __name__=='__main__':
    install(credentials(True),credentials()['password'])
    print('TraceLens PostgreSQL schema ready')
