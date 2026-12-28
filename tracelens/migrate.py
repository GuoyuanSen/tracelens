"""Offline import from a stopped v1.1.0 Team deployment. Source files stay read-only."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time

from .desk import scope_key
from .identity import USER
from .postgres import Database, TABLES, FIRST, bind, credentials
from .tenants import DEFAULT, MIB, audit

DERIVED={'mem_fts','mem_fts_data','mem_fts_idx','mem_fts_docsize','mem_fts_config','mem_fts_content'}


def digest(rows):
    checksum=hashlib.sha256()
    count=0
    for row in rows:
        count+=1
        checksum.update(json.dumps(tuple(row),default=lambda value:bytes(value).hex(),
                                   ensure_ascii=False,separators=(',',':')).encode()+b'\n')
    return count,checksum.hexdigest()


def sources(root):
    if root.is_symlink() or not (root/'.review.sqlite3').is_file():
        raise ValueError('Expected a stopped Team accounts directory')
    yield '',root/'.review.sqlite3'
    for path in sorted(root.iterdir()):
        if path.is_symlink():
            raise ValueError('Source cannot contain symlinks')
        if path.is_dir():
            if not USER.fullmatch(path.name) or not (path/'cases.sqlite3').is_file():
                raise ValueError('Unrecognized workspace')
            yield path.name,path/'cases.sqlite3'


def verify_waits(db,account):
    for run,scope in db.execute('SELECT run,scope FROM human_waits'):
        saved=db.execute("""SELECT c.doc FROM collaborations c JOIN playbook_runs p USING(id,scope)
            WHERE c.id=%s AND c.scope=%s""",(run,scope)).fetchone()
        if not saved:
            raise ValueError('Missing waiting workflow')
        tasks=json.loads(saved[0]).get('human_tasks')
        if not tasks:
            raise ValueError('Missing human task references')
        for node,jid in tasks.items():
            if not db.execute("""SELECT 1 FROM jobs WHERE id=%s AND owner=%s AND run=%s AND node=%s AND scope=%s""",
                              (jid,account,run,node,scope_key(scope))).fetchone():
                raise ValueError('Inconsistent waiting workflow')


def inspect_source(path,shared):
    for suffix in ('','-wal','-shm','-journal'):
        target=Path(str(path)+suffix)
        if target.is_symlink() or (suffix and target.exists()):
            raise ValueError('Stop writers, checkpoint SQLite and copy regular files only')
    db=sqlite3.connect(path.absolute().as_uri()+'?mode=ro',uri=True)
    try:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA trusted_schema=OFF')
        db.execute('BEGIN')
        if db.execute('PRAGMA integrity_check').fetchall()!=[('ok',)]:
            raise ValueError('SQLite integrity check failed')
        tables={name for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        expected={k for k,v in TABLES.items() if v['shared']==shared and k!='workspace_config'}
        if (tables-DERIVED-{'sqlite_sequence'})-expected:
            raise ValueError('Unknown source tables. Upgrade source to v1.1.0 before transfer')
        if not ({'iam_org','iam_users'} if shared else {'cases'})<=tables:
            raise ValueError('Missing v1.1.0 schema')
        if 'investigation_lease' in tables and db.execute(
                'SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone():
            raise ValueError('An investigation lease is still active')
        return db,tables&expected
    except Exception:
        db.close()
        raise


def transfer(root, users, admins, operators, mode='preflight', database=None, label='默认租户',
             seats=1000,storage=10240,agents=16):
    from contextlib import nullcontext
    if mode not in ('preflight','import','verify') or not admins or not admins<=users or users & operators:
        raise ValueError('Check active users and tenant/platform administrators')
    if not all(USER.fullmatch(name) for name in users):
        raise ValueError('Invalid account name')
    writing=mode=='import'
    summary={}
    with (database.raw() if mode!='preflight' else nullcontext()) as dest:
        if dest:
            dest.execute('SELECT pg_advisory_xact_lock(77621319)')
            if writing:
                dest.execute("SELECT set_config('tl.importing','1',true)")
                if dest.execute('SELECT 1 FROM tenants WHERE slug=%s',(DEFAULT,)).fetchone():
                    raise ValueError('The default tenant exists. Refusing to overwrite it')
                dest.execute("""INSERT INTO tenants(slug,label,member_limit,max_bytes,agents,created)
                        VALUES(%s,%s,%s,%s,%s,%s)""",(DEFAULT,label,seats,storage*MIB,agents,int(time.time())))
                with dest.cursor() as cur:
                    cur.executemany('INSERT INTO directory VALUES(%s,%s,%s)',[(DEFAULT,n,n in admins) for n in users])
            if dict(dest.execute('SELECT name,admin FROM directory WHERE tenant_id=%s',(DEFAULT,)))!={n:n in admins for n in users}:
                raise ValueError('Membership verification failed')
        registry=set()
        for account,path in sources(root):
            if dest:
                bind(dest,DEFAULT,account)
                if account:
                    registry.add(account)
                    if writing:
                        dest.execute('INSERT INTO workspace_registry VALUES(%s,%s)',(DEFAULT,account))
            source,names=inspect_source(path,not account)
            with closing(source):
                if not account:
                    if any(n in operators for n, in source.execute('SELECT name FROM iam_users')):
                        raise ValueError('Use a dedicated new account for platform operations')
                for name,spec in TABLES.items():
                    if spec['shared']!=(not account):
                        continue
                    columns=','.join(spec['columns']+['rowid'])
                    if name=='workspace_config':
                        config=path.with_name('config.json')
                        if config.is_symlink():
                            raise ValueError('Invalid config path')
                        data=json.loads(config.read_text()) if config.exists() else {}
                        if not isinstance(data,dict):
                            raise ValueError('Invalid workspace settings')
                        rows=[(1,json.dumps(data),1)] if data else []
                    elif name in names:
                        if [c[1] for c in source.execute(f'PRAGMA table_info({name})')]!=spec['columns']:
                            raise ValueError('Incompatible columns in '+name)
                        rows=source.execute(f'SELECT {columns} FROM {name} ORDER BY rowid')
                    else:
                        rows=[]
                    if writing and name=='mem_dirty':
                        # Inserting cases fires the change trigger. Restore the original work queue.
                        dest.execute('DELETE FROM mem_dirty')
                    def stream():
                        for row in rows:
                            if not 0<row[-1]<FIRST:
                                raise ValueError('Legacy row identifier is outside the supported range')
                            yield row
                    if writing:
                        def insert():
                            stmt=f'INSERT INTO {name} ({columns}) VALUES ('+','.join(['%s']*(len(spec['columns'])+1))+')'
                            with dest.cursor() as cur:
                                for record in stream():
                                    cur.execute(stmt,record)
                                    yield record
                        expected=digest(insert())
                    else:
                        expected=digest(stream())
                    if dest:
                        actual=digest(dest.execute(f'SELECT {columns} FROM {name} ORDER BY rowid'))
                        if actual!=expected:
                            raise ValueError('Row or content mismatch in '+name)
                    summary[account+'/'+name]=expected
                if dest and account:
                    verify_waits(dest,account)
        if dest:
            if {k for k, in dest.execute('SELECT account_id FROM workspace_registry')}!=registry:
                raise ValueError('Workspace registry mismatch')
            if writing:
                audit(dest,'migration','import',DEFAULT,str(len(registry)))
    return dict(workspaces=sum(k.endswith('/cases') for k in summary),tables=len(summary),
                rows=sum(n for n,_ in summary.values()),digest=digest(sorted(summary.items()))[1])


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode',choices=['preflight','import','verify'])
    parser.add_argument('--source',type=Path,default=Path('/data/accounts'))
    parser.add_argument('--roster',type=Path,default=Path('/roster/active'))
    parser.add_argument('--seats',type=int,default=1000)
    parser.add_argument('--storage',type=int,default=10240,help='MiB')
    parser.add_argument('--agents',type=int,default=16)
    args=parser.parse_args()
    def names(key):
        return {k.strip() for k in os.getenv(key,'').split(',') if k.strip()}
    operators=names('TEAM_PLATFORM_ADMINS')
    users=set(args.roster.read_text().splitlines())-operators
    database=None if args.mode=='preflight' else Database(credentials())
    try:
        report=transfer(args.source,users,names('TEAM_REVIEW_ADMINS'),operators,args.mode,database,
                        os.getenv('TEAM_ORGANIZATION','默认租户'),args.seats,args.storage,args.agents)
        print(json.dumps(report))
    finally:
        if database:
            database.pool.close()


if __name__=='__main__':
    try:
        main()
    except Exception as exc:
        detail=str(exc) if isinstance(exc,ValueError) and type(exc) is ValueError else type(exc).__name__
        raise SystemExit('Migration failed. No changes committed. '+detail) from None
