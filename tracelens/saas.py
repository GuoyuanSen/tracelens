"""PostgreSQL Team plans, subscription periods and aggregate operational usage."""
import calendar
from datetime import date, datetime, timedelta, timezone
import json
import re
from urllib.parse import parse_qs

from .models import number, string
from .tdp import AppError

ZONE=timezone(timedelta(hours=8))
NOW='floor(extract(epoch from clock_timestamp()))::bigint'
MIB=1024*1024
CODE=re.compile('[a-z][a-z0-9-]{1,31}')
LIMITS=('cases','playbooks','models')
METRICS=('cases','live_cases','demo_cases','playbooks','models','tokens','unreported','mcp','watch')


def install(conn):
    """Called under the schema initializer's advisory lock on first install and upgrade."""
    conn.execute('SET LOCAL search_path=tl,pg_catalog')
    if conn.execute("SELECT to_regclass('tl.saas_schema')").fetchone()[0]:
        if conn.execute('SELECT version FROM saas_schema').fetchone()!=(1,):
            raise RuntimeError('Unsupported SaaS schema')
        return
    conn.execute("""
        CREATE TABLE saas_schema(version integer PRIMARY KEY, started bigint NOT NULL);
        INSERT INTO saas_schema VALUES(1,floor(extract(epoch FROM clock_timestamp()))::bigint);
        CREATE TABLE saas_plans(code text PRIMARY KEY,version integer NOT NULL,available boolean NOT NULL,
            revision bigint NOT NULL,updated bigint NOT NULL);
        CREATE TABLE saas_versions(code text REFERENCES saas_plans(code),version integer,
            spec jsonb NOT NULL,created bigint NOT NULL,PRIMARY KEY(code,version));
        CREATE TABLE saas_contracts(tenant_id text PRIMARY KEY REFERENCES tenants(slug),
            code text NOT NULL,version integer NOT NULL,mode text NOT NULL CHECK(mode IN ('trial','active')),
            started bigint NOT NULL,until_at bigint,expired_at bigint,
            FOREIGN KEY(code,version) REFERENCES saas_versions(code,version));
        CREATE INDEX subscription_due ON saas_contracts(until_at) WHERE expired_at IS NULL;
        GRANT SELECT ON saas_schema TO tl_runtime;
        GRANT SELECT,INSERT,UPDATE ON saas_plans,saas_contracts TO tl_runtime;
        GRANT DELETE ON saas_contracts TO tl_runtime;
        GRANT SELECT,INSERT ON saas_versions TO tl_runtime;

        CREATE TABLE saas_usage(
            tenant_id text REFERENCES tenants(slug),day date NOT NULL,metric text NOT NULL,
            amount bigint NOT NULL CHECK(amount>=0), PRIMARY KEY(tenant_id,day,metric));
        ALTER TABLE saas_usage ENABLE ROW LEVEL SECURITY;
        ALTER TABLE saas_usage FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_usage ON saas_usage USING
            (tenant_id=nullif(current_setting('tl.tenant',true),''))
            WITH CHECK (tenant_id=nullif(current_setting('tl.tenant',true),''));
        CREATE POLICY operations_read ON saas_usage FOR SELECT
            USING (current_setting('tl.tenant',true)='platform');
        GRANT SELECT,INSERT,UPDATE ON saas_usage TO tl_runtime;

        CREATE FUNCTION consume_unit(space text,category text,units bigint) RETURNS void
        LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
        DECLARE instant timestamptz; today date; cap bigint; total bigint;
        BEGIN
            IF space='platform' OR current_setting('tl.importing',true)='1' THEN RETURN; END IF;
            IF units<0 OR category NOT IN ('cases','live_cases','demo_cases','playbooks','models','tokens','unreported','mcp','watch')
              THEN RAISE EXCEPTION 'bad meter'; END IF;
            -- Serialize quota changes and all concurrent reservations for this tenant.
            -- Other inserts hold KEY SHARE for the tenant foreign key. Do not upgrade to FOR UPDATE.
            PERFORM 1 FROM tenants WHERE slug=space AND enabled FOR NO KEY UPDATE;
            IF NOT FOUND THEN RAISE EXCEPTION 'inactive tenant' USING ERRCODE='TL004'; END IF;
            instant:=clock_timestamp();
            today:=(instant AT TIME ZONE 'Asia/Shanghai')::date;
            SELECT (v.spec->'limits'->>category)::bigint INTO cap
              FROM saas_contracts c JOIN saas_versions v USING(code,version)
              WHERE c.tenant_id=space AND (c.until_at IS NULL OR c.until_at>extract(epoch FROM instant));
            IF NOT FOUND AND EXISTS(SELECT 1 FROM saas_contracts WHERE tenant_id=space) THEN
                RAISE EXCEPTION 'expired' USING ERRCODE='TL004';
            END IF;
            IF cap IS NOT NULL THEN
                SELECT coalesce(sum(amount),0) INTO total FROM saas_usage
                  WHERE tenant_id=space AND metric=category AND day>=date_trunc('month',today)::date
                    AND day<=today;
                IF total+units>cap THEN
                    RAISE EXCEPTION 'monthly limit' USING ERRCODE='TL005',DETAIL=category;
                END IF;
            END IF;
            INSERT INTO saas_usage VALUES(space,today,category,units)
            ON CONFLICT(tenant_id,day,metric) DO UPDATE SET amount=saas_usage.amount+excluded.amount;
        END $$;
        REVOKE EXECUTE ON FUNCTION consume_unit(text,text,bigint) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION consume_unit(text,text,bigint) TO tl_runtime;

        CREATE FUNCTION meter_event() RETURNS trigger LANGUAGE plpgsql SET search_path=tl,pg_catalog AS $$
        BEGIN
          IF TG_TABLE_NAME='cases' THEN
            PERFORM consume_unit(NEW.tenant_id,'cases',1);
            IF NEW.document IS JSON OBJECT THEN
              IF starts_with(NEW.document::json->>'source','demo://') THEN
                PERFORM consume_unit(NEW.tenant_id,'demo_cases',1);
              ELSIF starts_with(NEW.document::json->>'source','https://') THEN
                PERFORM consume_unit(NEW.tenant_id,'live_cases',1);
              END IF;
            END IF;
          ELSIF TG_TABLE_NAME='playbook_runs' THEN
            PERFORM consume_unit(NEW.tenant_id,'playbooks',1);
          ELSIF TG_TABLE_NAME='watch_runs' THEN
            PERFORM consume_unit(NEW.tenant_id,'watch',1);
          ELSIF TG_TABLE_NAME='model_calls' THEN
            IF TG_OP='INSERT' THEN
              PERFORM consume_unit(NEW.tenant_id,'models',1);
            ELSIF OLD.status='pending' AND NEW.status<>'pending' THEN
              IF NEW.total IS NULL THEN
                PERFORM consume_unit(NEW.tenant_id,'unreported',1);
              ELSE
                PERFORM consume_unit(NEW.tenant_id,'tokens',NEW.total);
              END IF;
            END IF;
          ELSIF TG_TABLE_NAME='mcp_audit' THEN
            IF OLD.status='pending' AND NEW.status='ok' AND NEW.transport<>'preview' THEN
              PERFORM consume_unit(NEW.tenant_id,'mcp',1);
            END IF;
          END IF;
          RETURN NULL;
        END $$;
        CREATE TRIGGER saas_meter AFTER INSERT ON cases FOR EACH ROW EXECUTE FUNCTION meter_event();
        CREATE TRIGGER saas_meter AFTER INSERT ON playbook_runs FOR EACH ROW EXECUTE FUNCTION meter_event();
        CREATE TRIGGER saas_meter AFTER INSERT ON watch_runs FOR EACH ROW EXECUTE FUNCTION meter_event();
        CREATE TRIGGER saas_meter AFTER INSERT OR UPDATE OF status ON model_calls FOR EACH ROW EXECUTE FUNCTION meter_event();
        CREATE TRIGGER saas_meter AFTER UPDATE OF status ON mcp_audit FOR EACH ROW EXECUTE FUNCTION meter_event();
    """)


def as_date(stamp):
    return datetime.fromtimestamp(stamp,ZONE).date()


def period(now,raw):
    fields=parse_qs(raw,keep_blank_values=True,max_num_fields=4)
    values=fields.get('month',[as_date(now).strftime('%Y-%m')])
    if set(fields)-{'month'} or len(values)!=1 or not re.fullmatch('[0-9]{4}-[0-9]{2}',values[0]):
        raise AppError('请选择有效统计月份。')
    try:
        first=date.fromisoformat(values[0]+'-01')
    except ValueError:
        raise AppError('月份无效。') from None
    if first.year<1970 or first>as_date(now):
        raise AppError('请选择历史月份或本月。')
    return first,first+timedelta(days=calendar.monthrange(first.year,first.month)[1])


def end_at(text,now,trial):
    if text in ('',None) and not trial:
        return None
    try:
        if not isinstance(text,str) or not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}',text):
            raise ValueError()
        day=date.fromisoformat(text)
        if day<as_date(now) or day.year>2199:
            raise ValueError()
        return int(datetime.combine(day+timedelta(days=1),datetime.min.time(),ZONE).timestamp())
    except ValueError:
        raise AppError('到期日须为今天或以后，试用必须设置到期日。') from None


def code(value):
    if not isinstance(value,str) or not CODE.fullmatch(value):
        raise AppError('套餐编号需为 2–32 位小写字母、数字或连字符，以字母开头。')
    return value


def spec(body):
    limits=body.get('limits')
    if not isinstance(limits,dict) or set(limits)!=set(LIMITS):
        raise AppError('请明确填写三个按月用量上限。')
    return dict(label=string(body.get('label'),40),price=number(body.get('price'),0,10**10),
        seats=number(body.get('seats'),1,100000),storage=number(body.get('storage'),1,10485760),
        agents=number(body.get('agents'),1,1024),
        limits={k:None if v is None else number(v,0,10**9) for k,v in limits.items()})


def audit(conn,actor,action,target,detail):
    conn.execute(f'INSERT INTO tenant_events(at,actor,action,target,detail) VALUES({NOW},%s,%s,%s,%s)',
                 (actor,action,target,detail))


def change_plan(conn,actor,action,body):
    key=code(body.get('code'))
    row=conn.execute('SELECT version,available,revision FROM saas_plans WHERE code=%s FOR UPDATE',(key,)).fetchone()
    if action=='create':
        if row:
            raise AppError('套餐编号已使用。',409)
        version=1
        conn.execute(f'INSERT INTO saas_plans VALUES(%s,1,true,1,{NOW})',(key,))
    else:
        if not row or type(body.get('revision')) is not int or row[2]!=body.get('revision'):
            raise AppError('套餐已更新，请刷新。',409)
        if action=='availability':
            enabled=body.get('available')
            if type(enabled) is not bool or row[1]==enabled:
                raise AppError('无效的上架状态。')
            conn.execute(f'UPDATE saas_plans SET available=%s,revision=revision+1,updated={NOW} WHERE code=%s',(enabled,key))
            audit(conn,actor,'list_plan' if enabled else 'unlist_plan',key,'v'+str(row[0]))
            return {'ok':True}
        if action!='publish':
            raise AppError('未知套餐操作。',404)
        version=row[0]+1
        conn.execute(f'UPDATE saas_plans SET version=%s,revision=revision+1,updated={NOW} WHERE code=%s',(version,key))
    data=spec(body)
    conn.execute(f'INSERT INTO saas_versions VALUES(%s,%s,%s,{NOW})',(key,version,json.dumps(data)))
    audit(conn,actor,'plan',key,data['label']+' · v'+str(version))
    return dict(code=key,version=version)


def verify_capacity(conn,slug,plan,now):
    members=conn.execute('SELECT count(*) FROM iam_users WHERE enabled=1').fetchone()[0]
    leases=conn.execute(f'SELECT count(*) FROM worker_slots WHERE until_at>{NOW}').fetchone()[0]
    used=conn.execute('SELECT used_bytes FROM tenants WHERE slug=%s',(slug,)).fetchone()[0]
    if members>plan['seats'] or leases>plan['agents'] or used>plan['storage']*MIB:
        raise AppError('不能低于已启用成员数、当前并发或存储用量。',409)
    first,last=period(now,'')
    for metric,amount in conn.execute("""SELECT metric,sum(amount) FROM saas_usage
            WHERE tenant_id=%s AND day>=%s AND day<%s GROUP BY metric""",(slug,first,last)):
        limit=plan['limits'].get(metric)
        if limit is not None and amount>limit:
            raise AppError('该套餐的月额度低于本月已用量，请提高额度或下月再变更。',409)


def assign(conn,actor,slug,body,creating=False):
    from .postgres import bind
    tenant=conn.execute('SELECT enabled,revision FROM tenants WHERE slug=%s FOR UPDATE',(slug,)).fetchone()
    if not tenant or slug=='platform' or (not creating and (type(body.get('revision')) is not int or tenant[1]!=body.get('revision'))):
        raise AppError('租户状态已变化，请刷新。',409)
    now=conn.execute(f'SELECT {NOW}').fetchone()[0]
    old=conn.execute('SELECT code,version,mode,until_at,expired_at FROM saas_contracts WHERE tenant_id=%s',(slug,)).fetchone()
    if old and not old[4] and old[3] and old[3]<=now:
        raise AppError('订阅已到期，请刷新后办理续期。',409)
    if body.get('manual') is True:
        if creating or not old:
            raise AppError('当前没有订阅。',409)
        conn.execute('DELETE FROM saas_contracts WHERE tenant_id=%s',(slug,))
        conn.execute('UPDATE tenants SET revision=revision+1 WHERE slug=%s',(slug,))
        audit(conn,actor,'manual',slug,old[0]+' · 转为手动配额，保留当前启停状态')
        return {'ok':True}
    key=code(body.get('code'))
    mode=body.get('mode')
    if mode not in ('trial','active'):
        raise AppError('请选择试用或正式订阅。')
    until=end_at(body.get('through'),now,mode=='trial')
    row=conn.execute("""SELECT p.version,v.spec FROM saas_plans p JOIN saas_versions v USING(code,version)
           WHERE p.code=%s AND p.available FOR SHARE OF p""",(key,)).fetchone()
    if not row or type(body.get('version')) is not int or row[0]!=body.get('version'):
        raise AppError('所选套餐已下架或版本已变更，请刷新。',409)
    version,plan=row
    # Validate a suspended tenant's usage under RLS. No other transaction can see the temporary change.
    if not tenant[0]:
        conn.execute('UPDATE tenants SET enabled=true WHERE slug=%s',(slug,))
    conn.execute("""INSERT INTO saas_contracts VALUES(%s,%s,%s,%s,%s,%s,NULL)
        ON CONFLICT(tenant_id) DO UPDATE SET code=excluded.code,version=excluded.version,mode=excluded.mode,
        started=excluded.started,until_at=excluded.until_at,expired_at=NULL""",(slug,key,version,mode,now,until))
    bind(conn,slug)
    verify_capacity(conn,slug,plan,now)
    enabled=tenant[0] or bool(old and old[4] and body.get('resume') is True)
    conn.execute("""UPDATE tenants SET member_limit=%s,max_bytes=%s,agents=%s,enabled=%s,revision=revision+%s
                 WHERE slug=%s""",(plan['seats'],plan['storage']*MIB,plan['agents'],enabled,0 if creating else 1,slug))
    action='subscribe' if not old else ('renew' if old[:2]==(key,version) else 'change_plan')
    detail=f"{key} v{version} · "+('试用' if mode=='trial' else '正式')+' · '+(body.get('through') or '长期')
    audit(conn,actor,action,slug,detail+(' · 已恢复' if not tenant[0] and enabled else ''))
    return {'ok':True,'enabled':enabled}


def due(fleet):
    """Claim each deadline once, including when several Web and Worker processes race."""
    closed=[]
    with fleet.db.raw() as conn:
        entries=conn.execute(f"""SELECT t.slug,t.enabled,c.code FROM saas_contracts c
            JOIN tenants t ON t.slug=c.tenant_id WHERE c.until_at<={NOW} AND c.expired_at IS NULL
            ORDER BY t.slug FOR UPDATE OF t SKIP LOCKED""").fetchall()
        for slug,enabled,plan in entries:
            if not conn.execute(f"""UPDATE saas_contracts SET expired_at={NOW} WHERE tenant_id=%s
                    AND until_at<={NOW} AND expired_at IS NULL""",(slug,)).rowcount:
                continue
            if enabled:
                conn.execute("SELECT set_config('tl.tenant',%s,true),set_config('tl.account','',true)",(slug,))
                conn.execute('UPDATE iam_users SET rev=rev+1,until_at=0')
                if fleet.cluster:
                    fleet.cluster.revoke(conn,slug)
            conn.execute('UPDATE tenants SET enabled=false,revision=revision+1 WHERE slug=%s',(slug,))
            audit(conn,'system','expire',slug,plan+' · 订阅到期')
            closed.append(slug)
    with fleet.lock:
        for slug in closed:
            with fleet.db.raw() as db:
                if db.execute('SELECT 1 FROM tenants WHERE slug=%s AND enabled',(slug,)).fetchone():
                    continue
            space=fleet.spaces.pop(slug,None)
            if space:
                space.close()
    return len(closed)


def get_plans(conn):
    return [dict(code=c,version=v,available=a,revision=r,updated=at,**values)
        for c,v,a,r,at,values in conn.execute("""SELECT p.code,p.version,p.available,p.revision,p.updated,v.spec
            FROM saas_plans p JOIN saas_versions v USING(code,version) ORDER BY p.available DESC,p.updated DESC,p.code""")]


def contract_rows(conn,slug=None):
    sql="""SELECT t.slug,t.label,t.enabled,t.revision,t.member_limit,t.max_bytes,t.agents,t.used_bytes,
               c.code,c.version,c.mode,c.started,c.until_at,c.expired_at,v.spec
        FROM tenants t LEFT JOIN saas_contracts c ON c.tenant_id=t.slug
        LEFT JOIN saas_versions v ON (v.code,v.version)=(c.code,c.version) WHERE t.slug<>'platform'"""
    result={}
    for key,label,enabled,rev,seats,storage,agents,used,plan,version,mode,start,end,expired,specification in conn.execute(
            sql+(' AND t.slug=%s' if slug else '')+' ORDER BY t.created,t.slug',(slug,) if slug else ()):
        spec_data=specification or {}
        result[key]=dict(slug=key,label=label,enabled=enabled,revision=rev,seats=seats,storage=storage//MIB,
            agents=agents,used=used,code=plan,version=version,plan=spec_data.get('label','手动配额'),
            price=spec_data.get('price'),limits=spec_data.get('limits',dict.fromkeys(LIMITS)),
            mode=mode or 'manual',started=start,until=end,expired=expired,
            status='expired' if expired else 'paused' if not enabled else mode or 'manual',
            through=as_date(end-1).isoformat() if end else '')
    return result


def report(conn,query='',slug=None):
    """All historical numbers are usage, never inferred invoices or retrospective charges."""
    conn.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
    conn.execute("SELECT set_config('tl.tenant',%s,true)",(slug or 'platform',))
    started,now=conn.execute(f'SELECT started,{NOW} FROM saas_schema').fetchone()
    first,last=period(now,query)
    tenants=contract_rows(conn,slug)
    if slug and (slug not in tenants or not tenants[slug]['enabled']):
        raise AppError('租户不可用。',403)
    for tenant in tenants.values():
        tenant.update(usage=dict.fromkeys(METRICS,0),days={})
    for key,day,metric,amount in conn.execute("""SELECT tenant_id,day,metric,amount FROM saas_usage
        WHERE day>=%s AND day<%s"""+(' AND tenant_id=%s' if slug else ''),(first,last,slug) if slug else (first,last)):
        if key in tenants:
            tenant=tenants[key]
            tenant['usage'][metric]+=amount
            tenant['days'].setdefault(day.isoformat(),{})[metric]=amount
    current=as_date(now).strftime('%Y-%m')
    result=dict(month=first.strftime('%Y-%m'),current=current,today=as_date(now).isoformat(),
        started=started,now=now,days=(last-first).days)
    if slug:
        return dict(result,tenant=tenants[slug])
    history=conn.execute("""SELECT at,actor,action,target,detail FROM tenant_events
           WHERE action IN ('plan','list_plan','unlist_plan','subscribe','change_plan','renew','manual',
                            'suspend','enable','expire','export_usage')
           ORDER BY seq DESC LIMIT 100""").fetchall()
    return dict(result,plans=get_plans(conn),tenants=list(tenants.values()),events=history)


def manage(fleet,actor,action,body):
    if actor not in fleet.operators:
        raise AppError('需要平台管理员权限。',403)
    if action in ('create','availability','publish'):
        with fleet.db.raw() as conn:
            return change_plan(conn,actor,action,body)
    if action=='subscribe':
        slug=body.get('slug')
        if not isinstance(slug,str) or not CODE.fullmatch(slug):
            raise AppError('无效的租户。')
        with fleet.lock:
            with fleet.db.raw() as conn:
                result=assign(conn,actor,slug,body)
            if result.get('enabled') and slug not in fleet.spaces:
                fleet.load(slug)
        return result
    if action=='export':
        month=body.get('month')
        if not isinstance(month,str) or not re.fullmatch('[0-9]{4}-[0-9]{2}',month):
            raise AppError('无效的月份。')
        with fleet.db.raw() as conn:
            data=report(conn,'month='+month)
        with fleet.db.raw() as conn:
            audit(conn,actor,'export_usage','platform',month)
        return {'month':month,'rows':[[t['slug'],t['label'],*[t['usage'][k] for k in METRICS]] for t in data['tenants']]}
    raise AppError('未知运营操作。',404)
