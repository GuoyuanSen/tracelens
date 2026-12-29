"""Read-only, tenant-scoped identity evidence for access reviews."""
import json

from .demo import DEMO_SOURCE
from .desk import denied, now
from .identity import BUILTINS, CAPS
from .tdp import AppError
from .triage import fingerprint


# Identity.eligible only needs to know whether an enterprise binding exists.
# Never fetch the subject, display name, profile labels, sessions or audit events.
MEMBERS = """
    SELECT u.name,u.uid,u.enabled,u.profile,u.rev,u.bound,u.policy,u.until_at,
           (u.subject IS NOT NULL AND u.subject<>'') AS subject,
           m.roles,m.unit,m.rev AS revision,p.caps,p.rev AS profile_rev
    FROM iam_users u
    LEFT JOIN members m ON m.name=u.name
    LEFT JOIN iam_profiles p ON p.id=u.profile
"""
INVALID = '成员授权记录无效，请核对身份目录。'


def _workspace(app, scope):
    desk = app.desk
    team, actor = desk.team, desk.actor
    space = getattr(app.storage, 'space', None)
    if (desk.store is not app.storage or actor != getattr(app.storage, 'account', actor)
            or actor != app.vulns.store.actor or space is not getattr(team, 'space', None)):
        denied()
    if space and (not space.active or space.team is not team or space.slug == 'platform'):
        denied()
    if team and (team.identity.team is not team or desk.path != team.identity.path):
        denied()
    return (scope, actor, space.slug if space else '', team.identity.org_id if team else '')


def _codes(raw):
    if raw is None:
        return []
    try:
        values = json.loads(raw)
    except (ValueError, TypeError, RecursionError):
        raise AppError(INVALID, 409) from None
    if not isinstance(values, list) or not all(isinstance(v, str) and v.isprintable() for v in values):
        raise AppError(INVALID, 409)
    return values


def _account(workspace, name, roles, unit, profile, *, uid=None, admin=False, enabled=True,
             custom=(), generation=0, revision=0, profile_rev=0, synthetic=False):
    if (not isinstance(unit, str) or not isinstance(profile, str)
            or any(type(n) is not int or n < 0 for n in (generation, revision, profile_rev))):
        raise AppError(INVALID, 409)
    if 'auditor' in roles:
        profile = 'read'
    caps = BUILTINS[profile][1] if profile in BUILTINS else custom
    key = fingerprint(['access', workspace, name, uid])[:32]
    item = dict(id=key, name=name, roles=sorted(set(roles)), unit=unit, profile=profile,
                capabilities=sorted(set(CAPS if admin else caps)), enabled=enabled, admin=admin,
                rev=1 + generation + revision, synthetic=synthetic)
    # Keep the member key across permission changes. Bind the independent
    # generations even when a revoked grant is restored with identical rights.
    item['basis'] = fingerprint([item, generation, revision, profile_rev])
    return item


def _demo(workspace):
    return [
        _account(workspace, '演练 · 值班主管', ['lead'], '运营中心', 'standard',
                 admin=True, synthetic=True),
        _account(workspace, '演练 · 值守审批员', ['reviewer'], '值守组', 'operator', synthetic=True),
        _account(workspace, '演练 · 配置审批员', ['reviewer'], '平台组', '配置与调查',
                 custom=('investigate', 'configure'), synthetic=True),
        _account(workspace, '演练 · 调查员', ['analyst'], '分析组', '基础调查',
                 custom=('investigate',), synthetic=True),
        _account(workspace, '演练 · 观察员', [], '分析组', 'read', synthetic=True),
    ]


def _local(desk, workspace):
    actor = desk.actor
    with desk.connect() as db:
        row = db.execute('SELECT roles,unit,rev FROM desk.members WHERE name=?', (actor,)).fetchone()
    roles, unit, revision = row or (None, '', 0)
    return [_account(workspace, actor, _codes(roles), unit, 'standard', revision=revision)]


def _current(db, ids, actor, local, at):
    row = db.execute(MEMBERS + ' WHERE u.name=?', (actor,)).fetchone()
    if not row or not ids.eligible(row, local, at):
        denied()
    return row


def _admins(team):
    admins = set(team.review_admins)
    if team.space:
        admins.intersection_update(team.space.admins)
    return admins


def _directory(db, local):
    missing = local.copy()
    for row in db.execute(MEMBERS + ' ORDER BY u.name'):
        missing.discard(row['name'])
        # Automatic OIDC members have no gateway roster entry. Bound
        # accounts still need their original local tenant membership.
        if row['name'] in local or (row['subject'] and not row['bound']):
            yield row

    # Team accepts new roster entries before their first login. Project
    # Identity.member's defaults without calling Identity.ensure on a read.
    if missing:
        roles = {r['name']: r for r in db.execute("""
            SELECT m.name,m.roles,m.unit,m.rev AS revision FROM members m
            LEFT JOIN iam_users u ON m.name=u.name WHERE u.name IS NULL""")}
        for name in sorted(missing):
            row = dict(name=name, uid=None, profile='standard', enabled=1, subject=None, rev=0,
                       roles=None, unit='', revision=0, caps=None, profile_rev=0)
            if name in roles:
                row.update(roles[name])
            yield row


def _team(desk, workspace):
    team, actor = desk.team, desk.actor
    ids = team.identity
    local, at = team.local_accounts(), now()
    with ids.connect() as db:
        me = _current(db, ids, actor, local, at)
        admins = _admins(team)
        # A Desk lead or auditor may see other queues, never this directory.
        rows = _directory(db, local) if actor in admins else [me]
        result = []
        for row in rows:
            name = row['name']
            result.append(_account(
                workspace, name, _codes(row['roles']), row['unit'] or '', row['profile'],
                uid=row['uid'], admin=name in admins, enabled=ids.eligible(row, local, at),
                custom=_codes(row['caps']), generation=row['rev'], revision=row['revision'] or 0,
                profile_rev=row['profile_rev'] or 0))
        # The roster or the caller's authority may change during a long read.
        current = team.local_accounts()
        after = _current(db, ids, actor, current, now())
        if (after['uid'] != me['uid'] or after['rev'] != me['rev']
                or (actor in admins and (admins != _admins(team) or current != local))):
            denied()
    return result


def collect(app, scope):
    """Project the service-validated scope without opening connector configuration."""
    if not isinstance(scope, str) or not scope:
        raise AppError('请核对当前工作区的数据来源。', 409)
    workspace = _workspace(app, scope)
    if scope == DEMO_SOURCE:
        return _demo(workspace)
    result = _team(app.desk, workspace) if app.desk.team else _local(app.desk, workspace)
    if _workspace(app, scope) != workspace:
        denied()
    return result
