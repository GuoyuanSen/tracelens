"""Build the two offline source distributions from an explicit, secret-free file list."""
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import re
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
VERSION = re.search(r"__version__ = '([^']+)'", (ROOT / 'tracelens/__init__.py').read_text()).group(1)
COMMON = [
    'docs/brand/banner-v5.svg','docs/acceptance-500.png','docs/pilot-500.png',
    'docs/shift-500.png','docs/assistant-500.png',
    'scripts/delivery.py', 'scripts/delivery_drill.py', 'docs/delivery.md',
    'scripts/prepare_feed.py',
    'docs/shift.md',
    'docs/brand-4.md','docs/brand/banner-v4.svg',
    'docs/journey-400.png','docs/workbench-400.png','docs/assistant-400.png',
    'docs/signing-guide.md',
    'tracelens/identity.py','tracelens/oidc.py','tracelens/cluster_state.py',
    'tracelens/brief.py','docs/brief.md',
    'tracelens/context_ai.py','tracelens/static/context_ai.js','tracelens/static/context_ai.css','docs/context_ai.md',
    'docs/context-311.png',
    'docs/detail-context.md',
    'docs/workbench-310.png','docs/inbox-310.png','docs/search-310.png','docs/handoff-310.png',
    'tracelens/inbox.py','tracelens/lookup.py','tracelens/supplements.py','tracelens/static/inbox.js',
    'tracelens/static/supplements.js','tracelens/static/inbox.css','tracelens/static/workbench.css',
    'tracelens/static/navigator.css','tracelens/static/desktop.css','docs/inbox.md','docs/inbox-usage.md',
    'docs/workbench.md','docs/global-search.md','docs/navigation.md','docs/handoffs.md','docs/roadmap.md',
    'docs/hub-v3.png','docs/home-v3.png',
    'tracelens/portfolio.py','tracelens/static/portfolio.js','tracelens/static/portfolio.css','docs/portfolio.md',
    'tracelens/outcomes.py','tracelens/static/outcomes.js','tracelens/static/outcomes.css','docs/outcomes.md',
    'tracelens/relations.py','tracelens/static/relations.js','tracelens/static/relations.css','docs/relations.md',
    'tracelens/journey.py','tracelens/static/journey.js','tracelens/static/journey.css','docs/journey.md',
    'tracelens/policies.py','tracelens/static/policies.js','tracelens/static/policies.css','docs/policies.md',
    'tracelens/feeds.py','tracelens/static/feeds.js','tracelens/static/feeds.css','docs/feeds.md',
    'tracelens/pilots.py','tracelens/static/pilots.js','tracelens/static/pilots.css','docs/pilots.md',
    'tracelens/hub.py','tracelens/static/hub.js','tracelens/static/hub.css',
    'docs/hub.md','docs/edition-guide.md','docs/upgrade-v3.md',
    'docs/brand-3.md','docs/v3-acceptance.md','docs/brand/banner-v3.svg',
    'tracelens/readiness.py','tracelens/static/readiness.js','tracelens/static/readiness.css',
    'docs/readiness.md','docs/governance-scale.md','docs/watch-resilience.md',
    'docs/desktop-acceptance.md',
    'docs/reliability.md','scripts/reliability.py',
    'tracelens/orchestration.py','tracelens/orchestration_source.py','tracelens/orchestration_steps.py',
    'tracelens/static/orchestration.js','tracelens/static/orchestration.css','docs/orchestration.md',
    'docs/orchestration-steps.md','docs/orchestration-source.md',
    'tracelens/correlations.py','tracelens/correlation_inputs.py','tracelens/correlation_engine.py',
    'tracelens/static/correlations.js','tracelens/static/correlations.css','docs/correlations.md',
    'docs/correlation-engine.md','docs/correlation-inputs.md',
    'tracelens/curation.py','tracelens/static/curation.js','tracelens/static/curation.css','docs/curation.md',
    'tracelens/runbooks.py','tracelens/knowledge_cards.py','tracelens/knowledge_search.py',
    'tracelens/static/runbooks.js','tracelens/static/runbooks.css','docs/runbooks.md',
    'docs/knowledge-search.md','docs/knowledge-cards.md',
    'tracelens/cloud.py','tracelens/cloud_import.py','tracelens/cloud_posture.py',
    'tracelens/static/cloud.js','tracelens/static/cloud.css','docs/cloud.md',
    'docs/cloud-posture.md','docs/cloud-import.md',
    'tracelens/assurance.py','tracelens/static/assurance.js','tracelens/static/assurance.css','docs/assurance.md',
    'tracelens/grading.py','tracelens/static/grading.js','tracelens/static/grading.css','docs/grading.md',
    'tracelens/static/quality.js','tracelens/static/quality.css','docs/quality.md',
    'tracelens/access.py','tracelens/access_inventory.py','tracelens/access_risk.py',
    'tracelens/static/access.js','tracelens/static/access.css','docs/access.md',
    'docs/access-risk.md','docs/access-inputs.md',
    'docs/asset-governance.png',
    'tracelens/ownership.py','tracelens/static/ownership.js','tracelens/static/ownership.css','docs/ownership.md',
    'tracelens/assets.py','tracelens/asset_inventory.py','tracelens/asset_rating.py',
    'tracelens/static/assets.js','tracelens/static/assets.css','docs/assets.md',
    'docs/asset-rating.md','docs/asset-inputs.md',
    'docs/changes.png','docs/change-detail.png',
    'tracelens/changes.py','tracelens/change_gate.py','tracelens/change_tracking.py',
    'tracelens/change_metrics.py','tracelens/static/changes.js','tracelens/static/changes.css',
    'docs/changes.md','docs/change-metrics.md',
    'tracelens/handover.py','tracelens/static/handover.js','tracelens/static/handover.css','docs/handover.md',
    'tracelens/tickets.py','tracelens/static/tickets.js','tracelens/static/tickets.css','docs/tickets.md',
    'docs/integrations.png','docs/integration-history.png',
    'docs/release-notes.md','tracelens/integrations.py','tracelens/integration_registry.py',
    'tracelens/integration_tickets.py','tracelens/integration_builds.py','tracelens/static/integrations.js',
    'tracelens/static/integrations.css','docs/integrations.md','docs/integration-config.md',
    'docs/integration-tickets.md','docs/integration-builds.md','docs/integration-sync.md',
    'tracelens/rollouts.py','tracelens/fix_planner.py','tracelens/rollout.py',
    'tracelens/rollout_approval.py','tracelens/fix_outcomes.py',
    'tracelens/static/rollouts.js','tracelens/static/rollouts.css','docs/rollouts.md',
    'tracelens/governance.py','tracelens/recurrence.py','tracelens/exceptions.py',
    'tracelens/exception_review.py','tracelens/exception_approval.py',
    'tracelens/static/governance.js','tracelens/static/governance.css','docs/governance.md',
    'tracelens/repairs.py','tracelens/repair_desk.py','tracelens/repair_verify.py','tracelens/repair_sla.py',
    'tracelens/static/repairs.js','tracelens/static/repairs.css','docs/repairs.md',
    'docs/fix-center-220.png','docs/fix-plan-220.png','docs/fix-approval-220.png',
    'docs/fix-reconcile-220.png','docs/rollouts-220.png',
    'docs/recurrences-212.png','docs/recurrence-detail-212.png','docs/exceptions-212.png','docs/exception-review-212.png',
    'docs/repairs-211.png','docs/repair-proof-211.png','docs/repair-evidence-211.png',
    'tracelens/vulns.py','tracelens/vuln_store.py','tracelens/vuln_risk.py','tracelens/vuln_advisor.py',
    'tracelens/vuln_links.py','tracelens/static/vulns.js','tracelens/static/vulns.css',
    'docs/vulns-210.png','docs/vuln-review-210.png','docs/vuln-plan-210.png',
    'docs/vulnerabilities.md','docs/vuln-report.csv','docs/vuln-assets.csv','docs/vuln-bom.json',
    'docs/brand/banner-v2.svg','docs/asset-v2.png','docs/policy-v2.png','docs/value-v2.png',
    'tracelens/autonomy.py','tracelens/static/autonomy.js','docs/autonomy.md',
    'tracelens/mssp.py','tracelens/static/mssp.js','docs/mssp.md',
    'tracelens/copilot.py','tracelens/static/copilot.js','docs/copilot.md',
    'tracelens/value.py','tracelens/static/value.js','docs/value.md',
    'tracelens/chain.py','tracelens/static/chain.js','docs/chain.md',
    'tracelens/remedy.py','tracelens/static/remedy.js','docs/remedy.md','tracelens/static/security.css',
    'tracelens/incidents.py','tracelens/triage.py','tracelens/static/incidents.js','tracelens/static/incidents.css',
    'docs/incidents.md','docs/desktop-201.png','docs/graph-201.png',
    'docs/saas.md','docs/saas-v1.3.png','docs/plans-v1.3.png',
    'docs/kubernetes.md','docs/monitoring-v1.2.png',
    'docs/cluster.md','docs/cluster-v1.1.2.png',
    'docs/tenants.md','docs/tenants-v1.1.1.png','docs/login-v1.1.png','docs/identity-v1.1.png','docs/identity.md','tracelens/static/identity.js','tracelens/static/identity.css',
    'tracelens/workspace.py','tracelens/static/shell.js','tracelens/static/workspace.js',
    'tracelens/static/library.js','tracelens/static/product.css','docs/saved-views.md',
    'CHANGELOG.md','docs/README.md','docs/product.md','docs/backup.md','docs/local.md','docs/development.md','scripts/workspace_backup.py',
    'docs/brand/banner.png','docs/brand/social-preview.png','docs/welcome-201.png','tracelens/static/mark.png','docs/workbench-v1.png','docs/investigation-v1.png',
    'tracelens/market.py','tracelens/operations.py','tracelens/opsclock.py',
    'tracelens/static/market.js','tracelens/static/operations.js','tracelens/static/operations.css',
    'docs/operations.md','docs/market-v0.9.2.png','docs/operations-v0.9.2.png',
    'tracelens/desk.py','tracelens/handoffs.py','tracelens/static/desk.js','tracelens/static/desk.css',
    'docs/desk.md','docs/desk-v0.9.1.png',
    'tracelens/playbooks.py','tracelens/workflow.py','tracelens/workflow_steps.py',
    'tracelens/static/playbooks.js','tracelens/static/playbooks.css','tracelens/static/canvas.js',
    'docs/playbooks.md','docs/playbooks-v0.9.png',
    'tracelens/evaluation.py','tracelens/replay.py','tracelens/quality.py','tracelens/comparison.py',
    'tracelens/benchmarks.py','tracelens/static/evaluation.js','tracelens/static/evaluation.css',
    'docs/evaluation.md','docs/evaluation-v0.8.2.png','docs/v1-release-plan.md',
    'tracelens/profiles.py', 'tracelens/models.py', 'tracelens/static/management.js', 'tracelens/static/management.css',
    'docs/management.md', 'docs/management-v0.8.1.png',
    'tracelens/collaboration.py', 'tracelens/analysts.py', 'tracelens/adviser.py',
    'tracelens/static/collab.js', 'tracelens/static/collab.css', 'docs/collaboration.md', 'docs/collaboration-v0.8.png',
    'tracelens/exchange.py', 'tracelens/graph.py', 'tracelens/stixio.py', 'tracelens/taxii.py',
    'tracelens/static/graph.js', 'tracelens/static/exchange.js', 'tracelens/static/exchange.css',
    'tracelens/static/cytoscape.min.js', 'docs/cytoscape-LICENSE.txt', 'docs/exchange.md', 'docs/graph-v0.7.2.png',
    'tracelens/telemetry.py', 'tracelens/providers.py', 'tracelens/static/fusion.js', 'tracelens/static/fusion.css',
    'docs/fusion.md', 'docs/fusion-v0.7.1.png', 'docs/dns.csv', 'docs/endpoint.csv',
    'README.md', 'docs/intelligence.md','docs/intelligence-v0.7.png','docs/indicators.csv', 'docs/memory.md', 'docs/memory-v0.6.png', 'docs/mcp.md', 'docs/mcp-v0.5.png', 'docs/watch.md', 'docs/watch-v0.4.png', 'docs/agent-v0.3.png', 'docs/architecture.md', 'docs/demo-case.md', 'docs/deployment.md',
    'tracelens/__init__.py', 'tracelens/agent.py', 'tracelens/connectors.py', 'tracelens/indicators.py', 'tracelens/intelligence.py',
    'tracelens/static/intel.js', 'tracelens/static/intel.css', 'tracelens/memory.py', 'tracelens/memory_index.py',
    'tracelens/static/memory.css','tracelens/static/memory.js', 'tracelens/mcp_gateway.py', 'tracelens/mcp_protocol.py',
    'tracelens/mcp_tools.py', 'tracelens/static/mcp.css', 'tracelens/static/mcp.js', 'tracelens/watch.py', 'tracelens/notify.py',
    'tracelens/static/watch.js', 'tracelens/static/watch.css', 'tracelens/ai.py', 'tracelens/demo.py',
    'tracelens/evidence.py', 'tracelens/investigation.py', 'tracelens/server.py',
    'tracelens/storage.py', 'tracelens/tdp.py', 'tracelens/static/agent.js',
    'tracelens/static/app.js', 'tracelens/static/ui.js', 'tracelens/static/index.html',
    'tracelens/static/scene.svg','tracelens/static/favicon.svg', 'tracelens/static/style.css',
]
OPERATIONS = [
    'compose.monitoring.yaml',
    'deploy/kubernetes-secrets.sh',
    'monitoring/alerts-test.yaml',
    'monitoring/compose.yaml',
    'monitoring/prometheus.example.yaml',
    'scripts/check_helm.py',
    'tracelens/observability.py',
    'deploy/helm/tracelens/Chart.yaml',
    'deploy/helm/tracelens/files/Caddyfile',
    'deploy/helm/tracelens/files/alerts.yaml',
    'deploy/helm/tracelens/files/dashboard.json',
    'deploy/helm/tracelens/templates/_helpers.tpl',
    'deploy/helm/tracelens/templates/availability.yaml',
    'deploy/helm/tracelens/templates/gateway.yaml',
    'deploy/helm/tracelens/templates/initialize.yaml',
    'deploy/helm/tracelens/templates/monitoring.yaml',
    'deploy/helm/tracelens/templates/tests/smoke.yaml',
    'deploy/helm/tracelens/templates/workloads.yaml',
    'deploy/helm/tracelens/values.schema.json',
    'deploy/helm/tracelens/values.yaml',
]
EDITIONS = {
    'Local': ['run.py', 'start.command', 'start.bat', '.env.example', 'pyproject.toml'],
    'Team': OPERATIONS + ['tracelens/saas.py','tracelens/static/saas.js','compose.cluster.yaml','deploy/Caddyfile.cluster','tracelens/cluster.py',
             'tracelens/cluster_health.py','tracelens/static/cluster.js','compose.postgres.yaml','deploy/setup-postgres.sh','tracelens/pgschema.json',
             'tracelens/tenants.py','tracelens/migrate.py','tracelens/postgres.py',
             'tracelens/static/tenants.html','tracelens/static/tenants.css','tracelens/static/tenants.js',
             'tracelens/team.py','tracelens/static/login.html','tracelens/static/login.js', 'Dockerfile', '.dockerignore', 'compose.yaml', 'deploy/Caddyfile', 'deploy/gateway.sh',
             'deploy/add-user.sh', 'deploy/team.env.example'],
}


def entry(name, executable=False):
    # A retry builds the same source archives even if the checkout time changes.
    item = ZipInfo(name, date_time=(2000, 1, 1, 0, 0, 0))
    item.create_system = 3
    item.compress_type = ZIP_DEFLATED
    item.external_attr = (0o100755 if executable else 0o100644) << 16
    return item


def package(edition, paths):
    name = f'TraceLens-{edition}-v{VERSION}'
    output = ROOT / 'dist' / (name + '.zip')
    output.parent.mkdir(exist_ok=True)
    with ZipFile(output, 'w', compression=ZIP_DEFLATED) as archive:
        for path in COMMON + paths:
            source = ROOT / path
            if source.is_symlink() or not source.is_file():
                raise ValueError('Missing or unexpected distribution file: ' + path)
            archive.writestr(entry(name + '/' + path, bool(source.stat().st_mode & 0o111)), source.read_bytes())
        if edition == 'Team':
            archive.writestr(entry(name + '/START-HERE.md'),
                             '# TraceLens Team\n\n请按[私有部署指南](docs/deployment.md)创建账号并启动 Docker Compose。使用 PostgreSQL 时请先阅读[租户管理和迁移](docs/tenants.md)。双 Web 和双 Worker 见[集群管理](docs/cluster.md)。Helm 安装、升级和 Prometheus 配置见[云原生运维](docs/kubernetes.md)。套餐和租户订阅见[运营指南](docs/saas.md)。\n')
    if __package__:
        from .delivery import MANIFEST, archive_manifest
    else:
        sys.path.insert(0, str(ROOT / 'scripts'))
        from delivery import MANIFEST, archive_manifest
    with ZipFile(output, 'a') as archive:
        archive.writestr(entry(name + '/' + MANIFEST), archive_manifest(archive, name, edition, VERSION))
    with ZipFile(output) as archive:
        if archive.testzip() is not None:
            raise ValueError('Invalid distribution archive')
        # Boot the actual ZIP. A successful import in the source tree does not
        # prove that every runtime dependency was included in the edition.
        with TemporaryDirectory() as tmp:
            archive.extractall(tmp)
            sandbox = Path(tmp)
            env = {k: os.environ[k] for k in ('PATH', 'SystemRoot', 'LANG') if k in os.environ}
            env.update(HOME=tmp, USERPROFILE=tmp, TMPDIR=tmp, TEMP=tmp, TMP=tmp)
            subprocess.run(
                [sys.executable, '-IB', str(ROOT / 'scripts/check_edition.py'),
                 str(sandbox / name), edition, VERSION, str(sandbox / 'scratch')],
                cwd=tmp, env=env, check=True, timeout=90)
    print(output)


if __name__ == '__main__':
    for edition, extra in EDITIONS.items():
        package(edition, extra)
