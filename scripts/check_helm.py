"""Render the shipped chart offline and check deployment invariants (Helm 3 + PyYAML)."""
import json
import os
from pathlib import Path
import subprocess
import sys

import yaml

ROOT=Path(__file__).resolve().parents[1]
CHART=ROOT/'deploy/helm/tracelens'
sys.path.insert(0,str(ROOT))
from tracelens import __version__

HELM=os.getenv('HELM','helm')


def render(settings='',reject=False):
    cmd=[HELM,'template','demo',str(CHART),'--namespace','trace-demo']
    if settings:
        cmd+=['--set',settings]
    result=subprocess.run(cmd,text=True,capture_output=True)
    if reject:
        assert result.returncode!=0,settings
        return []
    assert result.returncode==0,result.stderr
    return [r for r in yaml.safe_load_all(result.stdout) if r]


def main():
    subprocess.run([HELM,'lint','--strict',str(CHART)],check=True)
    meta=yaml.safe_load((CHART/'Chart.yaml').read_text())
    assert meta['appVersion']==meta['version']==__version__
    docs=render()
    apps=[r for r in docs if r['kind']=='Deployment']
    assert len(apps)==2
    for app in apps:
        role=app['metadata']['labels']['app.kubernetes.io/component']
        spec=app['spec']['template']['spec']
        assert app['spec']['replicas']==2 and not spec['automountServiceAccountToken']
        assert spec['securityContext']['runAsNonRoot']
        assert all(c['securityContext']['readOnlyRootFilesystem'] for c in spec['containers'])
        assert [c['name'] for c in spec['containers']]==([role,'gateway'] if role=='web' else ['worker'])
        assert 'tracelens-owner' not in json.dumps(spec)
        main=spec['containers'][0]
        assert main['readinessProbe']['httpGet']['path']=='/ready'
        assert main['livenessProbe']['httpGet']['path']=='/live'
        assert 'preStop' in main['lifecycle']
        assert all(v['name']!='tls' for v in main['volumeMounts'])
    init=next(r for r in docs if r['kind']=='Job')
    assert 'tracelens-owner' in json.dumps(init)
    assert 'pre-upgrade' in init['metadata']['annotations']['helm.sh/hook']
    assert all(r['kind']!='Secret' for r in docs)
    site=next(r for r in docs if r['kind']=='Service' and r['metadata']['name']=='tl-demo')
    assert [p['port'] for p in site['spec']['ports']]==[443]
    lean=render('database.initialize=false,monitoring.enabled=false')
    assert not any(r['kind']=='Job' for r in lean)
    assert 'tracelens-monitoring' not in json.dumps(lean)
    enhanced=render('web.autoscaling.enabled=true,worker.autoscaling.enabled=true,ingress.enabled=true,'
                    'networkPolicy.enabled=true,monitoring.serviceMonitor=true,monitoring.prometheusRule=true,'
                    'monitoring.dashboardConfigMap=true,auth.mode=hybrid,auth.oidc.issuer=https://issuer.example.org,'
                    'auth.oidc.clientId=demo,database.caSecret=database-ca,site.policySecret=existing-policy')
    kinds=[r['kind'] for r in enhanced]
    assert {'Ingress','ServiceMonitor','PrometheusRule','NetworkPolicy'}<=set(kinds)
    assert kinds.count('HorizontalPodAutoscaler')==kinds.count('PodDisruptionBudget')==2
    assert all('replicas' not in r['spec'] for r in enhanced if r['kind']=='Deployment')
    rule=next(r for r in enhanced if r['kind']=='PrometheusRule')
    assert len(rule['spec']['groups'][0]['rules'])==8
    board=next(r['data']['tracelens.json'] for r in enhanced if 'tracelens.json' in r.get('data',{}))
    assert len(json.loads(board)['panels'])==8
    for invalid in ('database.ownerSecret=tracelens-db','worker.slots=0','web.replicas=0','auth.mode=oidc',
                    'web.autoscaling.enabled=true,web.autoscaling.maxReplicas=1','site.host=https://wrong.example',
                    'monitoring.enabled=false,monitoring.serviceMonitor=true','terminationGracePeriodSeconds=4'):
        render(invalid,reject=True)
    print('Helm deployment, probes, credentials, optional resources and invalid settings OK')


if __name__=='__main__':
    main()
