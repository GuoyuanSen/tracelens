"""Optional macOS gates for an already signed TraceLens.app on an isolated build host.

Only the public developer team identifier is accepted. No signing, submission,
credential discovery or ticket retrieval is performed by this script.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

CODESIGN = '/usr/bin/codesign'
POLICY = '/usr/bin/syspolicy_check'
PHASES = {'preflight': 'notary-submission', 'distribution': 'distribution'}


def check(app, team_id, phase):
    report = dict(phase=phase, status='skipped', signature='skipped', policy='skipped',
                  signed_by_tool=False, submitted=False, notarization='not_verified')
    if not team_id:
        return dict(report, reason='no_distribution_identity_configured')
    if not re.fullmatch('[A-Z0-9]{10}', team_id):
        return dict(report, status='failed', reason='invalid_team_id')
    if sys.platform != 'darwin':
        return dict(report, reason='macos_required')
    if app.name != 'TraceLens.app' or app.is_symlink() or not app.is_dir():
        return dict(report, status='failed', reason='missing_or_invalid_bundle')
    artifact = str(app.resolve())
    # Reject ad-hoc signatures and unrelated Apple-signed bundles, even when
    # their internal hash checks would succeed. Do not sign recursively.
    requirement = ('=anchor apple generic and identifier "io.github.guoyuansen.tracelens" '
                   'and certificate leaf[field.1.2.840.113635.100.6.1.13] exists '
                   f'and certificate leaf[subject.OU] = "{team_id}"')
    for stage, command in (
        ('signature', [CODESIGN, '--verify', '--strict', '--deep', '--all-architectures', '-R', requirement, artifact]),
        ('policy', [POLICY, PHASES[phase], artifact]),
    ):
        try:
            result = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, env={'PATH': '/usr/bin:/bin'}, timeout=120)
        except FileNotFoundError:
            return dict(report, reason=stage + '_tool_unavailable')
        except (OSError, subprocess.TimeoutExpired):
            return dict(report, status='failed', reason=stage + '_tool_error')
        if result.returncode != 0:
            report[stage] = 'failed'
            return dict(report, status='failed', reason=stage + '_check_failed')
        report[stage] = 'passed'
    return dict(report, status='passed')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('app', type=Path, help='Path to the already signed TraceLens.app')
    parser.add_argument('--phase', choices=PHASES, default='preflight')
    parser.add_argument('--team-id', help='Expected public Developer ID team identifier, never a key')
    parser.add_argument('--require', action='store_true', help='Fail the gate if a check was skipped')
    args = parser.parse_args()
    report = check(args.app, args.team_id, args.phase)
    print(json.dumps(report, sort_keys=True))
    return int(report['status'] == 'failed' or (args.require and report['status'] != 'passed'))


if __name__ == '__main__':
    sys.exit(main())
