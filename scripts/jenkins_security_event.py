"""Emit bounded, allowlisted Jenkins SOC events. Never log raw reports."""
import json
import os
import re
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path

LOG = '/var/log/devsecops/jenkins-security.json'
JOB = 'DevSecOps-Security-Pipeline'
GATES = {'gitleaks', 'checkov_docker', 'checkov_terraform', 'sonarcloud',
         'trivy_sca_gate', 'trivy_image_gate', 'dast_gate', 'terraform_plan',
         'pre_apply', 'approval_verification', 'release_selection'}
SCANNERS = {'trivy_sca_report', 'trivy_image_report', 'zap_scan'}
REPORTS = {'trivy_sca_report': 'trivy-report.json',
           'trivy_image_report': 'trivy-image-report.json'}
EVENT_STAGES = {
    'security_gate_failed': GATES,
    'scanner_failed': SCANNERS,
    'vulnerability_summary': set(REPORTS),
    'approval_interrupted': {'deployment_approval'},
    'deployment_precheck_failed': {'backup'},
    'staging_deployment_failed': {'staging'},
    'deployment_stage_failed': {'secure_apply'},
    'deployment_interrupted': {'secure_apply'},
    'deployment_verified': {'secure_apply'},
}


def vulnerability_counts(path):
    report = json.loads(Path(path).read_text(encoding='utf-8'))
    if not isinstance(report, dict) or not isinstance(report.get('Results'), list):
        raise ValueError('Invalid Trivy report')
    counts = {'HIGH': 0, 'CRITICAL': 0}
    for result in report['Results']:
        if not isinstance(result, dict):
            raise ValueError('Invalid Trivy result')
        items = result.get('Vulnerabilities')
        if items is None:
            continue
        if not isinstance(items, list):
            raise ValueError('Invalid Trivy vulnerabilities')
        for item in items:
            if not isinstance(item, dict) or item.get('Severity') not in (
                'UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
            ):
                raise ValueError('Invalid Trivy severity')
            severity = item['Severity']
            if severity in counts:
                counts[severity] += 1
    return counts


def build_event(event, stage, env):
    if stage not in EVENT_STAGES.get(event, set()):
        raise ValueError('Unexpected event or stage')
    number = env.get('BUILD_NUMBER', '')
    mode = env.get('RELEASE_MODE') or env.get('DEPLOYMENT_MODE') or 'DEPLOY'
    if (env.get('JOB_NAME') != JOB or not re.fullmatch(r'[1-9][0-9]{0,11}', number)
            or mode not in ('DEPLOY', 'ROLLBACK')):
        raise ValueError('Invalid build metadata')
    status = 'failed'
    if event == 'vulnerability_summary':
        counts = vulnerability_counts(REPORTS[stage])
        if not any(counts.values()):
            return None
        event = ('critical_vulnerabilities_detected' if counts['CRITICAL']
                 else 'high_vulnerabilities_detected')
        status = 'findings'
    elif event == 'deployment_verified':
        event = 'rollback_success' if mode == 'ROLLBACK' else 'deployment_success'
        status = 'success'
    elif event in ('approval_interrupted', 'deployment_interrupted'):
        status = 'interrupted'
    record = {
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'soc_source': 'devsecops_jenkins',
        'soc_event': event,
        'status': status,
        'project': 'DevSecOps-Flask-App',
        'job': JOB,
        'build_number': number,
        'deployment_mode': mode,
        'pipeline_stage': stage,
    }
    if status == 'findings':
        record.update(high_count=counts['HIGH'], critical_count=counts['CRITICAL'])
    commit = env.get('GIT_COMMIT', '')
    if re.fullmatch(r'[0-9a-f]{40}', commit):
        record['commit'] = commit
    image = env.get('DEPLOY_IMAGE_ID', '')
    if re.fullmatch(r'sha256:[0-9a-f]{64}', image):
        record['image_id'] = image
    return record


def append_event(record, path=LOG):
    data = (json.dumps(record, separators=(',', ':')) + '\n').encode()
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError('Not a regular file')
        if os.write(fd, data) != len(data):
            raise OSError('Incomplete write')
    finally:
        os.close(fd)


def main(argv):
    try:
        if len(argv) != 2:
            raise ValueError('Invalid arguments')
        record = build_event(*argv, os.environ)
        if record is not None:
            append_event(record)
        return 0
    except (OSError, ValueError, TypeError):
        print('SOC telemetry warning: event not recorded', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
