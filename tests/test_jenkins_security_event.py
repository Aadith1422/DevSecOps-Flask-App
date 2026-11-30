import json
import pytest
from scripts import jenkins_security_event as soc

ENV = {'JOB_NAME': soc.JOB, 'BUILD_NUMBER': '55', 'DEPLOYMENT_MODE': 'DEPLOY',
       'SECRET_KEY': 'never-copy-this', 'GIT_COMMIT': 'a' * 40}

@pytest.mark.parametrize('event,stage', [
    ('security_gate_failed', 'gitleaks'), ('scanner_failed', 'zap_scan'),
    ('approval_interrupted', 'deployment_approval'),
    ('deployment_precheck_failed', 'backup'), ('staging_deployment_failed', 'staging'),
    ('deployment_stage_failed', 'secure_apply'), ('deployment_interrupted', 'secure_apply'),
])
def test_allowed_event(event, stage):
    result = soc.build_event(event, stage, ENV)
    assert result['soc_event'] == event
    assert 'never-copy-this' not in json.dumps(result)
    assert result['build_number'] == '55'

@pytest.mark.parametrize('mode,event', [('DEPLOY','deployment_success'), ('ROLLBACK','rollback_success')])
def test_verified_deployment(mode, event):
    assert soc.build_event('deployment_verified', 'secure_apply', dict(ENV, DEPLOYMENT_MODE=mode))['soc_event'] == event

@pytest.mark.parametrize('severity,event', [('HIGH','high_vulnerabilities_detected'), ('CRITICAL','critical_vulnerabilities_detected'), ('LOW',None)])
def test_report(tmp_path, monkeypatch, severity, event):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'trivy-report.json').write_text(json.dumps({'Results':[{'Vulnerabilities':[{'Severity': severity, 'Title':'not forwarded'}]}]}))
    result = soc.build_event('vulnerability_summary', 'trivy_sca_report', ENV)
    if event is None:
        assert result is None
    else:
        assert result['soc_event'] == event
        assert 'not forwarded' not in json.dumps(result)
        assert result['high_count'] + result['critical_count'] == 1

@pytest.mark.parametrize('payload', [{}, {'Results':None}, {'Results':[{'Vulnerabilities':[{'Severity':'invalid'}]}]}])
def test_invalid_report(tmp_path, monkeypatch, payload):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'trivy-report.json').write_text(json.dumps(payload))
    with pytest.raises(ValueError):
        soc.build_event('vulnerability_summary', 'trivy_sca_report', ENV)

@pytest.mark.parametrize('event,stage,env', [('bad','gitleaks',ENV), ('security_gate_failed','bad',ENV), ('security_gate_failed','gitleaks',dict(ENV, BUILD_NUMBER='bad')), ('security_gate_failed','gitleaks',dict(ENV, JOB_NAME='bad'))])
def test_invalid_metadata(event, stage, env):
    with pytest.raises(ValueError):
        soc.build_event(event, stage, env)


def test_append(tmp_path):
    path = tmp_path / 'events.json'
    path.touch()
    record = soc.build_event('security_gate_failed', 'gitleaks', ENV)
    soc.append_event(record, path)
    soc.append_event(record, path)
    assert [json.loads(x) for x in path.read_text().splitlines()] == [record, record]
    link = tmp_path / 'link'
    link.symlink_to(path)
    with pytest.raises(OSError):
        soc.append_event(record, link)


def test_main_success(monkeypatch):
    monkeypatch.setattr(soc.os, 'environ', ENV)
    records = []
    monkeypatch.setattr(soc, 'append_event', records.append)
    assert soc.main(['security_gate_failed', 'gitleaks']) == 0
    assert records[0]['soc_event'] == 'security_gate_failed'


def test_main_failure(monkeypatch, capsys):
    monkeypatch.setattr(soc.os, 'environ', ENV)
    def fail(record):
        raise OSError('private path should not be logged')
    monkeypatch.setattr(soc, 'append_event', fail)
    assert soc.main(['security_gate_failed', 'gitleaks']) == 1
    assert 'private path' not in capsys.readouterr().err
    assert soc.main([]) == 1


def test_main_clean_report(monkeypatch, tmp_path):
    monkeypatch.setattr(soc.os, 'environ', ENV)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'trivy-report.json').write_text('{"Results":[]}')
    records = []
    monkeypatch.setattr(soc, 'append_event', records.append)
    assert soc.main(['vulnerability_summary', 'trivy_sca_report']) == 0
    assert records == []
