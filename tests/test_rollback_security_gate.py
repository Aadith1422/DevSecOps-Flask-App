import pytest

from scripts.rollback_security_gate import (
    load_findings,
    evaluate
)


IMAGE_ID = "sha256:" + "a" * 64

HIGH = ("CVE-TEST-001", "test-package", "HIGH")

CRITICAL = (
    "CVE-TEST-002",
    "test-package",
    "CRITICAL"
)


def make_report():
    return {
        "ArtifactType": "container_image",
        "Metadata": {
            "ImageID": IMAGE_ID
        },
        "Results": [
            {
                "Type": "debian",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": HIGH[0],
                        "PkgName": HIGH[1],
                        "Severity": HIGH[2]
                    }
                ]
            },
            {
                "Type": "python-pkg",
                "Vulnerabilities": []
            }
        ]
    }


def test_valid_report():
    assert load_findings(make_report(), IMAGE_ID) == {HIGH}


def test_image_identity_mismatch():
    with pytest.raises(ValueError):
        load_findings(
            make_report(),
            "sha256:" + "b" * 64
        )


def test_invalid_expected_id():
    with pytest.raises(ValueError):
        load_findings(make_report(), "invalid")


def test_invalid_report():
    with pytest.raises(ValueError):
        load_findings(None, IMAGE_ID)


def test_wrong_artifact_type():
    report = make_report()
    report["ArtifactType"] = "filesystem"

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_missing_metadata():
    report = make_report()
    del report["Metadata"]

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_empty_results():
    report = make_report()
    report["Results"] = []

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_missing_python_coverage():
    report = make_report()
    report["Results"].pop()

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_invalid_result():
    report = make_report()
    report["Results"].append(None)

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_invalid_vulnerability_list():
    report = make_report()
    report["Results"][0]["Vulnerabilities"] = "invalid"

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_invalid_vulnerability_entry():
    report = make_report()
    report["Results"][0]["Vulnerabilities"] = [None]

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_missing_vulnerability_information():
    report = make_report()
    report["Results"][0]["Vulnerabilities"] = [{}]

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_unexpected_severity():
    report = make_report()
    report["Results"][0]["Vulnerabilities"][0][
        "Severity"
    ] = "UNKNOWN"

    with pytest.raises(ValueError):
        load_findings(report, IMAGE_ID)


def test_normal_deployment():
    assert evaluate({HIGH})


def test_clean_deployment():
    assert evaluate(set())


def test_critical_vulnerability():
    with pytest.raises(ValueError):
        evaluate({CRITICAL})


def test_identical_rollback_findings():
    assert evaluate({HIGH}, {HIGH})


def test_rollback_with_fewer_findings():
    assert evaluate(set(), {HIGH})


def test_additional_rollback_vulnerability():
    with pytest.raises(ValueError):
        evaluate({HIGH}, set())


def test_critical_rollback():
    with pytest.raises(ValueError):
        evaluate({CRITICAL}, {CRITICAL})


def test_null_vulnerabilities():
    report = make_report()
    report["Results"][0]["Vulnerabilities"] = None

    assert load_findings(report, IMAGE_ID) == set()


def run_cli(args, report):
    import json
    import subprocess
    import sys

    return subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.rollback_security_gate",
            *args
        ],
        input=json.dumps(report),
        capture_output=True,
        text=True
    )


def test_cli_normal_deployment():
    result = run_cli([IMAGE_ID], make_report())

    assert result.returncode == 0
    assert "Release security gate: PASSED" in result.stdout


def test_cli_missing_arguments():
    result = run_cli([], make_report())

    assert result.returncode == 1
    assert "Release security gate FAILED" in result.stdout


def test_cli_invalid_report():
    result = run_cli([IMAGE_ID], None)

    assert result.returncode == 1


def test_cli_invalid_json():
    import subprocess
    import sys

    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "scripts.rollback_security_gate",
            IMAGE_ID
        ],
        input="invalid-json",
        capture_output=True,
        text=True
    )

    assert result.returncode == 1


def test_cli_missing_baseline_descriptor():
    result = run_cli(
        [IMAGE_ID, IMAGE_ID],
        make_report()
    )

    assert result.returncode == 1


@pytest.mark.parametrize("additional", [False, True])
def test_cli_rollback(tmp_path, additional):
    import json
    import subprocess
    import sys

    baseline = make_report()

    baseline_id = "sha256:" + "b" * 64

    baseline["Metadata"]["ImageID"] = baseline_id

    if additional:
        baseline["Results"][0]["Vulnerabilities"] = []

    path = tmp_path / "baseline.json"

    path.write_text(json.dumps(baseline))

    result = subprocess.run(
        [
            "bash",
            "-c",
            'exec "$1" -m scripts.rollback_security_gate "$2" "$3" 3< "$4"',
            "rollback-test",
            sys.executable,
            IMAGE_ID,
            baseline_id,
            str(path)
        ],
        input=json.dumps(make_report()),
        capture_output=True,
        text=True
    )

    if additional:
        assert result.returncode == 1
        assert "additional vulnerabilities" in result.stdout
    else:
        assert result.returncode == 0
        assert "Release security gate: PASSED" in result.stdout
