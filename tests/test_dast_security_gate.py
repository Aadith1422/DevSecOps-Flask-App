import io
import json

import pytest

from scripts.dast_security_gate import (
    EXPECTED_SITE,
    validate_report,
    main
)


def make_report(*risks):
    return {
        "site": [{
            "@name": EXPECTED_SITE,
            "alerts": [
                {"riskcode": risk}
                for risk in risks
            ]
        }]
    }


def test_clean_report():
    assert validate_report(make_report()) == {
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0
    }


def test_severity_counting():
    result = validate_report(
        make_report("0", "1", "1", "2", "3")
    )

    assert result["High"] == 1
    assert result["Medium"] == 1
    assert result["Low"] == 2
    assert result["Informational"] == 1


@pytest.mark.parametrize("report", [
    None,
    [],
    {},
    {"site": []},
    {"site": None},
    {"site": [None]},
    {"site": [{"@name": EXPECTED_SITE}]},
    {"site": [{
        "@name": EXPECTED_SITE,
        "alerts": None
    }]},
    {"site": [{
        "@name": EXPECTED_SITE,
        "alerts": [None]
    }]},
    {"site": [{
        "@name": EXPECTED_SITE,
        "alerts": [{}]
    }]},
    {"site": [{
        "@name": "http://unexpected-target",
        "alerts": []
    }]},
])
def test_invalid_report(report):
    with pytest.raises(ValueError):
        validate_report(report)


@pytest.mark.parametrize("risk", [
    "-1", "4", "unknown", "", None, 2, []
])
def test_invalid_severity(risk):
    with pytest.raises(ValueError):
        validate_report(make_report(risk))


@pytest.mark.parametrize("risks,expected", [
    ([], 0),
    (["0"], 0),
    (["1"], 0),
    (["0", "1"], 0),
    (["2"], 0),
    (["3"], 1),
    (["1", "2"], 0),
    (["2", "3"], 1),
    (["1", "2", "3"], 1),
])
def test_gate_decision(monkeypatch, risks, expected):

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(json.dumps(make_report(*risks)))
    )

    assert main() == expected


@pytest.mark.parametrize("payload", [
    "",
    "invalid JSON",
    "{}"
])
def test_invalid_input(monkeypatch, payload):

    monkeypatch.setattr(
        "sys.stdin",
        io.StringIO(payload)
    )

    assert main() == 1


def test_unreadable_input(monkeypatch):

    class UnreadableInput:
        def read(self, *args):
            raise OSError("Input unavailable")

    monkeypatch.setattr(
        "sys.stdin",
        UnreadableInput()
    )

    assert main() == 1
