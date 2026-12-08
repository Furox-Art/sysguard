import json

import pytest

from sysguard.cli import run
from sysguard.host import parse_failed_units


class StateReader:
    def meminfo(self):
        return "MemTotal: 1000 kB\nMemAvailable: 800 kB\n"

    def loadavg(self):
        return "1.00 1.00 1.00 1/10 1\n"

    def ssh_config(self):
        return ""

    def cpu_count(self):
        return 4

    def disk_usage(self, path):
        return 10.0

    def failed_units(self):
        return [{
            "unit": "demo.service", "load": "loaded", "active": "failed",
            "sub": "failed", "description": "Demo failed unit",
        }]


def test_parse_failed_units_exposes_load_active_and_sub():
    text = (
        "● cloud-init-main.service loaded failed failed Cloud-init: Single Process\n"
        "getty@tty1.service not-found failed failed getty on tty1\n"
    )
    assert parse_failed_units(text) == [
        {
            "unit": "cloud-init-main.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "Cloud-init: Single Process",
        },
        {
            "unit": "getty@tty1.service",
            "load": "not-found",
            "active": "failed",
            "sub": "failed",
            "description": "getty on tty1",
        },
    ]


def test_parse_failed_units_without_description():
    text = "● foo.service loaded failed failed\n"
    assert parse_failed_units(text) == [
        {
            "unit": "foo.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "",
        },
    ]


def test_parse_failed_units_star_bullet_no_description():
    text = "* bar.service loaded failed failed\n"
    assert parse_failed_units(text) == [
        {
            "unit": "bar.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "",
        },
    ]


def test_parse_failed_units_no_bullet_no_description():
    text = "baz.service loaded failed failed\n"
    assert parse_failed_units(text) == [
        {
            "unit": "baz.service",
            "load": "loaded",
            "active": "failed",
            "sub": "failed",
            "description": "",
        },
    ]


def test_parse_failed_units_skips_non_failed_and_malformed():
    text = (
        "● ok.service loaded active running All good\n"
        "short.line loaded\n"
        "● real.service loaded failed failed Real failure\n"
    )
    result = parse_failed_units(text)
    assert len(result) == 1
    assert result[0]["unit"] == "real.service"


def test_cli_findings_carry_systemd_state(capsys):
    run(["--format", "json", "--fail-on", "none", "--with-systemd"], reader=StateReader())
    findings = json.loads(capsys.readouterr().out)["findings"]
    failed = next(f for f in findings if f["check"] == "systemd.failed")
    assert failed["detail"]["load"] == "loaded"
    assert failed["detail"]["active"] == "failed"
    assert failed["detail"]["sub"] == "failed"
