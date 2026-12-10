"""An Include line with no pattern must fail closed instead of yielding an all-clear (#32)."""

import pytest

from sysguard.checks import check_reader_ssh, check_ssh_config
from sysguard.host import HostReader


def _findings_for(main):
    return check_reader_ssh(HostReader(ssh_path=main))[0]


@pytest.mark.parametrize("line", [
    "Include",
    "include",
    "Include    # no patterns",
    "Include # no patterns",
    "Include   \t  ",
])
def test_include_without_pattern_is_reported_unknown(tmp_path, line):
    main = tmp_path / "sshd_config"
    main.write_text(f"{line}\n")

    findings = _findings_for(main)

    assert len(findings) == 1, findings
    finding = findings[0]
    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-pattern"
    assert finding.detail["path"] == str(main)
    assert finding.detail["source"] == str(main)
    assert str(main) in finding.message


def test_include_without_pattern_in_dropin_names_the_dropin(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "10-empty.conf"
    dropin.write_text("Include\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPermitRootLogin yes\n")

    findings = _findings_for(main)

    unknown = [f for f in findings if f.severity == "unknown"]
    assert len(unknown) == 1, findings
    assert unknown[0].detail["reason"] == "no-pattern"
    assert unknown[0].detail["path"] == str(dropin)
    assert unknown[0].detail["source"] == str(dropin)
    assert str(dropin) in unknown[0].message
    # The rest of the config is still linted.
    assert any(f.check == "ssh.root_login" for f in findings)


def test_normal_include_still_expands_without_unknown(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "10-ok.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf  # real pattern\n")

    findings = _findings_for(main)

    assert not [f for f in findings if f.severity == "unknown"], findings
    assert any(f.check == "ssh.root_login" for f in findings)


def test_check_ssh_config_include_error_reports_no_pattern():
    # The reader reports a bare Include out of band; text never carries it (#34).
    (finding,) = check_ssh_config(
        "",
        include_errors=[("no-pattern", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config")],
    )

    assert finding.severity == "unknown"
    assert finding.detail == {"path": "/etc/ssh/sshd_config", "reason": "no-pattern",
                              "source": "/etc/ssh/sshd_config"}
