from sysguard.checks import check_reader_ssh, check_ssh_config


def test_check_ssh_config_flags_insecure_values_case_insensitively():
    findings = check_ssh_config("# PermitRootLogin yes\nPermitRootLogin yes\nPasswordAuthentication YES\n")
    assert [f.check for f in findings] == ["ssh.root_login", "ssh.password_auth"]
    assert all(f.severity == "warning" for f in findings)


def test_check_ssh_config_accepts_hardened_values_and_comments():
    assert check_ssh_config("# PermitRootLogin yes\nPermitRootLogin prohibit-password\n") == []


# --- #37: an argument-less directive is untrustworthy input, not an all-clear ---

import pytest

from sysguard.host import HostReader


def test_argument_less_directive_is_reported_unknown():
    (finding,) = check_ssh_config("PermitRootLogin\n")

    assert finding.check == "ssh"
    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert "PermitRootLogin" in finding.message


@pytest.mark.parametrize("line", [
    "PermitRootLogin",
    "permitrootlogin",
    "PasswordAuthentication",
    "Include#/etc/ssh/other.conf",
])
def test_every_argument_less_keyword_is_reported(line):
    (finding,) = check_ssh_config(f"{line}\n")

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert line in finding.message


def test_argument_less_directive_inside_match_keeps_the_scope():
    (finding,) = check_ssh_config("Match User bob\nPermitRootLogin\n")

    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["scope"] == "Match User bob"


def test_argument_less_directive_does_not_stop_the_rest_of_the_config():
    findings = check_ssh_config("PermitRootLogin\nPasswordAuthentication yes\n")

    assert [f.check for f in findings] == ["ssh.password_auth", "ssh"]
    assert findings[1].detail["reason"] == "no-argument"


def test_directive_with_an_argument_is_not_reported():
    assert check_ssh_config("PermitRootLogin prohibit-password\n") == []


def test_reader_names_the_file_with_the_argument_less_line(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin\n")

    (finding,) = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["path"] == str(main)
    assert finding.detail["source"] == str(main)
    assert str(main) in finding.message


def test_reader_reports_include_without_a_separating_space(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("Include#/etc/ssh/other.conf\n")

    (finding,) = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert finding.severity == "unknown"
    assert finding.detail["reason"] == "no-argument"
    assert finding.detail["source"] == str(main)


def test_valid_include_still_expands_beside_an_argument_less_line(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "10-ok.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nX11Forwarding\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [f.check for f in findings] == ["ssh.root_login", "ssh"]
    assert findings[1].detail["reason"] == "no-argument"
    assert findings[1].detail["source"] == str(main)
