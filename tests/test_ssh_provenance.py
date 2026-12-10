"""Findings name the file that supplied the winning directive (#17, #28)."""

from sysguard.checks import check_reader_ssh
from sysguard.host import HostReader


def test_reader_names_main_and_dropin(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "a.conf"
    dropin.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPasswordAuthentication yes\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert {(f.check, f.detail["source"]) for f in findings} == {
        ("ssh.root_login", str(dropin)),
        ("ssh.password_auth", str(main)),
    }


def test_first_assignment_wins_across_files(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "50-cloud-init.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"PermitRootLogin no\nInclude {dropins}/*.conf\n")

    assert check_reader_ssh(HostReader(ssh_path=main))[0] == []


def test_dropin_wins_when_it_is_read_first(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "50-cloud-init.conf"
    dropin.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPermitRootLogin no\n")

    (finding,) = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert finding.detail == {"scope": "global", "source": str(dropin)}


def test_plain_text_findings_have_no_source_key():
    from sysguard.checks import check_ssh_config

    assert check_ssh_config("PermitRootLogin yes\n")[0].detail == {"scope": "global"}
