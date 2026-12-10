"""Intermediate symlink components must not bypass sshd Include linting (#17)."""

from sysguard.checks import check_reader_ssh, check_ssh_config
from sysguard.host import HostReader


def test_symlinked_include_directory_cannot_mask_main_directive(tmp_path):
    real = tmp_path / "elsewhere"
    real.mkdir()
    (real / "a.conf").write_text("PermitRootLogin no\n")
    (tmp_path / "sshd_config.d").symlink_to(real, target_is_directory=True)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {tmp_path}/sshd_config.d/*.conf\nPermitRootLogin yes\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [f.check for f in findings] == ["ssh.root_login", "ssh"], findings
    assert findings[0].severity == "warning"
    assert findings[1].severity == "unknown"
    assert findings[1].detail["reason"] == "symlink"


def test_nested_real_directories_are_still_read(tmp_path):
    nested = tmp_path / "real" / "nested"
    nested.mkdir(parents=True)
    dropin = nested / "a.conf"
    dropin.write_text("PermitRootLogin yes\n")
    (tmp_path / "real" / "outer.conf").write_text("Include nested/*.conf\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {tmp_path}/real/outer.conf\n")

    findings = check_reader_ssh(HostReader(ssh_path=main))[0]

    assert [(f.check, f.severity) for f in findings] == [
        ("ssh.root_login", "warning")
    ]
    assert findings[0].detail["source"] == str(dropin)


def test_symlinked_main_config_parent_is_rejected(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "sshd_config").write_text("PermitRootLogin yes\n")
    linked_dir = tmp_path / "etc_ssh"
    linked_dir.symlink_to(real, target_is_directory=True)

    text, readable = HostReader(ssh_path=linked_dir / "sshd_config").ssh_config_read()

    assert text == ""
    assert readable is False
