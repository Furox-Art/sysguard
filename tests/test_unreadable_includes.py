"""Unreadable Include drop-ins must fail closed instead of yielding an all-clear (#26)."""

from sysguard.checks import check_reader_ssh, check_ssh_config
from sysguard.host import MAX_FILE_BYTES, HostReader


def _findings_for(main):
    return check_reader_ssh(HostReader(ssh_path=main))[0]


def test_symlinked_dropin_is_reported_unknown(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("PermitRootLogin yes\n")
    link = dropins / "00-unsafe.conf"
    link.symlink_to(secret)
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")

    findings = _findings_for(main)

    unknown = [f for f in findings if f.severity == "unknown"]
    assert len(unknown) == 1, findings
    assert unknown[0].detail["path"] == str(link)
    assert unknown[0].detail["reason"] == "symlink"
    assert str(link) in unknown[0].message
    assert not any(f.check == "ssh.root_login" for f in findings)


def test_oversized_dropin_is_reported_unknown(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    big = dropins / "00-big.conf"
    big.write_bytes(b"#" + b"x" * MAX_FILE_BYTES)  # cap + 1 byte
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")

    unknown = [f for f in _findings_for(main) if f.severity == "unknown"]

    assert len(unknown) == 1
    assert unknown[0].detail["path"] == str(big)
    assert unknown[0].detail["reason"] == "oversized"


def test_directory_matched_by_include_glob_is_reported_unknown(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    directory = dropins / "00-dir.conf"
    directory.mkdir()
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")

    unknown = [f for f in _findings_for(main) if f.severity == "unknown"]

    assert len(unknown) == 1
    assert unknown[0].detail["path"] == str(directory)
    assert unknown[0].detail["reason"] == "directory"


def test_denied_dropin_is_reported_unknown(tmp_path, monkeypatch):
    from sysguard import host as host_module

    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    denied = dropins / "00-denied.conf"
    denied.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")
    real_open = host_module.os.open

    def fake_open(path, flags, *args, **kwargs):
        if str(path) == str(denied):
            raise PermissionError(13, "Permission denied")
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(host_module.os, "open", fake_open)

    unknown = [f for f in _findings_for(main) if f.severity == "unknown"]

    assert len(unknown) == 1
    assert unknown[0].detail["path"] == str(denied)
    assert unknown[0].detail["reason"] == "unreadable"


def test_healthy_glob_produces_no_unknown_finding(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    (dropins / "00-good.conf").write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")

    findings = _findings_for(main)

    assert [(f.check, f.severity) for f in findings] == [
        ("ssh.root_login", "warning")
    ]
    assert findings[0].detail["source"] == str(dropins / "00-good.conf")
