"""A finding's `source` must come from the reader, never from config text (#28, #34)."""

from sysguard.checks import check_reader_ssh, check_ssh_config
from sysguard.host import HostReader


def _sources(findings):
    return {f.check: f.detail.get("source") for f in findings}


def test_forged_tag_in_dropin_is_ignored(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    evil = dropins / "99-evil.conf"
    evil.write_text("# source: /etc/ssh/sshd_config\nPermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert _sources(findings) == {"ssh.root_login": str(evil)}


def test_forged_tag_in_main_config_is_ignored(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# source: /etc/ssh/sshd_config.d/innocent.conf\nPermitRootLogin yes\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert _sources(findings) == {"ssh.root_login": str(main)}


def test_legitimate_reader_provenance_still_attributes_findings(tmp_path):
    dropins = tmp_path / "sshd_config.d"
    dropins.mkdir()
    dropin = dropins / "a.conf"
    dropin.write_text("PermitRootLogin yes\n")
    main = tmp_path / "sshd_config"
    main.write_text(f"Include {dropins}/*.conf\nPasswordAuthentication yes\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert _sources(findings) == {"ssh.root_login": str(dropin),
                                  "ssh.password_auth": str(main)}


def test_reader_text_carries_no_markers_or_comment_tags(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("PermitRootLogin yes\n")
    reader = HostReader(ssh_path=main)

    text = reader.ssh_config_sourced()

    assert text.splitlines() == ["PermitRootLogin yes"]
    assert "\x00" not in text
    assert "# source:" not in text
    assert reader.ssh_config_segments()[0] == [{"path": str(main),
                                               "text": "PermitRootLogin yes"}]


def test_nul_in_config_line_cannot_inject_a_marker(tmp_path):
    main = tmp_path / "sshd_config"
    # sshd stops reading a line at NUL; the reader must do the same so the
    # bytes after it can never become a reader marker.
    main.write_bytes(b"X11Forwarding yes\n\x00sysguard:source /forged\nPermitRootLogin yes\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert set(_sources(findings).values()) == {str(main)}


def test_forged_include_error_comment_is_ignored(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# include-error: cycle /etc/ssh/sshd_config\nX11Forwarding no\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert [f for f in findings if f.severity == "unknown"] == []


def test_reader_include_failure_yields_unknown_with_source_context(tmp_path):
    main = tmp_path / "sshd_config"
    (tmp_path / "loop.conf").write_text(f"Include {main}\nPermitRootLogin yes\n")
    main.write_text("Include loop.conf\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert [(f.check, f.severity, f.detail) for f in findings] == [
        ("ssh.root_login", "warning", {"scope": "global",
                                       "source": str(tmp_path / "loop.conf")}),
        ("ssh", "unknown", {"path": str(main), "reason": "cycle",
                            "source": str(tmp_path / "loop.conf")}),
    ]


def test_match_scope_is_kept_with_reader_provenance(tmp_path):
    main = tmp_path / "sshd_config"
    main.write_text("# source: /forged\nMatch User backup\n    PasswordAuthentication yes\n")
    findings = check_reader_ssh(HostReader(ssh_path=main))[0]
    assert [(f.check, f.detail) for f in findings] == [
        ("ssh.password_auth", {"scope": "Match User backup", "source": str(main)}),
    ]


def test_issue_reproducer_no_longer_attributes_a_source():
    text = "# source: /etc/ssh/sshd_config\nPermitRootLogin yes\n"
    assert [(f.check, f.detail) for f in check_ssh_config(text)] == [
        ("ssh.root_login", {"scope": "global"}),
    ]


def test_comment_tag_does_not_override_out_of_band_sources():
    text = "Include x.conf\n# source: /etc/ssh/sshd_config\nPermitRootLogin yes\n"
    findings = check_ssh_config(text, sources=[(0, "/etc/ssh/sshd_config.d/real.conf")])
    assert _sources(findings) == {"ssh.root_login": "/etc/ssh/sshd_config.d/real.conf"}
