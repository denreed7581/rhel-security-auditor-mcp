import stat

import pytest

import rhel_security_auditor as server

SAMPLE = """Last metadata expiration check: 0:10:00 ago.
RHSA-2000:0001 Critical/Sec.  kernel-1.0-1.x86_64
RHSA-2000:0001 Critical/Sec.  kernel-core-1.0-1.x86_64
RHSA-2000:0002 Moderate/Sec.  bash-1.0-1.x86_64
"""


@pytest.fixture(autouse=True)
def audit_log(tmp_path, monkeypatch):
    """Never touch the real audit log."""
    path = tmp_path / "state" / "audit.jsonl"
    monkeypatch.setattr(server, "AUDIT_LOG", path)
    return path


def fake_run(monkeypatch, rc=0, out=""):
    calls = []

    def run(tool, argv, **kwargs):
        calls.append(argv)
        return rc, out

    monkeypatch.setattr(server, "_run", run)
    return calls


def test_advisories_are_counted_once(monkeypatch):
    fake_run(monkeypatch, out=SAMPLE)
    result = server.pending_updates()
    assert "Pending security advisories: 2" in result
    assert "Critical: 1" in result
    assert "RHSA-2000:0001  kernel-1.0-1.x86_64 (packages: 2)" in result


def test_critical_survives_long_output(monkeypatch):
    filler = "".join(
        "RHSA-2000:%04d Low/Sec.  zzz-%d.noarch\n" % (n, n)
        for n in range(100, 1100))
    fake_run(monkeypatch, out=SAMPLE + filler)
    assert "kernel-1.0-1.x86_64" in server.pending_updates()


def test_dnf_failure_is_not_reported_as_clean(monkeypatch):
    fake_run(monkeypatch, rc=1, out="repo error")
    assert server.pending_updates().startswith("dnf failed")


@pytest.mark.parametrize("zone", ["bad;zone", "--reload", "a b", "x" * 33])
def test_bad_zone_never_reaches_a_command(monkeypatch, zone):
    calls = fake_run(monkeypatch, out="public home")
    result = server.firewall_state(zone)
    assert "zone" in result.lower()
    assert not any(zone in arg for argv in calls for arg in argv)


@pytest.mark.parametrize("hours, expected", [(-5, 1), (100000, 720)])
def test_hours_are_clamped(monkeypatch, hours, expected):
    fake_run(monkeypatch, out="<no matches>")
    assert "last %dh" % expected in server.selinux_denials(hours=hours)


def test_audit_log_is_owner_only(audit_log):
    audit_log.parent.mkdir(mode=0o755)
    audit_log.touch(mode=0o644)
    server._audit("test", ["true"], 0)
    assert stat.S_IMODE(audit_log.stat().st_mode) == 0o600
    assert stat.S_IMODE(audit_log.parent.stat().st_mode) == 0o700
    assert '"tool": "test"' in audit_log.read_text()
