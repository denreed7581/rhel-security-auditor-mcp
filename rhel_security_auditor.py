#!/usr/bin/env python3
"""RHEL Security Auditor MCP: read-only security checks for a RHEL host.

Design rules (the whole point of this file):
  * No shell. Every command is a fixed argv list run with shell=False.
  * No free-form command strings from the model. Parameters are either
    Literal choices, clamped integers, or regex-validated names.
  * Read-only commands only. Nothing here can start/stop services,
    install packages, or change SELinux/firewall state.
  * Every executed command is appended to an audit log (JSON lines).
  * stdout belongs to the MCP protocol: all logging goes to stderr.
"""
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path
from typing import Literal

try:  # mcp >= 2.0: FastMCP was renamed to MCPServer
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # mcp 1.x
    from mcp.server.fastmcp import FastMCP as _Server

mcp = _Server("rhel-security-auditor")

SAFE_PATH = "/usr/sbin:/usr/bin"
MAX_OUTPUT_CHARS = 20_000
AUDIT_LOG = Path.home() / ".local/state/rhel-security-auditor-mcp/audit.jsonl"
ZONE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")

logging.basicConfig(stream=sys.stderr, level=logging.INFO)
log = logging.getLogger("rhel-security-auditor")


def _audit(tool: str, argv: list, rc: int) -> None:
    try:
        # Owner-only access, also for a directory or file created earlier.
        AUDIT_LOG.parent.mkdir(parents=True, exist_ok=True)
        AUDIT_LOG.parent.chmod(0o700)
        fd = os.open(AUDIT_LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "a") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(json.dumps({
                "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                "tool": tool,
                "argv": argv,
                "rc": rc,
            }) + "\n")
    except OSError as e:
        log.warning("audit write failed: %s", e)


def _run(tool: str, argv: list, timeout: int = 30, truncate: bool = True):
    """Run a fixed argv. Returns (returncode, text). Never raises."""
    exe = shutil.which(argv[0], path=SAFE_PATH)
    if exe is None:
        _audit(tool, argv, -1)
        return -1, f"command not found: {argv[0]}"
    try:
        p = subprocess.run(
            [exe, *argv[1:]],
            capture_output=True,
            text=True,
            errors="replace",  # logs may contain invalid UTF-8
            timeout=timeout,
            shell=False,
            stdin=subprocess.DEVNULL,
            env={"PATH": SAFE_PATH, "LANG": "C.UTF-8"},
        )
    except subprocess.TimeoutExpired:
        _audit(tool, argv, -2)
        return -2, f"timeout after {timeout}s: {' '.join(argv)}"
    except OSError as e:
        _audit(tool, argv, -3)
        return -3, f"cannot run {argv[0]}: {e}"
    _audit(tool, argv, p.returncode)
    out = p.stdout or ""
    if p.stderr.strip():
        out += "\n[stderr]\n" + p.stderr
    if truncate and len(out) > MAX_OUTPUT_CHARS:
        out = "[truncated, showing last %d chars]\n%s" % (
            MAX_OUTPUT_CHARS, out[-MAX_OUTPUT_CHARS:])
    return p.returncode, out


@mcp.tool()
def selinux_status() -> str:
    """Show SELinux mode (Enforcing/Permissive/Disabled) and loaded policy. Read-only."""
    _, mode = _run("selinux_status", ["getenforce"])
    _, detail = _run("selinux_status", ["sestatus"])
    return "getenforce: %s\n\n%s" % (mode.strip(), detail)


AUSEARCH_NOISE = ("Error opening config file", "NOTE - using built-in")


def _drop_ausearch_noise(out: str) -> str:
    """ausearch run by a non-root user cannot read /etc/audit/auditd.conf and
    prints harmless notes about it. A small model may mistake them for the real
    error, so drop exactly those lines. Real errors (e.g. 'Error opening
    /var/log/audit/audit.log') are kept."""
    kept = [ln for ln in out.splitlines() if not ln.startswith(AUSEARCH_NOISE)]
    while kept and not kept[-1].strip():
        kept.pop()
    if kept and kept[-1] == "[stderr]":  # marker left with nothing after it
        kept.pop()
    return "\n".join(kept)


def _ausearch_avc(start: datetime):
    """Run ausearch for AVC events since `start`.
    The date format of ausearch -ts depends on the locale; under LANG=C.UTF-8
    it wants a 2-digit year (MM/DD/YY). Try that first, then MM/DD/YYYY as a
    fallback, so the tool keeps working if the locale handling changes."""
    for date_fmt in ("%m/%d/%y", "%m/%d/%Y"):
        rc, out = _run("selinux_denials",
                       ["ausearch", "-m", "AVC,USER_AVC", "-i", "-ts",
                        start.strftime(date_fmt), start.strftime("%H:%M:%S")])
        if "error parsing start date" not in out.lower():
            return rc, out
    return rc, out


@mcp.tool()
def selinux_denials(hours: int = 72, limit: int = 50) -> str:
    """Show SELinux AVC denials from the audit log over the last N hours
    (1-720), interpreted, newest last. Only the current audit.log is read,
    so very old events may be missing after log rotation.
    limit caps returned lines (1-200)."""
    hours = max(1, min(int(hours), 720))
    limit = max(1, min(int(limit), 200))
    start = datetime.now() - timedelta(hours=hours)
    rc, out = _ausearch_avc(start)
    out = _drop_ausearch_noise(out)
    if "no matches" in out.lower():
        return "No SELinux denials in the last %dh." % hours
    if rc != 0:
        hint = ""
        if "permission" in out.lower() or "root" in out.lower():
            hint = ("\nHint: reading the audit log needs root or a group set "
                    "as log_group in /etc/audit/auditd.conf.")
        return "ausearch failed (rc=%d):\n%s%s" % (rc, out, hint)
    lines = out.splitlines()
    note = ""
    if len(lines) > limit:
        note = "[showing last %d of %d lines]\n" % (limit, len(lines))
        lines = lines[-limit:]
    return note + "\n".join(lines)


@mcp.tool()
def firewall_state(zone: str = "") -> str:
    """Show firewalld state and the full configuration of a zone
    (default zone if none given). Read-only."""
    _, state = _run("firewall_state", ["firewall-cmd", "--state"])
    argv = ["firewall-cmd", "--list-all"]
    if zone:
        if not ZONE_RE.match(zone):
            return "Invalid zone name."
        _, zones = _run("firewall_state", ["firewall-cmd", "--get-zones"])
        if zone not in zones.split():
            return "Unknown zone '%s'. Available: %s" % (zone, zones.strip())
        argv.append("--zone=%s" % zone)
    _, detail = _run("firewall_state", argv)
    return "state: %s\n\n%s" % (state.strip(), detail)


SEVERITIES = ("Critical", "Important", "Moderate", "Low", "Unknown")
ADVISORY_RE = re.compile(r"^(\S+)\s+(\w+)/Sec\.\s+(\S+)$")


def _summarize_advisories(out: str) -> str:
    """Count unique advisories per severity and list the Critical ones.
    The raw list is one line per package and too long for the model."""
    found = {}  # advisory id -> (severity, [packages])
    for line in out.splitlines():
        m = ADVISORY_RE.match(line.strip())
        if m:
            adv, severity, package = m.groups()
            found.setdefault(adv, (severity, []))[1].append(package)
    if not found:
        return "Could not parse dnf output:\n" + out[:2000]
    counts = Counter(severity for severity, _ in found.values())
    order = list(SEVERITIES) + sorted(set(counts) - set(SEVERITIES))
    lines = ["Pending security advisories: %d" % len(found)]
    lines += ["  %s: %d" % (s, counts[s]) for s in order if counts[s]]
    critical = ["  %s  %s (packages: %d)" % (adv, pkgs[0], len(pkgs))
                for adv, (severity, pkgs) in sorted(found.items())
                if severity == "Critical"]
    if critical:
        lines += ["", "Critical (first package shown):", *critical]
    return "\n".join(lines)


@mcp.tool()
def pending_updates() -> str:
    """Summarize available SECURITY advisories for installed packages: counts
    by severity and the list of Critical ones. Read-only: does not install
    anything. May take up to a minute."""
    rc, out = _run("pending_updates",
                   ["dnf", "-q", "updateinfo", "list", "--security"],
                   timeout=120, truncate=False)
    if rc != 0:
        return "dnf failed (rc=%d):\n%s" % (rc, out[-2000:])
    if not out.strip():
        return "No pending security advisories."
    return _summarize_advisories(out)


TEXT_ERROR_PATTERN = r"error|fail|denied|cannot|unable to|segfault|traceback|panic"
TEXT_MATCH_CAP = 20_000


def _journal_counts(extra_args: list, hours: int, skip_err_priority: bool = False):
    """Count journal messages per unit for the last N hours.
    Returns (counts, parsed, warning, failure). `failure` is non-empty if
    journalctl itself failed."""
    rc, raw = _run(
        "failed_units",
        ["journalctl", "--since", "%d hours ago" % hours,
         "--no-pager", "-q", "-o", "json",
         "--output-fields=_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,PRIORITY",
         *extra_args],
        timeout=60, truncate=False)
    if rc != 0:
        return Counter(), 0, "", "journalctl failed (rc=%d): %s" % (rc, raw[:500])
    # journalctl can exit 0 while warning on stderr (e.g. no permission to read
    # the journal). Surface that instead of reporting a false "all clear".
    warning = ""
    if "\n[stderr]\n" in raw:
        raw, _, err = raw.partition("\n[stderr]\n")
        warning = "WARNING from journalctl (result may be incomplete): %s" % err.strip()[:300]
    counts = Counter()
    parsed = 0
    for line in raw.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue
        parsed += 1
        if skip_err_priority:
            try:
                if int(e.get("PRIORITY", 6)) <= 3:  # already counted as error-level
                    continue
            except (TypeError, ValueError):
                pass
        counts[e.get("_SYSTEMD_UNIT") or e.get("SYSLOG_IDENTIFIER") or "unknown"] += 1
    return counts, parsed, warning, ""


def _top(counts: Counter) -> str:
    return "\n".join("%6d  %s" % (n, u) for u, n in counts.most_common(10))


@mcp.tool()
def failed_units(hours: int = 24) -> str:
    """Report failed systemd units AND per-unit counts of problem messages in the
    journal over the last N hours (1-168): (1) messages logged at error level
    or worse, (2) lower-priority messages whose TEXT looks like an error (some
    programs print 'error:' at info priority).
    'No failed units' does not mean 'no problems'."""
    hours = max(1, min(int(hours), 168))
    rc, failed = _run("failed_units",
                     ["systemctl", "--failed", "--no-legend", "--no-pager", "--plain"])
    if rc != 0:
        result = "Could not list failed units (rc=%d):\n%s\n" % (rc, failed.strip())
    else:
        result = "Failed units:\n%s\n" % (failed.strip() or "none")

    notes = []

    # (1) messages the program or journal labelled as errors (priority <= 3)
    errs, _, warn1, fail1 = _journal_counts(["-p", "err"], hours)
    if fail1:
        return result + "\n" + fail1
    if warn1:
        notes.append(warn1)
    if errs:
        result += "\nError-level messages, last %dh (top 10):\n%s\n" % (hours, _top(errs))
    elif warn1:
        result += "\nCould not read error-level messages.\n"
    else:
        result += "\nNo error-level journal messages in the last %dh.\n" % hours

    # (2) lower-priority messages that read like errors (heuristic).
    # journalctl --grep is case-insensitive here and filters server-side.
    texts, parsed, warn2, fail2 = _journal_counts(
        ["--grep", TEXT_ERROR_PATTERN, "--case-sensitive=no",
         "-n", str(TEXT_MATCH_CAP)],
        hours, skip_err_priority=True)
    if fail2:
        notes.append("Text search failed: " + fail2)
    else:
        if warn2 and warn2 not in notes:
            notes.append(warn2)
        if texts:
            result += ("\nLower-priority messages that look like errors, last %dh "
                       "(top 10; heuristic, may include false positives):\n%s\n"
                       % (hours, _top(texts)))
        elif not warn1 and not warn2:
            result += "\nNo error-like text in lower-priority messages.\n"
        if parsed >= TEXT_MATCH_CAP:
            notes.append("Text search hit the %d-message cap; counts are for the "
                         "most recent matches only." % TEXT_MATCH_CAP)
    return result + ("\n" + "\n".join(notes) if notes else "")


if __name__ == "__main__":
    mcp.run()
