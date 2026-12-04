# RHEL Security Auditor MCP

A small read-only MCP server that helps check the state of a RHEL host with an AI agent.
This is a learning project and work in progress. It is not a full security audit
and is not affiliated with Red Hat.

## Tools

| Tool | What it reports | Commands used |
| --- | --- | --- |
| `selinux_status` | SELinux mode and loaded policy | `getenforce`, `sestatus` |
| `selinux_denials` | AVC denials for the last N hours | `ausearch` |
| `firewall_state` | firewalld state and zone configuration | `firewall-cmd` |
| `pending_updates` | Security advisories: counts by severity, list of Critical ones | `dnf updateinfo` |
| `failed_units` | Failed units and error messages per unit | `systemctl`, `journalctl` |

## Design

- No shell: commands are argument lists, run with `shell=False`.
- The model cannot pass command strings. Numbers are clamped, zone names are validated.
- Only read-only commands. Nothing changes services, packages, SELinux or the firewall.
- Executed commands are logged to `~/.local/state/rhel-security-auditor-mcp/audit.jsonl`
  (file mode 600, directory mode 700).

## Requirements

- RHEL 10 (used on 10.2)
- Python 3 and the `mcp` package
- Read access to the audit log for `selinux_denials`

## Run

```sh
python3 -m venv .venv
.venv/bin/pip install mcp
.venv/bin/python rhel_security_auditor.py
```

The server talks over stdio, so normally the MCP client starts it.
I use it with goose: add it as a command-line (stdio) extension with the command
`/path/to/.venv/bin/python /path/to/rhel_security_auditor.py`.

### Audit log access without root

I created an `auditread` group, set `log_group = auditread` in `/etc/audit/auditd.conf`,
added my user to the group and rebooted.
Note that members of this group can read the whole audit log.

## Tests

```sh
.venv/bin/pip install pytest
.venv/bin/python -m pytest
```

The tests replace system commands with fake output, so they do not inspect the host.

## Example prompt

> Check for problems in the last 72 hours using rhel-security-auditor tools only.

## Limitations

- Tool output is sent to the model. With a cloud model, host data leaves the machine.
- Log text can be influenced by others (prompt injection). It is not sanitized yet.
- `selinux_denials` reads only the current `audit.log`.
- The text search in `failed_units` is a heuristic with false positives.
- Tests cover only parsing, input limits, error handling and audit log permissions.

## Plans

- An `auth_failures` tool with input sanitizing
- More tests
