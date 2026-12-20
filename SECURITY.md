# Security Policy

## Reporting a vulnerability

Please report security issues **privately** via GitHub Security Advisories:

1. Open the repository's **Security** tab.
2. Click **Report a vulnerability** (private vulnerability reporting is enabled for this repository).
3. Describe the issue, affected version/commit, and reproduction steps.

Do not open a public issue with exploit details before a fix is available.

**Never include in a report:** real server hostnames/IP addresses, SSH keys, passwords, tokens, or unredacted production logs. Use redacted samples (`vpslv-core scan <alias> --redact --out ...`).

## Scope

This project is a read-only VPS/VDS audit tool:

- Go core (`core/`): SSH transport, probes, parsers, rule engine, redaction, CLI.
- Qt UI (`ui/`, planned): native desktop frontend.
- Rules and explanation templates (`core/internal/rules/rules.json`).

Security-relevant issues include:

- command injection or bypass of the read-only command whitelist;
- storing or leaking SSH keys/passwords or log data;
- incorrect redaction of sensitive data;
- remote code execution or local privilege escalation through the core/UI IPC;
- false-negative security findings that require urgent attention.

## Project security measures

- `main` is protected: no direct pushes, no force pushes, no branch deletion; PRs require CI and linear history.
- Secret scanning and push protection are enabled; do not commit secrets.
- Dependabot alerts and security updates are enabled; CodeQL default setup is enabled.
- GitHub Actions: workflows use a read-only `GITHUB_TOKEN`, allowed actions are restricted, and actions must be pinned to a full commit SHA.
- `.opencode/` is a local knowledge base and is excluded from version control.
- The MVP performs only read-only SSH commands; it never modifies the remote server.

## Supported versions

Only the latest commit on `main` is supported. This is a pet project; fixes are provided on a best-effort basis.
