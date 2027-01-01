# Security Policy — `clotwall`

## Scope & Guarantees

- The control HTTP API (`/status`, `/metrics`, `/api/ban`, `/api/unban`) binds to loopback (`127.0.0.1`) by default.
- Hardened systemd unit (`packaging/clotwall.service`) enables `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryMax=64M`, `CPUQuota=20%`, and minimal capabilities `CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_READ_SEARCH`.
- `cw_core` declares `caps: []` and uses linear-time DFA matching (`regex` package) to eliminate catastrophic backtracking (ReDoS).

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories** on this repository:
`https://github.com/tedin7/clotwall/security/advisories/new`

Include:
- Affected version / commit SHA
- Minimal reproduction steps or test case
- Expected vs. actual behavior and impact assessment

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.

## Supported Versions

Only the latest release tag (`v0.1.0`) and `main` branch receive security fixes.
