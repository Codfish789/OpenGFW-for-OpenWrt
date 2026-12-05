# Security Policy

## Supported Versions

Only the latest `main` branch receives active security fixes.

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities (such as packet parser panics, DoS via crafted malformed frames, firewall rule injection, or RPC authorization bypasses).

Instead, report vulnerabilities privately to the repository maintainers via GitHub Security Advisories or email (`codfish@codfish.top`) with:

- Affected component (`opengfwd`, `nfqueue`, `afpacket`, `analyzer/*`, `routing`, `opengfw-ml`, `rpcd`, or `luci-app-opengfw`)
- Minimal reproduction packet capture or configuration
- Expected vs. actual behavior and impact assessment

We aim to acknowledge reports within 72 hours and provide a fix timeline after triage.
