# Security policy

Please do not publish exploitable vulnerabilities or real network logs in a public issue. Report a vulnerability privately with GitHub's **Security > Report a vulnerability** feature. If private reporting is not enabled, open an issue asking the maintainer to enable it without disclosing technical details.

This project has no authentication or TLS. Bind to `127.0.0.1` by default and use Tailscale, Cloudflare Access, or an authenticated HTTPS reverse proxy for remote access.
