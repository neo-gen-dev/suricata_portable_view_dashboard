# Suricata Host-Focused IDS Web Dashboard

A lightweight, dependency-free Python dashboard that reads Suricata EVE JSON and displays recent alerts and network events in a browser. Suricata is primarily a network IDS/IPS/NSM engine; when its sensor observes traffic for one host, this project provides a host-focused view rather than a traditional file-integrity HIDS.

## Features

- Alert counts, priorities, event types, top sources and destinations
- Recent DNS, HTTP, TLS and alert activity
- Correct priority mapping: `1 = high`, `2 = medium`, `3 = low`
- Read-only API with raw EVE records excluded
- No third-party Python packages
- Sanitized demonstration data included

## Architecture

```text
Browser -> Python dashboard -> /var/log/suricata/eve.json
                                  ^
                       Suricata sensor/interface
```

## Quick demo

Requires Python 3.9 or newer.

```bash
git clone https://github.com/YOUR-USERNAME/suricata-host-ids-dashboard.git
cd suricata-host-ids-dashboard
python3 app.py --eve-path examples/eve-sanitized.json
```

Open `http://127.0.0.1:8765`.

## Use with Suricata

Confirm EVE output is enabled and the log exists:

```bash
sudo suricata-update
sudo systemctl restart suricata
ls -l /var/log/suricata/eve.json
python3 app.py
```

If access is denied, use a dedicated unprivileged account and grant it read access through your distribution's Suricata group. Verify the actual owner and group first:

```bash
stat -c '%U %G %a %n' /var/log/suricata/eve.json
```

Custom location and port:

```bash
python3 app.py --eve-path /path/to/eve.json --host 127.0.0.1 --port 8765
```

## Safe browser access

The default binding is local-only. For access from your own devices, prefer **Tailscale** and firewall the service to the private tailnet. For a public portfolio demo, use only `examples/eve-sanitized.json`.

Do not forward port 8765 directly from a home router. This small server intentionally has no authentication, TLS, rate limiting or multi-user authorization. For controlled remote deployment, keep it on `127.0.0.1` behind Caddy or Nginx with HTTPS plus Cloudflare Access, or use Tailscale.

## Privacy

Never commit a real EVE log. Logs may contain internal IP addresses, hostnames, DNS queries, URLs, TLS names, security alerts and other sensitive metadata. Documentation addresses in the included sample use reserved example ranges.

## Limitations

- Intended for small/home-lab monitoring, not as a SIEM replacement
- Reads the latest 2,000 complete lines and returns 100 recent summaries
- No user accounts, audit trail, persistent database or alert notification system
- Python's built-in HTTP server is not a hardened public application server

## Optional systemd service

Review `systemd/suricata-dashboard.service`, adjust paths and group for your distribution, then install it as root. The service binds to localhost and uses systemd hardening options.

## GitHub publishing

Create an empty public repository, replace `YOUR-USERNAME` above, then run:

```bash
git init -b main
git add .
git commit -m "Initial release"
git remote add origin https://github.com/YOUR-USERNAME/suricata-host-ids-dashboard.git
git push -u origin main
```

Enable GitHub secret scanning, push protection, Dependabot and private vulnerability reporting in repository settings. Suggested topics: `suricata`, `ids`, `network-security`, `python`, `eve-json`, `cybersecurity`.

## License

MIT. See [LICENSE](LICENSE).
