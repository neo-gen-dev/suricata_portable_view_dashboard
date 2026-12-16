import argparse
import collections
import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

APP_DIR = Path(__file__).resolve().parent
DEFAULT_EVE_PATH = Path("/var/log/suricata/eve.json")
READ_LIMIT = 2_000
RECENT_LIMIT = 100
ALLOWED_FILES = {
    "/": "index.html",
    "/index.html": "index.html",
    "/styles.css": "styles.css",
    "/app.js": "app.js",
}


def tail_lines(path, limit, block_size=64 * 1024):
    """Return up to limit complete lines without loading the whole log."""
    with path.open("rb") as log_file:
        log_file.seek(0, 2)
        position = log_file.tell()
        chunks = []
        newline_count = 0
        while position > 0 and newline_count <= limit:
            read_size = min(block_size, position)
            position -= read_size
            log_file.seek(position)
            chunk = log_file.read(read_size)
            chunks.append(chunk)
            newline_count += chunk.count(b"\n")
    return b"".join(reversed(chunks)).splitlines()[-limit:]


def event_summary(event):
    alert = event.get("alert") or {}
    dns = event.get("dns") or {}
    http = event.get("http") or {}
    tls = event.get("tls") or {}
    severity = alert.get("severity")
    if severity == 1:
        risk_level, risk_color = "high", "#ef4444"
    elif severity == 2:
        risk_level, risk_color = "medium", "#f59e0b"
    elif severity == 3:
        risk_level, risk_color = "low", "#eab308"
    else:
        risk_level, risk_color = "informational", "#64748b"
    # Deliberately return only fields used by the UI. Do not expose raw EVE records.
    return {
        "timestamp": event.get("timestamp"),
        "event_type": event.get("event_type", "unknown"),
        "src_ip": event.get("src_ip"),
        "src_port": event.get("src_port"),
        "dest_ip": event.get("dest_ip"),
        "dest_port": event.get("dest_port"),
        "proto": event.get("proto"),
        "app_proto": event.get("app_proto"),
        "severity": severity,
        "signature": alert.get("signature"),
        "category": alert.get("category"),
        "query": dns.get("rrname"),
        "hostname": http.get("hostname") or tls.get("sni"),
        "risk_level": risk_level,
        "risk_color": risk_color,
    }


def build_stats(eve_path):
    if not eve_path.exists():
        raise FileNotFoundError(f"Suricata log not found: {eve_path}")
    if not eve_path.is_file():
        raise OSError(f"Suricata log is not a regular file: {eve_path}")
    events, malformed_lines = [], 0
    for raw_line in tail_lines(eve_path, READ_LIMIT):
        if not raw_line.strip():
            continue
        try:
            event = json.loads(raw_line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            malformed_lines += 1
            continue
        if isinstance(event, dict):
            events.append(event)
        else:
            malformed_lines += 1
    event_types = collections.Counter(e.get("event_type", "unknown") for e in events)
    sources = collections.Counter(e["src_ip"] for e in events if e.get("src_ip"))
    destinations = collections.Counter(e["dest_ip"] for e in events if e.get("dest_ip"))
    alerts = [e for e in events if e.get("event_type") == "alert"]
    return {
        "sample_size": len(events),
        "read_limit": READ_LIMIT,
        "alert_count": len(alerts),
        "latest_timestamp": events[-1].get("timestamp") if events else None,
        "event_types": event_types.most_common(),
        "top_sources": sources.most_common(8),
        "top_destinations": destinations.most_common(8),
        "malformed_lines": malformed_lines,
        "recent_events": [event_summary(e) for e in reversed(events[-RECENT_LIMIT:])],
    }


class SuricataHandler(BaseHTTPRequestHandler):
    eve_path = DEFAULT_EVE_PATH

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/events":
            return self.serve_events()
        if path in ALLOWED_FILES:
            return self.serve_static(ALLOWED_FILES[path])
        self.send_error(404, "Not found")

    def serve_events(self):
        try:
            self.send_json(build_stats(self.eve_path))
        except (FileNotFoundError, PermissionError, OSError) as error:
            self.send_json({"error": str(error)}, status=500)
        except Exception as error:
            self.log_error("Unexpected error: %s", error)
            self.send_json({"error": "Unexpected error while reading events"}, status=500)

    def serve_static(self, filename):
        file_path = APP_DIR / filename
        try:
            content = file_path.read_bytes()
        except OSError:
            self.send_error(404, "Not found")
            return
        content_type = mimetypes.guess_type(file_path.name)[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'")
        self.end_headers()
        self.wfile.write(content)

    def send_json(self, payload, status=200):
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)


def run():
    parser = argparse.ArgumentParser(description="Small Suricata EVE dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--eve-path", type=Path, default=DEFAULT_EVE_PATH)
    args = parser.parse_args()
    SuricataHandler.eve_path = args.eve_path
    server = ThreadingHTTPServer((args.host, args.port), SuricataHandler)
    print(f"Suricata dashboard: http://{args.host}:{args.port}")
    print(f"Reading events from: {args.eve_path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard")
    finally:
        server.server_close()


if __name__ == "__main__":
    run()
