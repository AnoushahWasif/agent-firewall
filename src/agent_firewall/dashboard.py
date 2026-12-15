"""A local web page: the calls waiting for a person, and the latest decisions.

    python -m agent_firewall --config firewall.toml --dashboard      (http://127.0.0.1:8765)

Standard library only. Everything it shows can come from an attacker (tool names, reasons,
the arguments of a waiting email), so every value is HTML-escaped and the page runs no
scripts at all. It listens on loopback only and refuses any request whose Host header isn't
its own address, so a web page can't reach it by pointing a hostname at 127.0.0.1.
"""

import hmac
import html
import json
import secrets
from collections import Counter
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

from agent_firewall.approvals import Approvals
from agent_firewall.audit import anchored_at, verify

RECENT = 50
HEADERS = {
    # No scripts, no frames, nothing fetched from anywhere: the page is text and a stylesheet.
    "Content-Security-Policy": (
        "default-src 'none'; style-src 'self'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}

STYLE = """
body { font: 15px/1.5 system-ui, sans-serif; margin: 2rem auto; max-width: 70rem; padding: 0 1rem;
       color: #1d1d1f; background: #fff; }
h1 { font-size: 1.4rem; } h2 { font-size: 1.1rem; margin-top: 2rem; }
table { border-collapse: collapse; width: 100%; }
th, td { text-align: left; padding: .35rem .6rem; vertical-align: top;
         border-bottom: 1px solid #ddd; }
form { display: inline; margin-right: .3rem; }
pre { white-space: pre-wrap; word-break: break-word; margin: 0; font-size: .85rem; }
.BLOCK, .DENIED, .TIMEOUT { color: #b00020; } .ASK { color: #8a5a00; } .ALLOW { color: #1b6e2b; }
.ok { color: #1b6e2b; } .broken { color: #b00020; font-weight: 600; }
@media (prefers-color-scheme: dark) {
  body { color: #e8e8ea; background: #161618; } th, td { border-color: #333; }
  .BLOCK, .DENIED, .TIMEOUT { color: #ff6b81; } .ASK { color: #f0b35a; }
  .ALLOW, .ok { color: #6fd38a; }
}
"""


@dataclass
class Sources:
    audit_log: Path | None
    approvals: Approvals | None
    audit_head: Path | None = None


def e(value: object) -> str:
    return html.escape(str(value), quote=True)


def recent_decisions(path: Path, limit: int = RECENT) -> list[dict]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            rows.append(entry)
    return list(reversed(rows))


def head_status(log: Path, head_file: Path) -> str:
    """A cut or rewritten log still has an intact chain: only the saved head shows it."""
    try:
        saved = head_file.read_text(encoding="utf-8").strip()
    except OSError:
        return ", <span class='broken'>no saved head to check against</span>"
    if anchored_at(log, saved) is None:
        return ", <span class='broken'>saved head missing: lines cut or log rewritten</span>"
    return ", <span class='ok'>holds the saved head</span>"


def render(sources: Sources, token: str = "") -> str:
    parts = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        "<meta http-equiv='refresh' content='5'>",
        "<title>agent-firewall</title><link rel='stylesheet' href='/style.css'></head><body>",
        "<h1>agent-firewall</h1>",
    ]

    parts.append("<h2>Waiting for you</h2>")
    waiting = sources.approvals.waiting() if sources.approvals else []
    if not sources.approvals:
        parts.append("<p>Approvals aren't set up in this config: calls marked ask are refused.</p>")
    elif not waiting:
        parts.append("<p>Nothing is waiting.</p>")
    else:
        asked_by = any(r.client for r in waiting)
        parts.append(
            "<table><tr><th>Id</th>"
            + ("<th>Client</th>" if asked_by else "")
            + "<th>Tool</th><th>Why</th><th>Arguments</th><th></th></tr>"
        )
        for r in waiting:
            arguments = json.dumps(r.arguments, ensure_ascii=False, indent=2)
            buttons = "".join(
                f"<form method='post' action='/answer'>"
                f"<input type='hidden' name='token' value='{e(token)}'>"
                f"<input type='hidden' name='id' value='{e(r.id)}'>"
                f"<button name='decision' value='{choice}'>{label}</button></form>"
                for choice, label in (("approve", "Approve"), ("deny", "Deny"))
            )
            parts.append(
                f"<tr><td><code>{e(r.id)}</code></td>"
                + (f"<td>{e(r.client or '')}</td>" if asked_by else "")
                + f"<td>{e(r.tool)}</td>"
                f"<td>{e(r.rule)}: {e(r.reason)}</td><td><pre>{e(arguments)}</pre></td>"
                f"<td>{buttons if token else ''}</td></tr>"
            )
        parts.append("</table>")

    parts.append("<h2>Latest decisions</h2>")
    if not sources.audit_log or not sources.audit_log.exists():
        parts.append("<p>No audit log yet.</p>")
    else:
        check = verify(sources.audit_log)
        status = (
            f"<span class='ok'>chain intact, {check.lines} lines</span>"
            if check.ok
            else f"<span class='broken'>chain broken at line {e(check.broken_at)}</span>"
        )
        if check.ok and sources.audit_head is not None:
            status += head_status(sources.audit_log, sources.audit_head)
        rows = recent_decisions(sources.audit_log)
        counts = Counter(r.get("verdict") for r in rows)
        summary = ", ".join(f"{e(v)} {n}" for v, n in sorted(counts.items(), key=str))
        parts.append(f"<p>{status}. Last {len(rows)}: {summary or 'none'}.</p>")
        # Only HTTP clients on the older, session-based protocol have one (see audit.py).
        sessions = any("session" in r for r in rows)
        # Only when the config gives each HTTP client its own token.
        clients = any("client" in r for r in rows)
        parts.append(
            "<table><tr>"
            + ("<th>Client</th>" if clients else "")
            + ("<th>Session</th>" if sessions else "")
            + "<th>Stage</th><th>Tool</th><th>Verdict</th><th>Rule</th><th>Reason</th></tr>"
        )
        for r in rows:
            verdict = str(r.get("verdict", ""))
            css = verdict if verdict in ("ALLOW", "ASK", "BLOCK") else str(r.get("rule", ""))
            client = f"<td>{e(r.get('client', ''))}</td>" if clients else ""
            session = f"<td><code>{e(r.get('session', ''))}</code></td>" if sessions else ""
            parts.append(
                f"<tr>{client}{session}"
                f"<td>{e(r.get('stage', ''))}</td><td>{e(r.get('tool', ''))}</td>"
                f"<td class='{e(css)}'>{e(verdict)}</td><td>{e(r.get('rule', ''))}</td>"
                f"<td>{e(r.get('reason', ''))}</td></tr>"
            )
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)


MAX_FORM = 1024  # bytes: an id, a choice and a token


def make_handler(sources: Sources, allowed_hosts: set[str], token: str):
    origins = {f"http://{host}" for host in allowed_hosts}

    class Handler(BaseHTTPRequestHandler):
        timeout = 10  # seconds per socket read: a client can't hold a thread by sending slowly
        server_version = "agent-firewall"
        sys_version = ""

        def send(self, status: HTTPStatus, body: str, content_type: str) -> None:
            data = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(data)

        def host_ok(self) -> bool:
            # DNS rebinding: a hostname the attacker controls can resolve to 127.0.0.1, but the
            # browser still sends that hostname in Host. Only our own address is answered.
            if self.headers.get("Host", "") in allowed_hosts:
                return True
            self.send(HTTPStatus.MISDIRECTED_REQUEST, "wrong host", "text/plain; charset=utf-8")
            return False

        def do_GET(self) -> None:  # noqa: N802 - the name http.server calls
            if not self.host_ok():
                return
            if self.path == "/":
                self.send(HTTPStatus.OK, render(sources, token), "text/html; charset=utf-8")
            elif self.path == "/style.css":
                self.send(HTTPStatus.OK, STYLE, "text/css; charset=utf-8")
            else:
                self.send(HTTPStatus.NOT_FOUND, "not found", "text/plain; charset=utf-8")

        def refuse(self, status: HTTPStatus, why: str) -> None:
            self.send(status, why, "text/plain; charset=utf-8")

        def read_form(self) -> dict[str, list[str]] | None:
            """The form, read before anything is refused: closing with a body unread makes
            Windows reset the connection, and the browser then shows an error, not the reason
            (#69). Only a body over the cap is left unread, since it may be any size."""
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_FORM:
                self.refuse(HTTPStatus.BAD_REQUEST, "bad length")
                return None
            try:
                body = self.rfile.read(length)
            except TimeoutError:
                self.close_connection = True  # sent less than it promised
                return None
            return parse_qs(body.decode("utf-8", "replace"))

        def do_POST(self) -> None:  # noqa: N802 - the name http.server calls
            """An answer from the page. Any web site can make a browser post a form to
            127.0.0.1, so it must carry the token only our own page knows, and come from our
            own origin when the browser says where it comes from."""
            form = self.read_form()
            if form is None or not self.host_ok():
                return
            if self.path != "/answer" or sources.approvals is None:
                return self.refuse(HTTPStatus.NOT_FOUND, "not found")
            origin = self.headers.get("Origin")
            if origin is not None and origin not in origins:
                return self.refuse(HTTPStatus.FORBIDDEN, "wrong origin")
            sent = form.get("token", [""])[0]
            if not hmac.compare_digest(sent.encode(), token.encode()):
                return self.refuse(HTTPStatus.FORBIDDEN, "bad token: reload the page")
            decision = form.get("decision", [""])[0]
            if decision not in ("approve", "deny"):
                return self.refuse(HTTPStatus.BAD_REQUEST, "approve or deny")
            try:
                sources.approvals.answer(form.get("id", [""])[0], approve=decision == "approve")
            except ValueError:
                return self.refuse(HTTPStatus.BAD_REQUEST, "bad id")
            except (LookupError, FileExistsError):
                return self.refuse(HTTPStatus.CONFLICT, "already answered or timed out")
            self.send_response(HTTPStatus.SEE_OTHER)
            self.send_header("Location", "/")
            self.send_header("Content-Length", "0")
            for name, value in HEADERS.items():
                self.send_header(name, value)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            pass  # the firewall's stdout/stderr aren't the place for page requests

    return Handler


def serve(sources: Sources, port: int = 8765) -> ThreadingHTTPServer:
    """A server on 127.0.0.1:`port` (0 picks a free one); call serve_forever() on it."""
    server = ThreadingHTTPServer(("127.0.0.1", port), BaseHTTPRequestHandler)
    actual = server.server_address[1]
    hosts = {f"127.0.0.1:{actual}", f"localhost:{actual}"}
    # Made fresh each start, only ever put in our own page: proof a form came from it.
    server.RequestHandlerClass = make_handler(sources, hosts, secrets.token_urlsafe(32))
    return server
