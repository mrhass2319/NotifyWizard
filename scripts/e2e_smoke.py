#!/usr/bin/env python3
"""End-to-end smoke test for NotifyWizard (hub + connector).

Exercises the full pipeline with the real binaries and no external services:

  Sonarr-style webhook -> connector -> hub (rules) -> Apprise json:// -> local sink

Steps:
  1. Builds the single `notifywizard` executable (`cargo build -p notifywizard`) and runs
     `notifywizard hub` / `notifywizard connector` (or `--bin <path>` for a prebuilt one).
  2. Starts a local HTTP JSON sink (records POSTs) on a free port.
  3. Starts the hub with a throwaway data dir / master key / setup token, completes
     /setup and signs in with password + TOTP enrolment (TOTP computed here, RFC 6238).
  4. Enables private targets (approves 127.0.0.1:<sink port>), creates a `json://`
     destination pointing at the sink and a match-everything rule.
  5. Creates a connector enrollment, starts the connector, waits for it to enroll,
     creates a Sonarr source (webhook on, generated credentials, polling off).
  6. Waits for the connector to pick up the source (restarting it if needed), then
     POSTs a Sonarr v4 "Download" and a "Test" webhook with HTTP Basic auth.
  7. Asserts: the sink receives sensible notifications; /deliveries shows
     `accepted`; the destination "Send test" button works; wrong Basic auth -> 401;
     re-sending the same webhook is de-duplicated (one delivery).
  8. Asserts the hub and connector data dirs contain none of the secrets or event
     strings in plaintext.
  9. With --apprise: also creates an "Other app" source with the Apprise and ntfy
     ingest enabled and sends through the real Python `apprise` library
     (`pip install apprise`): apprise:// (API v2 header, v1 path, method=json),
     json:// to /notify/KEY and ntfy:// with token auth; each must be accepted
     by the connector and arrive at the sink.

Usage (from anywhere; Python 3.9+, stdlib only):

    python3 scripts/e2e_smoke.py            # build, run, clean up
    python3 scripts/e2e_smoke.py --no-build # reuse existing target/debug binaries
    python3 scripts/e2e_smoke.py --keep     # keep the work dir (data + logs)
    python3 scripts/e2e_smoke.py --apprise  # also test with the real Python apprise library

Scratch data lives in a temporary directory under `<target dir>/e2e-smoke/`.
Exit status is 0 when every check passes, 1 otherwise. All processes started by the
script are terminated and the work directory is removed on exit (unless --keep).
"""

import argparse
import base64
import hashlib
import hmac
import http.cookiejar
import http.server
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from html import unescape

# Client TLS context for --tls runs: trusts ONLY the CAs loaded into it (hub +
# connector internal CAs), TLS 1.3 only, hostname verification on.
SSL_CTX = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
if ssl.HAS_TLSv1_3:
    SSL_CTX.minimum_version = ssl.TLSVersion.TLSv1_3

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "crates", "adapters", "tests", "fixtures")

ADMIN_EMAIL = "admin@example.com"
ADMIN_PASSWORD = "correct-horse-battery-staple"
FAKE_API_KEY = "e2eapikey0123456789abcdefSECRET"
EVENT_TITLE = "Severance"
EPISODE_TITLE = "Who Is Alive?"


# ---- helpers -------------------------------------------------------------------

def log(msg):
    print(f"[e2e] {msg}", flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def totp(secret_b32, at=None, step=30, digits=6):
    """RFC 6238 TOTP (HMAC-SHA1)."""
    s = secret_b32.strip().replace(" ", "").upper()
    s += "=" * (-len(s) % 8)
    key = base64.b32decode(s)
    counter = int((time.time() if at is None else at) // step)
    mac = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def wait_for(pred, timeout, interval=0.5, what="condition"):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {what}")


def hidden(html, name):
    m = re.search(r'name="%s"\s+value="([^"]*)"' % re.escape(name), html)
    return unescape(m.group(1)) if m else None


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


class Browser:
    """Minimal cookie-keeping form client for the hub UI (follows redirects manually)."""

    def __init__(self, base):
        self.base = base
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar), NoRedirect, urllib.request.HTTPSHandler(context=SSL_CTX)
        )
        self.csrf = None

    def _do(self, req):
        try:
            with self.opener.open(req, timeout=60) as r:
                return r.status, r.headers, r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode("utf-8", "replace")

    def _remember_csrf(self, body):
        tok = hidden(body, "_csrf")
        if tok:
            self.csrf = tok

    def get(self, path):
        url = path if path.startswith("http") else self.base + path
        for _ in range(10):
            status, headers, body = self._do(urllib.request.Request(url))
            if status in (301, 302, 303, 307, 308):
                url = urllib.parse.urljoin(url, headers.get("Location"))
                continue
            break
        self._remember_csrf(body)
        return status, body, url

    def post(self, path, fields):
        data = [("_csrf", self.csrf or "")] + (list(fields.items()) if isinstance(fields, dict) else list(fields))
        req = urllib.request.Request(
            self.base + path,
            data=urllib.parse.urlencode(data).encode(),
            headers={"Origin": self.base, "Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        status, headers, body = self._do(req)
        if status in (301, 302, 303):
            return self.get(urllib.parse.urljoin(self.base + path, headers.get("Location")))
        self._remember_csrf(body)
        return status, body, self.base + path


# ---- JSON sink -------------------------------------------------------------------

class Sink:
    def __init__(self):
        self.posts = []
        self.lock = threading.Lock()
        sink = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                try:
                    body = json.loads(raw)
                except ValueError:
                    body = {"_raw": raw.decode("utf-8", "replace")}
                with sink.lock:
                    sink.posts.append({"path": self.path, "body": body})
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def matching(self, needle):
        with self.lock:
            return [p for p in self.posts if needle in json.dumps(p["body"], ensure_ascii=False)]

    def count(self):
        with self.lock:
            return len(self.posts)

    def last(self):
        with self.lock:
            return self.posts[-1] if self.posts else None


# ---- checks ----------------------------------------------------------------------

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    log(f"{'PASS' if ok else 'FAIL'}: {name}{(' -- ' + str(detail)) if detail else ''}")
    return bool(ok)


def require(name, ok, detail=""):
    if not check(name, ok, detail):
        raise RuntimeError(f"cannot continue after failed check: {name}")


def webhook(conn_base, source_id, body, user, password):
    auth = base64.b64encode(f"{user}:{password}".encode()).decode()
    req = urllib.request.Request(
        f"{conn_base}/hooks/{source_id}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Basic {auth}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15, context=SSL_CTX if conn_base.startswith("https") else None) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def tree_hits(root, needles):
    hits = []
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            try:
                with open(p, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            hits += [(p, n) for n in needles if n and n.encode() in data]
    return hits


def apprise_send(url, title, body):
    """Send one notification through the real Python Apprise library.

    Returns (accepted, detail) where detail holds Apprise's log on failure.
    """
    import apprise  # optional dependency, only needed with --apprise

    with apprise.LogCapture(level=apprise.logging.INFO) as logs:
        a = apprise.Apprise()
        if not a.add(url):
            return False, "apprise did not understand the URL"
        ok = a.notify(title=title, body=body)
        detail = logs.getvalue().strip().replace("\n", " | ")
    return bool(ok), "" if ok else detail[-400:]


def apprise_urls(scheme_suffix, port, key):
    """(label, URL) pairs covering the Apprise API, json:// and ntfy:// clients."""
    s = scheme_suffix
    host = f"127.0.0.1:{port}"
    return [
        ("apprise:// API v2 (X-Apprise-Config-ID)", f"apprise{s}://{host}/{key}"),
        ("apprise:// API v1 (/notify/KEY)", f"apprise{s}://{host}/{key}?version=1"),
        ("apprise:// method=json", f"apprise{s}://{host}/{key}?method=json"),
        ("json:// to /notify/KEY", f"json{s}://{host}/notify/{key}"),
        ("ntfy:// token auth", f"ntfy{s}://{key}@{host}/nw-e2e?auth=token"),
    ]


# ---- main ------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="NotifyWizard end-to-end smoke test")
    ap.add_argument("--no-build", action="store_true", help="skip cargo build")
    ap.add_argument("--keep", action="store_true", help="keep the work dir (data + logs)")
    ap.add_argument("--tls", action="store_true",
                    help="run hub and connector with the built-in HTTPS server (internal CA)")
    ap.add_argument("--bin", help="path to a prebuilt notifywizard executable (implies --no-build)")
    ap.add_argument("--apprise", action="store_true",
                    help="also send through the real Python apprise library (pip install apprise)")
    args = ap.parse_args()
    if args.apprise:
        try:
            import apprise  # noqa: F401
        except ImportError:
            sys.exit("--apprise needs the Python apprise library: pip install apprise")
    if args.tls and not ssl.HAS_TLSv1_3:
        sys.exit(f"--tls needs a Python linked against OpenSSL with TLS 1.3 (this one: {ssl.OPENSSL_VERSION})")

    if not args.no_build and not args.bin:
        log("building notifywizard ...")
        subprocess.run(["cargo", "build", "-q", "-p", "notifywizard"], cwd=ROOT, check=True)
    target = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target"))
    exe = os.path.abspath(args.bin) if args.bin else os.path.join(target, "debug", "notifywizard")
    hub_bin = [exe, "hub"]
    conn_bin = [exe, "connector"]

    os.makedirs(os.path.join(target, "e2e-smoke"), exist_ok=True)
    work = tempfile.mkdtemp(prefix="run-", dir=os.path.join(target, "e2e-smoke"))
    procs = []
    sink = None
    try:
        sink = Sink()
        hub_port, conn_port = free_port(), free_port()
        scheme = "https" if args.tls else "http"
        hub_base = f"{scheme}://localhost:{hub_port}" if args.tls else f"http://127.0.0.1:{hub_port}"
        conn_base = f"{scheme}://127.0.0.1:{conn_port}"
        hub_data = os.path.join(work, "hub-data")
        conn_data = os.path.join(work, "connector-data")
        setup_token = base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip("=")
        hub_key = "k1:" + base64.b64encode(os.urandom(32)).decode()
        conn_key = "c1:" + base64.b64encode(os.urandom(32)).decode()

        def start(cmd, env_extra, logname):
            env = dict(os.environ)
            env.update(env_extra)
            env.setdefault("RUST_LOG", "info")
            fh = open(os.path.join(work, logname), "ab")
            p = subprocess.Popen(cmd, env=env, stdout=fh, stderr=subprocess.STDOUT, cwd=work)
            fh.close()
            procs.append(p)
            return p

        def read_log(name):
            with open(os.path.join(work, name), "r", errors="replace") as fh:
                return fh.read()

        log(f"starting hub on {hub_base} (sink on :{sink.port})")
        hub_env = {
            "NOTIFYWIZARD_PUBLIC_URL": hub_base,
            "NOTIFYWIZARD_MASTER_KEYS": hub_key,
            "NOTIFYWIZARD_DATA_DIR": hub_data,
            "NOTIFYWIZARD_BIND": f"127.0.0.1:{hub_port}",
            "NOTIFYWIZARD_SETUP_TOKEN": setup_token,
        }
        if args.tls:
            hub_env["NOTIFYWIZARD_TLS"] = "internal"
        else:
            hub_env["NOTIFYWIZARD_INSECURE_COOKIES"] = "1"
        start(hub_bin, hub_env, "hub.log")
        hub_ca = os.path.join(hub_data, "internal-ca.pem")
        loaded = set()

        def load_ca(path):
            if path in loaded or not os.path.exists(path):
                return path in loaded
            SSL_CTX.load_verify_locations(cafile=path)
            loaded.add(path)
            return True

        def hub_up():
            if args.tls and not load_ca(hub_ca):
                return False
            try:
                with urllib.request.urlopen(hub_base + "/healthz", timeout=2,
                                            context=SSL_CTX if args.tls else None) as r:
                    return r.status == 200
            except Exception:
                return False
        wait_for(hub_up, 30, what="hub /healthz")

        b = Browser(hub_base)

        # -- setup + login (password + TOTP enrolment) --
        st, html, _ = b.get("/setup")
        require("setup page served", st == 200 and 'name="setup_token"' in html, st)
        st, html, url = b.post("/setup", {
            "setup_token": setup_token, "display_name": "E2E Admin", "email": ADMIN_EMAIL,
            "password": ADMIN_PASSWORD, "password_confirm": ADMIN_PASSWORD, "workspace": "E2E",
        })
        require("setup completes", url.endswith("/login") and "Setup complete" in html, f"{st} {url}")
        st, html, url = b.post("/login", {"email": ADMIN_EMAIL, "password": ADMIN_PASSWORD})
        m = re.search(r'id="secret"[^>]*value="([A-Za-z2-7=]+)"', html)
        require("TOTP enrolment page shows secret", url.endswith("/login/totp") and m, f"{st} {url}")
        secret = m.group(1)
        st, html, url = b.post("/login/totp", {"code": totp(secret)})
        if url != hub_base + "/":
            time.sleep(31 - time.time() % 30)  # clock edge: retry in the next window
            st, html, url = b.post("/login/totp", {"code": totp(secret)})
        require("login with password + TOTP", st == 200 and url == hub_base + "/", f"{st} {url}")

        # -- settings: allow the local sink --
        b.get("/settings")
        st, html, _ = b.post("/settings", {
            "brand": "E2E", "send_quota_per_hour": "1000",
            "allow_private_targets": "1", "approved_hosts": f"127.0.0.1:{sink.port}",
        })
        require("settings saved (private targets + approved host)", st == 200 and "flash-error" not in html, st)

        # -- destination --
        b.get("/destinations/new")
        st, html, url = b.post("/destinations", {
            "kind": "apprise", "name": "Local sink",
            "url": f"json://127.0.0.1:{sink.port}/hook", "enabled": "1",
        })
        ids = re.findall(r'/destinations/([A-Za-z0-9_-]+)/test', html)
        require("destination created", st == 200 and ids, f"{st} {url}")
        dest_id = ids[0]

        # -- rule matching everything --
        st, html, _ = b.get("/rules/new")
        sev = re.search(r'name="min_severity">\s*<option value="([^"]+)"', html).group(1)
        st, html, url = b.post("/rules", [
            ("name", "Everything"), ("enabled", "1"), ("min_severity", sev),
            ("destination_ids", dest_id), ("template", "builtin"),
        ])
        require("rule created", st == 200 and url.endswith("/rules") and "Everything" in html, f"{st} {url}")

        # -- connector enrollment --
        b.get("/connections")
        st, html, _ = b.post("/connections/enroll", {"name": "e2e-connector"})
        m = re.search(r'enrollment_token = (?:&quot;|&#34;|")([A-Za-z0-9_-]+)', html)
        require("enrollment token shown", st == 200 and m, st)
        cfg_path = os.path.join(work, "connector.toml")
        with open(cfg_path, "w") as fh:
            fh.write(
                f'hub_url = "{hub_base}"\n'
                f'data_dir = "{conn_data}"\n'
                f'listen = "127.0.0.1:{conn_port}"\n'
                f'enrollment_token = "{m.group(1)}"\n'
            )
            if args.tls:
                fh.write(f'hub_ca_file = "{hub_ca}"\ntls = "internal"\ntls_names = ["127.0.0.1"]\n')
        if args.tls:
            check("enrollment snippet pins the hub CA", "hub_ca = " in unescape(html) and "BEGIN CERTIFICATE" in html)
            _, shtml, _ = b.get("/settings")
            check("settings page shows the CA fingerprint", "HTTPS certificate authority" in shtml)
        conn_env = {"NOTIFYWIZARD_MASTER_KEYS": conn_key}
        log(f"starting connector on {conn_base}")
        start(conn_bin + ["--config", cfg_path], conn_env, "connector.log")

        def enrolled():
            _, h, _ = b.get("/connections/sources/new?app=sonarr")
            sel = re.search(r'name="connector_id" required>(.*?)</select>', h, re.S)
            found = re.findall(r'<option value="([^"]+)"', sel.group(1)) if sel else []
            return found[0] if found else None
        try:
            connector_id = wait_for(enrolled, 30, 1, "connector enrollment")
        except TimeoutError:
            connector_id = None
        require("connector enrolled", connector_id)

        # -- "Other app" source with the Apprise + ntfy ingest (created first so the
        #    connector config snapshot that carries the Sonarr source carries it too) --
        ingest_key = None
        if args.apprise:
            st, html, _ = b.post("/connections/sources", {
                "app": "custom", "name": "Apprise E2E", "connector_id": connector_id,
                "base_url": "http://127.0.0.1:9", "enabled": "1", "apprise_ingest_enabled": "1",
                "ntfy_ingest_enabled": "1", "poll_interval_secs": "300", "generate_ingest": "1",
            })
            creds = {unescape(lbl): unescape(val) for val, lbl in
                     re.findall(r'value="([^"]*)" class="mono" aria-label="([^"]*)"', html)}
            ingest_key = next((v for k, v in creds.items() if k.startswith("Ingest key")), None)
            require("ingest source created; ingest key shown once", st == 200 and ingest_key, st)

        # -- Sonarr source with generated webhook credentials --
        st, html, _ = b.post("/connections/sources", {
            "app": "sonarr", "name": "Sonarr E2E", "connector_id": connector_id,
            "base_url": "http://127.0.0.1:9", "enabled": "1", "webhook_enabled": "1",
            "poll_interval_secs": "300", "api_key": FAKE_API_KEY, "generate_webhook": "1",
        })
        creds = {unescape(lbl): unescape(val) for val, lbl in
                 re.findall(r'value="([^"]*)" class="mono" aria-label="([^"]*)"', html)}
        hook_user, hook_pass = creds.get("Webhook username"), creds.get("Webhook password")
        m = re.search(r'/hooks/([A-Za-z0-9_-]+)', unescape(html))
        require("source created; webhook credentials shown once", st == 200 and hook_user and hook_pass and m, st)
        source_id = m.group(1)

        # -- wait for the connector's config refresh (30 s), restart as fallback --
        def ready():
            return any("webhook endpoint ready" in line and source_id in line
                       for line in read_log("connector.log").splitlines())
        try:
            wait_for(ready, 40, 1, "connector to load the source")
        except TimeoutError:
            log("connector did not pick up the source in time; restarting it")
            p = procs.pop()
            p.terminate()
            p.wait(15)
            start(conn_bin + ["--config", cfg_path], conn_env, "connector.log")
            wait_for(ready, 20, 1, "connector to load the source after restart")
        check("connector loaded the source config", True)
        if args.tls:
            require("connector listener CA exported", load_ca(os.path.join(conn_data, "listener-ca.pem")))

        with open(os.path.join(FIXTURES, "sonarr_download.json")) as fh:
            download = json.load(fh)
        with open(os.path.join(FIXTURES, "sonarr_test.json")) as fh:
            test_ev = json.load(fh)

        # -- Download webhook --
        st = webhook(conn_base, source_id, download, hook_user, hook_pass)
        check("Download webhook accepted by connector", st in (200, 202), f"HTTP {st}")
        try:
            got = wait_for(lambda: sink.matching(EVENT_TITLE), 30, 0.5, "sink notification")
        except TimeoutError:
            got = []
        body = got[0]["body"] if got else {}
        check("sink received the Download notification", got, f"path={got[0]['path'] if got else None}")
        text = json.dumps(body, ensure_ascii=False)
        check("notification has sensible title/body",
              body.get("title") and body.get("message") and EVENT_TITLE in text
              and ("S02E03" in text or "2x03" in text or EPISODE_TITLE in text),
              f"title={body.get('title')!r} message={str(body.get('message'))[:120]!r}")

        # -- Test webhook --
        before = sink.count()
        st = webhook(conn_base, source_id, test_ev, hook_user, hook_pass)
        check("Test webhook accepted by connector", st in (200, 202), f"HTTP {st}")
        try:
            wait_for(lambda: sink.count() > before, 30, 0.5, "test notification")
            last = sink.last()["body"]
            check("sink received the Test notification", True, f"title={last.get('title')!r}")
        except TimeoutError:
            check("sink received the Test notification", False)

        # -- dedupe: same Download again --
        st = webhook(conn_base, source_id, download, hook_user, hook_pass)
        time.sleep(8)
        n = len(sink.matching(EVENT_TITLE))
        check("duplicate webhook is delivered only once", st in (200, 202) and n == 1, f"HTTP {st}, sink hits {n}")

        # -- wrong Basic auth --
        st = webhook(conn_base, source_id, download, hook_user, "wrong-password-0123456789")
        check("wrong Basic auth rejected with 401", st == 401, f"HTTP {st}")

        # -- real Python Apprise clients against the connector ingest --
        apprise_markers = []
        if args.apprise:
            if args.tls:
                # requests (used by apprise) trusts this bundle for the connector listener.
                os.environ["REQUESTS_CA_BUNDLE"] = os.path.join(conn_data, "listener-ca.pem")
            run_id = base64.b32encode(os.urandom(5)).decode().rstrip("=")
            for i, (label, url) in enumerate(apprise_urls("s" if args.tls else "", conn_port, ingest_key)):
                marker = f"NW-E2E-{run_id}-{i}"
                apprise_markers.append(marker)
                ok, detail = apprise_send(url, f"{marker} {label}", f"Body for {label} via python apprise")
                check(f"python apprise {label}: accepted", ok, detail)
                try:
                    wait_for(lambda m=marker: sink.matching(m), 30, 0.5, f"sink delivery for {label}")
                    arrived = True
                except TimeoutError:
                    arrived = False
                check(f"python apprise {label}: delivered to sink", arrived)

        # -- /deliveries --
        st, html, _ = b.get("/deliveries")
        rows = [r for r in re.findall(r"<tr>(.*?)</tr>", html, re.S) if "<td" in r]
        sev_rows = [r for r in rows if EVENT_TITLE in r]
        check("/deliveries lists the Download delivery once, accepted",
              st == 200 and len(sev_rows) == 1 and re.search(r'badge-(?:ok|good)">accepted<', sev_rows[0]),
              f"{len(sev_rows)} matching of {len(rows)} rows")

        # -- destination "Send test" --
        before = sink.count()
        b.get("/destinations")
        st, html, _ = b.post(f"/destinations/{dest_id}/test", {"app": "sonarr"})
        flash = re.search(r'class="flash flash-(\w+)"[^>]*>(.*?)</div>', html, re.S)
        try:
            wait_for(lambda: sink.count() > before, 15, 0.5, "test-send")
            got_test = True
        except TimeoutError:
            got_test = False
        check("destination Send test works",
              flash and flash.group(1) == "success" and got_test,
              f"flash={(flash.group(1), unescape(flash.group(2)).strip()) if flash else None}, sink={got_test}")

        # -- no plaintext at rest --
        needles = [FAKE_API_KEY, hook_pass, hook_user, EVENT_TITLE, EPISODE_TITLE,
                   f"127.0.0.1:{sink.port}/hook", ADMIN_EMAIL, ingest_key] + apprise_markers
        hits = tree_hits(hub_data, needles) + tree_hits(conn_data, needles)
        check("no plaintext secrets/event strings in data dirs", not hits,
              "; ".join(f"{os.path.relpath(p, work)} contains {n[:16]!r}" for p, n in hits[:6]))
    except Exception as e:  # noqa: BLE001
        check(f"aborted: {e}", False)
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(15)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        if sink:
            sink.server.shutdown()
            sink.server.server_close()
        if any(not ok for _, ok in RESULTS):
            for name in ("hub.log", "connector.log"):
                p = os.path.join(work, name)
                if os.path.exists(p):
                    with open(p, errors="replace") as fh:
                        log(f"--- tail of {name} ---\n{fh.read()[-4000:]}")
        if args.keep:
            log(f"kept work dir {work}")
        else:
            shutil.rmtree(work, ignore_errors=True)

    passed = sum(ok for _, ok in RESULTS)
    log(f"{passed}/{len(RESULTS)} checks passed")
    return 0 if RESULTS and passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
