#!/usr/bin/env python3
"""Black-box security probe: starts a throwaway hub (plain HTTP, local only) and checks
unauthenticated access, CSRF, role enforcement, stored XSS / header injection, recipient
caps, path tricks, oversized bodies, security headers and log hygiene on every UI route.

Usage: cargo build -p notifywizard && python3 scripts/blackbox_probe.py [repo root]
"""
import base64, os, re, subprocess, sys, tempfile, time, urllib.parse, urllib.request

ROOT = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
import e2e_smoke as E  # noqa: E402

EXE = os.path.join(ROOT, "target", "debug", "notifywizard")
FAILS = []


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f" -- {detail}"))
    if not ok:
        FAILS.append(name)


def raw(base, method, path, body=None, headers=None):
    req = urllib.request.Request(base + path, data=body, method=method, headers=headers or {})
    opener = urllib.request.build_opener(E.NoRedirect)
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, r.headers, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read().decode("utf-8", "replace")


def login(b, email, pw):
    st, html, url = b.post("/login", {"email": email, "password": pw})
    m = re.search(r'id="secret"[^>]*value="([A-Za-z2-7=]+)"', html)
    st, html, url = b.post("/login/totp", {"code": E.totp(m.group(1))})
    if not url.endswith(":%d/" % port) and not url.endswith("/"):
        time.sleep(31 - time.time() % 30)
        st, html, url = b.post("/login/totp", {"code": E.totp(m.group(1))})
    return url


work = tempfile.mkdtemp(prefix="bb-")
port = E.free_port()
base = f"http://127.0.0.1:{port}"
token = base64.urlsafe_b64encode(os.urandom(24)).decode().rstrip("=")
env = dict(os.environ, NOTIFYWIZARD_PUBLIC_URL=base, NOTIFYWIZARD_MASTER_KEYS="k1:" + base64.b64encode(os.urandom(32)).decode(),
           NOTIFYWIZARD_DATA_DIR=os.path.join(work, "d"), NOTIFYWIZARD_BIND=f"127.0.0.1:{port}",
           NOTIFYWIZARD_SETUP_TOKEN=token, NOTIFYWIZARD_INSECURE_COOKIES="1", RUST_LOG="info")
logf = open(os.path.join(work, "hub.log"), "wb")
proc = subprocess.Popen([EXE, "hub"], env=env, stdout=logf, stderr=subprocess.STDOUT)
try:
    def up():
        try:
            return raw(base, "GET", "/healthz")[0] == 200
        except OSError:
            return False
    E.wait_for(up, 30, what="hub")
    admin = E.Browser(base)
    admin.get("/setup")
    admin.post("/setup", {"setup_token": token, "display_name": "Admin", "email": "admin@example.com",
                          "password": "Correct-Horse-9-Battery", "password_confirm": "Correct-Horse-9-Battery", "workspace": "BB"})
    check("admin login", login(admin, "admin@example.com", "Correct-Horse-9-Battery") == base + "/")

    src = open(os.path.join(ROOT, "crates/hub/src/web/mod.rs")).read()
    pairs = re.findall(r'\.route\("([^"]+)",\s*([^\n]+)', src)
    public = {"/setup", "/login", "/login/totp", "/healthz", "/static/app.css", "/static/icons/{file}", "/auth/oidc/start",
              "/invite/{token}", "/webhooks/resend/{ws_id}"}
    fill = lambda p: re.sub(r"\{[^}]+\}", "x", p)
    # 1. unauthenticated access
    for path, handlers in pairs:
        if path in public:
            continue
        for m in ("get", "post"):
            if m + "(" not in handlers:
                continue
            st, h, body = raw(base, m.upper(), fill(path), b"" if m == "post" else None,
                              {"Content-Type": "application/x-www-form-urlencoded", "Origin": base} if m == "post" else {})
            ok = st in (303, 302, 401, 403, 404, 405) and (st != 200)
            if st in (302, 303):
                ok = "/login" in (h.get("Location") or "")
            check(f"unauth {m.upper()} {path} denied", ok, f"{st} {h.get('Location')}")

    # 2. CSRF: authenticated POST without token / with foreign Origin
    cookie = "; ".join(f"{c.name}={c.value}" for c in admin.jar)
    for path, handlers in pairs:
        if path in public or "post(" not in handlers or path in ("/logout",):
            continue
        for label, hdr, data in (("no-token", {"Origin": base}, b"a=1"),
                                 ("foreign-origin", {"Origin": "https://evil.example"}, ("_csrf=" + (admin.csrf or "")).encode())):
            hdr = dict(hdr, Cookie=cookie, **{"Content-Type": "application/x-www-form-urlencoded"})
            st, _, _ = raw(base, "POST", fill(path), data, hdr)
            check(f"csrf {label} POST {path} rejected", st in (400, 403, 404, 422), st)

    # 3. stored XSS / injection via recipient lists
    xss = '<script>alert(1)</script>"><img src=x onerror=alert(2)>'
    admin.get("/recipient-lists/new")
    st, html, _ = admin.post("/recipient-lists", {"name": xss, "emails": "a@example.com\nb@example.com"})
    st, html, _ = admin.get("/recipient-lists")
    check("recipient list name escaped", "<script>alert(1)" not in html and "onerror=alert(2)>" not in html.replace("&gt;", ">") or "&lt;script&gt;" in html, html[:200])
    check("no raw script in list page", "<script>alert(1)</script>" not in html)
    admin.get("/recipient-lists/new")
    st, html, _ = admin.post("/recipient-lists", {"name": "inj", "emails": "x@example.com\r\nBcc: victim@example.com"})
    check("header-injection email rejected", "flash-error" in html or "invalid" in html.lower(), st)
    admin.get("/recipient-lists/new")
    big = "\n".join(f"u{i}@example.com" for i in range(1500))
    st, html, _ = admin.post("/recipient-lists", {"name": "big", "emails": big})
    check("recipient list cap enforced", "flash-error" in html or "1000" in html, st)

    # 4. Resend destination: CRLF in sender / reply-to
    admin.get("/destinations/new?kind=resend")
    st, html, _ = admin.post("/destinations", {"kind": "resend", "name": "r", "from": "A <a@example.com>\r\nBcc: v@example.com",
                                                "to": "b@example.com", "enabled": "1", "recipients_mode": "manual"})
    check("resend CRLF sender rejected", "flash-error" in html or "valid sender" in html, st)

    # 5. path tricks
    for p in ("/recipient-lists/..%2f..%2fsettings", "/recipient-lists/%00", "/destinations/" + "a" * 5000,
              "/newsletters/x/runs/..%2f..%2f/preview", "/templates/builtin/..%2f..%2fetc%2fpasswd/preview.html"):
        st, html, _ = admin.get(p)
        check(f"path trick {p[:50]} handled", st in (400, 404, 414, 303) or (st == 200 and "root:" not in html), st)

    # 6. oversized body
    try:
        st, _, _ = raw(base, "POST", "/recipient-lists", b"a=" + b"x" * (3 * 1024 * 1024),
                       {"Cookie": cookie, "Origin": base, "Content-Type": "application/x-www-form-urlencoded"})
    except OSError:
        st = 413  # connection closed before the body was read
    check("oversized body rejected", st in (400, 403, 413), st)

    # 7. security headers on new pages
    for p in ("/resend", "/recipient-lists", "/settings", "/rules/new"):
        st, h, body = raw(base, "GET", p, None, {"Cookie": cookie})
        csp = h.get("Content-Security-Policy") or ""
        check(f"headers {p}", "script-src" in csp and "'unsafe-inline'" not in csp.split("script-src")[1].split(";")[0]
              and h.get("X-Frame-Options") in ("DENY", "SAMEORIGIN") or "frame-ancestors 'none'" in csp, csp)
    st, _, body = raw(base, "GET", "/resend", None, {"Cookie": cookie})
    check("/resend without key degrades", st == 200, st)

    # 8. viewer role cannot mutate
    admin.get("/members")
    st, html, _ = admin.post("/members/invite", {"email": "viewer@example.com", "role": "viewer"})
    import html as H; m = re.search(r"(/invite/[A-Za-z0-9_-]+)", H.unescape(html))
    if m:
        v = E.Browser(base)
        v.get(m.group(1))
        v.post(m.group(1), {"display_name": "V", "password": "Viewer-Pass-123-x", "password_confirm": "Viewer-Pass-123-x"})
        check("viewer login", login(v, "viewer@example.com", "Viewer-Pass-123-x") == base + "/")
        v.get("/")
        for p, f in (("/recipient-lists", {"name": "v", "emails": "a@example.com"}), ("/resend/webhook", {}),
                     ("/settings/health", {"enabled": "1"}), ("/destinations", {"kind": "apprise", "name": "v", "url": "json://1.1.1.1"}),
                     ("/settings", {"brand": "pwn"})):
            st, html, url = v.post(p, f)
            check(f"viewer POST {p} denied", st in (403, 404) or "flash-error" in html, f"{st} {url}")
    else:
        check("invite link produced", False, html[:300])

    logs = open(os.path.join(work, "hub.log"), errors="replace").read()
    check("no secrets/passwords in hub log", "Correct-Horse" not in logs and "Viewer-Pass" not in logs)
finally:
    proc.terminate()
    proc.wait(10)
    import shutil
    shutil.rmtree(work, ignore_errors=True)
print(f"\n{len(FAILS)} failures")
sys.exit(1 if FAILS else 0)
