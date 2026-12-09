#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 mupf-dev
# SPDX-License-Identifier: FSL-1.1-ALv2
"""Fake-IdP, -Authorization-Server und -MCP-Server für die Browser-Tests von AIGW-155 (nur Standardbibliothek).

Aufruf: fake-oauth.py PORT

- OIDC-IdP unter /oidc (Admin-Login, ID-Token RS256 mit eigenem Testschlüssel; meldet immer den Nutzer
  ``e155-anna`` an – ohne Gruppen, also Self-Service).
- OAuth-Authorization-Server an der Wurzel (RFC 8414, PKCE S256, ``iss`` in der Antwort, Refresh, Widerruf);
  ``/authorize`` stimmt sofort zu.
- MCP-Server unter /mcp (RFC 9728, 401 mit ``WWW-Authenticate`` ohne gültiges Token; Werkzeug ``whoami``
  liefert das Token, mit dem das Gateway aufruft).
"""
import base64
import hashlib
import json
import secrets
import sys
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
BASE = f"http://127.0.0.1:{PORT}"
OIDC = f"{BASE}/oidc"


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def is_prime(n):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(24):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_prime(c):
            return c


E = 65537
while True:
    P, Q = prime(1024), prime(1024)
    PHI = (P - 1) * (Q - 1)
    if P != Q and PHI % E and (P * Q).bit_length() == 2048:
        break
N = P * Q
D = pow(E, -1, PHI)
KLEN = (N.bit_length() + 7) // 8
DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def rs256(msg):
    t = DIGEST_INFO + hashlib.sha256(msg).digest()
    em = b"\x00\x01" + b"\xff" * (KLEN - len(t) - 3) + b"\x00" + t
    return pow(int.from_bytes(em, "big"), D, N).to_bytes(KLEN, "big")


def jwt(claims):
    head = b64(json.dumps({"alg": "RS256", "kid": "e2e", "typ": "JWT"}).encode())
    body = b64(json.dumps(claims).encode())
    return f"{head}.{body}.{b64(rs256(f'{head}.{body}'.encode()))}"


CODES = {}       # OIDC-Codes
AS_CODES = {}    # Codes des Authorization Servers
VALID = set()    # gültige Access-Tokens (MCP)
REFRESH = {}     # Refresh-Token → Nutzer
COUNT = [0]


def issue(user):
    COUNT[0] += 1
    at, rt = f"at-{user}-{COUNT[0]}", f"rt-{user}-{COUNT[0]}"
    VALID.add(at)
    REFRESH[rt] = user
    return {"access_token": at, "refresh_token": rt, "token_type": "Bearer", "expires_in": 3600, "scope": "repo"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, status, body=None, headers=None):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if body is not None:
            self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, url):
        self.send(302, None, {"location": url})

    def form(self):
        n = int(self.headers.get("content-length") or 0)
        raw = self.rfile.read(n).decode()
        return raw, dict(urllib.parse.parse_qsl(raw))

    def do_GET(self):  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(u.query))
        if u.path == "/oidc/.well-known/openid-configuration":
            return self.send(200, {"issuer": OIDC, "authorization_endpoint": f"{OIDC}/authorize",
                                   "token_endpoint": f"{OIDC}/token", "jwks_uri": f"{OIDC}/jwks",
                                   "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
                                   "id_token_signing_alg_values_supported": ["RS256"]})
        if u.path == "/oidc/jwks":
            return self.send(200, {"keys": [{"kty": "RSA", "kid": "e2e", "use": "sig", "alg": "RS256",
                                             "n": b64(N.to_bytes(KLEN, "big")), "e": b64(E.to_bytes(3, "big"))}]})
        if u.path == "/oidc/authorize":
            code = secrets.token_urlsafe(16)
            CODES[code] = q
            return self.redirect(q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]}))
        if u.path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
            return self.send(200, {"issuer": BASE, "authorization_endpoint": f"{BASE}/authorize",
                                   "token_endpoint": f"{BASE}/token", "revocation_endpoint": f"{BASE}/revoke",
                                   "code_challenge_methods_supported": ["S256"],
                                   "authorization_response_iss_parameter_supported": True,
                                   "scopes_supported": ["repo"]})
        if u.path == "/authorize":
            code = secrets.token_urlsafe(16)
            AS_CODES[code] = q
            return self.redirect(q["redirect_uri"] + "?" + urllib.parse.urlencode(
                {"code": code, "state": q["state"], "iss": BASE}))
        if u.path == "/.well-known/oauth-protected-resource/mcp":
            return self.send(200, {"resource": f"{BASE}/mcp", "authorization_servers": [BASE],
                                   "scopes_supported": ["repo"]})
        return self.send(404, {"error": "not_found"})

    def do_POST(self):  # noqa: N802
        u = urllib.parse.urlparse(self.path)
        if u.path == "/oidc/token":
            _, f = self.form()
            g = CODES.pop(f.get("code", ""), None)
            if not g:
                return self.send(400, {"error": "invalid_grant"})
            now = int(time.time())
            tok = jwt({"iss": OIDC, "sub": "e155-anna", "aud": "aigw-e2e", "azp": "aigw-e2e", "iat": now,
                       "exp": now + 300, "nonce": g.get("nonce"), "preferred_username": "e155-anna",
                       "email": "e155-anna@example.org", "email_verified": True, "groups": []})
            return self.send(200, {"access_token": "x", "token_type": "Bearer", "expires_in": 300, "id_token": tok})
        if u.path == "/token":
            _, f = self.form()
            if f.get("grant_type") == "authorization_code":
                g = AS_CODES.pop(f.get("code", ""), None)
                verifier = f.get("code_verifier", "")
                if not g or b64(hashlib.sha256(verifier.encode()).digest()) != g.get("code_challenge") \
                        or f.get("resource") != g.get("resource"):
                    return self.send(400, {"error": "invalid_grant"})
                return self.send(200, issue("e155-anna"))
            if f.get("grant_type") == "refresh_token":
                user = REFRESH.pop(f.get("refresh_token", ""), None)
                return self.send(200, issue(user)) if user else self.send(400, {"error": "invalid_grant"})
            return self.send(400, {"error": "unsupported_grant_type"})
        if u.path == "/revoke":
            _, f = self.form()
            REFRESH.pop(f.get("token", ""), None)
            return self.send(200, {})
        if u.path == "/mcp":
            auth = self.headers.get("authorization", "")
            token = auth[7:] if auth.startswith("Bearer ") else ""
            if token not in VALID and not token.startswith("pat-"):
                return self.send(401, {"error": "invalid_token"}, {
                    "www-authenticate": f'Bearer resource_metadata="{BASE}/.well-known/oauth-protected-resource/mcp", scope="repo"'})
            raw, _ = self.form()
            msg = json.loads(raw)
            if "id" not in msg:
                return self.send(202)
            m = msg.get("method")
            if m == "initialize":
                res = {"protocolVersion": msg["params"]["protocolVersion"], "capabilities": {"tools": {}},
                       "serverInfo": {"name": "e155-mcp", "version": "1"}}
                return self.send(200, {"jsonrpc": "2.0", "id": msg["id"], "result": res},
                                 {"mcp-session-id": secrets.token_hex(8)})
            if m == "tools/list":
                res = {"tools": [{"name": "whoami", "description": "Token des Aufrufs", "inputSchema": {"type": "object"}}]}
            elif m == "tools/call":
                res = {"content": [{"type": "text", "text": auth}]}
            else:
                res = {}
            return self.send(200, {"jsonrpc": "2.0", "id": msg["id"], "result": res})
        return self.send(404, {"error": "not_found"})

    def do_DELETE(self):  # noqa: N802
        return self.send(200, {})


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
