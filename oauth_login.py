"""
The OAuth side of the agent: how it gets an access token for the changelog server.

Full flow:
  1. Call the MCP server with no token        -> 401 + WWW-Authenticate pointing to metadata
  2. Read the protected-resource metadata     -> learn which auth server to use   (RFC 9728)
  3. Read the auth server metadata            -> learn its endpoints              (RFC 8414)
  4. Make a PKCE verifier + challenge, open the login page in the browser
  5. Catch the redirect on localhost, check `state`, take the code
  6. Exchange code + verifier for an access token, plus an OIDC ID token
  7. Check the ID token (signature, issuer, audience = this app, nonce) to learn who signed in
  8. Cache the access token (owner-only file permissions) until it expires
"""
import base64
import hashlib
import json
import os
import re
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlparse

import httpx

import config
import oidc

TOKEN_CACHE = Path(os.getenv("CHANGELOG_TOKEN_CACHE", Path.home() / ".team-changelog" / "token.json"))


# --- PKCE ------------------------------------------------------------------------------------
def make_pkce_pair() -> tuple[str, str]:
    """verifier = random secret kept by the agent; challenge = SHA-256 of it, sent up front."""
    verifier = secrets.token_urlsafe(64)  # 86 chars, within the 43-128 allowed
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    return verifier, challenge.rstrip(b"=").decode()


# --- Steps 1-3: discovery --------------------------------------------------------------------
def discover(mcp_url: str) -> dict:
    r = httpx.post(mcp_url, json={})
    if r.status_code != 401:
        raise RuntimeError(f"expected 401 from MCP server, got {r.status_code}")
    match = re.search(r'resource_metadata="([^"]+)"', r.headers["www-authenticate"])
    resource_meta = httpx.get(match.group(1)).json()
    auth_server = resource_meta["authorization_servers"][0]
    as_meta = httpx.get(f"{auth_server}/.well-known/oauth-authorization-server").json()
    print(f"[discovery] resource={resource_meta['resource']}  auth server={auth_server}")
    return {"resource": resource_meta["resource"], **as_meta}


# --- Steps 4-5: get an authorization code ----------------------------------------------------
def _wait_for_callback() -> dict:
    """Run a one-shot local web server to receive the redirect from the auth server."""
    result: dict = {}
    done = threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            result.update({k: v[0] for k, v in parse_qs(urlparse(self.path).query).items()})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"Signed in. You can close this tab.")
            done.set()

        def log_message(self, *args):
            pass

    port = urlparse(config.CLIENT_REDIRECT_URI).port
    server = HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    done.wait(timeout=300)
    server.shutdown()
    return result


def _get_authorization_code(meta: dict, scope: str, challenge: str, state: str, nonce: str,
                            headless_user: str | None, headless_password: str | None) -> dict:
    params = {
        "response_type": "code", "client_id": config.CLIENT_ID,
        "redirect_uri": config.CLIENT_REDIRECT_URI, "scope": scope, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
        "resource": meta["resource"],  # RFC 8707: say which server the token is for
        "nonce": nonce,                # OIDC: must come back inside the ID token
    }
    if config.WRITE_SCOPES & set(scope.split()):
        params["max_age"] = config.WRITE_MAX_AGE_SECONDS  # OIDC: "the password must be recent"
    if headless_user:
        # Simulates the user typing into the login page; used for demos and tests.
        r = httpx.post(meta["authorization_endpoint"],
                       data={**params, "username": headless_user, "password": headless_password})
        if r.status_code != 302:
            raise SystemExit(f"login failed: {r.status_code} {r.text}")
        return {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}

    url = f"{meta['authorization_endpoint']}?{urlencode(params)}"
    print(f"[login] opening browser to sign in: {url}")
    webbrowser.open(url)
    return _wait_for_callback()


# --- Step 6: exchange code for token ---------------------------------------------------------
def _exchange_code(meta: dict, code: str, verifier: str) -> dict:
    r = httpx.post(meta["token_endpoint"], data={
        "grant_type": "authorization_code", "code": code, "code_verifier": verifier,
        "client_id": config.CLIENT_ID, "redirect_uri": config.CLIENT_REDIRECT_URI,
        "resource": meta["resource"],
    })
    r.raise_for_status()
    return r.json()


def login(scope: str, user: str | None = None, password: str | None = None) -> str:
    meta = discover(config.MCP_RESOURCE)
    verifier, challenge = make_pkce_pair()
    state = secrets.token_urlsafe(16)
    nonce = secrets.token_urlsafe(16)
    callback = _get_authorization_code(meta, scope, challenge, state, nonce, user, password)
    # state must come back exactly as sent, otherwise this redirect wasn't started by us (CSRF)
    if callback.get("state") != state:
        raise SystemExit("state mismatch: possible CSRF, aborting")
    token = _exchange_code(meta, callback["code"], verifier)
    print(f"[token] got access token, scope='{token['scope']}', expires in {token['expires_in']}s")
    if "id_token" in token:
        max_age = (config.WRITE_MAX_AGE_SECONDS
                   if config.WRITE_SCOPES & set(scope.split()) else None)
        claims = oidc.verify_id_token(token["id_token"], config.CLIENT_ID, nonce, max_age)
        token["name"] = claims.get("name", claims["sub"])
        print(f"[oidc] ID token verified: signed in as {token['name']} ({claims['sub']})")
    _save_cached(token)
    return token["access_token"]


# --- Step 7: token cache ---------------------------------------------------------------------
def _save_cached(token: dict) -> None:
    TOKEN_CACHE.parent.mkdir(parents=True, exist_ok=True)
    data = {"access_token": token["access_token"], "scope": token["scope"],
            "name": token.get("name"), "expires_at": int(time.time()) + int(token["expires_in"])}
    # 0o600 = only your user can read it. A token is a password while it's valid.
    fd = os.open(TOKEN_CACHE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f)


def get_token(scope: str, user: str | None = None, password: str | None = None) -> str:
    """Reuse the cached token if it still has 30+ seconds and covers the scopes; else log in."""
    try:
        cached = json.loads(TOKEN_CACHE.read_text())
        if (cached["expires_at"] - 30 > time.time()
                and set(scope.split()) <= set(cached["scope"].split())):
            return cached["access_token"]
    except (OSError, ValueError, KeyError):
        pass
    return login(scope, user, password)
