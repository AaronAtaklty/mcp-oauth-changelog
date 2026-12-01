"""
A minimal OAuth 2.1 + OpenID Connect provider (the "identity provider", like Entra ID).

It does six things:
  1. Publishes its metadata so clients can discover the endpoints (RFC 8414 + OIDC Discovery)
  2. Logs the user in and hands back a one-time authorization code      (/authorize)
  3. Remembers that you're signed in with a session cookie, so the NEXT app
     you open doesn't ask for your password again                        (SSO)
     ...with limits: a 2-hour maximum, a 30-minute idle timeout, and a fresh
     password required for write access (step-up authentication)
  4. Swaps the code for tokens, checking PKCE and, for confidential
     clients, the client secret                                          (/token)
       - access token: what the app may do, for the MCP server (OAuth)
       - ID token: who the user is, for the app itself (OIDC)
  5. Answers "who is this?" for a valid access token                     (/userinfo, OIDC)
  6. Publishes its public key so anyone can verify its tokens            (/jwks.json)

In production you would not write this yourself; Microsoft Entra ID, Okta or Auth0 play this
role. It's written out here so every step of the flow is visible.
"""
import base64
import hashlib
import html
import secrets
import time
from urllib.parse import urlencode

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import Cookie, FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import config

app = FastAPI(title="Demo Identity Provider")

# --- Signing key -----------------------------------------------------------------------------
# RS256 = asymmetric. The private key stays here; anyone can verify with the public key.
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = secrets.token_hex(8)  # key id, lets verifiers pick the right key during key rotation
_public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(_private_key.public_key(), as_dict=True)
_public_jwk.update({"kid": _KID, "use": "sig", "alg": "RS256"})

_pending_codes: dict[str, dict] = {}   # one-time authorization codes waiting to be redeemed
_sessions: dict[str, dict] = {}        # SSO sessions: id -> {user, auth_time, expires, last_seen}
SSO_COOKIE = "idp_session"


def _sign(claims: dict) -> str:
    return jwt.encode(claims, _private_key, algorithm="RS256", headers={"kid": _KID})


# --- 1. Discovery ----------------------------------------------------------------------------
def _metadata() -> dict:
    base = config.AUTH_SERVER_URL
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "userinfo_endpoint": f"{base}/userinfo",
        "end_session_endpoint": f"{base}/logout",
        "jwks_uri": f"{base}/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post"],
        "scopes_supported": list(config.SCOPES),
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "claims_supported": ["sub", "name", "email", "auth_time", "nonce"],
    }


@app.get("/.well-known/oauth-authorization-server")   # OAuth (RFC 8414)
def oauth_metadata():
    return _metadata()


@app.get("/.well-known/openid-configuration")          # OpenID Connect Discovery
def oidc_metadata():
    return _metadata()


@app.get("/jwks.json")
def jwks():
    return {"keys": [_public_jwk]}


# --- 2 + 3. Authorize, with SSO --------------------------------------------------------------
_AUTHZ_FIELDS = ("client_id", "redirect_uri", "response_type", "state", "code_challenge",
                 "code_challenge_method", "scope", "resource", "nonce")


def _validate_authorize_params(p: dict) -> list[str]:
    client = config.CLIENTS.get(p["client_id"])
    # Exact redirect_uri match: otherwise an attacker could send the code to their own site.
    if client is None or p["redirect_uri"] != client["redirect_uri"]:
        raise HTTPException(400, "unknown client or redirect_uri")
    if p["response_type"] != "code":
        raise HTTPException(400, "unsupported response_type")
    if not p["code_challenge"] or p["code_challenge_method"] != "S256":
        raise HTTPException(400, "PKCE with S256 is required")
    requested = p["scope"].split()
    if not requested or any(s not in config.SCOPES for s in requested):
        raise HTTPException(400, "invalid scope")
    if p["resource"] != config.MCP_RESOURCE:
        raise HTTPException(400, "unknown resource")
    return requested


def _current_session(session_id: str | None) -> dict | None:
    """Return the SSO session if it's still valid; end it if it hit either time limit."""
    s = _sessions.get(session_id or "")
    if s is None:
        return None
    now = time.time()
    if s["expires"] <= now or now - s["last_seen"] > config.SSO_IDLE_TIMEOUT_SECONDS:
        _sessions.pop(session_id, None)
        return None
    s["last_seen"] = now   # activity resets the idle timer (but never the 2-hour limit)
    return s


def _sso_allowed(session: dict | None, requested: list[str], max_age: int | None,
                 prompt: str) -> bool:
    """Can this request skip the password? Each rule here is a reason to ask again."""
    if session is None or prompt == "login":
        return False
    age = time.time() - session["auth_time"]
    if max_age is not None and age > max_age:          # the app asked for a recent login (OIDC)
        return False
    if config.WRITE_SCOPES & set(requested) and age > config.WRITE_MAX_AGE_SECONDS:
        return False                                    # step-up: write access needs a fresh password
    return True


def _issue_code(p: dict, requested: list[str], user: str, auth_time: int) -> RedirectResponse:
    code = secrets.token_urlsafe(32)
    _pending_codes[code] = {
        "user": user, "scopes": requested, "resource": p["resource"],
        "client_id": p["client_id"], "redirect_uri": p["redirect_uri"],
        "code_challenge": p["code_challenge"], "nonce": p.get("nonce") or None,
        "auth_time": auth_time, "expires": time.time() + config.AUTH_CODE_TTL_SECONDS,
    }
    # state is echoed back untouched so the client can detect CSRF
    return RedirectResponse(f"{p['redirect_uri']}?{urlencode({'code': code, 'state': p['state']})}",
                            status_code=302)


def _login_page(p: dict, requested: list[str]) -> HTMLResponse:
    hidden = "".join(f'<input type="hidden" name="{k}" value="{html.escape(p.get(k) or "")}">'
                     for k in _AUTHZ_FIELDS)
    perms = "".join(f"<li>{html.escape(config.SCOPES[s])}</li>" for s in requested)
    app_name = html.escape(config.CLIENTS[p["client_id"]]["name"])
    return HTMLResponse(f"""<html><body style="font-family:sans-serif;max-width:420px;margin:40px auto">
<h2>Sign in</h2><p><b>{app_name}</b> wants to:</p><ul>{perms}</ul>
<form method="post" action="/authorize">{hidden}
<p><input name="username" placeholder="username"></p>
<p><input name="password" type="password" placeholder="password"></p>
<button>Sign in and allow</button></form></body></html>""")


@app.get("/authorize")
def authorize(client_id: str, redirect_uri: str, response_type: str, state: str,
              code_challenge: str, code_challenge_method: str, scope: str, resource: str,
              nonce: str = "", prompt: str = "", max_age: int | None = None,
              idp_session: str | None = Cookie(default=None)):
    p = dict(client_id=client_id, redirect_uri=redirect_uri, response_type=response_type,
             state=state, code_challenge=code_challenge,
             code_challenge_method=code_challenge_method, scope=scope, resource=resource,
             nonce=nonce)
    requested = _validate_authorize_params(p)
    session = _current_session(idp_session)
    # SSO: already signed in here (from any app) -> skip the password, issue a code right away,
    # unless a rule in _sso_allowed says this request needs the password again.
    if _sso_allowed(session, requested, max_age, prompt):
        return _issue_code(p, requested, session["user"], session["auth_time"])
    return _login_page(p, requested)


@app.post("/authorize")
def authorize_submit(client_id: str = Form(), redirect_uri: str = Form(),
                     response_type: str = Form(), state: str = Form(),
                     code_challenge: str = Form(), code_challenge_method: str = Form(),
                     scope: str = Form(), resource: str = Form(), nonce: str = Form(""),
                     username: str = Form(), password: str = Form()):
    p = dict(client_id=client_id, redirect_uri=redirect_uri, response_type=response_type,
             state=state, code_challenge=code_challenge,
             code_challenge_method=code_challenge_method, scope=scope, resource=resource,
             nonce=nonce)
    requested = _validate_authorize_params(p)
    user = config.USERS.get(username)
    if not user or not secrets.compare_digest(user["password"], password):
        raise HTTPException(401, "invalid credentials")

    # Start the SSO session: the login server now remembers you.
    auth_time = int(time.time())
    session_id = secrets.token_urlsafe(32)
    _sessions[session_id] = {"user": username, "auth_time": auth_time, "last_seen": auth_time,
                             "expires": time.time() + config.SSO_SESSION_TTL_SECONDS}
    response = _issue_code(p, requested, username, auth_time)
    # HttpOnly: page scripts can't read it (limits XSS). SameSite=Lax: other sites can't make
    # your browser send it on background requests (limits CSRF). Secure: HTTPS only (turns on
    # automatically when the server runs on https://).
    response.set_cookie(SSO_COOKIE, session_id, httponly=True, samesite="lax",
                        secure=config.COOKIE_SECURE,
                        max_age=config.SSO_SESSION_TTL_SECONDS, path="/")
    return response


@app.get("/logout")
def logout(post_logout_redirect_uri: str = "", idp_session: str | None = Cookie(default=None)):
    """End the SSO session. Only redirects to a registered app, to avoid an open redirect."""
    _sessions.pop(idp_session or "", None)
    allowed = {c["redirect_uri"].rsplit("/", 1)[0] + "/" for c in config.CLIENTS.values()}
    target = post_logout_redirect_uri if post_logout_redirect_uri in allowed else None
    response = (RedirectResponse(target, status_code=302) if target
                else HTMLResponse("Signed out."))
    response.delete_cookie(SSO_COOKIE, path="/")
    return response


# --- 4. Token: redeem the code ---------------------------------------------------------------
def _oauth_error(error: str, description: str, status: int = 400):
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


@app.post("/token")
def token(grant_type: str = Form(), code: str = Form(), redirect_uri: str = Form(),
          client_id: str = Form(), code_verifier: str = Form(), resource: str = Form(None),
          client_secret: str = Form(None)):
    if grant_type != "authorization_code":
        return _oauth_error("unsupported_grant_type", "only authorization_code is supported")

    # Confidential clients must prove who they are with their secret.
    client = config.CLIENTS.get(client_id)
    if client is None:
        return _oauth_error("invalid_client", "unknown client", 401)
    if client["secret"] and not secrets.compare_digest(client_secret or "", client["secret"]):
        return _oauth_error("invalid_client", "client authentication failed", 401)

    entry = _pending_codes.pop(code, None)  # pop = codes are single-use
    if entry is None or entry["expires"] < time.time():
        return _oauth_error("invalid_grant", "code is invalid, used, or expired")
    if client_id != entry["client_id"] or redirect_uri != entry["redirect_uri"]:
        return _oauth_error("invalid_grant", "client_id or redirect_uri mismatch")
    if resource is not None and resource != entry["resource"]:
        return _oauth_error("invalid_target", "resource mismatch")

    # PKCE: hash the verifier the same way the client did; it must equal the challenge it
    # sent at the start. A stolen code is useless without the verifier.
    digest = hashlib.sha256(code_verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    if not secrets.compare_digest(computed, entry["code_challenge"]):
        return _oauth_error("invalid_grant", "PKCE verification failed")

    now = int(time.time())
    user = config.USERS[entry["user"]]
    scopes = entry["scopes"]

    # OAuth access token: for the MCP server (aud = resource). Says what the app may do.
    # auth_time (when the password was last entered) lets the MCP server enforce step-up too.
    access_token = _sign({
        "iss": config.AUTH_SERVER_URL, "sub": entry["user"], "aud": entry["resource"],
        "client_id": client_id, "scope": " ".join(scopes), "auth_time": entry["auth_time"],
        "iat": now, "exp": now + config.ACCESS_TOKEN_TTL_SECONDS, "jti": secrets.token_hex(8),
    })
    body = {"access_token": access_token, "token_type": "Bearer",
            "expires_in": config.ACCESS_TOKEN_TTL_SECONDS, "scope": " ".join(scopes)}

    # OIDC ID token: for the app itself (aud = client_id). Says who signed in.
    if "openid" in scopes:
        id_claims = {"iss": config.AUTH_SERVER_URL, "sub": entry["user"], "aud": client_id,
                     "iat": now, "exp": now + config.ID_TOKEN_TTL_SECONDS,
                     "auth_time": entry["auth_time"]}
        if entry["nonce"]:
            id_claims["nonce"] = entry["nonce"]  # lets the app detect a replayed ID token
        if "profile" in scopes:
            id_claims["name"] = user["name"]
        if "email" in scopes:
            id_claims["email"] = user["email"]
        body["id_token"] = _sign(id_claims)
    return body


# --- 5. UserInfo (OIDC) ----------------------------------------------------------------------
@app.get("/userinfo")
def userinfo(authorization: str = Header(default="")):
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "missing bearer token",
                            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    try:
        claims = jwt.decode(authorization[7:], _private_key.public_key(), algorithms=["RS256"],
                            issuer=config.AUTH_SERVER_URL, audience=config.MCP_RESOURCE,
                            options={"require": ["exp", "iss", "aud", "sub"]})
    except jwt.PyJWTError:
        raise HTTPException(401, "invalid token",
                            headers={"WWW-Authenticate": 'Bearer error="invalid_token"'})
    scopes = claims.get("scope", "").split()
    if "openid" not in scopes:
        raise HTTPException(403, "token lacks the openid scope",
                            headers={"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
    user = config.USERS[claims["sub"]]
    info = {"sub": claims["sub"]}
    if "profile" in scopes:
        info["name"] = user["name"]
    if "email" in scopes:
        info["email"] = user["email"]
    return info


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(config.AUTH_SERVER_URL.rsplit(":", 1)[1]))
