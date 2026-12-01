"""
A minimal OAuth 2.1 Authorization Server (the "identity provider").

It does four things:
  1. Publishes its metadata so clients can discover the endpoints   (RFC 8414)
  2. Logs the user in and hands back a one-time authorization code  (/authorize)
  3. Swaps that code for a signed JWT access token, checking PKCE   (/token)
  4. Publishes its public key so resource servers can verify tokens (/jwks.json)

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
from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

import config

app = FastAPI(title="Demo Authorization Server")

# --- Signing key -----------------------------------------------------------------------------
# RS256 = asymmetric. The private key stays here; anyone can verify with the public key.
# That's why the MCP server never needs a shared secret with this server.
_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
_KID = secrets.token_hex(8)  # key id, lets verifiers pick the right key during key rotation
_public_jwk = jwt.algorithms.RSAAlgorithm.to_jwk(_private_key.public_key(), as_dict=True)
_public_jwk.update({"kid": _KID, "use": "sig", "alg": "RS256"})

# One-time authorization codes waiting to be redeemed: code -> details
_pending_codes: dict[str, dict] = {}


def _sign_access_token(user: str, scopes: list[str], resource: str) -> str:
    now = int(time.time())
    claims = {
        "iss": config.AUTH_SERVER_URL,          # who issued it
        "sub": user,                            # who it's about
        "aud": resource,                        # who it's for (the MCP server)
        "client_id": config.CLIENT_ID,          # which app asked for it
        "scope": " ".join(scopes),              # what it allows
        "iat": now,
        "exp": now + config.ACCESS_TOKEN_TTL_SECONDS,
        "jti": secrets.token_hex(8),            # unique id (useful for revocation/logging)
    }
    return jwt.encode(claims, _private_key, algorithm="RS256", headers={"kid": _KID})


# --- 1. Discovery ----------------------------------------------------------------------------
@app.get("/.well-known/oauth-authorization-server")
def metadata():
    base = config.AUTH_SERVER_URL
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/authorize",
        "token_endpoint": f"{base}/token",
        "jwks_uri": f"{base}/jwks.json",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],  # public clients only
        "scopes_supported": list(config.SCOPES),
    }


@app.get("/jwks.json")
def jwks():
    return {"keys": [_public_jwk]}


# --- 2. Authorize: validate the request, show login, issue a code -----------------------------
def _validate_authorize_params(client_id, redirect_uri, response_type, code_challenge,
                               code_challenge_method, scope, resource):
    # Checking redirect_uri against the registered value is critical: otherwise an attacker
    # could send the code to their own site.
    if client_id != config.CLIENT_ID or redirect_uri != config.CLIENT_REDIRECT_URI:
        raise HTTPException(400, "unknown client or redirect_uri")
    if response_type != "code":
        raise HTTPException(400, "unsupported response_type")
    if not code_challenge or code_challenge_method != "S256":
        raise HTTPException(400, "PKCE with S256 is required")
    requested = scope.split()
    if not requested or any(s not in config.SCOPES for s in requested):
        raise HTTPException(400, "invalid scope")
    if resource != config.MCP_RESOURCE:
        raise HTTPException(400, "unknown resource")
    return requested


@app.get("/authorize", response_class=HTMLResponse)
def authorize_form(client_id: str, redirect_uri: str, response_type: str, state: str,
                   code_challenge: str, code_challenge_method: str, scope: str, resource: str):
    requested = _validate_authorize_params(client_id, redirect_uri, response_type,
                                           code_challenge, code_challenge_method, scope, resource)
    hidden = "".join(
        f'<input type="hidden" name="{k}" value="{html.escape(v)}">'
        for k, v in dict(client_id=client_id, redirect_uri=redirect_uri,
                         response_type=response_type, state=state, code_challenge=code_challenge,
                         code_challenge_method=code_challenge_method, scope=scope,
                         resource=resource).items()
    )
    perms = "".join(f"<li>{html.escape(config.SCOPES[s])}</li>" for s in requested)
    return f"""<html><body style="font-family:sans-serif;max-width:420px;margin:40px auto">
<h2>Sign in</h2><p><b>{html.escape(client_id)}</b> wants to:</p><ul>{perms}</ul>
<form method="post" action="/authorize">{hidden}
<p><input name="username" placeholder="username"></p>
<p><input name="password" type="password" placeholder="password"></p>
<button>Sign in and allow</button></form></body></html>"""


@app.post("/authorize")
def authorize_submit(client_id: str = Form(), redirect_uri: str = Form(),
                     response_type: str = Form(), state: str = Form(),
                     code_challenge: str = Form(), code_challenge_method: str = Form(),
                     scope: str = Form(), resource: str = Form(),
                     username: str = Form(), password: str = Form()):
    requested = _validate_authorize_params(client_id, redirect_uri, response_type,
                                           code_challenge, code_challenge_method, scope, resource)
    user = config.USERS.get(username)
    if not user or not secrets.compare_digest(user["password"], password):
        raise HTTPException(401, "invalid credentials")

    code = secrets.token_urlsafe(32)
    _pending_codes[code] = {
        "user": username, "scopes": requested, "resource": resource,
        "client_id": client_id, "redirect_uri": redirect_uri,
        "code_challenge": code_challenge, "expires": time.time() + config.AUTH_CODE_TTL_SECONDS,
    }
    # state is echoed back untouched so the client can detect CSRF
    return RedirectResponse(f"{redirect_uri}?{urlencode({'code': code, 'state': state})}",
                            status_code=302)


# --- 3. Token: redeem the code, but only with the matching PKCE verifier ----------------------
def _oauth_error(error: str, description: str, status: int = 400):
    return JSONResponse({"error": error, "error_description": description}, status_code=status)


@app.post("/token")
def token(grant_type: str = Form(), code: str = Form(), redirect_uri: str = Form(),
          client_id: str = Form(), code_verifier: str = Form(), resource: str = Form(None)):
    if grant_type != "authorization_code":
        return _oauth_error("unsupported_grant_type", "only authorization_code is supported")

    entry = _pending_codes.pop(code, None)  # pop = codes are single-use
    if entry is None or entry["expires"] < time.time():
        return _oauth_error("invalid_grant", "code is invalid, used, or expired")
    if client_id != entry["client_id"] or redirect_uri != entry["redirect_uri"]:
        return _oauth_error("invalid_grant", "client_id or redirect_uri mismatch")
    if resource is not None and resource != entry["resource"]:
        return _oauth_error("invalid_target", "resource mismatch")

    # PKCE: hash the verifier the same way the client did; it must equal the challenge
    # it sent at the start. A stolen code is useless without the verifier.
    digest = hashlib.sha256(code_verifier.encode()).digest()
    computed = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    if not secrets.compare_digest(computed, entry["code_challenge"]):
        return _oauth_error("invalid_grant", "PKCE verification failed")

    access_token = _sign_access_token(entry["user"], entry["scopes"], entry["resource"])
    return {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": config.ACCESS_TOKEN_TTL_SECONDS,
        "scope": " ".join(entry["scopes"]),
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(config.AUTH_SERVER_URL.rsplit(":", 1)[1]))
