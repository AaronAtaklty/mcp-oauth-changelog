"""
The changelog website: a second app on the same identity provider, which is what makes SSO work.

If you've already signed in through the agent (or anywhere else on the identity provider) in
this browser, clicking "Sign in" here takes you straight in, with no password. That's single
sign-on: one login at the identity provider, many apps.

The site is a CONFIDENTIAL client: it runs on a server, so it keeps a client secret and sends it
when redeeming codes. It still uses PKCE, state and nonce.

  python web_app.py     ->  http://127.0.0.1:8100
"""
import base64
import hashlib
import html
import secrets
import time
from urllib.parse import urlencode
import nh3
from markdown_it import MarkdownIt

import httpx
from fastapi import Cookie, FastAPI
from fastapi.responses import HTMLResponse, RedirectResponse

import config
import oidc
from agent import call_tool

app = FastAPI(title="Team Changelog website")

SCOPE = "openid profile email doc:read"   # read-only: the website never posts updates
LOGIN_COOKIE, SESSION_COOKIE = "web_login_tx", "web_session"
_logins: dict[str, dict] = {}     # in-progress logins: transaction id -> state, nonce, verifier
_sessions: dict[str, dict] = {}   # signed-in browsers: session id -> user + access token

# Raw HTML in summaries is NOT allowed through; it's shown as text.
_md = MarkdownIt("commonmark", {"html": False})

def _page(body: str) -> HTMLResponse:
    return HTMLResponse(f"""<html><head><title>Team changelog</title></head>
<body style="font-family:sans-serif;max-width:760px;margin:40px auto">{body}</body></html>""")


@app.get("/")
async def home(web_session: str | None = Cookie(default=None)):
    s = _sessions.get(web_session or "")
    if not s:
        return _page('<h1>Team changelog</h1><p><a href="/login">Sign in</a></p>')
    if s["expires_at"] - 30 < time.time():
        # Access token expired: go back through login. With SSO this is instant (no password).
        return RedirectResponse("/login", status_code=302)
    is_error, doc = await call_tool(s["access_token"], "get_team_doc")
    # Summaries are written by other people and by AI, so they are untrusted: escape them
    # before putting them in the page, or a summary containing <script> would run (XSS).
    if is_error:
        content = f"<pre>ERROR: {html.escape(doc)}</pre>"
    else:
        # Summaries are untrusted (other people + AI). Render Markdown with raw HTML off,
        # then sanitize the result, so formatting works but scripts can't run (XSS).
        content = nh3.clean(_md.render(doc))
    return _page(f"""<p>Signed in as <b>{html.escape(s['name'])}</b> ({html.escape(s['email'])})
 &middot; <a href="/logout">Sign out</a></p>
{content}""")


@app.get("/login")
def login():
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    tx = secrets.token_urlsafe(16)
    _logins[tx] = {"state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
                   "verifier": verifier, "expires": time.time() + 600}
    params = {
        "response_type": "code", "client_id": config.WEB_CLIENT_ID,
        "redirect_uri": f"{config.WEB_APP_URL}/callback", "scope": SCOPE,
        "state": _logins[tx]["state"], "nonce": _logins[tx]["nonce"],
        "code_challenge": challenge.rstrip(b"=").decode(), "code_challenge_method": "S256",
        "resource": config.MCP_RESOURCE,
    }
    response = RedirectResponse(f"{config.AUTH_SERVER_URL}/authorize?{urlencode(params)}",
                                status_code=302)
    # Ties this login to THIS browser, so a callback link sent by an attacker won't match.
    response.set_cookie(LOGIN_COOKIE, tx, httponly=True, samesite="lax", max_age=600,
                        secure=config.COOKIE_SECURE)
    return response


@app.get("/callback")
def callback(code: str = "", state: str = "", web_login_tx: str | None = Cookie(default=None)):
    pending = _logins.pop(web_login_tx or "", None)
    if (pending is None or pending["expires"] < time.time()
            or not secrets.compare_digest(state, pending["state"])):
        return _page("<p>Login failed: state mismatch (possible CSRF). "
                     '<a href="/login">Try again</a></p>')
    r = httpx.post(f"{config.AUTH_SERVER_URL}/token", data={
        "grant_type": "authorization_code", "code": code,
        "redirect_uri": f"{config.WEB_APP_URL}/callback", "client_id": config.WEB_CLIENT_ID,
        "client_secret": config.WEB_CLIENT_SECRET,   # confidential client authentication
        "code_verifier": pending["verifier"], "resource": config.MCP_RESOURCE,
    })
    if r.status_code != 200:
        return _page(f"<p>Login failed: {html.escape(r.json().get('error', 'error'))}</p>")
    tokens = r.json()
    try:
        claims = oidc.verify_id_token(tokens["id_token"], config.WEB_CLIENT_ID, pending["nonce"])
    except (KeyError, ValueError):
        return _page("<p>Login failed: invalid ID token.</p>")

    session_id = secrets.token_urlsafe(32)
    _sessions[session_id] = {
        "sub": claims["sub"], "name": claims.get("name", claims["sub"]),
        "email": claims.get("email", ""), "access_token": tokens["access_token"],
        "expires_at": int(time.time()) + int(tokens["expires_in"]),
    }
    response = RedirectResponse("/", status_code=302)
    response.set_cookie(SESSION_COOKIE, session_id, httponly=True, samesite="lax",
                        secure=config.COOKIE_SECURE)
    response.delete_cookie(LOGIN_COOKIE)
    return response


@app.get("/logout")
def logout(web_session: str | None = Cookie(default=None)):
    """Sign out here AND end the SSO session at the identity provider (single logout)."""
    _sessions.pop(web_session or "", None)
    response = RedirectResponse(
        f"{config.AUTH_SERVER_URL}/logout?"
        f"{urlencode({'post_logout_redirect_uri': config.WEB_APP_URL + '/'})}", status_code=302)
    response.delete_cookie(SESSION_COOKIE)
    return response


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(config.WEB_APP_URL.rsplit(":", 1)[1]))
