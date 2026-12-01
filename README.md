# team-changelog-mcp

A **team changelog that AI agents keep up to date**. Each developer runs a small agent. When
they `git push`, the agent has Claude explain the commit and posts it to a shared changelog.
Teammates read it on a website they open with **single sign-on**.

It covers the core of modern identity, end to end:

- **OAuth 2.1**: Authorization Code + PKCE, scoped JWT access tokens, audience-bound to the MCP server
- **OpenID Connect**: ID tokens with `nonce`, `max_age`/`auth_time`, `/userinfo`, OIDC discovery
- **SSO**: two apps on one identity provider; sign in once, open the second app without a password,
  with session limits and step-up authentication for write access
- **MCP authorization** per the [MCP spec](https://modelcontextprotocol.io/specification/latest/basic/authorization)

```
                         ┌───────────────────────────────┐
 git push ─► agent.py ──►│ auth_server.py  :9000         │◄── web_app.py :8100 (website)
  (public client, PKCE)  │ OAuth + OIDC identity provider│    (confidential client, PKCE
                         │ SSO session cookie            │     + client secret)
                         └──────────────┬────────────────┘
                     access token (aud = MCP server) + ID token (aud = the app)
                                        ▼
               mcp_server.py :8000  ── changelog.db (SQLite)
               log_update  (updates:write + password in the last 15 min)
               get_team_doc (doc:read)
```

## The apps

| File | Role | Client type |
|---|---|---|
| `auth_server.py` | Identity provider: login, SSO session, tokens, `/userinfo` (stands in for Entra ID) | n/a |
| `mcp_server.py` | The changelog MCP server: token checks, scopes, step-up, SQLite storage | resource server |
| `agent.py` + `oauth_login.py` | CLI agent: reads git, summarizes with Claude, posts; installs the git hook | public (no secret) |
| `web_app.py` | Website to read the changelog, signed in via SSO | confidential (has a secret) |
| `oidc.py` | ID token verification (signature, issuer, audience, nonce, max_age) | shared |
| `config.py` | URLs, registered clients, scopes, users, session limits | shared |

## MCP tools

| Tool | Needs | What it does |
|---|---|---|
| `log_update(summary, repo, commit)` | `updates:write` + login within 15 min | Adds an entry; the author comes from the token |
| `get_team_doc()` | `doc:read` | Changelog as Markdown, grouped by person |
| `whoami()` | any valid token | Signed-in user and scopes |

## Security features

| Threat | Mitigation |
|---|---|
| Stolen authorization code | PKCE (S256), required for every client |
| Code replay / code sent to attacker | Single-use 60s codes; exact `redirect_uri` match |
| CSRF on login callbacks | `state` checked by the agent; the website binds `state` to the browser with a cookie |
| Forged, tampered, `alg: none` tokens | RS256 signature via JWKS, algorithm pinned |
| Token meant for another API | Access token `aud` = MCP server, checked by the verifier **and** the SDK |
| ID token meant for another app | ID token `aud` = that app's `client_id` |
| Replayed ID token | `nonce` must match the value sent at login |
| Impersonating the website | Confidential client must send its `client_secret` |
| Long-lived stolen tokens | 5-minute access tokens; token cache file is owner-only (`0600`) |
| Unattended signed-in browser | SSO session: 2-hour maximum, 30-minute idle timeout, sign-out ends it everywhere |
| Coasting on SSO to act as you | Step-up: write access needs a password from the last 15 min, enforced by the IdP, the agent (`max_age`) and the MCP server (`auth_time`) |
| Session cookie theft or misuse | `HttpOnly`, `SameSite=Lax`, `Secure` automatically on HTTPS; forged session ids ignored |
| Open redirect on logout | Only redirects to registered apps |
| Over-privileged apps | Per-tool scopes; the website is read-only; ID tokens only carry claims for granted scopes |
| Agent posting as someone else | Author always taken from the token's `sub` |
| Prompt injection in commit messages | Commit text sent to the model as delimited data; the token limits what a fooled agent can do |
| Source code leaking to the AI service | Only the commit message and changed file names are sent, never the diff |
| XSS from summaries on the website | All changelog text HTML-escaped |
| SQL injection | Parameterized queries |
| Malformed input | Length limits, format checks, control characters stripped |

All covered by `tests/test_security.py` (55 tests).

## Run it (macOS / Linux)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python auth_server.py        # terminal 1  http://127.0.0.1:9000
python mcp_server.py         # terminal 2  http://127.0.0.1:8000/mcp  (saves to changelog.db)
python web_app.py            # terminal 3  http://127.0.0.1:8100

# terminal 4
python agent.py whoami                            # browser login as aaron / demo-password
python agent.py install-hook ~/code/some-repo     # post automatically on every git push
python agent.py log --repo-path ~/code/some-repo  # or post the latest commit by hand
# now open http://127.0.0.1:8100 and click "Sign in": no password needed (SSO)

export ANTHROPIC_API_KEY=...                      # optional: AI summaries
pytest -v                                         # security test suite
```

Demo users: `aaron` / `demo-password`, `maya` / `maya-password`.

## What production would add

- A real identity provider (e.g. **Microsoft Entra ID**) instead of `auth_server.py`. Register both
  apps, expose the API scopes, and point the verifiers at Entra's issuer and JWKS URL. Session limits
  and step-up become conditional access policies (sign-in frequency, MFA).
- HTTPS everywhere, refresh tokens with rotation, token revocation, MFA.
- Dynamic Client Registration (RFC 7591), a shared database such as Postgres, key rotation
  (the `kid` header already supports it), rate limiting and audit logs.

## How this was built

I built this with an AI coding assistant, then reviewed it, ran it, and checked every control with
the test suite, including breaking checks on purpose to confirm the tests catch them.
