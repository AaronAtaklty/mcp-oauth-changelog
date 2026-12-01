# team-changelog-mcp

A **team changelog that AI agents keep up to date**. Each developer runs a small agent. When
they `git push`, the agent summarizes the commit (with Claude) and posts it to a shared doc.
Teammates and managers read one up-to-date page instead of asking for status updates.

The changelog is an **MCP (Model Context Protocol) server**, secured with
**OAuth 2.1: Authorization Code + PKCE and JWT access tokens**, following the
[MCP authorization spec](https://modelcontextprotocol.io/specification/latest/basic/authorization).

```
 git push ─► agent.py ──(1) no token ──────────────────────────────────────► MCP server :8000
                │   ◄──────────────────── 401 + "log in at auth server :9000"
                │──(2) browser login, PKCE ─► Auth server :9000 (stand-in for Entra ID)
                │   ◄── short-lived signed JWT (who you are, what you may do, which server)
                │──(3) summarize commit with Claude (commit message + file names only)
                └──(4) log_update(summary) + Bearer JWT ─────────────────────► MCP server
                                         checks signature, issuer, audience, expiry, then scope;
                                         author = the token's user, never a request argument
 teammate ─► agent.py doc ──► get_team_doc() ──► Markdown changelog grouped by person
```

## MCP tools

| Tool | Scope needed | What it does |
|---|---|---|
| `log_update(summary, repo, commit)` | `updates:write` | Adds an entry. The author comes from the token. |
| `get_team_doc()` | `doc:read` | Returns the changelog as Markdown, grouped by person. |
| `whoami()` | any valid token | Shows the signed-in user and scopes. |

## Security features

| Threat | Mitigation | Where |
|---|---|---|
| Stolen authorization code | PKCE (S256), required for every request | `auth_server.py` `/token` |
| Code replay | Codes are single-use and expire in 60s | `auth_server.py` |
| Code sent to attacker's site | Exact `redirect_uri` match against registration | `auth_server.py` |
| CSRF on the login callback | Random `state` checked by the agent | `oauth_login.py` |
| Forged or tampered tokens | RS256 signature verified with issuer's JWKS | `mcp_server.py` |
| `alg: none` / algorithm confusion | Algorithm pinned to RS256 | `mcp_server.py` |
| Token meant for another API | `aud` must equal this server (RFC 8707), checked by the verifier **and** the SDK | `mcp_server.py` |
| Long-lived stolen tokens | 5-minute expiry; cached token file is owner-only (`0600`) | `auth_server.py`, `oauth_login.py` |
| Over-privileged agents | Per-tool scopes: a posting agent doesn't need to read the doc | `mcp_server.py` |
| Agent posting as someone else | Author always taken from the token's `sub` | `mcp_server.py` |
| Prompt injection in commit messages | Commit text sent to the model as delimited data, model told to ignore instructions in it; the agent's token can only post its own entries anyway | `agent.py` |
| Source code leaking to the AI service | Only the commit message and changed file names are sent, never the diff | `agent.py` |
| Malformed or malicious input | Length limits, repo/commit format checks, control characters stripped | `mcp_server.py` |
| AI outage blocking work | Falls back to the full commit message; the hook never blocks a push | `agent.py` |

All covered by `tests/test_security.py` (29 tests).

## Run it (macOS / Linux)

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python auth_server.py        # terminal 1  (http://127.0.0.1:9000)
python mcp_server.py         # terminal 2  (http://127.0.0.1:8000/mcp)

# terminal 3
python agent.py whoami                                  # opens browser; sign in as aaron / demo-password
python agent.py log --repo-path ~/code/some-repo        # post the latest commit
python agent.py doc                                     # read the team changelog
python agent.py install-hook ~/code/some-repo           # post automatically on every git push

export ANTHROPIC_API_KEY=...                            # optional: AI summaries instead of raw commit messages
python agent.py log --headless --user maya --password maya-password   # no browser (demos)
pytest -v                                               # security test suite
```

## Project layout

| File | Role |
|---|---|
| `auth_server.py` | Minimal OAuth authorization server (stands in for Entra ID / Okta) |
| `mcp_server.py` | The changelog MCP server: JWT verification, scopes, input validation |
| `oauth_login.py` | Agent login: discovery, PKCE, state check, token cache |
| `agent.py` | The agent CLI: reads git, summarizes with Claude, calls the MCP tools, installs the hook |
| `config.py` | URLs, client registration, scopes, demo users |
| `tests/test_security.py` | Attack-style tests for every control above |

## What production would add

- A real identity provider (e.g. a **Microsoft Entra ID** app registration) instead of `auth_server.py`.
  The MCP server barely changes, since it only needs the issuer, audience and JWKS URL.
  Conditional access (MFA, managed devices) then applies automatically at sign-in.
- HTTPS everywhere, refresh tokens with rotation (so the hook doesn't need a browser every 5 minutes), and revocation.
- Dynamic Client Registration (RFC 7591), a database, key rotation (the `kid` header already supports it),
  rate limiting and audit logs.
- Posting the changelog into a real doc (Confluence, SharePoint, a Google Doc) as a second, read-only view.

## How this was built

Built with the assistance of [Claude Code](https://claude.com/claude-code). 