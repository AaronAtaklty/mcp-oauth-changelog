"""
The MCP server: a shared team changelog that AI agents write to.

Each developer runs a small agent (agent.py). After they push code, the agent summarizes the
commit and posts it here. Teammates and managers read one combined doc instead of chasing
people for status updates.

Security happens in two layers:
  Layer 1, every HTTP request: the bearer token must be a valid JWT from our issuer, for this
           server (aud), not expired, and signed by the issuer's key. No token, or a bad one,
           gets a 401 that tells the client where to go to log in (RFC 9728).
  Layer 2, every tool call: the token must carry the scope that tool needs (least privilege),
           and an entry's author always comes from the token, never from the request, so an
           agent can't post as someone else.
"""
import re
import time
from datetime import datetime, timezone

import anyio
import jwt
from jwt import PyJWKClient

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

import config


class JWTTokenVerifier:
    """Validates access tokens locally using the issuer's published public keys (JWKS)."""

    def __init__(self, issuer: str, audience: str, jwks_url: str):
        self.issuer = issuer
        self.audience = audience
        # Fetches /jwks.json and caches keys; looks a key up by the token's "kid" header.
        self._jwks = PyJWKClient(jwks_url, cache_keys=True)

    def _decode(self, token: str) -> dict:
        signing_key = self._jwks.get_signing_key_from_jwt(token)
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],      # pin the algorithm: blocks "alg: none" and HS256 tricks
            issuer=self.issuer,        # must come from OUR auth server
            audience=self.audience,    # must be minted for THIS server
            options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            leeway=5,                  # small clock-skew allowance (seconds)
        )

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims = await anyio.to_thread.run_sync(self._decode, token)
        except Exception:
            # Any failure (bad signature, expired, wrong aud/iss, malformed) means "not
            # authenticated". Don't leak which check failed to the caller.
            return None
        return AccessToken(
            token=token,
            client_id=claims.get("client_id", ""),
            scopes=claims.get("scope", "").split(),
            expires_at=claims["exp"],
            resource=claims["aud"],
            subject=claims["sub"],
            claims=claims,
        )


mcp = MCPServer(
    name="team-changelog",
    instructions="A shared team changelog. Agents post push summaries; teammates read the doc.",
    token_verifier=JWTTokenVerifier(
        issuer=config.AUTH_SERVER_URL,
        audience=config.MCP_RESOURCE,
        jwks_url=f"{config.AUTH_SERVER_URL}/jwks.json",
    ),
    auth=AuthSettings(
        issuer_url=config.AUTH_SERVER_URL,          # advertised to clients for discovery
        resource_server_url=config.MCP_RESOURCE,    # this server's identity (token audience)
        validate_token_resource=True,               # SDK re-checks aud == this server
    ),
)

# In-memory storage. A real deployment would use a database.
# Summaries can run several lines (intro + bullet points); newlines are kept, other
# control characters are stripped.
_entries: list[dict] = []

_REPO_RE = re.compile(r"^[A-Za-z0-9._/-]{1,100}$")
_COMMIT_RE = re.compile(r"^[0-9a-f]{7,40}$")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def _require_scope(scope: str) -> str:
    """Layer 2: check the scope for this specific tool. Returns the caller's user id."""
    token = get_access_token()
    if token is None:
        raise ToolError("unauthenticated")
    if scope not in token.scopes:
        raise ToolError(f"insufficient_scope: this tool requires '{scope}'")
    return token.subject


@mcp.tool()
def whoami() -> dict:
    """Show who the current access token belongs to and what it allows."""
    token = get_access_token()
    if token is None:
        raise ToolError("unauthenticated")
    return {"user": token.subject, "client_id": token.client_id, "scopes": token.scopes,
            "expires_at": token.expires_at}


@mcp.tool()
def log_update(summary: str, repo: str, commit: str) -> str:
    """Post a summary of a push to the team changelog. Requires updates:write.

    The author is taken from the access token, not from the arguments, so an agent can only
    post updates as the user who signed in.
    """
    author = _require_scope("updates:write")
    # Input validation: summaries come from commit messages and AI output, so treat them as
    # untrusted. Strip control characters and cap the length; check repo/commit formats.
    summary = _CONTROL_CHARS.sub("", summary).strip()
    if not 1 <= len(summary) <= 4000:
        raise ToolError("summary must be 1-4000 characters")
    if not _REPO_RE.match(repo):
        raise ToolError("invalid repo name")
    if not _COMMIT_RE.match(commit):
        raise ToolError("commit must be a 7-40 character hex hash")
    _entries.append({"author": author, "repo": repo, "commit": commit[:7],
                     "summary": summary, "at": int(time.time())})
    return f"Logged update for {author} in {repo} ({commit[:7]})"


@mcp.tool()
def get_team_doc() -> str:
    """Return the team changelog as Markdown, grouped by person, newest first. Requires doc:read."""
    _require_scope("doc:read")
    if not _entries:
        return "# Team changelog\n\n_No updates yet._"
    lines = ["# Team changelog"]
    for author in sorted({e["author"] for e in _entries}):
        lines.append(f"\n## {author}")
        for e in sorted((e for e in _entries if e["author"] == author),
                        key=lambda e: e["at"], reverse=True):
            when = datetime.fromtimestamp(e["at"], tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            lines.append(f"\n### {e['repo']} `{e['commit']}` ({when})\n\n{e['summary']}")
    return "\n".join(lines)


app = mcp.streamable_http_app()

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=int(config.MCP_SERVER_URL.rsplit(":", 1)[1]))
