"""Shared settings. Override with environment variables if you change ports."""
import os

AUTH_SERVER_URL = os.getenv("AUTH_SERVER_URL", "http://127.0.0.1:9000")
MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000")

# The "resource" (audience) a token must be issued for. This is the MCP endpoint itself,
# so a token minted for some other API can't be replayed against this server.
MCP_RESOURCE = f"{MCP_SERVER_URL}/mcp"

# The one pre-registered client: the changelog agent that runs on each developer's machine.
# It's a *public* client (a command-line tool can't keep a secret), which is why PKCE is required.
CLIENT_ID = "changelog-agent"
CLIENT_REDIRECT_URI = "http://127.0.0.1:8765/callback"

SCOPES = {
    "updates:write": "Post updates about your own pushes to the team changelog",
    "doc:read": "Read the team changelog",
}

# Demo users. A real deployment would delegate login to Microsoft Entra ID, Okta, etc.
USERS = {
    "aaron": {"password": "demo-password", "name": "Aaron"},
    "maya": {"password": "maya-password", "name": "Maya"},
}

ACCESS_TOKEN_TTL_SECONDS = 300   # short-lived on purpose
AUTH_CODE_TTL_SECONDS = 60
