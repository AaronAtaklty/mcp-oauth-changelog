"""Shared settings. Override with environment variables if you change ports."""
import os

AUTH_SERVER_URL = os.getenv("AUTH_SERVER_URL", "http://127.0.0.1:9000")
MCP_SERVER_URL = os.getenv("MCP_SERVER_URL", "http://127.0.0.1:8000")
WEB_APP_URL = os.getenv("WEB_APP_URL", "http://127.0.0.1:8100")

# The "resource" (audience) an access token must be issued for. This is the MCP endpoint itself,
# so a token minted for some other API can't be replayed against this server.
MCP_RESOURCE = f"{MCP_SERVER_URL}/mcp"

# Registered client apps. Two apps on one login server is what makes SSO possible.
#  - The agent is a PUBLIC client: a command-line tool on a laptop can't keep a secret,
#    so it has none and relies on PKCE.
#  - The website is a CONFIDENTIAL client: it runs on a server, so it can keep a secret
#    and proves its identity with it when redeeming codes (and still uses PKCE too).
CLIENT_ID = "changelog-agent"
CLIENT_REDIRECT_URI = "http://127.0.0.1:8765/callback"
WEB_CLIENT_ID = "changelog-web"
WEB_CLIENT_SECRET = os.getenv("WEB_CLIENT_SECRET", "dev-only-web-secret-change-me")

CLIENTS = {
    CLIENT_ID: {"name": "Changelog agent", "redirect_uri": CLIENT_REDIRECT_URI, "secret": None},
    WEB_CLIENT_ID: {"name": "Changelog website", "redirect_uri": f"{WEB_APP_URL}/callback",
                    "secret": WEB_CLIENT_SECRET},
}

SCOPES = {
    # OpenID Connect scopes: who the user is
    "openid": "Sign you in",
    "profile": "See your name",
    "email": "See your email address",
    # API scopes: what the app may do
    "updates:write": "Post updates about your own pushes to the team changelog",
    "doc:read": "Read the team changelog",
}

# Demo users. A real deployment would delegate login to Microsoft Entra ID, Okta, etc.
USERS = {
    "aaron": {"password": "demo-password", "name": "Aaron Ataklty", "email": "aaron@example.com"},
    "maya": {"password": "maya-password", "name": "Maya", "email": "maya@example.com"},
}

ACCESS_TOKEN_TTL_SECONDS = 300      # short-lived on purpose
ID_TOKEN_TTL_SECONDS = 300
AUTH_CODE_TTL_SECONDS = 60

# --- How long "staying signed in" (the SSO session) lasts -------------------------------------
# Companies tune these in their identity provider (Entra ID calls it "sign-in frequency").
SSO_SESSION_TTL_SECONDS = 2 * 3600   # absolute limit: sign in again after 2 hours, no matter what
SSO_IDLE_TIMEOUT_SECONDS = 30 * 60   # idle limit: 30 minutes with no sign-ins ends the session
# Step-up for write access: posting as you needs a password entered in the last 15 minutes.
# Read-only apps (the website) can use SSO; apps that act as you (the agent) can't coast on it.
WRITE_SCOPES = {"updates:write"}
WRITE_MAX_AGE_SECONDS = 15 * 60

# Cookies get the Secure flag (HTTPS only) automatically once the servers run on https://.
COOKIE_SECURE = AUTH_SERVER_URL.startswith("https://")
