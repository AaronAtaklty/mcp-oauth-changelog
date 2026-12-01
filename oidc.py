"""
OpenID Connect: checking an ID token.

An ID token answers "who just signed in?" for the app that asked. The app must check it the
same way the MCP server checks access tokens, plus two OIDC-specific things:
  - aud must be THIS app's client_id (an ID token issued to another app is not for us)
  - nonce must match the random value this app sent at login (stops replayed ID tokens)
  - if the app asked for a recent login (max_age), auth_time must be recent enough
"""
import time
import secrets
from functools import lru_cache

import jwt
from jwt import PyJWKClient

import config


@lru_cache(maxsize=1)
def _jwks() -> PyJWKClient:
    return PyJWKClient(f"{config.AUTH_SERVER_URL}/jwks.json", cache_keys=True)


def verify_id_token(id_token: str, client_id: str, expected_nonce: str,
                    max_age: int | None = None) -> dict:
    """Return the ID token's claims, or raise ValueError if any check fails."""
    try:
        key = _jwks().get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token, key,
            algorithms=["RS256"],           # pinned algorithm
            issuer=config.AUTH_SERVER_URL,  # from our identity provider
            audience=client_id,             # issued to THIS app
            options={"require": ["exp", "iat", "iss", "aud", "sub", "nonce"]},
            leeway=5,
        )
    except jwt.PyJWTError as e:
        raise ValueError(f"invalid ID token: {e.__class__.__name__}") from None
    if not secrets.compare_digest(claims["nonce"], expected_nonce):
        raise ValueError("invalid ID token: nonce mismatch (possible replay)")
    if max_age is not None:
        auth_time = claims.get("auth_time")
        if not isinstance(auth_time, int) or time.time() - auth_time > max_age + 5:
            raise ValueError("invalid ID token: login is not recent enough (max_age)")
    return claims
