"""Pinned JWT trust configuration; never discover a key/issuer from untrusted metadata."""
import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit
import jwt
from .contracts import Principal


def authenticate(token, settings, store, *, remote=False):
    if settings.jwt_public_key:
        if not settings.jwt_issuer or not settings.jwt_audience:
            raise PermissionError("Incomplete authentication configuration")
        try:
            claims = jwt.decode(token, settings.jwt_public_key, algorithms=["RS256", "ES256"],
                issuer=settings.jwt_issuer, audience=settings.jwt_audience,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]})
            if not isinstance(claims["sub"], str) or not isinstance(claims.get("agent_id"), str) or not claims["agent_id"]:
                raise ValueError("Verified agent claim required")
            scope = claims.get("scope", "")
            if not isinstance(scope, str):
                raise ValueError("Invalid scope claim")
            return Principal(subject=claims["sub"], agent=claims["agent_id"], issuer=claims["iss"],
                audience=settings.jwt_audience, scopes=scope.split())
        except (jwt.PyJWTError, ValueError, TypeError):
            raise PermissionError("Invalid or expired access token") from None
    if remote:
        raise PermissionError("HTTP MCP requires a configured issuer, audience and pinned verification key")
    return store.authenticate(token)


@dataclass
class AuthorizationAttempt:
    issuer: str
    token_endpoint: str
    resource: str
    redirect_uri: str
    client_id: str
    state: str
    verifier: str
    expires: float
    issuer_parameter_required: bool
    used: bool = False

    @classmethod
    def create(cls, *, issuer, token_endpoint, resource, redirect_uri, client_id, issuer_parameter_required=True):
        for url in (issuer, token_endpoint, resource, redirect_uri):
            parsed = urlsplit(url)
            if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
                raise ValueError("OAuth endpoints must be prevalidated HTTPS URLs")
        return cls(issuer, token_endpoint, resource, redirect_uri, client_id,
                   secrets.token_urlsafe(32), secrets.token_urlsafe(64), time.time() + 300, issuer_parameter_required)

    def authorization_parameters(self, scopes):
        challenge = base64.urlsafe_b64encode(hashlib.sha256(self.verifier.encode()).digest()).decode().rstrip("=")
        return {"response_type": "code", "client_id": self.client_id, "redirect_uri": self.redirect_uri,
                "resource": self.resource, "scope": " ".join(sorted(set(scopes))), "state": self.state,
                "code_challenge_method": "S256", "code_challenge": challenge}

    def exchange_parameters(self, *, state, issuer, code):
        if self.used or time.time() >= self.expires or not secrets.compare_digest(state, self.state):
            raise PermissionError("Expired or mismatched OAuth authorization attempt")
        if (issuer is None and self.issuer_parameter_required) or (issuer is not None and issuer != self.issuer):
            raise PermissionError("Authorization response issuer mismatch")
        if not code or len(code) > 4096:
            raise ValueError("Invalid authorization code")
        self.used = True
        return {"grant_type": "authorization_code", "code": code, "client_id": self.client_id,
                "redirect_uri": self.redirect_uri, "code_verifier": self.verifier, "resource": self.resource}
