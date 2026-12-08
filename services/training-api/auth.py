import os

import jwt
from fastapi import HTTPException, Request


def _read_token(request: Request) -> str:
    token = request.cookies.get("access_token", "")
    if token:
        return token
    scheme, _, value = request.headers.get("Authorization", "").partition(" ")
    return value.strip() if scheme.lower() == "bearer" else ""


def require_roles(*roles: str):
    allowed = frozenset(roles)

    def check(request: Request) -> dict:
        secret = os.getenv("JWT_SECRET", "")
        if not secret.strip():
            raise HTTPException(status_code=503, detail="auth not configured")

        token = _read_token(request)
        if not token:
            raise HTTPException(status_code=401, detail="missing access token")

        try:
            claims = jwt.decode(
                token, secret, algorithms=["HS256"], options={"require": ["exp"]}
            )
        except jwt.PyJWTError:
            raise HTTPException(status_code=401, detail="invalid access token")

        if claims.get("type") or claims.get("purpose") or not claims.get("user_id"):
            raise HTTPException(status_code=401, detail="invalid access token")

        if str(claims.get("role", "")).strip().lower() not in allowed:
            raise HTTPException(status_code=403, detail="insufficient permissions")

        return claims

    check.allowed_roles = allowed
    return check
