from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

from .core.security import decode_access_token, hash_password
from .db import UserRepository


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)
GUEST_EMAIL = "guest@vulnwatch.local"


def get_database(request: Request):
    return request.app.state.db


async def get_current_user(request: Request, token: str | None = Depends(oauth2_scheme)):
    repo = UserRepository(request.app.state.db)
    if not token:
        user = await repo.find_by_email(GUEST_EMAIL)
        if not user:
            user = await repo.create(GUEST_EMAIL, hash_password("guest-access-disabled"))
        return user

    try:
        payload = decode_access_token(token)
        user_id = payload.get("sub")
        if not user_id:
            raise ValueError("Invalid authentication token")
        user = await repo.find_by_id(user_id)
    except Exception:
        user = await repo.find_by_email(GUEST_EMAIL)
        if not user:
            user = await repo.create(GUEST_EMAIL, hash_password("guest-access-disabled"))

    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found")

    return user
