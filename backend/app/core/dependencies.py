from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer

from app.core.config import get_settings
from app.core.security import decode_access_token, hash_password
from app.db.repositories import UserRepository


oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login", auto_error=False)



async def get_database(request: Request):
    session_maker = getattr(request.app.state, "session_maker", None)
    if session_maker is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database is not ready")

    async with session_maker() as session:
        yield session


async def get_current_user(token: str = Depends(oauth2_scheme), database=Depends(get_database)):
    repository = UserRepository(database)
    settings = get_settings()

    if not token:
        user = await repository.find_by_email(settings.demo_user_email)
        if not user:
            user = await repository.create_user(settings.demo_user_email, hash_password("guest-access-disabled"))
        return user

    try:
        token_data = decode_access_token(token)
        user = await repository.find_by_id(token_data["sub"])
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    if not user:
        user = await repository.find_by_email(settings.demo_user_email)
        if not user:
            user = await repository.create_user(settings.demo_user_email, hash_password("guest-access-disabled"))
    return user
