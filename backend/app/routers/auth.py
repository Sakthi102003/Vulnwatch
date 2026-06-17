from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.core.config import get_settings
from app.core.dependencies import get_database
from app.core.security import create_access_token, hash_password, verify_password
from app.db.repositories import UserRepository
from app.schemas import AuthResponse, UserCreate, UserLogin, UserPublic

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=AuthResponse)
async def register(payload: UserCreate, database=Depends(get_database)):
    repository = UserRepository(database)
    existing = await repository.find_by_email(payload.email)
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email is already registered")

    user = await repository.create_user(payload.email, hash_password(payload.password))
    token = create_access_token(subject=user["id"], email=user["email"])
    return AuthResponse(access_token=token, user=UserPublic(**user))


@router.post("/login", response_model=AuthResponse)
async def login(payload: UserLogin, database=Depends(get_database)):
    repository = UserRepository(database)
    user = await repository.find_by_email(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")

    token = create_access_token(subject=user["id"], email=user["email"])
    return AuthResponse(access_token=token, user=UserPublic(**user))
