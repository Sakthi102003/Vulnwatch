from fastapi import APIRouter, Depends, HTTPException, Request, status

from ..core.security import create_access_token, hash_password, verify_password
from ..db import UserRepository
from ..dependencies import get_database
from ..schemas import AuthResponse, LoginRequest, RegisterRequest

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/register", response_model=AuthResponse)
async def register_user(payload: RegisterRequest, request: Request, db=Depends(get_database)):
    repo = UserRepository(db)
    existing = await repo.find_by_email(payload.email)
    if existing:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Email is already registered")

    user = await repo.create(payload.email, hash_password(payload.password))
    token = create_access_token(subject=str(user["_id"]), email=user["email"])
    return AuthResponse(access_token=token, user=repo.to_public(user))


@router.post("/login", response_model=AuthResponse)
async def login_user(payload: LoginRequest, db=Depends(get_database)):
    repo = UserRepository(db)
    user = await repo.find_by_email(payload.email)
    if not user or not verify_password(payload.password, user["password_hash"]):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    token = create_access_token(subject=str(user["_id"]), email=user["email"])
    return AuthResponse(access_token=token, user=repo.to_public(user))
