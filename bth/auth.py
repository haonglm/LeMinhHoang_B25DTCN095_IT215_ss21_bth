from datetime import datetime, timezone, timedelta
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from FastAPI.ss21.bth.database import get_db
import FastAPI.ss21.bth.models as models

SECRET_KEY = "SECRET_KEY"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Khởi tạo OAuth2 scheme để lấy Bearer Token từ Header
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/auth/login")

# Băm mật khẩu
def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    hashed = bcrypt.hashpw(password.encode("utf-8"), salt)
    return hashed.decode("utf-8")

# Kiểm tra mật khẩu
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))

# Tạo JWT Token với payload tối thiểu
def create_access_token(email: str, user_id: int) -> str:
    expire_time = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": email,
        "user_id": user_id,
        "exp": expire_time
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return token

# giải mã token và lấy user hiện tại cho route /users/me
def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    auth_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Token không hợp lệ hoặc đã hết hạn",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        email: str = payload.get("sub")
        user_id: int = payload.get("user_id")
        if email is None or user_id is None:
            raise auth_exception
    except jwt.PyJWTError:
        raise auth_exception

    # Lấy thông tin user từ database
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if user is None:
        raise auth_exception
    return user