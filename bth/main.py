from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy.orm import Session

from FastAPI.ss21.bth.database import engine, get_db
import FastAPI.ss21.bth.models as models
import FastAPI.ss21.bth.schemas as schemas
import auth

models.Base.metadata.create_all(bind=engine)

app = FastAPI()

# Đăng ký
@app.post("/auth/register", response_model=schemas.UserResponse, status_code=status.HTTP_201_CREATED)
def register(user_in: schemas.UserCreate, db: Session = Depends(get_db)):
    # Kiểm tra tồn tại 
    existing_user = db.query(models.User).filter(models.User.email == user_in.email).first()
    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email đã được đăng ký"
        )
    
    # Băm mật khẩu bằng Bcrypt và lưu vào DB
    hashed_pwd = auth.hash_password(user_in.password)
    new_user = models.User(email=user_in.email, password_hash=hashed_pwd)
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user

# Đăng nhập
@app.post("/auth/login", response_model=schemas.TokenResponse)
def login(user_in: schemas.UserLogin, db: Session = Depends(get_db)):
    # Tìm tài khoản theo email
    user = db.query(models.User).filter(models.User.email == user_in.email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email hoặc mật khẩu không chính xác"
        )
    
    # Đối chiếu mật khẩu
    if not auth.verify_password(user_in.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Email hoặc mật khẩu không chính xác"
        )
    
    # Cấp token
    token = auth.create_access_token(email=user.email, user_id=user.id)
    return {"access_token": token, "token_type": "bearer"}

# Xem thông tin cá nhân
@app.get("/users/me", response_model=schemas.UserResponse)
def get_my_info(current_user: models.User = Depends(auth.get_current_user)):
    return current_user