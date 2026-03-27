from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from enum import Enum
from typing import Generator, List, Optional

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, ForeignKey, Integer, String, create_engine
from sqlalchemy.orm import Session, declarative_base, relationship, sessionmaker


DATABASE_URL = "sqlite:///./todo.db"

engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False}
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

SECRET_KEY = "my_super_secret_key_for_lab"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

tasks_cache = {}


def clear_tasks_cache():
    tasks_cache.clear()


class UserORM(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, nullable=False, index=True)
    hashed_password = Column(String, nullable=False)

    tasks = relationship("TaskORM", back_populates="owner", cascade="all, delete-orphan")


class TaskORM(Base):
    __tablename__ = "tasks"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String, nullable=False)
    description = Column(String, nullable=False)
    status = Column(String, nullable=False)
    priority = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    owner_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    owner = relationship("UserORM", back_populates="tasks")


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    yield


app = FastAPI(
    title="ToDo FastAPI App",
    description="Веб-приложение для управления списком задач",
    version="1.0.0",
    lifespan=lifespan
)


class StatusEnum(str, Enum):
    pending = "в ожидании"
    in_progress = "в работе"
    done = "завершено"


class UserRegister(BaseModel):
    username: str = Field(..., min_length=3, max_length=50)
    password: str = Field(..., min_length=4, max_length=100)


class Token(BaseModel):
    access_token: str
    token_type: str


class TaskCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    description: str = Field(..., min_length=1, max_length=2000)
    status: StatusEnum = Field(default=StatusEnum.pending)
    priority: int = Field(default=1, ge=1, le=10)


class TaskUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=1, max_length=200)
    description: Optional[str] = Field(default=None, min_length=1, max_length=2000)
    status: Optional[StatusEnum] = None
    priority: Optional[int] = Field(default=None, ge=1, le=10)


class TaskOut(BaseModel):
    id: int
    title: str
    description: str
    status: str
    priority: int
    created_at: datetime
    owner_id: int

    class Config:
        from_attributes = True


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def get_user_by_username(db: Session, username: str) -> Optional[UserORM]:
    return db.query(UserORM).filter(UserORM.username == username).first()


def get_user_by_id(db: Session, user_id: int) -> Optional[UserORM]:
    return db.query(UserORM).filter(UserORM.id == user_id).first()


def authenticate_user(db: Session, username: str, password: str) -> Optional[UserORM]:
    user = get_user_by_username(db, username)
    if user is None:
        return None
    if not verify_password(password, user.hashed_password):
        return None
    return user


def create_access_token(data: dict, expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()

    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)

    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db)
) -> UserORM:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Не удалось проверить токен",
        headers={"WWW-Authenticate": "Bearer"},
    )

    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")

        if user_id is None:
            raise credentials_exception

        user = get_user_by_id(db, int(user_id))
        if user is None:
            raise credentials_exception

        return user

    except (JWTError, ValueError):
        raise credentials_exception


@app.get("/")
def root():
    return {"message": "Сервис управления задачами работает"}


@app.post("/register")
def register(user_data: UserRegister, db: Session = Depends(get_db)):
    existing_user = get_user_by_username(db, user_data.username)
    if existing_user is not None:
        raise HTTPException(status_code=400, detail="Пользователь уже существует")

    new_user = UserORM(
        username=user_data.username,
        hashed_password=get_password_hash(user_data.password)
    )

    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return {"message": "Пользователь успешно зарегистрирован"}


@app.post("/login", response_model=Token)
def login(
    form_data: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db)
):
    user = authenticate_user(db, form_data.username, form_data.password)
    if user is None:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")

    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": str(user.id)},
        expires_delta=access_token_expires
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }


@app.post("/tasks", response_model=TaskOut, status_code=201)
def create_task(
    task_data: TaskCreate,
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    new_task = TaskORM(
        title=task_data.title,
        description=task_data.description,
        status=task_data.status.value,
        priority=task_data.priority,
        owner_id=current_user.id
    )

    db.add(new_task)
    db.commit()
    db.refresh(new_task)
    clear_tasks_cache()
    return new_task


@app.get("/tasks", response_model=List[TaskOut])
def get_all_tasks(
    sort_by: Optional[str] = Query(default=None),
    order: str = Query(default="asc", pattern="^(asc|desc)$"),
    search: Optional[str] = Query(default=None),
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    query = db.query(TaskORM).filter(TaskORM.owner_id == current_user.id)

    if search is not None and search.strip() != "":
        search_lower = search.lower()
        tasks = query.all()
        result = [
            task for task in tasks
            if search_lower in task.title.lower()
            or search_lower in task.description.lower()
        ]
    else:
        result = query.all()

    if sort_by is not None:
        allowed_sort_fields = {"title", "status", "created_at"}
        if sort_by not in allowed_sort_fields:
            raise HTTPException(
                status_code=400,
                detail="sort_by должен быть одним из: title, status, created_at"
            )

        reverse = order == "desc"

        if sort_by == "title":
            result = sorted(result, key=lambda task: task.title.lower(), reverse=reverse)
        elif sort_by == "status":
            result = sorted(result, key=lambda task: task.status.lower(), reverse=reverse)
        elif sort_by == "created_at":
            result = sorted(result, key=lambda task: task.created_at, reverse=reverse)

    return result


@app.get("/tasks/{task_id}", response_model=TaskOut)
def get_task(
    task_id: int,
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    task = db.query(TaskORM).filter(
        TaskORM.id == task_id,
        TaskORM.owner_id == current_user.id
    ).first()

    if task is None:
        raise HTTPException(status_code=404, detail="Задача не найдена")

    return task


@app.put("/tasks/{task_id}", response_model=TaskOut)
def update_task(
    task_id: int,
    task_data: TaskUpdate,
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    task = db.query(TaskORM).filter(
        TaskORM.id == task_id,
        TaskORM.owner_id == current_user.id
    ).first()

    if task is None:
        raise HTTPException(status_code=404, detail="Задача не найдена")

    if task_data.title is not None:
        task.title = task_data.title
    if task_data.description is not None:
        task.description = task_data.description
    if task_data.status is not None:
        task.status = task_data.status.value
    if task_data.priority is not None:
        task.priority = task_data.priority

    db.commit()
    db.refresh(task)
    clear_tasks_cache()
    return task


@app.delete("/tasks/{task_id}")
def delete_task(
    task_id: int,
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    task = db.query(TaskORM).filter(
        TaskORM.id == task_id,
        TaskORM.owner_id == current_user.id
    ).first()

    if task is None:
        raise HTTPException(status_code=404, detail="Задача не найдена")

    db.delete(task)
    db.commit()
    clear_tasks_cache()
    return {"message": "Задача удалена"}


@app.get("/tasks/top/{n}", response_model=List[TaskOut])
def get_top_priority_tasks(
    n: int,
    current_user: UserORM = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if n <= 0:
        raise HTTPException(status_code=400, detail="n должно быть больше 0")

    cache_key = f"user_{current_user.id}_top_{n}"

    if cache_key in tasks_cache:
        print("Взято из кэша")
        return tasks_cache[cache_key]

    print("Посчитано заново")
    tasks = db.query(TaskORM).filter(TaskORM.owner_id == current_user.id).all()
    sorted_tasks = sorted(tasks, key=lambda task: task.priority, reverse=True)
    result = sorted_tasks[:n]

    tasks_cache[cache_key] = result
    return result