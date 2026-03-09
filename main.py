import base64
import hashlib
import hmac
import json
import os
from datetime import datetime, timedelta, timezone
from enum import Enum
from threading import Lock
from typing import Annotated, Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Path, Query, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from pydantic import BaseModel, ConfigDict, Field, model_validator

app = FastAPI(
    title="Todo API Demo",
    version="1.1.0",
    description=(
        "A beginner-friendly Todo API with CRUD, pagination, validation and error codes.\n\n"
        "Demo login credentials:\n"
        "- username: `admin`\n"
        "- password: `admin123`"
    ),
)


class ErrorResponse(BaseModel):
    code: str
    message: str
    details: dict | list[dict] | None = None


class TodoStatus(str, Enum):
    todo = "todo"
    in_progress = "in_progress"
    done = "done"


class TodoBase(BaseModel):
    title: Annotated[
        str,
        Field(min_length=1, max_length=100, description="Todo title, 1-100 chars"),
    ]
    description: Annotated[
        str | None,
        Field(default=None, max_length=500, description="Todo description, <= 500 chars"),
    ]
    status: TodoStatus = TodoStatus.todo


class TodoCreate(TodoBase):
    pass


class TodoUpdate(BaseModel):
    title: Annotated[str | None, Field(default=None, min_length=1, max_length=100)] = None
    description: Annotated[str | None, Field(default=None, max_length=500)] = None
    status: TodoStatus | None = None

    @model_validator(mode="after")
    def validate_at_least_one_field(self):
        if self.title is None and self.description is None and self.status is None:
            raise ValueError("At least one field must be provided for update.")
        return self


class Todo(TodoBase):
    id: int
    created_at: datetime
    updated_at: datetime
    model_config = ConfigDict(from_attributes=True)


class PaginationMeta(BaseModel):
    page: int
    page_size: int
    total: int
    total_pages: int


class TodoListResponse(BaseModel):
    items: list[Todo]
    pagination: PaginationMeta


class User(BaseModel):
    username: str
    full_name: str | None = None


class UserInDB(User):
    password_hash: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int


class RegisterRequest(BaseModel):
    username: Annotated[
        str,
        Field(
            min_length=3,
            max_length=30,
            pattern=r"^[a-zA-Z0-9_.-]+$",
            description="3-30 chars: letters, numbers, underscore, dot, dash",
        ),
    ]
    password: Annotated[
        str,
        Field(min_length=8, max_length=128, description="Raw password, 8-128 chars"),
    ]
    full_name: Annotated[str | None, Field(default=None, max_length=80)] = None


class ChangePasswordRequest(BaseModel):
    current_password: Annotated[
        str,
        Field(min_length=8, max_length=128, description="Current password"),
    ]
    new_password: Annotated[
        str,
        Field(min_length=8, max_length=128, description="New password"),
    ]

    @model_validator(mode="after")
    def validate_new_password(self):
        if self.current_password == self.new_password:
            raise ValueError("new_password must be different from current_password.")
        return self


class MessageResponse(BaseModel):
    message: str


JWT_ALGORITHM = "HS256"
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "dev-only-change-this-secret")
ACCESS_TOKEN_EXPIRE_MINUTES = 30

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/login", auto_error=False)

# In-memory stores for demo usage.
_todos: dict[int, Todo] = {}
_next_todo_id = 1
_store_lock = Lock()
_user_lock = Lock()


def _hash_password(raw_password: str) -> str:
    return hashlib.sha256(raw_password.encode("utf-8")).hexdigest()


def _normalize_username(raw_username: str) -> str:
    return raw_username.strip().lower()


def _validate_password_strength(raw_password: str) -> bool:
    # Keep the rule easy to understand for beginners: at least one letter + one digit.
    has_alpha = any(ch.isalpha() for ch in raw_password)
    has_digit = any(ch.isdigit() for ch in raw_password)
    return has_alpha and has_digit


_users: dict[str, UserInDB] = {
    "admin": UserInDB(
        username="admin",
        full_name="Demo Administrator",
        password_hash=_hash_password("admin123"),
    )
}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _api_error(
    status_code: int,
    code: str,
    message: str,
    details: dict | list[dict] | None = None,
    headers: dict[str, str] | None = None,
) -> HTTPException:
    return HTTPException(
        status_code=status_code,
        detail=ErrorResponse(code=code, message=message, details=details).model_dump(),
        headers=headers,
    )


def _verify_password(raw_password: str, password_hash: str) -> bool:
    return hmac.compare_digest(_hash_password(raw_password), password_hash)


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(raw: str) -> bytes:
    padded = raw + ("=" * (-len(raw) % 4))
    return base64.urlsafe_b64decode(padded)


def _encode_jwt(payload: dict[str, Any]) -> str:
    header = {"alg": JWT_ALGORITHM, "typ": "JWT"}
    header_segment = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    payload_segment = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    signature = hmac.new(
        JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()
    return f"{header_segment}.{payload_segment}.{_b64url_encode(signature)}"


def _decode_jwt(token: str) -> dict[str, Any]:
    parts = token.split(".")
    if len(parts) != 3:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token format is invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    header_segment, payload_segment, signature_segment = parts
    signing_input = f"{header_segment}.{payload_segment}".encode("ascii")
    expected_signature = hmac.new(
        JWT_SECRET_KEY.encode("utf-8"), signing_input, hashlib.sha256
    ).digest()

    try:
        provided_signature = _b64url_decode(signature_segment)
    except (ValueError, TypeError) as exc:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token signature is invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not hmac.compare_digest(provided_signature, expected_signature):
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token signature does not match.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = json.loads(_b64url_decode(payload_segment).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, TypeError) as exc:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token payload is invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    exp = payload.get("exp")
    if not isinstance(exp, int):
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token payload is missing `exp`.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if int(_now_utc().timestamp()) >= exp:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="TOKEN_EXPIRED",
            message="Token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return payload


def _create_access_token(username: str) -> tuple[str, int]:
    now = _now_utc()
    expires_at = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": username,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    return _encode_jwt(payload), int((expires_at - now).total_seconds())


def get_current_user(token: Annotated[str | None, Depends(oauth2_scheme)]) -> User:
    if not token:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="AUTH_REQUIRED",
            message="Authentication is required. Use Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    payload = _decode_jwt(token)
    username = payload.get("sub")
    if not isinstance(username, str) or not username:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Token payload is missing `sub`.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    user = _users.get(username)
    if user is None:
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="USER_NOT_FOUND",
            message="Token subject user does not exist.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return User(username=user.username, full_name=user.full_name)


def _get_todo_or_404(todo_id: int) -> Todo:
    todo = _todos.get(todo_id)
    if todo is None:
        raise _api_error(
            status_code=status.HTTP_404_NOT_FOUND,
            code="TODO_NOT_FOUND",
            message=f"Todo id={todo_id} does not exist.",
        )
    return todo


def _ensure_title_unique(title: str, exclude_todo_id: int | None = None) -> None:
    target = title.strip().casefold()
    for existing_id, existing_todo in _todos.items():
        if exclude_todo_id is not None and existing_id == exclude_todo_id:
            continue
        if existing_todo.title.strip().casefold() == target:
            raise _api_error(
                status_code=status.HTTP_409_CONFLICT,
                code="TODO_TITLE_EXISTS",
                message="A todo with the same title already exists.",
                details={"title": title},
            )


@app.exception_handler(HTTPException)
async def handle_http_exception(_: Request, exc: HTTPException):
    if isinstance(exc.detail, dict) and {"code", "message"}.issubset(exc.detail.keys()):
        return JSONResponse(status_code=exc.status_code, content=exc.detail, headers=exc.headers)

    fallback = ErrorResponse(code="HTTP_ERROR", message=str(exc.detail)).model_dump()
    return JSONResponse(status_code=exc.status_code, content=fallback, headers=exc.headers)


@app.exception_handler(RequestValidationError)
async def handle_validation_exception(_: Request, exc: RequestValidationError):
    payload = ErrorResponse(
        code="PARAM_VALIDATION_ERROR",
        message="Request parameters failed validation.",
        details=exc.errors(),
    ).model_dump()
    return JSONResponse(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, content=payload)


@app.get("/")
def read_root():
    return {"message": "Todo API is running", "docs": "/docs"}


@app.post(
    "/register",
    response_model=User,
    status_code=status.HTTP_201_CREATED,
    responses={
        409: {"model": ErrorResponse, "description": "Username already exists"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
def register(payload: RegisterRequest):
    username = _normalize_username(payload.username)
    if not _validate_password_strength(payload.password):
        raise _api_error(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="WEAK_PASSWORD",
            message="Password must include at least one letter and one digit.",
        )

    with _user_lock:
        if username in _users:
            raise _api_error(
                status_code=status.HTTP_409_CONFLICT,
                code="USERNAME_EXISTS",
                message="Username already exists.",
                details={"username": username},
            )
        new_user = UserInDB(
            username=username,
            full_name=payload.full_name,
            password_hash=_hash_password(payload.password),
        )
        _users[username] = new_user

    return User(username=new_user.username, full_name=new_user.full_name)


@app.post(
    "/login",
    response_model=TokenResponse,
    responses={401: {"model": ErrorResponse, "description": "Invalid credentials"}},
)
def login(form_data: Annotated[OAuth2PasswordRequestForm, Depends()]):
    username = _normalize_username(form_data.username)
    user = _users.get(username)
    if user is None or not _verify_password(form_data.password, user.password_hash):
        raise _api_error(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_CREDENTIALS",
            message="Username or password is incorrect.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    access_token, expires_in = _create_access_token(user.username)
    return TokenResponse(access_token=access_token, token_type="bearer", expires_in=expires_in)


@app.get(
    "/me",
    response_model=User,
    responses={401: {"model": ErrorResponse, "description": "Unauthorized"}},
)
def read_current_user(current_user: Annotated[User, Depends(get_current_user)]):
    return current_user


@app.post(
    "/change-password",
    response_model=MessageResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized / wrong current password"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
def change_password(
    payload: ChangePasswordRequest,
    current_user: Annotated[User, Depends(get_current_user)],
):
    if not _validate_password_strength(payload.new_password):
        raise _api_error(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="WEAK_PASSWORD",
            message="Password must include at least one letter and one digit.",
        )

    with _user_lock:
        user = _users.get(current_user.username)
        if user is None:
            raise _api_error(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="USER_NOT_FOUND",
                message="Current user does not exist.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not _verify_password(payload.current_password, user.password_hash):
            raise _api_error(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="CURRENT_PASSWORD_INVALID",
                message="Current password is incorrect.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        _users[current_user.username] = user.model_copy(
            update={"password_hash": _hash_password(payload.new_password)}
        )

    return MessageResponse(message="Password updated successfully.")


@app.post(
    "/todos",
    response_model=Todo,
    status_code=status.HTTP_201_CREATED,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        409: {"model": ErrorResponse, "description": "Title already exists"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
def create_todo(
    payload: TodoCreate,
    _current_user: Annotated[User, Depends(get_current_user)],
):
    global _next_todo_id

    with _store_lock:
        _ensure_title_unique(payload.title)
        now = _now_utc()
        todo = Todo(
            id=_next_todo_id,
            created_at=now,
            updated_at=now,
            **payload.model_dump(),
        )
        _todos[_next_todo_id] = todo
        _next_todo_id += 1
    return todo


@app.get(
    "/todos",
    response_model=TodoListResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
def list_todos(
    _current_user: Annotated[User, Depends(get_current_user)],
    page: Annotated[int, Query(ge=1, description="Page number, starts from 1")] = 1,
    page_size: Annotated[int, Query(ge=1, le=50, description="Items per page, 1-50")] = 10,
    status_filter: Annotated[TodoStatus | None, Query(alias="status")] = None,
):
    items = sorted(_todos.values(), key=lambda todo: todo.id)
    if status_filter is not None:
        items = [todo for todo in items if todo.status == status_filter]

    total = len(items)
    total_pages = (total + page_size - 1) // page_size if total > 0 else 0

    start = (page - 1) * page_size
    end = start + page_size
    paged_items = items[start:end]

    return TodoListResponse(
        items=paged_items,
        pagination=PaginationMeta(
            page=page,
            page_size=page_size,
            total=total,
            total_pages=total_pages,
        ),
    )


@app.get(
    "/todos/{todo_id}",
    response_model=Todo,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        404: {"model": ErrorResponse, "description": "Todo not found"},
    },
)
def get_todo(
    todo_id: Annotated[int, Path(ge=1, description="Todo primary key")],
    _current_user: Annotated[User, Depends(get_current_user)],
):
    return _get_todo_or_404(todo_id)


@app.patch(
    "/todos/{todo_id}",
    response_model=Todo,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        404: {"model": ErrorResponse, "description": "Todo not found"},
        409: {"model": ErrorResponse, "description": "Title already exists"},
        422: {"model": ErrorResponse, "description": "Validation error"},
    },
)
def update_todo(
    todo_id: Annotated[int, Path(ge=1, description="Todo primary key")],
    payload: TodoUpdate,
    _current_user: Annotated[User, Depends(get_current_user)],
):
    with _store_lock:
        existing = _get_todo_or_404(todo_id)
        updates = payload.model_dump(exclude_unset=True)

        if "title" in updates and updates["title"] is not None:
            _ensure_title_unique(updates["title"], exclude_todo_id=todo_id)

        updated = existing.model_copy(update={**updates, "updated_at": _now_utc()})
        _todos[todo_id] = updated
    return updated


@app.delete(
    "/todos/{todo_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        401: {"model": ErrorResponse, "description": "Unauthorized"},
        404: {"model": ErrorResponse, "description": "Todo not found"},
    },
)
def delete_todo(
    todo_id: Annotated[int, Path(ge=1, description="Todo primary key")],
    _current_user: Annotated[User, Depends(get_current_user)],
):
    with _store_lock:
        _get_todo_or_404(todo_id)
        del _todos[todo_id]
    return None


if __name__ == "__main__":
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
