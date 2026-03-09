# PenTest_Backend（FastAPI Todo + JWT 鉴权示例）

这是一个面向初学者的 FastAPI 后端示例项目，包含：

- Todo 的增删改查（CRUD）
- 统一错误返回结构
- 分页与参数校验
- JWT 登录鉴权
- 用户注册（`/register`）
- 修改密码（`/change-password`）

> 当前数据存储为内存字典，服务重启后会清空。

## 1. 环境要求

- Python 3.10+
- pip

## 2. 安装依赖

```bash
pip install -r requirements.txt
```

## 3. 启动项目

```bash
python main.py
```

启动后访问：

- Swagger 文档：http://127.0.0.1:8000/docs
- 根路径健康检查：http://127.0.0.1:8000/

## 4. 鉴权与账号流程

### 4.1 演示账号（默认内置）

- 用户名：`admin`
- 密码：`admin123`

### 4.2 注册新用户

接口：`POST /register`  
请求体示例：

```json
{
  "username": "alice_01",
  "password": "abc12345",
  "full_name": "Alice"
}
```

规则：

- `username`：3-30 位，只允许字母、数字、下划线、点、短横线
- `password`：8-128 位，且必须至少包含 1 个字母和 1 个数字

### 4.3 登录获取 Token

接口：`POST /login`（表单参数，不是 JSON）

- `username`
- `password`

成功后返回：

```json
{
  "access_token": "xxx.yyy.zzz",
  "token_type": "bearer",
  "expires_in": 1800
}
```

### 4.4 在 Swagger 中授权

1. 点击右上角 `Authorize`
2. 输入账号密码并确认
3. 再访问受保护接口（`/me`、`/todos`、`/change-password`）

### 4.5 修改密码

接口：`POST /change-password`（需先登录）  
请求体示例：

```json
{
  "current_password": "abc12345",
  "new_password": "newpass123"
}
```

## 5. 主要接口清单

### 用户与鉴权

- `POST /register`：注册
- `POST /login`：登录并获取 JWT
- `GET /me`：获取当前登录用户
- `POST /change-password`：修改当前用户密码

### Todo（均需鉴权）

- `POST /todos`：创建 Todo
- `GET /todos`：分页查询 Todo
- `GET /todos/{todo_id}`：查询单条 Todo
- `PATCH /todos/{todo_id}`：局部更新 Todo
- `DELETE /todos/{todo_id}`：删除 Todo

## 6. 常见错误码

- `AUTH_REQUIRED`：缺少 Token
- `INVALID_CREDENTIALS`：登录失败（用户名或密码错误）
- `CURRENT_PASSWORD_INVALID`：修改密码时当前密码错误
- `WEAK_PASSWORD`：密码强度不满足要求
- `USERNAME_EXISTS`：用户名已存在
- `INVALID_TOKEN`：Token 非法或签名不匹配
- `TOKEN_EXPIRED`：Token 过期
- `TODO_NOT_FOUND`：Todo 不存在
- `TODO_TITLE_EXISTS`：Todo 标题重复
- `PARAM_VALIDATION_ERROR`：请求参数校验失败

## 7. 本地自测建议顺序

1. `GET /me`（未授权）应返回 `401 AUTH_REQUIRED`
2. `POST /register` 注册一个新账号
3. `POST /login` 使用新账号登录
4. `POST /change-password` 修改密码
5. 用旧密码登录应失败，用新密码登录应成功
6. 登录后测试 Todo 的增删改查

## 8. 项目结构（核心）

- `main.py`：所有 API、数据模型、鉴权与异常处理
- `requirements.txt`：依赖列表

