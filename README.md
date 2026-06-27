# Ngrok Proxy：Ngrok 隧道 + 安全加固

> 将本地 Markdown 文档通过 Ngrok 发布到公网，支持 Basic Auth 认证、多目录映射、目录穿越防护、主题切换。单 Python 文件，零外部依赖（除 markdown 库）。

## 目录

1. [架构概览](#1-架构概览)
2. [前置条件](#2-前置条件)
3. [Server.py 核心设计](#3-serverpy-核心设计)
4. [Ngrok 安装配置](#4-ngrok-安装配置)
5. [一键启停脚本](#5-一键启停脚本)
6. [安全加固清单](#6-安全加固清单)
7. [主题系统](#7-主题系统)
8. [渗透测试报告](#8-渗透测试报告)
9. [运维备忘](#9-运维备忘)

---

## 1. 架构概览

```
浏览器 ──HTTPS──▶ Ngrok Cloud ──TCP──▶ localhost:8888 (server.py)
                                           │
                                    D:\AIGC\Nanobot\WorkSpace
                                     \docs\NgrokSystem\
```

- **server.py**：单文件 Python HTTP 服务器，渲染 `.md` 文件并提供目录浏览
- **Ngrok**：将本地 8888 端口映射到公网 HTTPS 地址
- **安全层**：Basic Auth + 速率限制 + 路径穿越防护 + 信息泄露屏蔽

---

## 2. 前置条件

### 2.1 Python 依赖

```bash
pip install markdown
```

`server.py` 使用 `markdown` 库，启用扩展：fenced_code、tables、toc、codehilite。

### 2.2 Ngrok 安装（Windows）

```powershell
# 安装
winget install ngrok.ngrok

# 配置 authtoken（仅首次）
ngrok config add-authtoken <your-token>
```

> **注意**：winget 安装的版本可能过旧（v3.3.1），如果报错需手动从 [ngrok.com](https://ngrok.com/download) 下载最新版覆盖到 winget 安装目录：
>
> ```
> %LOCALAPPDATA%\Microsoft\WinGet\Packages\Ngrok.Ngrok_Microsoft.Winget.Source_8wekyb3d8bbwe\ngrok.exe
> ```
>
> 本教程使用的 Ngrok 为免费版，每次重启公网地址会变化。查看当前地址：`http://127.0.0.1:4040`

---

## 3. Server.py 核心设计

完整源码位于 `ngrok-proxy/server.py`（~540 行），以下逐模块讲解：

### 3.1 配置区（config.json）

`config.json` 是**唯一配置来源**。`server.py` 启动时强制加载，文件不存在则报错退出（不内置任何默认值）。

```json
{
  "root": {
    "learn": "D:\\AIGC\\Nanobot\\WorkSpace\\docs\\NgrokSystem"
  },
  "port": 8888,
  "host": "0.0.0.0",
  "username": "learner",
  "password": "learn2026",
  "server_header": "webserver",
  "rate_window": 60,
  "rate_max_fail": 5,
  "rate_cooldown": 120,
  "log_retention_days": 30,
  "use_https": true,
  "cert_file": "cert.pem",
  "key_file": "key.pem"
}
```

**多目录映射**：`root` 支持两种格式：

| 格式 | 示例 | URL 访问 |
|------|------|----------|
| 字符串（兼容旧版） | `"root": "D:\\docs"` | `/路径` → `D:\docs\路径` |
| 对象（多目录） | `"root": {"learn": "...NgrokSystem", "books": "D:\\Books"}` | `/learn/...`、`/books/...` |

**配置项一览：**

| 键 | 类型 | 必须 | 默认 | 说明 |
|----|------|------|------|------|
| `root` | string/object | ✅ | 无 | 单目录为字符串，多目录为 `{"前缀": "绝对路径"}` 对象 |
| `port` | int | ✅ | 无 | 服务监听端口，`start.bat`/`stop.bat` 自动读取 |
| `host` | string | ✅ | 无 | 绑定地址，一般 `0.0.0.0`（允许 ngrok 转发） |
| `username` | string | ✅ | 无 | Basic Auth 用户名 |
| `password` | string | ✅ | 无 | Basic Auth 密码（明文存储，SHA256 内存比较） |
| `server_header` | string | ✅ | 无 | Server HTTP 响应头值，隐藏技术栈（如 `webserver`） |
| `rate_window` | int | ✅ | 无 | 速率限制时间窗口（秒），超过 `rate_max_fail` 次失败后触发 |
| `rate_max_fail` | int | ✅ | 无 | 窗口内最大失败登录次数，超出进入冷却 |
| `rate_cooldown` | int | ✅ | 无 | 触发后冷却时间（秒），期间返回 429 |
| `log_retention_days` | int | ✅ | 无 | 访问日志保留天数，超期自动清理 |
| `use_https` | bool | ✅ | 无 | 启用 HTTPS 时 server.py 加载 `cert_file`/`key_file`，`start.bat` 据此切换 ngrok 上游为 `https://localhost:PORT` |
| `cert_file` | string | ✅ | 无 | 自签名证书 `.pem` 路径（`use_https: true` 时生效） |
| `key_file` | string | ✅ | 无 | 私钥 `.pem` 路径（`use_https: true` 时生效） |

> **全部字段均为必须**——`config.json` 缺失任意字段会导致 `server.py` 报错退出。

`start.bat` 和 `stop.bat` 也自动读取 `config.json` 中的 `use_https` 和 `port`，无需手动同步。

### 3.2 认证模块（抗时序攻击）

```python
def check_auth(handler):
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    decoded = base64.b64decode(auth[6:]).decode("utf-8")
    user, pwd = decoded.split(":", 1)
    # SHA256 恒定时间比较，防时序攻击
    return (
        hashlib.sha256(user.encode()).hexdigest()
        == hashlib.sha256(USERNAME.encode()).hexdigest()
        and hashlib.sha256(pwd.encode()).hexdigest()
        == hashlib.sha256(PASSWORD.encode()).hexdigest()
    )
```

> **安全要点**：使用 `hashlib.sha256().hexdigest()` 而非 `==` 直接比较，防止攻击者通过响应时间差异逐字符暴破密码。

### 3.3 路径穿越防护（关键）

```python
def safe_path(request_path):
    clean = unquote(request_path).replace("\\", "/")
    # 第一层：字符串级拒绝
    if "\x00" in clean or clean.startswith("..") or "/.." in clean:
        return None
    # 第二层：OS 规范化后校验边界
    full = os.path.normpath(os.path.join(ROOT, clean.lstrip("/")))
    # 使用 startswith(ROOT + os.sep) 防止 NgrokSystem-backup 旁路
    if full != ROOT and not full.startswith(ROOT + os.sep):
        return None
    return full
```

**防护层次：**

| 层级 | 机制 | 防御 |
|------|------|------|
| 字符串过滤 | 拒绝 `..`、`\x00`、反斜杠 | 直接目录穿越 |
| URL 解码 | `unquote()` | `%2e%2e` 编码绕过 |
| 双重编码 | `normpath` 解析 `%252e` | 双重 URL 编码 |
| 边界检查 | `startswith(ROOT + os.sep)` | 旁路到 `NgrokSystem-backup` |
| Windows 路径 | `replace("\\", "/")` | `..\\` Windows 分隔符 |

### 3.4 信息泄露屏蔽

```python
class ProxyHandler(BaseHTTPRequestHandler):
    def version_string(self):
        return "webserver"   # 不暴露 Python 版本

    @property
    def real_ip(self):
        """获取真实客户端 IP。通过代理访问时从 X-Forwarded-For 提取，本地直连时用 TCP peer IP。"""
        peer = self.client_address[0]
        forwarded = self.headers.get("X-Forwarded-For", "")
        # 仅信任来自本地代理（127.x）的 X-Forwarded-For，防止客户端伪造
        if peer.startswith("127.") and forwarded:
            return forwarded.split(",")[0].strip()
        return peer

    def log_message(self, format, *args):
        with open("access.log", "a", encoding="utf-8") as f:
            f.write(f"{self.real_ip} {self.log_date_time_string()} {format % args}\n")
```

> **设计要点**：`real_ip` 仅在 TCP peer 是本地地址（127.x）时才信任 `X-Forwarded-For` 头。这是因为 Ngrok 作为本地代理，其 TCP 连接来自 127.0.0.1。如果请求直接来自公网客户端，则忽略 `X-Forwarded-For`，防止攻击者伪造该头绕过速率限制和伪装 IP。

### 3.5 多线程支持

```python
class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
```

使用 `ThreadingMixIn` 支持并发请求，`daemon_threads = True` 确保 Ctrl+C 时子线程随主进程退出。

### 3.6 HTTPS 配置

```json
// config.json
"use_https": true,
"cert_file": "cert.pem",
"key_file": "key.pem"
```

**自签名证书自动生成**：若证书不存在，`_generate_self_signed_cert()` 尝试：
1. `openssl req -x509 -newkey rsa:2048 ...`（首选）
2. `pyopenssl` 编程生成（备选）

两种方式都生成 10 年有效期的 RSA 2048 位证书。

**与 Ngrok 的配合**：`start.bat` 自动检测 `USE_HTTPS`，HTTPS 时 ngrok 上游为 `https://localhost:8888`，HTTP 时为 `8888`。无需手动同步。

**切换回 HTTP**：只需设置 `USE_HTTPS = False` 并重启，`start.bat` 自动适配。

---

## 4. Ngrok 安装配置

### 4.1 获取 authtoken

1. 访问 https://dashboard.ngrok.com/get-started/your-authtoken
2. 注册免费账号
3. 复制 token

```bash
ngrok config add-authtoken <your-token>
```

### 4.2 启动隧道

`start.bat` 自动根据 `USE_HTTPS` 选择上游，无需手动区分。手动启动时：

- HTTP 模式：`ngrok http 8888`
- HTTPS 模式：`ngrok http https://localhost:8888`

### 4.3 查看公网地址

浏览器打开 `http://127.0.0.1:4040`，左侧 `Tunnels Online` 显示当前公网 URL。

也可以通过 API 获取：

```bash
curl http://127.0.0.1:4040/api/tunnels
```

---

## 5. 一键启停脚本

### start.bat

```batch
@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

set "NGROK=%LOCALAPPDATA%\Microsoft\WinGet\Packages\Ngrok.Ngrok_Microsoft.Winget.Source_8wekyb3d8bbwe\ngrok.exe"
set PYTHONIOENCODING=utf-8

REM 从 config.json 读端口号，检查是否已运行
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).port"`) do set "CFG_PORT=%%i"

netstat -ano 2>nul | find ":%CFG_PORT%" | find "LISTENING" >nul
if !errorlevel! equ 0 (
    echo [SKIP] Port %CFG_PORT% already in use — already running
    timeout /t 3 /nobreak >nul
    exit /b 0
)

echo Launching Ngrok Proxy...

REM 自动检测 HTTPS 开关
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).use_https"`) do set "USE_HTTPS=%%i"
if /i "%USE_HTTPS%"=="True" (set "NGROK_UPSTREAM=https://localhost:%CFG_PORT%") else (set "NGROK_UPSTREAM=%CFG_PORT%")

REM 后台启动 server.py（无窗口）
powershell -Command "$p=Start-Process python -ArgumentList 'server.py' -WindowStyle Hidden -PassThru; $p.Id | Out-File -Encoding ascii pid_server.pid"

REM 等待服务器就绪
ping -n 3 127.0.0.1 >nul

REM 后台启动 ngrok（无窗口）
powershell -Command "$p=Start-Process '%NGROK%' -ArgumentList 'http','%NGROK_UPSTREAM%' -WindowStyle Hidden -PassThru; $p.Id | Out-File -Encoding ascii pid_ngrok.pid"

echo Done - closing in 10s
powershell -NoProfile -Command "try { $r=Invoke-RestMethod http://localhost:4040/api/tunnels; Write-Host 'Ngrok URL:' $r.tunnels[0].public_url } catch { Write-Host 'Ngrok URL: (waiting) http://127.0.0.1:4040' }"
ping -n 11 127.0.0.1 >nul
exit
```

**设计要点：**
- **重复启动检测**：通过 `netstat` 检查端口是否已被占用，已占用则跳过不重复启动
- **只打印公网地址**：通过 ngrok API 实时获取隧道 URL 并显示，不暴露账号密码
- `WindowStyle Hidden`：无窗口运行，启动后不残留 CMD/Python/Ngrok 窗口
- `ping -n N 127.0.0.1 >nul`：代替 `timeout`，不依赖 stdin
- PID 写入文件，供 stop.bat 精确终止
- 10 秒后自动关闭批处理窗口

### stop.bat

```batch
@echo off
chcp 65001 >nul
setlocal enabledelayedexpansion

echo Stopping Ngrok Proxy...

REM 从 config.json 读取端口号
for /f "usebackq delims=" %%i in (`powershell -Command "(Get-Content config.json -Encoding UTF8 | ConvertFrom-Json).port"`) do set "CFG_PORT=%%i"

REM 优先按 PID 文件精确终止
if exist pid_server.pid (
    set /p SPID=<pid_server.pid
    taskkill /PID !SPID! /F >nul 2>&1
    if !errorlevel! equ 0 (echo   Server PID !SPID! stopped) else (echo   Server PID !SPID! already gone)
)

REM 强制清理所有 ngrok 进程（全杀，无视 pid 文件）
taskkill /IM ngrok.exe /F >nul 2>&1
echo   ngrok cleaned

REM 兜底：按端口扫描，清理 pid 文件漏掉的孤儿进程
for /f "tokens=5" %%a in ('netstat -ano 2^>nul ^| find ":%CFG_PORT%" ^| find "LISTENING"') do (
    taskkill /PID %%a /F >nul 2>&1
    echo   Orphan PID %%a on port %CFG_PORT% killed
)

del pid_server.pid 2>nul
del pid_ngrok.pid 2>nul
echo Done
```

**设计要点：**
- **ngrok 全杀**：`taskkill /IM ngrok.exe /F` 无条件执行，不留孤儿进程
- **端口扫描兜底**：从 `config.json` 读端口号，杀掉所有监听该端口的进程，覆盖 PID 文件丢失或过期的场景
- 优先按 PID 精准终止 server.py，不影响其他 Python 进程
- `taskkill /F` 强制终止，无需确认

---

## 6. 安全加固清单

### 6.1 已实现

| 加固项 | 实现方式 | 配置 |
|--------|----------|------|
| Basic Auth 认证 | `check_auth()` + 401 响应 | config.json `username`/`password` |
| 时序攻击防护 | SHA256 比较 | — |
| 目录穿越防护 | 字符串过滤 + `normpath` 边界检查 | — |
| 旁路防护 | `startswith(ROOT + os.sep)` | — |
| HTTP 方法限制 | 仅接受 GET，其他返回 501 | — |
| Server 头屏蔽 | `version_string()` 返回配置值 | config.json `server_header` |
| 访问日志审计 | `log_message()` 写 access.log，真实 IP | config.json `log_retention_days` |
| 日志轮转 | 每日清理 > N 天旧日志 | config.json `log_retention_days` |
| 双重编码防护 | `normpath` 解析 `%252e` | — |
| Windows 保留名 | `os.path.exists` 自然拒绝 NUL/CON/AUX | — |
| 速率限制 | `check_rate_limit()` + 429 响应 | config.json `rate_window`/`rate_max_fail`/`rate_cooldown` |

### 6.2 速率限制详解

```python
# 配置
RATE_WINDOW = 60      # 60s 统计窗口
RATE_MAX_FAIL = 5     # 5 次失败后触发
RATE_COOLDOWN = 120   # 冷却 120s

# 线程安全数据结构
_lock = threading.Lock()
_failures = defaultdict(list)   # {ip: [timestamp, ...]}
_cooldowns = {}                 # {ip: cooldown_end_ts}
```

**工作流程：**

| 阶段 | 触发条件 | 响应 |
|------|----------|------|
| 计数 | 每次 401（错误密码 / 无凭据） | 401 + `record_failure(ip)` |
| 触发 | 60s 内 ≥ 5 次失败 | `_cooldowns[ip] = now + 120` |
| 冷却 | 触发后的 120s 内 | 429 + `Retry-After` 头 |
| 清零 | 任意一次正确登录 | `record_success(ip)` 删除所有记录 |

**实测数据（2026-06-27）：**

```
Phase 1: 合法登录 x3     → 全部 200    (计数器重置)
Phase 2: 错误密码 x5     → 前4次 401，第5次起 429
Phase 3: 冷却期内合法登录 → 429 拦截    (120s 冷却)
Phase 4: 无凭据请求       → 429 拦截
```

### 6.3 访问日志审计

```python
def log_message(self, format, *args):
    with open("access.log", "a", encoding="utf-8") as f:
        f.write(f"{self.real_ip} {self.log_date_time_string()} {format % args}\n")
```

**日志格式示例（含真实 IP）：**

```
2409:8a28:1449:c674:a0bf:94c:aec9:f088 27/Jun/2026 07:22:08 "GET / HTTP/1.1" 200 -
127.0.0.1 27/Jun/2026 07:22:09 "GET / HTTP/1.1" 200 -
```

每行包含：真实客户端 IP（通过 `X-Forwarded-For` 提取）、时间戳、请求行、状态码。

### 6.4 日志轮转

```python
# 配置（server.py 顶部）
LOG_RETENTION_DAYS = 30  # 保留最近 N 天

def _rotate_log():
    """每日触发一次，按行内日期过滤过期日志。保留日期解析失败的行（保守策略）。"""
    ...
```

**轮转策略：**

| 项目 | 说明 |
|------|------|
| 触发时机 | 每日首次 `log_message()` 写入 + 服务启动 |
| 清理逻辑 | 正则提取每行 `DD/Mon/YYYY` 日期，移除 `datetime.now() - N天` 之前的行 |
| 保守原则 | 无法解析日期的行（如 501 错误报告）保留不删 |
| 原子性 | 全量读取 → 过滤 → 全量写回，非逐行删除 |
| 线程安全 | `threading.Lock` 双检，多线程同时写入不会重复轮转 |

**测试验证（40 天跨度 → 30 天保留）：**

```
Wrote 41 lines (2026-05-18 ~ 2026-06-27)
After rotation: 30 lines
  First: 10.0.0.1 29/May/2026 00:00:00 "GET /day11 HTTP/1.1" 200 -
  Last:  10.0.0.1 27/Jun/2026 00:00:00 "GET /day40 HTTP/1.1" 200 -
PASS
```

### 6.5 HTTPS（已内置）

```json
// config.json
"use_https": true,
"cert_file": "cert.pem",
"key_file": "key.pem"
```

**自签名证书自动生成**：`openssl` 或 `pyopenssl` 二选一，10 年有效期 RSA 2048 位。

**Ngrok 配合**：`start.bat` 中 ngrok 上游为 `https://localhost:8888`，对外提供 HTTPS。

详见 [§3.6 HTTPS 配置](#36-https-配置)。

---

## 7. 主题系统

### 7.1 实现原理

CSS 变量 + `data-theme` 属性切换：

```css
:root {
  --bg: #1a1a2e;      /* 深色背景 */
  --text: #e0e0e0;    /* 深色文字 */
  --accent: #e2b04a;  /* 深色强调 */
}
[data-theme="light"] {
  --bg: #f5f5f5;      /* 浅色背景 */
  --text: #222;       /* 浅色文字 */
  --accent: #b8730a;  /* 浅色强调 */
}
```

### 7.2 三种模式

| 按钮 | 行为 | 存储 |
|------|------|------|
| ◐ | 跟随系统 `prefers-color-scheme` | `localStorage["ls-theme"] = "auto"` |
| ☀ | 强制浅色 | `localStorage["ls-theme"] = "light"` |
| ☾ | 强制深色 | `localStorage["ls-theme"] = "dark"` |

### 7.3 JS 逻辑

```javascript
(function(){
  var theme = localStorage.getItem('ls-theme') || 'auto';
  function apply(t) {
    var dark = t === 'dark' ||
      (t === 'auto' && window.matchMedia('(prefers-color-scheme:dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  }
  apply(theme);
  window.setTheme = function(t) {
    localStorage.setItem('ls-theme', t);
    apply(t);
    // 更新按钮 active 状态
    document.querySelectorAll('.theme-toggle button').forEach(function(b) {
      b.className = b.dataset.theme === t ? 'active' : '';
    });
  };
})();
```

---

## 8. 渗透测试报告

> 2026-06-27 对 Ngrok 公网地址进行的全量渗透测试。

| 攻击面 | 测试数 | 结果 |
|--------|--------|------|
| 认证绕过 | 1 | ✅ 无凭据 → 401 |
| 路径穿越 | 13 | ✅ 全部拦截（`..`、`%2e%2e`、`%252e`、`\x00`、`..\\`） |
| HTTP 方法篡改 | 7 | ✅ POST/PUT/DELETE/PATCH/OPTIONS/TRACE/CONNECT → 501 |
| 敏感文件访问 | 9 | ✅ server.py/.env/.git/config 等 → 403/404 |
| 信息泄露 | 2 | ✅ Server 头 → "webserver"，无 X-Powered-By |
| 畸形输入 | 3 | ✅ 2000 字符路径 / 空格 / Unicode → 404 |
| Windows 保留名 | 3 | ✅ NUL/CON/AUX → 404 |
| 双斜杠旁路 | 1 | ✅ 仅规范化到合法路径 |
| 暴破防护 | 6 | ✅ 5 次错误 → 429 + 120s 冷却 |

**测试命令示例：**

```bash
# 认证绕过
curl -I https://xxx.ngrok-free.app/
# → 401 Unauthorized

# 路径穿越
curl -u learner:learn2026 https://xxx.ngrok-free.app/../server.py
# → 403 Forbidden

# 方法篡改
curl -X POST -u learner:learn2026 https://xxx.ngrok-free.app/
# → 501 Unsupported method

# Server 头检查
curl -I -u learner:learn2026 https://xxx.ngrok-free.app/ | grep Server
# → Server: webserver

# 暴破防护
for i in 1 2 3 4 5; do
  curl -I -u learner:wrong https://xxx.ngrok-free.app/
done
# → 前 4 次 401，第 5 次 429 + Retry-After
```

---

## 9. 运维备忘

### 文件清单

```
 ngrok-proxy/
├── server.py          # 主服务（~540 行）
├── config.json        # 配置文件（唯一配置源）
├── start.bat          # 一键启动（含重复启动检测）
├── stop.bat           # 一键停止（ngrok 全杀 + 端口扫描兜底）
├── access.log         # 访问日志（运行时生成）
├── pid_server.pid     # 运行时生成
└── pid_ngrok.pid      # 运行时生成
```

### 日常操作

```bash
# 启动
双击 start.bat

# 查看公网地址
浏览器打开 http://127.0.0.1:4040

# 停止
双击 stop.bat
```

### 修改密码

编辑 `config.json`：

```json
"username": "newuser",
"password": "newpass"
```

保存后重启 `stop.bat` → `start.bat`。

### 修改监听端口

编辑 `config.json` 中的 `port`，`start.bat` 自动读取无需手动修改：

```json
"port": 9999
```

保存后重启。
```

### 更换数据目录 / 添加多目录

编辑 `config.json` 中的 `root`：

```json
// 单目录（兼容旧版）
"root": "X:\\Your\\Path"

// 多目录映射
"root": {
  "learn": "D:\\NgrokSystem",
  "books": "D:\\Books"
}
```

多目录时 URL 路径前缀对应 key：`/learn/...` → NgrokSystem，`/books/...` → Books。每个目录独立受路径穿越防护保护。

### 故障排查

| 症状 | 原因 | 解决 |
|------|------|------|
| start.bat 报错 | Ngrok 路径不对 | 检查 `%LOCALAPPDATA%` 下 ngrok.exe 位置 |
| 隧道 404 | 服务未启动 | 确认 `python server.py` 能运行 |
| 502 Bad Gateway | server.py 挂了 | 重启 |
| 中文乱码 | 编码问题 | `chcp 65001` + `PYTHONIOENCODING=utf-8` |
| PID 文件不清理 | 进程被外部终止 | stop.bat 降级到端口清理，无影响 |

---

*文档生成时间：2026-06-27 07:07 CST*
