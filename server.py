"""
Ngrok Proxy — 远端浏览本地电脑资料
单文件 HTTP 服务器，Basic Auth + Markdown 渲染
"""
import json, os
import re
import ssl
import sys
import time
import base64
import hashlib
import mimetypes
import subprocess
import threading
from collections import defaultdict
from datetime import datetime, timedelta
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import unquote, urlparse

# ===== 配置（从 config.json 加载）=====
_CFG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "config.json")
if not os.path.exists(_CFG_PATH):
    print(f"[FATAL] config.json not found at {_CFG_PATH}", file=sys.stderr)
    sys.exit(1)
with open(_CFG_PATH, "r", encoding="utf-8") as f:
    _CFG = json.load(f)

_raw_root = _CFG["root"]
if isinstance(_raw_root, str):
    ROOTS = {"": os.path.normpath(_raw_root)}
else:
    ROOTS = {k: os.path.normpath(v) for k, v in _raw_root.items()}

PORT = _CFG["port"]
HOST = _CFG["host"]
USERNAME = _CFG["username"]
PASSWORD = _CFG["password"]
SERVER_HEADER = _CFG["server_header"]
RATE_WINDOW = _CFG["rate_window"]
RATE_MAX_FAIL = _CFG["rate_max_fail"]
RATE_COOLDOWN = _CFG["rate_cooldown"]
LOG_RETENTION_DAYS = _CFG["log_retention_days"]
USE_HTTPS = _CFG["use_https"]
CERT_FILE = _CFG["cert_file"]
KEY_FILE = _CFG["key_file"]
# =================

# ===== 自签名证书生成 =====
def _generate_self_signed_cert():
    """生成自签名证书。优先 openssl CLI，备选 pyopenssl。"""
    # 方案 A: openssl CLI
    try:
        subprocess.run([
            "openssl", "req", "-x509", "-newkey", "rsa:2048",
            "-keyout", KEY_FILE, "-out", CERT_FILE,
            "-days", "3650", "-nodes",
            "-subj", "/CN=NgrokSystem-Proxy"
        ], check=True, capture_output=True)
        print("[HTTPS] 自签名证书已生成 (openssl)")
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass

    # 方案 B: pyopenssl
    try:
        from OpenSSL import crypto
    except ImportError:
        pass
    else:
        key = crypto.PKey()
        key.generate_key(crypto.TYPE_RSA, 2048)
        cert = crypto.X509()
        cert.get_subject().CN = "NgrokSystem-Proxy"
        cert.set_serial_number(1000)
        cert.gmtime_adj_notBefore(0)
        cert.gmtime_adj_notAfter(3650 * 24 * 60 * 60)
        cert.set_issuer(cert.get_subject())
        cert.set_pubkey(key)
        cert.sign(key, "sha256")
        with open(CERT_FILE, "wb") as f:
            f.write(crypto.dump_certificate(crypto.FILETYPE_PEM, cert))
        with open(KEY_FILE, "wb") as f:
            f.write(crypto.dump_privatekey(crypto.FILETYPE_PEM, key))
        print("[HTTPS] 自签名证书已生成 (pyopenssl)")
        return True

    return False


import markdown as md_lib

md = md_lib.Markdown(extensions=["fenced_code", "tables", "toc", "codehilite"])

# ===== 速率限制状态 =====
_lock = threading.Lock()
_failures = defaultdict(list)   # {ip: [timestamp, ...]}
_cooldowns = {}                 # {ip: cooldown_end_ts}

# ===== 日志轮转 =====
_last_log_rotation = None      # datetime.date
_rotate_lock = threading.Lock()
_LOG_DATE_RE = re.compile(r'\d{2}/[A-Z][a-z]{2}/\d{4}')

def _rotate_log():
    """清理 access.log 中超过 LOG_RETENTION_DAYS 天的日志行。"""
    log_path = "access.log"
    if not os.path.exists(log_path):
        return
    cutoff = datetime.now() - timedelta(days=LOG_RETENTION_DAYS)
    try:
        with open(log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except Exception:
        return

    kept = []
    for line in lines:
        m = _LOG_DATE_RE.search(line)
        if m:
            try:
                dt = datetime.strptime(m.group(), "%d/%b/%Y")
                if dt >= cutoff:
                    kept.append(line)
            except ValueError:
                kept.append(line)  # 无法解析日期的行保留
        else:
            kept.append(line)  # 无日期行保留

    if len(kept) == len(lines):
        return

    with open(log_path, "w", encoding="utf-8") as f:
        f.writelines(kept)


def check_rate_limit(ip):
    """检查 IP 是否被限流。返回 (allowed, retry_after_seconds)"""
    now = time.time()
    with _lock:
        # 检查冷却期
        if ip in _cooldowns:
            if now < _cooldowns[ip]:
                return False, int(_cooldowns[ip] - now)
            del _cooldowns[ip]
        # 清理过期记录
        cutoff = now - RATE_WINDOW
        _failures[ip] = [t for t in _failures[ip] if t > cutoff]
        return True, 0


def record_failure(ip):
    """记录一次失败尝试，可能触发冷却"""
    now = time.time()
    with _lock:
        _failures[ip].append(now)
        if len(_failures[ip]) >= RATE_MAX_FAIL:
            _cooldowns[ip] = now + RATE_COOLDOWN
            del _failures[ip]


def record_success(ip):
    """认证成功时清除该 IP 的失败记录（防止合法用户登录被计数）"""
    with _lock:
        _failures.pop(ip, None)
        _cooldowns.pop(ip, None)


def check_auth(handler):
    """验证 Basic Auth"""
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("Basic "):
        return False
    try:
        decoded = base64.b64decode(auth[6:]).decode("utf-8")
        user, pwd = decoded.split(":", 1)
        # 恒定时间比较防时序攻击
        return (
            hashlib.sha256(user.encode()).hexdigest()
            == hashlib.sha256(USERNAME.encode()).hexdigest()
            and hashlib.sha256(pwd.encode()).hexdigest()
            == hashlib.sha256(PASSWORD.encode()).hexdigest()
        )
    except Exception:
        return False


def safe_path(request_path):
    """解析路径，防止目录穿越，限制在各 ROOT 内。
    返回 (prefix, full_path) 或 (None, None)"""
    clean = unquote(request_path).replace("\\", "/")
    if "\x00" in clean or clean.startswith("..") or "/.." in clean:
        return None, None

    if clean == "" or clean == "/":
        return None, None

    parts = clean.strip("/").split("/", 1)
    first = parts[0]
    sub = parts[1] if len(parts) > 1 else ""

    if first in ROOTS:
        root = ROOTS[first]
        full = os.path.normpath(os.path.join(root, sub))
        if full == root or full.startswith(root + os.sep):
            return first, full
        return None, None

    if "" in ROOTS:
        root = ROOTS[""]
        full = os.path.normpath(os.path.join(root, clean.lstrip("/")))
        if full == root or full.startswith(root + os.sep):
            return "", full

    return None, None


def dir_listing(rel_path):
    """生成目录列表 HTML"""
    items = []
    prefix, abs_dir = safe_path(rel_path)
    if prefix is None or not os.path.isdir(abs_dir):
        return "<p>目录不存在</p>"

    # 只显示 .md 文件和子目录
    try:
        entries = sorted(os.listdir(abs_dir))
    except PermissionError:
        return "<p>无权限访问</p>"

    for name in entries:
        full = os.path.join(abs_dir, name)
        if os.path.isdir(full) and not name.startswith("."):
            items.append((name + "/", "📁"))
        elif name.endswith(".md"):
            items.append((name, "📄"))

    if not items:
        return "<p>此目录下没有 .md 文件</p>"

    base = rel_path.rstrip("/")
    html = '<div class="file-list">'
    for name, icon in items:
        path = f"{base}/{name}" if base else f"/{name}"
        html += f'<a class="file-item" href="{path}">{icon} {name}</a>'
    html += "</div>"
    return html


def breadcrumb(path):
    """面包屑导航"""
    parts = [p for p in path.strip("/").split("/") if p]
    crumbs = ['<a href="/">🏠 NgrokSystem</a>']
    acc = ""
    for p in parts:
        acc += f"/{p}"
        crumbs.append(f'<a href="{acc}">{p}</a>')
    return " / ".join(crumbs)


STYLE = """\
<style>
  :root {
    --bg: #1a1a2e; --bg2: #16213e; --bg3: #0d0d1a;
    --bg-code: #2a2a4a;
    --text: #e0e0e0; --text-dim: #aaa; --text-muted: #888;
    --accent: #e2b04a; --accent2: #d4a03c;
    --link: #7ec8e3;
    --border: #333; --border2: #444;
    --hover: #1f3460;
  }
  [data-theme="light"] {
    --bg: #f5f5f5; --bg2: #fff; --bg3: #e8e8e8;
    --bg-code: #eee;
    --text: #222; --text-dim: #555; --text-muted: #777;
    --accent: #b8730a; --accent2: #a0620a;
    --link: #1a6daa;
    --border: #ddd; --border2: #ccc;
    --hover: #eef4ff;
  }

  * { margin:0; padding:0; box-sizing:border-box }
  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: var(--bg); color: var(--text);
    line-height: 1.7; min-height: 100vh;
  }
  .container { max-width: 860px; margin: 0 auto; padding: 24px 20px 80px }

  h1 {
    color: var(--accent); font-size: 24px;
    margin: 32px 0 16px; padding-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }
  h2 { color: var(--accent2); font-size: 20px; margin: 28px 0 12px }
  h3 { font-size: 17px; margin: 20px 0 8px; color: var(--text) }

  pre {
    background: var(--bg3); padding: 16px; border-radius: 8px;
    overflow-x: auto; font-size: 14px;
    border: 1px solid var(--border);
  }
  code {
    font-family: 'Cascadia Code', 'Fira Code', Consolas, monospace;
    font-size: 13px;
  }
  :not(pre) > code {
    background: var(--bg-code); padding: 2px 6px;
    border-radius: 4px; color: var(--accent);
  }

  blockquote {
    border-left: 3px solid var(--accent); padding-left: 16px;
    margin: 16px 0; color: var(--text-dim); font-style: italic;
  }

  table { border-collapse: collapse; width: 100%; margin: 16px 0 }
  th,td { border: 1px solid var(--border2); padding: 8px 12px; text-align: left }
  th { background: var(--bg-code); color: var(--accent) }

  a { color: var(--link); text-decoration: none }
  a:hover { text-decoration: underline }

  .breadcrumb {
    padding: 12px 0; color: var(--text-muted); font-size: 14px;
    margin-bottom: 16px; display: flex; align-items: center; gap: 12px;
  }
  .breadcrumb a { color: var(--link) }
  .breadcrumb .theme-spacer { flex: 1 }

  .file-list { display: flex; flex-direction: column; gap: 6px; margin: 16px 0 }
  .file-item {
    display: block; padding: 10px 16px; background: var(--bg2);
    border-radius: 8px; transition: background .2s;
  }
  .file-item:hover { background: var(--hover); text-decoration: none }

  p { margin: 12px 0 }
  ul,ol { padding-left: 24px; margin: 12px 0 }
  li { margin: 6px 0 }
  hr { border: none; border-top: 1px solid var(--border); margin: 24px 0 }

  .theme-toggle {
    display: inline-flex; gap: 2px; background: var(--bg3);
    border-radius: 20px; padding: 2px; flex-shrink: 0;
  }
  .theme-toggle button {
    border: none; background: none; padding: 4px 10px;
    border-radius: 18px; cursor: pointer; font-size: 13px;
    color: var(--text-muted); transition: all .15s;
  }
  .theme-toggle button.active { background: var(--accent); color: #fff }
</style>
<script>
(function(){
  var theme = localStorage.getItem('ls-theme') || 'auto';
  function apply(t) {
    var dark = t === 'dark'
        || (t === 'auto' && window.matchMedia('(prefers-color-scheme: dark)').matches);
    document.documentElement.setAttribute('data-theme', dark ? 'dark' : 'light');
  }
  apply(theme);
  window.setTheme = function(t) {
    localStorage.setItem('ls-theme', t);
    apply(t);
    var btns = document.querySelectorAll('.theme-toggle button');
    btns.forEach(function(b) { b.className = b.dataset.theme === t ? 'active' : '' });
  };
})();
</script>
"""

THEME_TOGGLE = (
    '<span class="theme-toggle">'
    '<button data-theme="auto" class="active" onclick="setTheme(\'auto\')" title="跟随系统">◐</button>'
    '<button data-theme="light" onclick="setTheme(\'light\')" title="浅色">☀</button>'
    '<button data-theme="dark" onclick="setTheme(\'dark\')" title="深色">☾</button>'
    '</span>'
)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    """多线程 HTTP 服务器，支持并发请求"""
    daemon_threads = True


class ProxyHandler(BaseHTTPRequestHandler):
    def version_string(self):
        return SERVER_HEADER

    @property
    def real_ip(self):
        """获取真实客户端 IP。通过 ngrok 访问时从 X-Forwarded-For 提取，本地直连时用 TCP peer IP。"""
        peer = self.client_address[0]
        forwarded = self.headers.get("X-Forwarded-For", "")
        if peer.startswith("127.") and forwarded:
            return forwarded.split(",")[0].strip()
        return peer

    def do_GET(self):
        ip = self.real_ip

        # 速率限制检查
        allowed, retry_after = check_rate_limit(ip)
        if not allowed:
            self.send_response(429)
            self.send_header("Retry-After", str(retry_after))
            self.end_headers()
            self.wfile.write(f"429 Too Many Requests — Retry in {retry_after}s".encode())
            return

        if not check_auth(self):
            record_failure(ip)
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="NgrokSystem"')
            self.end_headers()
            self.wfile.write(b"401 Unauthorized")
            return

        record_success(ip)

        self._url_path = urlparse(self.path).path

        if self._url_path in ("", "/"):
            self._serve_index()
            return

        # /prefix 无尾斜杠 → 重定向到 /prefix/
        if self._url_path.count("/") == 1:
            first = self._url_path.strip("/")
            if first in ROOTS and first != "":
                self.send_response(302)
                self.send_header("Location", f"/{first}/")
                self.end_headers()
                return

        prefix, full = safe_path(self._url_path)

        if prefix is None:
            self.send_error(403, "Forbidden")
            return

        if os.path.isdir(full):
            self._serve_dir()
        elif os.path.isfile(full) and full.endswith(".md"):
            self._serve_md()
        elif os.path.isfile(full):
            self._serve_static(full)
        else:
            self.send_error(404, "Not Found")

    def _serve_dir(self):
        listing = dir_listing(self._url_path)
        body = f'<h2>📚 目录内容</h2>\n{listing}'
        self._send_html(self._render_page("目录", body))

    def _serve_index(self):
        """首页：列出所有根目录入口"""
        links = []
        for pfx, root_path in ROOTS.items():
            label = pfx or os.path.basename(root_path)
            href = f"/{pfx}/" if pfx else "/"
            links.append(f'<li><a href="{href}">📁 {label}</a> <span style="color:#888;font-size:0.85em">{root_path}</span></li>')
        body = f'<h2>📚 知识库</h2>\n<ul>{"".join(links)}</ul>'
        self._send_html(self._render_page("Home", body))

    def _serve_md(self):
        prefix, full = safe_path(self._url_path)
        try:
            with open(full, "r", encoding="utf-8") as f:
                text = f.read()
        except Exception:
            self.send_error(500, "Read Error")
            return
        body = md.convert(text)
        title = os.path.basename(full)
        self._send_html(self._render_page(title, body))

    def _serve_static(self, full):
        ctype, _ = mimetypes.guess_type(full)
        if ctype is None:
            ctype = "application/octet-stream"
        try:
            with open(full, "rb") as f:
                data = f.read()
        except Exception:
            self.send_error(500, "Read Error")
            return
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _render_page(self, title, body):
        """渲染完整 HTML 页面"""
        bc = breadcrumb(self._url_path)
        return (
            '<!DOCTYPE html>\n'
            '<html lang=\"zh-CN\">\n'
            '<head>'
            '<meta charset=\"UTF-8\">'
            '<meta name=\"viewport\" content=\"width=device-width,initial-scale=1.0\">'
            f'<title>{title} — NgrokSystem</title>'
            f'{STYLE}'
            '</head>\n'
            '<body>'
            '<div class=\"container\">'
            '<div class=\"breadcrumb\">'
            f'{bc}<span class=\"theme-spacer\"></span>{THEME_TOGGLE}'
            '</div>\n'
            f'{body}\n'
            '</div>'
            '</body>\n'
            '</html>'
        )

    def _send_html(self, html):
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format, *args):
        with open("access.log", "a", encoding="utf-8") as f:
            f.write(f"{self.real_ip} {self.log_date_time_string()} {format % args}\n")
        # 每日轮转一次（按自然日触发）
        global _last_log_rotation
        today = datetime.now().date()
        if _last_log_rotation != today:
            with _rotate_lock:
                if _last_log_rotation != today:
                    _rotate_log()
                    _last_log_rotation = today


if __name__ == "__main__":
    _rotate_log()  # 启动时清理一次过期日志

    if USE_HTTPS:
        if not (os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE)):
            if not _generate_self_signed_cert():
                print("[HTTPS] 证书生成失败，请安装 openssl 或 pip install pyopenssl")
                print("  或设置 USE_HTTPS = False 关闭 HTTPS")
                sys.exit(1)
        proto = "https"
    else:
        proto = "http"

    print(f"NgrokSystem Proxy → {proto}://{HOST}:{PORT}")
    roots_info = ", ".join(f"{k}→{v}" if k else v for k, v in ROOTS.items())
    print(f"Roots: {roots_info}")
    print(f"Auth: {USERNAME} / {PASSWORD}")

    server = ThreadingHTTPServer((HOST, PORT), ProxyHandler)
    if USE_HTTPS:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT_FILE, KEY_FILE)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutdown")
        server.server_close()



