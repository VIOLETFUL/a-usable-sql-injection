"""HTTP 会话封装：Cookie、参数注入、节流与登录状态检查。"""

from __future__ import annotations

import time
import urllib.parse
from dataclasses import dataclass

import requests
from requests.cookies import cookiejar_from_dict
from urllib3.exceptions import InsecureRequestWarning

from . import config


class ScanError(Exception):
    """扫描过程中的可预期错误。"""


class LoginRequiredError(ScanError):
    """目标要求登录，或 Cookie 已失效。"""


@dataclass
class HttpResult:
    status: int
    url: str
    text: str
    content: bytes
    elapsed: float

    def has(self, needle: bytes) -> bool:
        return needle in self.content


def parse_cookie_string(raw: str) -> dict[str, str]:
    """把浏览器里复制的 Cookie 字符串解析成字典。"""
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if name:
            cookies[name] = value.strip()
    return cookies


def mask_cookie(raw: str) -> str:
    """报告里对 Cookie 的值做部分脱敏。"""
    masked_parts = []
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            name, value = part.split("=", 1)
            value = value.strip()
            if name.strip().lower() == "security":
                masked_parts.append(f"{name.strip()}={value}")
            elif len(value) > 8:
                masked_parts.append(f"{name.strip()}={value[:4]}***{value[-2:]}")
            else:
                masked_parts.append(f"{name.strip()}=***")
        else:
            masked_parts.append(part)
    return "; ".join(masked_parts)


def _decode_response(resp: requests.Response) -> str:
    """按响应声明解码；声明缺失或不可信时依次尝试 UTF-8 / GBK。"""
    encoding = resp.encoding
    if encoding and encoding.lower() not in ("iso-8859-1", "latin-1"):
        try:
            return resp.content.decode(encoding, "replace")
        except LookupError:
            pass
    for fallback in ("utf-8", "gbk"):
        try:
            return resp.content.decode(fallback)
        except UnicodeDecodeError:
            continue
    return resp.content.decode("utf-8", "replace")


class HttpClient:
    """带登录 Cookie 的极简 HTTP 客户端。"""

    def __init__(
        self,
        target: str,
        cookie: str,
        param: str = config.DEFAULT_PARAM,
        method: str = config.DEFAULT_METHOD,
        timeout: float = config.DEFAULT_TIMEOUT,
        delay: float = config.DEFAULT_DELAY,
        proxy: str | None = None,
        verify_tls: bool = True,
        user_agent: str = config.DEFAULT_USER_AGENT,
    ) -> None:
        target = target.strip()
        if "://" not in target:
            target = "http://" + target

        parts = urllib.parse.urlsplit(target)
        if parts.scheme not in ("http", "https"):
            raise ScanError(f"不支持的协议: {parts.scheme}")
        if not parts.netloc:
            raise ScanError(f"目标地址不合法: {target}")

        # 丢弃浏览器片段 #...，它不会被发送到服务器
        self.display_url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path or "/", parts.query, "")
        )
        self.base_url = urllib.parse.urlunsplit(
            (parts.scheme, parts.netloc, parts.path or "/", "", "")
        )

        self.method = method.upper()
        if self.method not in ("GET", "POST"):
            raise ScanError(f"不支持的方法: {method}")

        self.param = param
        self.fields = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        # 参数不在 URL 里时（例如 POST 表单），默认从 1 开始探测
        if self.param not in self.fields:
            self.fields[self.param] = "1"
        self.original_value = self.fields[self.param]

        self.cookie = cookie
        self.timeout = timeout
        self.delay = max(0.0, delay)
        self._last_done = 0.0

        self.session = requests.Session()
        self.session.headers.update(
            {
                "User-Agent": user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            }
        )

        cookies = parse_cookie_string(cookie)
        if cookies:
            self.session.cookies.update(cookiejar_from_dict(cookies))
        elif cookie.strip():
            # 兜底：解析不了的少见格式按原始请求头发送
            self.session.headers["Cookie"] = cookie.strip()

        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        if not verify_tls:
            self.session.verify = False
            requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

    # ------------------------------------------------------------------
    def _throttle(self) -> None:
        if self.delay > 0:
            wait = self.delay - (time.perf_counter() - self._last_done)
            if wait > 0:
                time.sleep(wait)

    def request(self, value: str | None = None) -> HttpResult:
        """用 ``value`` 替换注入参数后发起请求。"""
        self._throttle()

        fields = dict(self.fields)
        fields[self.param] = self.original_value if value is None else value

        started = time.perf_counter()
        try:
            if self.method == "GET":
                resp = self.session.get(
                    self.base_url,
                    params=fields,
                    timeout=self.timeout,
                    allow_redirects=True,
                )
            else:
                resp = self.session.post(
                    self.base_url,
                    data=fields,
                    timeout=self.timeout,
                    allow_redirects=True,
                )
        except requests.RequestException as exc:
            raise ScanError(f"请求失败: {exc}") from exc
        elapsed = time.perf_counter() - started
        self._last_done = time.perf_counter()

        result = HttpResult(
            status=resp.status_code,
            url=resp.url,
            text=_decode_response(resp),
            content=resp.content,
            elapsed=elapsed,
        )
        if "login.php" in resp.url.lower():
            raise LoginRequiredError(
                "请求被重定向到 login.php，说明未登录或 Cookie 已过期"
            )
        return result
