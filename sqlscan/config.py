"""默认配置。

默认目标与 Cookie 对应本地 DVWA 的 SQL Injection 页面（low 安全级别），
换目标时用命令行参数覆盖即可，不需要修改本文件。
"""

# --------------------------------------------------------------------------
# 登录相关配置（Cookie 字段）
# --------------------------------------------------------------------------
# 本工具要求目标已登录。Cookie 可以按优先级从下面三处获取：
#   1. 命令行：--cookie "PHPSESSID=xxx; security=low"
#   2. 环境变量：SQLSCAN_COOKIE
#   3. 本文件：DEFAULT_COOKIE（占位默认值）
#
# 获取方式：浏览器登录 DVWA -> F12 -> 网络(Network) -> 任意请求 ->
#           请求头里的 Cookie 整行复制。PHPSESSID 会过期，失效时工具会提示。
DEFAULT_COOKIE = "PHPSESSID=39sr79m0bsjerjd9rts8kf3s76; security=low"
COOKIE_ENV = "SQLSCAN_COOKIE"

# --------------------------------------------------------------------------
# 目标配置
# --------------------------------------------------------------------------
# 末尾的 # 是浏览器片段，请求时会被自动丢弃。
DEFAULT_TARGET = (
    "http://127.0.0.1/vulnerabilities/sqli/?id=1&Submit=%E6%8F%90%E4%BA%A4#"
)
DEFAULT_PARAM = "id"
DEFAULT_METHOD = "GET"

# --------------------------------------------------------------------------
# 扫描参数
# --------------------------------------------------------------------------
DEFAULT_TIMEOUT = 10.0     # 单次请求超时（秒）
DEFAULT_DELAY = 0.2        # 两次请求之间的间隔（秒）
DEFAULT_SLEEP = 3          # 时间盲注使用的 SLEEP 秒数

# 支持的检测技术，按此顺序执行
DEFAULT_TECHNIQUES = ("error", "boolean", "time", "union")
TECHNIQUE_NAMES = {
    "error": "错误回显",
    "boolean": "布尔盲注",
    "time": "时间盲注",
    "union": "UNION 联合查询",
}

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)
