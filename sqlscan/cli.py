"""命令行入口。"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__, config
from .detector import SqlInjectionDetector
from .http_client import HttpClient, LoginRequiredError, ScanError
from .report import Reporter


def _configure_console() -> None:
    """Windows 控制台使用 UTF-8 输出并启用 ANSI 颜色。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass

    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass


def _parse_techniques(raw: str, parser: argparse.ArgumentParser) -> list[str]:
    raw = raw.strip().lower()
    if raw in ("", "all"):
        return list(config.DEFAULT_TECHNIQUES)

    names = [item.strip() for item in raw.split(",") if item.strip()]
    unknown = [name for name in names if name not in config.DEFAULT_TECHNIQUES]
    if unknown:
        parser.error(
            f"未知的检测技术: {', '.join(unknown)}；"
            f"可选值: all, {', '.join(config.DEFAULT_TECHNIQUES)}"
        )
    # 保持固定的执行顺序
    return [tech for tech in config.DEFAULT_TECHNIQUES if tech in names]


class _ArgumentParser(argparse.ArgumentParser):
    """参数错误用退出码 1，把退出码 2 留给“发现注入”。"""

    def error(self, message: str) -> None:  # type: ignore[override]
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: 错误: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    parser = _ArgumentParser(
        prog="sqlscan",
        description=(
            "SQL 注入检测工具（需要登录，通过 Cookie 维持会话）。"
            "支持错误回显、布尔盲注、时间盲注和 UNION 联合查询。"
        ),
        epilog=(
            "示例:\n"
            "  python main.py                          # 使用默认 DVWA 目标与 Cookie\n"
            "  python main.py -u http://127.0.0.1/vulnerabilities/sqli/?id=1 \\\n"
            '      --cookie "PHPSESSID=xxxx; security=low"\n'
            "  python main.py --techniques error,time --extract -o result.json\n"
            "  python main.py -X POST --param id -u http://target/page.php?id=1\n\n"
            "仅限检测你本人拥有或已获得明确授权的目标。"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-u",
        "--url",
        default=config.DEFAULT_TARGET,
        help="目标 URL（默认: DVWA SQL 注入页面）",
    )
    parser.add_argument(
        "--cookie",
        default=None,
        help=(
            "登录后的 Cookie；不指定时依次读取环境变量 "
            f"{config.COOKIE_ENV} 和 config.DEFAULT_COOKIE"
        ),
    )
    parser.add_argument(
        "--param",
        default=config.DEFAULT_PARAM,
        help=f"注入参数名（默认: {config.DEFAULT_PARAM}）",
    )
    parser.add_argument(
        "-X",
        "--method",
        type=str.upper,
        choices=("GET", "POST"),
        default=config.DEFAULT_METHOD,
        help=f"请求方法（默认: {config.DEFAULT_METHOD}）",
    )
    parser.add_argument(
        "-t",
        "--techniques",
        default="all",
        help="检测技术，逗号分隔: error,boolean,time,union；all 表示全部（默认）",
    )
    parser.add_argument(
        "--sleep",
        type=int,
        default=config.DEFAULT_SLEEP,
        help=f"时间盲注的 SLEEP 秒数（默认: {config.DEFAULT_SLEEP}）",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=config.DEFAULT_TIMEOUT,
        help=f"单次请求超时秒数（默认: {config.DEFAULT_TIMEOUT}）",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=config.DEFAULT_DELAY,
        help=f"请求间隔秒数（默认: {config.DEFAULT_DELAY}）",
    )
    parser.add_argument("--proxy", default=None, help="HTTP 代理，如 http://127.0.0.1:8080")
    parser.add_argument(
        "-k",
        "--no-verify",
        action="store_true",
        help="不校验 HTTPS 证书",
    )
    parser.add_argument(
        "--extract",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "UNION 注入可用时，自动枚举 数据库/表/列 并导出用户表数据"
            "（默认启用，用 --no-extract 关闭）"
        ),
    )
    parser.add_argument(
        "-o",
        "--json",
        dest="json_path",
        default=None,
        help="把扫描结果保存为 JSON 文件",
    )
    parser.add_argument("--no-color", action="store_true", help="关闭彩色输出")
    parser.add_argument("-v", "--verbose", action="store_true", help="显示每次探测的细节")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    _configure_console()
    parser = build_parser()
    args = parser.parse_args(argv)

    techniques = _parse_techniques(args.techniques, parser)

    if args.sleep < 1:
        parser.error("--sleep 必须大于等于 1")
    if "time" in techniques and args.timeout <= args.sleep + 2:
        parser.error(
            f"--timeout ({args.timeout:g}) 必须大于 --sleep ({args.sleep}) + 2 秒，"
            "否则时间盲注请求会超时"
        )
    if args.delay < 0:
        parser.error("--delay 不能为负数")

    cookie = args.cookie
    if cookie is None:
        cookie = os.environ.get(config.COOKIE_ENV, config.DEFAULT_COOKIE)
    cookie = cookie.strip()

    use_color = (
        not args.no_color
        and os.environ.get("NO_COLOR") is None
        and sys.stdout.isatty()
    )
    reporter = Reporter(color=use_color)

    def log(message: str) -> None:
        if args.verbose:
            print(reporter.colorize(f"    · {message}", "dim"))

    if not cookie:
        print("[!] 未提供 Cookie。若目标需要登录，请求会被重定向到登录页。", file=sys.stderr)

    try:
        client = HttpClient(
            target=args.url,
            cookie=cookie,
            param=args.param,
            method=args.method,
            timeout=args.timeout,
            delay=args.delay,
            proxy=args.proxy,
            verify_tls=not args.no_verify,
        )
        detector = SqlInjectionDetector(
            client=client,
            techniques=techniques,
            sleep_seconds=args.sleep,
            extract=args.extract,
            log=log,
        )

        print(f"[*] 正在检测 {client.display_url}")
        print(f"[*] 注入参数: {args.param} ({client.method})")
        result = detector.scan()
    except LoginRequiredError as exc:
        print(f"\n[!] {exc}", file=sys.stderr)
        print(
            "    请先在浏览器登录目标，然后复制请求头里的 Cookie：\n"
            '      python main.py --cookie "PHPSESSID=xxxx; security=low"\n'
            f"    或设置环境变量 {config.COOKIE_ENV}。",
            file=sys.stderr,
        )
        return 1
    except ScanError as exc:
        print(f"\n[!] 扫描失败: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] 已取消", file=sys.stderr)
        return 130

    print()
    reporter.print_result(result)

    if args.json_path:
        try:
            saved = reporter.save_json(result, args.json_path)
        except OSError as exc:
            print(f"\n[!] 保存 JSON 失败: {exc}", file=sys.stderr)
            return 1
        print(f"\n[*] 结果已保存到 {saved}")

    # 便于在脚本里根据退出码判断结果
    return 2 if result.vulnerable else 0
