"""控制台报告与 JSON 结果输出。"""

from __future__ import annotations

import json
import textwrap
import unicodedata
from dataclasses import asdict
from pathlib import Path

from . import __version__, config
from .detector import ScanResult
from .extractor import ExtractionResult, TableInfo

COLORS = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
}

LINE = "=" * 64
SUB = "-" * 64


def _display_width(text: str) -> int:
    """粗略计算终端显示宽度，中文按 2 列处理。"""
    return sum(
        2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1 for ch in text
    )


def _truncate(text: str, limit: int = 40) -> str:
    if _display_width(text) <= limit:
        return text
    kept: list[str] = []
    width = 0
    for char in text:
        char_width = 2 if unicodedata.east_asian_width(char) in ("W", "F") else 1
        if width + char_width > limit - 1:
            break
        kept.append(char)
        width += char_width
    return "".join(kept) + "…"


def _pad(text: str, width: int) -> str:
    return text + " " * max(0, width - _display_width(text))


def build_payload(result: ScanResult) -> dict:
    """把扫描结果转成可直接序列化的字典（CLI JSON 与 Web API 共用）。"""
    return {
        "tool": "sqlscan",
        "version": __version__,
        "target": result.target,
        "param": result.param,
        "method": result.method,
        "cookie": result.cookie_masked,
        "scanned_at": result.started_at,
        "baseline": {
            "http_status": result.baseline.status,
            "body_length": result.baseline.length,
            "avg_elapsed": round(result.baseline.avg_elapsed, 4),
            "noise": result.baseline.noise,
        },
        "techniques": result.techniques,
        "vulnerable": result.vulnerable,
        "column_count": result.column_count,
        "findings": [asdict(finding) for finding in result.findings],
        "extraction": result.extraction.to_dict() if result.extraction else None,
    }


class Reporter:
    def __init__(self, color: bool = True) -> None:
        self.color = color

    def colorize(self, text: str, color: str) -> str:
        if not self.color:
            return text
        return f"{COLORS[color]}{text}{COLORS['reset']}"

    def _wrap(self, label: str, value: str, indent: str = "     ") -> list[str]:
        prefix = f"{indent}{label}"
        lines = textwrap.wrap(
            value,
            width=100,
            subsequent_indent=" " * len(prefix),
            break_long_words=True,
            break_on_hyphens=False,
        ) or [""]
        return [f"{prefix}{lines[0]}"] + lines[1:]

    # ------------------------------------------------------------------
    def print_result(self, result: ScanResult) -> None:
        print(LINE)
        print(self.colorize(" SQL 注入检测报告", "bold"))
        print(LINE)

        print(f"目标      : {result.target}")
        print(f"参数      : {result.param} ({result.method})")
        print(f"Cookie    : {result.cookie_masked}")
        print(f"检测时间  : {result.started_at}")
        print(
            f"基线      : HTTP {result.baseline.status} | "
            f"{result.baseline.length} 字节 | "
            f"平均 {result.baseline.avg_elapsed:.2f}s | "
            f"波动 {result.baseline.noise} 字节"
        )
        names = ", ".join(config.TECHNIQUE_NAMES[t] for t in result.techniques)
        print(f"检测技术  : {names}")
        print(SUB)

        if result.vulnerable:
            print(
                self.colorize(
                    f"[+] 发现 SQL 注入，命中 {len(result.findings)} 种检测技术",
                    "red",
                )
            )
            print()
            for index, finding in enumerate(result.findings, 1):
                print(
                    f"  {index}. {self.colorize(finding.label, 'yellow')}"
                    f"   {self.colorize('[' + finding.confidence + ']', 'dim')}"
                )
                for line in self._wrap("payload : ", finding.payload, indent="     "):
                    print(line)
                for line in self._wrap("证据    : ", finding.evidence, indent="     "):
                    print(line)
                print()
        else:
            print(self.colorize("[-] 未发现 SQL 注入特征", "green"))
            print()

        if result.extraction is not None:
            self._print_extraction(result.extraction)
            print()

        print(LINE)
        if result.vulnerable:
            print(self.colorize("结论: 目标存在 SQL 注入漏洞", "red"))
        else:
            print(self.colorize("结论: 未发现 SQL 注入", "green"))
        print(LINE)

    # ------------------------------------------------------------------
    # 数据库结构展示
    # ------------------------------------------------------------------
    def _print_extraction(self, extraction: ExtractionResult) -> None:
        print(SUB)
        print(self.colorize("数据库结构（UNION 联合查询提取）", "cyan"))

        server = extraction.server
        if server:
            dbms = " ".join(
                part
                for part in (server.get("version", ""), server.get("version_comment", ""))
                if part
            )
            print(f"  DBMS        : {dbms or '-'}")
            print(f"  当前用户    : {server.get('user', '-')}")
            print(f"  当前数据库  : {server.get('database', '-')}")
        if extraction.databases:
            print(f"  数据库列表  : {', '.join(extraction.databases)}")
        print()

        tables = sorted(
            extraction.tables,
            key=lambda item: (not item.is_user_table, item.name.lower()),
        )
        if tables:
            db_name = server.get("database") or "当前数据库"
            print(f"  {self.colorize(db_name, 'bold')}")
            for index, table in enumerate(tables):
                last = index == len(tables) - 1
                branch = "└─" if last else "├─"
                child = "   " if last else "│  "
                print(
                    f"  {branch} 表 {self.colorize(table.name, 'yellow')}"
                    f"（{len(table.columns)} 列）"
                )

                has_rows = bool(table.rows)
                column_branch = "├─" if has_rows else "└─"
                columns_text = ", ".join(table.columns) if table.columns else "（未获取）"
                print(f"  {child}{column_branch} 列: {columns_text}")

                if has_rows:
                    if table.total_rows is not None:
                        row_label = (
                            f"共 {table.total_rows} 行，已导出 {len(table.rows)} 行"
                        )
                    else:
                        row_label = f"已导出 {len(table.rows)} 行"
                    print(f"  {child}└─ 用户数据（{row_label}）")
                    self._print_rows(table, indent=f"  {child}   ")
        else:
            print("  （未获取到表结构）")

        for error in extraction.errors:
            print(f"  {self.colorize(error, 'yellow')}")

    def _print_rows(self, table: TableInfo, indent: str) -> None:
        columns = table.columns
        if not columns:
            return

        header = [_truncate(column) for column in columns]
        cells = [
            [_truncate(row.get(column, "")) for column in columns]
            for row in table.rows
        ]
        widths = [
            max(
                _display_width(header[index]),
                *(_display_width(row[index]) for row in cells),
            )
            for index in range(len(columns))
        ]

        print(indent + " | ".join(_pad(text, widths[i]) for i, text in enumerate(header)))
        print(indent + "-+-".join("-" * width for width in widths))
        for row in cells:
            print(indent + " | ".join(_pad(text, widths[i]) for i, text in enumerate(row)))

    # ------------------------------------------------------------------
    def save_json(self, result: ScanResult, path: str) -> Path:
        payload = build_payload(result)

        output = Path(path)
        if output.parent and not output.parent.exists():
            output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return output
