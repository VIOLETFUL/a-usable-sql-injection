"""SQL 注入检测逻辑。"""

from __future__ import annotations

import html
import re
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable

from . import config, payloads
from .extractor import ExtractionResult, SchemaExtractor
from .http_client import HttpClient, HttpResult, LoginRequiredError, ScanError, mask_cookie


@dataclass
class Baseline:
    status: int
    length: int
    avg_elapsed: float
    noise: int
    url: str


@dataclass
class Finding:
    technique: str
    label: str
    confidence: str
    payload: str
    evidence: str
    details: dict = field(default_factory=dict)


@dataclass
class ScanResult:
    target: str
    param: str
    method: str
    cookie_masked: str
    started_at: str
    baseline: Baseline
    techniques: list[str]
    findings: list[Finding] = field(default_factory=list)
    extraction: ExtractionResult | None = None
    column_count: int | None = None

    @property
    def vulnerable(self) -> bool:
        return bool(self.findings)


def _reflection_variants(payload: str) -> set[str]:
    """payload 可能以原样 / HTML 转义 / URL 编码的形式出现在响应里。"""
    return {
        payload,
        html.escape(payload),
        html.escape(payload, quote=False),
        urllib.parse.quote(payload),
        urllib.parse.quote_plus(payload),
    }


def normalize(text: str, *reflections: str) -> str:
    """去掉页面回显的 payload 并折叠空白，便于比较两次响应。"""
    for payload in reflections:
        for variant in _reflection_variants(payload):
            if variant:
                text = text.replace(variant, "")
    return re.sub(r"\s+", " ", text).strip()


def _snippet(text: str, needle: str, radius: int = 90) -> str:
    """截取命中特征附近的短文本作为报告证据。"""
    pos = text.find(needle)
    if pos < 0:
        return ""
    start = max(0, pos - radius)
    end = min(len(text), pos + len(needle) + radius)
    piece = re.sub(r"\s+", " ", text[start:end]).strip()
    return ("…" if start > 0 else "") + piece + ("…" if end < len(text) else "")


class SqlInjectionDetector:
    """针对单个参数进行多种技术的 SQL 注入检测。"""

    def __init__(
        self,
        client: HttpClient,
        techniques: list[str] | None = None,
        sleep_seconds: int = config.DEFAULT_SLEEP,
        extract: bool = False,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.client = client
        self.techniques = list(techniques or config.DEFAULT_TECHNIQUES)
        self.sleep_seconds = sleep_seconds
        self.extract = extract
        self._log = log or (lambda _msg: None)

        self.baseline: Baseline | None = None
        self.column_count: int | None = None
        self._baseline_needles: frozenset[bytes] = frozenset()

    # ------------------------------------------------------------------
    # 基础请求
    # ------------------------------------------------------------------
    def _request(self, payload: str | None, note: str = "") -> HttpResult:
        result = self.client.request(payload)
        if note:
            shown = self.client.original_value if payload is None else payload
            self._log(
                f"{note}: {shown!r} -> HTTP {result.status}, "
                f"{len(result.content)} 字节, {result.elapsed:.2f}s"
            )
        return result

    def _errors(self, result: HttpResult) -> list[tuple[str, bytes]]:
        return payloads.find_sql_errors(result.content, self._baseline_needles)

    def _prepare_baseline(self) -> None:
        first = self._request(None, "基线请求")
        if first.status == 401:
            raise LoginRequiredError("目标返回 401，需要登录")

        # 有些站点不会跳转，而是直接在原地址渲染登录表单
        lowered = first.content.lower()
        if (
            b'name="username"' in lowered
            and b'name="password"' in lowered
            and b"login.php" in lowered
        ):
            raise LoginRequiredError("目标返回了登录页面，Cookie 无效或已过期")

        second = self._request(None, "基线请求")
        self.baseline = Baseline(
            status=first.status,
            length=len(first.content),
            avg_elapsed=(first.elapsed + second.elapsed) / 2,
            noise=abs(len(first.content) - len(second.content)),
            url=first.url,
        )
        self._baseline_needles = frozenset(
            needle
            for _db, needles in payloads.ERROR_PATTERNS
            for needle in needles
            if needle in first.content
        )
        self._log(
            f"基线: HTTP {self.baseline.status}, {self.baseline.length} 字节, "
            f"平均 {self.baseline.avg_elapsed:.2f}s, 波动 {self.baseline.noise} 字节"
        )

    # ------------------------------------------------------------------
    # 错误回显
    # ------------------------------------------------------------------
    def _check_error_based(self) -> list[Finding]:
        base = self.client.original_value
        for label, template in payloads.ERROR_PROBES:
            payload = template.format(v=base)
            result = self._request(payload, f"错误回显[{label}]")
            errors = self._errors(result)
            if not errors:
                continue
            db, needle = errors[0]
            needle_text = needle.decode("ascii", "replace")
            return [
                Finding(
                    technique="error",
                    label=f"错误回显（{db}）",
                    confidence="高",
                    payload=payload,
                    evidence=_snippet(result.text, needle_text)
                    or f"响应中出现 {db} 报错特征: {needle_text}",
                    details={
                        "dbms": db,
                        "status": result.status,
                        "length": len(result.content),
                    },
                )
            ]
        return []

    # ------------------------------------------------------------------
    # 布尔盲注
    # ------------------------------------------------------------------
    def _check_boolean(self) -> list[Finding]:
        base = self.client.original_value
        assert self.baseline is not None
        threshold = max(12, self.baseline.noise * 4)

        for label, true_template, false_template in payloads.BOOLEAN_PROBES:
            true_payload = true_template.format(v=base)
            false_payload = false_template.format(v=base)

            true_result = self._request(true_payload, f"布尔[{label}] 真")
            false_result = self._request(false_payload, f"布尔[{label}] 假")

            clean_true = normalize(true_result.text, true_payload)
            clean_false = normalize(false_result.text, false_payload)
            delta = abs(len(clean_true) - len(clean_false))

            self._log(f"布尔[{label}] 响应长度差: {delta} 字节（阈值 {threshold}）")

            if delta <= threshold or clean_true == clean_false:
                continue

            return [
                Finding(
                    technique="boolean",
                    label=f"布尔盲注（{label}）",
                    confidence="高" if delta > threshold * 2 else "中",
                    payload=f"真: {true_payload}  |  假: {false_payload}",
                    evidence=(
                        f"恒真条件响应 {len(clean_true)} 字节，"
                        f"恒假条件响应 {len(clean_false)} 字节，相差 {delta} 字节"
                    ),
                    details={
                        "true_length": len(clean_true),
                        "false_length": len(clean_false),
                        "delta": delta,
                        "noise": self.baseline.noise,
                    },
                )
            ]
        return []

    # ------------------------------------------------------------------
    # 时间盲注
    # ------------------------------------------------------------------
    def _check_time_based(self) -> list[Finding]:
        base = self.client.original_value
        assert self.baseline is not None
        required = self.sleep_seconds * 0.8

        for label, template in payloads.TIME_PROBES:
            control_payload = template.format(v=base, sleep=0)
            sleep_payload = template.format(v=base, sleep=self.sleep_seconds)

            control = self._request(control_payload, f"时间[{label}] 对照")
            sleepy = self._request(sleep_payload, f"时间[{label}] 延时")

            diff = sleepy.elapsed - control.elapsed
            self._log(
                f"时间[{label}] 对照 {control.elapsed:.2f}s, "
                f"延时 {sleepy.elapsed:.2f}s, 差值 {diff:.2f}s"
            )

            if diff < required:
                continue
            if sleepy.elapsed < self.baseline.avg_elapsed + required:
                continue

            return [
                Finding(
                    technique="time",
                    label=f"时间盲注（{label}）",
                    confidence="高",
                    payload=sleep_payload,
                    evidence=(
                        f"SLEEP({self.sleep_seconds}) 响应耗时 {sleepy.elapsed:.2f}s，"
                        f"对照请求仅 {control.elapsed:.2f}s，延迟 {diff:.2f}s"
                    ),
                    details={
                        "control_seconds": round(control.elapsed, 3),
                        "sleep_seconds": round(sleepy.elapsed, 3),
                        "delay_seconds": round(diff, 3),
                        "requested_sleep": self.sleep_seconds,
                    },
                )
            ]
        return []

    # ------------------------------------------------------------------
    # UNION 联合查询
    # ------------------------------------------------------------------
    def _check_union(self) -> list[Finding]:
        base = self.client.original_value
        marker_bytes = payloads.UNION_MARKER.encode()

        for columns in range(1, payloads.MAX_UNION_COLUMNS + 1):
            probe = payloads.union_column_payload(base, columns)
            result = self._request(probe, f"UNION 列数 {columns}")
            if self._errors(result):
                # 列数不匹配时数据库会报错，继续尝试下一列数
                continue

            marker_payload = payloads.union_marker_payload(base, columns)
            marker_result = self._request(marker_payload, f"UNION 标记 {columns} 列")
            if marker_bytes not in marker_result.content:
                continue

            self.column_count = columns
            return [
                Finding(
                    technique="union",
                    label=f"UNION 联合查询（{columns} 列）",
                    confidence="高",
                    payload=marker_payload,
                    evidence=(
                        f"UNION SELECT 在 {columns} 列时回显了数据库生成的标记 "
                        f"{payloads.UNION_MARKER}"
                    ),
                    details={"columns": columns, "marker": payloads.UNION_MARKER},
                )
            ]
        return []

    # ------------------------------------------------------------------
    # 主流程
    # ------------------------------------------------------------------
    def scan(self) -> ScanResult:
        started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._prepare_baseline()
        assert self.baseline is not None

        result = ScanResult(
            target=self.client.display_url,
            param=self.client.param,
            method=self.client.method,
            cookie_masked=mask_cookie(self.client.cookie),
            started_at=started_at,
            baseline=self.baseline,
            techniques=list(self.techniques),
        )

        for technique in self.techniques:
            if technique == "error":
                result.findings.extend(self._check_error_based())
            elif technique == "boolean":
                result.findings.extend(self._check_boolean())
            elif technique == "time":
                result.findings.extend(self._check_time_based())
            elif technique == "union":
                result.findings.extend(self._check_union())
            else:  # pragma: no cover - 参数校验已拦截
                raise ScanError(f"未知的检测技术: {technique}")

        result.column_count = self.column_count
        if self.extract:
            if self.column_count is None and "union" not in self.techniques:
                # 未跑 UNION 检测时补一次，否则无法提取
                self._check_union()
                result.column_count = self.column_count

            if self.column_count:
                extractor = SchemaExtractor(
                    client=self.client,
                    columns=self.column_count,
                    request=self._request,
                    log=self._log,
                )
                result.extraction = extractor.run()
            else:
                result.extraction = ExtractionResult(
                    errors=["UNION 注入未确认，跳过数据库结构提取"]
                )

        return result
