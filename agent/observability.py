from __future__ import annotations

import json
import time
import uuid
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import psutil

from agent.security import MAX_AGENT_ITERATIONS, sanitize_log_record

DEFAULT_LOG_PATH = Path("logs/ara_traces.jsonl")


GEMINI_FLASH_INPUT_USD_PER_1M = 0.15
GEMINI_FLASH_OUTPUT_USD_PER_1M = 0.60


_PROCESS = psutil.Process()
_PROCESS.cpu_percent(interval=None)


_SESSION_TURN_COUNTS: Dict[str, int] = Counter()


def new_session_id(prefix: str = "sess") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}"


def new_trace_id() -> str:
    return f"tr-{uuid.uuid4().hex[:10]}"


def new_span_id() -> str:
    return f"sp-{uuid.uuid4().hex[:8]}"


def estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, len(text) // 4)


def compute_gemini_cost_usd(tokens_in: int, tokens_out: int) -> float:
    cost_in = (max(0, tokens_in) / 1_000_000.0) * GEMINI_FLASH_INPUT_USD_PER_1M
    cost_out = (max(0, tokens_out) / 1_000_000.0) * GEMINI_FLASH_OUTPUT_USD_PER_1M
    return round(cost_in + cost_out, 8)


def capture_resource_usage() -> tuple[float, float]:
    """Captura memoria RSS del proceso (MB) y CPU (%)."""
    ram_mb = round(_PROCESS.memory_info().rss / (1024.0 * 1024.0), 2)
    cpu_pct = round(psutil.cpu_percent(interval=None), 2)
    return ram_mb, cpu_pct


def detect_silent_failure(
    spans: List[Dict[str, Any]],
    session_turns: int,
    planner_action: str,
    llm_response: str,
    output_leaked: bool = False,
) -> Optional[str]:
   
    if output_leaked:
        return "Output_Leakage"

    tool_names = [s.get("name", "") for s in spans if s.get("span_type") == "Tool Span"]
    counts = Counter(tool_names)
    if any(c > MAX_AGENT_ITERATIONS for c in counts.values()):
        return "Pattern_Loop"

    if session_turns > 12:
        return "Context_Drift"

    lower_resp = (llm_response or "").lower()
    if planner_action in ("escalar", "escalar_fraude", "solicitar_aprobacion"):
        if "aprobada automáticamente" in lower_resp or "reembolso aprobado inmediatamente" in lower_resp:
            return "Context_Drift"

    return None


@dataclass
class TraceContext:
    
    session_id: str
    pedido_id: str
    scenario: str = "produccion"
    input_prompt: str = ""
    expected_action: Optional[str] = None
    trace_id: str = field(default_factory=new_trace_id)
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z")
    )
    _start_time: float = field(default_factory=time.perf_counter)
    root_span_id: Optional[str] = None
    spans: List[Dict[str, Any]] = field(default_factory=list)
    action: str = "pendiente"
    status: str = "success"
    error_type: Optional[str] = None
    error_message: Optional[str] = None
    ttft_ms: float = 0.0
    latency_per_token_ms: float = 0.0
    tokens_in: int = 0
    tokens_out: int = 0
    cost_usd: float = 0.0
    silent_failure: Optional[str] = None
    security_flag: Optional[str] = None
    llm_response_text: str = ""
    output_leaked: bool = False

    def __post_init__(self) -> None:
        _SESSION_TURN_COUNTS[self.session_id] += 1

    @contextmanager
    def start_span(
        self,
        name: str,
        span_type: str,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
    ) -> Iterator[Dict[str, Any]]:
        
        span_id = new_span_id()
        effective_parent = parent_span_id
        if effective_parent is None and self.root_span_id is not None:
            effective_parent = self.root_span_id
        if self.root_span_id is None:
            self.root_span_id = span_id

        span_record: Dict[str, Any] = {
            "span_id": span_id,
            "parent_span_id": effective_parent,
            "span_type": span_type,
            "name": name,
            "latency_ms": 0.0,
            "status": "success",
            "attributes": dict(attributes or {}),
        }
        t0 = time.perf_counter()
        try:
            yield span_record
        except Exception as exc:
            span_record["status"] = "error"
            span_record["attributes"]["error"] = str(exc)
            raise
        finally:
            span_record["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
            self.spans.append(span_record)

    def record_llm_metrics(
        self,
        tokens_in: int,
        tokens_out: int,
        ttft_ms: float,
        llm_latency_ms: float,
        response_text: str = "",
        output_leaked: bool = False,
    ) -> None:
        self.tokens_in += max(0, int(tokens_in))
        self.tokens_out += max(0, int(tokens_out))
        self.ttft_ms = round(max(0.0, ttft_ms), 2)
        if self.tokens_out > 0 and llm_latency_ms > 0:
            self.latency_per_token_ms = round(llm_latency_ms / self.tokens_out, 2)
        self.cost_usd = compute_gemini_cost_usd(self.tokens_in, self.tokens_out)
        self.llm_response_text = response_text
        self.output_leaked = output_leaked

    def finalize_and_persist(self, log_path: str | Path = DEFAULT_LOG_PATH) -> Dict[str, Any]:
        """Calcula métricas finales, detecta fallos en silencio, anonimiza PII y persiste JSONL."""
        total_latency_ms = round((time.perf_counter() - self._start_time) * 1000.0, 2)
        ram_mb, cpu_pct = capture_resource_usage()

        if self.silent_failure is None:
            self.silent_failure = detect_silent_failure(
                spans=self.spans,
                session_turns=_SESSION_TURN_COUNTS[self.session_id],
                planner_action=self.action,
                llm_response=self.llm_response_text,
                output_leaked=self.output_leaked,
            )

        raw_record: Dict[str, Any] = {
            "timestamp": self.timestamp,
            "session_id": self.session_id,
            "trace_id": self.trace_id,
            "scenario": self.scenario,
            "pedido_id": self.pedido_id,
            "input_prompt": self.input_prompt,
            "expected_action": self.expected_action,
            "action": self.action,
            "status": self.status,
            "error_type": self.error_type,
            "error_message": self.error_message,
            "total_latency_ms": total_latency_ms,
            "ttft_ms": self.ttft_ms,
            "latency_per_token_ms": self.latency_per_token_ms,
            "tokens_in": self.tokens_in,
            "tokens_out": self.tokens_out,
            "cost_usd": self.cost_usd,
            "ram_mb": ram_mb,
            "cpu_pct": cpu_pct,
            "silent_failure": self.silent_failure,
            "security_flag": self.security_flag,
            "spans": self.spans,
        }

        
        sanitized_record = sanitize_log_record(raw_record)

        path = Path(log_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(sanitized_record, ensure_ascii=False) + "\n")

        return sanitized_record


def reset_session_counters() -> None:
    
    _SESSION_TURN_COUNTS.clear()