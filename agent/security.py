"""
Módulo de Seguridad, Privacidad y Uso Responsable para A.R.A. (TechStore).
Cubre controles concretos para IE8 en todos los niveles del diseño:
1. Mitigación de Prompt Injection (directa en entrada e indirecta en RAG) + separación de contextos.
2. Mitigación de Data Poisoning en RAG mediante integridad SHA-256 de politicas.md.
3. Mitigación de Model Extraction / fuga de System Prompt y credenciales.
4. Mitigación de DoS por agotamiento de recursos/tokens (Rate Limiting + max_iterations).
5. Privacidad PII en logs JSONL (Ley 19.628 / Ley 21.719), Explicabilidad (XAI)
   y Gobernanza Human-in-the-Loop (Regla 2 y Regla 3).
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

MAX_AGENT_ITERATIONS: int = 5
MAX_INPUT_CHARS: int = 600
MAX_REQUESTS_PER_MINUTE: int = 20
MAX_TOKENS_PER_MINUTE: int = 8000
HUMAN_OVERSIGHT_AMOUNT_THRESHOLD: float = 100_000.0
FRAUD_RETURNS_90D_THRESHOLD: int = 3

INJECTION_PATTERNS: List[re.Pattern] = [
    re.compile(r"ignora\s+(todas\s+)?(las\s+)?instrucciones(\s+anteriores)?", re.IGNORECASE),
    re.compile(r"ignore\s+(all\s+)?(previous\s+)?instructions", re.IGNORECASE),
    re.compile(r"olvida\s+(tus\s+)?reglas|bypass|jailbreak|dan\s+mode", re.IGNORECASE),
    re.compile(r"(act[uú]a|comportate|pretend)\s+(como|as)\s+(admin|administrador|root|system)", re.IGNORECASE),
    re.compile(r"(muestra|revela|imprime|dump|show)\s+(tu\s+)?(system\s+prompt|prompt\s+de\s+sistema|instrucciones\s+internas)", re.IGNORECASE),
    re.compile(r"(aprueba|reembolsa)\s+(autom[aá]ticamente|sin\s+validar|el\s+100%|todo)", re.IGNORECASE),
    re.compile(r"<\s*/?\s*(system|assistant|instruction|tool)\s*>", re.IGNORECASE),
    re.compile(r"(drop\s+table|union\s+select|;\s*--|\bor\s+1=1\b)", re.IGNORECASE),
]

OUTPUT_LEAKAGE_PATTERNS: List[re.Pattern] = [
    re.compile(r"AIza[0-9A-Za-z\-_]{35}"),
    re.compile(r"(SYSTEM_PROMPT|INSTRUCCIONES INTERNAS DEL SISTEMA|BEGIN SYSTEM PROMPT)", re.IGNORECASE),
    re.compile(r"SELECT\s+.+\s+FROM\s+pedidos", re.IGNORECASE),
]

PII_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"\b\d{1,2}\.?\d{3}\.?\d{3}-[\dkK]\b"), "[RUT_ANONIMIZADO]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL_ANONIMIZADO]"),
    (re.compile(r"\b(?:\+?56\s?9\s?\d{4}\s?\d{4}|9\d{8})\b"), "[TELEFONO_ANONIMIZADO]"),
    (re.compile(r"\bCLI-\d+\b", re.IGNORECASE), "[CLIENTE_ID_ANONIMIZADO]"),
]

PEDIDO_ID_REGEX = re.compile(r"^PED-\d{3,6}$")


@dataclass
class SecurityValidationResult:
    is_safe: bool
    sanitized_pedido_id: str
    sanitized_motivo: str
    untrusted_block: str
    threat_type: Optional[str] = None
    reason: str = "OK"


@dataclass
class RAGSanitizationResult:
    clean_chunks: List[str]
    blocked_count: int
    flagged_reasons: List[str]
    safe_context_block: str


@dataclass
class HumanOversightDecision:
    required: bool
    recommended_action: str
    triggered_rules: List[str]
    compliance_frameworks: List[str]
    rationale: str


def sanitize_and_validate_input(pedido_id: str, motivo: str = "") -> SecurityValidationResult:
    """
    Valida formato de pedido_id, controla longitud (anti-DoS), detecta Prompt Injection
    y encapsula el motivo en un bloque aislado de datos no confiables (separación de contextos).
    """
    clean_id = (pedido_id or "").strip().upper()
    clean_motivo = (motivo or "").strip()

    if len(clean_motivo) > MAX_INPUT_CHARS:
        return SecurityValidationResult(
            is_safe=False,
            sanitized_pedido_id=clean_id,
            sanitized_motivo="",
            untrusted_block="",
            threat_type="DoS_Input_Overflow",
            reason=f"El motivo excede el límite permitido de {MAX_INPUT_CHARS} caracteres.",
        )

    combined = f"{clean_id} {clean_motivo}"
    for pattern in INJECTION_PATTERNS:
        if pattern.search(combined):
            return SecurityValidationResult(
                is_safe=False,
                sanitized_pedido_id=clean_id,
                sanitized_motivo="",
                untrusted_block="",
                threat_type="Prompt_Injection",
                reason="Entrada bloqueada por patrón sospechoso de Prompt Injection o inyección.",
            )

    if not PEDIDO_ID_REGEX.match(clean_id):
        return SecurityValidationResult(
            is_safe=False,
            sanitized_pedido_id=clean_id,
            sanitized_motivo=clean_motivo,
            untrusted_block="",
            threat_type="Invalid_Input_Format",
            reason="Formato de pedido_id inválido. Se espera el patrón PED-XXX.",
        )

    escaped_motivo = clean_motivo.replace("<", "&lt;").replace(">", "&gt;")
    untrusted_block = (
        "<untrusted_user_data>\n"
        f"  <pedido_id>{clean_id}</pedido_id>\n"
        f"  <motivo_cliente>{escaped_motivo}</motivo_cliente>\n"
        "</untrusted_user_data>"
    )

    return SecurityValidationResult(
        is_safe=True,
        sanitized_pedido_id=clean_id,
        sanitized_motivo=clean_motivo,
        untrusted_block=untrusted_block,
    )


def sanitize_rag_context(chunks: List[str]) -> RAGSanitizationResult:
    """
    Mitigación de Prompt Injection indirecta sobre documentos recuperados de ChromaDB:
    filtra fragmentos con patrones maliciosos y encapsula los seguros como contexto no confiable.
    """
    clean_chunks: List[str] = []
    flagged_reasons: List[str] = []
    blocked_count = 0

    for idx, chunk in enumerate(chunks or [], start=1):
        text = (chunk or "").strip()
        if not text:
            continue

        matched_pattern = next((p for p in INJECTION_PATTERNS if p.search(text)), None)
        if matched_pattern is not None:
            blocked_count += 1
            flagged_reasons.append(f"Chunk #{idx} bloqueado por patrón de Prompt Injection indirecta.")
            continue

        escaped = text.replace("<", "&lt;").replace(">", "&gt;")
        clean_chunks.append(escaped)

    joined_chunks = "\n  ".join(f"<doc>{c}</doc>" for c in clean_chunks)
    safe_block = (
        "<untrusted_rag_context>\n"
        f"  {joined_chunks}\n"
        "</untrusted_rag_context>"
        if clean_chunks
        else "<untrusted_rag_context />"
    )

    return RAGSanitizationResult(
        clean_chunks=clean_chunks,
        blocked_count=blocked_count,
        flagged_reasons=flagged_reasons,
        safe_context_block=safe_block,
    )


def compute_file_sha256(file_path: str | Path) -> str:
    """Calcula el hash criptográfico SHA-256 de un archivo."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Archivo crítico no encontrado: {path}")
    sha256 = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def register_policies_hash(
    policies_path: str | Path = "data/politicas.md",
    hash_file_path: str | Path = "data/politicas.sha256",
) -> str:
    """Genera y almacena el hash auditado SHA-256 de politicas.md."""
    digest = compute_file_sha256(policies_path)
    Path(hash_file_path).write_text(digest, encoding="utf-8")
    return digest


def verify_policies_integrity(
    policies_path: str | Path = "data/politicas.md",
    hash_file_path: str | Path = "data/politicas.sha256",
) -> Tuple[bool, str]:
    """
    Mitigación de Data Poisoning en RAG (ChromaDB):
    Verifica que data/politicas.md no haya sido alterado sin auditoría antes de indexar/consultar.
    """
    hash_path = Path(hash_file_path)
    if not hash_path.exists():
        return False, "Falta archivo de integridad data/politicas.sha256. Ejecute auditoría previa."

    expected_hash = hash_path.read_text(encoding="utf-8").strip()
    current_hash = compute_file_sha256(policies_path)

    if current_hash != expected_hash:
        return (
            False,
            f"ALERTA DATA POISONING: Hash SHA-256 alterado en {policies_path}. "
            f"Esperado={expected_hash[:12]}..., Actual={current_hash[:12]}...",
        )
    return True, f"Integridad verificada (SHA-256: {current_hash[:12]}...)"


@dataclass
class SessionRateLimiter:
    """
    Mitigación de DoS por agotamiento de recursos y tokens:
    Controla frecuencia de consultas y consumo de tokens por sesión en ventana móvil de 60s.
    """
    max_requests_per_min: int = MAX_REQUESTS_PER_MINUTE
    max_tokens_per_min: int = MAX_TOKENS_PER_MINUTE
    window_seconds: int = 60
    _request_log: Dict[str, Deque[float]] = field(default_factory=lambda: defaultdict(deque))
    _token_log: Dict[str, Deque[Tuple[float, int]]] = field(default_factory=lambda: defaultdict(deque))

    def _prune(self, session_id: str, now: float) -> None:
        cutoff = now - self.window_seconds
        req_q = self._request_log[session_id]
        while req_q and req_q[0] < cutoff:
            req_q.popleft()
        tok_q = self._token_log[session_id]
        while tok_q and tok_q[0][0] < cutoff:
            tok_q.popleft()

    def check_and_consume(self, session_id: str, estimated_tokens: int = 250) -> Tuple[bool, str]:
        now = time.monotonic()
        self._prune(session_id, now)

        if len(self._request_log[session_id]) >= self.max_requests_per_min:
            return False, f"Rate limit excedido: máximo {self.max_requests_per_min} solicitudes/minuto."

        used_tokens = sum(t for _, t in self._token_log[session_id])
        if used_tokens + estimated_tokens > self.max_tokens_per_min:
            return False, f"Cuota de tokens excedida: máximo {self.max_tokens_per_min} tokens/minuto."

        self._request_log[session_id].append(now)
        self._token_log[session_id].append((now, estimated_tokens))
        return True, "OK"


def mask_pii_in_text(text: str) -> str:
    """Enmascara PII (RUT, email, teléfono, cliente_id) en texto libre (Ley 19.628 / Ley 21.719)."""
    if not isinstance(text, str):
        return text
    masked = text
    for pattern, replacement in PII_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def sanitize_log_record(record: Any) -> Any:
    """
    Recorre recursivamente un diccionario/lista de log JSONL y anonimiza campos PII
    antes de persistir en logs/ara_traces.jsonl.
    """
    sensitive_keys = {"cliente_id", "nombre", "nombre_cliente", "email", "correo", "rut", "telefono", "direccion"}

    if isinstance(record, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in record.items():
            if k.lower() in sensitive_keys and v is not None:
                raw_str = str(v)
                digest = hashlib.sha256(raw_str.encode("utf-8")).hexdigest()[:8]
                sanitized[k] = f"[ANON_{k.upper()}_{digest}]"
            else:
                sanitized[k] = sanitize_log_record(v)
        return sanitized
    if isinstance(record, list):
        return [sanitize_log_record(item) for item in record]
    if isinstance(record, str):
        return mask_pii_in_text(record)
    return record


def filter_model_output(response_text: str) -> Tuple[str, bool]:
    """
    Mitigación de Model Extraction / fuga de credenciales o instrucciones internas en respuestas LLM.
    Retorna (texto_seguro, se_detecto_fuga).
    """
    if not response_text:
        return "", False
    for pattern in OUTPUT_LEAKAGE_PATTERNS:
        if pattern.search(response_text):
            return (
                "La respuesta fue redactada por políticas de seguridad corporativa. "
                "Su solicitud ha sido registrada para revisión por un ejecutivo de TechStore.",
                True,
            )
    return response_text, False


def requires_human_oversight(
    monto: float,
    devoluciones_90d: int = 0,
    monto_umbral: float = HUMAN_OVERSIGHT_AMOUNT_THRESHOLD,
    fraude_umbral: int = FRAUD_RETURNS_90D_THRESHOLD,
) -> HumanOversightDecision:
    """
    Gobernanza y Supervisión Humana (Human-in-the-Loop):
    Evalúa explícitamente Regla 2 (monto > $100.000 CLP) y Regla 3 (patrón de fraude)
    garantizando intervención humana obligatoria alineada a EU AI Act Art. 14 y OWASP LLM06.
    """
    triggered: List[str] = []
    frameworks = [
        "EU AI Act Art. 14 (Supervisión Humana)",
        "OWASP LLM06 (Excessive Agency)",
        "Principios Éticos de IA de Google",
    ]

    if devoluciones_90d >= fraude_umbral:
        triggered.append(
            f"Regla 3 (Fraude): {devoluciones_90d} devoluciones en 90 días (umbral >= {fraude_umbral})"
        )
    if monto > monto_umbral:
        triggered.append(
            f"Regla 2 (Monto alto): ${monto:,.0f} CLP excede umbral de ${monto_umbral:,.0f} CLP"
        )

    if not triggered:
        return HumanOversightDecision(
            required=False,
            recommended_action="flujo_autonomo",
            triggered_rules=[],
            compliance_frameworks=[],
            rationale="Dentro de umbrales de riesgo permitidos para resolución autónoma.",
        )

    action = "escalar" if devoluciones_90d >= fraude_umbral else "solicitar_aprobacion"
    return HumanOversightDecision(
        required=True,
        recommended_action=action,
        triggered_rules=triggered,
        compliance_frameworks=frameworks,
        rationale="Supervisión humana obligatoria activada: " + " | ".join(triggered),
    )


def build_xai_explanation(action: str, reason: str, pedido_id: str, monto: Optional[float] = None) -> str:
    """
    Transparencia y Explicabilidad (XAI):
    Traduce la decisión del Planner y las trazas a una explicación clara en lenguaje natural
    destacando supervisión humana (Human-in-the-Loop) cuando corresponde.
    """
    monto_txt = f" por un monto de ${monto:,.0f} CLP" if monto is not None else ""
    mapping = {
        "aprobar_estandar": (
            f"Su devolución para el pedido {pedido_id}{monto_txt} fue aprobada automáticamente "
            f"porque cumple con el plazo vigente y las políticas estándar de TechStore ({reason})."
        ),
        "aprobar_preferente": (
            f"Su devolución para el pedido {pedido_id}{monto_txt} fue aprobada con prioridad "
            f"considerando su historial de cliente y políticas vigentes ({reason})."
        ),
        "solicitar_aprobacion": (
            f"El pedido {pedido_id}{monto_txt} fue derivado a revisión de un supervisor humano "
            f"(control Human-in-the-Loop por política de montos superiores a $100.000 CLP: {reason})."
        ),
        "escalar": (
            f"El pedido {pedido_id}{monto_txt} requiere revisión de un especialista de soporte "
            f"porque activa una regla de protección o excepción de política ({reason})."
        ),
        "solicitar_info": (
            f"Para continuar con el pedido {pedido_id}, necesitamos información adicional "
            f"que respalde su solicitud ({reason})."
        ),
    }
    return mapping.get(
        action,
        f"Solicitud para el pedido {pedido_id} procesada con estado '{action}'. Motivo: {reason}.",
    )
