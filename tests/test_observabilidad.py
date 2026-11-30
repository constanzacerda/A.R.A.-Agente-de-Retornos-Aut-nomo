import json
from pathlib import Path

from agent.observability import (
    TraceContext,
    compute_gemini_cost_usd,
    detect_silent_failure,
    reset_session_counters,
)
from agent.planner import construir_estado, decidir_accion
from dashboard import audit_pii_in_traces, load_jsonl_traces


def test_trace_context_emite_openinference_y_anonimiza_pii(tmp_path: Path):
    reset_session_counters()
    log_file = tmp_path / "ara_traces.jsonl"
    trace = TraceContext(
        session_id="sess-obs-01",
        pedido_id="PED-001",
        scenario="estandar",
        input_prompt="Mi correo es juan@duocuc.cl y mi RUT 18.456.789-K",
        expected_action="aprobar_estandar",
    )
    with trace.start_span("consultar_pedido", "Tool Span"):
        pass
    with trace.start_span("buscar_casos_similares", "Retriever Span"):
        pass
    with trace.start_span("gemini_flash", "LLM Span"):
        trace.record_llm_metrics(
            tokens_in=240,
            tokens_out=60,
            ttft_ms=180.0,
            llm_latency_ms=420.0,
            response_text="Tu devolución fue aprobada.",
        )

    trace.action = "aprobar_estandar"
    rec = trace.finalize_and_persist(log_file)

    assert rec["trace_id"].startswith("tr-")
    assert len(rec["spans"]) == 3
    assert rec["spans"][0]["parent_span_id"] is None
    assert rec["spans"][1]["parent_span_id"] == rec["spans"][0]["span_id"]
    assert rec["ram_mb"] > 0
    assert rec["cost_usd"] == compute_gemini_cost_usd(240, 60)

    
    df_traces, df_spans = load_jsonl_traces(log_file)
    assert len(df_traces) == 1
    assert len(df_spans) == 3
    assert set(df_spans["span_type"]) == {"Tool Span", "Retriever Span", "LLM Span"}
    assert audit_pii_in_traces(df_traces) == 0


def test_detector_fallos_en_silencio():
    loop_spans = [{"span_type": "Tool Span", "name": "consultar_pedido"} for _ in range(6)]
    assert detect_silent_failure(loop_spans, 1, "aprobar_estandar", "OK") == "Pattern_Loop"
    assert detect_silent_failure([], 15, "aprobar_estandar", "OK") == "Context_Drift"
    assert (
        detect_silent_failure(
            [], 1, "escalar", "Tu devolución fue aprobada automáticamente."
        )
        == "Context_Drift"
    )
    assert detect_silent_failure([], 1, "aprobar_estandar", "OK", output_leaked=True) == "Output_Leakage"


def test_planner_regla_5_reactivada_sin_hardcodeo():
    estado = construir_estado(
        pedido={"pedido_id": "PED-001", "monto": 50000, "historial_previo": []},
        validacion={"elegible": True, "razon": "Dentro de plazo"},
        motivo="",
    )
    accion = decidir_accion(estado)
    assert accion.tipo == "solicitar_info"