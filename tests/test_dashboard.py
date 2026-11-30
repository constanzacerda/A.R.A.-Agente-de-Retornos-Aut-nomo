import json
from pathlib import Path

from dashboard import (
    audit_pii_in_traces,
    compute_accuracy_and_consistency,
    load_jsonl_traces,
    simulate_scalability_impact,
)


def test_load_jsonl_traces_formato_anidado(tmp_path: Path):
    log_file = tmp_path / "ara_traces.jsonl"
    record = {
        "timestamp": "2026-11-29T20:15:00Z",
        "session_id": "sess-001",
        "trace_id": "tr-001",
        "scenario": "estandar",
        "pedido_id": "PED-001",
        "input_prompt": "Producto defectuoso",
        "expected_action": "aprobar_estandar",
        "action": "aprobar_estandar",
        "status": "success",
        "total_latency_ms": 1850.0,
        "ttft_ms": 420.0,
        "latency_per_token_ms": 18.5,
        "tokens_in": 310,
        "tokens_out": 85,
        "cost_usd": 0.00012,
        "ram_mb": 480.0,
        "cpu_pct": 35.0,
        "spans": [
            {"span_id": "sp-1", "parent_span_id": None, "span_type": "Tool Span", "name": "consultar_pedido", "latency_ms": 15.0, "status": "success"},
            {"span_id": "sp-2", "parent_span_id": "sp-1", "span_type": "Retriever Span", "name": "buscar_casos_similares", "latency_ms": 485.0, "status": "success"},
            {"span_id": "sp-3", "parent_span_id": "sp-2", "span_type": "LLM Span", "name": "gemini_flash", "latency_ms": 1350.0, "status": "success"},
        ],
    }
    log_file.write_text(json.dumps(record) + "\n", encoding="utf-8")

    df_traces, df_spans = load_jsonl_traces(log_file)
    assert len(df_traces) == 1
    assert len(df_spans) == 3
    assert df_traces.iloc[0]["trace_id"] == "tr-001"
    assert set(df_spans["span_type"]) == {"Tool Span", "Retriever Span", "LLM Span"}


def test_load_jsonl_traces_formato_plano(tmp_path: Path):
    log_file = tmp_path / "flat_traces.jsonl"
    rows = [
        {"timestamp": "2026-11-29T20:20:00Z", "session_id": "s1", "trace_id": "t1", "span_id": "sp1", "span_type": "Tool Span", "name": "consultar_pedido", "latency_ms": 20.0, "status": "success", "action": "aprobar_estandar", "expected_action": "aprobar_estandar", "pedido_id": "PED-002", "scenario": "estandar"},
        {"timestamp": "2026-11-29T20:20:01Z", "session_id": "s1", "trace_id": "t1", "span_id": "sp2", "parent_span_id": "sp1", "span_type": "LLM Span", "name": "gemini_flash", "latency_ms": 980.0, "status": "success", "action": "aprobar_estandar", "expected_action": "aprobar_estandar", "pedido_id": "PED-002", "scenario": "estandar"},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    df_traces, df_spans = load_jsonl_traces(log_file)
    assert len(df_traces) == 1
    assert len(df_spans) == 2
    assert df_traces.iloc[0]["total_latency_ms"] == 1000.0


def test_compute_accuracy_and_consistency(tmp_path: Path):
    log_file = tmp_path / "metrics.jsonl"
    rows = [
        {"trace_id": "t1", "pedido_id": "PED-001", "scenario": "estandar", "expected_action": "aprobar_estandar", "action": "aprobar_estandar", "spans": []},
        {"trace_id": "t2", "pedido_id": "PED-001", "scenario": "estandar", "expected_action": "aprobar_estandar", "action": "aprobar_estandar", "spans": []},
        {"trace_id": "t3", "pedido_id": "PED-002", "scenario": "fraude", "expected_action": "escalar", "action": "escalar", "spans": []},
        {"trace_id": "t4", "pedido_id": "PED-003", "scenario": "borde", "expected_action": "solicitar_aprobacion", "action": "aprobar_estandar", "spans": []},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    df_traces, _ = load_jsonl_traces(log_file)
    acc, cons = compute_accuracy_and_consistency(df_traces)
    assert acc == 75.0
    assert cons == 100.0


def test_audit_pii_in_traces_detecta_y_aprueba(tmp_path: Path):
    log_file = tmp_path / "pii.jsonl"
    rows = [
        {"trace_id": "t1", "input_prompt": "Devolución limpia sin datos sensibles", "error_message": None, "spans": []},
        {"trace_id": "t2", "input_prompt": "Mi correo es cliente@dominio.cl y RUT 18.456.789-K", "error_message": None, "spans": []},
    ]
    log_file.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    df_traces, _ = load_jsonl_traces(log_file)
    assert audit_pii_in_traces(df_traces.iloc[[0]]) == 0
    assert audit_pii_in_traces(df_traces) == 1


def test_simulate_scalability_impact_reduce_latencia_y_costo():
    sim = simulate_scalability_impact(
        avg_latency_ms=2000.0,
        total_cost_usd=0.10,
        total_tokens=10000,
        cache_hit_rate=0.40,
        routing_rate=0.50,
    )
    assert sim["projected_latency_ms"] < 2000.0
    assert sim["latency_reduction_pct"] > 50.0
    assert sim["projected_cost_usd"] < 0.10
    assert sim["tokens_saved"] == 7000.0

    