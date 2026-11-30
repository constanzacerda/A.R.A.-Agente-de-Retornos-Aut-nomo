"""
Dashboard Interactivo de Observabilidad y Seguridad — Proyecto A.R.A. (TechStore)
Indicadores IE4 + IE7 + IE8: KPIs completos (calidad, latencia p50/p95, TTFT, ms/token, RAM, CPU, costo),
cuello de botella por span OpenInference, auditoría de seguridad en vivo (SHA-256 + PII),
explorador jerárquico de trazas y simulador interactivo de escalabilidad/ahorro.
Ejecución: streamlit run dashboard.py
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from agent.security import PII_PATTERNS, verify_policies_integrity

PALETTE = {
    "bg": "#0f1117",
    "card": "#181b24",
    "gold": "#e8b74d",
    "purple": "#8b5cf6",
    "cyan": "#38bdf8",
    "green": "#22c55e",
    "red": "#ef4444",
    "orange": "#f97316",
}

DEFAULT_LOG_PATH = Path("logs/ara_traces.jsonl")


def load_jsonl_traces(path: Path) -> Tuple[pd.DataFrame, pd.DataFrame]:
    """
    Carga logs/ara_traces.jsonl soportando:
    - Formato A: 1 línea por trace_id con lista anidada 'spans'.
    - Formato B: 1 línea por span_id (agrupado por trace_id).
    """
    raw_records: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw_records.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    if not raw_records:
        return pd.DataFrame(), pd.DataFrame()

    traces_rows: List[Dict[str, Any]] = []
    spans_rows: List[Dict[str, Any]] = []

    has_nested_spans = any(isinstance(r.get("spans"), list) for r in raw_records)

    if has_nested_spans:
        for rec in raw_records:
            trace_id = rec.get("trace_id", "unknown")
            session_id = rec.get("session_id", "unknown")
            traces_rows.append(
                {
                    "timestamp": rec.get("timestamp"),
                    "session_id": session_id,
                    "trace_id": trace_id,
                    "scenario": rec.get("scenario", "general"),
                    "pedido_id": rec.get("pedido_id", "-"),
                    "input_prompt": rec.get("input_prompt", ""),
                    "expected_action": rec.get("expected_action"),
                    "action": rec.get("action", "desconocida"),
                    "status": rec.get("status", "success"),
                    "error_type": rec.get("error_type"),
                    "error_message": rec.get("error_message"),
                    "total_latency_ms": float(rec.get("total_latency_ms", 0.0) or 0.0),
                    "ttft_ms": float(rec.get("ttft_ms", 0.0) or 0.0),
                    "latency_per_token_ms": float(rec.get("latency_per_token_ms", 0.0) or 0.0),
                    "tokens_in": int(rec.get("tokens_in", 0) or 0),
                    "tokens_out": int(rec.get("tokens_out", 0) or 0),
                    "cost_usd": float(rec.get("cost_usd", 0.0) or 0.0),
                    "ram_mb": float(rec.get("ram_mb", 0.0) or 0.0),
                    "cpu_pct": float(rec.get("cpu_pct", 0.0) or 0.0),
                    "silent_failure": rec.get("silent_failure"),
                    "security_flag": rec.get("security_flag"),
                }
            )
            for sp in rec.get("spans", []):
                spans_rows.append(
                    {
                        "session_id": session_id,
                        "trace_id": trace_id,
                        "span_id": sp.get("span_id", "sp-?"),
                        "parent_span_id": sp.get("parent_span_id") or "ROOT",
                        "span_type": sp.get("span_type", "Tool Span"),
                        "name": sp.get("name", "operacion"),
                        "latency_ms": float(sp.get("latency_ms", 0.0) or 0.0),
                        "status": sp.get("status", "success"),
                        "scenario": rec.get("scenario", "general"),
                    }
                )
    else:
        df_flat = pd.DataFrame(raw_records)
        for col, default in [
            ("session_id", "unknown"),
            ("trace_id", "unknown"),
            ("span_id", "sp-?"),
            ("parent_span_id", "ROOT"),
            ("span_type", "Tool Span"),
            ("name", "operacion"),
            ("latency_ms", 0.0),
            ("status", "success"),
            ("scenario", "general"),
        ]:
            if col not in df_flat.columns:
                df_flat[col] = default
        spans_rows = df_flat[
            ["session_id", "trace_id", "span_id", "parent_span_id", "span_type", "name", "latency_ms", "status", "scenario"]
        ].to_dict("records")

        for tid, grp in df_flat.groupby("trace_id"):
            first = grp.iloc[0]
            traces_rows.append(
                {
                    "timestamp": first.get("timestamp"),
                    "session_id": first.get("session_id", "unknown"),
                    "trace_id": tid,
                    "scenario": first.get("scenario", "general"),
                    "pedido_id": first.get("pedido_id", "-"),
                    "input_prompt": first.get("input_prompt", ""),
                    "expected_action": first.get("expected_action"),
                    "action": first.get("action", "desconocida"),
                    "status": "error" if (grp["status"] == "error").any() else "success",
                    "error_type": first.get("error_type"),
                    "error_message": first.get("error_message"),
                    "total_latency_ms": float(grp["latency_ms"].sum()),
                    "ttft_ms": float(first.get("ttft_ms", 0.0) or 0.0),
                    "latency_per_token_ms": float(first.get("latency_per_token_ms", 0.0) or 0.0),
                    "tokens_in": int(grp.get("tokens_in", pd.Series([0])).sum()),
                    "tokens_out": int(grp.get("tokens_out", pd.Series([0])).sum()),
                    "cost_usd": float(grp.get("cost_usd", pd.Series([0.0])).sum()),
                    "ram_mb": float(grp.get("ram_mb", pd.Series([0.0])).max()),
                    "cpu_pct": float(grp.get("cpu_pct", pd.Series([0.0])).mean()),
                    "silent_failure": first.get("silent_failure"),
                    "security_flag": first.get("security_flag"),
                }
            )

    return pd.DataFrame(traces_rows), pd.DataFrame(spans_rows)


def compute_accuracy_and_consistency(df: pd.DataFrame) -> Tuple[float, float]:
    """Calcula Precisión (%) contra expected_action y Consistencia (%) entre repeticiones."""
    valid_acc = df.dropna(subset=["expected_action"])
    accuracy = (
        float((valid_acc["action"] == valid_acc["expected_action"]).mean() * 100.0)
        if not valid_acc.empty
        else 0.0
    )

    repeated_scores: List[float] = []
    for _, grp in df.groupby(["pedido_id", "scenario"]):
        if len(grp) >= 2:
            mode_freq = grp["action"].value_counts().iloc[0]
            repeated_scores.append(float((mode_freq / len(grp)) * 100.0))
    consistency = sum(repeated_scores) / len(repeated_scores) if repeated_scores else 100.0
    return accuracy, consistency


def audit_pii_in_traces(df: pd.DataFrame) -> int:
    """Audita en vivo si existen datos sensibles (PII) sin anonimizar en los logs JSONL."""
    leaks = 0
    for col in ("input_prompt", "error_message"):
        if col not in df.columns:
            continue
        for val in df[col].dropna().astype(str):
            if any(pat.search(val) for pat, _ in PII_PATTERNS):
                leaks += 1
    return leaks


def simulate_scalability_impact(
    avg_latency_ms: float,
    total_cost_usd: float,
    total_tokens: int,
    cache_hit_rate: float,
    routing_rate: float,
    cache_latency_ms: float = 45.0,
    routing_latency_factor: float = 0.25,
) -> Dict[str, float]:
    """
    Simulador IE7 basado en métricas observadas:
    Estima la reducción de latencia, tokens y costo al aplicar Caching Semántico (>=96%)
    y Model Routing (casos estándar en Planner determinístico / modelo compacto).
    """
    cache_rate = max(0.0, min(0.95, cache_hit_rate))
    route_rate = max(0.0, min(0.95, routing_rate))

    non_cached = 1.0 - cache_rate
    llm_ratio = non_cached * (1.0 - route_rate)
    routed_ratio = non_cached * route_rate

    projected_latency_ms = (
        cache_rate * min(cache_latency_ms, avg_latency_ms)
        + routed_ratio * (avg_latency_ms * routing_latency_factor)
        + llm_ratio * avg_latency_ms
    )
    projected_cost_usd = total_cost_usd * llm_ratio
    projected_tokens = total_tokens * llm_ratio

    latency_reduction_pct = (
        ((avg_latency_ms - projected_latency_ms) / avg_latency_ms) * 100.0
        if avg_latency_ms > 0
        else 0.0
    )
    cost_reduction_pct = (1.0 - llm_ratio) * 100.0

    return {
        "projected_latency_ms": projected_latency_ms,
        "latency_reduction_pct": latency_reduction_pct,
        "projected_cost_usd": projected_cost_usd,
        "cost_reduction_pct": cost_reduction_pct,
        "projected_tokens": projected_tokens,
        "tokens_saved": total_tokens - projected_tokens,
    }


def main() -> None:
    st.set_page_config(
        page_title="A.R.A. Observability & Security Dashboard",
        page_icon="📊",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.markdown(
        f"""
        <style>
        .stApp {{ background-color: {PALETTE['bg']}; color: #f3f4f6; }}
        div[data-testid="stMetric"] {{
            background-color: {PALETTE['card']};
            border: 1px solid #2d3242;
            border-left: 4px solid {PALETTE['gold']};
            padding: 12px 16px;
            border-radius: 8px;
        }}
        div[data-testid="stMetricValue"] {{ color: {PALETTE['gold']}; font-size: 1.45rem; }}
        </style>
        """,
        unsafe_allow_html=True,
    )

    # --- SIDEBAR ---
    st.sidebar.title("🛡️ A.R.A. Observabilidad")
    st.sidebar.caption("TechStore Returns — Evaluación Parcial N°3")

    log_path_input = st.sidebar.text_input("Ruta archivo JSONL", value=str(DEFAULT_LOG_PATH))
    log_path = Path(log_path_input)

    rag_ok, rag_msg = verify_policies_integrity()
    if rag_ok:
        st.sidebar.success(f"🔒 RAG Íntegro (SHA-256)\n\n{rag_msg}")
    else:
        st.sidebar.error(f"🚨 Alerta Data Poisoning\n\n{rag_msg}")

    if not log_path.exists():
        st.warning(
            f"No se encontró `{log_path}`. Ejecuta primero el benchmark de variabilidad de Juan Carlos "
            "(`python tests/benchmark_variabilidad.py`) para generar trazas reales."
        )
        st.stop()

    df_traces, df_spans = load_jsonl_traces(log_path)
    if df_traces.empty:
        st.error("El archivo JSONL está vacío o no contiene registros válidos.")
        st.stop()

    # Filtros interactivos obligatorios (IE4)
    st.sidebar.subheader("Filtros Interactivos")
    scenarios = sorted(df_traces["scenario"].dropna().unique().tolist())
    sel_scenarios = st.sidebar.multiselect("Tipo de escenario", scenarios, default=scenarios)

    actions = sorted(df_traces["action"].dropna().unique().tolist())
    sel_actions = st.sidebar.multiselect("Acción decidida", actions, default=actions)

    statuses = sorted(df_traces["status"].dropna().unique().tolist())
    sel_statuses = st.sidebar.multiselect("Estado (éxito/error)", statuses, default=statuses)

    sessions = ["Todas"] + sorted(df_traces["session_id"].dropna().unique().tolist())
    sel_session = st.sidebar.selectbox("Session ID", sessions)

    min_lat = float(df_traces["total_latency_ms"].min())
    max_lat = float(df_traces["total_latency_ms"].max())
    if min_lat < max_lat:
        lat_range = st.sidebar.slider("Rango de latencia total (ms)", min_lat, max_lat, (min_lat, max_lat))
    else:
        lat_range = (min_lat, max_lat)

    mask = (
        df_traces["scenario"].isin(sel_scenarios)
        & df_traces["action"].isin(sel_actions)
        & df_traces["status"].isin(sel_statuses)
        & df_traces["total_latency_ms"].between(lat_range[0], lat_range[1])
    )
    if sel_session != "Todas":
        mask &= df_traces["session_id"] == sel_session

    f_traces = df_traces[mask].copy()
    f_spans = df_spans[df_spans["trace_id"].isin(f_traces["trace_id"])].copy()

    # --- ENCABEZADO ---
    st.title("📊 Dashboard de Observabilidad y Seguridad — Agente A.R.A.")
    st.caption(
        f"Registros analizados: **{len(f_traces)}** trazas | **{len(f_spans)}** spans OpenInference | "
        f"Fuente: `{log_path}`"
    )

    if f_traces.empty:
        st.info("No hay trazas que coincidan con los filtros seleccionados.")
        st.stop()

    # --- BARRA DE SEGURIDAD Y GOBERNANZA EN VIVO (IE8) ---
    pii_leaks = audit_pii_in_traces(f_traces)
    sec_blocks = int(f_traces["security_flag"].notna().sum())
    silent_fails = int(f_traces["silent_failure"].notna().sum())

    s1, s2, s3, s4 = st.columns(4)
    s1.metric("Integridad RAG (SHA-256)", "VERIFICADA" if rag_ok else "ALTERADA")
    s2.metric("Auditoría PII Logs (Ley 21.719)", f"{pii_leaks} fugas")
    s3.metric("Ataques Bloqueados (PI / DoS)", f"{sec_blocks}")
    s4.metric("Fallos en Silencio (Loops/Drift)", f"{silent_fails}")

    # --- PANEL 1: TARJETAS KPI PRINCIPALES (IE1 + IE2) ---
    accuracy_pct, consistency_pct = compute_accuracy_and_consistency(f_traces)
    error_rate_pct = float((f_traces["status"] != "success").mean() * 100.0)
    lat_avg = float(f_traces["total_latency_ms"].mean())
    lat_p50 = float(f_traces["total_latency_ms"].quantile(0.50))
    lat_p95 = float(f_traces["total_latency_ms"].quantile(0.95))
    ttft_avg = float(f_traces["ttft_ms"].mean())
    lat_per_tok = float(f_traces["latency_per_token_ms"].mean())
    ram_peak = float(f_traces["ram_mb"].max())
    cpu_avg = float(f_traces["cpu_pct"].mean())
    total_cost = float(f_traces["cost_usd"].sum())
    total_tokens = int(f_traces["tokens_in"].sum() + f_traces["tokens_out"].sum())

    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Precisión (Accuracy)", f"{accuracy_pct:.1f}%")
    k2.metric("Consistencia", f"{consistency_pct:.1f}%")
    k3.metric("Tasa de Error", f"{error_rate_pct:.1f}%")
    k4.metric("Latencia Prom (p50 / p95)", f"{lat_avg:.0f} ms", f"p50: {lat_p50:.0f} | p95: {lat_p95:.0f} ms", delta_color="off")

    k5, k6, k7, k8 = st.columns(4)
    k5.metric("TTFT Promedio", f"{ttft_avg:.0f} ms")
    k6.metric("Latencia por Token", f"{lat_per_tok:.2f} ms/tok")
    k7.metric("RAM Pico / CPU Prom", f"{ram_peak:.1f} MB", f"CPU: {cpu_avg:.1f}%", delta_color="off")
    k8.metric("Costo Acumulado API", f"${total_cost:.5f} USD")

    st.divider()

    # --- PANEL 2: LATENCIA POR TIPO DE SPAN (CUELLO DE BOTELLA) + USO DE HERRAMIENTAS ---
    col_left, col_right = st.columns(2)

    with col_left:
        st.subheader("⏱️ Latencia Desglosada por Tipo de Span (Cuello de Botella)")
        if not f_spans.empty:
            span_summary = (
                f_spans.groupby("span_type")["latency_ms"]
                .agg(Promedio="mean", p50="median", p95=lambda s: s.quantile(0.95), Total="sum")
                .reset_index()
            )
            total_span_ms = span_summary["Total"].sum()
            if total_span_ms > 0:
                top_span = span_summary.sort_values("Total", ascending=False).iloc[0]
                top_pct = (top_span["Total"] / total_span_ms) * 100.0
                st.info(
                    f"🎯 **Cuello de botella principal:** `{top_span['span_type']}` concentra el "
                    f"**{top_pct:.1f}%** de la latencia acumulada (promedio: {top_span['Promedio']:.1f} ms, p95: {top_span['p95']:.1f} ms)."
                )

            fig_span = px.bar(
                span_summary.melt(id_vars="span_type", value_vars=["Promedio", "p50", "p95"], var_name="Métrica", value_name="ms"),
                x="span_type",
                y="ms",
                color="Métrica",
                barmode="group",
                color_discrete_map={"Promedio": PALETTE["purple"], "p50": PALETTE["cyan"], "p95": PALETTE["gold"]},
                template="plotly_dark",
                labels={"span_type": "Tipo de Span (OpenInference)", "ms": "Latencia (ms)"},
            )
            fig_span.update_layout(plot_bgcolor=PALETTE["card"], paper_bgcolor=PALETTE["bg"])
            st.plotly_chart(fig_span, use_container_width=True)
        else:
            st.info("Sin datos de spans en el subconjunto filtrado.")

    with col_right:
        st.subheader("🛠️ Distribución de Uso de Herramientas (Tool Usage)")
        tool_spans = f_spans[f_spans["span_type"].isin(["Tool Span", "Retriever Span"])]
        if not tool_spans.empty:
            tool_counts = tool_spans["name"].value_counts().reset_index()
            tool_counts.columns = ["Herramienta", "Invocaciones"]
            fig_tools = px.bar(
                tool_counts,
                x="Invocaciones",
                y="Herramienta",
                orientation="h",
                color="Invocaciones",
                color_continuous_scale=["#4c1d95", PALETTE["gold"]],
                template="plotly_dark",
            )
            fig_tools.update_layout(plot_bgcolor=PALETTE["card"], paper_bgcolor=PALETTE["bg"], showlegend=False)
            st.plotly_chart(fig_tools, use_container_width=True)
        else:
            st.info("No se registraron invocaciones de herramientas.")

    # --- PANEL 3: FRECUENCIA DE ERRORES POR ESCENARIO + CONSUMO DE TOKENS ---
    col_err, col_tok = st.columns(2)

    with col_err:
        st.subheader("🚨 Frecuencia de Errores por Escenario (Técnicos vs. Negocio)")
        err_df = f_traces[f_traces["status"] != "success"].copy()
        if not err_df.empty:
            err_df["error_type"] = err_df["error_type"].fillna("Sin clasificar")
            err_grp = err_df.groupby(["scenario", "error_type"]).size().reset_index(name="Conteo")
            fig_err = px.bar(
                err_grp,
                x="scenario",
                y="Conteo",
                color="error_type",
                barmode="stack",
                color_discrete_sequence=[PALETTE["red"], PALETTE["orange"], PALETTE["purple"]],
                template="plotly_dark",
                labels={"scenario": "Escenario", "error_type": "Clasificación de Error"},
            )
            fig_err.update_layout(plot_bgcolor=PALETTE["card"], paper_bgcolor=PALETTE["bg"])
            st.plotly_chart(fig_err, use_container_width=True)
        else:
            st.success("0 errores registrados en los escenarios filtrados.")

    with col_tok:
        st.subheader("⚡ Token Throughput Promedio por Escenario")
        tok_grp = (
            f_traces.groupby("scenario")[["tokens_in", "tokens_out"]]
            .mean()
            .reset_index()
            .melt(id_vars="scenario", var_name="Tipo", value_name="Tokens Promedio")
        )
        fig_tok = px.bar(
            tok_grp,
            x="scenario",
            y="Tokens Promedio",
            color="Tipo",
            barmode="group",
            color_discrete_map={"tokens_in": PALETTE["cyan"], "tokens_out": PALETTE["gold"]},
            template="plotly_dark",
        )
        fig_tok.update_layout(plot_bgcolor=PALETTE["card"], paper_bgcolor=PALETTE["bg"])
        st.plotly_chart(fig_tok, use_container_width=True)

    st.divider()

    # --- PANEL 4: EXPLORADOR DE TRAZAS, ANOMALÍAS Y SIMULADOR IE7 ---
    st.subheader("🔍 Explorador Interactivo de Trazas, Anomalías y Proyección de Escalabilidad")

    tab_trace, tab_anomalies, tab_sim = st.tabs(
        [
            "Árbol de Trazas en Cascada",
            "Tabla Filtrable de Anomalías y Seguridad",
            "🚀 Simulador de Escalabilidad y Ahorro (IE7)",
        ]
    )

    with tab_trace:
        selected_trace = st.selectbox("Selecciona un trace_id para inspeccionar su cascada:", f_traces["trace_id"].tolist())
        tr_row = f_traces[f_traces["trace_id"] == selected_trace].iloc[0]
        tr_spans = f_spans[f_spans["trace_id"] == selected_trace].copy()

        c1, c2, c3, c4 = st.columns(4)
        c1.write(f"**Session ID:** `{tr_row['session_id']}`")
        c2.write(f"**Escenario:** `{tr_row['scenario']}`")
        c3.write(f"**Acción:** `{tr_row['action']}` (Esperada: `{tr_row['expected_action']}`)")
        c4.write(f"**Estado:** `{tr_row['status']}`")

        if not tr_spans.empty:
            tr_spans["inicio_ms"] = tr_spans["latency_ms"].cumsum().shift(fill_value=0)
            fig_wf = go.Figure()
            color_map = {
                "Tool Span": PALETTE["cyan"],
                "Retriever Span": PALETTE["purple"],
                "LLM Span": PALETTE["gold"],
            }
            for _, sp in tr_spans.iterrows():
                fig_wf.add_trace(
                    go.Bar(
                        y=[f"{sp['span_id']} | {sp['name']}"],
                        x=[sp["latency_ms"]],
                        base=[sp["inicio_ms"]],
                        orientation="h",
                        name=sp["span_type"],
                        marker_color=color_map.get(sp["span_type"], PALETTE["green"]),
                        text=f"{sp['latency_ms']:.1f} ms ({sp['span_type']})",
                        textposition="auto",
                    )
                )
            fig_wf.update_layout(
                title=f"Latencia en Cascada — {selected_trace}",
                xaxis_title="Tiempo acumulado (ms)",
                barmode="overlay",
                template="plotly_dark",
                plot_bgcolor=PALETTE["card"],
                paper_bgcolor=PALETTE["bg"],
                showlegend=True,
            )
            st.plotly_chart(fig_wf, use_container_width=True)
            st.dataframe(
                tr_spans[["span_id", "parent_span_id", "span_type", "name", "latency_ms", "status"]],
                use_container_width=True,
                hide_index=True,
            )

    with tab_anomalies:
        anom_mask = (
            (f_traces["status"] != "success")
            | f_traces["silent_failure"].notna()
            | f_traces["security_flag"].notna()
            | (f_traces["total_latency_ms"] > lat_p95)
        )
        anomalies_df = f_traces[anom_mask][
            [
                "timestamp",
                "session_id",
                "trace_id",
                "scenario",
                "action",
                "expected_action",
                "status",
                "error_type",
                "silent_failure",
                "security_flag",
                "total_latency_ms",
            ]
        ]
        st.caption(
            f"Se detectaron **{len(anomalies_df)}** eventos anómalos (errores, latencia > p95, fallos en silencio "
            "como Pattern Loops/Context Drift o bloqueos de seguridad)."
        )
        st.dataframe(anomalies_df, use_container_width=True, hide_index=True)
        st.download_button(
            label="⬇️ Exportar tabla de anomalías (CSV)",
            data=anomalies_df.to_csv(index=False).encode("utf-8"),
            file_name="ara_anomalias_filtradas.csv",
            mime="text/csv",
        )

    with tab_sim:
        st.caption(
            "Proyección cuantitativa basada en las cifras reales de `logs/ara_traces.jsonl` aplicando "
            "**Caching Semántico (umbral ≥96%, <50 ms)** y **Model Routing** (IA Verde)."
        )
        sc1, sc2 = st.columns(2)
        cache_pct = sc1.slider("Consultas capturadas por Caching Semántico (%)", 0, 80, 35, step=5)
        route_pct = sc2.slider("Casos estándar resueltos vía Model Routing / Planner (%)", 0, 80, 40, step=5)

        sim = simulate_scalability_impact(
            avg_latency_ms=lat_avg,
            total_cost_usd=total_cost,
            total_tokens=total_tokens,
            cache_hit_rate=cache_pct / 100.0,
            routing_rate=route_pct / 100.0,
        )

        m1, m2, m3 = st.columns(3)
        m1.metric(
            "Latencia Promedio Proyectada",
            f"{sim['projected_latency_ms']:.0f} ms",
            f"-{sim['latency_reduction_pct']:.1f}% vs. actual",
        )
        m2.metric(
            "Costo API Proyectado",
            f"${sim['projected_cost_usd']:.5f} USD",
            f"-{sim['cost_reduction_pct']:.1f}% ahorro",
        )
        m3.metric(
            "Tokens Ahorrados (IA Verde)",
            f"{sim['tokens_saved']:,.0f} tokens",
            f"Consumo final: {sim['projected_tokens']:,.0f}",
            delta_color="off",
        )

        comp_df = pd.DataFrame(
            {
                "Escenario": ["Arquitectura Actual (Medida)", "Arquitectura Optimizada (IE7)"],
                "Latencia Promedio (ms)": [lat_avg, sim["projected_latency_ms"]],
            }
        )
        fig_sim = px.bar(
            comp_df,
            x="Escenario",
            y="Latencia Promedio (ms)",
            color="Escenario",
            color_discrete_sequence=[PALETTE["purple"], PALETTE["gold"]],
            template="plotly_dark",
            text_auto=".0f",
        )
        fig_sim.update_layout(plot_bgcolor=PALETTE["card"], paper_bgcolor=PALETTE["bg"], showlegend=False)
        st.plotly_chart(fig_sim, use_container_width=True)


if __name__ == "__main__":
    main()
    