# Arquitectura Actualizada de A.R.A. (Observabilidad OpenInference + Capa de Seguridad)

```mermaid
flowchart TB
    U[Usuario / Operario<br/>Streamlit UI] -->|pedido_id + motivo| SEC

    subgraph SEC[Capa de Seguridad y Privacidad - agent/security.py]
        direction LR
        S1[Rate Limiter DoS<br/>req/min + tokens/min] --> S2[Filtro Prompt Injection<br/>+ Separación Untrusted Data]
        S2 --> S3[Enmascaramiento PII<br/>Ley 19.628 / 21.719]
    end

    SEC -->|Entrada sanitizada| CORE

    subgraph CORE[Núcleo A.R.A. - agent/core.py + max_iterations=5]
        P[Planner Determinístico<br/>6 Reglas de Negocio<br/>Human-in-the-Loop R2/R3]
        T[Tool Span<br/>SQLite CRM + 6 Tools]
        R[Retriever Span<br/>ChromaDB + all-MiniLM-L6-v2]
        L[LLM Span<br/>Gemini Flash + XAI]
        P --> T
        P --> R
        P --> L
    end

    POL[(data/politicas.md)] -->|Validación Hash SHA-256<br/>Anti Data Poisoning| R
    L -->|Filtro Anti Model Extraction<br/>+ Explicación XAI| U

    subgraph OBS[Observabilidad 3 Pilares - OpenInference]
        O1[Trazas Distribuidas<br/>session_id / trace_id / span_id / parent_span_id]
        O2[Métricas psutil + LLM<br/>Latencia, TTFT, RAM, CPU, Tokens, Costo]
        O3[(Logs Estructurados<br/>logs/ara_traces.jsonl - Sin PII)]
        O1 --> O3
        O2 --> O3
    end

    T & R & L -.->|Emite Spans| O1
    CORE -.->|Captura recursos| O2
    O3 --> DASH[Dashboard Interactivo<br/>dashboard.py - Streamlit + Plotly]

    style SEC fill:#3b1d5e,color:#fff,stroke:#e8b74d
    style OBS fill:#1f2937,color:#fff,stroke:#60a5fa
    style DASH fill:#111827,color:#e8b74d,stroke:#e8b74d
```
