# Boceto / Wireframe del Dashboard de Observabilidad A.R.A. (IE4)

```text
+---------------------------------------------------------------------------------------------------+
| [SIDEBAR: FILTROS INTERACTIVOS] |  A.R.A. — OBSERVABILITY & SECURITY COMMAND CENTER (TechStore)   |
|---------------------------------|-----------------------------------------------------------------|
| Fuente: logs/ara_traces.jsonl   | [KPI 1]        [KPI 2]        [KPI 3]        [KPI 4]            |
|                                 | Precisión (%)  Consistencia   Tasa Error (%) Latencia Prom/p95|
| [v] Escenario (multi-select)    | --------------------------------------------------------------- |
| [v] Acción decidida             | [KPI 5]        [KPI 6]        [KPI 7]        [KPI 8]            |
| [v] Estado (success / error)    | TTFT Prom (ms) RAM Pico (MB)  CPU Prom (%)   Costo Acum (USD)   |
| [===o===] Rango Latencia (ms)   |                                                                 |
| [v] Session ID                  | +-----------------------------+ +-----------------------------+ |
|                                 | | LATENCIA POR TIPO DE SPAN   | | USO DE HERRAMIENTAS         | |
| [ Alertas Activas ]             | | (Tool vs Retriever vs LLM)  | | (Tool Usage Distribution)   | |
| - Pattern Loops: N              | | [Barras Prom / p95 + Box]   | | [Barras Horizontales]       | |
| - Context Drift: N              | +-----------------------------+ +-----------------------------+ |
| - Prompt Injections: N          |                                                                 |
|                                 | +-----------------------------+ +-----------------------------+ |
|                                 | | ERRORES POR ESCENARIO       | | RECURSOS Y COSTO POR TRAZA  | |
|                                 | | (Técnicos vs Negocio)       | | (Tokens In/Out + RAM/CPU)   | |
|                                 | +-----------------------------+ +-----------------------------+ |
|                                 |                                                                 |
|                                 | +-------------------------------------------------------------+ |
|                                 | | EXPLORADOR DE TRAZAS (trace_id -> spans hijos en cascada)   | |
|                                 | | Selector trace_id | Waterfall de latencia | Tabla Anomalías | |
|                                 | +-------------------------------------------------------------+ |
+---------------------------------------------------------------------------------------------------+
```