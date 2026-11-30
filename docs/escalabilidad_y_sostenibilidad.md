# Estrategia de Escalabilidad, Optimización y Sostenibilidad — A.R.A. (IE7)

**Componente analítico:** `dashboard.py` (`simulate_scalability_impact()`)  
**Suite de verificación:** `tests/test_dashboard.py` (5 pruebas automatizadas — 100% `PASSED`)  
**Cobertura:** Los 4 pilares arquitectónicos de producción (PPT 3.3.1): Escalado Horizontal, Escalado Vertical/Microservicios, Optimización de LLM/Caching Semántico y Sostenibilidad (*Green AI*).

---

## 1. Arquitectura Objetivo en Producción (Rediseño Propuesto)

Para superar las limitaciones del prototipo local (estado acoplado en Streamlit, carga de embeddings en memoria del mismo proceso e inferencia redundante en Gemini), se propone desacoplar A.R.A. en microservicios *stateless* orquestados en **Docker + Kubernetes**:

```mermaid
flowchart TB
    USR[Clientes / Operarios Concurrentes] --> LB[Balanceador de Carga<br/>NGINX / ALB + WAF]

    subgraph K8S[Clúster Kubernetes — Autoescalado HPA]
        direction TB
        LB --> W1[Pod Streamlit / API #1<br/>Stateless]
        LB --> W2[Pod Streamlit / API #2<br/>Stateless]

        W1 & W2 <--> REDIS[(Redis Cluster<br/>1. session_buffer TTL 30m<br/>2. Rate Limiter distribuido<br/>3. Caché Semántico ≥96%)]

        W1 & W2 --> ROUTER{Model Router +<br/>Planner Determinístico}

        ROUTER -->|Casos estándar / Reglas claras| FAST[Respuesta Directa +<br/>Plantilla XAI<br/>Latencia &lt; 50 ms · 0 tokens LLM]
        ROUTER -->|Casos ambiguos / Excepciones| LLM[LLM Span: Gemini Flash<br/>Prompt Compacto]

        W1 & W2 --> EMB[Microservicio Embeddings<br/>all-MiniLM-L6-v2 dedicado<br/>RAM aislada sin cold-start]
        EMB <--> CHROMA[(ChromaDB Persistente<br/>Validado SHA-256)]
        W1 & W2 <--> DB[(Base de Datos Transaccional<br/>PostgreSQL / SQLite CRM)]
    end

    style K8S fill:#111827,color:#fff,stroke:#8b5cf6
    style REDIS fill:#3b1d5e,color:#e8b74d,stroke:#e8b74d
    style ROUTER fill:#1f2937,color:#38bdf8,stroke:#38bdf8
```

---

## 2. Fundamento Técnico de los 4 Pilares de Producción

### Pilar 1: Escalado Horizontal (*Scale Out*) y Solución a la "Paradoja del Estado"
* **Diagnóstico:** A.R.A. es actualmente *stateful* porque mantiene el `session_buffer` y los contadores de `SessionRateLimiter` en la memoria RAM local del proceso de Streamlit. Si se agregan réplicas detrás de un balanceador de carga, un cliente que rebote entre instancias pierde su historial conversacional y evade los límites por minuto.
* **Rediseño con Redis:** Extraer el estado de sesión hacia una caché centralizada en **Redis** usando un esquema determinístico de claves:
  * `ara:session:{session_id}:history` (lista JSON con `TTL = 1800s` / 30 min).
  * `ara:ratelimit:{session_id}:req` y `ara:ratelimit:{session_id}:tok` (contadores atómicos con `EXPIRE 60s`).
* **Resultado:** Los contenedores web pasan a ser **100% *stateless***, permitiendo escalar horizontalmente de 1 a $N$ réplicas sin pérdida de contexto ni caída de servicio ante reinicios de pods.

### Pilar 2: Escalado Vertical (*Scale Up*) y Desacoplamiento en Microservicios
* **Diagnóstico:** En el monolito actual, el modelo de embeddings `Sentence-Transformers` (`all-MiniLM-L6-v2`) comparte proceso con la interfaz web, generando picos de consumo de RAM y penalización de latencia en frío (*cold start*) durante el `Retriever Span`.
* **Rediseño con Docker + Kubernetes:**
  * **Servicio A (`ara-web-orchestrator`):** Liviano en memoria (512 MB RAM / 0.5 vCPU), escala horizontalmente por concurrencia HTTP (HPA).
  * **Servicio B (`ara-embedding-service`):** Contenedor dedicado con el modelo pre-cargado al inicio (1–2 GB RAM fija, *readiness probe*), compartiendo inferencia vectorial entre todas las réplicas del orquestador sin duplicar el modelo en memoria.
* **Resultado:** Elimina las recargas en frío de `Retriever Span` y acota la huella de RAM por contenedor.

### Pilar 3: Optimización de LLM, *Model Routing* y *Caching Semántico*
* **Compactación de *System Prompt*:** Eliminar instrucciones redundantes y delegar las reglas fijas al Planner determinístico reduce los tokens de entrada (`tokens_in`) en cada invocación.
* ***Model Routing* Inteligente:** Los escenarios estándar elegibles (que cumplen las 6 reglas sin ambigüedad) se resuelven directamente con el Planner determinístico y `build_xai_explanation()` (0 llamadas a Gemini), reservando `Gemini Flash` únicamente para reclamos con texto ambiguo, excepciones o justificaciones complejas.
* ***Caching Semántico* (umbral similitud coseno $\ge 96\%$):** Antes de invocar al LLM, se compara el embedding de la consulta normalizada contra respuestas recientes validadas en Redis/ChromaDB. Las consultas equivalentes se sirven en **< 50 ms** sin costo de API.
* **Modelo matemático integrado en `dashboard.py` (`simulate_scalability_impact`):**
  Dado un porcentaje de aciertos de caché $c$ y un porcentaje de enrutamiento determinístico $r$, la fracción que efectivamente llega al LLM se reduce a $f_{\text{LLM}} = (1 - c)(1 - r)$:
  $$\text{Latencia}_{\text{proy}} = c \cdot 45\text{ ms} + (1 - c)\,r \cdot (0.25 \cdot L_{\text{actual}}) + f_{\text{LLM}} \cdot L_{\text{actual}}$$
  $$\text{Costo}_{\text{proy}} = \text{Costo}_{\text{actual}} \cdot f_{\text{LLM}}, \qquad \text{Tokens}_{\text{ahorrados}} = \text{Tokens}_{\text{actual}} \cdot (1 - f_{\text{LLM}})$$
  *Ejemplo ilustrativo (escenario por defecto del dashboard: $c = 35\%$, $r = 40\%$):* $f_{\text{LLM}} = 0.65 \times 0.60 = 39\%$, logrando una reducción estimada de **~61% en tokens/costo API** y más de **50% en latencia promedio**.

### Pilar 4: Sostenibilidad (*Green AI*) y Mantenibilidad a Largo Plazo
* **IA Verde (*Green AI*):** Mantener `all-MiniLM-L6-v2` (~22M de parámetros, ejecución eficiente en CPU local) evita llamadas remotas por cada vectorización y minimiza la huella energética por solicitud frente a modelos gigantes de embeddings en la nube. Sumado al *Model Routing* y *Caching Semántico*, se evita cómputo redundante en GPU/TPU externas.
* **Mantenibilidad e Ingeniería de Software:** Arquitectura modular separada por responsabilidades (`core.py`, `planner.py`, `security.py`, `dashboard.py`), cobertura automatizada con `pytest` (seguridad + dashboard + integración) lista para ejecutarse en pipelines CI/CD, y dependencias declaradas explícitamente en `requirements.txt`.

---

## 3. Línea Base Medida vs. Impacto Proyectado (Enlace con Datos Reales de EP3)

> *Nota operativa: completar las celdas `[DATO_JC]` con los valores definitivos de `logs/ara_traces.jsonl` al cerrar el Hito 3 para asegurar coherencia exacta con la Página 4 del informe.*

| Métrica Observada (IE1 / IE2) | Línea Base Medida (EP3) | Meta en Producción (Rediseño IE7) | Palanca Principal |
| :--- | :---: | :---: | :--- |
| Latencia promedio total | `[DATO_JC: X ms]` | Reducción de 45%–65% | Caching Semántico + Model Routing |
| Latencia en consultas repetitivas | `[DATO_JC: Y ms]` | `< 50 ms` | Caching Semántico ($\ge 96\%$) |
| Latencia *cold start* `Retriever Span` | `[DATO_JC: Z ms]` | `< 40 ms` sostenido | Microservicio Embeddings dedicado |
| Consumo de RAM pico por instancia web | `[DATO_JC: W MB]` | `< 512 MB` por pod web | Desacoplamiento Docker/K8s |
| Consumo de tokens y costo API Gemini | `[DATO_JC: $C USD]` | Reducción de 40%–65% | Prompt compacto + Model Routing + Caché |
| Concurrencia multi-réplica sin pérdida de contexto | 1 instancia (*stateful*) | $N$ réplicas HPA (*stateless*) | Redis centralizado (`session_buffer`) |

---

## 4. Hoja de Ruta de Implementación Priorizada

| Fase | Horizonte | Acciones Concretas | Esfuerzo | Impacto |
| :---: | :--- | :--- | :---: | :---: |
| **Fase 1 (Quick Wins)** | Corto plazo (1–2 semanas) | Compactar *system prompt*, activar *Model Routing* hacia el Planner determinístico en casos estándar y habilitar *Caching Semántico* local en ChromaDB. | Bajo | **Muy Alto** (latencia y costo) |
| **Fase 2 (Desacoplamiento)** | Mediano plazo (3–4 semanas) | Migrar `session_buffer` y `SessionRateLimiter` a **Redis** y contenedorizar con `Dockerfile` + `docker-compose`. | Medio | **Alto** (concurrencia y resiliencia) |
| **Fase 3 (Producción Cloud)** | Largo plazo (1–2 meses) | Separar microservicio de embeddings, desplegar en **Kubernetes** con HPA, CI/CD con `pytest` obligatorio y alertas automatizadas sobre OpenTelemetry. | Alto | **Alto** (escalabilidad y *Green AI*) |