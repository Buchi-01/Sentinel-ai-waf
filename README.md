# SentinelAI-WAF

An original, from-scratch **AI-powered Web Application Firewall** that
classifies HTTP requests using a trained gradient-boosted model instead of
relying solely on static rules — while still keeping a rule-based layer as
an interpretable safety net.

> This project (architecture, code, feature set, and synthetic dataset
> generator) was built from scratch as a learning/demonstration project. No
> code, structure, or data was copied from any existing WAF repository.

---

## 1. Why AI on top of rules?

Traditional WAFs (ModSecurity-style) rely on hand-written regex rules. They
are precise for known attack signatures but brittle against obfuscation and
novel payloads. SentinelAI-WAF instead:

1. Extracts **21 statistical/structural features** from every request.
2. Feeds them into a **LightGBM multiclass classifier** trained to
   recognise 8 traffic classes.
3. **Cross-checks** the AI verdict against a regex heuristic engine and a
   statistical anomaly detector.
4. Fuses all of it — plus IP reputation and request-rate behaviour — into a
   single **0–100 threat score**, instead of a binary allow/block.

---

## 2. Architecture

```
sentinel_ai_waf/
│
├── api/                  FastAPI app, WAF middleware, management routes
│     main.py
│     middleware.py
│     routes.py
│     schemas.py
│
├── ai_engine/             Feature extraction, model, training, inference
│     feature_builder.py
│     classifier.py
│     trainer.py
│     predictor.py
│     pipeline.py          <- orchestrates the full detection pipeline
│
├── detection/             Rule-based + statistical detection layers
│     heuristics.py
│     anomaly.py
│     payload_parser.py    (JSON / GraphQL / JWT inspection)
│
├── intelligence/          Scoring & threat intelligence
│     ip_reputation.py     (rate limiting, behaviour profiling, lists)
│     threat_scoring.py
│     attack_classifier.py
│
├── storage/                SQLite persistence + structured logging
│     database.py
│     logger.py
│
├── dashboard/
│     streamlit_app.py
│
├── datasets/                Synthetic dataset generator + docs
├── models/                   Trained artifacts (generated, gitignored)
├── configs/
│     settings.yaml
│     config_loader.py
├── tests/
└── README.md
```

### Detection pipeline

```mermaid
flowchart TD
    A[Incoming HTTP Request] --> B[Feature Extraction<br/>ai_engine/feature_builder.py]
    B --> C[AI Classification<br/>ai_engine/predictor.py]
    B --> D[Heuristic Verification<br/>detection/heuristics.py]
    B --> E[Anomaly Scoring<br/>detection/anomaly.py]
    F[Per-IP Behaviour / Rate<br/>intelligence/ip_reputation.py] --> G
    C --> G[Threat Score Fusion<br/>intelligence/threat_scoring.py]
    D --> G
    E --> G
    G --> H{Decision Engine}
    H -->|0-30| I[Allow]
    H -->|31-60| J[Log]
    H -->|61-80| K[CAPTCHA Challenge]
    H -->|81-100| L[Block]
    I --> M[(SQLite Logging<br/>storage/database.py)]
    J --> M
    K --> M
    L --> M
```

### Request sequence

```mermaid
sequenceDiagram
    participant Client
    participant Middleware as SentinelMiddleware
    participant Pipeline as DetectionPipeline
    participant Model as SentinelClassifier
    participant DB as SQLite

    Client->>Middleware: HTTP Request
    Middleware->>Pipeline: run(RawRequest)
    Pipeline->>Model: predict_proba(features)
    Model-->>Pipeline: class probabilities
    Pipeline->>Pipeline: heuristics + anomaly + IP reputation
    Pipeline->>Pipeline: fuse into threat_score
    Pipeline-->>Middleware: PipelineOutcome
    Middleware->>DB: write request log
    alt decision = block
        Middleware-->>Client: 403 Forbidden
    else decision = captcha
        Middleware-->>Client: 429 Challenge
    else allow / log
        Middleware->>Client: forwards to application route
    end
```

---

## 3. Feature set (`ai_engine/feature_builder.py`)

| Feature | Description |
|---|---|
| `url_length` | Length of path + query string |
| `url_entropy` | Shannon entropy of the URL only |
| `shannon_entropy_full` | Shannon entropy across path+query+body+headers+cookies |
| `param_count` | Number of query parameters |
| `header_count` | Number of HTTP headers |
| `cookie_count` | Number of cookies |
| `payload_length` | Length of the request body |
| `digit_ratio` | Fraction of characters that are digits |
| `uppercase_ratio` | Fraction of characters that are uppercase |
| `special_symbol_ratio` | Fraction of characters that are punctuation |
| `repeated_char_ratio` | Fraction of immediate character repeats |
| `unicode_ratio` | Fraction of non-ASCII characters |
| `suspicious_encoding_hits` | Count of URL/hex/HTML-entity encoding patterns |
| `base64_probability` | Fraction of long tokens that look base64-encoded |
| `sql_keyword_density` | Normalised count of SQL-injection indicator keywords |
| `xss_keyword_density` | Normalised count of XSS indicator keywords |
| `cmd_injection_hits` | Count of shell metacharacter / command indicators |
| `path_traversal_hits` | Count of directory traversal indicators |
| `method_risk_score` | Prior risk weight per HTTP method |
| `content_type_risk` | Prior risk weight per Content-Type header |
| `keyword_density_total` | Aggregate of all keyword-density signals |

## 4. AI model

* Multiclass classifier (**LightGBM**, falls back to **RandomForest** if the
  `lightgbm` wheel is unavailable in your environment — see
  `ai_engine/classifier.py`).
* Classes: `benign, sql_injection, xss, command_injection, path_traversal,
  rfi, lfi, scanner_bot`.
* Returns full class-probability distribution, not just a label — used both
  for the confidence displayed to the user and as the `ai_probability`
  input to threat scoring.

## 5. Threat scoring

```
threat_score = (ai_probability      * 0.45)
             + (behaviour_score     * 0.20)
             + (heuristic_score     * 0.25)
             + (ip_reputation_score * 0.10)
```

| Score range | Decision |
|---|---|
| 0 – 30 | Allow |
| 31 – 60 | Log |
| 61 – 80 | CAPTCHA |
| 81 – 100 | Block |

Weights and thresholds are fully configurable in `configs/settings.yaml`.

## 6. Additional capabilities

* **Adaptive rate limiting / sliding-window analysis** — `intelligence/ip_reputation.py`
* **Per-IP behaviour profiling & reputation decay** — same module
* **JWT inspection** (decodes header/payload, flags `alg: none` attacks) — `detection/payload_parser.py`
* **JSON / GraphQL payload inspection** — same module
* **Whitelist / blacklist management** — `/api/v1/ip/*` routes
* **Model retraining utility** — `/api/v1/model/retrain` and `python -m ai_engine.trainer`
* **Model versioning table** — `storage/database.py` (`model_versions`)
* **False-positive review** — `/api/v1/logs/false-positive`
* **Attack replay simulator** — `tests/attack_replay_simulator.py`
* **API statistics + CSV export** — `/api/v1/stats`, `/api/v1/logs/export`
* **Live dashboard** — `dashboard/streamlit_app.py`
* **Audit logs** — `audit_logs` table, written on every captcha/block decision

---

## 7. Setup guide

### Local (no Docker)

```bash
# 1. Create and activate a virtual environment
python3.12 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate

# 2. Install dependencies
pip install -r requirements.txt

# 3. Generate the synthetic training dataset
python -m datasets.generate_synthetic_dataset

# 4. Train the model (writes to models/)
python -m ai_engine.trainer

# 5. Run the API
uvicorn api.main:app --reload

# 6. (optional, separate terminal) Run the dashboard
streamlit run dashboard/streamlit_app.py
```

API docs: http://127.0.0.1:8000/docs
Dashboard: http://127.0.0.1:8501

### Try it out

```bash
# benign request
curl "http://127.0.0.1:8000/demo/search?q=running+shoes"

# SQL injection attempt (should be flagged)
curl "http://127.0.0.1:8000/demo/search?q=1' UNION SELECT username,password FROM users--"

# or run the full replay simulator
python tests/attack_replay_simulator.py --host http://127.0.0.1:8000
```

### Docker

```bash
docker compose up --build
```

This builds the image (which generates the dataset and trains the model at
build time), then starts the API on `:8000` and the dashboard on `:8501`.

---

## 8. API documentation (summary)

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| POST | `/api/v1/scan` | Manually score an arbitrary request |
| GET | `/api/v1/stats` | Aggregate detection statistics |
| GET | `/api/v1/logs/export` | Export all logs as CSV |
| POST | `/api/v1/logs/false-positive` | Mark a logged decision as a false positive |
| POST | `/api/v1/ip/whitelist` | Add an IP to the whitelist |
| POST | `/api/v1/ip/blacklist` | Add an IP to the blacklist |
| DELETE | `/api/v1/ip/{ip}` | Remove an IP from both lists |
| GET | `/api/v1/ip/lists` | Current whitelist/blacklist snapshot |
| GET | `/api/v1/model/versions` | Model version history |
| POST | `/api/v1/model/retrain` | Retrain the model synchronously |

Full interactive documentation is auto-generated by FastAPI at `/docs`.

---

## 9. Training guide

```bash
# default: trains on datasets/synthetic_requests.csv
python -m ai_engine.trainer

# train on a custom dataset with the same schema
# (method, path, query_string, body, user_agent, label)
python -m ai_engine.trainer --dataset datasets/my_custom_dataset.csv
```

The trainer prints a held-out classification report and writes four
artifacts to `models/`:

* `sentinel_classifier.joblib` — the fitted model
* `label_encoder.joblib` — label <-> index mapping
* `feature_manifest.json` — feature order + class list + sample counts
* `anomaly_baseline.json` — per-feature mean/std computed on benign traffic

## 10. Testing guide

```bash
pytest tests/ -v
```

Covers: feature extraction correctness, heuristic rule triggering, and
threat-scoring boundary behaviour. `tests/attack_replay_simulator.py` is a
manual/demo script (not a pytest suite) for end-to-end validation against a
running server.

## 11. Future enhancements

* Real GeoIP integration for the dashboard's geographic view
* Background task queue (Celery/RQ) for async retraining
* Postgres/Redis backend for multi-process horizontal scaling
* Online/incremental learning from analyst-reviewed false positives
* SHAP-based per-request explainability in the dashboard
* mTLS / API-key auth on the management endpoints

---

## License

Educational project — no license restrictions implied on original code
authored here. Third-party packages retain their own licenses.
