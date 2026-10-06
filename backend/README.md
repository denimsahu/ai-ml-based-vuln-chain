# Backend — Django REST API

Django REST Framework backend that serves predictions from the V2 XGBoost model and builds attack graphs. It is **stateless**: no database is used for inference, and vulnerability IDs come from the client.

## Endpoints

| Method | Endpoint                   | Description                                                  |
| ------ | -------------------------- | ------------------------------------------------------------ |
| GET    | `/api/health/`             | Backend liveness + whether the ML model loaded               |
| POST   | `/api/predict-pair/`       | Predict whether two vulnerabilities are chainable            |
| POST   | `/api/build-attack-graph/` | Score all ordered pairs, build the graph, return ranked paths |

### Vulnerability object (11 fields, used by both POST endpoints)

| Field                 | Allowed values                                                                 |
| --------------------- | ------------------------------------------------------------------------------ |
| `type`                | `XSS` `CSRF` `IDOR` `SQLi` `LFI` `File Upload` `SSRF` `Open Redirect` `Weak Session Handling` |
| `attack_vector`       | `PHYSICAL` `LOCAL` `ADJACENT_NETWORK` `NETWORK`                                 |
| `attack_complexity`   | `LOW` `HIGH`                                                                    |
| `privileges_required` | `NONE` `LOW` `HIGH`                                                             |
| `user_interaction`    | `NONE` `REQUIRED`                                                               |
| `scope`               | `UNCHANGED` `CHANGED`                                                           |
| `confidentiality`     | `NONE` `LOW` `HIGH`                                                             |
| `integrity`           | `NONE` `LOW` `HIGH`                                                             |
| `availability`        | `NONE` `LOW` `HIGH`                                                             |
| `exposes_session`     | `0` or `1`                                                                      |
| `input_type`          | `cookie` `parameter` `file` `header` `url`                                      |

These choices are enforced in `api/serializers.py` and must match the vocabulary the model was trained on (and the dropdowns in `frontend/lib/core/constants/vuln_constants.dart`).

### `GET /api/health/`
```json
{ "status": "ok", "model_loaded": true }
```

### `POST /api/predict-pair/`
```json
// Request
{ "vuln_a": { ...11 fields... }, "vuln_b": { ...11 fields... }, "same_target": true }

// Response 200
{ "chainable": true, "probability": 0.8312 }
```

### `POST /api/build-attack-graph/`
2–20 vulnerabilities, each with a unique client-generated `id`.
```json
// Request
{
  "vulnerabilities": [ { "id": "v1", ...11 fields... }, { "id": "v2", ...11 fields... } ],
  "same_target": true
}

// Response 200
{
  "graph_stats": { "nodes": 2, "edges": 1, "threshold": 0.65, "total_paths": 1 },
  "edges": [ { "source": "v1", "target": "v2", "probability": 0.82 } ],
  "top_paths":     [ { "path": ["v1", "v2"], "hops": 1, "likelihood": 0.82, "impact": 0.45, "score": 0.31 } ],
  "longest_paths": [ { "path": ["v1", "v2"], "hops": 1, "likelihood": 0.82, "impact": 0.45, "score": 0.31 } ]
}
```

Error codes: `400` validation error (DRF field→messages map), `503` model failed to load, `500` unexpected error.

## Setup & Run

Dependencies are installed from the **repo root** `requirements.txt` (shared with the ML engine):

```bash
# from the repo root, once
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt

# run the API
cd backend
python manage.py runserver        # http://127.0.0.1:8000/api/
```

`manage.py migrate` is optional — only Django's own admin/auth tables use the SQLite database; inference does not touch it.

## Tests

```bash
cd backend
python manage.py test api         # 18 tests: health, validation, both endpoints
```

## How it works

```
backend/
├── manage.py
├── config/
│   ├── settings.py       ← DEBUG=True, ALLOWED_HOSTS=['*'], CORS allow-all (dev settings)
│   └── urls.py           ← mounts api.urls under /api/
└── api/
    ├── apps.py           ← ready() imports ml_service so the model loads at startup
    ├── ml_service.py     ← puts ml_engine/v2_production on sys.path, imports predict.py +
    │                        build_attack_graph.py, loads the .joblib artifacts ONCE
    ├── serializers.py    ← request validation (choice fields above, 2–20 vulns, unique ids)
    ├── views.py          ← HealthCheckView, PredictPairView, BuildAttackGraphView
    ├── urls.py
    └── tests.py
```

The encoding logic is **not** copied into Django — `ml_service.py` imports the exact functions used in training, so the backend can never drift from the model. See `docs/PROJECT_HANDOFF.md` §7 and `docs/TECHNICAL_DEEP_DIVE.md` §6 for the ML details.
