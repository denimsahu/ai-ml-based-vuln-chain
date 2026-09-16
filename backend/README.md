# Backend — Django REST API

Django REST Framework backend that serves the ML model predictions.

## Endpoints

| Method | Endpoint                     | Description                              |
| ------ | ---------------------------- | ---------------------------------------- |
| POST   | `/api/predict-pair/`         | Predict if two vulnerabilities are chainable |
| POST   | `/api/build-attack-graph/`   | Build attack graph from a list of vulns  |

## Setup

```bash
cd backend
pip install -r requirements.txt
python manage.py migrate
python manage.py runserver
```

> **Note:** This directory will be initialized with a Django project. See `docs/PROJECT_HANDOFF.md` for endpoint specifications.
