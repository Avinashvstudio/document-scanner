# Document Scanner — credit-based similarity system

Self-contained **document upload, similarity matching, and credit management** web app. Demonstrates session authentication, **role-based access control (RBAC)**, and multi-metric text similarity for access-control / data-security coursework.

> This is the project that implements JWT-style session auth + admin RBAC + document similarity. (An older GitHub description was briefly attached to `dynamic-route-planning` by mistake; that other repo is a SUMO traffic simulation.)

## Problem & architecture

| Layer | Role |
|-------|------|
| **Flask backend** (`backend/app.py`) | Auth, scans, credits, admin APIs |
| **SQLite** (`database/`) | Users, credits, documents, requests |
| **Vanilla HTML/JS frontend** (`frontend/`) | Login, upload, profile, admin, analytics |
| **Flask-Session** | Server-side session store |

## Features

- User registration / login with hashed passwords (Werkzeug)
- Roles: regular user vs admin
- Daily free scan quota + credit request / admin approval workflow
- Document similarity: Jaccard, sequence matching, cosine similarity
- Admin analytics and CSV export

## Setup

```bash
python -m venv venv
# Windows: venv\Scripts\activate
pip install -r requirements.txt
python backend/app.py
```

Open `http://localhost:5000` (or the port printed by Flask).

Default admin (change after first login): `admin` / `admin123`

## Security & privacy

| Control | Implementation |
|---------|----------------|
| Password storage | Werkzeug password hashing |
| Sessions | Flask-Session (server-side) |
| Authorization | Role checks on admin routes |
| Input | Validation on upload / auth forms |
| CSRF | CSRF protection on forms (see backend) |

**Limits:** demo credentials ship in the README for local testing — rotate them before any shared deployment. SQLite + local file storage are fine for labs, not multi-tenant production.

## API sketch

- Auth: `POST /auth/register`, `/auth/login`, `/auth/logout`
- User: `POST /scan`, `GET /matches/<doc_id>`, `POST /credits/request`
- Admin: user list, credit approvals, analytics, CSV export

## Stack

Python · Flask · SQLite · HTML/CSS/JS

## License

MIT
