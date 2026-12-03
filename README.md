# SOC Sentinel — Real-Time Mini Security Operations Center

> **DEV OR DIE — Track: Web Development**  
> **Team Estus:** Himanshi Gupta (Team Leader) & Haveesh Pattapurati

**SOC Sentinel** is a full-stack, real-time mini Security Operations Center (SOC) platform that simulates cyberattacks, ingests and geo-enriches logs asynchronously, classifies threats with a Redis sliding-window rule engine, detects volumetric anomaly spikes, and manages the full incident lifecycle with OWASP Top 10 & MITRE ATT&CK remediation playbooks.

---

## Architecture Overview

- **Frontend (`frontend/`)**: React 18 + TypeScript + Vite + Tailwind CSS
  - Dual **Sign In & Register** flow supporting `USER`, `ANALYST`, and `ADMIN` roles
  - Live SOC Overview Dashboard (KPIs, Attack Trends, Severity Donut, Geo Attack Map, Top Attacker IPs, Analyst Activity)
  - Real-time WebSocket Log Stream (`/ws/soc/`) with pause/resume, system attribution, and filtering
  - Incident Queue & Resolved Archive (`Open -> In Progress -> Resolved`, reopen/cycle tracking, audit timeline, correlated raw logs, automated remediation playbooks)
  - **User System Portal (`/my-activity`), User Resolved Archive (`/my-resolved`) & Activity Chatbot (`/my-chat`)**: Users view only logs and resolved incidents from their own `system_id` with live condition status, reopen counts, and chatbot Q&A
  - Admin Console for Detection Rules, Simulator Mode Controls, and Users/RBAC
- **Backend (`backend/`)**: Django 5 + Django REST Framework + Django Channels (Daphne) + Celery
  - **PostgreSQL 16** *(or SQLite local fallback)*: Users (`ADMIN` / `ANALYST` / `USER` + `system_id`), detection rules, incidents, audit logs, remediation playbooks, and `AttackLogRecord` fallback
  - **MongoDB 7**: High-volume `attack_logs` with compound time-series and per-system/owner indexes
  - **Redis 7**: Sliding-window rule counters, deduplication cooldowns, anomaly rate buckets, dashboard metric cache, Celery broker, and Channels Pub/Sub (with in-memory fallbacks for local dev)
- **Attack Simulator (`simulator/`)**: Continuous generator for `BRUTE_FORCE`, `SQLI`, `XSS`, and `PORT_SCAN` events attributed to user systems (`sys-user1`, `sys-user2`) across `idle`, `normal`, `spike`, and `custom_attack` modes.

---

## Quick Start (Docker Compose)

1. Copy the environment template:
   ```bash
   cp .env.example .env
   ```
2. Start all services (Postgres, MongoDB, Redis, Backend, Celery Worker, Celery Beat, Attack Simulator, Frontend):
   ```bash
   docker compose up --build
   # or on Windows PowerShell: .\start-docker.ps1
   ```
3. Open the UI at **http://localhost:5173** and API health at **http://localhost:8000/api/v1/health/**.

---

## Demo Credentials

Seeded automatically by `python manage.py seed_soc` (you can also self-register as `User`, `Analyst`, or `Admin` on `/login`):

| Role | Username | Password | Capabilities |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin` | `Admin@12345` | Full access, Rule CRUD, Simulator burst controls, User/RBAC management |
| **Analyst** | `analyst1` | `Analyst@12345` | Live Dashboard, Live Logs, Claim & Resolve Incidents |
| **Analyst** | `analyst2` | `Analyst@12345` | Live Dashboard, Live Logs, Claim & Resolve Incidents |
| **User** | `user1` | `User@12345` | Own system logs & condition (`sys-user1`) + Activity Assistant Chatbot |
| **User** | `user2` | `User@12345` | Own system logs & condition (`sys-user2`) + Activity Assistant Chatbot |

---

## Running Tests Locally

### Backend (`pytest` + `ruff`)
```bash
cd backend
pip install -e ".[dev]"
USE_SQLITE=True CHANNEL_BACKEND=memory pytest
ruff check .
```

### Frontend (`eslint` + `tsc` + `vite build`)
```bash
cd frontend
npm ci
npm run lint
npm run build
```
