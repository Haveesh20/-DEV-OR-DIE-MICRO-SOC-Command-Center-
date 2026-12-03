# SOC Sentinel — Project File Study Guide

This guide explains the repository file by file in a sensible reading order. It is written for project study and a final evaluation: start with the big picture, follow one event through the system, then use the folder reference to explain what each part does.

> **What the project demonstrates:** SOC Sentinel generates simulated attack *records*, detects suspicious patterns in those records, presents them in a web interface, and lets staff track incidents. The simulator does not carry out real attacks against computers or execute its example payloads.

## 1. The project in one picture

```text
simulator/main.py
  -> makes sample events using simulator/generators/
  -> POST /api/v1/logs/ingest
  -> Django validates and queues the events
  -> Celery worker enriches and saves logs
  -> detection rules may create/update incidents
  -> Channels sends live updates
  -> React pages show logs, incidents, metrics, and user activity
```

The main services have distinct jobs:

- **React frontend:** screens, navigation, charts, forms, and live updates.
- **Django backend:** login, permissions, APIs, and coordination of application logic.
- **PostgreSQL:** users, rules, incidents, and their history. SQLite can be selected for local development.
- **MongoDB:** the main store for high-volume attack log records; the code has a relational fallback for logs.
- **Redis:** fast counters and cooldowns for detection, Celery task queue, and WebSocket message layer. Some local settings support in-memory alternatives.
- **Celery worker and beat:** worker processes queued work; beat schedules periodic checks and metric broadcasts.
- **Simulator:** repeatedly creates sample telemetry and submits it to the backend.

## 2. A good order for learning the code

1. Read `README.md` for the current feature list and startup instructions.
2. Read `docs/PROJECT_DOCUMENTATION.md` for the intended architecture and workflows. Some passages describe recommendations or plans, so compare them with the current code.
3. Follow the event path: `simulator/main.py` -> `backend/apps/ingestion/views.py` -> `backend/apps/ingestion/tasks.py` -> `backend/apps/detection/engine.py` -> `backend/apps/incidents/` -> `backend/apps/realtime/`.
4. Follow the display path: `frontend/src/main.tsx` -> `frontend/src/app/` -> `frontend/src/pages/` -> `frontend/src/services/`.
5. Look at `docker-compose.yml` and `infra/docker-compose.yml` to understand how the services are run together.

## 3. Repository root files

| File | What it is for |
| --- | --- |
| `README.md` | The current project introduction: features, stack, Docker startup, demo accounts, and local check commands. Start here when presenting the project. |
| `docker-compose.yml` | A short root-level Compose entry point that includes `infra/docker-compose.yml`, so the documented `docker compose up --build` command can find the full stack. |
| `start-docker.ps1` | Windows PowerShell helper for starting the Docker setup. It is a convenience wrapper around Compose. |
| `.env.example` | Template of environment settings. Copy it to `.env` and fill in values as appropriate. Do not publish real secrets from `.env`. |
| `.env` | Local environment configuration. It may contain passwords or keys and should stay private; its exact values depend on the developer's machine. |
| `.gitignore` | Tells Git which local/generated files it should normally leave out of commits. |
| `demo_server.py` | An alternate, self-contained demo server. It embeds a small UI and keeps demo state in memory. It does not run the normal Django/database/Celery stack; restarting it resets its state. It is separate from the main Docker application. |

## 4. `docs/`

| File | What it is for |
| --- | --- |
| `docs/PROJECT_DOCUMENTATION.md` | Larger architecture and engineering document: system flows, data concepts, rule examples, planned features, and design rationale. Treat it as design context and verify implementation-specific details in source code. |
| `docs/PROJECT_FILE_STUDY_GUIDE.md` | This file: a guided explanation of the files and how to discuss them at evaluation. |

## 5. `simulator/` — creating sample attack records

| File | What it does |
| --- | --- |
| `simulator/Dockerfile` | Packages the simulator into a Python container, installs its requirements, copies its source, and runs `main.py`. |
| `simulator/requirements.txt` | Lists external Python packages the simulator uses, such as HTTP requests and `.env` loading. |
| `simulator/main.py` | Simulator coordinator. Loads the geo pool, chooses the current mode, picks attack types, calls a generator, tags events with a demo system/user, checks the backend mode, and submits batches to the ingest API. `--mode` fixes a mode; `--once` sends one batch and exits. |
| `simulator/data/ip_geo_pool.json` | Curated example IP/location pairs used to make demo logs and map points look geographically varied. These are sample attributes, not a live location lookup. |
| `simulator/generators/__init__.py` | Exposes the four generator functions to `main.py` from one import location. |
| `simulator/generators/brute_force.py` | Builds a record describing a failed login against a sample login endpoint. It does not attempt a real password. |
| `simulator/generators/sqli.py` | Builds a record containing an example SQL injection string, target endpoint, method, status, and severity. The string is recorded as sample telemetry; it is not executed. |
| `simulator/generators/xss.py` | Builds a record containing an example script-like XSS payload and target endpoint. The simulator does not run the payload in a browser. |
| `simulator/generators/port_scan.py` | Builds a record describing a TCP port probe. It does not open connections or scan the network. |

The four mode behaviors are implemented in `main.py`: `normal` sends one event every few seconds; `spike` sends a 24-event coordinated batch; `custom_attack` repeatedly sends a batch of the selected type; `idle` pauses. An admin can set the mode through the backend's simulator mode API/UI.

## 6. `backend/` — application server and background processing

### 6.1 Backend entry points and dependencies

| File | What it does |
| --- | --- |
| `backend/manage.py` | Standard Django command entry point, used for migrations, seeding, local server commands, and other management actions. |
| `backend/pyproject.toml` | Python project metadata and backend dependencies/tool configuration, including Django and test/lint tools. |
| `backend/Dockerfile` | Builds the backend runtime image used by the backend, worker, and beat services. |
| `backend/config/__init__.py` | Marks `config` as a Python package. |
| `backend/config/settings/__init__.py` | Marks the settings directory as a Python package. |
| `backend/config/settings/base.py` | Shared configuration: enabled apps, database selection, JWT/API defaults, Mongo/Redis/Celery settings, channels, and periodic task schedule. `USE_SQLITE=True` selects SQLite; otherwise PostgreSQL is configured. |
| `backend/config/settings/dev.py` | Development-specific settings layered over the base settings. |
| `backend/config/settings/prod.py` | Production-specific settings layered over the base settings. |
| `backend/config/urls.py` | Root HTTP URL router; includes app routes and defines the health endpoint. |
| `backend/config/asgi.py` | ASGI entry point, which serves HTTP and WebSocket traffic through Django Channels. Daphne runs this in the Docker setup. |
| `backend/config/wsgi.py` | Traditional WSGI entry point for HTTP-only server integrations. |
| `backend/config/celery.py` | Creates/configures the Celery application and loads task settings so worker and beat can run background jobs. |

### 6.2 `backend/apps/accounts/` — identity and permissions

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for the accounts app. |
| `models.py` | Defines the custom user model, role (`ADMIN`, `ANALYST`, `USER`), and optional system identity. |
| `admin.py` | Makes the custom user manageable through Django's built-in admin site. |
| `permissions.py` | Reusable permission checks, such as admin-only and analyst-or-admin access. |
| `serializers.py` | Converts user data to/from API JSON and validates registration/admin user input. |
| `views.py` | Implements registration, login, current-user profile, and admin user management endpoints. |
| `urls.py` | Connects account endpoints such as `/auth/register`, `/auth/login`, `/auth/me`, and `/admin/users`. |
| `tests.py` | Checks account behavior such as health, seeding, login, registration, role access, and isolation. |
| `migrations/__init__.py` | Marks the migrations package. |
| `migrations/0001_initial.py` | Creates the original account/user database schema. |
| `migrations/0002_user_system_id_alter_user_role.py` | Adds the user system identifier and updates role choices/schema. |
| `management/__init__.py` | Marks Django management commands package. |
| `management/commands/__init__.py` | Marks custom management command package. |
| `management/commands/seed_soc.py` | Adds the demo users, initial detection rules, and remediation playbooks. It is safe to rerun for existing records by using get-or-create/update logic. |

### 6.3 `backend/apps/ingestion/` — receiving, storing, and presenting logs

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for ingestion. |
| `views.py` | API endpoints for ingesting logs, getting simulator state, listing logs, and serving a user's own activity, resolved incidents, chatbot, and one-time sample simulation. Also contains request permissions. |
| `urls.py` | Maps the log, simulator-state, and user activity routes to their views. |
| `serializers.py` | Validates the shape and allowed values of incoming event data, including timestamps, IPs, and optional geo fields. |
| `tasks.py` | Background processing: resolves the owning user/system, enriches location, writes logs to MongoDB (or SQL fallback), evaluates detection rules, links related logs, and broadcasts live log events. |
| `models.py` | Defines `AttackLogRecord`, the relational fallback representation for attack logs when MongoDB is unavailable. |
| `mongo.py` | Creates MongoDB client/collection access and indexes for attack logs. |
| `redis_client.py` | Provides Redis access and an unavailable/fallback path so code can degrade when Redis is down. |
| `geoip.py` | Resolves IPs to provided, curated, or deterministic fallback geo metadata. It is demo enrichment, not a live external GeoIP service. |
| `services.py` | Shared user-activity queries and transformations: scopes logs to a user's system, attaches incident condition/status, and builds summary data. |
| `chatbot.py` | Produces a rule-based response to a user's activity question using that user's own logs, incidents, and remediation information. |
| `tests.py` | Checks geo resolution, permissions for ingestion, user log isolation, and chatbot/activity behavior. |
| `migrations/__init__.py` | Marks the migrations package. |
| `migrations/0001_initial.py` | Creates the relational log fallback schema. |

### 6.4 `backend/apps/detection/` — rules and anomaly alerts

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for detection. |
| `choices.py` | Shared allowed attack type and severity values used by models and validation. |
| `models.py` | Defines configurable detection rules, including attack type, threshold, time window, severity, and cooldown. |
| `serializers.py` | Validates rule data and simulator mode requests. |
| `views.py` | Admin APIs for listing/editing rules and changing simulator mode or triggering a burst. |
| `urls.py` | Maps admin rule and simulator control routes. |
| `engine.py` | Counts recent events by source/type, evaluates enabled rules, manages cooldown/deduplication, creates or updates incidents, and broadcasts incident changes. |
| `anomaly.py` | Tracks recent event-rate buckets and determines whether current traffic is an unusual spike compared with baseline. |
| `tasks.py` | Celery task wrapper that periodically runs anomaly spike evaluation and alerting. |
| `admin.py` | Makes detection rules manageable in Django admin. |
| `tests.py` | Checks rule triggering, deduplication/cooldown, port scanning thresholds, and anomaly calculations. |
| `migrations/__init__.py` | Marks the migrations package. |
| `migrations/0001_initial.py` | Creates the initial detection rule schema. |

### 6.5 `backend/apps/incidents/` — case management

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for incidents. |
| `models.py` | Defines incident records and audit-history records, including status, severity, assignment, affected system/user, resolution, and reopen tracking. |
| `serializers.py` | Shapes incident list/detail responses and validates status changes, assignment, notes, and related playbook/audit data. |
| `views.py` | Lists and filters incidents, retrieves detail, and handles permitted incident updates/lifecycle changes. |
| `urls.py` | Maps `/incidents` and `/incidents/<id>` routes. |
| `admin.py` | Makes incidents and audit history viewable/manageable in Django admin. |
| `tests.py` | Checks incident claiming/status transitions, access rules, resolved archive, and reopen tracking. |
| `migrations/__init__.py` | Marks the migrations package. |
| `migrations/0001_initial.py` | Creates the initial incident and audit models. |
| `migrations/0002_incident_affected_user_incident_system_id.py` | Adds association of incidents with an affected user/system. |
| `migrations/0003_incident_last_reopened_at_incident_reopen_count_and_more.py` | Adds fields for tracking when/how often an incident is reopened. |

### 6.6 `backend/apps/remediation/` — response guidance

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for remediation. |
| `models.py` | Defines a playbook per attack type, with OWASP/MITRE references and suggested immediate/long-term actions. |
| `admin.py` | Exposes playbooks in Django admin. |
| `migrations/__init__.py` | Marks the migrations package. |
| `migrations/0001_initial.py` | Creates the remediation playbook schema. |

### 6.7 `backend/apps/analytics/` — dashboard numbers

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for analytics. |
| `services.py` | Computes summary KPIs, attack trends, top IPs, geo summaries, and analyst activity from stored data; may use Redis caching. |
| `views.py` | Exposes analytics results over API endpoints. |
| `urls.py` | Maps analytics routes to views. |
| `tasks.py` | Periodic task that broadcasts refreshed metric snapshots to live dashboard clients. |

### 6.8 `backend/apps/realtime/` — live browser updates

| File | What it does |
| --- | --- |
| `__init__.py` | Marks the package. |
| `apps.py` | Django registration/configuration for realtime. |
| `routing.py` | Maps the `/ws/soc/` WebSocket address to its consumer. |
| `consumers.py` | Handles WebSocket connections, token/user authentication, group subscription, and sending event messages to browsers. |
| `broadcaster.py` | Helper used by background/API code to publish a named event to the appropriate Channels group. |

### 6.9 Package marker files

The `__init__.py` files under `backend/apps/`, each app, and migration/management folders make those folders importable Python packages. Most are intentionally empty; their presence helps Python and Django locate code.

## 7. `frontend/` — the web interface

### 7.1 Frontend setup files

| File | What it does |
| --- | --- |
| `frontend/package.json` | Lists JavaScript dependencies and commands such as development server, build, lint, and preview. |
| `frontend/package-lock.json` | Records exact dependency versions so installs are repeatable. Usually changed by package manager operations, not edited by hand. |
| `frontend/Dockerfile` | Builds/runs the frontend in a container for the Compose setup. |
| `frontend/index.html` | HTML shell that contains the root element where React mounts. |
| `frontend/vite.config.ts` | Configures Vite and the React/Tailwind build plugins. |
| `frontend/tsconfig.json` | TypeScript compiler settings and project references. |
| `frontend/tsconfig.tsbuildinfo` | Generated TypeScript incremental-build cache; not application logic. |
| `frontend/eslint.config.js` | Rules for checking frontend code style and common mistakes. |
| `frontend/src/vite-env.d.ts` | TypeScript declarations for Vite environment values and browser build features. |
| `frontend/src/index.css` | Global styles and Tailwind CSS entry point. |
| `frontend/src/main.tsx` | Browser entry point: finds the HTML root, imports global CSS, and mounts the React application. |

### 7.2 `frontend/src/app/` — app composition, sign-in state, and routes

| File | What it does |
| --- | --- |
| `App.tsx` | Wraps the UI in the authentication provider and mounts the router. |
| `store.tsx` | Implements the auth provider: loads/stores tokens, identifies the signed-in user, and provides role helpers to screens. |
| `authContext.ts` | Defines the shape of authentication information shared across React components and the `useAuth` helper. |
| `router.tsx` | Defines pages/URLs and route guards. It sends signed-out users to login, restricts admin/staff screens, and routes end users to their system activity. |

### 7.3 `frontend/src/services/` — talking to the backend

| File | What it does |
| --- | --- |
| `api.ts` | Central REST API client: attaches authentication, handles token refresh/errors, builds query parameters, and exposes named operations for logs, incidents, users, rules, and analytics. |
| `websocket.ts` | Connects to `/ws/soc/`, handles connection/reconnection state, and passes live event messages to React screens. |

### 7.4 `frontend/src/types/`

| File | What it does |
| --- | --- |
| `soc.ts` | Shared TypeScript definitions for users, logs, incidents, rules, metrics, simulator state, chatbot replies, and WebSocket event payloads. These help screens agree on the shape of backend data. |

### 7.5 `frontend/src/pages/` — full application screens

| File | What it does |
| --- | --- |
| `LoginPage.tsx` | Sign-in and registration interface. |
| `DashboardPage.tsx` | SOC overview with metrics, trend chart, severity breakdown, map, top IPs, and analyst activity. |
| `LiveLogsPage.tsx` | Searchable/filterable event stream with live incoming logs. |
| `IncidentsPage.tsx` | Staff incident queue with filters and claim/workflow actions. |
| `IncidentDetailPage.tsx` | One incident's details, linked evidence, remediation, audit history, and status/assignment controls. |
| `ResolvedIncidentsPage.tsx` | Staff view of resolved incident history. |
| `RulesAdminPage.tsx` | Admin screen for detection rules and simulator mode/burst controls. |
| `UsersAdminPage.tsx` | Admin screen for user/role management. |
| `UnauthorizedPage.tsx` | Message shown when a signed-in user cannot access a restricted screen. |
| `UserActivityPage.tsx` | End-user portal showing activity and incident condition for the user's own system. |
| `UserResolvedIncidentsPage.tsx` | End-user archive of resolved incidents for their system. |
| `UserChatbotPage.tsx` | Page hosting the user's activity assistant. |

### 7.6 `frontend/src/components/` — reusable interface pieces

| File | What it does |
| --- | --- |
| `components/layout/AppShell.tsx` | Shared page frame, navigation/sidebar, top bar, role-aware menu, and outlet for the selected page. |
| `components/layout/RoleBadge.tsx` | Small visual label for the signed-in user's role. |
| `components/common/SeverityBadge.tsx` | Reusable colored label for LOW/MEDIUM/HIGH/CRITICAL severity. |
| `components/common/StatusPill.tsx` | Reusable label for incident status. |
| `components/charts/AttackTrendsChart.tsx` | Renders attack counts over time. |
| `components/charts/SeverityDonut.tsx` | Renders event/incident severity distribution as a donut chart. |
| `components/map/GeoAttackMap.tsx` | Projects geo coordinates onto a map-like view and displays attack origin markers. |
| `components/incidents/ResolvedIncidentsView.tsx` | Shared resolved-incident table/presentation used by archive screens. |
| `components/chat/UserChatbotPanel.tsx` | Chat interface for asking questions about the current user's own activity. |

## 8. `infra/` — service orchestration

| File | What it does |
| --- | --- |
| `infra/docker-compose.yml` | Defines the coordinated services: PostgreSQL, MongoDB, Redis, Django/Daphne backend, Celery worker, Celery beat, simulator, and frontend. It sets container-to-container addresses, startup dependencies, ports, and persistent database volumes. |

The root `docker-compose.yml` includes this file. Compose starts the services together, but they remain separate processes/containers that communicate over the Compose network.

## 9. `demo_server.py` compared with the full app

`demo_server.py` is useful if you want a quick visual demonstration without starting all services. It is an alternate mini-implementation with its own embedded HTML page, in-memory sample data, basic rule logic, and WebSocket updates. It is not the Django backend and does not demonstrate persistence in PostgreSQL/MongoDB/Redis, real Celery processing, or the normal React frontend. For an architecture evaluation, describe the Docker Compose stack as the full application and `demo_server.py` as a shortcut demo.

## 10. How to explain one event at evaluation

Use this sequence when asked what happens after an attack is simulated:

1. `simulator/main.py` chooses an attack type and calls a generator such as `sqli.py`.
2. The generator creates a structured example event; the simulator adds a demo system/user and sends it to the ingestion endpoint.
3. `ingestion/views.py` validates the submitted event and queues it for processing.
4. `ingestion/tasks.py` resolves ownership, adds geo metadata, and saves the log.
5. `detection/engine.py` checks recent activity against enabled rules. If a threshold is reached, it creates or updates an incident; Redis counters/cooldowns help with counting and duplicate suppression.
6. The incident is stored with its history and remediation reference. The log is linked as evidence.
7. The realtime broadcaster and Channels consumer send updates to connected browser clients.
8. Frontend pages show the log/incident. An analyst investigates, updates the incident state, and records resolution notes; an end user sees only their own system's activity.

## 11. Useful terms to explain simply

| Term | Plain-language meaning |
| --- | --- |
| **API** | A set of routes one program can use to ask another program for data or request an action. |
| **Event/log** | One recorded observation, such as a simulated failed login. |
| **Ingestion** | Receiving, checking, enriching, and storing incoming event records. |
| **Queue/worker** | A waiting line and background processor that lets slow work happen outside the immediate web request. |
| **Detection rule** | A condition such as “five failed logins from one IP within one minute.” |
| **Incident** | A case created when related events look important enough to investigate. |
| **Cooldown/deduplication** | A short period that groups repeated matching events into one incident instead of creating many copies. |
| **WebSocket** | A persistent live connection the server can use to push updates to the open browser. |
| **RBAC** | Role-based access control: different actions are available to users, analysts, and admins. |
| **Geo enrichment** | Adding a sample country/city/map coordinate to a log based on its IP. |
| **MTTD / MTTR** | Mean time to detect / mean time to respond or resolve, used as operational metrics. |

## 12. Notes for accurate evaluation answers

- Explain that the attack traffic is simulated telemetry, not a real penetration test.
- Explain that `demo_server.py` is separate from the Dockerized full stack.
- The README is the current quick reference; the longer architecture document can include proposed or aspirational details. When asked whether a feature is implemented, point to the current code path rather than relying only on a design paragraph.
- Do not expose real `.env` values while presenting. Use the demo credentials shown in `README.md` only for the local demo.
