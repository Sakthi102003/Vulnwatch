# VulnWatch – Web Vulnerability Scanner Dashboard

[![FastAPI](https://img.shields.io/badge/Backend-FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/Frontend-React-61DAFB?style=for-the-badge&logo=react&logoColor=black)](https://react.dev)
[![Tailwind CSS](https://img.shields.io/badge/Styling-Tailwind_CSS-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)](https://tailwindcss.com)
[![Development Status](https://img.shields.io/badge/Status-Still_In_Progress-orange?style=for-the-badge)](https://github.com)

VulnWatch is a modern, full-stack cybersecurity dashboard engineered for scanning web targets, tracking scan histories, analyzing security vulnerabilities, and generating client-ready PDF reports. It features clean visualizations, standard security heuristics, and modular third-party API hookups.

---

## 🛠️ Project Status: Still In Progress

VulnWatch is currently under active development. While the core scanning engine, authentication, and reporting systems are fully functional, we are continually enhancing the platform. 

### 🚀 Active Development Roadmap
- [ ] **Docker Containerization**: Introduce `docker-compose` setup for quick deployment of the FastAPI server, PostgreSQL db, and Vite client.
- [ ] **Distributed Task Queue**: Migrate from simple FastAPI `BackgroundTasks` to Celery + Redis for managing large, parallel scan queues.
- [ ] **Scheduled Scans**: Enable users to configure recurring scans (daily, weekly, monthly) for registered web targets.
- [ ] **Real-time Notifications**: Integrate webhooks, Slack alerts, and email notifications for completed scans and critical findings.
- [ ] **Advanced Scan Profiles**: Implement customizable scanning modes (e.g., Passive only, Full Active, Port-Scan-Only).

---

## ✨ Features

- **Robust Scan Engine**: Executes concurrent security checks utilizing safe, conservative heuristics.
- **Deep Security Checks**:
  - 🌐 **Open Ports**: Port scanning for standard TCP/IP ports with optional service version detection.
  - 🔒 **SSL/TLS Configuration**: Identifies legacy protocols (TLS 1.0/1.1), cert expiry risks, and integrates SSL Labs grading.
  - 🛡️ **HTTP Headers**: Analyzes missing headers including HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.
  - 🪟 **Clickjacking Mitigation**: Verifies presence of X-Frame-Options and frame-ancestors directive.
  - 📁 **Directory Listing**: Probes paths (`/assets/`, `/uploads/`, `/backup/`, `/.git/`, etc.) for exposed directory index configurations.
  - 💉 **Injection Hazards**: Reflected XSS parameter verification and SQL Injection database-error pattern signature checks.
  - 🏷️ **Information Disclosure**: Checks for verbose `Server`, `X-Powered-By`, `X-AspNet-Version`, or `X-Generator` banners.
- **Dashboard & Interactive Charts**: Full visual summaries utilizing Recharts for tracking vulnerability severity distributions and historical scoring.
- **Automated PDF Reports**: Exports professional, client-ready scan executive summaries and technical details styled using ReportLab.
- **Secure Authentication**: Secure JSON Web Token (JWT) credentials flow with salted `bcrypt` password hashing.

---

## 🔬 Risk Scoring System

Each vulnerability finding dynamically influences the overall target risk score using weighted severities:

| Finding Severity | Weight Points |
| :--- | :---: |
| **Critical** | 10 pts |
| **High** | 7 pts |
| **Medium** | 4 pts |
| **Low** | 1 pt |

The raw points total is normalized to a **0–100 scale** using:
$$\text{Risk Score} = \min(100, \text{Raw Points} \times 5)$$

### Risk Categories
* **0 – 19**: `Secure`
* **20 – 49**: `Moderate Risk`
* **50 – 79**: `High Risk`
* **80 – 100**: `Critical Risk`

---

## 💻 Tech Stack

### Backend
* **FastAPI** — High-performance, asynchronous REST API.
* **SQLAlchemy & Alembic** — Asynchronous Database ORM mapped to PostgreSQL/SQLite.
* **JWT & Passlib** — User authorization and cryptography.
* **ReportLab** — Dynamic PDF document generation.
* **HTTPX** — Non-blocking HTTP client for scanning targets.

### Frontend
* **React 18 & Vite** — Ultra-fast frontend build tooling and virtual DOM.
* **Tailwind CSS** — Utility-first responsive design framework.
* **Recharts** — Customizable charts for displaying security statistics.
* **React Router Dom** — Fast client-side routing.
* **Axios** — HTTP requests handler with token interceptors.

---

## 📐 Project Structure

```text
VulnWatch/
├── backend/
│   ├── app/
│   │   ├── core/         # Settings, security policies, rate limiters
│   │   ├── db/           # ORM schemas and Database repositories
│   │   ├── routers/      # API Route controllers (Auth, Scan, Reports)
│   │   ├── services/     # Core scan engine and integration adapters
│   │   ├── schemas.py    # Pydantic request/response models
│   │   ├── main.py       # FastAPI application initialisation
│   │   └── requirements.txt
│   └── .env.example
├── frontend/
│   ├── src/
│   │   ├── api/          # Axios configurations and endpoints mapping
│   │   ├── components/   # UI elements and charts components
│   │   ├── pages/        # Dashboard, Login, Scan, Report pages
│   │   ├── App.tsx       # Routing logic
│   │   └── main.tsx
│   ├── package.json
│   └── tailwind.config.ts
└── README.md
```

---

## ⚙️ Local Setup & Installation

### Prerequisite Checklist
* **Python 3.10+**
* **Node.js 18+ & npm**
* **Nmap** (Optional, for advanced port discovery)
* **OWASP ZAP** (Optional, for active vulnerability spiders)

### 1. Environment Configurations
Clone or navigate to the directory and copy the template `.env` file from the root to the backend folder:

```bash
# Copy settings template
copy .env.example backend\.env
```

Review and update the settings in `backend/.env` according to your database preference (SQLite is enabled by default).

### 2. Backend Setup
Create a Python virtual environment, install dependencies, and launch the dev server:

```bash
cd backend
python -m venv .venv

# Activate virtual environment (Windows)
.venv\Scripts\activate

# Install requirements
pip install -r requirements.txt

# Run FastAPI Dev Server
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```
The FastAPI swagger docs will be available at `http://localhost:8000/docs`.

### 3. Frontend Setup
Install npm dependencies and launch the Vite development compiler:

```bash
cd ../frontend
npm install
npm run dev
```
Open `http://localhost:5173` in your browser to view the VulnWatch application dashboard.

---

## 🔒 Configuration & Environment Variables

| Variable Name | Type | Default Value | Description |
| :--- | :---: | :---: | :--- |
| `DATABASE_URL` | String | `sqlite+aiosqlite:///./vulnwatch.db` | Async database URL (supports PostgreSQL and SQLite) |
| `JWT_SECRET` | String | `replace-with-a-long-secret` | Cryptographic signature secret for JWT tokens |
| `CORS_ORIGINS` | String | `http://localhost:5173` | Allowed CORS origins (comma-separated list) |
| `RATE_LIMIT_REQUESTS` | Integer | `120` | Max requests allowed in the rate-limiting window |
| `NMAP_ENABLED` | Boolean | `false` | Enable subprocess calls to the local Nmap executable |
| `SSLLABS_ENABLED` | Boolean | `true` | Query the Qualys SSL Labs API for TLS details |
| `ZAP_ENABLED` | Boolean | `false` | Enable active spidering hooks via OWASP ZAP API |
| `ZAP_API_URL` | String | `None` | Endpoint for the running OWASP ZAP daemon |

---

## 📡 API Endpoints Reference

| Method | Endpoint | Auth | Description |
| :--- | :--- | :---: | :--- |
| `POST` | `/api/auth/register` | ❌ None | Register a new administrator account |
| `POST` | `/api/auth/login` | ❌ None | Login and obtain a JWT access token |
| `POST` | `/api/scan/start` | 🔒 JWT | Initialize a new vulnerability scan target |
| `GET` | `/api/scan/history` | 🔒 JWT | Retrieve all historical scans for the account |
| `GET` | `/api/scan/{id}` | 🔒 JWT | Fetch details, progress, and findings for a specific scan |
| `GET` | `/api/report/{id}/pdf` | 🔒 JWT | Download a compiled PDF report for a completed scan |
