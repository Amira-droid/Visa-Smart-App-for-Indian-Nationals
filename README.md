# VisaSmart (India) — Visa Requirements Intelligence (Streamlit + RBAC + SQLite)

VisaSmart is a Streamlit app that helps **Indian nationals / travel agents / corporate travel teams** quickly access
visa requirements for top destinations using **official sources**. It supports **role-based access control (Agent/Manager/Admin)**,
a signup + admin approval queue, parsing of official links, and **one‑click “Visa Pack” PDF export**.

## Features
- ✅ Destinations: UAE, Singapore, Vietnam, Thailand, Malaysia, UK, USA, Schengen (+ drill-down), Australia, New Zealand
- ✅ Parse official pages (HTML/PDF) and auto‑classify requirements:
  - passport, photo, insurance, fees, validity, processing time (and more)
- ✅ Downloadable forms list + official URLs
- ✅ One‑click **Visa Pack PDF** export (requirements + links + forms)
- ✅ RBAC (Agent / Manager / Admin) + admin approval queue
- ✅ SQLite local database (`app.db`) auto-created on first run

## Quick Start (Windows PowerShell)
```powershell
python -m venv .venv
.\.venv\Scripts\Activate
pip install -r requirements.txt
python -m playwright install
python -m streamlit run app.py
```

Open: http://localhost:8501

## Default Admin (first run)
- Email: `admin@amadeus.local`
- Password: `Admin@12345`

**Important:** Change credentials for production use.

## Repo hygiene
This repo intentionally **does not** commit:
- `.venv/` (virtual environment)
- `app.db` (SQLite database)
- `.streamlit/secrets.toml` (secrets)

See `.gitignore`.

## Disclaimer
Visa rules change frequently. Always verify against official government/immigration sources before travel.

## License
MIT (see `LICENSE`).
