# BusineZ Pilot

**Business, at Your Fingertips.**

A lightweight business workspace for inventory, sales, customers and practical business reporting.

## Included in this refresh
- Existing welcome page, rocket logo and account screens retained.
- Redesigned dashboard with a premium navy/blue visual system, clearer revenue-first KPI cards, compact inventory snapshot, monthly revenue chart, quick actions and a Business Insights panel.
- Business Insights are calculated from the signed-in account’s saved sales and inventory records; no sample business figures or AI-generated claims are used.
- Existing inventory, sales, customer, report, account and authentication workflows are retained.
- Inventory, Sales, Customers, Reports and Account Settings retained.
- Per-account ownership checks on business records.
- Password hashing, signed HttpOnly session cookies, OTP expiry/attempt checks and password-confirmed account deletion.
- Basic login throttling and browser security response headers.
- Production startup now refuses to run if strong `SESSION_SECRET` and `OTP_PEPPER` values are missing.

## Run locally on Windows
1. Extract the ZIP.
2. Double-click `RUN_BUSINEZ_PILOT.bat`.
3. Open `http://127.0.0.1:8000`.

PowerShell alternative:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

## Email verification status
This refresh still uses the existing Gmail SMTP OTP flow. It does **not** fix the Render SMTP network restriction. The next authentication step is to migrate signup/login to a managed provider (Clerk is the proposed option), which requires creating a Clerk application and configuring its public key and server-side verification settings. Do not deploy this build expecting Gmail verification to work on Render.

For local SMTP testing, copy `.env.example` to `.env` and fill in the values locally. Never paste secrets into chat or commit `.env` to GitHub.

## Production deployment checklist
- Configure strong, unique `SESSION_SECRET` and `OTP_PEPPER` values as private host environment variables (at least 32 characters each).
- Use HTTPS and set `COOKIE_SECURE=true`.
- Configure persistent database storage and automated backups. The included SQLite database is intentionally not bundled.
- Complete the managed-auth migration and test signup, login, logout, recovery, and account isolation before real users or business data are allowed.
- Run end-to-end tests against the deployed service before treating it as production-ready.

Start command for a FastAPI host:
```bash
uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```

## Important
This is a development refresh, not a production-ready release. It retains the current SMTP-based verification until the managed-auth migration is configured and tested.
