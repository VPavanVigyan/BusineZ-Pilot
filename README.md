# BusineZ Pilot

**Business, at Your Fingertips.**

Created by **V. Pavan Vigyan**.

## Included
- Public welcome page and rocket logo.
- Gmail registration with six-digit email verification.
- Password login, secure password hashing, signed HttpOnly session cookie, and logout.
- Dashboard, Inventory, Sales, Customers, Reports, and Account Settings.
- Account profile updates and Gmail changes protected by OTP verification.
- Password changes and eye-icon visibility controls on Login, Registration, and Account Settings.
- Password-confirmed permanent account deletion. This removes the account's owned products, customers, and sales records.
- Separate business data for each registered account.

## 1. Preserve your existing data
Before replacing an older project folder, back up its `business.db`. This ZIP carries forward the exact database from the supplied Phase 6 project. If you have newer records on your computer, restore your own backup before first launch. The first account registered takes ownership of existing unassigned business records.

## 2. Configure Gmail email delivery
1. Use a Gmail account dedicated to sending BusineZ Pilot verification emails.
2. Enable 2-Step Verification for that Google account.
3. Create a Google App Password if the account is eligible.
4. Keep `.env` private. It contains SMTP credentials and application secrets; never upload it to GitHub or share it publicly.
5. `.env.example` shows the required variable names. Set real values in your local `.env` or in your hosting provider's private environment-variable settings.
6. Keep `SESSION_SECRET` and `OTP_PEPPER` private, strong, and stable between restarts.

Without working SMTP settings, registration and Gmail changes cannot send verification codes; the rest of the website can still start.

## 3. Run on Windows
1. Extract the ZIP.
2. Double-click `RUN_BUSINEZ_PILOT.bat`.
3. Open `http://127.0.0.1:8000`.
4. Register with a Gmail address, verify the code, and complete your profile.

PowerShell alternative:
```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload
```

## 4. GitHub and HTTPS deployment
GitHub stores the source code; it does not host this FastAPI backend by itself. Push the project source to a GitHub repository, then connect that repository to a hosting platform that supports Python/FastAPI. Configure the start command as:
```bash
uvicorn backend.main:app --host 0.0.0.0 --port $PORT
```
Set the SMTP credentials, `SESSION_SECRET`, and `OTP_PEPPER` as private environment variables on the hosting platform. Once the host provisions HTTPS, set `COOKIE_SECURE=true`.

**Important:** `.gitignore` excludes `.env` and local database files. Do not force-add them. The included SQLite database is for local development; before using the public deployment for real business data, configure persistent database storage and backups. A managed PostgreSQL database is preferable for a production multi-user deployment. GitHub Pages alone cannot run this backend.

## Security notes
- Only addresses ending in `@gmail.com` are accepted.
- OTPs expire after five minutes, are stored as hashes, and are rate-limited.
- Passwords are stored using PBKDF2-HMAC-SHA256. Sessions use signed HttpOnly cookies.
- Account deletion requires the current password and removes that account's owned business records.
