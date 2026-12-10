from pathlib import Path
import sqlite3, os, re, secrets, hashlib, hmac, base64, json
import smtplib, ssl, time, logging
from email.message import EmailMessage
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from datetime import datetime, timezone

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO").upper())
logger = logging.getLogger("businez_pilot")

ROOT = Path(__file__).resolve().parent.parent

try:
    from dotenv import load_dotenv
    load_dotenv(ROOT / ".env")
except ImportError:
    pass

DATABASE = ROOT / "business.db"
app = FastAPI(title="BusineZ Pilot API", version="1.0.0")

SESSION_SECRET = os.getenv("SESSION_SECRET", "")
OTP_PEPPER = os.getenv("OTP_PEPPER", "")

SESSION_SECRET = SESSION_SECRET or secrets.token_urlsafe(48)
OTP_PEPPER = OTP_PEPPER or SESSION_SECRET

COOKIE_SECURE = os.getenv("COOKIE_SECURE", "false").lower() == "true"


# Serve the website and its logo from the same FastAPI application.
app.mount("/assets", StaticFiles(directory=ROOT / "assets"), name="assets")


class Product(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    category: str = Field(default="", max_length=80)
    quantity: int = Field(ge=0)
    price: float = Field(ge=0)


class Customer(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    phone: str = Field(default="", max_length=40)
    email: str = Field(default="", max_length=160)
    notes: str = Field(default="", max_length=1000)


class Sale(BaseModel):
    product_id: int = Field(gt=0)
    quantity: int = Field(gt=0)
    unit_price: float = Field(ge=0)
    customer_name: str = Field(default="", max_length=120)


def connect():
    con = sqlite3.connect(DATABASE)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    with connect() as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS products (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                category TEXT DEFAULT '',
                quantity INTEGER NOT NULL DEFAULT 0,
                price REAL NOT NULL DEFAULT 0
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS customers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL COLLATE NOCASE UNIQUE,
                phone TEXT DEFAULT '',
                email TEXT DEFAULT '',
                notes TEXT DEFAULT '',
                created_at TEXT NOT NULL
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS sales (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                product_id INTEGER NOT NULL,
                product_name TEXT NOT NULL,
                quantity INTEGER NOT NULL,
                unit_price REAL NOT NULL,
                total REAL NOT NULL,
                customer_name TEXT DEFAULT '',
                sold_at TEXT NOT NULL,
                FOREIGN KEY(product_id) REFERENCES products(id)
            )
        """)

        con.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        for table in ("products", "customers", "sales"):
            columns = {
                row[1]
                for row in con.execute(
                    f"PRAGMA table_info({table})"
                ).fetchall()
            }

            if "owner_id" not in columns:
                con.execute(
                    f"ALTER TABLE {table} ADD COLUMN owner_id INTEGER"
                )

        # Profile fields are added safely for older databases.
        user_columns = {
            row[1]
            for row in con.execute(
                "PRAGMA table_info(users)"
            ).fetchall()
        }

        for column, definition in (
            ("business_name", "TEXT NOT NULL DEFAULT ''"),
            ("business_type", "TEXT NOT NULL DEFAULT ''"),
            ("business_description", "TEXT NOT NULL DEFAULT ''")
        ):
            if column not in user_columns:
                con.execute(
                    f"ALTER TABLE users ADD COLUMN {column} {definition}"
                )

        con.execute("""
            CREATE TABLE IF NOT EXISTS email_otps (
                email TEXT PRIMARY KEY COLLATE NOCASE,
                code_hash TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                sent_at INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                verified_until INTEGER
            )
        """)


init_db()


EMAIL_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@gmail\.com$",
    re.I
)


class SendCode(BaseModel):
    email: str = Field(min_length=6, max_length=254)


class VerifyCode(BaseModel):
    email: str
    code: str = Field(min_length=6, max_length=6)


class Signup(BaseModel):
    name: str = Field(min_length=2, max_length=50)
    email: str
    business_name: str = Field(min_length=2, max_length=120)
    business_type: str = Field(min_length=2, max_length=80)
    business_description: str = Field(default="", max_length=500)
    password: str = Field(min_length=10, max_length=128)


class Login(BaseModel):
    email: str
    password: str = Field(min_length=1, max_length=128)


def normalize_email(value):
    email = value.strip().lower()

    if not EMAIL_RE.fullmatch(email) or ".." in email.split("@")[0]:
        raise HTTPException(
            status_code=422,
            detail="Enter a valid Gmail address ending in @gmail.com"
        )

    return email


def pw_hash(password, salt=None):
    salt = salt or secrets.token_bytes(16)

    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        310000
    )

    return (
        base64.urlsafe_b64encode(salt).decode()
        + "."
        + base64.urlsafe_b64encode(digest).decode()
    )


def pw_check(password, stored):
    try:
        a, b = stored.split(".")
        salt = base64.urlsafe_b64decode(a)
        expected = base64.urlsafe_b64decode(b)

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt,
            310000
        )

        return hmac.compare_digest(actual, expected)

    except Exception:
        return False


def make_session(user):
    payload = {
        "uid": user["id"],
        "exp": int(time.time()) + 60 * 60 * 24 * 7
    }

    raw = base64.urlsafe_b64encode(
        json.dumps(
            payload,
            separators=(",", ":")
        ).encode()
    ).decode().rstrip("=")

    sig = hmac.new(
        SESSION_SECRET.encode(),
        raw.encode(),
        hashlib.sha256
    ).hexdigest()

    return raw + "." + sig


def read_session(token):
    try:
        raw, sig = token.split(".", 1)

        expected = hmac.new(
            SESSION_SECRET.encode(),
            raw.encode(),
            hashlib.sha256
        ).hexdigest()

        if not hmac.compare_digest(sig, expected):
            return None

        payload = json.loads(
            base64.urlsafe_b64decode(
                raw + "=" * ((4 - len(raw) % 4) % 4)
            )
        )

        if payload["exp"] < time.time():
            return None

        with connect() as con:
            return con.execute(
                "SELECT id,name,email FROM users WHERE id=?",
                (payload["uid"],)
            ).fetchone()

    except Exception:
        return None


# =========================================================
# EMAIL OTP - IMPROVED SMTP ERROR LOGGING
# =========================================================

def send_email_code(email, code):
    """Send an OTP and log a useful, secret-safe diagnostic."""

    host = os.getenv("SMTP_HOST", "smtp.gmail.com").strip()
    sender = os.getenv("SMTP_USERNAME", "").strip()
    password = os.getenv("SMTP_APP_PASSWORD", "")
    port_text = os.getenv("SMTP_PORT", "587").strip()

    if not sender or not password:
        logger.error(
            "SMTP is not configured: SMTP_USERNAME or "
            "SMTP_APP_PASSWORD is missing."
        )

        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured. "
                   "Check the SMTP environment variables."
        )

    try:
        port = int(port_text)

        if not (1 <= port <= 65535):
            raise ValueError("SMTP_PORT is outside the valid port range.")

    except (TypeError, ValueError):
        logger.error(
            "SMTP configuration error: SMTP_PORT must be a valid port number."
        )

        raise HTTPException(
            status_code=503,
            detail="Email delivery is not configured correctly."
        )

    msg = EmailMessage()
    msg["Subject"] = "Your BusineZ Pilot verification code"
    msg["From"] = sender
    msg["To"] = email

    msg.set_content(
        f"Your BusineZ Pilot verification code is {code}. "
        "It expires in 5 minutes. "
        "If you did not request this, ignore this email."
    )

    phase = "connecting"

    try:
        # Port 465 uses direct SSL.
        if port == 465:
            with smtplib.SMTP_SSL(
                host,
                port,
                timeout=25,
                context=ssl.create_default_context()
            ) as server:

                phase = "authenticating"
                server.login(sender, password)

                phase = "sending"
                server.send_message(msg)

        # Port 587 uses STARTTLS.
        else:
            with smtplib.SMTP(
                host,
                port,
                timeout=25
            ) as server:

                phase = "starting TLS"
                server.ehlo()

                server.starttls(
                    context=ssl.create_default_context()
                )

                server.ehlo()

                phase = "authenticating"
                server.login(sender, password)

                phase = "sending"
                server.send_message(msg)

        logger.info(
            "Verification email sent successfully using SMTP host %s on port %s.",
            host,
            port
        )

    except Exception as exc:

        # Never write OTP, recipient address, sender address,
        # or password to logs.
        safe_message = str(exc)

        for secret_value in (password, sender, email, code):
            if secret_value:
                safe_message = safe_message.replace(
                    secret_value,
                    "[REDACTED]"
                )

        safe_message = (
            safe_message[:300]
            or "No additional error details."
        )

        logger.error(
            "SMTP delivery failed during %s. "
            "Error type: %s. Details: %s",
            phase,
            type(exc).__name__,
            safe_message
        )

        raise HTTPException(
            status_code=502,
            detail="Could not send the verification email. "
                   "Check the server logs for the SMTP diagnostic."
        )


# =========================================================
# AUTHENTICATION MIDDLEWARE
# =========================================================

@app.middleware("http")
async def protect_business_api(request: Request, call_next):

    path = request.url.path

    public = (
        path in (
            "/api",
            "/api/auth/send-code",
            "/api/auth/verify-code",
            "/api/auth/signup",
            "/api/auth/login",
            "/api/auth/me",
            "/api/auth/logout"
        )
    )

    if path.startswith("/api/") and not public:

        user = read_session(
            request.cookies.get("bz_session", "")
        )

        if not user:
            return JSONResponse(
                {"detail": "Please log in to continue."},
                status_code=401
            )

        request.state.user = user

    return await call_next(request)


# =========================================================
# REGISTRATION AND LOGIN
# =========================================================

@app.post("/api/auth/send-code")
def auth_send_code(data: SendCode):

    email = normalize_email(data.email)
    now = int(time.time())

    with connect() as con:

        if con.execute(
            "SELECT 1 FROM users WHERE email=?",
            (email,)
        ).fetchone():

            raise HTTPException(
                409,
                "This Gmail is already registered. Please log in."
            )

        old = con.execute(
            "SELECT sent_at FROM email_otps WHERE email=?",
            (email,)
        ).fetchone()

        if old and now - old["sent_at"] < 60:
            raise HTTPException(
                429,
                "Please wait 60 seconds before requesting another code."
            )

    code = f"{secrets.randbelow(1000000):06d}"

    send_email_code(email, code)

    digest = hashlib.sha256(
        (OTP_PEPPER + email + code).encode()
    ).hexdigest()

    with connect() as con:

        con.execute("""
            INSERT INTO email_otps
            (email,code_hash,expires_at,sent_at,attempts,verified_until)
            VALUES(?,?,?,?,0,NULL)

            ON CONFLICT(email) DO UPDATE SET
                code_hash=excluded.code_hash,
                expires_at=excluded.expires_at,
                sent_at=excluded.sent_at,
                attempts=0,
                verified_until=NULL
        """, (
            email,
            digest,
            now + 300,
            now
        ))

    return {
        "message": "Verification code sent. Check your Gmail inbox."
    }


@app.post("/api/auth/verify-code")
def auth_verify_code(data: VerifyCode):

    email = normalize_email(data.email)
    now = int(time.time())

    with connect() as con:

        row = con.execute(
            "SELECT * FROM email_otps WHERE email=?",
            (email,)
        ).fetchone()

        if not row or row["expires_at"] < now:
            raise HTTPException(
                400,
                "Code expired. Request a new one."
            )

        if row["attempts"] >= 5:
            raise HTTPException(
                429,
                "Too many incorrect attempts. Request a new code."
            )

        digest = hashlib.sha256(
            (OTP_PEPPER + email + data.code).encode()
        ).hexdigest()

        if not hmac.compare_digest(
            digest,
            row["code_hash"]
        ):

            con.execute(
                "UPDATE email_otps SET attempts=attempts+1 WHERE email=?",
                (email,)
            )

            con.commit()

            raise HTTPException(
                400,
                "Incorrect verification code."
            )

        con.execute(
            "UPDATE email_otps SET verified_until=? WHERE email=?",
            (now + 600, email)
        )

    return {
        "message": "Gmail verified. Complete your account registration."
    }


@app.post("/api/auth/signup")
def auth_signup(data: Signup, response: JSONResponse):

    email = normalize_email(data.email)
    now = int(time.time())

    with connect() as con:

        otp = con.execute(
            "SELECT verified_until FROM email_otps WHERE email=?",
            (email,)
        ).fetchone()

        if (
            not otp
            or not otp["verified_until"]
            or otp["verified_until"] < now
        ):

            raise HTTPException(
                403,
                "Verify your Gmail address before signing up."
            )

        try:

            cur = con.execute("""
                INSERT INTO users(
                    name,
                    email,
                    password_hash,
                    created_at,
                    business_name,
                    business_type,
                    business_description
                )
                VALUES(?,?,?,?,?,?,?)
            """, (
                data.name.strip(),
                email,
                pw_hash(data.password),
                datetime.now(timezone.utc).isoformat(timespec="seconds"),
                data.business_name.strip(),
                data.business_type.strip(),
                data.business_description.strip()
            ))

        except sqlite3.IntegrityError:

            raise HTTPException(
                409,
                "This Gmail is already registered. Please log in."
            )

        con.execute(
            "DELETE FROM email_otps WHERE email=?",
            (email,)
        )

        if con.execute(
            "SELECT COUNT(*) FROM users"
        ).fetchone()[0] == 1:

            for table in ("products", "customers", "sales"):

                con.execute(
                    f"UPDATE {table} SET owner_id=? WHERE owner_id IS NULL",
                    (cur.lastrowid,)
                )

        user = con.execute("""
            SELECT id,name,email,business_name,
                   business_type,business_description
            FROM users
            WHERE id=?
        """, (cur.lastrowid,)).fetchone()

    response.set_cookie(
        "bz_session",
        make_session(user),
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=604800,
        path="/"
    )

    return dict(user)


@app.post("/api/auth/login")
def auth_login(data: Login, response: JSONResponse):

    email = normalize_email(data.email)

    with connect() as con:

        user = con.execute(
            "SELECT * FROM users WHERE email=?",
            (email,)
        ).fetchone()

    if not user or not pw_check(
        data.password,
        user["password_hash"]
    ):

        raise HTTPException(
            401,
            "Incorrect Gmail or password."
        )

    response.set_cookie(
        "bz_session",
        make_session(user),
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="lax",
        max_age=604800,
        path="/"
    )

    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        "business_name": user["business_name"],
        "business_type": user["business_type"],
        "business_description": user["business_description"]
    }


@app.get("/api/auth/me")
def auth_me(request: Request):

    user = read_session(
        request.cookies.get("bz_session", "")
    )

    if not user:
        raise HTTPException(
            401,
            "Not logged in"
        )

    with connect() as con:

        profile = con.execute("""
            SELECT business_name,business_type,business_description
            FROM users
            WHERE id=?
        """, (user["id"],)).fetchone()

    return {
        "id": user["id"],
        "name": user["name"],
        "email": user["email"],
        **dict(profile)
    }


# =========================================================
# ACCOUNT MANAGEMENT
# =========================================================

class AccountProfile(BaseModel):
    name: str = Field(min_length=2, max_length=50)
    business_name: str = Field(min_length=2, max_length=120)
    business_type: str = Field(min_length=2, max_length=80)
    business_description: str = Field(default="", max_length=500)


class AccountEmailSend(BaseModel):
    email: str = Field(min_length=6, max_length=254)


class AccountEmailVerify(BaseModel):
    email: str = Field(min_length=6, max_length=254)
    code: str = Field(min_length=6, max_length=6)


class AccountPassword(BaseModel):
    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=10, max_length=128)


class AccountDelete(BaseModel):
    password: str = Field(min_length=1, max_length=128)


@app.get("/api/account")
def account_get(request: Request):

    with connect() as con:

        row = con.execute("""
            SELECT name,email,business_name,
                   business_type,business_description
            FROM users
            WHERE id=?
        """, (request.state.user["id"],)).fetchone()

    if not row:
        raise HTTPException(
            404,
            "Account not found."
        )

    return dict(row)


@app.patch("/api/account/profile")
def account_update_profile(
    data: AccountProfile,
    request: Request
):

    with connect() as con:

        con.execute("""
            UPDATE users
            SET name=?,
                business_name=?,
                business_type=?,
                business_description=?
            WHERE id=?
        """, (
            data.name.strip(),
            data.business_name.strip(),
            data.business_type.strip(),
            data.business_description.strip(),
            request.state.user["id"]
        ))

        row = con.execute("""
            SELECT name,email,business_name,
                   business_type,business_description
            FROM users
            WHERE id=?
        """, (request.state.user["id"],)).fetchone()

    return dict(row)


@app.post("/api/account/email/send-code")
def account_email_send(
    data: AccountEmailSend,
    request: Request
):

    email = normalize_email(data.email)
    uid = request.state.user["id"]
    now = int(time.time())

    with connect() as con:

        current = con.execute(
            "SELECT email FROM users WHERE id=?",
            (uid,)
        ).fetchone()

        if current and current["email"].lower() == email:
            raise HTTPException(
                400,
                "This is already your current Gmail address."
            )

        if con.execute(
            "SELECT 1 FROM users WHERE email=? AND id<>?",
            (email, uid)
        ).fetchone():

            raise HTTPException(
                409,
                "This Gmail is already linked to another account."
            )

        old = con.execute(
            "SELECT sent_at FROM email_otps WHERE email=?",
            (email,)
        ).fetchone()

        if old and now - old["sent_at"] < 60:
            raise HTTPException(
                429,
                "Please wait 60 seconds before requesting another code."
            )

    code = f"{secrets.randbelow(1000000):06d}"

    send_email_code(email, code)

    digest = hashlib.sha256(
        (OTP_PEPPER + email + code).encode()
    ).hexdigest()

    with connect() as con:

        con.execute("""
            INSERT INTO email_otps
            (email,code_hash,expires_at,sent_at,attempts,verified_until)
            VALUES(?,?,?,?,0,NULL)

            ON CONFLICT(email) DO UPDATE SET
                code_hash=excluded.code_hash,
                expires_at=excluded.expires_at,
                sent_at=excluded.sent_at,
                attempts=0,
                verified_until=NULL
        """, (
            email,
            digest,
            now + 300,
            now
        ))

    return {
        "message": "Verification code sent to the new Gmail address."
    }


@app.post("/api/account/email/verify-code")
def account_email_verify(
    data: AccountEmailVerify,
    request: Request
):

    email = normalize_email(data.email)
    uid = request.state.user["id"]
    now = int(time.time())

    with connect() as con:

        row = con.execute(
            "SELECT * FROM email_otps WHERE email=?",
            (email,)
        ).fetchone()

        if not row or row["expires_at"] < now:
            raise HTTPException(
                400,
                "Code expired. Request a new one."
            )

        if row["attempts"] >= 5:
            raise HTTPException(
                429,
                "Too many incorrect attempts. Request a new code."
            )

        digest = hashlib.sha256(
            (OTP_PEPPER + email + data.code).encode()
        ).hexdigest()

        if not hmac.compare_digest(
            digest,
            row["code_hash"]
        ):

            con.execute(
                "UPDATE email_otps SET attempts=attempts+1 WHERE email=?",
                (email,)
            )

            con.commit()

            raise HTTPException(
                400,
                "Incorrect verification code."
            )

        if con.execute(
            "SELECT 1 FROM users WHERE email=? AND id<>?",
            (email, uid)
        ).fetchone():

            raise HTTPException(
                409,
                "This Gmail is already linked to another account."
            )

        con.execute(
            "UPDATE users SET email=? WHERE id=?",
            (email, uid)
        )

        con.execute(
            "DELETE FROM email_otps WHERE email=?",
            (email,)
        )

        user = con.execute("""
            SELECT name,email,business_name,
                   business_type,business_description
            FROM users
            WHERE id=?
        """, (uid,)).fetchone()

    return {
        "message": "Gmail address updated successfully.",
        **dict(user)
    }


@app.post("/api/account/password")
def account_update_password(
    data: AccountPassword,
    request: Request
):

    uid = request.state.user["id"]

    with connect() as con:

        row = con.execute(
            "SELECT password_hash FROM users WHERE id=?",
            (uid,)
        ).fetchone()

        if not row or not pw_check(
            data.current_password,
            row["password_hash"]
        ):

            raise HTTPException(
                400,
                "Current password is incorrect."
            )

        con.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (pw_hash(data.new_password), uid)
        )

    return {
        "message": "Password updated successfully."
    }


@app.post("/api/account/delete")
def account_delete(
    data: AccountDelete,
    request: Request,
    response: Response
):

    """Permanently remove the signed-in account and its business records."""

    uid = request.state.user["id"]

    with connect() as con:

        con.execute("BEGIN IMMEDIATE")

        row = con.execute(
            "SELECT id,email,password_hash FROM users WHERE id=?",
            (uid,)
        ).fetchone()

        if not row or not pw_check(
            data.password,
            row["password_hash"]
        ):

            raise HTTPException(
                400,
                "Current password is incorrect. Account was not deleted."
            )

        con.execute(
            "DELETE FROM sales WHERE owner_id=?",
            (uid,)
        )

        con.execute(
            "DELETE FROM customers WHERE owner_id=?",
            (uid,)
        )

        con.execute(
            "DELETE FROM products WHERE owner_id=?",
            (uid,)
        )

        con.execute(
            "DELETE FROM email_otps WHERE email=?",
            (row["email"],)
        )

        con.execute(
            "DELETE FROM users WHERE id=?",
            (uid,)
        )

    response.delete_cookie(
        "bz_session",
        path="/",
        httponly=True,
        samesite="lax"
    )

    return {
        "message": "Account and associated business records deleted successfully."
    }


@app.post("/api/auth/logout")
def auth_logout(response: JSONResponse):

    response.delete_cookie(
        "bz_session",
        path="/"
    )

    return {
        "message": "Logged out"
    }


# =========================================================
# WEBSITE AND API HOME
# =========================================================

@app.get("/")
def website():
    return FileResponse(ROOT / "index.html")


@app.get("/api")
def api_home():
    return {
        "message": "BusineZ Pilot API is running"
    }


# =========================================================
# PRODUCTS
# =========================================================

@app.get("/api/products")
def get_products(request: Request):

    with connect() as con:

        rows = con.execute("""
            SELECT id,name,category,quantity,price
            FROM products
            WHERE owner_id=?
            ORDER BY id DESC
        """, (request.state.user["id"],)).fetchall()

    return [dict(row) for row in rows]


@app.post("/api/products", status_code=201)
def add_product(
    product: Product,
    request: Request
):

    name = product.name.strip()

    if not name:
        raise HTTPException(
            status_code=422,
            detail="Product name cannot be empty"
        )

    with connect() as con:

        cur = con.execute("""
            INSERT INTO products
            (name,category,quantity,price,owner_id)
            VALUES(?,?,?,?,?)
        """, (
            name,
            product.category.strip(),
            product.quantity,
            product.price,
            request.state.user["id"]
        ))

        product_id = cur.lastrowid

    return {
        "message": "Product added successfully",
        "id": product_id
    }


@app.delete("/api/products/{product_id}")
def delete_product(
    product_id: int,
    request: Request
):

    with connect() as con:

        cur = con.execute(
            "DELETE FROM products WHERE id=? AND owner_id=?",
            (product_id, request.state.user["id"])
        )

        if cur.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Product not found"
            )

    return {
        "message": "Product deleted successfully"
    }


# =========================================================
# DASHBOARD
# =========================================================

@app.get("/api/dashboard")
def dashboard(request: Request):

    with connect() as con:

        row = con.execute("""
            SELECT
                COUNT(*) AS product_count,
                COALESCE(SUM(quantity),0) AS units_in_stock,
                COALESCE(SUM(quantity*price),0) AS inventory_value,
                COALESCE(
                    SUM(CASE WHEN quantity<=5 THEN 1 ELSE 0 END),
                    0
                ) AS low_stock_count
            FROM products
            WHERE owner_id=?
        """, (request.state.user["id"],)).fetchone()

    return dict(row)


# =========================================================
# CUSTOMERS
# =========================================================

@app.get("/api/customers")
def get_customers(request: Request):

    with connect() as con:

        rows = con.execute("""
            SELECT
                c.id,
                c.name,
                c.phone,
                c.email,
                c.notes,
                c.created_at,
                COUNT(s.id) AS sales_count,
                COALESCE(SUM(s.total),0) AS total_spent
            FROM customers c

            LEFT JOIN sales s
                ON LOWER(TRIM(s.customer_name))
                   = LOWER(TRIM(c.name))
                AND s.owner_id=c.owner_id

            WHERE c.owner_id=?

            GROUP BY c.id
            ORDER BY c.id DESC
        """, (request.state.user["id"],)).fetchall()

    return [dict(row) for row in rows]


@app.post("/api/customers", status_code=201)
def add_customer(
    customer: Customer,
    request: Request
):

    name = customer.name.strip()

    if not name:
        raise HTTPException(
            status_code=422,
            detail="Customer name cannot be empty"
        )

    created_at = datetime.now(
        timezone.utc
    ).isoformat(timespec="seconds")

    try:

        with connect() as con:

            cur = con.execute("""
                INSERT INTO customers
                (name,phone,email,notes,created_at,owner_id)
                VALUES(?,?,?,?,?,?)
            """, (
                name,
                customer.phone.strip(),
                customer.email.strip(),
                customer.notes.strip(),
                created_at,
                request.state.user["id"]
            ))

            customer_id = cur.lastrowid

    except sqlite3.IntegrityError:

        raise HTTPException(
            status_code=409,
            detail="A customer with this name already exists"
        )

    return {
        "message": "Customer added successfully",
        "id": customer_id
    }


@app.delete("/api/customers/{customer_id}")
def delete_customer(
    customer_id: int,
    request: Request
):

    with connect() as con:

        cur = con.execute(
            "DELETE FROM customers WHERE id=? AND owner_id=?",
            (customer_id, request.state.user["id"])
        )

        if cur.rowcount == 0:
            raise HTTPException(
                status_code=404,
                detail="Customer not found"
            )

    return {
        "message": "Customer deleted successfully"
    }


# =========================================================
# SALES
# =========================================================

@app.get("/api/sales")
def get_sales(request: Request):

    with connect() as con:

        rows = con.execute("""
            SELECT
                id,
                product_id,
                product_name,
                quantity,
                unit_price,
                total,
                customer_name,
                sold_at
            FROM sales
            WHERE owner_id=?
            ORDER BY id DESC
        """, (request.state.user["id"],)).fetchall()

    return [dict(row) for row in rows]


@app.get("/api/sales/summary")
def sales_summary(request: Request):

    with connect() as con:

        row = con.execute("""
            SELECT
                COUNT(*) AS order_count,
                COALESCE(SUM(quantity),0) AS units_sold,
                COALESCE(SUM(total),0) AS total_revenue
            FROM sales
            WHERE owner_id=?
        """, (request.state.user["id"],)).fetchone()

    return dict(row)


@app.post("/api/sales", status_code=201)
def create_sale(
    sale: Sale,
    request: Request
):

    with connect() as con:

        # A single transaction keeps stock and sales history in sync.
        con.execute("BEGIN IMMEDIATE")

        product = con.execute("""
            SELECT id,name,quantity
            FROM products
            WHERE id=? AND owner_id=?
        """, (
            sale.product_id,
            request.state.user["id"]
        )).fetchone()

        if product is None:
            raise HTTPException(
                status_code=404,
                detail="Product not found"
            )

        if sale.quantity > product["quantity"]:
            raise HTTPException(
                status_code=400,
                detail=(
                    f"Not enough stock. Available quantity: "
                    f"{product['quantity']}"
                )
            )

        total = round(
            sale.quantity * sale.unit_price,
            2
        )

        sold_at = datetime.now(
            timezone.utc
        ).isoformat(timespec="seconds")

        con.execute("""
            UPDATE products
            SET quantity=quantity-?
            WHERE id=? AND owner_id=?
        """, (
            sale.quantity,
            sale.product_id,
            request.state.user["id"]
        ))

        cur = con.execute("""
            INSERT INTO sales
            (
                product_id,
                product_name,
                quantity,
                unit_price,
                total,
                customer_name,
                sold_at,
                owner_id
            )
            VALUES(?,?,?,?,?,?,?,?)
        """, (
            sale.product_id,
            product["name"],
            sale.quantity,
            sale.unit_price,
            total,
            sale.customer_name.strip(),
            sold_at,
            request.state.user["id"]
        ))

        sale_id = cur.lastrowid

    return {
        "message": "Sale recorded and inventory updated successfully",
        "id": sale_id,
        "total": total,
        "remaining_stock": product["quantity"] - sale.quantity
    }


# =========================================================
# BUSINESS REPORTS
# =========================================================

@app.get("/api/reports")
def business_reports(request: Request):

    with connect() as con:

        summary = con.execute("""
            SELECT
                COUNT(*) AS sales_count,
                COALESCE(SUM(quantity),0) AS units_sold,
                COALESCE(SUM(total),0) AS total_revenue,
                COALESCE(AVG(total),0) AS average_sale
            FROM sales
            WHERE owner_id=?
        """, (request.state.user["id"],)).fetchone()

        monthly = con.execute("""
            SELECT
                strftime('%Y-%m',sold_at) AS month,
                COALESCE(SUM(total),0) AS revenue,
                COUNT(*) AS sales_count
            FROM sales
            WHERE owner_id=?
              AND sold_at >= date('now','start of month','-5 months')
            GROUP BY strftime('%Y-%m',sold_at)
            ORDER BY month
        """, (request.state.user["id"],)).fetchall()

        best_products = con.execute("""
            SELECT
                product_name AS name,
                SUM(quantity) AS units_sold,
                SUM(total) AS revenue
            FROM sales
            WHERE owner_id=?
            GROUP BY product_name
            ORDER BY units_sold DESC,revenue DESC
            LIMIT 5
        """, (request.state.user["id"],)).fetchall()

        top_customers = con.execute("""
            SELECT
                customer_name AS name,
                COUNT(*) AS sales_count,
                SUM(total) AS total_spent
            FROM sales
            WHERE owner_id=?
              AND TRIM(COALESCE(customer_name,'')) <> ''
            GROUP BY LOWER(TRIM(customer_name))
            ORDER BY total_spent DESC
            LIMIT 5
        """, (request.state.user["id"],)).fetchall()

        inventory = con.execute("""
            SELECT
                COUNT(*) AS product_count,
                COALESCE(SUM(quantity),0) AS units_in_stock,
                COALESCE(SUM(quantity*price),0) AS inventory_value
            FROM products
            WHERE owner_id=?
        """, (request.state.user["id"],)).fetchone()

    return {
        "summary": dict(summary),
        "monthly_revenue": [dict(row) for row in monthly],
        "best_products": [dict(row) for row in best_products],
        "top_customers": [dict(row) for row in top_customers],
        "inventory": dict(inventory)
    }