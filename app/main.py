import hashlib # SHA-256 hashing so raw session tokens are never stored in PostgreSQL
import json # serializes/deserializes structured analysis JSON between form posts and DB
import logging # configures application-wide logging
import os # reads environment variables (COOKIE_SECURE, VLLM_MODEL)
import secrets # cryptographically secure random token generation and timing-safe comparison
from datetime import datetime, timedelta, timezone  # session expiration timestamps
import bcrypt # verifies user passwords against stored bcrypt hashes
from fastapi import FastAPI, File, Form, Request, UploadFile  # core FastAPI web primitives
from fastapi.responses import HTMLResponse, RedirectResponse    # HTML page and HTTP 303 redirect responses
from fastapi.templating import Jinja2Templates  # renders Jinja2 templates from app/templates/
from psycopg.errors import UniqueViolation  # catches duplicate username errors cleanly
from psycopg.types.json import Jsonb # adapts Python dicts into PostgreSQL JSONB columns
from .database import init_schema, q # database schema initializer and SQL query helper
from .llm import analyze_alert  # private vLLM inference + guardrails function
from .vuln_csv import enrich_with_kev, parse_uploaded_csv  # IOC + CISA KEV / NVD enrichment helpers

logging.basicConfig(level=logging.INFO) # enable INFO-level logs in Docker stdout
app = FastAPI(title="CSC510Triage") # create the FastAPI application instance
templates = Jinja2Templates(directory="app/templates")  # point Jinja2 to our HTML templates folder

COOKIE_NAME = "csc510_session" # name of the HttpOnly browser session cookie
SESSION_TTL = timedelta(hours=12) # sessions expire automatically after 12 hours
MAX_ALERT_CHARS = 6000  # input cap keeping prompts safely inside model context window

# precomputed bcrypt hash checked on unknown usernames to prevent username enumeration via timing
DUMMY_HASH = bcrypt.hashpw(b"dummy-timing-guard", bcrypt.gensalt()).decode("utf-8")


def _hash_token(tok: str) -> str:
    """Hash a raw cookie session token with SHA-256 before database lookup/storage."""
    return hashlib.sha256(tok.encode("utf-8")).hexdigest()


def get_current_user(request: Request) -> dict | None:
    """Validate the session cookie against PostgreSQL on every request for immediate revocation."""
    tok = request.cookies.get(COOKIE_NAME) # read session cookie from incoming request
    if not tok: # return None immediately if user has no cookie
        return None
    # join sessions and users; succeeds only if token hash matches, is unexpired, and user still exists
    return q(
        """SELECT u.id, u.username, u.role, s.csrf
           FROM sessions s JOIN users u ON u.id = s.user_id
           WHERE s.token_hash = %s AND s.expires_at > now()""",
        (_hash_token(tok),),
        one=True,
    )


def valid_csrf(user: dict, form_csrf: str) -> bool:
    """Verify submitted form CSRF token against the user's active session CSRF token."""
    return bool(form_csrf) and secrets.compare_digest(user["csrf"], form_csrf)


@app.on_event("startup")
def on_startup() -> None:
    """Create PostgreSQL tables automatically when the FastAPI container boots."""
    init_schema()


@app.get("/healthz")
def healthz() -> str:
    """Lightweight healthcheck endpoint returning 'ok'."""
    return "ok"


@app.get("/", response_class=HTMLResponse)
def root(request: Request):
    """Redirect authenticated users to /dashboard and unauthenticated visitors to /login."""
    user = get_current_user(request)
    return RedirectResponse("/dashboard" if user else "/login", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    """Render the login form (or redirect to /dashboard if already signed in)."""
    if get_current_user(request):
        return RedirectResponse("/dashboard", status_code=303)
    return templates.TemplateResponse("login.html", {"request": request, "user": None, "error": None})


@app.post("/login", response_class=HTMLResponse)
def login_submit(request: Request, username: str = Form(...), password: str = Form(...)):
    """Authenticate credentials, create a server-side session, and set an HttpOnly cookie."""
    u = q("SELECT * FROM users WHERE username = %s", (username.strip(),), one=True)  # lookup user
    target_hash = u["password_hash"] if u else DUMMY_HASH  # always run bcrypt even if user doesn't exist
    ok = bcrypt.checkpw(password.encode("utf-8"), target_hash.encode("utf-8"))

    if not (u and ok):  # return generic error on either bad username or bad password
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "user": None, "error": "Invalid username or password."},
            status_code=401,
        )

    tok = secrets.token_urlsafe(32) # generate 256-bit random session token for the cookie
    csrf = secrets.token_urlsafe(24) # generate 192-bit random CSRF token for forms
    q(
        "INSERT INTO sessions (token_hash, user_id, csrf, expires_at) VALUES (%s, %s, %s, %s)",
        (_hash_token(tok), u["id"], csrf, datetime.now(timezone.utc) + SESSION_TTL),
    )

    resp = RedirectResponse("/dashboard", status_code=303)  # redirect to analyst workspace
    resp.set_cookie(
        COOKIE_NAME,
        tok,
        httponly=True, # blocks JavaScript (XSS) from reading the session cookie
        samesite="lax",  # protects against cross-site cookie attachment
        secure=os.environ.get("COOKIE_SECURE") == "1",  # require HTTPS when COOKIE_SECURE=1
        max_age=int(SESSION_TTL.total_seconds()),
    )
    return resp


@app.post("/logout")
def logout(request: Request, csrf_token: str = Form("")):
    """Delete the session row from PostgreSQL and clear the browser cookie."""
    user = get_current_user(request)
    if user and valid_csrf(user, csrf_token):
        tok = request.cookies.get(COOKIE_NAME, "")
        if tok:
            q("DELETE FROM sessions WHERE token_hash = %s", (_hash_token(tok),))
    resp = RedirectResponse("/login", status_code=303)
    resp.delete_cookie(COOKIE_NAME)
    return resp


def _load_reports(user_id: int) -> list[dict]:
    """Fetch only the saved triage reports belonging to the currently logged-in analyst."""
    return q(
        """SELECT id, title, alert_text, analysis, disposition, analyst_notes, model, latency_ms, created_at
           FROM triages WHERE user_id = %s ORDER BY id DESC""",
        (user_id,),
    )


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(request: Request):
    """Render the main SOC triage workspace and list the analyst's saved reports."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "user": user,
            "reports": _load_reports(user["id"]),
            "draft_logs": "",
            "draft_analysis": None,
            "draft_analysis_json": "",
            "model_name": os.environ.get("VLLM_MODEL", "Qwen/Qwen3-0.6B"),
            "latency_ms": None,
            "error": None,
        },
    )


@app.post("/analyze", response_class=HTMLResponse)
async def analyze(
    request: Request,
    csrf_token: str = Form(...),
    raw_logs: str = Form(""),
    vuln_csv: UploadFile | None = File(None),
):
    """Enrich pasted logs + optional CSV with IOCs/KEV/NVD and run private vLLM triage."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not valid_csrf(user, csrf_token):
        return HTMLResponse("Invalid CSRF token", status_code=403)

    text = raw_logs.strip()[:MAX_ALERT_CHARS]  # trim and enforce max prompt character cap
    csv_bytes = await vuln_csv.read() if (vuln_csv and vuln_csv.filename) else b""
    uploaded_rows = parse_uploaded_csv(csv_bytes)  # parse optional scanner CSV rows

    # require at least 20 characters of logs or a valid uploaded CSV file
    if len(text) < 20 and not uploaded_rows:
        return templates.TemplateResponse(
            "dashboard.html",
            {
                "request": request,
                "user": user,
                "reports": _load_reports(user["id"]),
                "draft_logs": text,
                "draft_analysis": None,
                "draft_analysis_json": "",
                "model_name": os.environ.get("VLLM_MODEL", "Qwen/Qwen3-0.6B"),
                "latency_ms": None,
                "error": "Paste at least 20 characters of log text or upload a scanner CSV.",
            },
            status_code=400,
        )

    # run deterministic IOC extraction + CISA KEV CSV 
    enrichment_block, iocs = enrich_with_kev(text, uploaded_rows)
    try:
        analysis, latency_ms = await analyze_alert(text, enrichment_block, iocs)
        err = None
    except Exception as exc:
        logging.error("vLLM inference error: %s", exc)
        analysis, latency_ms = None, None
        err = "Private vLLM inference server is unreachable or still loading the model. Check docker logs csc510_vllm."

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "user": user,
            "reports": _load_reports(user["id"]),
            "draft_logs": text,
            "draft_analysis": analysis,
            "draft_analysis_json": json.dumps(analysis) if analysis else "",
            "model_name": os.environ.get("VLLM_MODEL", "Qwen/Qwen3-0.6B"),
            "latency_ms": latency_ms,
            "error": err,
        },
    )


@app.post("/save")
def save_triage(
    request: Request,
    csrf_token: str = Form(...),
    title: str = Form(...),
    raw_logs: str = Form(...),
    analysis_json: str = Form(...),
    disposition: str = Form(...),
    analyst_notes: str = Form(""),
    model_name: str = Form(""),
    latency_ms: int = Form(0),
):
    """Persist the completed AI triage report, disposition, and analyst notes in PostgreSQL."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if not valid_csrf(user, csrf_token):
        return HTMLResponse("Invalid CSRF token", status_code=403)
    if disposition not in ("benign", "investigate", "escalate"):
        return HTMLResponse("Invalid disposition", status_code=400)

    # owner user_id comes strictly from the authenticated session, never from form input
    q(
        """INSERT INTO triages (user_id, title, alert_text, analysis, disposition, analyst_notes, model, latency_ms)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
        (
            user["id"],
            title.strip()[:120] or "Untitled Triage",
            raw_logs[:MAX_ALERT_CHARS],
            Jsonb(json.loads(analysis_json)),
            disposition,
            analyst_notes[:4000],
            model_name[:120],
            latency_ms,
        ),
    )
    return RedirectResponse("/dashboard", status_code=303)


@app.get("/admin", response_class=HTMLResponse)
def admin_panel(request: Request):
    """Render the admin-only user provisioning dashboard (enforces role == 'admin')."""
    user = get_current_user(request)
    if not user:
        return RedirectResponse("/login", status_code=303)
    if user["role"] != "admin":
        return HTMLResponse("Forbidden: Admin access required.", status_code=403)

    users = q("SELECT id, username, role, created_at FROM users ORDER BY id")
    return templates.TemplateResponse(
        "admin.html", {"request": request, "user": user, "users": users, "message": None, "error": None}
    )


@app.post("/admin/users/create", response_class=HTMLResponse)
def admin_create_user(
    request: Request,
    csrf_token: str = Form(...),
    username: str = Form(...),
    password: str = Form(...),
):
    """Allow admins to provision new regular analyst ('user') accounts."""
    user = get_current_user(request)
    if not user or user["role"] != "admin":
        return HTMLResponse("Forbidden", status_code=403)
    if not valid_csrf(user, csrf_token):
        return HTMLResponse("Invalid CSRF token", status_code=403)

    name = username.strip()
    err, msg = None, None
    if not (3 <= len(name) <= 40) or len(password) < 10:
        err = "Username must be 3-40 chars and password at least 10 chars."
    else:
        pw_hash = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        try:
            q("INSERT INTO users (username, password_hash, role) VALUES (%s, %s, 'user')", (name, pw_hash))
            msg = f"Analyst account '{name}' created."
        except UniqueViolation:
            err = f"Username '{name}' is already taken."

    users = q("SELECT id, username, role, created_at FROM users ORDER BY id")
    return templates.TemplateResponse(
        "admin.html", {"request": request, "user": user, "users": users, "message": msg, "error": err}
    )


@app.post("/admin/users/{uid}/delete")
def admin_delete_user(request: Request, uid: int, csrf_token: str = Form(...)):
    """Delete a regular user account (cascades immediately to their sessions and reports)."""
    user = get_current_user(request)
    if not user or user["role"] != "admin":
        return HTMLResponse("Forbidden", status_code=403)
    if not valid_csrf(user, csrf_token):
        return HTMLResponse("Invalid CSRF token", status_code=403)

    target = q("SELECT role FROM users WHERE id = %s", (uid,), one=True)
    if target and target["role"] != "admin":  # protect the admin account from deletion
        q("DELETE FROM users WHERE id = %s", (uid,))
    return RedirectResponse("/admin", status_code=303)