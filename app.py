import json
import os
import re
import sqlite3
import hashlib
import hmac
import secrets
from datetime import datetime
from io import BytesIO
from urllib.parse import urljoin, urlparse

import streamlit as st
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

import requests
from bs4 import BeautifulSoup

try:
    import pdfplumber
except Exception:
    pdfplumber = None

try:
    from playwright.sync_api import sync_playwright
except Exception:
    sync_playwright = None

DB_PATH = "app.db"

PBKDF2_ITERS = 210_000

def _pbkdf2_hash(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERS)

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = _pbkdf2_hash(password, salt)
    return f"pbkdf2_sha256${PBKDF2_ITERS}${salt.hex()}${dk.hex()}"

def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iters, salt_hex, dk_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters)
        salt = bytes.fromhex(salt_hex)
        dk = bytes.fromhex(dk_hex)
        test = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(test, dk)
    except Exception:
        return False

ROLE_DEFAULTS = {
    "admin": ["manage_users","manage_roles","manage_countries","parse_all","export_json","view_app","download_pdf"],
    "manager": ["manage_countries","parse_all","export_json","view_app","download_pdf"],
    "agent": ["view_app","download_pdf"],
}

def has_perm(conn: sqlite3.Connection, user_id: int, perm: str) -> bool:
    q = """
    SELECT 1
    FROM users u
    JOIN roles r ON r.id = u.role_id
    JOIN role_permissions rp ON rp.role_id = r.id
    JOIN permissions p ON p.id = rp.permission_id
    WHERE u.id=? AND u.status='ACTIVE' AND p.code=?
    LIMIT 1
    """
    return conn.execute(q, (user_id, perm)).fetchone() is not None

def db_connect():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def db_init(conn: sqlite3.Connection):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS roles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS permissions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS role_permissions (
        role_id INTEGER NOT NULL,
        permission_id INTEGER NOT NULL,
        UNIQUE(role_id, permission_id),
        FOREIGN KEY(role_id) REFERENCES roles(id),
        FOREIGN KEY(permission_id) REFERENCES permissions(id)
    );

    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE NOT NULL,
        full_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role_id INTEGER NOT NULL,
        status TEXT NOT NULL DEFAULT 'PENDING',
        created_at TEXT NOT NULL,
        approved_at TEXT,
        approved_by INTEGER,
        FOREIGN KEY(role_id) REFERENCES roles(id),
        FOREIGN KEY(approved_by) REFERENCES users(id)
    );

    CREATE TABLE IF NOT EXISTS destinations (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        code TEXT UNIQUE NOT NULL,
        name TEXT NOT NULL,
        region TEXT,
        data_json TEXT NOT NULL,
        last_updated TEXT
    );
    """)
    conn.commit()

    for code, name in [("admin","Admin"), ("manager","Manager"), ("agent","Agent")]:
        conn.execute("INSERT OR IGNORE INTO roles(code,name) VALUES(?,?)", (code, name))

    perm_defs = [
        ("manage_users", "Approve users, create accounts"),
        ("manage_roles", "Assign roles/privileges"),
        ("manage_countries", "Add/edit countries"),
        ("parse_all", "Parse official links for countries"),
        ("export_json", "Export data as JSON"),
        ("view_app", "View visa information"),
        ("download_pdf", "Download visa pack PDFs"),
    ]
    for code, name in perm_defs:
        conn.execute("INSERT OR IGNORE INTO permissions(code,name) VALUES(?,?)", (code, name))

    for role_code, perms in ROLE_DEFAULTS.items():
        role_id = conn.execute("SELECT id FROM roles WHERE code=?", (role_code,)).fetchone()["id"]
        for p in perms:
            perm_id = conn.execute("SELECT id FROM permissions WHERE code=?", (p,)).fetchone()["id"]
            conn.execute("INSERT OR IGNORE INTO role_permissions(role_id, permission_id) VALUES(?,?)", (role_id, perm_id))

    conn.commit()

    admin_exists = conn.execute("""
        SELECT 1 FROM users u JOIN roles r ON r.id=u.role_id WHERE r.code='admin' LIMIT 1
    """).fetchone()
    if not admin_exists:
        admin_role_id = conn.execute("SELECT id FROM roles WHERE code='admin'").fetchone()["id"]
        conn.execute("""
            INSERT INTO users(email, full_name, password_hash, role_id, status, created_at, approved_at)
            VALUES(?,?,?,?,?,?,?)
        """, (
            "admin@amadeus.local",
            "Default Admin",
            hash_password("Admin@12345"),
            admin_role_id,
            "ACTIVE",
            datetime.utcnow().isoformat(timespec="seconds"),
            datetime.utcnow().isoformat(timespec="seconds"),
        ))
        conn.commit()

def get_user_by_email(conn, email: str):
    return conn.execute("SELECT * FROM users WHERE email=?", (email.strip().lower(),)).fetchone()

def get_role_id(conn, role_code: str) -> int:
    return conn.execute("SELECT id FROM roles WHERE code=?", (role_code,)).fetchone()["id"]

def list_roles(conn):
    return conn.execute("SELECT * FROM roles ORDER BY id").fetchall()

def list_permissions(conn):
    return conn.execute("SELECT * FROM permissions ORDER BY code").fetchall()

def role_permissions(conn, role_id: int):
    rows = conn.execute("""
        SELECT p.code FROM role_permissions rp JOIN permissions p ON p.id=rp.permission_id
        WHERE rp.role_id=? ORDER BY p.code
    """, (role_id,)).fetchall()
    return [r["code"] for r in rows]

def set_role_permissions(conn, role_id: int, perm_codes: list[str]):
    conn.execute("DELETE FROM role_permissions WHERE role_id=?", (role_id,))
    for code in perm_codes:
        pid = conn.execute("SELECT id FROM permissions WHERE code=?", (code,)).fetchone()
        if pid:
            conn.execute("INSERT OR IGNORE INTO role_permissions(role_id, permission_id) VALUES(?,?)", (role_id, pid["id"]))
    conn.commit()

def default_destination_payload(code: str, name: str, region: str):
    return {
        "id": code.lower(),
        "code": code,
        "name": name,
        "region": region,
        "visa_required_for_indian": "Unknown",
        "apply_channels": [],
        "overview": {"summary": "", "common_types": []},
        "requirements": {"documents": [], "classified": {}},
        "forms": [],
        "apply_track": {"apply_url": "", "track_url": ""},
        "sources": [],
        "extracted": {"fees": [], "validity": [], "processing_time": [], "photo_specs_found": []},
        "updates": [],
        "last_verified": ""
    }

def upsert_destination(conn, code: str, name: str, region: str, payload: dict):
    conn.execute("""
        INSERT INTO destinations(code,name,region,data_json,last_updated)
        VALUES(?,?,?,?,?)
        ON CONFLICT(code) DO UPDATE SET
          name=excluded.name,
          region=excluded.region,
          data_json=excluded.data_json,
          last_updated=excluded.last_updated
    """, (code, name, region, json.dumps(payload, ensure_ascii=False, indent=2), datetime.utcnow().isoformat(timespec="seconds")))
    conn.commit()

def list_destinations(conn):
    return conn.execute("SELECT * FROM destinations ORDER BY name").fetchall()

def get_destination(conn, code: str):
    row = conn.execute("SELECT * FROM destinations WHERE code=?", (code,)).fetchone()
    if not row:
        return None
    payload = json.loads(row["data_json"])
    return row, payload

def delete_destination(conn, code: str):
    conn.execute("DELETE FROM destinations WHERE code=?", (code,))
    conn.commit()

def seed_destinations(conn):
    cnt = conn.execute("SELECT COUNT(*) AS c FROM destinations").fetchone()["c"]
    if cnt > 0:
        return
    seeds = [
        ("UAE", "UAE", "Middle East", {"sources":[{"title":"u.ae - Tourist visa","url":"https://u.ae/en/information-and-services/visa-and-emirates-id/tourist-visa"}],
                                       "forms":[{"title":"u.ae - Tourist visa","type":"URL","url":"https://u.ae/en/information-and-services/visa-and-emirates-id/tourist-visa"}],
                                       "apply_track":{"apply_url":"https://u.ae/en/information-and-services/visa-and-emirates-id/tourist-visa","track_url":""}}),
        ("SG", "Singapore", "Asia", {}),
        ("VN", "Vietnam", "Asia", {}),
        ("TH", "Thailand", "Asia", {}),
        ("MY", "Malaysia", "Asia", {}),
        ("UK", "United Kingdom", "Europe", {}),
        ("US", "United States", "North America", {}),
        ("SCHENGEN", "Schengen Area", "Europe", {}),
        ("AU", "Australia", "Oceania", {}),
        ("NZ", "New Zealand", "Oceania", {}),
    ]
    for code, name, region, extra in seeds:
        payload = default_destination_payload(code, name, region)
        payload["overview"]["summary"] = "Use Admin/Manager parser to enrich this destination from official sources."
        payload.update(extra)
        upsert_destination(conn, code, name, region, payload)

PHOTO_PATTERNS = [
    re.compile(r"(\d{2,3})\s*mm\s*[x×]\s*(\d{2,3})\s*mm", re.IGNORECASE),
    re.compile(r"(\d)\s*[x×]\s*(\d)\s*in(ch|ches)?", re.IGNORECASE),
    re.compile(r"(\d{3,4})\s*[x×]\s*(\d{3,4})\s*px", re.IGNORECASE),
]
FEE_PATTERN = re.compile(r"(?:AED|USD|EUR|GBP|SGD|INR|AUD|NZD)\s*[\d,]+(?:\.\d+)?", re.IGNORECASE)
VALIDITY_PATTERN = re.compile(r"(valid(?:ity)?\s*(?:for|up to)?\s*\d+\s*(?:day|days|month|months|year|years)|stay\s*(?:up to|for)\s*\d+\s*(?:day|days|month|months)|multiple[- ]entry|single[- ]entry)", re.IGNORECASE)
PROCESSING_PATTERN = re.compile(r"(processing\s*time\s*[:\-]?\s*\d+\s*(?:hour|hours|day|days)|within\s*\d+\s*(?:hour|hours|day|days))", re.IGNORECASE)

CLASS_RULES = {
    "passport": [r"\bpassport\b", r"passport copy", r"passport scan", r"valid for", r"6 months"],
    "photo": [r"\bphoto\b", r"photograph", r"passport[- ]size"],
    "insurance": [r"insurance", r"travel insurance", r"health insurance"],
    "finances": [r"bank", r"statement", r"funds", r"salary", r"payslip", r"financial", r"balance"],
    "itinerary/booking": [r"ticket", r"return", r"round[- ]trip", r"itinerary", r"booking", r"flight"],
    "accommodation": [r"hotel", r"accommodation", r"reservation", r"proof of stay", r"ejari"],
    "biometrics": [r"biometric", r"fingerprint"],
    "forms/application": [r"application", r"form", r"ds-160", r"submit", r"online application"],
}

def classify_requirement_line(line: str) -> str:
    l = line.lower()
    for cat, pats in CLASS_RULES.items():
        for p in pats:
            if re.search(p, l):
                return cat
    if FEE_PATTERN.search(line):
        return "fees"
    if VALIDITY_PATTERN.search(line):
        return "validity"
    if PROCESSING_PATTERN.search(line):
        return "processing_time"
    return "other"

def is_probably_pdf(url: str, headers: dict | None) -> bool:
    if url.lower().endswith(".pdf"):
        return True
    if headers:
        ct = headers.get("content-type", "").lower()
        return "application/pdf" in ct
    return False

def fetch_url(url: str, timeout=25):
    headers = {"User-Agent": "Mozilla/5.0 (VisaSmartBot/1.0)", "Accept": "text/html,application/pdf,*/*;q=0.8"}
    r = requests.get(url, headers=headers, timeout=timeout, allow_redirects=True)
    r.raise_for_status()
    return r.url, r.headers, r.content

def render_with_playwright(url: str, timeout_ms=35000) -> str:
    if sync_playwright is None:
        raise RuntimeError("Playwright not available. Install requirements + run `playwright install`.")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page()
        page.goto(url, wait_until="networkidle", timeout=timeout_ms)
        html = page.content()
        browser.close()
        return html

def extract_common_patterns(text: str) -> dict:
    fees = list(dict.fromkeys([m.group(0) for m in FEE_PATTERN.finditer(text)]))[:25]
    validity = list(dict.fromkeys([m.group(0) for m in VALIDITY_PATTERN.finditer(text)]))[:25]
    processing = list(dict.fromkeys([m.group(0) for m in PROCESSING_PATTERN.finditer(text)]))[:25]
    photo_specs = list(dict.fromkeys([m.group(0) for pat in PHOTO_PATTERNS for m in pat.finditer(text)]))[:25]
    return {"fees": fees, "validity": validity, "processing_time": processing, "photo_specs_found": photo_specs}

def extract_from_html(html: str, base_url: str):
    soup = BeautifulSoup(html, "html.parser")
    title = (soup.title.text.strip() if soup.title and soup.title.text else "").strip()

    links = []
    for a in soup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith("#"):
            continue
        links.append(urljoin(base_url, href))
    links = list(dict.fromkeys(links))

    forms = []
    for a in soup.find_all("a", href=True):
        text = " ".join(a.get_text(" ", strip=True).split())
        href = urljoin(base_url, a["href"].strip())
        if href.lower().endswith(".pdf") or any(k in text.lower() for k in ["form", "application", "checklist", "download", "pdf"]):
            forms.append({"title": text or "Download", "type": "URL", "url": href})
    seen = set()
    forms_d = []
    for f in forms:
        if f["url"] in seen:
            continue
        seen.add(f["url"])
        forms_d.append(f)

    text = soup.get_text("\n", strip=True)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    joined = "\n".join(lines)

    li_items = [" ".join(li.get_text(" ", strip=True).split()) for li in soup.find_all("li")]
    li_items = [x for x in li_items if len(x) > 2]

    doc_words = ["passport","photo","photograph","ticket","insurance","bank","statement","accommodation","hotel",
                 "itinerary","application","form","biometric","fees","payment","valid","processing","fee"]
    scored = []
    for item in li_items:
        score = sum(1 for w in doc_words if w in item.lower())
        if score >= 1:
            scored.append((score, item))
    scored.sort(reverse=True, key=lambda x: x[0])
    requirements = [x[1] for x in scored[:50]]
    if not requirements:
        requirements = [ln for ln in lines if any(w in ln.lower() for w in doc_words)][:50]

    extracted = extract_common_patterns(joined)

    classified = {}
    for r in requirements:
        cat = classify_requirement_line(r)
        classified.setdefault(cat, [])
        if r not in classified[cat]:
            classified[cat].append(r)

    return {
        "title": title,
        "text_excerpt": "\n".join(lines[:170]),
        "requirements": requirements,
        "classified_requirements": classified,
        "forms": forms_d,
        "links": links[:260],
        **extracted
    }

def extract_from_pdf(pdf_bytes: bytes, source_url: str):
    if pdfplumber is None:
        raise RuntimeError("pdfplumber not available. Reinstall requirements.")
    text_all = []
    with pdfplumber.open(BytesIO(pdf_bytes)) as pdf:
        for page in pdf.pages[:10]:
            text_all.append(page.extract_text() or "")
    text = "\n".join(text_all)
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    joined = "\n".join(lines)

    doc_words = ["passport","photo","photograph","ticket","insurance","bank","statement","accommodation","hotel",
                 "itinerary","application","form","visa","valid","fee","processing"]
    requirements = [ln for ln in lines if any(w in ln.lower() for w in doc_words)]
    requirements = list(dict.fromkeys(requirements))[:70]

    extracted = extract_common_patterns(joined)

    classified = {}
    for r in requirements:
        cat = classify_requirement_line(r)
        classified.setdefault(cat, [])
        if r not in classified[cat]:
            classified[cat].append(r)

    return {
        "title": f"PDF parsed: {os.path.basename(urlparse(source_url).path) or 'document'}",
        "text_excerpt": "\n".join(lines[:200]),
        "requirements": requirements,
        "classified_requirements": classified,
        "forms": [{"title": "Source PDF", "type": "URL", "url": source_url}],
        "links": [],
        **extracted
    }

def parse_official_url(url: str, use_playwright_if_needed: bool = True):
    resolved_url, headers, content = fetch_url(url)
    if is_probably_pdf(resolved_url, headers):
        extracted = extract_from_pdf(content, resolved_url)
        return {"source_url": resolved_url, "content_type": "pdf", "extracted_at": datetime.now().strftime("%Y-%m-%d %H:%M"), **extracted}

    html = content.decode("utf-8", errors="ignore")
    extracted = extract_from_html(html, resolved_url)

    if use_playwright_if_needed and len(extracted.get("text_excerpt", "")) < 250:
        if sync_playwright is not None:
            rendered = render_with_playwright(resolved_url)
            extracted = extract_from_html(rendered, resolved_url)
            extracted["rendered_via_playwright"] = True
        else:
            extracted["rendered_via_playwright"] = False
            extracted["playwright_note"] = "Playwright not available. Install requirements + run `playwright install`."

    return {"source_url": resolved_url, "content_type": "html", "extracted_at": datetime.now().strftime("%Y-%m-%d %H:%M"), **extracted}

def _draw_wrapped_text(c: canvas.Canvas, text: str, x: int, y: int, max_width: int, line_height: int):
    words = text.split()
    line = ""
    lines = []
    for w in words:
        candidate = (line + " " + w).strip()
        if c.stringWidth(candidate, "Helvetica", 10) <= max_width:
            line = candidate
        else:
            if line:
                lines.append(line)
            line = w
    if line:
        lines.append(line)
    for ln in lines:
        c.drawString(x, y, ln)
        y -= line_height
    return y

def generate_visa_pack_pdf(dest_payload: dict) -> bytes:
    buf = BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4
    left = 40
    top = height - 50
    y = top
    max_width = int(width - 2 * left)
    lh = 14

    c.setFont("Helvetica-Bold", 16)
    c.drawString(left, y, f"Visa Pack: {dest_payload.get('name','Destination')}")
    y -= 24

    c.setFont("Helvetica", 10)
    c.drawString(left, y, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}")
    y -= 14
    c.drawString(left, y, f"Last verified: {dest_payload.get('last_verified','—')}")
    y -= 18

    extracted = dest_payload.get("extracted", {}) or {}
    if extracted.get("fees"):
        c.drawString(left, y, f"Fees: {', '.join(extracted.get('fees', [])[:6])}")
        y -= 14
    if extracted.get("validity"):
        c.drawString(left, y, f"Validity/Stay: {', '.join(extracted.get('validity', [])[:3])}")
        y -= 14
    if extracted.get("processing_time"):
        c.drawString(left, y, f"Processing time: {', '.join(extracted.get('processing_time', [])[:3])}")
        y -= 14
    y -= 6

    def section_header(txt):
        nonlocal y
        if y < 100:
            c.showPage()
            y = top
        c.setFont("Helvetica-Bold", 12)
        c.drawString(left, y, txt)
        y -= 16
        c.setFont("Helvetica", 10)

    def bullet_list(items):
        nonlocal y
        for it in items:
            if y < 80:
                c.showPage()
                y = top
                c.setFont("Helvetica", 10)
            y = _draw_wrapped_text(c, f"• {it}", left, y, max_width, lh)

    section_header("Overview")
    summary = (dest_payload.get("overview", {}) or {}).get("summary") or "—"
    y = _draw_wrapped_text(c, summary, left, y, max_width, lh)
    y -= 8

    section_header("Requirements (Checklist)")
    docs = ((dest_payload.get("requirements", {}) or {}).get("documents", []) or [])
    bullet_list(docs if docs else ["(No checklist items yet)"])
    y -= 8

    classified = ((dest_payload.get("requirements", {}) or {}).get("classified", {}) or {})
    if classified:
        section_header("Requirements (Classified)")
        lines = []
        for cat, arr in classified.items():
            if not arr:
                continue
            lines.append(f"{cat}: {', '.join(arr[:5])}" + ("…" if len(arr) > 5 else ""))
        bullet_list(lines if lines else ["(No classified items)"])
        y -= 8

    section_header("Forms & Downloads")
    forms = dest_payload.get("forms", []) or []
    flines = []
    for f in forms:
        flines.append(f"{f.get('title','Form')}: {f.get('url','')}")
    bullet_list(flines if flines else ["(No forms listed)"])
    y -= 8

    section_header("Official Sources")
    sources = dest_payload.get("sources", []) or []
    slines = []
    for s in sources:
        slines.append(f"{s.get('title','Source')}: {s.get('url','')}")
    bullet_list(slines if slines else ["(No sources listed)"])
    y -= 8

    c.setFont("Helvetica-Oblique", 9)
    disclaimer = "Disclaimer: Visa rules change frequently. Always verify via official government/immigration sources."
    if y < 80:
        c.showPage()
        y = top
    y -= 20
    _draw_wrapped_text(c, disclaimer, left, y, max_width, lh)
    c.save()
    return buf.getvalue()

def inject_css():
    st.markdown("""
    <style>
    .block-container { padding-top: 1.2rem; padding-bottom: 2.5rem; }
    [data-testid="stSidebar"] { background: linear-gradient(180deg, #0b1220 0%, #07101d 100%); }
    header[data-testid="stHeader"] { background: rgba(0,0,0,0); }
    .vs-hero{
      padding: 18px 18px 16px 18px;
      border: 1px solid rgba(255,255,255,0.08);
      background: linear-gradient(135deg, rgba(79,140,255,0.16) 0%, rgba(34,197,94,0.10) 100%);
      border-radius: 18px;
      margin-bottom: 14px;
    }
    .vs-hero h2 { margin:0; font-weight: 900; }
    .vs-hero p { margin:6px 0 0 0; opacity: 0.85; }
    .vs-card{
      border: 1px solid rgba(255,255,255,0.08);
      background: linear-gradient(180deg, rgba(16,31,53,0.85) 0%, rgba(12,23,39,0.85) 100%);
      border-radius: 16px;
      padding: 14px 14px 12px 14px;
      margin-bottom: 12px;
    }
    .vs-pill{
      display:inline-block; padding:4px 10px; border-radius:999px;
      border:1px solid rgba(255,255,255,0.10);
      background: rgba(79,140,255,0.10);
      font-size: 0.82rem; margin-right: 6px; margin-top: 6px;
    }
    </style>
    """, unsafe_allow_html=True)

def hero(title, subtitle):
    st.markdown(f"""
    <div class="vs-hero">
      <h2>{title}</h2>
      <p>{subtitle}</p>
    </div>
    """, unsafe_allow_html=True)

def pill(txt):
    st.markdown(f'<span class="vs-pill">{txt}</span>', unsafe_allow_html=True)

def auth_login(conn):
    hero("VisaSmart — Login", "Sign in to access visa packs and parsing tools (role-based).")
    with st.form("login_form", clear_on_submit=False):
        email = st.text_input("Email", placeholder="name@company.com").strip().lower()
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Login")
    if submitted:
        u = get_user_by_email(conn, email)
        if not u:
            st.error("No such user.")
            return
        if u["status"] != "ACTIVE":
            st.warning(f"Account status: {u['status']}. If you just signed up, wait for admin approval.")
            return
        if not verify_password(password, u["password_hash"]):
            st.error("Incorrect password.")
            return
        st.session_state.user_id = u["id"]
        st.session_state.user_email = u["email"]
        st.session_state.user_name = u["full_name"]
        st.session_state.role_id = u["role_id"]
        st.success("Logged in.")
        st.rerun()

def auth_signup(conn):
    hero("VisaSmart — Sign up", "Create an account. Admin will approve and assign role/privileges.")
    with st.form("signup_form", clear_on_submit=True):
        full_name = st.text_input("Full name")
        email = st.text_input("Work email")
        password = st.text_input("Password", type="password", help="Use a strong password.")
        submitted = st.form_submit_button("Create account")
    if submitted:
        email = email.strip().lower()
        full_name = full_name.strip()
        if not full_name or not email or not password:
            st.error("Please fill all fields.")
            return
        if "@" not in email or "." not in email:
            st.error("Enter a valid email.")
            return
        if get_user_by_email(conn, email):
            st.error("Email already registered.")
            return
        agent_role_id = get_role_id(conn, "agent")
        conn.execute("""
            INSERT INTO users(email, full_name, password_hash, role_id, status, created_at)
            VALUES(?,?,?,?,?,?)
        """, (email, full_name, hash_password(password), agent_role_id, "PENDING", datetime.utcnow().isoformat(timespec="seconds")))
        conn.commit()
        st.success("Signup submitted. Your account is now pending admin approval.")

def auth_gate(conn):
    if "user_id" not in st.session_state:
        st.session_state.user_id = None
    if st.session_state.user_id:
        return True
    tab1, tab2 = st.tabs(["Login", "Sign up"])
    with tab1:
        auth_login(conn)
    with tab2:
        auth_signup(conn)
    return False

def logout():
    for k in ["user_id","user_email","user_name","role_id","active_dest_code","active_view_code","last_parse"]:
        if k in st.session_state:
            st.session_state[k] = None
    st.rerun()

def admin_role_centre(conn, me_id: int):
    hero("Admin — Role Centre", "Approve new users, assign roles, and manage privileges.")
    if not has_perm(conn, me_id, "manage_users"):
        st.error("You do not have permission to manage users.")
        return

    pending = conn.execute("""
        SELECT u.*, r.code AS role_code
        FROM users u JOIN roles r ON r.id=u.role_id
        WHERE u.status='PENDING'
        ORDER BY u.created_at DESC
    """).fetchall()

    st.subheader(f"Pending approvals ({len(pending)})")
    if not pending:
        st.info("No pending users.")
    else:
        for u in pending:
            with st.container(border=True):
                c1, c2, c3, c4 = st.columns([3, 2, 2, 3], vertical_alignment="center")
                with c1:
                    st.write(f"**{u['full_name']}**")
                    st.caption(u["email"])
                with c2:
                    st.write("Current role:", u["role_code"])
                with c3:
                    rcodes = [r["code"] for r in list_roles(conn)]
                    role = st.selectbox("Assign role", rcodes, index=rcodes.index("agent"), key=f"role_{u['id']}")
                with c4:
                    a = st.button("✅ Approve", key=f"ap_{u['id']}")
                    rj = st.button("❌ Reject", key=f"rj_{u['id']}")
                if a:
                    conn.execute("""
                        UPDATE users
                        SET status='ACTIVE', role_id=?, approved_at=?, approved_by=?
                        WHERE id=?
                    """, (get_role_id(conn, role), datetime.utcnow().isoformat(timespec="seconds"), me_id, u["id"]))
                    conn.commit()
                    st.success("Approved.")
                    st.rerun()
                if rj:
                    conn.execute("UPDATE users SET status='REJECTED', approved_at=?, approved_by=? WHERE id=?",
                                 (datetime.utcnow().isoformat(timespec="seconds"), me_id, u["id"]))
                    conn.commit()
                    st.warning("Rejected.")
                    st.rerun()

    st.divider()
    st.subheader("Create Manager Login")
    with st.form("create_manager", clear_on_submit=True):
        nm = st.text_input("Full name")
        em = st.text_input("Email")
        pw = st.text_input("Temporary password", type="password", value="Temp@12345")
        sub = st.form_submit_button("Create manager (ACTIVE)")
    if sub:
        em = em.strip().lower()
        if not nm.strip() or "@" not in em:
            st.error("Enter valid details.")
        elif get_user_by_email(conn, em):
            st.error("Email already exists.")
        else:
            conn.execute("""
                INSERT INTO users(email, full_name, password_hash, role_id, status, created_at, approved_at, approved_by)
                VALUES(?,?,?,?,?,?,?,?)
            """, (em, nm.strip(), hash_password(pw), get_role_id(conn, "manager"), "ACTIVE",
                  datetime.utcnow().isoformat(timespec="seconds"),
                  datetime.utcnow().isoformat(timespec="seconds"),
                  me_id))
            conn.commit()
            st.success("Manager created.")

def admin_roles_permissions(conn, me_id: int):
    hero("Admin — Roles & Privileges", "Edit what each role can do.")
    if not has_perm(conn, me_id, "manage_roles"):
        st.error("You do not have permission to manage roles.")
        return
    roles = list_roles(conn)
    perms = list_permissions(conn)
    role_codes = [r["code"] for r in roles]
    chosen = st.selectbox("Role", role_codes, index=role_codes.index("agent"))

    role_id = conn.execute("SELECT id FROM roles WHERE code=?", (chosen,)).fetchone()["id"]
    current = set(role_permissions(conn, role_id))

    selected = []
    for p in perms:
        checked = st.checkbox(f"{p['code']} — {p['name']}", value=(p["code"] in current), key=f"perm_{chosen}_{p['code']}")
        if checked:
            selected.append(p["code"])

    if st.button("Save permissions"):
        set_role_permissions(conn, role_id, selected)
        st.success("Saved.")

def countries_manager(conn, me_id: int):
    hero("Countries", "Add/edit destinations and enrich them by parsing official sources.")
    if not has_perm(conn, me_id, "manage_countries"):
        st.error("You do not have permission to manage countries.")
        return

    rows = list_destinations(conn)
    codes = [r["code"] for r in rows]
    left, right = st.columns([1.1, 1.4], vertical_alignment="top")

    with left:
        st.subheader("Destination list")
        query = st.text_input("Search", "")
        show = [r for r in rows if query.strip().lower() in r["name"].lower()] if query.strip() else rows
        if not show:
            st.info("No destinations.")
        for r in show:
            if st.button(f"{r['name']} ({r['code']})", key=f"dest_{r['code']}"):
                st.session_state.active_dest_code = r["code"]

        st.divider()
        st.subheader("Add new country")
        with st.form("add_country", clear_on_submit=True):
            code = st.text_input("Code (e.g., JP)")
            name = st.text_input("Name")
            region = st.text_input("Region", value="Asia")
            submit = st.form_submit_button("Add")
        if submit:
            code = code.strip().upper()
            if not code or not name.strip():
                st.error("Code and name required.")
            elif get_destination(conn, code):
                st.error("Code already exists.")
            else:
                payload = default_destination_payload(code, name.strip(), region.strip())
                payload["overview"]["summary"] = "Use Admin/Manager parser to enrich from official sources."
                upsert_destination(conn, code, name.strip(), region.strip(), payload)
                st.success("Added.")
                st.session_state.active_dest_code = code
                st.rerun()

    with right:
        code = st.session_state.get("active_dest_code") or (codes[0] if codes else None)
        if not code:
            st.info("Add a destination to begin.")
            return
        row, payload = get_destination(conn, code)
        st.caption(f"Selected: {payload.get('name')} ({code}) • Last updated: {row['last_updated'] or '—'}")

        with st.expander("Basic fields", expanded=True):
            name = st.text_input("Name", value=payload.get("name",""))
            region = st.text_input("Region", value=payload.get("region",""))
            visa_req = st.text_input("Visa required for Indian nationals", value=payload.get("visa_required_for_indian","Unknown"))
            summary = st.text_area("Overview summary", value=(payload.get("overview",{}) or {}).get("summary",""), height=110)
            if st.button("Save basic fields"):
                payload["name"] = name
                payload["region"] = region
                payload["visa_required_for_indian"] = visa_req
                payload.setdefault("overview", {})
                payload["overview"]["summary"] = summary
                upsert_destination(conn, code, name, region, payload)
                st.success("Saved.")
                st.rerun()

        st.divider()
        st.subheader("Parser (official URL → extract + classify → merge)")
        if not has_perm(conn, me_id, "parse_all"):
            st.warning("No permission to parse.")
            return

        url = st.text_input("Official URL", value=(payload.get("sources",[{}])[0].get("url","") if payload.get("sources") else ""))
        use_playwright = st.checkbox("Use Playwright (JS-heavy pages)", value=True)
        if st.button("Parse now"):
            try:
                with st.spinner("Parsing..."):
                    pr = parse_official_url(url, use_playwright_if_needed=use_playwright)
                st.session_state.last_parse = pr
                st.success("Parsed.")
            except Exception as e:
                st.session_state.last_parse = None
                st.error(f"Parse failed: {e}")

        pr = st.session_state.get("last_parse")
        if pr:
            classified = pr.get("classified_requirements", {}) or {}
            st.markdown("### Parsed: Classified view")
            order = ["passport","photo","insurance","fees","validity","processing_time","finances","itinerary/booking","accommodation","biometrics","forms/application","other"]
            for cat in order:
                items = classified.get(cat, [])
                if not items:
                    continue
                st.write(f"**{cat}** ({len(items)})")
                st.write("\n".join([f"- {i}" for i in items[:20]]))
            st.markdown("### Extracted fields")
            if pr.get("fees"): st.write("Fees:", pr["fees"][:10])
            if pr.get("validity"): st.write("Validity:", pr["validity"][:10])
            if pr.get("processing_time"): st.write("Processing:", pr["processing_time"][:10])
            if pr.get("photo_specs_found"): st.write("Photo specs:", pr["photo_specs_found"][:10])

            st.divider()
            c1, c2, c3 = st.columns(3)
            with c1:
                merge_raw = st.checkbox("Merge raw requirements into checklist", value=True)
            with c2:
                merge_forms = st.checkbox("Merge forms", value=True)
            with c3:
                save_classified = st.checkbox("Save classified requirements", value=True)
            save_extracted = st.checkbox("Save extracted fees/validity/processing/photo specs", value=True)

            if st.button("✅ Merge & Save"):
                reqs = pr.get("requirements", []) or []
                forms = pr.get("forms", []) or []
                if merge_raw:
                    payload.setdefault("requirements", {})
                    payload["requirements"].setdefault("documents", [])
                    ex = set(payload["requirements"]["documents"])
                    for r in reqs:
                        if r and r not in ex:
                            payload["requirements"]["documents"].append(r)
                            ex.add(r)
                if save_classified:
                    payload.setdefault("requirements", {})
                    payload["requirements"].setdefault("classified", {})
                    for cat, items in classified.items():
                        payload["requirements"]["classified"].setdefault(cat, [])
                        ex = set(payload["requirements"]["classified"][cat])
                        for it in items:
                            if it not in ex:
                                payload["requirements"]["classified"][cat].append(it)
                                ex.add(it)
                if merge_forms:
                    payload.setdefault("forms", [])
                    exu = set([x.get("url") for x in payload["forms"] if x.get("url")])
                    for f in forms:
                        if f.get("url") and f["url"] not in exu:
                            payload["forms"].append({"title": f.get("title","Download"), "type":"URL", "url": f["url"]})
                            exu.add(f["url"])
                if save_extracted:
                    payload.setdefault("extracted", {})
                    for field in ["fees","validity","processing_time","photo_specs_found"]:
                        payload["extracted"].setdefault(field, [])
                        exf = set(payload["extracted"][field])
                        for it in pr.get(field, []) or []:
                            if it not in exf:
                                payload["extracted"][field].append(it)
                                exf.add(it)
                if url:
                    payload.setdefault("sources", [])
                    exs = set([x.get("url") for x in payload["sources"] if x.get("url")])
                    if url not in exs:
                        payload["sources"].append({"title": pr.get("title","Official source") or "Official source", "url": url})
                payload.setdefault("updates", [])
                payload["updates"].append({"date": datetime.now().strftime("%Y-%m-%d"), "summary": f"Parsed + merged from {pr.get('source_url', url)}"})
                payload["last_verified"] = datetime.now().strftime("%Y-%m-%d")
                upsert_destination(conn, code, payload["name"], payload.get("region",""), payload)
                st.success("Saved destination.")
                st.rerun()

        st.divider()
        if st.button("🗑️ Delete destination", type="secondary"):
            delete_destination(conn, code)
            st.session_state.active_dest_code = None
            st.success("Deleted.")
            st.rerun()

def viewer(conn, me_id: int):
    hero("VisaSmart", "Browse destinations and download Visa Pack PDFs. (Role-based access)")
    if not has_perm(conn, me_id, "view_app"):
        st.error("You do not have permission to view the app.")
        return

    rows = list_destinations(conn)
    if not rows:
        st.info("No destinations available. Ask admin to add.")
        return

    col1, col2 = st.columns([1.0, 1.6], vertical_alignment="top")
    with col1:
        q = st.text_input("Search destination", "")
        show = [r for r in rows if q.strip().lower() in r["name"].lower()] if q.strip() else rows
        for r in show:
            if st.button(r["name"], key=f"view_{r['code']}"):
                st.session_state.active_view_code = r["code"]

    with col2:
        code = st.session_state.get("active_view_code") or rows[0]["code"]
        row, payload = get_destination(conn, code)
        st.markdown('<div class="vs-card">', unsafe_allow_html=True)
        st.subheader(f"{payload.get('name')} ({code})")
        st.caption(f"Region: {payload.get('region','—')} • Last verified: {payload.get('last_verified','—')}")
        pill(f"Visa: {payload.get('visa_required_for_indian','Unknown')}")
        st.markdown("</div>", unsafe_allow_html=True)

        tabs = st.tabs(["Overview", "Requirements", "Forms", "Sources", "PDF"])
        with tabs[0]:
            st.write((payload.get("overview", {}) or {}).get("summary", "—"))
        with tabs[1]:
            req = payload.get("requirements", {}) or {}
            docs = req.get("documents", []) or []
            if docs:
                for d in docs[:80]:
                    st.write("•", d)
            else:
                st.info("No checklist yet.")
            st.divider()
            classified = req.get("classified", {}) or {}
            if classified:
                st.write("**Classified (auto):**")
                for cat, arr in classified.items():
                    if arr:
                        st.write(f"- {cat}: {len(arr)} items")
        with tabs[2]:
            forms = payload.get("forms", []) or []
            if not forms:
                st.info("No forms listed.")
            for f in forms[:80]:
                st.write(f"**{f.get('title','Form')}**")
                if f.get("url"):
                    st.link_button("Open", f["url"])
                    st.code(f["url"], language="text")
        with tabs[3]:
            sources = payload.get("sources", []) or []
            if not sources:
                st.info("No sources.")
            for s in sources[:80]:
                if s.get("url"):
                    st.link_button(s.get("title","Source"), s["url"])
        with tabs[4]:
            if not has_perm(conn, me_id, "download_pdf"):
                st.warning("No permission to download PDFs.")
            else:
                if st.button("Generate Visa Pack PDF"):
                    pdf_bytes = generate_visa_pack_pdf(payload)
                    st.download_button("⬇️ Download PDF", data=pdf_bytes, file_name=f"VisaPack - {payload.get('name','Destination')}.pdf", mime="application/pdf")

def sidebar(conn, me_id: int):
    st.sidebar.markdown("## 🛂 VisaSmart")
    st.sidebar.caption("Role-based access • SQLite • Admin approval")
    st.sidebar.divider()
    st.sidebar.write(f"**User:** {st.session_state.get('user_name','')}")
    role = conn.execute("SELECT code FROM roles WHERE id=?", (st.session_state.role_id,)).fetchone()
    st.sidebar.write(f"**Role:** {role['code'] if role else '—'}")
    if st.sidebar.button("Logout"):
        logout()

    st.sidebar.divider()
    nav = ["Home"]
    if has_perm(conn, me_id, "manage_countries") or has_perm(conn, me_id, "parse_all"):
        nav.append("Countries")
    if has_perm(conn, me_id, "manage_users"):
        nav.append("Role Centre")
    if has_perm(conn, me_id, "manage_roles"):
        nav.append("Roles & Privileges")
    if has_perm(conn, me_id, "export_json"):
        nav.append("Export JSON")
    choice = st.sidebar.radio("Navigate", nav, index=0)
    return choice

def export_json(conn, me_id: int):
    hero("Export JSON", "Download all destinations as a single JSON payload.")
    if not has_perm(conn, me_id, "export_json"):
        st.error("No permission.")
        return
    rows = list_destinations(conn)
    export = {"meta": {"exported_at": datetime.utcnow().isoformat(timespec="seconds") + "Z", "count": len(rows)}, "destinations": []}
    for r in rows:
        payload = json.loads(r["data_json"])
        export["destinations"].append(payload)
    st.download_button("⬇️ Download export.json", data=json.dumps(export, ensure_ascii=False, indent=2),
                       file_name="export.json", mime="application/json")
    st.code(json.dumps(export, ensure_ascii=False, indent=2)[:2000] + "\n...\n", language="json")

def main():
    st.set_page_config(page_title="VisaSmart (RBAC)", page_icon="🛂", layout="wide")
    inject_css()

    conn = db_connect()
    db_init(conn)
    seed_destinations(conn)

    for key, default in [("user_id", None), ("active_dest_code", None), ("active_view_code", None), ("last_parse", None)]:
        if key not in st.session_state:
            st.session_state[key] = default

    if not auth_gate(conn):
        return

    me_id = st.session_state.user_id
    nav = sidebar(conn, me_id)

    if nav == "Home":
        viewer(conn, me_id)
    elif nav == "Countries":
        countries_manager(conn, me_id)
    elif nav == "Role Centre":
        admin_role_centre(conn, me_id)
    elif nav == "Roles & Privileges":
        admin_roles_permissions(conn, me_id)
    elif nav == "Export JSON":
        export_json(conn, me_id)
    else:
        viewer(conn, me_id)

if __name__ == "__main__":
    main()
