import os, json, sqlite3, secrets, hmac, re
from datetime import date, datetime, timedelta, timezone
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash
from crypto import (
    DecryptionError,
    QRGenerationError,
    build_verification_url,
    decrypt_json,
    decrypt_legacy_fernet,
    encrypt_json,
    ensure_rsa_keypair,
    generate_verification_qr_data_uri,
    is_aesgcm_payload,
    is_fernet_token,
    load_aes_key,
    load_private_key,
    load_public_key,
    save_aes_key,
    sha256_hash,
    sign_data,
    verify_signature as crypto_verify_signature,
)

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(APP_DIR, "certvault.db")
KEY_FILE = os.path.join(APP_DIR, "storage.key")  # Legacy Fernet key (read-only migration/fallback)
AES_KEY_FILE = os.environ.get("CERTVAULT_AES_KEY_FILE") or os.path.join(APP_DIR, "storage_aes.key")
PRIVATE_FILE = os.environ.get("CERTVAULT_RSA_PRIVATE_KEY_PATH") or os.path.join(APP_DIR, "registrar_private.pem")
PUBLIC_FILE = os.environ.get("CERTVAULT_RSA_PUBLIC_KEY_PATH") or os.path.join(APP_DIR, "registrar_public.pem")

app = Flask(__name__)

# MODE: "secure" (default) or "vulnerable" (for the before/after demo only).
MODE = os.environ.get("CERTVAULT_MODE", "secure").strip().lower()
if MODE not in ("secure", "vulnerable"):
    raise SystemExit("CERTVAULT_MODE must be 'secure' or 'vulnerable'")
SECURE = MODE == "secure"

# Secure mode: secret comes from the environment, or a random one is made at startup.
# Vulnerable mode: weak hardcoded secret (Cryptographic Failures demo).
if SECURE:
    app.secret_key = os.environ.get("CERTVAULT_SECRET") or secrets.token_hex(32)
else:
    app.secret_key = "change-this-development-secret"
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("CERTVAULT_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
)

# In-memory rate limiter for this local demonstration.
REQUEST_BUCKETS = {}
def rate_limit_request():
    now = datetime.now(timezone.utc).timestamp()
    ip = request.remote_addr or "unknown"
    is_login_post = request.endpoint == "login" and request.method == "POST"
    limit = 10 if is_login_post else 120
    key = (ip, "login-post" if is_login_post else "global")
    recent = [t for t in REQUEST_BUCKETS.get(key, []) if now - t < 60]
    if len(recent) >= limit:
        return False
    recent.append(now)
    REQUEST_BUCKETS[key] = recent
    return True

@app.before_request
def enforce_rate_limit():
    if SECURE and not rate_limit_request():
        abort(429)

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]

@app.before_request
def enforce_csrf():
    # Every POST must carry the token that was placed in the form.
    if SECURE and request.method == "POST":
        sent = request.form.get("csrf_token", "")
        if not sent or not hmac.compare_digest(sent, session.get("csrf", "")):
            abort(400)

@app.after_request
def security_headers(resp):
    if SECURE:
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Content-Security-Policy"] = ("default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                                   "img-src 'self' data:; frame-ancestors 'none'; form-action 'self'")
    return resp

def connect():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    # Used only by the vulnerable login query (checks a typed password against the stored hash).
    con.create_function("pwcheck", 2, lambda stored, pw: 1 if stored and check_password_hash(stored, pw) else 0)
    return con

def _rsa_key_password():
    pw = os.environ.get("CERTVAULT_RSA_PRIVATE_KEY_PASSWORD")
    return pw if pw else None

def init_keys():
    # Generate a local AES-256-GCM key only when neither env var nor key file exists.
    # Never deletes or overwrites legacy storage.key or existing RSA issuer keys.
    if not os.environ.get("CERTVAULT_AES_KEY", "").strip() and not os.path.exists(AES_KEY_FILE):
        save_aes_key(AES_KEY_FILE, overwrite=False)
    ensure_rsa_keypair(PRIVATE_FILE, PUBLIC_FILE, password=_rsa_key_password())

def get_aes_key() -> bytes:
    return load_aes_key(key_file=AES_KEY_FILE, env_var="CERTVAULT_AES_KEY")

def encrypt_certificate_data(data: dict) -> bytes:
    """Encrypt certificate data at rest using AES-256-GCM (crypto.encryption)."""
    return encrypt_json(data, get_aes_key())

def decrypt_certificate_data(payload: bytes) -> dict:
    """Decrypt AES-256-GCM certificate data, with read-only fallback for legacy Fernet rows."""
    if is_aesgcm_payload(payload):
        return decrypt_json(payload, get_aes_key())
    if is_fernet_token(payload) and os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            legacy_key = f.read()
        raw = decrypt_legacy_fernet(payload, legacy_key)
        try:
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise DecryptionError("Legacy certificate record is not valid UTF-8 JSON.") from exc
    raise DecryptionError("Unsupported or invalid encrypted certificate payload.")

def init_db():
    with connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT NOT NULL, role TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS certificates(id INTEGER PRIMARY KEY AUTOINCREMENT, cert_no TEXT UNIQUE, owner_id INTEGER, encrypted_data BLOB NOT NULL, merkle_root TEXT NOT NULL, signature BLOB NOT NULL, expiry TEXT NOT NULL, revoked INTEGER DEFAULT 0, claimed INTEGER DEFAULT 0, claim_hash TEXT, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS shares(token TEXT PRIMARY KEY, cert_id INTEGER NOT NULL, fields TEXT NOT NULL, expires_at TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, previous_hash TEXT NOT NULL, entry_hash TEXT NOT NULL, created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS login_attempts(
            username TEXT NOT NULL, ip TEXT NOT NULL, failed_count INTEGER NOT NULL DEFAULT 0,
            window_started TEXT NOT NULL, locked_until TEXT,
            PRIMARY KEY(username, ip)
        );
        """)
        seeds = [("registrar","Registrar123!","registrar"),("student","Student123!","student"),("employer","Employer123!","employer")]
        for u,p,r in seeds:
            c.execute("INSERT OR IGNORE INTO users(username,password,role) VALUES(?,?,?)",(u,generate_password_hash(p),r))

def sha(data: bytes) -> str:
    return sha256_hash(data)

def merkle_leaf(field_name, value):
    # Domain separation distinguishes leaf hashes from internal-node hashes.
    payload = b"LEAF|" + field_name.encode() + b"|" + str(value).encode()
    return sha(payload)

def merkle_tree(fields):
    """Build a binary Merkle tree. Odd nodes are promoted unchanged."""
    leaves = [merkle_leaf(k, fields[k]) for k in sorted(fields)]
    if not leaves: raise ValueError("Certificate must contain at least one field.")
    levels = [leaves]
    while len(levels[-1]) > 1:
        current = levels[-1]
        nxt = []
        for i in range(0, len(current), 2):
            if i + 1 == len(current):
                nxt.append(current[i])
            else:
                left, right = sorted((current[i], current[i+1]))
                nxt.append(sha(("NODE|" + left + right).encode()))
        levels.append(nxt)
    return levels[-1][0], levels

def merkle_proof(fields, field_name):
    keys = sorted(fields)
    if field_name not in fields: raise KeyError(field_name)
    index = keys.index(field_name)
    _, levels = merkle_tree(fields)
    proof = []
    for level in levels[:-1]:
        sibling = index ^ 1
        if sibling < len(level):
            proof.append({"hash": level[sibling], "side": "sibling"})
        else:
            proof.append({"hash": None, "side": "promote"})
        index //= 2
    return proof

def verify_proof(field_name, value, proof, expected_root):
    current = merkle_leaf(field_name, value)
    for item in proof:
        sibling = item.get("hash")
        if sibling is None: continue
        left, right = sorted((current, sibling))
        current = sha(("NODE|" + left + right).encode())
    return hmac.compare_digest(current, expected_root)

def sign_root(root):
    private = load_private_key(PRIVATE_FILE, password=_rsa_key_password())
    return sign_data(root, private)

def verify_signature(root, signature):
    public = load_public_key(PUBLIC_FILE)
    return crypto_verify_signature(root, signature, public)

def audit(event):
    now = datetime.now(timezone.utc).isoformat()
    with connect() as c:
        # Lock before reading so two requests cannot chain to the same previous hash.
        c.execute("BEGIN IMMEDIATE")
        row = c.execute("SELECT entry_hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
        prev = row["entry_hash"] if row else "GENESIS"
        digest = sha((prev + "|" + event + "|" + now).encode())
        c.execute("INSERT INTO audit(event,previous_hash,entry_hash,created_at) VALUES(?,?,?,?)",(event,prev,digest,now))

def verify_audit_chain():
    """Recompute the hash chain. Returns (True, None) or (False, id of first bad entry)."""
    with connect() as c:
        rows = c.execute("SELECT * FROM audit ORDER BY id").fetchall()
    prev = "GENESIS"
    for r in rows:
        expected = sha((prev + "|" + r["event"] + "|" + r["created_at"]).encode())
        if r["previous_hash"] != prev or r["entry_hash"] != expected:
            return False, r["id"]
        prev = r["entry_hash"]
    return True, None

def current_user():
    if "uid" not in session: return None
    with connect() as c: return c.execute("SELECT * FROM users WHERE id=?",(session["uid"],)).fetchone()

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user(): return redirect(url_for("login"))
        return fn(*args, **kwargs)
    return wrapper

def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            u=current_user()
            if not u: return redirect(url_for("login"))
            if SECURE and u["role"] not in roles: abort(403)
            return fn(*args, **kwargs)
        return wrapper
    return deco

@app.context_processor
def inject():
    return {"user": current_user(), "today": date.today().isoformat(), "csrf_token": csrf_token, "mode": MODE}

@app.route("/")
def index():
    return render_template("index.html")

def login_vulnerable():
    # VULNERABLE: SQL built by string concatenation (Injection), no lockout (Authentication Failures).
    username = request.form.get("username", "")
    password = request.form.get("password", "")
    query = "SELECT * FROM users WHERE username='" + username + "' AND pwcheck(password,'" + password + "')"
    try:
        with connect() as c:
            u = c.execute(query).fetchone()
    except sqlite3.Error as e:
        flash("Database error: " + str(e))
        return render_template("login.html")
    if u:
        session.clear()
        session.permanent = True
        session["uid"] = u["id"]
        audit("LOGIN:" + u["username"])
        return redirect(url_for("dashboard"))
    flash("Invalid username or password.")
    return render_template("login.html")

@app.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST" and not SECURE:
        return login_vulnerable()
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:80]
        password = request.form.get("password", "")
        ip = request.remote_addr or "unknown"
        now = datetime.now(timezone.utc)

        if not username or len(password) > 256:
            flash("Invalid username or password.")
            return render_template("login.html")

        with connect() as c:
            attempt = c.execute(
                "SELECT * FROM login_attempts WHERE username=? AND ip=?", (username, ip)
            ).fetchone()

            if attempt and attempt["locked_until"]:
                try:
                    locked_until = datetime.fromisoformat(attempt["locked_until"])
                except ValueError:
                    locked_until = now
                if now < locked_until:
                    flash("Too many failed attempts. Try again in 5 minutes.")
                    return render_template("login.html")

            u = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
            authenticated_user_id = None
            if u and check_password_hash(u["password"], password):
                c.execute("DELETE FROM login_attempts WHERE username=? AND ip=?", (username, ip))
                authenticated_user_id = u["id"]

            if authenticated_user_id is not None:
                pass
            elif attempt:
                try:
                    window_start = datetime.fromisoformat(attempt["window_started"])
                except ValueError:
                    window_start = now - timedelta(minutes=10)
                if now - window_start > timedelta(minutes=5):
                    failures, window_start = 1, now
                else:
                    failures = attempt["failed_count"] + 1
            else:
                failures, window_start = 1, now

            if authenticated_user_id is None:
                locked_until = (now + timedelta(minutes=5)).isoformat() if failures >= 5 else None
                c.execute(
                    """INSERT INTO login_attempts(username,ip,failed_count,window_started,locked_until)
                       VALUES(?,?,?,?,?)
                       ON CONFLICT(username,ip) DO UPDATE SET
                       failed_count=excluded.failed_count,
                       window_started=excluded.window_started,
                       locked_until=excluded.locked_until""",
                    (username, ip, failures, window_start.isoformat(), locked_until)
                )

        if authenticated_user_id is not None:
            session.clear()
            session.permanent = True
            session["uid"] = authenticated_user_id
            audit("LOGIN:" + username)
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.")
    return render_template("login.html")

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/dashboard")
@login_required
def dashboard():
    u=current_user()
    with connect() as c:
        if u["role"]=="registrar":
            rows=c.execute("SELECT * FROM certificates ORDER BY id DESC").fetchall()
        elif u["role"]=="student":
            rows=c.execute("SELECT * FROM certificates WHERE owner_id=? ORDER BY id DESC",(u["id"],)).fetchall()
        else: rows=[]
    return render_template("dashboard.html", certificates=rows)

@app.route("/issue", methods=["GET","POST"])
@role_required("registrar")
def issue():
    if request.method=="POST":
        data={k:request.form.get(k,"").strip() for k in ["student_name","student_id","degree","department","graduation_year","cgpa"]}
        expiry=request.form.get("expiry","")
        try:
            exp=date.fromisoformat(expiry)
            if SECURE and exp <= date.today(): raise ValueError()
        except Exception:
            flash("Expiry date must be a valid future date."); return redirect(url_for("issue"))
        if not all(data.values()):
            flash("Please complete all certificate fields."); return redirect(url_for("issue"))
        if SECURE and any(len(value) > 100 for value in data.values()):
            flash("Certificate fields must be 100 characters or fewer."); return redirect(url_for("issue"))
        if SECURE and not re.fullmatch(r"[A-Za-z0-9-]{3,30}", data["student_id"]):
            flash("Student ID may contain only letters, numbers and hyphens (3-30 characters).")
            return redirect(url_for("issue"))
        if SECURE and not re.fullmatch(r"19[5-9][0-9]|20[0-9]{2}|2100", data["graduation_year"]):
            flash("Enter a valid graduation year."); return redirect(url_for("issue"))
        if SECURE:
            try:
                cgpa = float(data["cgpa"])
                if not 0 <= cgpa <= 4:
                    raise ValueError()
            except ValueError:
                flash("CGPA must be a number between 0 and 4."); return redirect(url_for("issue"))
        # Attach expiry as a signed certificate field.
        data["expiry_date"]=expiry
        root,_=merkle_tree(data)
        signature=sign_root(root)
        claim=secrets.token_urlsafe(8)
        cert_no="CV-"+secrets.token_hex(4).upper()
        encrypted=encrypt_certificate_data(data)
        with connect() as c:
            c.execute("""INSERT INTO certificates(cert_no,owner_id,encrypted_data,merkle_root,signature,expiry,claimed,claim_hash,created_at)
                         VALUES(?,NULL,?,?,?,?,0,?,?)""",
                      (cert_no,encrypted,root,signature,expiry,sha(claim.encode()),datetime.now(timezone.utc).isoformat()))
        audit("ISSUED:"+cert_no)
        return render_template("issued.html", cert_no=cert_no, claim=claim, root=root)
    return render_template("issue.html")

@app.route("/claim", methods=["GET","POST"])
@role_required("student")
def claim():
    if request.method=="POST":
        cert_no=request.form.get("cert_no","").strip()
        code=request.form.get("code","").strip()
        with connect() as c: row=c.execute("SELECT * FROM certificates WHERE cert_no=?",(cert_no,)).fetchone()
        if not row or row["claimed"] or not hmac.compare_digest(row["claim_hash"],sha(code.encode())):
            flash("Certificate number or one-time claim code is incorrect, or already used.")
        else:
            # "AND claimed=0" keeps the code single-use even if two requests arrive together.
            with connect() as c: changed=c.execute("UPDATE certificates SET owner_id=?,claimed=1,claim_hash=NULL WHERE id=? AND claimed=0",(current_user()["id"],row["id"])).rowcount
            if not changed:
                flash("Certificate number or one-time claim code is incorrect, or already used.")
                return render_template("claim.html")
            audit("CLAIMED:"+cert_no); flash("Certificate successfully claimed.")
            return redirect(url_for("dashboard"))
    return render_template("claim.html")

@app.route("/share/<int:cert_id>", methods=["GET","POST"])
@role_required("student")
def share(cert_id):
    with connect() as c:
        if SECURE:
            row=c.execute("SELECT * FROM certificates WHERE id=? AND owner_id=?",(cert_id,current_user()["id"])).fetchone()
        else:
            row=c.execute("SELECT * FROM certificates WHERE id=?",(cert_id,)).fetchone()
    if not row: abort(404)
    try:
        data=decrypt_certificate_data(row["encrypted_data"])
    except DecryptionError:
        audit("DECRYPT_FAILED:"+row["cert_no"])
        flash("Unable to decrypt this certificate record securely.")
        return redirect(url_for("dashboard"))
    if request.method=="POST":
        selected=request.form.getlist("fields")
        allowed=list(data.keys())
        if not selected or len(selected) != len(set(selected)) or any(x not in allowed for x in selected):
            flash("Select at least one valid field."); return redirect(url_for("share",cert_id=cert_id))
        try:
            minutes=int(request.form.get("minutes","60"))
            if minutes<1 or minutes>10080: raise ValueError()
        except Exception:
            flash("Expiry must be between 1 and 10080 minutes."); return redirect(url_for("share",cert_id=cert_id))
        token=secrets.token_urlsafe(24)
        exp=(datetime.now(timezone.utc)+timedelta(minutes=minutes)).isoformat()
        with connect() as c:
            c.execute("INSERT INTO shares(token,cert_id,fields,expires_at,created_at) VALUES(?,?,?,?,?)",(token,cert_id,json.dumps(selected),exp,datetime.now(timezone.utc).isoformat()))
        audit("SHARE_CREATED:"+row["cert_no"])
        verify_url=build_verification_url(request.host_url, token)
        qr_data_uri=None
        try:
            qr_data_uri=generate_verification_qr_data_uri(request.host_url, token)
        except QRGenerationError:
            flash("Share link created, but QR code generation failed.")
        return render_template("share_created.html", token=token, verify_url=verify_url, qr_data_uri=qr_data_uri)
    return render_template("share.html", cert=row, fields=data)

@app.route("/verify/<token>")
def verify(token):
    with connect() as c:
        s=c.execute("SELECT * FROM shares WHERE token=?",(token,)).fetchone()
        if not s: return render_template("verify.html", result="INVALID LINK", details="This share link does not exist.")
        cert=c.execute("SELECT * FROM certificates WHERE id=?",(s["cert_id"],)).fetchone()
    if not cert:
        return render_template("verify.html", result="INVALID LINK", details="The referenced certificate could not be found.")
    now=datetime.now(timezone.utc)
    try: share_exp=datetime.fromisoformat(s["expires_at"])
    except Exception: share_exp=now-timedelta(seconds=1)
    if now > share_exp:
        return render_template("verify.html",result="LINK EXPIRED",details="The temporary sharing link has expired.")
    try:
        data=decrypt_certificate_data(cert["encrypted_data"])
    except DecryptionError:
        audit("VERIFIED:"+cert["cert_no"]+":TAMPERED")
        return render_template("verify.html",result="TAMPERED",details="Stored certificate data failed integrity verification (decryption error).")
    selected=json.loads(s["fields"])
    proofs={k:merkle_proof(data,k) for k in selected}
    proofs_valid=all(verify_proof(k,data[k],proofs[k],cert["merkle_root"]) for k in selected)
    signature_valid=verify_signature(cert["merkle_root"],cert["signature"])
    expired=date.today() > date.fromisoformat(cert["expiry"])
    revoked=bool(cert["revoked"])
    if revoked: result="REVOKED"
    elif expired: result="EXPIRED"
    elif not signature_valid or not proofs_valid: result="TAMPERED"
    else: result="GENUINE"
    audit("VERIFIED:"+cert["cert_no"]+":"+result)
    visible={k:data[k] for k in selected}
    return render_template("verify.html",result=result,details="Signature: "+str(signature_valid)+" | Merkle proofs: "+str(proofs_valid)+" | Certificate expiry: "+cert["expiry"],fields=visible,root=cert["merkle_root"])

@app.route("/revoke/<int:cert_id>", methods=["POST"])
@role_required("registrar")
def revoke(cert_id):
    with connect() as c:
        row=c.execute("SELECT cert_no FROM certificates WHERE id=?",(cert_id,)).fetchone()
        if not row: abort(404)
        changed=c.execute("UPDATE certificates SET revoked=1 WHERE id=? AND revoked=0",(cert_id,)).rowcount
    if changed: audit("REVOKED:"+row["cert_no"])
    flash("Certificate revoked." if changed else "Certificate was already revoked.")
    return redirect(url_for("dashboard"))

@app.route("/audit")
@role_required("registrar")
def audit_page():
    with connect() as c: rows=c.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 100").fetchall()
    intact,bad_id=verify_audit_chain()
    return render_template("audit.html",rows=rows,intact=intact,bad_id=bad_id)

@app.route("/about")
def about():
    return render_template("about.html")

if __name__=="__main__":
    init_keys(); init_db()
    print("CertVault running in " + MODE.upper() + " mode")
    app.run(debug=False)
