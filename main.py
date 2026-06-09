# ==============================
# SECURE LOGIN SYSTEM (FASTAPI)
# ==============================

from fastapi import FastAPI, Request, Form, Depends, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
import sqlite3
import bcrypt
import secrets
import pyotp

app = FastAPI()

DB = "users.db"

# ==============================
# DATABASE SETUP
# ==============================

def init_db():
    conn = sqlite3.connect(DB)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            otp_secret TEXT
        )
    """)
    conn.commit()
    conn.close()

init_db()

# ==============================
# HELPER FUNCTIONS
# ==============================

def get_db():
    return sqlite3.connect(DB)

def hash_password(password: str):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt())

def verify_password(password: str, hashed: bytes):
    return bcrypt.checkpw(password.encode(), hashed)

# ==============================
# SESSION MANAGEMENT (BASIC)
# ==============================

sessions = {}

def create_session(username):
    token = secrets.token_hex(16)
    sessions[token] = username
    return token

def get_current_user(request: Request):
    token = request.cookies.get("session")
    if token in sessions:
        return sessions[token]
    raise HTTPException(status_code=401, detail="Unauthorized")

# ==============================
# ROUTES
# ==============================

@app.get("/", response_class=HTMLResponse)
def home():
    return """
    <h2>Secure Login System</h2>
    <a href='/register'>Register</a><br>
    <a href='/login'>Login</a>
    """

# ==============================
# REGISTER
# ==============================

@app.get("/register", response_class=HTMLResponse)
def register_form():
    return """
    <form method="post">
        Username: <input name="username"/><br>
        Password: <input name="password" type="password"/><br>
        <button type="submit">Register</button>
    </form>
    """

@app.post("/register")
def register(username: str = Form(...), password: str = Form(...)):
    
    # Basic validation
    if len(username) < 3 or len(password) < 6:
        return "Weak username or password"

    conn = get_db()
    cursor = conn.cursor()

    hashed = hash_password(password)
    otp_secret = pyotp.random_base32()

    try:
        cursor.execute(
            "INSERT INTO users (username, password, otp_secret) VALUES (?, ?, ?)",
            (username, hashed, otp_secret)
        )
        conn.commit()
    except:
        return "User already exists"

    return f"User created! Save this 2FA secret: {otp_secret}"

# ==============================
# LOGIN
# ==============================

@app.get("/login", response_class=HTMLResponse)
def login_form():
    return """
    <form method="post">
        Username: <input name="username"/><br>
        Password: <input name="password" type="password"/><br>
        OTP (if enabled): <input name="otp"/><br>
        <button type="submit">Login</button>
    </form>
    """

@app.post("/login")
def login(
    username: str = Form(...),
    password: str = Form(...),
    otp: str = Form(None)
):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute(
        "SELECT password, otp_secret FROM users WHERE username=?",
        (username,)
    )
    user = cursor.fetchone()

    if not user:
        return "Invalid credentials"

    stored_hash, otp_secret = user

    if not verify_password(password, stored_hash):
        return "Invalid credentials"

    # 2FA verification (optional)
    if otp:
        totp = pyotp.TOTP(otp_secret)
        if not totp.verify(otp):
            return "Invalid OTP"

    session_token = create_session(username)

    response = RedirectResponse("/dashboard", status_code=302)
    response.set_cookie("session", session_token)
    return response

# ==============================
# DASHBOARD (PROTECTED)
# ==============================

@app.get("/dashboard", response_class=HTMLResponse)
def dashboard(user: str = Depends(get_current_user)):
    return f"<h2>Welcome {user}</h2><a href='/logout'>Logout</a>"

# ==============================
# LOGOUT
# ==============================

@app.get("/logout")
def logout(request: Request):
    token = request.cookies.get("session")
    sessions.pop(token, None)

    response = RedirectResponse("/")
    response.delete_cookie("session")
    return response