# app.py
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
import sqlite3, os, json, base64
from hashlib import pbkdf2_hmac
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from datetime import datetime

# ---------- Configuration ----------
APP_SECRET = os.urandom(24)
DB_PATH = "messaging.db"
PBKDF2_ITERATIONS = 200_000
AES_KEY_BYTES = 32
RSA_BITS = 2048

app = Flask(__name__)
app.secret_key = APP_SECRET

# ---------- Utilities ----------
def b64(b: bytes) -> str:
    return base64.b64encode(b).decode('utf-8')

def ub64(s: str) -> bytes:
    return base64.b64decode(s.encode('utf-8'))

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute('''
    CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password_salt TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        rsa_public TEXT NOT NULL,
        enc_rsa_private TEXT NOT NULL
    )
    ''')
    c.execute('''
    CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sender TEXT NOT NULL,
        receiver TEXT NOT NULL,
        enc_aes_key TEXT NOT NULL,
        aes_nonce TEXT NOT NULL,
        aes_tag TEXT NOT NULL,
        ciphertext TEXT NOT NULL,
        timestamp TEXT NOT NULL
    )
    ''')
    conn.commit()
    conn.close()

def derive_key_from_password(password: str, salt: bytes, length=32) -> bytes:
    return pbkdf2_hmac('sha256', password.encode('utf-8'), salt, PBKDF2_ITERATIONS, dklen=length)

# ---------- Key & password helpers ----------
def make_password_hash(password: str):
    salt = get_random_bytes(16)
    pwd_hash = derive_key_from_password(password, salt, length=32)
    return salt, pwd_hash

def generate_rsa_keypair(password: str):
    key = RSA.generate(RSA_BITS)
    private_bytes = key.export_key(format='PEM')
    public_bytes = key.publickey().export_key(format='PEM')
    salt = get_random_bytes(16)
    dek = derive_key_from_password(password, salt, length=32)
    cipher = AES.new(dek, AES.MODE_GCM)
    ct, tag = cipher.encrypt_and_digest(private_bytes)
    enc_package = {
        "salt": b64(salt),
        "nonce": b64(cipher.nonce),
        "tag": b64(tag),
        "ciphertext": b64(ct)
    }
    return public_bytes.decode('utf-8'), json.dumps(enc_package)

def decrypt_rsa_private(enc_package_str: str, password: str):
    pkg = json.loads(enc_package_str)
    salt = ub64(pkg['salt'])
    nonce = ub64(pkg['nonce'])
    tag = ub64(pkg['tag'])
    ct = ub64(pkg['ciphertext'])
    dek = derive_key_from_password(password, salt, length=32)
    cipher = AES.new(dek, AES.MODE_GCM, nonce=nonce)
    try:
        priv_bytes = cipher.decrypt_and_verify(ct, tag)
    except ValueError:
        return None
    try:
        return RSA.import_key(priv_bytes)
    except Exception:
        return None

# ---------- DB user methods ----------
def user_exists(username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT 1 FROM users WHERE username=?", (username,))
    exists = c.fetchone() is not None
    conn.close()
    return exists

def create_user(username, password):
    salt, pwd_hash = make_password_hash(password)
    pub, enc_priv = generate_rsa_keypair(password)
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT INTO users(username, password_salt, password_hash, rsa_public, enc_rsa_private) VALUES (?, ?, ?, ?, ?)",
              (username, b64(salt), b64(pwd_hash), pub, enc_priv))
    conn.commit()
    conn.close()

def verify_password(username, password):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT password_salt, password_hash FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if not row:
        return False
    salt_b64, hash_b64 = row
    salt = ub64(salt_b64)
    expected = ub64(hash_b64)
    got = derive_key_from_password(password, salt, length=len(expected))
    return got == expected

def get_public_key(username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT rsa_public FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if not row: return None
    return RSA.import_key(row[0].encode('utf-8'))

def get_enc_private(username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT enc_rsa_private FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if not row: return None
    return row[0]

# ---------- Messaging ----------
def store_message(sender, receiver, enc_aes_key, nonce, tag, ciphertext):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
      INSERT INTO messages(sender, receiver, enc_aes_key, aes_nonce, aes_tag, ciphertext, timestamp)
      VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (sender, receiver, b64(enc_aes_key), b64(nonce), b64(tag), b64(ciphertext),
          datetime.utcnow().isoformat() + 'Z'))
    conn.commit()
    conn.close()

def get_inbox(username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, sender, timestamp FROM messages WHERE receiver=? ORDER BY id DESC", (username,))
    rows = c.fetchall()
    conn.close()
    return rows

def get_message_for_user(msg_id, username):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT sender, enc_aes_key, aes_nonce, aes_tag, ciphertext, timestamp FROM messages WHERE id=? AND receiver=?",
              (msg_id, username))
    row = c.fetchone()
    conn.close()
    return row

# ---------- Flask routes ----------
@app.route("/")
def index():
    user = session.get('username')
    return render_template("index.html", user=user)

@app.route("/register", methods=['GET','POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        if not username or not password:
            flash("Username and password required.", "error")
            return redirect(url_for('register'))
        if user_exists(username):
            flash("Username already exists.", "error")
            return redirect(url_for('register'))
        create_user(username, password)
        flash("Registration successful. Please login.", "success")
        return redirect(url_for('login'))
    return render_template("register.html")

@app.route("/login", methods=['GET','POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        if not verify_password(username, password):
            flash("Login failed.", "error")
            return redirect(url_for('login'))
        # decrypt private key and store it in session bytes (NOT recommended for prod; for demo only)
        enc_priv = get_enc_private(username)
        priv_key = decrypt_rsa_private(enc_priv, password)
        if priv_key is None:
            flash("Failed to unlock private key (wrong password).", "error")
            return redirect(url_for('login'))
        # storing private key PEM in session (in memory cookie) is insecure if session is client cookie;
        # Flask default session is signed cookie. For this demo we will store username only and keep
        # private key temporarily in server-side memory map (simple)
        session['username'] = username
        # store private key in a simple server-side in-memory dict
        app.config.setdefault('PRIV_KEYS', {})[username] = priv_key.export_key().decode('utf-8')
        flash("Logged in.", "success")
        return redirect(url_for('inbox'))
    return render_template("login.html")

@app.route("/logout")
def logout():
    user = session.pop('username', None)
    if user:
        app.config.get('PRIV_KEYS', {}).pop(user, None)
    flash("Logged out.", "info")
    return redirect(url_for('index'))

@app.route("/inbox")
def inbox():
    user = session.get('username')
    if not user:
        flash("Please login.", "error")
        return redirect(url_for('login'))
    rows = get_inbox(user)
    return render_template("inbox.html", messages=rows, user=user)

@app.route("/send", methods=['GET','POST'])
def send():
    user = session.get('username')
    if not user:
        flash("Please login.", "error")
        return redirect(url_for('login'))
    if request.method == 'POST':
        receiver = request.form['receiver'].strip()
        plaintext = request.form['message']
        if not receiver or not plaintext:
            flash("Receiver and message required.", "error")
            return redirect(url_for('send'))
        if receiver == user:
            flash("Can't send to yourself in demo.", "error")
            return redirect(url_for('send'))
        pub = get_public_key(receiver)
        if pub is None:
            flash("Receiver not found.", "error")
            return redirect(url_for('send'))
        # AES encrypt message
        aes_key = get_random_bytes(AES_KEY_BYTES)
        aes_cipher = AES.new(aes_key, AES.MODE_GCM)
        ct, tag = aes_cipher.encrypt_and_digest(plaintext.encode('utf-8'))
        nonce = aes_cipher.nonce
        # RSA encrypt AES key
        rsa_cipher = PKCS1_OAEP.new(pub)
        enc_aes_key = rsa_cipher.encrypt(aes_key)
        store_message(user, receiver, enc_aes_key, nonce, tag, ct)
        flash("Message sent and stored.", "success")
        return redirect(url_for('inbox'))
    return render_template("send.html", user=user)

@app.route("/read/<int:msg_id>")
def read(msg_id):
    user = session.get('username')
    if not user:
        flash("Please login.", "error")
        return redirect(url_for('login'))
    row = get_message_for_user(msg_id, user)
    if not row:
        flash("Message not found.", "error")
        return redirect(url_for('inbox'))
    sender, enc_aes_key_b64, nonce_b64, tag_b64, ct_b64, timestamp = row
    enc_aes_key = ub64(enc_aes_key_b64)
    nonce = ub64(nonce_b64)
    tag = ub64(tag_b64)
    ct = ub64(ct_b64)
    # get private key from server-side store
    priv_pem = app.config.get('PRIV_KEYS', {}).get(user)
    if priv_pem is None:
        flash("Private key not available in session (login again).", "error")
        return redirect(url_for('login'))
    priv_key = RSA.import_key(priv_pem.encode('utf-8'))
    try:
        rsa_cipher = PKCS1_OAEP.new(priv_key)
        aes_key = rsa_cipher.decrypt(enc_aes_key)
    except Exception:
        flash("Failed to decrypt AES key.", "error")
        return redirect(url_for('inbox'))
    try:
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        plaintext = cipher.decrypt_and_verify(ct, tag).decode('utf-8')
    except Exception:
        flash("Failed to decrypt / verify message.", "error")
        return redirect(url_for('inbox'))
    return render_template("read.html", sender=sender, timestamp=timestamp, plaintext=plaintext, user=user)

# ---------- Start ----------
if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
