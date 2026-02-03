from flask import Flask, render_template, request, redirect, url_for, session, flash, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
import secrets
import sqlite3
from datetime import datetime, timedelta
from captcha.image import ImageCaptcha
from flask_mail import Mail, Message
import os

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# ---------------- MAIL CONFIG ----------------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'anirudhguptha2004@gmail.com'
app.config['MAIL_PASSWORD'] = 'kqgv mtjq gdic yipw'
app.config['MAIL_DEFAULT_SENDER'] = 'anirudhguptha2004@gmail.com'
mail = Mail(app)

# ---------------- DATABASE ----------------
DB_NAME = "flask.db"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    con = get_db()
    cur = con.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        email TEXT UNIQUE,
        password TEXT,
        reset_token TEXT,
        reset_token_expiry TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        title TEXT,
        content TEXT,
        category TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    con.commit()
    con.close()

# Create DB automatically
if not os.path.exists(DB_NAME):
    init_db()

# ---------------- CAPTCHA ----------------
image = ImageCaptcha(width=280, height=90)

@app.route("/captcha")
def captcha():
    text = ''.join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(6))
    session["captcha"] = text
    data = image.generate(text)
    res = make_response(data.getvalue())
    res.headers["Content-Type"] = "image/png"
    return res

# ---------------- LOGIN REQUIRED ----------------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated

# ---------------- REGISTER ----------------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        u = request.form["username"]
        e = request.form["email"]
        p = request.form["password"]
        cp = request.form["confirm_password"]

        if p != cp:
            flash("Passwords do not match", "danger")
            return redirect("/register")

        con = get_db()
        cur = con.cursor()

        cur.execute("SELECT id FROM users WHERE username=? OR email=?", (u, e))
        if cur.fetchone():
            flash("User already exists", "danger")
            return redirect("/register")

        cur.execute(
            "INSERT INTO users (username,email,password) VALUES (?,?,?)",
            (u, e, generate_password_hash(p))
        )
        con.commit()
        con.close()

        flash("Registered successfully", "success")
        return redirect("/login")

    return render_template("register.html")

# ---------------- LOGIN ----------------
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form["username"]
        p = request.form["password"]

        con = get_db()
        cur = con.cursor()
        cur.execute("SELECT * FROM users WHERE username=?", (u,))
        user = cur.fetchone()
        con.close()

        if user and check_password_hash(user["password"], p):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect("/")
        flash("Invalid credentials", "danger")

    return render_template("login.html")

# ---------------- LOGOUT ----------------
@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")

# ---------------- VIEW NOTES ----------------
@app.route("/")
@login_required
def home():
    con = get_db()
    cur = con.cursor()
    cur.execute(
        "SELECT * FROM notes WHERE user_id=? ORDER BY created_at DESC",
        (session["user_id"],)
    )
    notes = cur.fetchall()
    con.close()
    return render_template("view_all.html", notes=notes)

# ---------------- ADD NOTE ----------------
@app.route("/add", methods=["GET", "POST"])
@login_required
def add_note():
    if request.method == "POST":
        t = request.form["title"]
        c = request.form["content"]

        con = get_db()
        cur = con.cursor()
        cur.execute(
            "INSERT INTO notes (user_id,title,content) VALUES (?,?,?)",
            (session["user_id"], t, c)
        )
        con.commit()
        con.close()
        return redirect("/")

    return render_template("add_note.html")

# ---------------- DELETE NOTE ----------------
@app.route("/delete/<int:id>")
@login_required
def delete_note(id):
    con = get_db()
    cur = con.cursor()
    cur.execute("DELETE FROM notes WHERE id=? AND user_id=?", (id, session["user_id"]))
    con.commit()
    con.close()
    return redirect("/")

# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
