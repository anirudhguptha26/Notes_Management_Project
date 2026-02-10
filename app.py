from flask import Flask, render_template, request, redirect, url_for, session, flash, make_response
from werkzeug.security import generate_password_hash, check_password_hash
import sqlite3
from functools import wraps
import secrets
from captcha.image import ImageCaptcha
from flask_mail import Mail, Message
from datetime import datetime, timedelta

app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

# ---------------- MAIL ----------------
app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'anirudhguptha2004@gmail.com'
app.config['MAIL_PASSWORD'] = 'kqgv mtjq gdic yipw'
app.config['MAIL_DEFAULT_SENDER'] = 'anirudhguptha2004@gmail.com'
mail = Mail(app)

# ---------------- SQLITE DB ----------------
DB_NAME = "database.db"

def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

# ---------------- CAPTCHA ----------------
image = ImageCaptcha(width=280, height=90)

# ---------------- LOGIN REQUIRED ----------------
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please login first", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

# ---------------- CONTACT ----------------
@app.route("/contact")
def contact():
    return render_template("contact.html")

# ---------------- FORGOT PASSWORD ----------------
@app.route('/forgot', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT id FROM users WHERE email=?", (email,))
        user = cur.fetchone()

        if not user:
            flash("Email not registered", "danger")
            return redirect(url_for('forgot_password'))

        token = secrets.token_urlsafe(32)
        expiry = datetime.now() + timedelta(minutes=30)

        cur.execute(
            "UPDATE users SET reset_token=?, reset_token_expiry=? WHERE email=?",
            (token, expiry, email)
        )
        conn.commit()
        conn.close()

        reset_link = url_for('reset_password', token=token, _external=True)

        msg = Message(
            "Password Reset",
            recipients=[email],
            body=f"Reset link:\n{reset_link}\nValid 30 minutes"
        )
        mail.send(msg)

        flash("Reset link sent", "info")
        return redirect(url_for('login'))

    return render_template("forgot_password.html")

# ---------------- RESET ----------------
@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset_password(token):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT id, reset_token_expiry FROM users WHERE reset_token=?",
        (token,)
    )
    user = cur.fetchone()

    if not user or datetime.fromisoformat(user['reset_token_expiry']) < datetime.now():
        flash("Link expired", "danger")
        return redirect(url_for('login'))

    if request.method == 'POST':
        hashed = generate_password_hash(request.form['password'])

        cur.execute(
            "UPDATE users SET password=?, reset_token=NULL, reset_token_expiry=NULL WHERE id=?",
            (hashed, user['id'])
        )
        conn.commit()
        conn.close()

        flash("Password reset successful", "success")
        return redirect(url_for('login'))

    conn.close()
    return render_template("reset_password.html")

# ---------------- CAPTCHA IMAGE ----------------
@app.route('/captcha')
def captcha():
    text = ''.join(secrets.choice('ABCDEFGH123456789') for _ in range(6))
    session['captcha'] = text

    data = image.generate(text)
    response = make_response(data.getvalue())
    response.headers['Content-Type'] = 'image/png'
    return response

# ---------------- ABOUT ----------------
@app.route('/about')
def about():
    return render_template('about.html')

# ---------------- DASHBOARD (FIXED) ----------------
@app.route('/')
@app.route('/view_all')
@login_required
def view_all():
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM notes WHERE user_id=? ORDER BY created_at DESC",
        (session['user_id'],)
    )
    rows = cur.fetchall()
    conn.close()

    # ✅ Convert SQLite string → datetime object
    notes = []
    for r in rows:
        note = dict(r)
        note['created_at'] = datetime.fromisoformat(note['created_at'])
        notes.append(note)

    return render_template(
        "view_all.html",
        notes=notes,
        username=session['username']
    )

# ---------------- REGISTER ----------------
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        if request.form['captcha'].upper() != session.get('captcha'):
            flash("Invalid CAPTCHA", "danger")
            return redirect(url_for('register'))

        if request.form['password'] != request.form['confirm_password']:
            flash("Passwords mismatch", "danger")
            return redirect(url_for('register'))

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            "SELECT id FROM users WHERE username=? OR email=?",
            (request.form['username'], request.form['email'])
        )

        if cur.fetchone():
            flash("User already exists", "danger")
            return redirect(url_for('register'))

        cur.execute(
            "INSERT INTO users (username,email,password) VALUES (?,?,?)",
            (
                request.form['username'],
                request.form['email'],
                generate_password_hash(request.form['password'])
            )
        )

        conn.commit()
        conn.close()

        flash("Registered successfully", "success")
        return redirect(url_for('login'))

    return render_template("register.html")

# ---------------- LOGIN ----------------
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':

        if request.form['captcha'].upper() != session.get('captcha'):
            flash("Invalid CAPTCHA", "danger")
            return redirect(url_for('login'))

        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            "SELECT * FROM users WHERE username=?",
            (request.form['username'],)
        )
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user['password'], request.form['password']):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['email'] = user['email']
            return redirect(url_for('view_all'))

        flash("Invalid credentials", "danger")

    return render_template("login.html")

# ---------------- LOGOUT ----------------
@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ---------------- ADD NOTE ----------------
@app.route('/add_note', methods=['GET', 'POST'])
@login_required
def add_note():
    if request.method == 'POST':
        conn = get_db()
        cur = conn.cursor()

        cur.execute(
            "INSERT INTO notes (user_id,title,content,category) VALUES (?,?,?,?)",
            (
                session['user_id'],
                request.form['title'],
                request.form['content'],
                request.form.get('category','General')
            )
        )

        conn.commit()
        conn.close()
        return redirect(url_for('view_all'))

    return render_template("add_note.html")

# ---------------- DELETE ----------------
@app.route('/delete_note/<int:note_id>')
@login_required
def delete_note(note_id):
    conn = get_db()
    cur = conn.cursor()
    cur.execute("DELETE FROM notes WHERE id=? AND user_id=?", (note_id, session['user_id']))
    conn.commit()
    conn.close()
    return redirect(url_for('view_all'))

# ---------------- SEARCH ----------------
@app.route('/search')
@login_required
def search():
    q = request.args.get("q","")

    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        """SELECT * FROM notes WHERE user_id=? 
           AND (title LIKE ? OR content LIKE ?)""",
        (session['user_id'], f"%{q}%", f"%{q}%")
    )

    rows = cur.fetchall()
    conn.close()

    notes = []
    for r in rows:
        note = dict(r)
        note['created_at'] = datetime.fromisoformat(note['created_at'])
        notes.append(note)

    return render_template(
        "view_all.html",
        notes=notes,
        username=session['username'],
        search_query=q
    )

# ---------------- PROFILE ----------------
@app.route('/profile')
@login_required
def profile():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT * FROM users WHERE id=?", (session['user_id'],))
    user = cur.fetchone()

    cur.execute("SELECT COUNT(*) AS count FROM notes WHERE user_id=?", (session['user_id'],))
    note_count = cur.fetchone()['count']

    conn.close()

    return render_template("profile.html", user=user, note_count=note_count)

@app.route('/note/<int:note_id>')
@login_required
def view_note(note_id):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM notes WHERE id=? AND user_id=?",
        (note_id, session['user_id'])
    )
    note = cur.fetchone()
    conn.close()

    if not note:
        flash("Note not found", "warning")
        return redirect(url_for('view_all'))

    # Convert created_at string → datetime
    note = dict(note)
    note['created_at'] = datetime.fromisoformat(note['created_at'])

    return render_template("view_note.html", note=note)

@app.route('/note/edit/<int:note_id>', methods=['GET', 'POST'])
@login_required
def edit_note(note_id):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT * FROM notes WHERE id=? AND user_id=?",
        (note_id, session['user_id'])
    )
    note = cur.fetchone()

    if not note:
        conn.close()
        flash("Note not found", "warning")
        return redirect(url_for('view_all'))

    if request.method == 'POST':
        title = request.form['title']
        content = request.form['content']
        category = request.form.get('category', 'General')

        cur.execute(
            """
            UPDATE notes
            SET title=?, content=?, category=?
            WHERE id=? AND user_id=?
            """,
            (title, content, category, note_id, session['user_id'])
        )

        conn.commit()
        conn.close()
        flash("Note updated successfully", "success")
        return redirect(url_for('view_note', note_id=note_id))

    # Convert created_at for display
    note = dict(note)
    note['created_at'] = datetime.fromisoformat(note['created_at'])

    conn.close()
    return render_template("edit_note.html", note=note)


# ---------------- RUN ----------------
if __name__ == "__main__":
    app.run(debug=True)
