import os
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps
from pathlib import Path

from flask import Flask, abort, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

BASE = Path(__file__).resolve().parent
DB = BASE / 'iam.db'
app = Flask(__name__)
app.config['SECRET_KEY'] = os.environ['FLASK_SECRET_KEY']
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax')
ROLES = {'Admin', 'Manager', 'Employee'}


def now():
    return datetime.now(timezone.utc)

def db():
    if 'db' not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_error):
    connection = g.pop('db', None)
    if connection is not None:
        connection.close()


def audit(event, username, details=''):
    db().execute('INSERT INTO audit (timestamp, username, event, details) VALUES (?, ?, ?, ?)',
                 (now().isoformat(), username, event, details))
    db().commit()


def init_db():
    with app.app_context():
        db().executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL, role TEXT NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until TEXT
        );
        CREATE TABLE IF NOT EXISTS audit (
            id INTEGER PRIMARY KEY, timestamp TEXT NOT NULL,
            username TEXT NOT NULL, event TEXT NOT NULL, details TEXT NOT NULL
        );
        ''')
        db().commit()
        if not db().execute('SELECT 1 FROM users LIMIT 1').fetchone():
            # Local demonstration account only. Change immediately for real use.
            db().execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                  ('admin', generate_password_hash(os.environ['IAM_ADMIN_PASSWORD']), 'Admin'))
            db().commit()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        user = db().execute('SELECT * FROM users WHERE id=? AND enabled=1', (session['user_id'],)).fetchone()
        if user is None:
            session.clear()
            return redirect(url_for('login'))
        g.user = user
        return view(*args, **kwargs)
    return wrapped


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if g.user['role'] != 'Admin':
            abort(403)
        return view(*args, **kwargs)
    return wrapped


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if user and user['locked_until']:
            try:
                if datetime.fromisoformat(user['locked_until']) > now():
                    audit('LOGIN_BLOCKED', username, 'Account temporarily locked')
                    flash('Invalid credentials or account unavailable.')
                    return render_template('login.html')
            except ValueError:
                pass
        if user and user['enabled'] and check_password_hash(user['password_hash'], password):
            db().execute('UPDATE users SET failed_attempts=0, locked_until=NULL WHERE id=?', (user['id'],))
            db().commit()
            session.clear()
            session['user_id'] = user['id']
            audit('LOGIN_SUCCESS', username)
            return redirect(url_for('dashboard'))
        if user and user['enabled']:
            attempts = user['failed_attempts'] + 1
            locked = (now() + timedelta(minutes=5)).isoformat() if attempts >= 5 else None
            db().execute('UPDATE users SET failed_attempts=?, locked_until=? WHERE id=?',
                         (attempts if attempts < 5 else 0, locked, user['id']))
            db().commit()
            if locked:
                audit('ACCOUNT_LOCKED', username, 'Five failed attempts; five-minute lockout')
        audit('LOGIN_FAILED', username)
        flash('Invalid credentials or account unavailable.')
    return render_template('login.html')


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    audit('LOGOUT', g.user['username'])
    session.clear()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def dashboard():
    users = db().execute('SELECT id, username, role, enabled, locked_until FROM users ORDER BY id').fetchall()
    logs = db().execute('SELECT * FROM audit ORDER BY id DESC LIMIT 25').fetchall() if g.user['role'] == 'Admin' else []
    return render_template('dashboard.html', user=g.user, users=users, logs=logs)


@app.route('/users', methods=['POST'])
@admin_required
def create_user():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    role = request.form.get('role', '')
    if not username or len(username) > 40 or len(password) < 12 or role not in ROLES:
        flash('Provide a username, a password of at least 12 characters, and a valid role.')
        return redirect(url_for('dashboard'))
    try:
        db().execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)',
                     (username, generate_password_hash(password), role))
        db().commit()
        audit('USER_CREATED', g.user['username'], f'{username}: {role}')
        flash('Employee account created.')
    except sqlite3.IntegrityError:
        flash('That username already exists.')
    return redirect(url_for('dashboard'))


@app.route('/users/<int:user_id>/toggle', methods=['POST'])
@admin_required
def toggle_user(user_id):
    if user_id == g.user['id']:
        flash('You cannot disable your own account.')
        return redirect(url_for('dashboard'))
    target = db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if not target:
        abort(404)
    new_state = 0 if target['enabled'] else 1
    db().execute('UPDATE users SET enabled=? WHERE id=?', (new_state, user_id))
    db().commit()
    audit('USER_STATUS_CHANGED', g.user['username'], f'{target["username"]}: enabled={new_state}')
    return redirect(url_for('dashboard'))


init_db()

if __name__ == '__main__':
    app.run(debug=False)
