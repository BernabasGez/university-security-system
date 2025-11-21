from flask import Blueprint, render_template, redirect, url_for, flash, request, session
from flask_login import login_user, logout_user, current_user, login_required
from app import db, bcrypt
from app.models import User, AuditLog
import pyotp
import qrcode
import io
import base64
from datetime import datetime, timedelta
import re

bp = Blueprint('auth', __name__)

def log_action(action, user_id=None):
    """Helper function to log user activity."""
    ip = request.headers.get('X-Forwarded-For', request.remote_addr)
    log = AuditLog(user_id=user_id, ip_address=ip, action=action)
    db.session.add(log)
    db.session.commit()

def check_password_policy(password):
    """Enforce password policies."""
    if len(password) < 12:
        return False, "Password must be at least 12 characters long."
    if not re.search("[a-z]", password):
        return False, "Password must contain a lowercase letter."
    if not re.search("[A-Z]", password):
        return False, "Password must contain an uppercase letter."
    if not re.search("[0-9]", password):
        return False, "Password must contain a number."
    if not re.search("[!@#$%^&*()_+-=]", password):
        return False, "Password must contain a special character."
    return True, ""

@bp.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')

        is_valid, message = check_password_policy(password)
        if not is_valid:
            flash(message, 'danger')
            return redirect(url_for('auth.register'))

        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        user = User(username=username, email=email, password_hash=hashed_password)
        db.session.add(user)
        db.session.commit()
        log_action(f"New user registered: {username}")
        flash('Your account has been created! You are now able to log in', 'success')
        return redirect(url_for('auth.login'))
    return render_template('auth/register.html')

@bp.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('main.dashboard'))
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        user = User.query.filter_by(username=username).first()

        if user and user.lockout_until and user.lockout_until > datetime.utcnow():
            flash(f"Account is locked. Try again after {user.lockout_until.strftime('%Y-%m-%d %H:%M:%S')} UTC.", 'danger')
            return render_template('auth/login.html')

        if user and bcrypt.check_password_hash(user.password_hash, password):
            user.failed_login_attempts = 0
            db.session.commit()

            if user.otp_secret:
                session['username_for_mfa'] = user.username
                return redirect(url_for('auth.verify_mfa'))

            login_user(user, remember=True)
            log_action("User logged in successfully", user_id=user.id)
            return redirect(url_for('main.dashboard'))
        else:
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= 5:
                    user.lockout_until = datetime.utcnow() + timedelta(minutes=15)
                    log_action(f"Account locked for user: {username}", user_id=user.id)
                db.session.commit()
            log_action(f"Failed login attempt for username: {username}")
            flash('Login Unsuccessful. Please check username and password', 'danger')
    return render_template('auth/login.html')

@bp.route('/logout')
def logout():
    log_action("User logged out", user_id=current_user.id)
    logout_user()
    return redirect(url_for('auth.login'))

@bp.route('/setup_mfa')
@login_required
def setup_mfa():
    secret = pyotp.random_base32()
    current_user.otp_secret = secret
    db.session.commit()
    totp = pyotp.TOTP(secret)
    uri = totp.provisioning_uri(name=current_user.email, issuer_name='Secure University App')
    img = qrcode.make(uri)
    buf = io.BytesIO()
    img.save(buf)
    buf.seek(0)
    qr_code_data = base64.b64encode(buf.getvalue()).decode('ascii')
    log_action("User initiated MFA setup", user_id=current_user.id)
    return render_template('auth/setup_mfa.html', secret=secret, qr_code=qr_code_data)

@bp.route('/verify_mfa', methods=['GET', 'POST'])
def verify_mfa():
    username = session.get('username_for_mfa')
    if not username:
        return redirect(url_for('auth.login'))
    user = User.query.filter_by(username=username).first()
    if request.method == 'POST':
        token = request.form.get('token')
        totp = pyotp.TOTP(user.otp_secret)
        if totp.verify(token):
            login_user(user)
            session.pop('username_for_mfa', None)
            log_action("User passed MFA verification", user_id=user.id)
            return redirect(url_for('main.dashboard'))
        else:
            flash('Invalid MFA token.', 'danger')
            log_action("User failed MFA verification", user_id=user.id)
    return render_template('auth/verify_mfa.html')