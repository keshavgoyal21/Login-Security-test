"""
v2/app.py - Hardened Flask Web Application (V2)
===============================================
Mitigates every vulnerability demonstrated in V1:
  1. Parameterized SQL queries (`?` placeholders) prevent SQL Injection.
  2. Bcrypt salted password hashing protects stored credentials.
  3. Sliding-window IP rate limiting (HTTP 429) + temporary account lockout
     (HTTP 423) defeat automated brute-force attacks.
  4. Real-time security audit logging tracks failed logins, successful logins,
     repeated failures, temporary lockouts, and SQLi probes.
  5. Generic error responses prevent user enumeration and SQL schema leakage.
"""

import os
import sys
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import (
    HOST,
    V1_PORT,
    V2_PORT,
    V2_SECRET_KEY,
    TEMPLATES_DIR,
    STATIC_DIR,
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_DURATION_SECONDS,
)
from v2.database import (
    init_v2_db,
    authenticate_user_secure,
    register_user_v2,
    get_all_users_v2,
    get_security_logs,
    get_lockout_records,
)
from v2.security import (
    check_rate_limit,
    get_lockout_status,
    record_failed_attempt,
    reset_failed_attempts,
    detect_sqli_pattern,
    log_security_event,
)


def create_v2_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=TEMPLATES_DIR,
        static_folder=STATIC_DIR,
    )
    app.secret_key = V2_SECRET_KEY
    app.config["SESSION_COOKIE_NAME"] = "lab_v2_session"
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    # Automatically initialize V2 database on startup
    init_v2_db()

    def login_required_v2(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if "v2_user" not in session:
                flash("Authentication required to access the V2 protected dashboard.", "warning")
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)
        return wrapped

    @app.context_processor
    def inject_globals():
        return {
            "app_version": "V2",
            "is_secure": True,
            "v1_url": f"http://{HOST}:{V1_PORT}",
            "v2_url": f"http://{HOST}:{V2_PORT}",
            "current_user": session.get("v2_user"),
        }

    @app.route("/")
    def index():
        if "v2_user" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        executed_query = None
        db_error = None
        lockout_remaining = 0
        attempt_count = 0
        status_code = 200

        if request.method == "POST":
            source_ip = request.remote_addr or "127.0.0.1"
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            lock_key = f"user:{username.lower()}" if username else f"ip:{source_ip}"

            # 1. Inspect input for SQLi signatures for audit telemetry
            sqli_sig = detect_sqli_pattern(username) or detect_sqli_pattern(password)
            if sqli_sig:
                log_security_event(
                    event_type="SQLI_PROBE_DETECTED",
                    severity="HIGH",
                    username=username,
                    source_ip=source_ip,
                    details=f"Suspicious SQLi signature detected ('{sqli_sig}'). Neutralized by parameterized query.",
                )

            # 2. Check temporary account lockout status BEFORE verifying credentials
            is_locked, remaining, failed_attempts = get_lockout_status(lock_key)
            attempt_count = failed_attempts
            if is_locked:
                lockout_remaining = remaining
                log_security_event(
                    event_type="LOCKED_LOGIN_BLOCKED",
                    severity="WARNING",
                    username=username,
                    source_ip=source_ip,
                    details=f"Blocked login attempt while account '{lock_key}' is locked ({remaining}s remaining).",
                )
                flash(
                    f"Account temporarily locked due to repeated failed attempts. "
                    f"Please wait {remaining} seconds before trying again.",
                    "danger",
                )
                return (
                    render_template(
                        "login.html",
                        executed_query="SELECT id, username, email, password_hash, role, department FROM users WHERE username = ?",
                        db_error=None,
                        extracted_rows=[],
                        attempt_count=attempt_count,
                        lockout_remaining=lockout_remaining,
                    ),
                    423,
                )

            # 3. Check per-IP sliding-window rate limit
            allowed, retry_after = check_rate_limit(source_ip)
            if not allowed:
                log_security_event(
                    event_type="RATE_LIMIT_EXCEEDED",
                    severity="WARNING",
                    username=username,
                    source_ip=source_ip,
                    details=f"IP rate limit exceeded. Throttled for {retry_after}s.",
                )
                flash(
                    f"Too many login requests from your IP. Rate-limited — retry after {retry_after} seconds.",
                    "danger",
                )
                return (
                    render_template(
                        "login.html",
                        executed_query="SELECT id, username, email, password_hash, role, department FROM users WHERE username = ?",
                        db_error=None,
                        extracted_rows=[],
                        attempt_count=attempt_count,
                        lockout_remaining=retry_after,
                    ),
                    429,
                )

            # 4. Authenticate using parameterized SQL + bcrypt hash verification
            user, executed_query = authenticate_user_secure(username, password)

            if user:
                reset_failed_attempts(lock_key)
                session["v2_user"] = user
                session["v2_last_query"] = executed_query
                log_security_event(
                    event_type="LOGIN_SUCCESS",
                    severity="INFO",
                    username=user["username"],
                    source_ip=source_ip,
                    details="User authenticated successfully via parameterized query and bcrypt verification.",
                )
                flash(f"Authenticated securely to V2 as '{user['username']}'.", "success")
                return redirect(url_for("dashboard"))
            else:
                newly_locked, remaining_sec, current_failures = record_failed_attempt(
                    lock_key, username, source_ip
                )
                attempt_count = current_failures
                log_security_event(
                    event_type="LOGIN_FAILED",
                    severity="WARNING",
                    username=username,
                    source_ip=source_ip,
                    details=f"Invalid credentials supplied (Attempt {current_failures}/{MAX_FAILED_ATTEMPTS}).",
                )
                if newly_locked:
                    lockout_remaining = remaining_sec
                    status_code = 423
                    flash(
                        f"Maximum failed attempts ({MAX_FAILED_ATTEMPTS}) reached. "
                        f"Account locked for {LOCKOUT_DURATION_SECONDS} seconds.",
                        "danger",
                    )
                else:
                    status_code = 401
                    remaining_tries = max(0, MAX_FAILED_ATTEMPTS - current_failures)
                    flash(
                        f"Authentication failed. {remaining_tries} attempt(s) remaining before temporary lockout.",
                        "danger",
                    )

        return (
            render_template(
                "login.html",
                executed_query=executed_query,
                db_error=db_error,
                extracted_rows=[],
                attempt_count=attempt_count,
                lockout_remaining=lockout_remaining,
            ),
            status_code,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            source_ip = request.remote_addr or "127.0.0.1"
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "Student Analyst").strip()
            department = request.form.get("department", "Lab Sandbox").strip()

            if not username or not email or not password:
                flash("All required fields must be completed.", "danger")
            else:
                ok, msg = register_user_v2(username, email, password, role, department)
                if ok:
                    log_security_event(
                        event_type="USER_REGISTERED",
                        severity="INFO",
                        username=username,
                        source_ip=source_ip,
                        details="New dummy user registered with bcrypt password hash.",
                    )
                    flash(msg, "success")
                    return redirect(url_for("login"))
                flash(msg, "danger")

        return render_template("register.html")

    @app.route("/dashboard")
    @login_required_v2
    def dashboard():
        users_table = get_all_users_v2()
        security_logs = get_security_logs(limit=40)
        lockout_records = get_lockout_records()
        last_query = session.get(
            "v2_last_query",
            "SELECT id, username, email, password_hash, role, department FROM users WHERE username = ?",
        )
        return render_template(
            "dashboard.html",
            users_table=users_table,
            union_dump=[],
            last_query=last_query,
            security_logs=security_logs,
            lockout_records=lockout_records,
        )

    @app.route("/security-logs")
    def security_logs_view():
        """Dedicated public-accessible SOC telemetry view for live classroom demonstration."""
        logs = get_security_logs(limit=100)
        lockouts = get_lockout_records()
        return render_template(
            "security_logs.html",
            security_logs=logs,
            lockout_records=lockouts,
            max_attempts=MAX_FAILED_ATTEMPTS,
            lockout_duration=LOCKOUT_DURATION_SECONDS,
        )

    @app.route("/logout")
    def logout():
        user = session.pop("v2_user", None)
        session.pop("v2_last_query", None)
        if user:
            log_security_event(
                event_type="LOGOUT",
                severity="INFO",
                username=user.get("username", "unknown"),
                source_ip=request.remote_addr or "127.0.0.1",
                details="User logged out and session terminated.",
            )
        flash("Securely logged out of V2 Hardened Lab.", "info")
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    v2_app = create_v2_app()
    print(f"[+] Starting V2 HARDENED Lab on http://{HOST}:{V2_PORT} (LOCALHOST ONLY)")
    v2_app.run(host=HOST, port=V2_PORT, debug=False)
