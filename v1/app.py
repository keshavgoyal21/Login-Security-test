"""
v1/app.py - Deliberately Vulnerable Flask Web Application (V1)
==============================================================
WARNING: FOR LOCALHOST EDUCATIONAL LAB USE ONLY!
Never expose this application to a public network or deploy it in production.

Vulnerabilities present in V1:
  1. SQL Injection (CWE-89) via string-concatenated login query.
  2. Plaintext Password Storage (CWE-256) in SQLite database.
  3. Missing Brute-Force Controls (CWE-307): no rate limiting or lockout.
  4. Insufficient Security Logging (CWE-778): failed logins and SQLi payloads are
     not recorded to a security audit log.
  5. Verbose Error Disclosure (CWE-209): raw SQL syntax errors are displayed on screen.
"""

import os
import sys
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import (
    HOST,
    V1_PORT,
    V1_SECRET_KEY,
    TEMPLATES_DIR,
    STATIC_DIR,
    V2_PORT,
)
from v1.database import (
    init_v1_db,
    authenticate_user_vulnerable,
    register_user_v1,
    get_all_users_v1,
)


def create_v1_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=TEMPLATES_DIR,
        static_folder=STATIC_DIR,
    )
    app.secret_key = V1_SECRET_KEY
    app.config["SESSION_COOKIE_NAME"] = "lab_v1_session"

    # Automatically initialize V1 database on startup
    init_v1_db()

    def login_required_v1(view_func):
        @wraps(view_func)
        def wrapped(*args, **kwargs):
            if "v1_user" not in session:
                flash("Authentication required to view the V1 protected dashboard.", "warning")
                return redirect(url_for("login"))
            return view_func(*args, **kwargs)
        return wrapped

    @app.context_processor
    def inject_globals():
        return {
            "app_version": "V1",
            "is_secure": False,
            "v1_url": f"http://{HOST}:{V1_PORT}",
            "v2_url": f"http://{HOST}:{V2_PORT}",
            "current_user": session.get("v1_user"),
        }

    @app.route("/")
    def index():
        if "v1_user" in session:
            return redirect(url_for("dashboard"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    def login():
        executed_query = None
        db_error = None
        extracted_rows = []
        attempt_count = session.get("v1_attempts", 0)

        if request.method == "POST":
            username = request.form.get("username", "")
            password = request.form.get("password", "")
            attempt_count += 1
            session["v1_attempts"] = attempt_count

            # Calls intentionally vulnerable string-concatenated SQL login
            user, executed_query, rows, db_error = authenticate_user_vulnerable(username, password)
            extracted_rows = rows

            if user:
                session["v1_user"] = {
                    "id": user["id"],
                    "username": user["username"],
                    "email": user["email"],
                    "role": user["role"],
                    "department": user["department"],
                }
                # Store any extra UNION-extracted rows in session for lab demonstration visibility
                session["v1_union_dump"] = rows if len(rows) > 1 else []
                session["v1_last_query"] = executed_query
                flash(f"Logged in to V1 as '{user['username']}'.", "success")
                return redirect(url_for("dashboard"))
            else:
                if db_error:
                    flash(f"SQLite Syntax Error Exposed: {db_error}", "danger")
                else:
                    flash("Invalid credentials (V1 — unlimited attempts permitted, nothing logged).", "danger")

        return render_template(
            "login.html",
            executed_query=executed_query,
            db_error=db_error,
            extracted_rows=extracted_rows,
            attempt_count=attempt_count,
            lockout_remaining=0,
        )

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "Student Analyst").strip()
            department = request.form.get("department", "Lab Sandbox").strip()

            if not username or not email or not password:
                flash("Username, email, and password are required.", "danger")
            else:
                ok, msg = register_user_v1(username, email, password, role, department)
                if ok:
                    flash(msg, "warning")
                    return redirect(url_for("login"))
                flash(msg, "danger")

        return render_template("register.html")

    @app.route("/dashboard")
    @login_required_v1
    def dashboard():
        users_table = get_all_users_v1()
        union_dump = session.get("v1_union_dump", [])
        last_query = session.get("v1_last_query", "N/A")
        return render_template(
            "dashboard.html",
            users_table=users_table,
            union_dump=union_dump,
            last_query=last_query,
            security_logs=[],
            lockout_records=[],
        )

    @app.route("/logout")
    def logout():
        session.pop("v1_user", None)
        session.pop("v1_union_dump", None)
        session.pop("v1_last_query", None)
        flash("Logged out of V1 Vulnerable Lab.", "info")
        return redirect(url_for("login"))

    return app


if __name__ == "__main__":
    v1_app = create_v1_app()
    print(f"[!] Starting V1 VULNERABLE Lab on http://{HOST}:{V1_PORT} (LOCALHOST ONLY)")
    v1_app.run(host=HOST, port=V1_PORT, debug=False)
