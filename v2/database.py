"""
v2/database.py - Hardened Database Layer (V2)
=============================================
SECURITY CONTROLS IMPLEMENTED HERE:
1. Parameterized / Prepared SQL Queries (`?` placeholders):
   Every query separates SQL code from user-supplied parameters. Even if a user
   enters `' OR '1'='1' --` or `UNION SELECT ...`, SQLite treats the entire input
   strictly as a literal string value for `username`, never as executable SQL.
2. Bcrypt Salted Password Hashing:
   Only salted bcrypt hashes (`$2b$12$...`) are stored in `users.password_hash`.
   Plaintext passwords are never saved to disk.
3. Dedicated Audit & Lockout Tables:
   - `security_logs`: stores structured security events for live inspection.
   - `login_lockouts`: persists failed attempt counters and lockout timestamps.
"""

import sqlite3
from typing import Any, Dict, List, Optional, Tuple
from config import V2_DB_PATH, DUMMY_TARGET_USERNAME, DUMMY_TARGET_PASSWORD
from v2.security import hash_password, verify_password


def get_v2_connection() -> sqlite3.Connection:
    """Return a SQLite connection to the V2 hardened database."""
    conn = sqlite3.connect(V2_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_v2_db() -> None:
    """Create V2 hardened tables and seed fictional dummy users with bcrypt hashes."""
    conn = get_v2_connection()
    cur = conn.cursor()

    # SECURE DESIGN: Stores `password_hash` (bcrypt), never plaintext passwords
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Analyst',
            department TEXT NOT NULL DEFAULT 'Security Operations',
            created_at TEXT NOT NULL
        )
    """)

    # Dummy confidential table exists in V2 as well to prove UNION SQLi fails completely
    cur.execute("""
        CREATE TABLE IF NOT EXISTS lab_confidential_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_code TEXT NOT NULL,
            secret_label TEXT NOT NULL,
            dummy_token TEXT NOT NULL
        )
    """)

    # Brute-force failure counter and lockout state table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS login_lockouts (
            lock_key TEXT PRIMARY KEY,
            failed_attempts INTEGER NOT NULL DEFAULT 0,
            locked_until REAL NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        )
    """)

    # Security audit trail table
    cur.execute("""
        CREATE TABLE IF NOT EXISTS security_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            username TEXT NOT NULL,
            source_ip TEXT NOT NULL,
            details TEXT NOT NULL
        )
    """)

    # Seed fictional dummy users with bcrypt hashes if empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        dummy_users = [
            ("admin", "admin@cyberlab.local", hash_password("Admin@Lab999"), "Lead Architect", "Infrastructure", "2026-01-10 09:00:00"),
            (DUMMY_TARGET_USERNAME, "alex.mercer@cyberlab.local", hash_password(DUMMY_TARGET_PASSWORD), "Junior Analyst", "SOC Tier 1", "2026-01-12 11:30:00"),
            ("priya.nair", "priya.nair@cyberlab.local", hash_password("CyberShield!42"), "Security Engineer", "AppSec", "2026-01-15 14:20:00"),
            ("rohan.verma", "rohan.verma@cyberlab.local", hash_password("BlueTeam#2026"), "Incident Responder", "DFIR", "2026-01-18 16:45:00"),
        ]
        cur.executemany(
            "INSERT INTO users (username, email, password_hash, role, department, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            dummy_users,
        )

    cur.execute("SELECT COUNT(*) FROM lab_confidential_records")
    if cur.fetchone()[0] == 0:
        dummy_records = [
            ("LAB-KEY-01", "Dummy Staging API Key", "DUMMY_API_KEY_98A7B6C5_NOT_REAL"),
            ("LAB-KEY-02", "Dummy Backup Encryption Token", "DUMMY_VAULT_TOKEN_11223344_TEST"),
            ("LAB-KEY-03", "Dummy Internal Webhook Secret", "DUMMY_WEBHOOK_XYZ987_EDUCATIONAL"),
        ]
        cur.executemany(
            "INSERT INTO lab_confidential_records (record_code, secret_label, dummy_token) VALUES (?, ?, ?)",
            dummy_records,
        )

    conn.commit()
    conn.close()


def authenticate_user_secure(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str]:
    """
    SECURE AUTHENTICATION FUNCTION USING PARAMETERIZED QUERY + BCRYPT.

    How this prevents SQL Injection:
      1. Uses a bound parameter placeholder (`WHERE username = ?`).
      2. The SQLite driver passes `username` separately from the compiled SQL AST,
         so special characters like `'`, `--`, or `UNION SELECT` are treated strictly
         as literal data and can never alter query structure.
      3. Password verification is performed in Python using `verify_password()`
         (bcrypt constant-time hash comparison), never inside raw SQL string matching.
    """
    parameterized_sql = (
        "SELECT id, username, email, password_hash, role, department "
        "FROM users WHERE username = ?"
    )

    conn = get_v2_connection()
    cur = conn.cursor()
    cur.execute(parameterized_sql, (username,))
    row = cur.fetchone()
    conn.close()

    if row and verify_password(password, row["password_hash"]):
        user_dict = {
            "id": row["id"],
            "username": row["username"],
            "email": row["email"],
            "role": row["role"],
            "department": row["department"],
        }
        return user_dict, parameterized_sql

    return None, parameterized_sql


def register_user_v2(username: str, email: str, password: str, role: str = "Student Analyst", department: str = "Lab Sandbox") -> Tuple[bool, str]:
    """Register a new dummy user in V2 with bcrypt password hashing and parameterized SQL."""
    if len(password) < 8:
        return False, "Password policy requires at least 8 characters in V2."

    pw_hash = hash_password(password)
    conn = get_v2_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            """
            INSERT INTO users (username, email, password_hash, role, department, created_at)
            VALUES (?, ?, ?, ?, ?, datetime('now'))
            """,
            (username.strip(), email.strip(), pw_hash, role.strip() or "Student Analyst", department.strip() or "Lab Sandbox"),
        )
        conn.commit()
        conn.close()
        return True, "Account registered securely in V2 using bcrypt salted hashing."
    except sqlite3.IntegrityError:
        conn.close()
        return False, "Username already exists in V2 database."
    except sqlite3.Error:
        conn.close()
        return False, "Unable to complete registration due to a database constraint."


def get_all_users_v2() -> List[Dict[str, Any]]:
    """Fetch V2 users showing truncated bcrypt hashes for safe educational comparison."""
    conn = get_v2_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, username, email, password_hash, role, department, created_at FROM users ORDER BY id ASC")
    rows = []
    for r in cur.fetchall():
        d = dict(r)
        # Rename key to `password` in template view so V1/V2 dashboard table stays uniform
        d["password"] = d["password_hash"]
        rows.append(d)
    conn.close()
    return rows


def get_security_logs(limit: int = 50) -> List[Dict[str, Any]]:
    """Return recent security events from V2 `security_logs` table."""
    conn = get_v2_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, timestamp, event_type, severity, username, source_ip, details "
        "FROM security_logs ORDER BY id DESC LIMIT ?",
        (limit,),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_lockout_records() -> List[Dict[str, Any]]:
    """Return active or tracked lockout counters for dashboard display."""
    conn = get_v2_connection()
    cur = conn.cursor()
    cur.execute(
        "SELECT lock_key, failed_attempts, locked_until, updated_at "
        "FROM login_lockouts ORDER BY updated_at DESC"
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows
