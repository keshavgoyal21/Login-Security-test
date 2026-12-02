"""
v1/database.py - Deliberately Insecure Database Layer (V1)
=========================================================
VULNERABILITIES DEMONSTRATED HERE:
1. Plaintext password storage: Passwords are stored directly in cleartext in the
   `users` table without hashing or salting. Anyone with read access to the DB
   (or via SQL Injection UNION dump) can immediately read every user's password.
2. String-concatenated SQL queries: `authenticate_user_vulnerable()` builds SQL
   queries using Python f-strings (`f"SELECT ... WHERE username = '{username}' ..."`),
   allowing attackers to alter SQL query logic via crafted input.
3. Unprotected secondary table (`lab_confidential_records`): Contains dummy lab
   API tokens/flags that can be extracted using a UNION-based SQL injection payload
   from the login form.
"""

import sqlite3
from typing import Any, Dict, List, Optional, Tuple
from config import V1_DB_PATH, DUMMY_TARGET_USERNAME, DUMMY_TARGET_PASSWORD


def get_v1_connection() -> sqlite3.Connection:
    """Return a SQLite connection to the V1 vulnerable database."""
    conn = sqlite3.connect(V1_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_v1_db() -> None:
    """Create V1 tables and seed fictional dummy users and dummy lab records."""
    conn = get_v1_connection()
    cur = conn.cursor()

    # INSECURE DESIGN: `password` column stores raw plaintext passwords!
    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'Analyst',
            department TEXT NOT NULL DEFAULT 'Security Operations',
            created_at TEXT NOT NULL
        )
    """)

    # Dummy sensitive lab table used to demonstrate UNION-based SQLi data extraction
    cur.execute("""
        CREATE TABLE IF NOT EXISTS lab_confidential_records (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            record_code TEXT NOT NULL,
            secret_label TEXT NOT NULL,
            dummy_token TEXT NOT NULL
        )
    """)

    # Seed fictional dummy users if table is empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        dummy_users = [
            ("admin", "admin@cyberlab.local", "Admin@Lab999", "Lead Architect", "Infrastructure", "2026-01-10 09:00:00"),
            (DUMMY_TARGET_USERNAME, "alex.mercer@cyberlab.local", DUMMY_TARGET_PASSWORD, "Junior Analyst", "SOC Tier 1", "2026-01-12 11:30:00"),
            ("priya.nair", "priya.nair@cyberlab.local", "CyberShield!42", "Security Engineer", "AppSec", "2026-01-15 14:20:00"),
            ("rohan.verma", "rohan.verma@cyberlab.local", "BlueTeam#2026", "Incident Responder", "DFIR", "2026-01-18 16:45:00"),
        ]
        cur.executemany(
            "INSERT INTO users (username, email, password, role, department, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            dummy_users,
        )

    # Seed fictional dummy records for UNION SELECT demonstration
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


def authenticate_user_vulnerable(username: str, password: str) -> Tuple[Optional[Dict[str, Any]], str, List[Dict[str, Any]], Optional[str]]:
    """
    DELIBERATELY VULNERABLE AUTHENTICATION FUNCTION (DO NOT USE IN PRODUCTION).

    Why this is vulnerable:
    User input (`username` and `password`) is directly concatenated into the SQL
    query string using an f-string. The database engine cannot distinguish between
    SQL syntax written by the developer and SQL commands injected by the user.

    For example:
      - Input username: `' OR '1'='1' --`
      - Resulting SQL:  SELECT id, username, email, role, department, password FROM users WHERE username = '' OR '1'='1' --' AND password = '...'
      - The `--` comments out the password check, and `'1'='1'` evaluates to TRUE,
        logging the attacker in as the first user in the table (admin) without a password!

      - Input username: `' UNION SELECT 1, record_code, dummy_token, secret_label, 'EXTRACTED', 'N/A' FROM lab_confidential_records --`
      - Allows extracting rows from other tables in the database (UNION-based SQLi).

    Returns:
      (matched_user_dict_or_None, executed_sql_query, all_returned_rows, db_error_or_None)
    """
    # VULNERABLE STRING CONCATENATION:
    query = (
        f"SELECT id, username, email, role, department, password "
        f"FROM users WHERE username = '{username}' AND password = '{password}'"
    )

    conn = get_v1_connection()
    cur = conn.cursor()
    try:
        cur.execute(query)
        rows = [dict(r) for r in cur.fetchall()]
        conn.close()
        user = rows[0] if rows else None
        return user, query, rows, None
    except sqlite3.Error as exc:
        conn.close()
        # Verbose SQL error returned to caller (also an insecure practice: error-based info leak)
        return None, query, [], str(exc)


def register_user_v1(username: str, email: str, password: str, role: str = "Student Analyst", department: str = "Lab Sandbox") -> Tuple[bool, str]:
    """Register a new dummy user in V1 (stores plaintext password - intentionally insecure)."""
    conn = get_v1_connection()
    cur = conn.cursor()
    try:
        # Even registration uses unsafe formatting in V1 to illustrate consistent insecure coding
        cur.execute(
            "INSERT INTO users (username, email, password, role, department, created_at) "
            "VALUES (?, ?, ?, ?, ?, datetime('now'))",
            (username.strip(), email.strip(), password, role.strip() or "Student Analyst", department.strip() or "Lab Sandbox"),
        )
        conn.commit()
        conn.close()
        return True, "Account registered in V1 (WARNING: stored in plaintext)."
    except sqlite3.IntegrityError:
        conn.close()
        return False, "Username already exists in V1 database."
    except sqlite3.Error as exc:
        conn.close()
        return False, f"Database error: {exc}"


def get_all_users_v1() -> List[Dict[str, Any]]:
    """Fetch all V1 users so the lab dashboard can inspect insecure plaintext storage."""
    conn = get_v1_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, username, email, password, role, department, created_at FROM users ORDER BY id ASC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows
