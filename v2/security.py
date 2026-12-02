"""
v2/security.py - Hardened Security Controls for V2
==================================================
Implements defensive controls that mitigate every vulnerability demonstrated in V1:
  1. Password Hashing & Verification (bcrypt with automatic per-user random salt)
  2. SQL Injection Suspicious Pattern Detection (for security telemetry/logging;
     actual prevention is enforced by parameterized SQL queries in v2/database.py)
  3. Sliding-Window IP Rate Limiting + Temporary Account/IP Lockout with automatic
     expiry after LOCKOUT_DURATION_SECONDS
  4. Structured Security Event Logging (both SQLite `security_logs` table for UI
     inspection and flat-file `logs/v2_security.log` for SIEM/tail monitoring)
"""

import os
import re
import time
import sqlite3
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Deque, Dict, List, Optional, Tuple

import bcrypt

from config import (
    V2_DB_PATH,
    V2_LOG_FILE,
    LOGS_DIR,
    MAX_FAILED_ATTEMPTS,
    LOCKOUT_DURATION_SECONDS,
    RATE_LIMIT_WINDOW_SECONDS,
    RATE_LIMIT_MAX_REQUESTS,
)

# In-memory sliding window tracker for per-IP request rate limiting
_IP_REQUEST_TIMESTAMPS: Dict[str, Deque[float]] = defaultdict(deque)

# Regex patterns to detect SQLi-style probes for security alerting/logging
# Note: Prevention comes from parameterized queries, NOT regex filtering!
SQLI_DETECTION_PATTERNS = [
    re.compile(r"""['"]\s*(or|and)\s+['"]?1['"]?\s*=\s*['"]?1['"]?""", re.IGNORECASE),
    re.compile(r"\bunion\b\s+\bselect\b", re.IGNORECASE),
    re.compile(r"(--|#|/\*)", re.IGNORECASE),
    re.compile(r";\s*(drop|delete|insert|update|alter|exec)\b", re.IGNORECASE),
    re.compile(r"\bsleep\s*\(|\bbenchmark\s*\(", re.IGNORECASE),
]


def hash_password(plain_password: str) -> str:
    """
    Hash a plaintext password using bcrypt with an automatically generated
    cryptographic salt (cost factor 12).
    """
    salt = bcrypt.gensalt(rounds=12)
    hashed = bcrypt.hashpw(plain_password.encode("utf-8"), salt)
    return hashed.decode("utf-8")


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """
    Safely verify a plaintext candidate password against a stored bcrypt hash
    using constant-time comparison inside `bcrypt.checkpw`.
    """
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"),
            stored_hash.encode("utf-8"),
        )
    except (ValueError, TypeError):
        return False


def detect_sqli_pattern(input_text: str) -> Optional[str]:
    """
    Inspect user-supplied input for common SQL injection signatures so V2 can
    emit a high-severity security alert in the audit log.
    """
    if not input_text:
        return None
    for pattern in SQLI_DETECTION_PATTERNS:
        match = pattern.search(input_text)
        if match:
            return match.group(0)
    return None


def log_security_event(
    event_type: str,
    severity: str,
    username: str,
    source_ip: str,
    details: str,
) -> None:
    """
    Persist a security event to both:
      1. `security_logs` table in SQLite (displayed on V2 Security Logs dashboard)
      2. `logs/v2_security.log` text log file
    """
    os.makedirs(LOGS_DIR, exist_ok=True)
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    # 1. Write to SQLite audit table
    conn = sqlite3.connect(V2_DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        INSERT INTO security_logs (timestamp, event_type, severity, username, source_ip, details)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (timestamp, event_type, severity, username or "<empty>", source_ip, details),
    )
    conn.commit()
    conn.close()

    # 2. Append to flat security log file
    log_line = (
        f"[{timestamp}] [{severity}] [{event_type}] "
        f"user={username or '<empty>'} ip={source_ip} | {details}\n"
    )
    with open(V2_LOG_FILE, "a", encoding="utf-8") as f:
        f.write(log_line)


def check_rate_limit(source_ip: str) -> Tuple[bool, int]:
    """
    Sliding-window per-IP request rate limiter.
    Returns (is_allowed, retry_after_seconds).
    """
    now = time.time()
    window = _IP_REQUEST_TIMESTAMPS[source_ip]

    # Evict timestamps older than RATE_LIMIT_WINDOW_SECONDS
    while window and (now - window[0]) > RATE_LIMIT_WINDOW_SECONDS:
        window.popleft()

    if len(window) >= RATE_LIMIT_MAX_REQUESTS:
        retry_after = max(1, int(RATE_LIMIT_WINDOW_SECONDS - (now - window[0])))
        return False, retry_after

    window.append(now)
    return True, 0


def get_lockout_status(identifier: str) -> Tuple[bool, int, int]:
    """
    Check whether a username/IP lock key is currently locked out.
    Automatically unlocks expired lockouts.
    Returns: (is_locked, remaining_seconds, failed_attempts)
    """
    now = time.time()
    conn = sqlite3.connect(V2_DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute(
        "SELECT failed_attempts, locked_until FROM login_lockouts WHERE lock_key = ?",
        (identifier,),
    )
    row = cur.fetchone()

    if not row:
        conn.close()
        return False, 0, 0

    failed_attempts = row["failed_attempts"]
    locked_until = row["locked_until"] or 0.0

    if locked_until > now:
        remaining = max(1, int(locked_until - now))
        conn.close()
        return True, remaining, failed_attempts

    # Lockout period has expired -> reset automatically
    if locked_until > 0 and locked_until <= now:
        cur.execute(
            "UPDATE login_lockouts SET failed_attempts = 0, locked_until = 0 WHERE lock_key = ?",
            (identifier,),
        )
        conn.commit()
        conn.close()
        return False, 0, 0

    conn.close()
    return False, 0, failed_attempts


def record_failed_attempt(identifier: str, username: str, source_ip: str) -> Tuple[bool, int, int]:
    """
    Increment failed login counter for `identifier` (username or IP).
    Triggers temporary lockout when MAX_FAILED_ATTEMPTS is reached.
    Returns: (newly_locked, remaining_seconds, current_failed_attempts)
    """
    now = time.time()
    conn = sqlite3.connect(V2_DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute(
        "SELECT failed_attempts, locked_until FROM login_lockouts WHERE lock_key = ?",
        (identifier,),
    )
    row = cur.fetchone()

    if row:
        attempts = row["failed_attempts"] + 1
    else:
        attempts = 1

    locked_until = 0.0
    newly_locked = False
    remaining = 0

    if attempts >= MAX_FAILED_ATTEMPTS:
        locked_until = now + LOCKOUT_DURATION_SECONDS
        newly_locked = True
        remaining = LOCKOUT_DURATION_SECONDS

    cur.execute(
        """
        INSERT INTO login_lockouts (lock_key, failed_attempts, locked_until, updated_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(lock_key) DO UPDATE SET
            failed_attempts = excluded.failed_attempts,
            locked_until = excluded.locked_until,
            updated_at = excluded.updated_at
        """,
        (identifier, attempts, locked_until, datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")),
    )
    conn.commit()
    conn.close()

    if newly_locked:
        log_security_event(
            event_type="ACCOUNT_LOCKOUT",
            severity="CRITICAL",
            username=username,
            source_ip=source_ip,
            details=(
                f"Lockout triggered for '{identifier}' after {attempts} consecutive failed attempts. "
                f"Locked for {LOCKOUT_DURATION_SECONDS}s."
            ),
        )
    elif attempts >= 3:
        log_security_event(
            event_type="REPEATED_FAILURES",
            severity="WARNING",
            username=username,
            source_ip=source_ip,
            details=f"Repeated failed login ({attempts}/{MAX_FAILED_ATTEMPTS}) for key '{identifier}'.",
        )

    return newly_locked, remaining, attempts


def reset_failed_attempts(identifier: str) -> None:
    """Clear failure counter upon successful authentication."""
    conn = sqlite3.connect(V2_DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM login_lockouts WHERE lock_key = ?", (identifier,))
    conn.commit()
    conn.close()


def reset_all_lockouts_and_rate_limits() -> None:
    """Helper for lab testing reset between test runs."""
    _IP_REQUEST_TIMESTAMPS.clear()
    conn = sqlite3.connect(V2_DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM login_lockouts")
    conn.commit()
    conn.close()
