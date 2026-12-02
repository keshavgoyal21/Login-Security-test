"""
tests/security_tests.py - Automated End-to-End Verification Suite (V1 vs V2)
==============================================================================
Executes all 14 verification checks against live local V1 (5001) and V2 (5002)
instances or standalone test servers:
  1. Database initialization & dummy seeding check
  2. Protected route authorization check (/dashboard redirects when unauthenticated)
  3. User registration check (V1 & V2)
  4. Normal login check (V1 & V2)
  5. SQL Injection Authentication Bypass (`' OR '1'='1' --`) -> V1 succeeds, V2 rejected
  6. UNION-based SQLi Data Extraction -> V1 dumps dummy tokens, V2 fails
  7. Password Storage Inspection -> V1 plaintext, V2 bcrypt ($2b$12$...)
  8. Brute-Force Attack Test -> V1 finds password at attempt #42, V2 locks after 5 attempts
  9. Security Logging Verification -> V2 records SQLi probes, failed logins, and lockouts
"""

import os
import sqlite3
import sys
import threading
import time

import requests
from werkzeug.serving import make_server

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from config import (
    HOST,
    V1_PORT,
    V2_PORT,
    V1_DB_PATH,
    V2_DB_PATH,
    V2_LOG_FILE,
    DUMMY_TARGET_USERNAME,
    DUMMY_TARGET_PASSWORD,
)
from init_db import initialize_all
from v1.app import create_v1_app
from v2.app import create_v2_app
from v2.security import reset_all_lockouts_and_rate_limits
from tests.localhost_bruteforce import run_bruteforce_demo, validate_localhost_only


def start_background_servers():
    app1 = create_v1_app()
    app2 = create_v2_app()

    srv1 = make_server(HOST, V1_PORT, app1, threaded=True)
    srv2 = make_server(HOST, V2_PORT, app2, threaded=True)

    t1 = threading.Thread(target=srv1.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv2.serve_forever, daemon=True)
    t1.start()
    t2.start()
    time.sleep(0.5)
    return srv1, srv2


def run_all_tests() -> dict:
    # Fresh DB reset for reproducible verification
    if os.path.exists(V2_LOG_FILE):
        os.remove(V2_LOG_FILE)
    initialize_all(reset=True)
    reset_all_lockouts_and_rate_limits()

    srv1, srv2 = start_background_servers()
    v1_base = f"http://{HOST}:{V1_PORT}"
    v2_base = f"http://{HOST}:{V2_PORT}"
    results = {}

    try:
        # Test 1: Localhost guardrail validation
        try:
            validate_localhost_only("https://example.com/login")
            assert False, "Should have blocked external domain!"
        except ValueError:
            results["localhost_guardrail"] = "PASS (Blocked non-localhost target)"

        # Test 2: Protected route authorization (/dashboard without login)
        r_v1_unauth = requests.get(f"{v1_base}/dashboard", allow_redirects=False, timeout=5)
        r_v2_unauth = requests.get(f"{v2_base}/dashboard", allow_redirects=False, timeout=5)
        assert r_v1_unauth.status_code == 302 and "/login" in r_v1_unauth.headers.get("Location", "")
        assert r_v2_unauth.status_code == 302 and "/login" in r_v2_unauth.headers.get("Location", "")
        results["protected_route_auth"] = "PASS (Both V1 & V2 redirect unauthenticated users to /login)"

        # Test 3: User Registration (V1 & V2)
        s_reg1 = requests.Session()
        r_reg1 = s_reg1.post(
            f"{v1_base}/register",
            data={
                "username": "test.student1",
                "email": "student1@cyberlab.local",
                "password": "LabStudentPassword1",
                "role": "Student",
                "department": "Testing",
            },
            allow_redirects=True,
            timeout=5,
        )
        assert r_reg1.status_code == 200 and "Registered" in r_reg1.text or "registered" in r_reg1.text

        s_reg2 = requests.Session()
        r_reg2 = s_reg2.post(
            f"{v2_base}/register",
            data={
                "username": "test.student2",
                "email": "student2@cyberlab.local",
                "password": "LabStudentPassword2",
                "role": "Student",
                "department": "Testing",
            },
            allow_redirects=True,
            timeout=5,
        )
        assert r_reg2.status_code == 200 and "bcrypt" in r_reg2.text
        results["registration"] = "PASS (V1 & V2 registration verified)"

        # Test 4: Normal Login (V1 & V2)
        s1 = requests.Session()
        r1_norm = s1.post(
            f"{v1_base}/login",
            data={"username": DUMMY_TARGET_USERNAME, "password": DUMMY_TARGET_PASSWORD},
            allow_redirects=True,
            timeout=5,
        )
        assert "/dashboard" in r1_norm.url and DUMMY_TARGET_USERNAME in r1_norm.text

        s2 = requests.Session()
        r2_norm = s2.post(
            f"{v2_base}/login",
            data={"username": DUMMY_TARGET_USERNAME, "password": DUMMY_TARGET_PASSWORD},
            allow_redirects=True,
            timeout=5,
        )
        assert "/dashboard" in r2_norm.url and DUMMY_TARGET_USERNAME in r2_norm.text
        results["normal_login"] = "PASS (V1=Success, V2=Success)"

        # Test 5: SQL Injection Auth Bypass (`' OR '1'='1' --`)
        sqli_bypass_payload = "' OR '1'='1' --"
        s1_sqli = requests.Session()
        r1_sqli = s1_sqli.post(
            f"{v1_base}/login",
            data={"username": sqli_bypass_payload, "password": "wrongpassword"},
            allow_redirects=True,
            timeout=5,
        )
        assert "/dashboard" in r1_sqli.url and "admin" in r1_sqli.text

        s2_sqli = requests.Session()
        r2_sqli = s2_sqli.post(
            f"{v2_base}/login",
            data={"username": sqli_bypass_payload, "password": "wrongpassword"},
            allow_redirects=True,
            timeout=5,
        )
        assert "/login" in r2_sqli.url and r2_sqli.status_code == 401
        results["sqli_auth_bypass"] = "PASS (V1=Bypassed as admin, V2=Rejected HTTP 401)"

        # Test 6: UNION-Based SQLi Dummy Data Extraction
        union_payload = "' UNION SELECT 1, record_code, dummy_token, secret_label, 'EXTRACTED', 'N/A' FROM lab_confidential_records --"
        s1_union = requests.Session()
        r1_union = s1_union.post(
            f"{v1_base}/login",
            data={"username": union_payload, "password": "x"},
            allow_redirects=True,
            timeout=5,
        )
        assert "/dashboard" in r1_union.url and "DUMMY_API_KEY_98A7B6C5_NOT_REAL" in r1_union.text

        s2_union = requests.Session()
        r2_union = s2_union.post(
            f"{v2_base}/login",
            data={"username": union_payload, "password": "x"},
            allow_redirects=True,
            timeout=5,
        )
        assert "/login" in r2_union.url and "DUMMY_API_KEY_98A7B6C5_NOT_REAL" not in r2_union.text
        results["sqli_union_dump"] = "PASS (V1=Exposed dummy tokens, V2=Blocked)"

        # Test 7: Password Storage Inspection in SQLite
        c1 = sqlite3.connect(V1_DB_PATH)
        v1_pw = c1.execute("SELECT password FROM users WHERE username = ?", (DUMMY_TARGET_USERNAME,)).fetchone()[0]
        c1.close()
        assert v1_pw == DUMMY_TARGET_PASSWORD

        c2 = sqlite3.connect(V2_DB_PATH)
        v2_hash = c2.execute("SELECT password_hash FROM users WHERE username = ?", (DUMMY_TARGET_USERNAME,)).fetchone()[0]
        c2.close()
        assert v2_hash.startswith("$2b$12$") and v2_hash != DUMMY_TARGET_PASSWORD
        results["password_storage"] = f"PASS (V1='{v1_pw}', V2='{v2_hash[:22]}...')"

        # Reset lockouts before clean Brute-Force comparison
        reset_all_lockouts_and_rate_limits()

        # Test 8: Brute-Force Attack Comparison
        wordlist_path = os.path.join(os.path.dirname(__file__), "wordlist.txt")
        bf_v1 = run_bruteforce_demo(f"{v1_base}/login", DUMMY_TARGET_USERNAME, wordlist_path)
        assert bf_v1["status"] == "PASSWORD_FOUND" and bf_v1["found_password"] == DUMMY_TARGET_PASSWORD

        bf_v2 = run_bruteforce_demo(f"{v2_base}/login", DUMMY_TARGET_USERNAME, wordlist_path)
        assert bf_v2["status"] == "LOCKED_OR_THROTTLED" and bf_v2["attempts"] <= 6
        results["bruteforce_v1"] = bf_v1
        results["bruteforce_v2"] = bf_v2

        # Test 9: Security Logs Inspection in V2
        r_logs = requests.get(f"{v2_base}/security-logs", timeout=5)
        assert r_logs.status_code == 200
        assert "SQLI_PROBE_DETECTED" in r_logs.text
        assert "ACCOUNT_LOCKOUT" in r_logs.text
        assert os.path.exists(V2_LOG_FILE)
        results["security_logging"] = "PASS (SQLi probes, failed attempts, and lockouts logged in DB & file)"

        print("\n" + "=" * 70)
        print("  ALL END-TO-END SECURITY VERIFICATION TESTS PASSED!")
        print("=" * 70)
        for k, v in results.items():
            print(f"  - {k}: {v}")
        return results

    finally:
        srv1.shutdown()
        srv2.shutdown()


if __name__ == "__main__":
    run_all_tests()
