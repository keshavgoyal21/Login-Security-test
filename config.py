"""
config.py - Central Configuration for Login Security Lab
========================================================
EDUCATIONAL LAB WARNING:
This project contains an intentionally vulnerable application (V1) alongside a
hardened application (V2) for university cybersecurity coursework (Track D:
Application Security). Run strictly on localhost (127.0.0.1) with dummy data.
NEVER deploy V1 to a public server or production network.
"""

import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# Strict localhost binding to prevent accidental external network exposure
HOST = "127.0.0.1"
V1_PORT = 5001
V2_PORT = 5002

# Directory paths
DATA_DIR = os.path.join(BASE_DIR, "data")
LOGS_DIR = os.path.join(BASE_DIR, "logs")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

# Separate SQLite databases for V1 (insecure) and V2 (hardened)
V1_DB_PATH = os.path.join(DATA_DIR, "v1_vulnerable.db")
V2_DB_PATH = os.path.join(DATA_DIR, "v2_hardened.db")

# Security log file for V2
V2_LOG_FILE = os.path.join(LOGS_DIR, "v2_security.log")

# Flask session secret keys (lab-only local keys; in production load from env)
V1_SECRET_KEY = "v1-intentionally-weak-lab-secret-key"
V2_SECRET_KEY = os.environ.get("V2_SECRET_KEY", "v2-lab-hardened-session-key-9f8e7d6c5b4a")

# V2 Brute-Force Protection & Rate Limiting Configuration
# Tuned for live classroom/viva demonstration (short lockout window so unlock can be shown live)
MAX_FAILED_ATTEMPTS = 5          # Lock account/IP after 5 consecutive failed logins
LOCKOUT_DURATION_SECONDS = 30    # 30-second temporary lockout for quick classroom demo
RATE_LIMIT_WINDOW_SECONDS = 15   # Rolling window for per-IP request rate limiting
RATE_LIMIT_MAX_REQUESTS = 8      # Max login POST requests per IP within the rolling window

# Dummy Brute-Force Target Account (password exists in tests/wordlist.txt)
DUMMY_TARGET_USERNAME = "alex.mercer"
DUMMY_TARGET_PASSWORD = "ShadowMonkey2024"
