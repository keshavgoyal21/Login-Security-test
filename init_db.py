"""
init_db.py - Automated Database Initialization and Dummy Data Seeding
=====================================================================
Creates and populates both SQLite databases:
  - data/v1_vulnerable.db (plaintext passwords + dummy lab secrets table)
  - data/v2_hardened.db   (bcrypt salted hashes + security_logs + lockout state)

All users, emails, passwords, and records are 100% fictional dummy lab data.
"""

import os
import sys

# Ensure project root is on sys.path
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from config import DATA_DIR, LOGS_DIR, V1_DB_PATH, V2_DB_PATH
from v1.database import init_v1_db
from v2.database import init_v2_db


def initialize_all(reset: bool = False) -> None:
    """Initialize directories and seed both V1 and V2 SQLite databases."""
    os.makedirs(DATA_DIR, exist_ok=True)
    os.makedirs(LOGS_DIR, exist_ok=True)

    if reset:
        for db_file in (V1_DB_PATH, V2_DB_PATH):
            if os.path.exists(db_file):
                os.remove(db_file)

    init_v1_db()
    init_v2_db()
    print("[+] Database initialization complete:")
    print(f"    - V1 Vulnerable DB : {V1_DB_PATH}")
    print(f"    - V2 Hardened DB   : {V2_DB_PATH}")


if __name__ == "__main__":
    reset_flag = "--reset" in sys.argv
    initialize_all(reset=reset_flag)
