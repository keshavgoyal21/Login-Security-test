# Login Security Lab — SQL Injection & Brute-Force Attack Demonstration

**Course:** CSSF4017P: OS, Application & Cloud Security (Track D — Unit IV: Application Security)  
**Environment:** Localhost Only (`127.0.0.1`) | Dummy Lab Data Only

> **ETHICAL & SECURITY WARNING:**  
> `v1/` contains an **intentionally vulnerable** web application designed strictly for local educational demonstrations. **NEVER** deploy V1 to a public server, cloud instance, or production network.

---

## 1. Project Overview
This project compares two versions of a Flask + SQLite login portal side-by-side:
- **V1 (`http://127.0.0.1:5001`) — Vulnerable Version:** Uses string-concatenated SQL queries, plaintext password storage, zero brute-force throttling, verbose SQLite error exposure, and no security audit logging.
- **V2 (`http://127.0.0.1:5002`) — Hardened Version:** Uses parameterized SQL queries (`?`), `bcrypt` salted password hashing, sliding-window per-IP rate limiting, temporary account lockout with automatic unlock, and real-time security audit logging (`SQLite` + `logs/v2_security.log`).

---

## 2. Folder Structure
```text
Login-Security-Lab/
├── README.md
├── VIVA_QUESTIONS.md
├── requirements.txt
├── config.py
├── init_db.py
├── run.py
├── v1/
│   ├── __init__.py
│   ├── app.py
│   └── database.py
├── v2/
│   ├── __init__.py
│   ├── app.py
│   ├── database.py
│   └── security.py
├── templates/
│   ├── base.html
│   ├── login.html
│   ├── register.html
│   ├── dashboard.html
│   └── security_logs.html
├── static/
│   ├── css/style.css
│   └── js/lab.js
├── tests/
│   ├── wordlist.txt
│   ├── localhost_bruteforce.py
│   └── security_tests.py
├── data/
└── logs/
```

---

## 3. Quick Setup & Run in VS Code (Windows / Linux / macOS)

1. Open the extracted `Login-Security-Lab` folder in **VS Code**.
2. Open the VS Code Integrated Terminal (`Ctrl + ~`).
3. Create and activate a virtual environment:

**Windows (PowerShell / CMD):**
```powershell
python -m venv venv
venv\Scripts\activate
```

**Linux / macOS:**
```bash
python3 -m venv venv
source venv/bin/activate
```

4. Install dependencies and initialize the dummy databases:
```bash
pip install -r requirements.txt
python init_db.py
```

5. Start both V1 and V2 servers simultaneously:
```bash
python run.py
```

### Localhost URLs
- **V1 Vulnerable Login:** `http://127.0.0.1:5001/login`
- **V2 Hardened Login:** `http://127.0.0.1:5002/login`
- **V2 Security Logs (SOC Dashboard):** `http://127.0.0.1:5002/security-logs`

---

## 4. Dummy Lab Credentials (100% Fictional)
| Username | Password | Role | Notes |
| :--- | :--- | :--- | :--- |
| `admin` | `Admin@Lab999` | Lead Architect | Primary admin account |
| `alex.mercer` | `ShadowMonkey2024` | Junior Analyst | Target account in `tests/wordlist.txt` (entry #42) |
| `priya.nair` | `CyberShield!42` | Security Engineer | Dummy engineer account |
| `rohan.verma` | `BlueTeam#2026` | Incident Responder | Dummy DFIR account |

---

## 5. Attack & Defense Demonstrations

### A. SQL Injection (Manual Browser or `curl`)
1. **Authentication Bypass Payload (Username field):**
   ```sql
   ' OR '1'='1' --
   ```
   - **V1 Result:** Bypasses authentication and logs in as `admin`.
   - **V2 Result:** Rejected (`HTTP 401`) and logged as `SQLI_PROBE_DETECTED`.

2. **UNION Data Extraction Payload (Username field):**
   ```sql
   ' UNION SELECT 1, record_code, dummy_token, secret_label, 'EXTRACTED', 'N/A' FROM lab_confidential_records --
   ```
   - **V1 Result:** Extracts and displays dummy API tokens from `lab_confidential_records` on the dashboard.
   - **V2 Result:** Treated as a literal username string; zero data exposed.

### B. Localhost Brute-Force Attack
With `python run.py` running in one terminal, open a second terminal in VS Code and run:
```bash
# Attack V1 (Vulnerable) -> Finds ShadowMonkey2024 on attempt #42
python tests/localhost_bruteforce.py --target http://127.0.0.1:5001/login

# Attack V2 (Hardened) -> Locked/Throttled after 5 failed attempts
python tests/localhost_bruteforce.py --target http://127.0.0.1:5002/login
```

### C. Automated End-to-End Verification Suite
```bash
python tests/security_tests.py
```
