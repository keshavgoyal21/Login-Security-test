# Viva Preparation — 25 Questions & Concise Answers

1. **What is SQL Injection (SQLi)?**  
   A vulnerability where untrusted user input is concatenated directly into a database query, allowing an attacker to alter the SQL command's structure and logic.
2. **Why does string concatenation cause SQLi?**  
   Because the SQL parser receives a single combined string and cannot separate developer-written SQL keywords from user-supplied data.
3. **How do parameterized queries prevent SQLi?**  
   Prepared statements compile the SQL structure first and bind user inputs strictly as typed literal parameters, preventing characters like `'` or `--` from modifying query syntax.
4. **What is a UNION-based SQL injection attack?**  
   An attack that appends a `UNION SELECT` clause to an existing query to merge and retrieve data from other tables in the same database.
5. **Why must the column count match in a UNION SQLi payload?**  
   SQL requires both `SELECT` statements in a `UNION` operation to return the exact same number of columns with compatible types.
6. **What is a brute-force login attack?**  
   An automated trial-and-error attack that systematically tests candidate passwords from a wordlist against a login endpoint until the valid credential is found.
7. **What is the difference between hashing and encryption?**  
   Encryption is two-way and reversible with a decryption key; cryptographic hashing is one-way and computationally infeasible to reverse.
8. **Why use bcrypt instead of MD5 or SHA-256 for passwords?**  
   General-purpose hashes like MD5/SHA-256 are engineered for speed, whereas bcrypt is deliberately slow and includes a configurable work factor (cost).
9. **What is password salting and why is it critical?**  
   A unique random string added to each password before hashing so identical passwords produce completely different hashes, defeating precomputed rainbow tables.
10. **What does the `$2b$12$` prefix in a bcrypt hash represent?**  
    `$2b$` identifies the bcrypt algorithm version, and `12` indicates the cost factor ($2^{12} = 4,096$ key-expansion rounds).
11. **What is rate limiting?**  
    A control that restricts the number of requests a client IP can send within a defined time window (returning HTTP `429 Too Many Requests`).
12. **What is temporary account lockout?**  
    Locking an account after $N$ consecutive failed login attempts (returning HTTP `423 Locked`) for a cooldown duration before automatically unlocking.
13. **Why use a temporary lockout instead of a permanent lockout?**  
    Permanent lockouts allow attackers to cause Denial-of-Service (DoS) against legitimate users by intentionally failing logins on their usernames.
14. **What are false positives in intrusion/brute-force detection?**  
    Legitimate users mistyping their passwords and triggering security alerts or temporary lockouts.
15. **Why does V2 log security events to both SQLite and a flat file?**  
    Dual logging supports live web UI telemetry (`security_logs` table) as well as external SIEM log collectors (`logs/v2_security.log`).
16. **Why should passwords never be stored in plaintext?**  
    Any database leak, backup exposure, or SQLi dump immediately compromises all user accounts and enables credential-stuffing attacks on other services.
17. **What is the difference between Authentication and Authorization?**  
    Authentication verifies *who* the user is (login credentials); authorization verifies *what* resources the authenticated user is allowed to access (`@login_required`).
18. **What are CWE-89 and CWE-256?**  
    CWE-89 is Improper Neutralization of Special Elements used in an SQL Command (SQL Injection); CWE-256 is Plaintext Storage of a Password.
19. **Why does V1 display verbose SQLite errors while V2 returns generic messages?**  
    Detailed database errors leak table names, column counts, and query syntax that help attackers refine SQLi payloads.
20. **How does `HttpOnly` protect session cookies in V2?**  
    It prevents client-side JavaScript from reading `document.cookie`, reducing session hijacking risk if XSS were ever present.
21. **Why is regex-based SQLi filtering alone insufficient?**  
    Attackers can bypass blacklists using encoding or alternative SQL syntax; regex is useful for telemetry/alerting, while parameterized queries provide true prevention.
22. **What is credential stuffing?**  
    Reusing username/password pairs leaked from one breach against multiple other websites where users recycle passwords.
23. **How can distributed brute-force attacks bypass per-IP rate limiting?**  
    By rotating across many IPs; combining per-username lockout with per-IP rate limiting mitigates both single-source and distributed attacks.
24. **Why is V1 strictly restricted to `127.0.0.1` localhost?**  
    Binding to `127.0.0.1` ensures the deliberately vulnerable application is reachable only from the local machine and never exposed to external networks.
25. **What additional controls would you add for a production login system?**  
    HTTPS/TLS enforcement, Multi-Factor Authentication (MFA/TOTP), CSRF tokens on forms, CAPTCHA challenges, and secrets loaded from environment variables.
