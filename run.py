"""
run.py - Unified Localhost Launcher for Login Security Lab (V1 + V2)
====================================================================
Starts both applications side-by-side on localhost:
  - V1 Vulnerable App : http://127.0.0.1:5001
  - V2 Hardened App   : http://127.0.0.1:5002

Usage:
  python run.py           # Runs both V1 (5001) and V2 (5002) together
  python run.py --v1      # Runs only V1 on port 5001
  python run.py --v2      # Runs only V2 on port 5002
"""

import sys
import threading
from werkzeug.serving import make_server

from config import HOST, V1_PORT, V2_PORT
from init_db import initialize_all
from v1.app import create_v1_app
from v2.app import create_v2_app


def run_server(app, name: str, host: str, port: int) -> None:
    server = make_server(host, port, app, threaded=True)
    print(f"  -> {name:<24} running at http://{host}:{port}")
    server.serve_forever()


def main() -> None:
    print("=" * 72)
    print("  LOGIN SECURITY LAB — SQL INJECTION + BRUTE FORCE DEMONSTRATION")
    print("  STRICTLY FOR LOCALHOST EDUCATIONAL USE WITH DUMMY DATA ONLY")
    print("=" * 72)

    # Ensure both SQLite databases are created and seeded automatically
    initialize_all(reset=False)

    mode = sys.argv[1] if len(sys.argv) > 1 else "--both"

    if mode == "--v1":
        app1 = create_v1_app()
        run_server(app1, "V1 [VULNERABLE]", HOST, V1_PORT)
    elif mode == "--v2":
        app2 = create_v2_app()
        run_server(app2, "V2 [HARDENED]", HOST, V2_PORT)
    else:
        app1 = create_v1_app()
        app2 = create_v2_app()

        t1 = threading.Thread(
            target=run_server,
            args=(app1, "V1 [VULNERABLE]", HOST, V1_PORT),
            daemon=True,
        )
        t2 = threading.Thread(
            target=run_server,
            args=(app2, "V2 [HARDENED]", HOST, V2_PORT),
            daemon=True,
        )

        print("\n[*] Starting local lab servers:")
        t1.start()
        t2.start()

        print("\n[*] Quick Access URLs:")
        print(f"    V1 Login (Vulnerable)   : http://{HOST}:{V1_PORT}/login")
        print(f"    V2 Login (Hardened)     : http://{HOST}:{V2_PORT}/login")
        print(f"    V2 Security Logs (SOC)  : http://{HOST}:{V2_PORT}/security-logs")
        print("\n[!] Press Ctrl+C to stop both servers.\n")

        try:
            while t1.is_alive() and t2.is_alive():
                t1.join(timeout=0.5)
                t2.join(timeout=0.5)
        except KeyboardInterrupt:
            print("\n[*] Shutting down Login Security Lab servers. Goodbye!")


if __name__ == "__main__":
    main()
