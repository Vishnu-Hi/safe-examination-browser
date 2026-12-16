"""Start SecureExam.

    python run.py                 -> http://localhost:8000 (this computer only)
    python run.py --lan           -> reachable from other computers on the office network
    python run.py --port 9000

For internet use put it behind HTTPS (e.g. Caddy or IIS) and set SECUREEXAM_HTTPS=1
and SECUREEXAM_TRUST_PROXY=1. Cameras only work on https:// or http://localhost.
"""
import argparse
import os
import socket

from examapp import create_app

app = create_app()

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--lan", action="store_true", help="listen on all network interfaces")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", 8000)))
    args = ap.parse_args()
    host = "0.0.0.0" if args.lan else "127.0.0.1"
    print(f"\n  SecureExam is running:  http://localhost:{args.port}/admin   (HR)")
    print(f"                          http://localhost:{args.port}/        (candidates)")
    if args.lan:
        try:
            ip = socket.gethostbyname(socket.gethostname())
            print(f"  On the office network:  http://{ip}:{args.port}/  (cameras need HTTPS on other computers)")
        except OSError:
            pass
    print("  Press Ctrl+C to stop.\n")
    try:
        from waitress import serve
        serve(app, host=host, port=args.port, threads=16, channel_timeout=60)
    except ImportError:
        app.run(host=host, port=args.port, threaded=True)
