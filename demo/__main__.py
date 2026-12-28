"""Mở trang demo: python -m demo [--port 8501]"""

import argparse
import socket
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    parser = argparse.ArgumentParser(prog="python -m demo", description="Open the demo page in the browser")
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--no-open", action="store_true", help="do not open the browser")
    args = parser.parse_args()

    if listening(args.port):
        print(f"Another program is using port {args.port}. Try: python -m demo --port {args.port + 1}")
        return 1

    # headless: lần chạy đầu tiên Streamlit không dừng lại để hỏi email. Vì vậy phải tự mở trình duyệt.
    command = [sys.executable, "-m", "streamlit", "run", "demo/app.py", "--server.headless", "true", "--server.port", str(args.port)]
    page = subprocess.Popen(command, cwd=ROOT)  # Streamlit đọc .streamlit/config.toml ở thư mục này
    opened = args.no_open
    try:
        while page.poll() is None:
            if not opened and listening(args.port):
                webbrowser.open(f"http://127.0.0.1:{args.port}")
                opened = True
            time.sleep(.3)
        return page.returncode
    except KeyboardInterrupt:
        page.terminate()  # trên Windows, Streamlit không tự dừng nếu không còn tab nào mở
        page.wait()
        return 0


def listening(port):
    try:
        socket.create_connection(("127.0.0.1", port), 1).close()
        return True
    except OSError:
        return False


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.exit(main())
