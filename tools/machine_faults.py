"""Tạo năm lỗi thật ở phía máy rồi xem checkup.py có nhận ra không (report.md mục 6.6).

Chạy trong WSL Ubuntu bằng quyền root, từ thư mục gốc của project (PowerShell: wsl -d Ubuntu -u root):
    python3 -m tools.machine_faults

Mỗi lỗi nằm trong một namespace riêng của Linux (lệnh unshare), nên file hosts, DNS và mạng của máy không đổi.
Kết quả ghi vào results/<ngày>-machine-faults.csv.
"""

import csv
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

from tools.compare import RESULTS, STARTED

NAME = "hust.edu.vn"
WRONG_ADDRESS = "Your computer's DNS gives a wrong address."
NOBODY = "192.0.2.1"  # địa chỉ dành cho tài liệu, không có máy nào


def cases():
    stranger = socket.gethostbyname("example.com")  # web server thật, nhưng của trang khác
    return [  # (lỗi, file bị thay, nội dung mới, kết luận đúng)
        ("the computer's DNS does not answer", "/etc/resolv.conf", f"nameserver {NOBODY}", "Broken at the DNS server your computer uses."),
        ("hosts file points to 127.0.0.1", "/etc/hosts", f"127.0.0.1 {NAME}", WRONG_ADDRESS),
        ("old address, nobody answers there", "/etc/hosts", f"{NOBODY} {NAME}", WRONG_ADDRESS),
        ("address of another server", "/etc/hosts", f"{stranger} {NAME}", WRONG_ADDRESS),
        ("network unplugged", "", "", "Your computer has no Internet."),
    ]


def run(fault, target, content, expected):
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as file:
        file.write(content + "\n")
        file.flush()
        Path(file.name).chmod(0o644)
        if target:
            command = ["unshare", "--mount", "sh", "-c", f"mount --bind {file.name} {target} && exec {sys.executable} -m checkup {NAME}"]
        else:
            command = ["unshare", "--net", sys.executable, "-m", "checkup", NAME]
        output = subprocess.run(command, capture_output=True, text=True, check=False).stdout
    found = next((line.removeprefix("Conclusion: ") for line in output.splitlines() if line.startswith("Conclusion: ")), "")
    return {"fault": fault, "expected": expected, "found": found, "correct": found == expected}


def main():
    rows = [run(*case) for case in cases() for _ in range(3)]
    path = RESULTS / f"{STARTED:%Y-%m-%d}-machine-faults.csv"
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, rows[0])
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print("correct" if row["correct"] else "WRONG  ", row["fault"], "->", row["found"])


if __name__ == "__main__":
    main()
