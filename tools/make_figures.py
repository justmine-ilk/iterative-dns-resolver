"""Vẽ các hình trong report/figures/ từ captures/ và results/. Không phải một phần của resolver.

    python -m tools.make_figures

Cần trình duyệt Edge hoặc Chrome để đổi SVG thành PNG.
"""

import csv
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from demo.draw import INK, WHITE, rect, text
from resolver.message import parse

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "report" / "figures"
BLUE, PALE, CORAL, GREY, MINT, LAMP = "#1f5673", "#7fb2cc", "#ff6a55", "#51636f", "#8ff0c0", "#ffe08a"
START, MONO = 'style="text-anchor:start"', 'style="text-anchor:start;font-family:Consolas,monospace"'
BROWSERS = ["msedge", r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", "google-chrome", "chromium"]


def save(name, body, w, h):
    """Ghi SVG ra PNG bằng trình duyệt, lớn gấp đôi cho nét."""
    drawing = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}"><style>text{{font-family:"Segoe UI",sans-serif;'
        f'text-anchor:middle;}}</style>{rect(0, 0, w, h, WHITE)}{"".join(body)}</svg>')
    browser = next(path for path in map(shutil.which, BROWSERS) if path)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        page = Path(folder, "page.html")
        page.write_text(f'<meta charset="utf-8"><style>body{{margin:0}}svg{{display:block;width:{w}px;height:{h}px}}</style>{drawing}', encoding="utf-8")
        subprocess.run([browser, "--headless", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=2", f"--user-data-dir={folder}/profile",
                        f"--window-size={w},{h}", f"--screenshot={OUT / name}", page.as_uri()], check=True, capture_output=True, timeout=60)
    print("drew", name)


def rows(name):
    with open(ROOT / "results" / name, encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def arrow(x1, y1, x2, y2, color, dash=""):
    side = 1 if x2 > x1 else -1
    return (f'<path d="M{x1} {y1}L{x2 - side * 9} {y2}" stroke="{color}" stroke-width="2.5" {dash}/>'
            f'<path d="M{x2} {y2}l{-side * 13} -6v12Z" fill="{color}"/>')


# ---------------------------------------------------------------- dig +trace


def packets():
    """(số thứ tự, thời điểm, IP nguồn, IP đích, DNS message) của mỗi gói trong trace.pcap."""
    data, offset, found = (ROOT / "captures" / "trace.pcap").read_bytes(), 24, []
    while offset < len(data):
        seconds, micros, size, _ = struct.unpack_from("<4I", data, offset)
        ip = data[offset + 16 + 20:offset + 16 + size]  # bỏ 20 byte "Linux cooked capture v2"
        header = (ip[0] & 15) * 4
        source, target = (".".join(map(str, ip[at:at + 4])) for at in (12, 16))
        found.append((len(found) + 1, seconds + micros / 1e6, source, target, ip[header + 8:]))
        offset += 16 + size
    return found


def trace():
    all_packets = packets()
    lanes = {"dig": 90, "1.1.1.1": 330, "root": 560, ".vn": 790, "HUST": 1020}
    names = {"dig": "dig", "1.1.1.1": "1.1.1.1", "root": "d.root-servers.net", ".vn": "b.dns-servers.vn", "HUST": "dns1.hust.edu.vn"}
    body = []
    for lane, x in lanes.items():
        body += [rect(x - 88, 12, 176, 34, BLUE if lane != "dig" else CORAL, 'rx="6"'), text(x, 35, names[lane], 16, WHITE if lane != "dig" else INK, 'font-weight="600"'),
                 f'<path d="M{x} 46V520" stroke="#c3ccd2" stroke-width="2"/>']
    says = [(1, "1.1.1.1", "NS of the root?  (RD=1)", "13 root servers"), (55, "root", "A of hust.edu.vn?  (RD=0)", "Ask the 8 .vn servers, glue included"),
            (89, ".vn", "A of hust.edu.vn?  (RD=0)", "Ask the 2 hust.edu.vn servers, glue included"), (99, "HUST", "A of hust.edu.vn?  (RD=0)", "202.191.59.134   (AA=1)")]
    for i, (number, lane, question, answer) in enumerate(says):
        y, x = 92 + i * 112, lanes[lane]
        sent, got = all_packets[number - 1], all_packets[number]
        middle = (90 + x) / 2 if x > 700 else 90 + 14
        style = "" if x > 700 else START
        body += [arrow(90, y, x, y, CORAL), rect(middle - (0 if style else 105), y - 24, 210, 20, WHITE), text(middle, y - 9, question, 15.5, INK, style), arrow(x, y + 44, 90, y + 44, BLUE, 'stroke-dasharray="7 5"'),
                 rect(middle - (0 if style else 160), y + 20, 320 if x > 500 else 200, 20, WHITE), text(middle, y + 35, answer, 15.5, INK, style),
                 text(x + 12, y + 18, f"packets {number}–{number + 1}", 14, GREY, START), text(x + 12, y + 36, f"{len(got[4])} bytes, {(got[1] - sent[1]) * 1000:.0f} ms", 14, GREY, START)]
        if i:
            assert parse(sent[4]).question[0].name == "hust.edu.vn"
    save("trace.png", body, 1190, 530)


def anatomy():
    """Từng byte của gói 100, tô màu theo phần của message."""
    data = packets()[99][4]
    message, spans, at = parse(data), [], 12

    def skip_name(at):
        while data[at] and data[at] < 0xC0:
            at += 1 + data[at]
        return at + (2 if data[at] else 1)
    spans.append(("Header", 0, 12, "#f3b7ab", f"ID 0x{message.id:04x}, AA=1, RCODE=0, counts 1/1/2/3"))
    end = skip_name(at) + 4
    spans.append(("Question", at, end, LAMP, "hust.edu.vn, type A, class IN"))
    at = end
    notes = ["hust.edu.vn A 202.191.59.134, TTL 3600", "two NS records: dns1 and dns.hust.edu.vn", "IPs of those two NS, and the EDNS OPT record"]
    for (part, records, color), note in zip((("Answer", message.answer, MINT), ("Authority", message.authority, "#a9d3ea"), ("Additional", message.additional, "#d5dde3")), notes):
        begin = at
        for _ in records:
            at = skip_name(at)
            at += 10 + struct.unpack_from("!H", data, at + 8)[0]
        spans.append((part, begin, at, color, note))
    assert at == len(data)
    body = []
    for part, begin, end, color, _ in spans:
        for i in range(begin, end):
            x, y = 70 + i % 16 * 34, 16 + i // 16 * 34
            body += [rect(x, y, 34, 32, color), text(x + 17, y + 22, f"{data[i]:02x}", 16, INK, 'style="font-family:Consolas,monospace"')]
    body += [text(56, 38 + row * 34, f"{row * 16:03d}", 14, GREY, 'style="text-anchor:end"') for row in range(-(-len(data) // 16))]
    for i, (part, begin, end, color, note) in enumerate(spans):
        y = 20 + i * 54
        body += [rect(650, y, 26, 26, color), text(688, y + 14, f"{part}: bytes {begin}–{end - 1}", 17, INK, 'style="text-anchor:start;font-weight:600"'), text(688, y + 35, note, 15.5, GREY, START)]
    save("packet.png", body, 1100, 300)


# ---------------------------------------------------------------- thiết kế


def box(x, y, w, h, title, note, color, ink=INK):
    lines = note.split("|") if note else []
    top = y + h / 2 - len(lines) * 10 + 6
    return [rect(x, y, w, h, color, 'rx="8"'), text(x + w / 2, top, title, 18, ink, 'font-weight="600"')] + [text(x + w / 2, top + 22 + 20 * i, line, 15, ink) for i, line in enumerate(lines)]


def line(points, label="", at=None):
    path = "M" + "L".join(f"{x} {y}" for x, y in points)
    (x1, y1), (x2, y2) = points[-2:]
    dx, dy = (x2 > x1) - (x2 < x1), (y2 > y1) - (y2 < y1)
    head = f'<path d="M{x2} {y2}l{-12 * dx - 6 * dy} {-12 * dy - 6 * dx}l{12 * dy} {12 * dx}Z" fill="{GREY}"/>'
    return [f'<path d="{path}" fill="none" stroke="{GREY}" stroke-width="2.2"/>', head] + ([text(*at, label, 15, GREY, START)] if label else [])


def algorithm():
    body = box(20, 30, 210, 74, "A name to look up", "e.g. www.wikipedia.org", LAMP)
    body += line([(230, 67), (290, 67)]) + box(290, 30, 230, 74, "In the cache?", "this name, or closest zone", "#d5e6ef")
    body += line([(405, 104), (405, 160)], "no: start from the deepest known zone", (418, 138))
    body += box(290, 160, 230, 84, "Ask one server of the zone", "UDP, then TCP if truncated|RD=0", BLUE, WHITE)
    body += line([(405, 244), (405, 300)]) + box(290, 300, 230, 70, "What kind of reply?", "", "#d5e6ef")
    kinds = [("REFERRAL", "go down to the child zone", "#a9d3ea"), ("CNAME", "switch to the new name", LAMP), ("LAME, TIMEOUT", "try another server", "#f3b7ab"), ("Final answer", "ANSWER, NXDOMAIN, NODATA", MINT)]
    for i, (kind, action, color) in enumerate(kinds):
        x = 20 + i * 250
        body += box(x, 430, 225, 66, kind, action, color)
        body += line([(405, 370), (405, 400), (x + 112, 400), (x + 112, 430)])
    for x in (132, 382, 632):
        body.append(f'<path d="M{x} 496V522" stroke="{GREY}" stroke-width="2.2"/>')
    body += line([(632, 522), (6, 522), (6, 202), (290, 202)], "ask again", (20, 192))
    body += line([(520, 67), (882, 67), (882, 150)], "yes: use it directly", (560, 57)) + box(770, 150, 225, 60, "Result", "", MINT)
    body += line([(995, 463), (1012, 463), (1012, 180), (995, 180)])
    save("algorithm.png", body, 1025, 535)


def modules():
    body = box(20, 20, 300, 66, "resolver/__main__.py, server.py", "command line, DNS server mode", "#d5dde3") + box(360, 20, 270, 66, "checkup.py", "checks one website", "#d5dde3") + box(670, 20, 270, 66, "demo/", "Streamlit page", "#d5dde3")
    body += box(250, 140, 280, 72, "iterative.py", "who to ask next", BLUE, WHITE) + box(620, 140, 280, 72, "diagnose.py", "where it broke, and why", BLUE, WHITE)
    body += box(60, 270, 250, 72, "cache.py", "remembers until the TTL ends", PALE) + box(360, 270, 250, 72, "transport.py", "UDP and TCP sockets", PALE) + box(660, 270, 250, 72, "message.py", "byte ↔ DNS message", PALE)
    body += line([(170, 86), (170, 176), (250, 176)]) + line([(470, 86), (470, 140)]) + line([(805, 86), (805, 140)]) + line([(530, 176), (620, 176)], "steps", (545, 168))
    body += line([(300, 212), (300, 270)]) + line([(480, 212), (480, 270)]) + line([(610, 306), (660, 306)])
    save("modules.png", body, 960, 360)


# ---------------------------------------------------------------- số liệu


def bars(name, data, series, unit, w=1040):
    """Cột ngang. data: [(nhãn, [giá trị])], series: [(tên, màu)]."""
    row, top, left = 21 * len(series) + 16, 48, 230
    scale, body, x = (w - left - 80) / max(max(values) for _, values in data), [], left
    for label, color in series:
        body += [rect(x, 14, 17, 17, color), text(x + 25, 28, label, 16, INK, START)]
        x += 45 + len(label) * 8.6
    for i, (label, values) in enumerate(data):
        y = top + i * row
        body.append(text(left - 12, y + row / 2 - 2, label, 16, INK, 'style="text-anchor:end"'))
        for j, (value, (_, color)) in enumerate(zip(values, series)):
            body += [rect(left, y + j * 21, max(value * scale, 2), 18, color), text(left + value * scale + 8, y + j * 21 + 14.5, f"{value:.0f}{unit}", 15, INK, START)]
    save(name, body, w, top + len(data) * row)


def charts():
    bars("cache.png", [(r["name"], [int(r["cold_queries"]), int(r["tld_known_queries"]), int(r["warm_queries"])]) for r in rows("2026-12-22-cache.csv")],
         [("Empty cache", BLUE), ("TLD known", PALE), ("Answer known", CORAL)], "")
    bars("timing.png", [(r["name"], [float(r["resolver_ms_median"]), float(r["dig_ms_median"])]) for r in rows("2026-12-22-timing.csv")],
         [("Our resolver, empty cache", BLUE), ("dig @1.1.1.1", CORAL)], " ms")


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    OUT.mkdir(exist_ok=True)
    for draw in (trace, anatomy, algorithm, modules, charts):
        draw()
