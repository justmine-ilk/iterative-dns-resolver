"""Vẽ sơ đồ SVG cho trang demo: resolver ở dưới, mỗi ô phía trên là một zone, mỗi chấm tròn là một name server.

Tên miền đến từ Internet nên luôn đi qua escape() trước khi vào hình.
"""

from html import escape

from resolver.diagnose import GOOD

W, H = 1200, 330
TOP, BOTTOM, BAR = 34, 164, 238  # mép trên và dưới của các ô zone, mép trên của ô resolver
INK, WHITE, GREY, LINE = "#10222f", "#ffffff", "#51636f", "#a9b7c0"
BLUE, GREEN, RED, AMBER = "#1f5673", "#1d8a5b", "#c7331e", "#a86400"
PALE = {GREEN: "#dff5ea", RED: "#fde3de", BLUE: "#e3eef5", AMBER: "#fdf0d5"}
ON_ZONE = {"silent", "refused", "noaddress", "signature"}  # các kiểu lỗi nằm ở server của một zone
SITE = {"open": "open", "closed": "refuses connections", "expired": "certificate expired", "stranger": "certificate of another name",
        "cut": "connection cut", "unverified": "not verified"}  # các kết quả của checkup.visit()
FAULT = {"silent": "unreachable", "refused": "refuses to answer", "noaddress": "no known address", "signature": "bad signature"}
REPLY = {"ANSWER": "answers", "CNAME": "an alias", "NXDOMAIN": "no such name", "NODATA": "no such type",
         "TIMEOUT": "silent", "LAME": "refuses", "ERROR": "connection error"}
SHORT = {"go lower": "lower", "an alias": "alias", "no such name": "no name", "no such type": "no type", "cut, then TCP": "TCP", "connection error": "error",
         "refuses connections": "refuses", "certificate expired": "expired", "certificate of another name": "wrong name", "connection cut": "cut",
         "not verified": "unverified", "unreachable": "silent", "refuses to answer": "refuses", "no known address": "no address", "bad signature": "signature"}  # khi ô hẹp


def rect(x, y, w, h, fill, more=""):
    return f'<rect x="{x:.1f}" y="{y:.1f}" width="{max(w, 0):.1f}" height="{max(h, 0):.1f}" fill="{fill}" {more}/>'


def text(x, y, words, size, fill=WHITE, more=""):
    return f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size:.1f}" fill="{fill}" {more}>{escape(words)}</text>'


def fit(words, width, biggest, smallest=13):
    """Cỡ chữ vừa bề ngang; vẫn không vừa thì dùng cách nói ngắn hoặc cắt bớt. Mỗi chữ rộng khoảng 0,58 lần cỡ chữ."""
    size = max(smallest, min(biggest, width / max(len(words), 1) / .58))
    room = int(width / size / .58 + .01)
    if len(words) > room and words in SHORT:
        return fit(SHORT[words], width, biggest, smallest)
    return (words if len(words) <= room else words[:room - 1] + "…"), size


def diagram(check, upto=None, asking=False):
    """Sơ đồ sau `upto` bước đầu, hoặc kết quả cuối nếu upto=None. asking: bước cuối vừa hỏi, chưa có trả lời."""
    done = upto is None
    steps = [step for step in check.result.steps[:upto] if step.server]
    known = steps[:-1] if asking else steps  # chưa có trả lời thì chưa được cho thấy server nói gì
    fault = check.finding.culprit if done else None
    zones = list(dict.fromkeys(step.zone for step in check.result.steps if step.server))
    if fault and fault[0] == "noaddress" and fault[1] not in zones:
        zones.append(fault[1])
    # Máy nhận địa chỉ sai thì nơi vừa thử nối tới không phải web server của trang.
    web = bool(done and check.facts and check.facts.site and check.result.status in ("NOERROR", "NODATA") and fault != ("machine", ""))

    gap = min(290, (W - 20) / max(len(zones) + web, 1))
    left, width = (W - gap * (len(zones) + web)) / 2, min(gap - 22, 240)
    body = []
    for i, zone in enumerate(zones):
        x = left + gap * (i + .5)
        if i:
            body.append(f'<path d="M{x - gap + width / 2:.0f} {(TOP + BOTTOM) / 2}H{x - width / 2 - 2:.0f}" stroke="{LINE}" stroke-width="2"/>')
        body += _zone(check, zone, x, width, gap, [s for s in steps if s.zone == zone], [s for s in known if s.zone == zone],
                      fault, bool(steps) and not done and steps[-1].zone == zone)
    if web:
        body += _web(check.facts.site, left + gap * (len(zones) + .5), width)
    broken_here = bool(fault) and fault[0] in ("network", "machine")
    color = RED if broken_here else BLUE
    body += [rect(20, BAR, W - 40, 44, color, 'rx="8"'), text(W / 2, BAR + 29, {"network": "Your network: broken here", "machine": "Your computer: broken here"}.get(fault and fault[0], "Your computer, running our resolver"), 20, WHITE, BOLD)]
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}"><style>text{{font-family:"Segoe UI",system-ui,sans-serif;'
            f'text-anchor:middle}}</style>{"".join(body + _legend())}</svg>')


BOLD = 'font-weight="600"'
START = 'style="text-anchor:start"'


def _zone(check, zone, x, width, gap, asked, known, fault, current):
    guilty = bool(fault) and fault[0] in ON_ZONE and fault[1] == zone
    answered = any(step.kind == "ANSWER" for step in known)
    color = RED if guilty else GREEN if answered else BLUE if known or current else LINE
    left = x - width / 2
    body = [rect(left, TOP, width, BOTTOM - TOP, PALE.get(color, WHITE), f'rx="8" stroke="{color}" stroke-width="{4 if current or guilty else 2}"')]
    name, size = fit(zone or "root", width - 14, 24)
    note = FAULT[fault[0]] if guilty else "top of DNS" if zone == "" else "domain" if "." in zone else "TLD"
    note, small = fit(note, width - 14, 16)
    body += [text(x, TOP + 33, name, size, INK, BOLD), text(x, TOP + 55, note, small, RED if guilty else GREY)]
    if guilty:
        body += [text(x, TOP - 10, "Broken here", 20, RED, 'font-weight="700"')]
    servers = list(check.zones.get(zone, {}).values())
    per_row = len(servers) if len(servers) * 26 <= width - 16 else -(-len(servers) // 2)  # một hoặc hai hàng
    step = min(26, (width - 16) / max(per_row, 1))
    for i, ips in enumerate(servers):
        in_row = min(per_row, len(servers) - i // per_row * per_row)
        body += _server(x + (i % per_row - (in_row - 1) / 2) * step, TOP + 80 + i // per_row * 28, _state(ips, known), min(9, step * .42))
    if asked:
        head = f'<path d="M{x:.0f} {BOTTOM + 3}l-7 13h14Z" fill="{color}"/>'
        body += [f'<path d="M{x:.0f} {BAR}V{BOTTOM + 14}" stroke="{color}" stroke-width="{4 if current else 2}"/>', head]
        numbers = [i for i, step in enumerate(check.result.steps, 1) if any(step is one for one in asked)]
        label = ("steps " if len(numbers) > 1 else "step ") + ", ".join(map(str, numbers[:3])) + ("…" if len(numbers) > 3 else "")
        room = gap / 2 - 14
        said = _said(known) if known else "asking…"
        if len(label) * 11 * .58 > room:  # nhiều zone thì ô hẹp, chỉ ghi số bước
            label = ", ".join(map(str, numbers[:2])) + ("…" if len(numbers) > 2 else "")
        if len(said) * 13 * .58 > room:
            said = "go lower" if known and known[-1].kind == "REFERRAL" else said
        for words, y in ((label, BOTTOM + 34), (said, BOTTOM + 55)):
            words, size = fit(words, room, 15, 11)
            body.append(text(x + 9, y, words, size, INK, START))
    return body


def _said(known):
    """Vài chữ về câu trả lời gần nhất của zone."""
    step = known[-1]
    if any(reply.message.tc for reply in step.replies):
        return "cut, then TCP"
    return "ask " + step.detail.split(":")[0].removeprefix("next zone ") if step.kind == "REFERRAL" else REPLY.get(step.kind, "")


def _state(ips, steps):
    """Tình trạng một name server: off, good, refused hoặc unknown."""
    here = [step for step in steps if step.server in ips]
    kinds = {step.kind for step in here}
    if kinds == {"TIMEOUT"} and not any(step.replies for step in here):  # trả lời UDP rồi im ở TCP thì chưa phải đã sập
        return "off"
    return "good" if kinds & GOOD else "refused" if kinds else "unknown"


def _server(x, y, state, r=9):
    """Chấm tròn: mỗi tình trạng khác cả màu lẫn hình, để người mù màu vẫn phân biệt được."""
    fill = {"good": GREEN, "off": RED, "refused": AMBER, "unknown": WHITE}[state]
    body = [f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r:.0f}" fill="{fill}" stroke="{GREY if state == "unknown" else fill}" stroke-width="2"/>']
    mark = {"good": "l3 4l6 -7", "off": "m0 -3l6 6m0 -6l-6 6", "refused": "h8"}.get(state)
    if mark:
        start = "M-3 0" if state == "off" else "M-4 0"
        body.append(f'<path transform="translate({x:.1f} {y:.1f}) scale({r / 9:.2f})" d="{start}{mark}" fill="none" stroke="{WHITE}" stroke-width="2.4" stroke-linecap="round"/>')
    return body


def _web(site, x, width):
    color = GREEN if site == "open" else AMBER if site == "unverified" else RED
    note, size = fit(SITE[site], width - 14, 17)
    title, big = fit("web server", width - 14, 24)
    body = [rect(x - width / 2, TOP, width, BOTTOM - TOP, PALE[color], f'rx="8" stroke="{color}" stroke-width="{4 if color == RED else 2}"'),
            text(x, TOP + 50, title, big, INK, BOLD), text(x, TOP + 84, note, size, color, BOLD),
            f'<path d="M{x:.0f} {BAR}V{BOTTOM + 14}" stroke="{color}" stroke-width="2"/>', f'<path d="M{x:.0f} {BOTTOM + 3}l-7 13h14Z" fill="{color}"/>']
    return body + ([text(x, TOP - 10, "Broken here", 20, RED, 'font-weight="700"')] if color == RED else [])


def _legend():
    x, y, body = 300, H - 18, [text(290, H - 13, "Each dot is a server:", 15, GREY, 'style="text-anchor:end"')]
    for state, label in (("good", "answered"), ("unknown", "not asked"), ("off", "silent"), ("refused", "refuses")):
        body += _server(x + 12, y, state) + [text(x + 28, H - 13, label, 15, INK, START)]
        x += 125
    return body
