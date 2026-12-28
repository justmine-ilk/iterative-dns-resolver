"""Đọc các bước của một lần phân giải và nói hỏng ở đâu, vì sao.

DNS chỉ có một mã SERVFAIL cho rất nhiều loại lỗi. Resolver này tự đi qua từng cấp,
nên biết cấp nào còn trả lời và cấp nào không.
"""

from dataclasses import dataclass, field

GOOD = {"REFERRAL", "ANSWER", "CNAME", "NXDOMAIN", "NODATA"}


@dataclass
class Level:
    """Tình trạng một zone đã hỏi. Mỗi tập chứa IP của các server."""

    zone: str
    good: set = field(default_factory=set)
    silent: set = field(default_factory=set)  # không trả lời
    refused: set = field(default_factory=set)  # có phản hồi nhưng không dùng được


def levels(steps):
    """Các zone đã hỏi, theo thứ tự lần đầu hỏi tới."""
    found = {}
    for step in steps:
        if not step.server:
            continue  # bước đọc cache
        level = found.setdefault(step.zone, Level(step.zone))
        # Trả lời UDP rồi im lặng ở TCP thì vẫn là có phản hồi, server chưa sập.
        silent = step.kind == "TIMEOUT" and not step.replies
        kind = "good" if step.kind in GOOD else "silent" if silent else "refused"
        getattr(level, kind).add(step.server)
    for level in found.values():  # server có lúc mất gói thì tính theo lần nó có phản hồi
        level.refused -= level.good
        level.silent -= level.good | level.refused
    return list(found.values())


def culprit(result):
    """Trả về (kiểu lỗi, zone gây lỗi), hoặc None nếu không server nào có lỗi.

    Kiểu lỗi: "network" (không tới được cả root), "silent" (im lặng), "refused" (có server từ chối
    hoặc báo lỗi), "noaddress" (không biết IPv4 của server nào), "missing" (tên không tồn tại, DNS không hỏng).
    """
    asked = levels(result.steps)
    if result.status == "NXDOMAIN":
        return "missing", result.steps[-1].zone
    if result.status != "SERVFAIL":
        return None

    # Chỉ xét những zone hỏi tới trong lần tìm IP của name server cuối cùng: các chỗ hỏng trước đó đã vượt qua được.
    last = max((i for i, step in enumerate(result.steps) if step.depth == 0), default=-1)
    recent = {step.zone for step in result.steps[last + 1:]}
    dead = [level for level in asked if not level.good and level.zone in recent]
    stuck = next((level for level in asked if level.zone == result.failed_zone), None)
    if stuck is None and result.failed_zone is not None:
        # Zone đang kẹt chưa được hỏi lần nào vì không tìm ra IP của server. Có thể do zone chứa
        # các server đó hỏng; nếu không thì lỗi nằm ở chính khai báo NS của nó.
        if not dead:
            return "noaddress", result.failed_zone
        stuck = dead[-1]
    if stuck is None or stuck.good:
        return None  # server có trả lời, lỗi nằm ở dữ liệu: CNAME vòng, NS phụ thuộc vòng...
    if stuck.zone == "":
        return "network", ""
    return "refused" if stuck.refused else "silent", stuck.zone


def diagnose(result):
    """Trả về (kết luận, giải thích), mỗi phần là một câu ngắn. Giải thích có thể rỗng."""
    asked = levels(result.steps)
    name = result.chain[-1].data if result.chain else result.steps[0].name

    if result.status == "NOERROR":
        if not asked:
            return "Already in the cache.", "No server had to be asked."
        bad = len(set().union(*(level.silent | level.refused for level in asked)))  # hai zone có thể dùng chung server
        if bad:
            return f"Found, although {bad} server{'s' * (bad > 1)} gave no usable answer.", "The resolver moved on to another server."
        return "DNS works.", "Every level answered. This tool does not check DNSSEC signatures."

    if result.status == "NXDOMAIN":
        last = result.steps[-1]
        source = f"The {_show(last.zone)} server" if last.server else "The cache"
        if result.chain:
            alias = result.steps[0].name
            return (f"DNS is fine, but {alias} points to {name}, which does not exist.",
                    f"{source} confirms it. The owner of {alias} must correct this alias.")
        return (f"DNS is fine. The name {name} does not exist.",
                f"{source} confirms it. Check the spelling" + (", or the domain is not registered." if last.server and "." not in last.zone else "."))
    if result.status == "NODATA":
        return f"DNS is fine. {_show(name)} has no record of this type.", "The name exists, so try another type."

    found = culprit(result)
    if found is None:
        return "Could not resolve the name.", result.error[:1].upper() + result.error[1:] + "."
    kind, zone = found
    others = [level for level in asked if level.zone != zone]
    if kind == "noaddress":
        return (f"Broken at {zone}: no address is known for any of its servers.",
                _cleared(others) + "Its name servers are declared wrongly, or they only have IPv6, which this tool does not support.")
    return _failed_at(next(level for level in asked if level.zone == zone), others, result.steps[0].name)


def _failed_at(level, others, name):
    zone, count = _show(level.zone), len(level.silent | level.refused)
    if not level.refused:
        what = f"all {count} servers asked are silent" if count > 1 else "its server is silent"
    elif not level.silent:
        what = f"all {count} servers asked refuse or report an error" if count > 1 else "its server refuses or reports an error"
    else:
        what = f"{len(level.silent)} silent, {len(level.refused)} refusing or reporting an error"

    if level.zone == "":
        return (f"Broken at the first step: {what}.",
                "The root servers almost never fail together. Most likely your network is offline or blocks port 53.")

    reason = _cleared(others)
    if not level.silent:
        reason += "This zone is probably misconfigured."
    elif level.refused:
        reason += "Some servers are alive but refuse, so this zone is probably misconfigured."
    else:
        reason += "The servers of this zone are down or cut off from the Internet."
    inside = name == level.zone or name.endswith("." + level.zone)
    needed = "" if inside else f", which {name} depends on"
    return f"Broken at {zone}{needed}: {what}.", reason


def _cleared(others):
    """Câu minh oan cho các zone vẫn trả lời, và cho mạng của người dùng."""
    working = [_show(other.zone) for other in others if other.good]
    names = ", ".join(working[:-1]) + " and " + working[-1] if len(working) > 1 else "".join(working)
    return f"The servers of {names} still answer, so your network is not the problem. " if working else ""


def _show(zone):
    return zone or "root"
