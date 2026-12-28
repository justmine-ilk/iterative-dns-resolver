"""Trang demo bằng Streamlit. Chạy: python -m demo

Streamlit chạy lại cả file này mỗi khi người xem bấm gì đó. Những gì cần nhớ giữa các lần chạy nằm trong
st.session_state. Tên miền đến từ Internet nên luôn qua escape() trước khi vào HTML.
"""

import base64
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from html import escape
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))  # để tìm thấy resolver/ và checkup.py dù chạy từ đâu

from checkup import readable  # noqa: E402
from demo import draw, lab  # noqa: E402
from resolver.__main__ import rdata_text  # noqa: E402
from resolver.message import IN, QUERY_TYPES, TYPE_NAMES, DNSFormatError  # noqa: E402

EXAMPLES = {  # nhãn: (tên, dùng EDNS, điều cần để ý)
    "Normal": ("hust.edu.vn", True, "Three levels: root, .vn, then HUST's servers. Only the last answer has AA=1."),
    "CNAME alias": ("www.microsoft.com", True, "This name is an alias, so another name must be looked up, twice."),
    "Missing glue": ("vnexpress.net", True, "The .net server does not give the name server's IP, so that IP must be found first."),
    "Truncated UDP": ("www.microsoft.com", False, "Without EDNS a UDP packet holds only 512 bytes. A packet with TC=1 must be asked again over TCP."),
    "Name not found": ("khong-ton-tai-xyz123.com", True, "The .com server confirms there is no such name. DNS is not broken."),
}
CASES = [  # (tên, zone bị làm hỏng hoặc None, nhãn, điều kể ra sau khi đã tìm được chỗ hỏng)
    ("facebook.com", "facebook.com", "Simulated", "Simulates the Facebook outage of 4 October 2021."),
    ("allow-query-none.extended-dns-errors.com", None, "Test domain, really broken", "A real domain, misconfigured on purpose to test resolvers."),
    ("hust.edu.vn", "", "Simulated", "Simulates a network that blocks DNS."),
]
SAYS = {
    "ANSWER": "“I hold this name. Here is the answer.”",
    "NXDOMAIN": "“There is no such name.”", "NODATA": "“The name exists, but not that type of record.”",
    "TIMEOUT": "Silent. Try another server.", "LAME": "Refuses to answer.", "ERROR": "Connection error. Try another server.",
    "SERVFAIL": "It failed a few seconds ago, so it is not asked again yet.",
}
WHAT = {
    "network": "Your network may be blocked", "silent": "Servers unreachable", "refused": "Server refuses to answer",
    "noaddress": "Server address unknown", "missing": "Name does not exist",
}
# [data-stale=true]: kết quả cũ biến mất khi đang chạy kết quả mới
STYLE = """<style>
html{font-size:clamp(17px,1.25vw,24px)}
.stAppHeader,[data-testid=InputInstructions]{display:none}
.stMainBlockContainer{max-width:78rem;padding-top:1rem;padding-bottom:2rem}
.stMainBlockContainer button p{font-size:1rem}
h2{padding:.2rem 0 .4rem!important;font-size:1.9rem!important}
.say{padding:.9rem 1.3rem;border-radius:12px;background:#edf3f7;color:#10222f;line-height:1.4;font-size:1.1rem;overflow-wrap:anywhere}
.stVerticalBlock{gap:.7rem}
.say b{font-size:1.65rem;line-height:1.25;display:block}
.say.good{background:#dff5ea}.say.bad{background:#fde3de}.say.wait{background:#fdf0d5}
.say .call{font-size:1.35rem;font-weight:700;margin-top:.2rem}
.say p{margin:.3rem 0 0;font-size:1.1rem}
[data-testid=stCaptionContainer],[data-testid=stCaptionContainer] p{color:#3d5361!important;opacity:1}
.stMarkdown code,h3 code{color:#1f5673!important}
[data-stale=true]{visibility:hidden;transition:visibility 0s .6s}
.site{border:2px solid #a9b7c0;border-radius:12px;padding:1rem 1.2rem;color:#10222f;overflow-wrap:anywhere;min-height:9.4rem}
.site b{display:block;font-size:1.5rem;margin-top:.5rem}.site i{font-style:normal;font-size:1.25rem;font-weight:700;color:#c7331e}
.pic{width:100%;height:auto;display:block}
</style>"""


# ---------------------------------------------------------------- các mảnh dùng chung


def picture(svg, alt_text, box=st):
    """Đưa SVG vào thẻ <img>: trong đó mã lạ không chạy được, và có mô tả cho trình đọc màn hình."""
    data = base64.b64encode(svg.encode()).decode()
    box.html(f'<img class="pic" alt="{escape(alt_text)}" width="{draw.W}" height="{draw.H}" src="data:image/svg+xml;base64,{data}">')


def say(headline, small="", *more, tone="", box=st):
    """Khung chữ lớn. more: các dòng HTML đã escape sẵn."""
    box.html(f'<div class="say {tone}" role="status">{escape(small)}<b>{escape(headline)}</b>{"".join(more)}</div>')


def verdict(check, intro="", box=st, answer=""):
    """Kết luận. answer: câu trả lời DNS, dùng làm dòng chữ lớn thay cho kết luận."""
    finding = check.finding
    more = [f'<div class="call">Contact: {escape(finding.call)}</div>'] if finding.call else []
    route = "Path: " + ", ".join(dict.fromkeys(step.zone or "root" for step in check.result.steps if step.server)) + "."
    reason = f"{finding.headline} {route} DNSSEC signatures are not checked." if answer else finding.reason
    more += [f"<p>{escape(reason)}</p>"] if reason else []
    more += [f"<p><strong>What to do:</strong> {escape(finding.advice)}</p>"] if finding.advice else []
    pretend = f"Simulating {len(check.broken)} broken IPs. " if check.broken else ""
    small = f"{intro} {pretend}{readable(check.name)}: {check.result.queries} queries, {duration(check.elapsed_ms)}".strip()
    say(answer or finding.headline, small, *more, tone=finding.tone or "wait", box=box)


def spoken(step):
    """Lời của server, bằng tiếng người."""
    if step.kind == "REFERRAL":
        child = step.detail.split(":")[0].removeprefix("next zone ")
        return f"“I do not hold this address. Go and ask {child}.”"
    if not step.server and step.kind != "SERVFAIL":
        return "Already in the cache, nobody has to be asked."
    if step.kind == "CNAME":
        alias = re.findall(r"is an alias of (\S*);", step.detail)[-1] or "the root"
        return f"“This name is only an alias. Look up {alias}.”"
    return SAYS.get(step.kind, step.detail)


def duration(ms):
    return f"{ms:.0f} ms" if ms < 1000 else f"{ms / 1000:.1f} s"


def cut(step):
    """Bước này có gói UDP bị cắt (TC=1) không."""
    return any(reply.message.tc for reply in step.replies)


def tell(check, number, asking, box):
    step = check.result.steps[number - 1]
    who = f"Asking {step.ns} ({step.server})" if step.server else "Reading the cache"
    pretend = "Simulated. " if check.broken else ""
    purpose = f"First find the IP of name server {step.name}. " if step.depth else ""
    words = f"Asking {step.zone or 'root'}…" if asking else spoken(step)
    if not asking and cut(step):
        purpose += f"TC=1, so the same question went out again over TCP. The full reply: {words} "
        words = "“My answer does not fit in one UDP packet. Ask me again over TCP.”"
    say(words, f"{pretend}Step {number} of {len(check.result.steps)}. {purpose}{who}", box=box)


def story(check, key, intro="", answer=""):
    """Lời giải thích, sơ đồ, thanh chọn bước, nút chạy lại từng bước. Trả về bước đang xem, hoặc None nếu là kết quả."""
    words, image = st.empty(), st.empty()
    count = len(check.result.steps)
    options = [*range(1, count + 1), "Result"]
    left, right = st.columns([5, 1], vertical_alignment="bottom")
    slider = f"{key}-step-{check.serial}"
    st.session_state.setdefault(slider, "Result")
    at = left.select_slider("Go through the steps", options, key=slider)
    alt_text = f"Path of the question about {check.name}: " + ", ".join(dict.fromkeys(s.zone or "root" for s in check.result.steps if s.server)) + f". {check.finding.headline}"
    play = right.button("Play the steps", key=f"{key}-play", icon=":material/play_arrow:", use_container_width=True,
                        on_click=st.session_state.update, args=({slider: "Result"},))
    if play or st.session_state.pop(f"{key}-autoplay", False):
        failed = 0
        for number, step in enumerate(check.result.steps, 1):
            failed = failed + 1 if step.kind == "TIMEOUT" else 0
            for asking in (True, False) if step.server else (False,):
                picture(draw.diagram(check, number, asking), alt_text, image)
                tell(check, number, asking, words)
                lab.pause((.9 if asking else .4 if failed else 1.5) / (3 if failed > 2 else 1))  # nhiều server im lặng thì lướt nhanh
    if at == "Result":
        picture(draw.diagram(check), alt_text, image)
        verdict(check, intro, words, answer)
        return None
    picture(draw.diagram(check, at), alt_text, image)
    tell(check, at, False, words)
    return check.result.steps[at - 1]


def packets(step):
    """Các gói đã nhận ở một bước, do resolver tự giải mã."""
    if not step.replies:
        st.write("No packet was received in this step.")
    for reply in step.replies:
        message = reply.message
        cells = {"Protocol": reply.proto.upper(), "Size": f"{reply.size} bytes", "Time": f"{reply.rtt_ms:.0f} ms",
                 "AA (authoritative)": int(message.aa), "TC (truncated)": int(message.tc), "RCODE (error code)": message.rcode}
        for column, (label, value) in zip(st.columns(len(cells)), cells.items()):
            column.metric(label, value)
        rows = [{"Section": part, "Name": rr.name or ".", "Type": TYPE_NAMES[rr.type], "TTL": rr.ttl, "Data": rdata_text(rr)}
                for part, records in (("Answer", message.answer), ("Authority", message.authority), ("Additional", message.additional))
                for rr in records if rr.cls == IN and rr.type in QUERY_TYPES.values()]
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True, use_container_width=True)


# ---------------------------------------------------------------- 1. Đi từ root


def use_example(label):
    state = st.session_state
    state["name"], state["edns"], state["note"] = EXAMPLES[label]
    state["qtype"], state["ask"] = "A", True


def page_walk():
    state = st.session_state
    st.header("Ask every level, from root to the IP address")
    for column, label in zip(st.columns(len(EXAMPLES)), EXAMPLES):
        column.button(label, on_click=use_example, args=(label,), use_container_width=True)
    for key, value in (("name", "hust.edu.vn"), ("edns", True), ("qtype", "A")):
        state.setdefault(key, value)
    with st.form("question", border=False):
        columns = st.columns([5, 1.2, 1.6, 1.4], vertical_alignment="bottom")
        name = columns[0].text_input("Domain name", key="name")
        qtype = columns[1].selectbox("Type", list(QUERY_TYPES), key="qtype")
        edns = columns[2].toggle("Use EDNS", key="edns", help="Allows UDP packets larger than 512 bytes")
        if columns[3].form_submit_button("Ask from root", type="primary", use_container_width=True):
            state["ask"], state["note"] = True, ""
    if state.pop("ask", False):
        state.pop("walk", None)
        try:
            if not name.strip():
                raise DNSFormatError("type a domain name")
            with st.spinner("Asking the real servers…"):
                check = lab.check(name, qtype, edns=edns)
                state["walk"] = {"check": check, "dig": lab.dig(check.name, qtype), "edns": edns}
            first_cut = next((number for number, step in enumerate(check.result.steps, 1) if cut(step)), None)
            state["walk-autoplay"] = first_cut is None
            if first_cut:  # có gói bị cắt thì dừng ngay ở bước đó
                state[f"walk-step-{check.serial}"] = first_cut
        except DNSFormatError as error:
            st.error(f"{escape_md(str(error))}.")
    if "walk" not in state:
        st.info("Pick an example, or type a domain name and press **Ask from root**. The program uses neither this computer's DNS nor 8.8.8.8.")
        return

    check, theirs = state["walk"]["check"], state["walk"]["dig"]
    ours = [rdata_text(rr) for rr in check.result.chain + check.result.answers]
    found = [rdata_text(rr) for rr in check.result.answers]
    others = f" and {len(found) - 1} more" if len(found) > 1 else ""
    step = story(check, "walk", state.get("note", ""), f"{check.name} → {found[0]}{others}" if found else "")

    left, right, again = st.columns(3, border=True)
    left.markdown("**Our resolver**")
    left.code("\n".join(ours) or check.result.status, language=None)
    right.markdown("**`dig @1.1.1.1`**")
    if theirs is None:
        right.write("No result from `dig`: it is not installed, or this network blocks 1.1.1.1.")
    else:
        status, theirs = theirs
        right.code("\n".join(theirs) or (status if status != "NOERROR" else "(no record)"), language=None)
        failed = [status, check.result.status].count("SERVFAIL")
        right.caption("Both report an error." if failed == 2 else
                      "1.1.1.1 reports an error, our resolver finds an answer. 1.1.1.1 also checks DNSSEC signatures, our resolver does not." if status == "SERVFAIL" and ours else
                      "Different: only one of them reports an error." if failed else
                      "Neither has a record." if not ours and not theirs else "Same answer." if sorted(map(str.lower, theirs)) == sorted(map(str.lower, ours)) else
                      "Different IP. Many sites return an address that depends on who asks (CDN)." if ours and theirs and check.qtype in ("A", "AAAA") else "Different.")
    again.markdown("**Ask a second time**")
    if again.button("Ask again, with cache", use_container_width=True):
        state["walk"]["second"] = lab.check(check.name, check.qtype, edns=state["walk"]["edns"], cache=check.cache)
    second = state["walk"].get("second")
    if second:
        again.markdown(f"First time: **{check.result.queries} queries, {duration(check.elapsed_ms)}**  \n"
                       f"Second time: **{second.result.queries} queries, {second.elapsed_ms:.1f} ms**")
    with st.expander("See the packets decoded by our resolver", expanded=step is not None):
        if step is None:
            st.write("Move **Go through the steps** to a step to see its packets. Below is the last step.")
        packets(step or check.result.steps[-1])


def escape_md(words):
    """Để tên miền lạ không biến thành link hay ảnh trong markdown."""
    return "".join("\\" + char if char in r"\`*_{}[]()#+-!|<>~$:" else char for char in words)


# ---------------------------------------------------------------- 2. Ai làm hỏng?


def page_blame():
    state = st.session_state
    if "cases" not in state:
        with st.spinner("Opening three websites…"), ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(lab.check_with_broken_zone, name, zone) if zone is not None else pool.submit(lab.check, name) for name, zone, _, _ in CASES]
            state["cases"], state["solved"], state["open"] = [job.result() for job in jobs], set(), None
    if any(check.finding.culprit == ("network", "") and not check.broken for check in state["cases"]):
        say("This network does not allow direct DNS questions.", "Not simulated: this is a real failure, right now.",
            "<p>No root server answers, so the three sites cannot be examined yet. Switch to another network, such as mobile data.</p>", tone="bad")
        if st.button("Try again", type="primary"):
            state.pop("cases")
            st.rerun()
        return
    if state["open"] is None:
        return three_cards()

    number = state["open"]
    name, zone, _, about = CASES[number]
    original = state["cases"][number]
    check = state.get("trial") or original
    st.html("<style>.say{min-height:11.2rem}</style>")  # chừa sẵn chỗ cho kết luận, để hình không bị đẩy xuống
    title, back, onward = st.columns([3, 1, 1], vertical_alignment="center")
    title.header(name)
    if back.button("Back to the three sites", use_container_width=True):
        show_case(None)
    if number + 1 < len(CASES) and onward.button("Next site", type="primary", use_container_width=True):
        show_case(number + 1)
    if zone and number in state["solved"]:
        switches(check, zone)
    story(check, "blame", about if check is original else "")
    if number not in state["solved"]:
        state["solved"].add(number)
        if zone:
            st.rerun()  # hiện các nút bật tắt server


def show_case(number):
    state = st.session_state
    if state["open"] is not None:
        state["solved"].add(state["open"])  # bấm đi tiếp khi hình còn đang chạy thì vẫn tính là đã xem
    state["open"] = number
    state.pop("trial", None)
    state.pop("switches", None)
    state["blame-autoplay"] = number is not None and number not in state["solved"]
    st.rerun()


def three_cards():
    state = st.session_state
    done = len(state["solved"]) == len(CASES)
    st.header("Same error, three different causes" if done else "Three sites are down. Who is at fault?")
    st.markdown("The browser cannot say who is at fault. Asking every DNS level can." if done else
                "All three fail with the same error, SERVFAIL: no answer could be found. It does not say whom to call. Open each site to find out.")
    for number, (column, check, (name, _, tag, _)) in enumerate(zip(st.columns(3), state["cases"], CASES)):
        with column:
            st.caption(tag)
            code = "" if check.result.status == "NOERROR" else f"DNS: {check.result.status}"
            st.html(f'<div class="site">{escape(name)}<b>{"Site does not open" if code else "Site opens"}</b><i>{code}</i></div>')
            if number in state["solved"]:
                fault = check.finding.culprit
                call = f"Contact: {escape(check.finding.call)}" if check.finding.call else ""
                say(WHAT[fault[0]] if fault else check.finding.headline, "", call, tone=check.finding.tone)
            if st.button("See again" if number in state["solved"] else "Find the fault", key=f"case-{number}", use_container_width=True,
                         type="secondary" if number in state["solved"] else "primary"):
                show_case(number)


def switches(check, zone):
    """Bật tắt từng name server của zone rồi kiểm tra lại ngay."""
    state = st.session_state
    servers = {ns: ips for ns, ips in check.zones.get(zone, {}).items() if ips}
    if not servers:
        return
    alive = [ns for ns, ips in servers.items() if not set(ips) <= check.broken]
    if "switches" not in state:
        state["switches"] = alive
    result = "the site opens" if check.result.status == "NOERROR" else "the site does not open"
    chosen = st.pills(f"**Try it:** click to turn each {zone} server on or off (simulation only). Running **{len(alive)}/{len(servers)}**: {result}.",
                      list(servers), selection_mode="multi", key="switches")
    if set(chosen) != set(alive):
        broken = {ip for ns, ips in servers.items() if ns not in chosen for ip in ips}
        with st.spinner("Checking again…"):
            state["trial"] = lab.check(check.name, broken=broken, before=check)
        st.rerun()


# ---------------------------------------------------------------- 3. Khám trang của bạn


def page_checkup():
    state = st.session_state
    st.header("A website does not open?")
    st.markdown("The program compares three things: what the real DNS servers say, what this computer gets, and whether the site can be reached.")
    with st.form("site", border=False):
        left, right = st.columns([5, 1.2], vertical_alignment="bottom")
        text = left.text_input("Link or name of the website", placeholder="https://…", key="link")
        asked = right.form_submit_button("Find out why", type="primary", use_container_width=True)
    if asked:
        state.pop("checkup", None)
        try:
            with st.spinner("Comparing the real servers with this computer…"):
                state["checkup"] = lab.check(text, compare=True)
        except DNSFormatError as error:
            st.error(f"{escape_md(str(error))}.")
    if "checkup" not in state:
        st.caption("If this computer cannot find or open the site, the program may also ask 1.1.1.1. Cloudflare then sees which site you checked.")
        return
    check = state["checkup"]
    story(check, "checkup")
    facts = check.facts
    real = [rr.data for rr in check.result.answers] or facts.real_v6 or []
    for column, label, value in zip(st.columns(3, border=True), ("The real DNS servers say", "This computer gets", "Connection to the site"), (
            ", ".join(real[:2]) or check.result.status, ", ".join(facts.machine[:2]) or "no address found", draw.SITE.get(facts.site, "not tried"))):
        column.markdown(f"**{label}**")
        column.code(value, language=None, wrap_lines=True)
    if check.finding.tone == "bad":
        st.markdown("**Report to send to whoever fixes it** (use the icon on the right to copy)")
        st.code(check.report, language=None, wrap_lines=True)


# ---------------------------------------------------------------- 4. Số liệu đo


def bars(data, x, y, group, colors, height=300):
    """Biểu đồ cột ngang theo từng tên miền, có ghi số ở đầu cột."""
    base = alt.Chart(data).encode(
        y=alt.Y(f"{y}:N", sort=None, title=None, axis=alt.Axis(labelLimit=260, labelFontSize=15, labelColor="#10222f")), x=alt.X(f"{x}:Q", title=x, scale=alt.Scale(domainMax=float(data[x].max()) * 1.1), axis=alt.Axis(tickCount=min(10, int(data[x].max())), labelFontSize=14, titleFontSize=15, labelColor="#10222f", titleColor="#10222f")),
        yOffset=alt.YOffset(f"{group}:N", sort=None))
    bar = base.mark_bar().encode(color=alt.Color(f"{group}:N", sort=None, title=None, scale=alt.Scale(range=colors), legend=alt.Legend(orient="top", labelLimit=0, labelFontSize=15, labelColor="#10222f")))
    st.altair_chart((bar + base.mark_text(align="left", dx=4, fontSize=15, color="#10222f").encode(text=alt.Text(f"{x}:Q", format=".0f"))).properties(height=height), use_container_width=True)


def result_file(name):
    return pd.read_csv(ROOT / "results" / name)


def page_numbers():
    st.header("How far can you trust the conclusions?")
    broken = pd.concat([result_file("2026-12-27-diagnosis-inject.csv"), result_file("2026-12-27-diagnosis-holdout.csv")], ignore_index=True)
    one_left = broken[broken.fault.str.startswith("one left")]
    whole = broken.drop(one_left.index)
    checkups = result_file("2026-12-27-diagnosis-checkup.csv")
    compared = result_file("2026-12-22-compare.csv")
    numbers = [
        ("Results that match `dig` or are confirmed by the authoritative server", compared.verdict.isin(["MATCH", "MATCH-CDN"])),
        ("Correct conclusions when every server of a zone is broken", whole.correct),
        ("Still resolved with one working server left. Most misses have 12 of 13 servers broken", one_left.correct),
        ("Right conclusions about whole websites. The one miss is a site that this network could barely reach", checkups.correct),
    ]
    for column, (label, right) in zip(st.columns(4, border=True), numbers):
        column.metric("Correct", f"{int(right.sum())}/{len(right)}", label_visibility="collapsed")
        column.markdown(label)
    st.caption("Each silent server costs 2 seconds and the resolver stops after 15, so it may never reach the working one. "
               "DNSSEC signature errors are detected with the help of 1.1.1.1, not by our resolver.")

    left, right = st.columns(2)
    with left:
        st.subheader("How many queries the cache saves")
        cache = result_file("2026-12-22-cache.csv").rename(columns={"name": "Domain name", "cold_queries": "Empty cache", "tld_known_queries": "TLD known"})
        bars(cache.melt("Domain name", ["Empty cache", "TLD known"], "Situation", "Queries"), "Queries", "Domain name", "Situation", ["#1f5673", "#7fb2cc"], 420)
        st.caption("Once the answer itself is in the cache, no query is sent at all.")
    with right:
        st.subheader("Time, compared with `dig @1.1.1.1`")
        timing = result_file("2026-12-22-timing.csv").rename(columns={"name": "Domain name", "resolver_ms_median": "Our resolver, empty cache", "dig_ms_median": "dig @1.1.1.1"})
        bars(timing.melt("Domain name", ["Our resolver, empty cache", "dig @1.1.1.1"], "Who asks", "Median of 10 runs (ms)"), "Median of 10 runs (ms)", "Domain name", "Who asks", ["#1f5673", "#ff6a55"], 420)
        st.caption("Not a fair race: 1.1.1.1 has a cache shared by a huge number of users.")
    st.subheader("Each query compared with `dig`")
    table = compared[["name", "type", "verdict", "resolver_status", "resolver_data", "dig_data"]].fillna("")
    table.columns = ["Domain name", "Type", "Verdict", "Status", "Our resolver", "dig @1.1.1.1"]
    st.dataframe(table, hide_index=True, use_container_width=True)
    st.caption("Measured on 22 and 27 December 2026, read from the results/ folder. MATCH-CDN: the IPs differ, but the authoritative server confirms ours.")


# ---------------------------------------------------------------- khung trang

PAGES = {"Walk from root": page_walk, "Who broke it?": page_blame, "Check a website": page_checkup, "Measurements": page_numbers}

st.set_page_config("Where did DNS break?", ":material/dns:", layout="wide")
st.html(STYLE)
current = st.session_state.setdefault("page", next(iter(PAGES)))
for key in ("name", "qtype", "edns", "link"):  # Streamlit quên ô nhập khi đổi màn, gán lại để giữ
    if key in st.session_state:
        st.session_state[key] = st.session_state[key]
title, *menu = st.columns([2, *[1] * len(PAGES)], vertical_alignment="center")
title.markdown("### Where did DNS break?")
for column, label in zip(menu, PAGES):
    column.button(label, key=f"open-{label}", type="primary" if label == current else "secondary", use_container_width=True,
                  on_click=st.session_state.update, kwargs={"page": label})
PAGES[current]()
