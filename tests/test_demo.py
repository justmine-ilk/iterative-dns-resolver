"""Test trang demo, không cần mạng: phần tính toán, phần vẽ, rồi cả trang Streamlit."""

import socket
import subprocess
import xml.etree.ElementTree as ElementTree

import pytest

from demo import draw, lab
from demo.__main__ import main
from resolver.iterative import MAX_TRIES, Step
from resolver.message import A, CNAME, IN, NS, NXDOMAIN, Message, RR, DNSFormatError
from resolver.transport import QueryTimeout, Reply

SERVERS = {"ns.vn": "10.0.0.1", "ns2.vn": "10.0.0.2"}


def fake_exchange(name, qtype, server, *, edns_size=1232, timeout=2):
    """Mọi root server đều giới thiệu ns.vn và ns2.vn cho mọi TLD. Hai server này giữ mọi tên, trừ missing.vn, alias.vn
    và facebook.com (có bốn server riêng)."""
    if not server.startswith("10."):
        zone = name.rpartition(".")[2]
        message = Message(1, 0x8000, authority=[RR(zone, NS, IN, 60, ns) for ns in SERVERS],
                          additional=[RR(ns, A, IN, 60, ip) for ns, ip in SERVERS.items()] + [RR(zone, 46, IN, 60, b"chu ky")])
    elif name == "facebook.com" and server.startswith("10.0."):
        message = Message(1, 0x8000, authority=[RR(name, NS, IN, 60, f"{i}.facebook.com") for i in range(4)],
                          additional=[RR(f"{i}.facebook.com", A, IN, 60, f"10.1.0.{i}") for i in range(4)])
    elif name == "missing.vn":
        message = Message(1, 0x8400 | NXDOMAIN)
    elif name == "alias.vn":
        message = Message(1, 0x8400, answer=[RR(name, CNAME, IN, 60, "<script>x.vn")])
    else:
        message = Message(1, 0x8400, answer=[RR(name, qtype, IN, 60, "1.2.3.4")])
    return Reply(message, server, "udp", 100, 1.0)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr(lab, "BROKEN_WAIT", 0)
    monkeypatch.setattr("checkup.ask_machine", lambda name: ["1.2.3.4"])
    monkeypatch.setattr("checkup.visit", lambda name, ips: "open")


lab_check = lab.check  # bản gốc, trước khi fixture app thay nó


def check(name="x.vn", **options):
    return lab.check(name, exchange=fake_exchange, **options)


# ---------------------------------------------------------------- lab.py


def test_a_check_starts_fresh_unless_given_a_cache():
    first = check()
    assert first.result.queries == 2 and check().result.queries == 2
    assert check(cache=first.cache).result.queries == 0


def test_every_server_of_the_zones_asked_is_known():
    zones = check().zones
    assert zones["vn"] == {ns: [ip] for ns, ip in SERVERS.items()}
    assert len(zones[""]) == 13


def test_broken_server_is_tried_first_and_avoided():
    steps = check(broken=["10.0.0.2"]).result.steps
    assert [(step.server, step.kind) for step in steps[1:]] == [("10.0.0.2", "TIMEOUT"), ("10.0.0.1", "ANSWER")]


def test_few_working_root_servers_are_enough():
    """Trang demo cho tắt từng server: còn 5 trên 13 root thì resolver thật vẫn tìm được, nên hình cũng phải vậy."""
    first = check()
    roots = sorted(lab.ips_of(first.zones[""]))
    found = [check(broken=roots[5:], before=first).result.status for _ in range(20)].count("NOERROR")
    assert found >= 17  # thứ tự hỏi là ngẫu nhiên, khoảng 1/250 lần gặp toàn server hỏng cho tới khi hết 15 giây


def test_checking_again_uses_the_same_servers():
    """Khi người xem tắt thử một server, các zone khác không được đổi."""
    first = again = check()
    for _ in range(6):
        again = check(before=again)
        assert [step.server for step in again.result.steps] == [step.server for step in first.result.steps]


@pytest.mark.parametrize("zone, broken, verdict", [
    ("vn", 2, "Broken at vn: all 2 servers"), ("", 13, "Broken at the first step"), ("khong.co", 0, "DNS works")])
def test_breaking_a_whole_zone(zone, broken, verdict):
    done = lab.check_with_broken_zone("x.vn", zone, fake_exchange)
    assert len(done.broken) == broken and done.finding.headline.startswith(verdict)


def test_blocked_network_is_reported_after_one_attempt():
    """Mạng chặn cổng 53: không biết zone cần làm hỏng có server nào thì báo luôn, khỏi thử lại từ đầu."""
    asked = []

    def silent(name, qtype, server, **options):
        asked.append(server)
        raise QueryTimeout("im lặng")
    done = lab.check_with_broken_zone("x.vn", "x.vn", silent)
    assert done.finding.culprit == ("network", "") and not done.broken
    assert len(asked) == MAX_TRIES


def test_comparing_with_this_machine():
    assert check(compare=True).facts.machine == ["1.2.3.4"]
    assert check().facts is None


@pytest.mark.parametrize("text", ["a..b", "8.8.8.8", "facebook", ""])
def test_bad_input_is_explained(text):
    with pytest.raises(DNSFormatError):
        check(text, compare=True)


@pytest.mark.parametrize("name", ["-x", "a b", "a;reboot", "a$(b).vn", "a\nb"])
def test_strange_names_are_never_given_to_dig(monkeypatch, name):
    monkeypatch.setattr("subprocess.run", lambda *args, **options: pytest.fail("đã gọi dig"))
    assert lab.dig(name, "A") is None


def test_dig_missing_or_failing(monkeypatch):
    def missing(*args, **options):
        raise FileNotFoundError
    monkeypatch.setattr("subprocess.run", missing)
    assert lab.dig("x.vn", "A") is None


def test_dig_output_is_read(monkeypatch):
    def run(*args, **options):
        return subprocess.CompletedProcess(args, 0, output, "")
    monkeypatch.setattr("subprocess.run", run)
    output = ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 1\n\nx.vn.\t60\tIN\tMX\t10 mail.x.vn.\n"
    assert lab.dig("x.vn", "MX") == ("NOERROR", ["10 mail.x.vn."])
    output = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n"
    assert lab.dig("x.vn", "A") == ("SERVFAIL", [])
    output = ";; no servers could be reached\n"
    assert lab.dig("x.vn", "A") is None


@pytest.mark.parametrize("text", ["hust edu vn", "::1", "x!.vn"])
def test_walk_rejects_what_is_not_a_name(text):
    with pytest.raises(DNSFormatError):
        check(text)


# ---------------------------------------------------------------- draw.py


@pytest.mark.parametrize("name, options", [("x.vn", {}), ("missing.vn", {}), ("alias.vn", {}), ("x.vn", {"broken": ["10.0.0.1", "10.0.0.2"]})])
def test_every_picture_is_valid_svg(name, options):
    done = check(name, **options)
    pictures = [draw.diagram(done)] + [draw.diagram(done, number, asking) for number in range(1, len(done.result.steps) + 1) for asking in (True, False)]
    for picture in pictures:
        ElementTree.fromstring(picture)
        assert "<script" not in picture  # tên miền lạ không được biến thành thẻ


@pytest.mark.parametrize("count", range(1, 13))
def test_picture_fits_any_number_of_levels(count):
    """www.apple.com đi qua 9 zone, nhiều hơn mọi ví dụ có sẵn."""
    done = check()
    done.result.steps = [Step(0, f"z{i}.com" if i else "", "ns", f"1.1.1.{i}", "x.vn", A, "REFERRAL", detail=f"next zone z{i + 1}.com: 1 NS") for i in range(count)]
    for number in range(1, count + 1):
        for asking in (True, False):
            ElementTree.fromstring(draw.diagram(done, number, asking))


def test_labels_fit_a_narrow_box():
    for words in [*draw.SITE.values(), *draw.FAULT.values(), "web server"]:
        assert "…" not in draw.fit(words, 82, 17)[0], words


def test_picture_points_at_the_culprit():
    assert "Broken here" not in draw.diagram(check())
    assert "Broken here" in draw.diagram(lab.check_with_broken_zone("x.vn", "vn", fake_exchange))


def test_picture_includes_the_web_server(monkeypatch):
    """DNS tốt mà chứng chỉ hết hạn: hình phải chỉ vào web server, không được để mọi thứ trông như ổn."""
    monkeypatch.setattr("checkup.visit", lambda name, ips: "expired" if ips else "closed")
    picture = draw.diagram(check(compare=True))
    assert "web server" in picture and "certificate expired" in picture and "Broken here" in picture
    assert "web server" not in draw.diagram(check())


def test_answer_is_not_shown_while_the_question_is_flying():
    done, lit = check(), f'r="9" fill="{draw.GREEN}"'
    legend = 1  # chấm mẫu trong phần chú thích
    assert draw.diagram(done, 1, asking=True).count(lit) == legend
    assert draw.diagram(done, 1).count(lit) == legend + 1


# ---------------------------------------------------------------- app.py


@pytest.fixture
def app(monkeypatch):
    testing = pytest.importorskip("streamlit.testing.v1")
    real = lab.check
    monkeypatch.setattr(lab, "check", lambda text, qtype="A", **options: real(text, qtype, **{**options, "exchange": fake_exchange}))
    monkeypatch.setattr(lab, "dig", lambda name, qtype: ("NOERROR", ["1.2.3.4"]))
    monkeypatch.setattr(lab, "pause", lambda seconds: None)
    return testing.AppTest.from_file(str(draw.__file__).replace("draw.py", "app.py"), default_timeout=20)


def press(app, label):
    next(button for button in app.button if button.label == label).click()
    app.run()
    assert not app.exception
    return app


def words(app):
    return " ".join(str(item.proto) for item in app.get("html")) + " ".join(item.value for item in [*app.markdown, *app.header, *app.error])


def test_walk_page(app):
    press(app.run(), "Ask from root")
    assert [box.value for box in app.code] == ["1.2.3.4", "1.2.3.4"]
    press(app, "Play the steps")
    assert not app.warning
    press(app, "Ask again, with cache")
    assert "Second time: **0 queries" in words(app)
    app.select_slider[0].set_value(1).run()
    assert not app.exception and "Go and ask vn" in words(app)


@pytest.mark.parametrize("label", ["Normal", "CNAME alias", "Missing glue", "Truncated UDP", "Name not found"])
def test_examples(app, label):
    press(app.run(), label)
    assert len(app.code) == 2


def test_blame_page(app):
    press(app.run(), "Who broke it?")
    assert "Who is at fault?" in words(app)
    for label in ("Find the fault", "Next site", "Next site", "Back to the three sites"):
        press(app, label)
    assert "three different causes" in words(app)


def test_moving_on_during_the_animation_still_counts(app):
    """Người nói bấm "Next site" khi hình còn đang chạy thì cuối cùng vẫn phải có màn tổng kết."""
    app.run()
    press(app, "Who broke it?")
    app.session_state["open"] = 2
    app.session_state["solved"] = {0, 1}
    app.run()
    app.session_state["solved"] = {0, 1}  # như thể hình của trang cuối chưa chạy xong
    press(app, "Back to the three sites")
    assert "three different causes" in words(app)


def test_capital_letters_do_not_make_an_answer_different(app, monkeypatch):
    monkeypatch.setattr(lab, "dig", lambda name, qtype: ("NOERROR", ["MAIL.X.VN."]))
    monkeypatch.setattr("resolver.__main__.rdata_text", lambda rr: "mail.x.vn.")
    press(app.run(), "Ask from root")
    assert "Same answer." in [item.value for item in app.caption]


def test_signature_errors_are_explained(app, monkeypatch):
    monkeypatch.setattr(lab, "dig", lambda name, qtype: ("SERVFAIL", []))
    press(app.run(), "Ask from root")
    assert "DNSSEC signatures are not checked" in words(app)
    assert any("1.1.1.1 also checks DNSSEC" in item.value for item in app.caption)


def test_turning_servers_on_and_off(app):
    """Bật lại một trong bốn server là trang mở được, tắt đi thì lại hỏng."""
    press(press(app.run(), "Who broke it?"), "Find the fault")
    app.get("button_group")[0].set_value(["2.facebook.com"]).run()
    assert not app.exception and "gave no usable answer" in words(app)
    app.get("button_group")[0].set_value([]).run()
    assert not app.exception and "Broken at facebook.com" in words(app)


def test_real_failure_is_not_presented_as_a_simulation(app, monkeypatch):
    def silent(*args, **options):
        raise QueryTimeout("im lặng")
    works = lab.check
    monkeypatch.setattr(lab, "check", lambda text, **options: works(text, **{**options, "cache": None}) if online else blocked(text))
    blocked, online = lambda text: lab_check(text, exchange=silent), False
    press(app.run(), "Who broke it?")
    assert "Not simulated" in words(app) and "Facebook" not in words(app)
    online = True
    press(app, "Try again")
    assert "Who is at fault?" in words(app)


def test_form_still_matches_the_result_after_changing_page(app):
    press(app.run(), "Name not found")
    press(press(app, "Measurements"), "Walk from root")
    assert app.text_input[0].value == "khong-ton-tai-xyz123.com"
    assert "khong-ton-tai-xyz123.com: 2 queries" in words(app)


def test_simulation_is_always_labelled(app):
    press(press(app.run(), "Who broke it?"), "Find the fault")
    app.select_slider[0].set_value(2).run()
    assert "Simulated. Step 2" in words(app)
    press(app, "Back to the three sites")
    assert [item.value for item in app.caption].count("Simulated") == 2


def test_empty_name(app):
    app.run().text_input[0].set_value(" ")
    press(app, "Ask from root")
    assert "type a domain name" in words(app)


def test_checkup_page(app):
    press(app.run(), "Check a website")
    app.text_input[0].set_value("https://x.vn/abc")
    press(app, "Find out why")
    assert "your computer can reach the website" in words(app)
    app.text_input[0].set_value("facebook")
    press(app, "Find out why")
    assert "has no ending" in words(app)


def test_numbers_page(app):
    press(app.run(), "Measurements")
    assert [metric.value for metric in app.metric] == ["10/10", "258/258", "125/172", "40/41"]


def test_launcher_does_not_open_another_program(monkeypatch, capsys):
    with socket.create_server(("127.0.0.1", 0)) as other:
        monkeypatch.setattr("sys.argv", ["demo", "--port", str(other.getsockname()[1])])
        monkeypatch.setattr("webbrowser.open", lambda url: pytest.fail("đã mở trang của chương trình khác"))
        assert main() == 1
    assert "Another program is using" in capsys.readouterr().out
