"""Test phần chẩn đoán trên các bước dựng sẵn, không cần mạng."""

import pytest

from resolver.diagnose import culprit, diagnose, levels
from resolver.iterative import Result, Step
from resolver.message import A, CNAME, IN, RR


def result(status, *steps, chain=(), error="some reason", failed_zone=None):
    """Mỗi step là (zone, IP, kind[, depth]). IP rỗng nghĩa là đọc cache."""
    if status == "SERVFAIL" and failed_zone is None and steps[-1][2] in ("TIMEOUT", "LAME"):
        failed_zone = steps[-1][0]
    made = [Step(*(depth or [0]), zone, "ns", ip, "www.x.com", A, kind) for zone, ip, kind, *depth in steps]
    return Result(status, [], list(chain), made, len(made), error, failed_zone)


ROOT, COM = ("", "1.1.1.1", "REFERRAL"), ("com", "2.2.2.2", "REFERRAL")


def test_silent_zone_is_named_and_upper_levels_are_cleared():
    what, why = diagnose(result("SERVFAIL", ROOT, COM, ("x.com", "3.3.3.1", "TIMEOUT"), ("x.com", "3.3.3.2", "TIMEOUT"),
                                ("x.com", "3.3.3.1", "TIMEOUT")))
    assert what == "Broken at x.com: all 2 servers asked are silent."  # hỏi lại cùng server thì không đếm hai lần
    assert why.startswith("The servers of root and com still answer, so your network is not the problem.") and "down" in why


def test_refusing_zone_is_a_configuration_problem():
    what, why = diagnose(result("SERVFAIL", ROOT, COM, ("x.com", "3.3.3.1", "LAME")))
    assert what == "Broken at x.com: its server refuses or reports an error."
    assert "misconfigured" in why


def test_silent_root_points_at_the_local_network():
    what, why = diagnose(result("SERVFAIL", ("", "1.1.1.1", "TIMEOUT"), ("", "1.1.1.2", "TIMEOUT")))
    assert what.startswith("Broken at the first step") and "port 53" in why


def test_mixed_failures_are_counted_separately():
    what, why = diagnose(result("SERVFAIL", ROOT, ("x.com", "3.3.3.1", "LAME"), ("x.com", "3.3.3.2", "TIMEOUT")))
    assert "1 silent, 1 refusing" in what and "misconfigured" in why and "down" not in why


def test_a_lost_packet_does_not_hide_a_refusal():
    """Server mất một gói rồi từ chối ở lần hỏi lại: nó vẫn sống, nên không được nói là đã sập."""
    found = result("SERVFAIL", ROOT, ("x.com", "3.3.3.1", "TIMEOUT"), ("x.com", "3.3.3.1", "LAME"))
    assert culprit(found) == ("refused", "x.com") and "its server refuses" in diagnose(found)[0]


def test_failure_in_another_domain_says_why_it_matters():
    """www.x.com cần name server đặt trong y.net, mà y.net hỏng."""
    what, _ = diagnose(result("SERVFAIL", ROOT, COM, ("y.net", "4.4.4.4", "TIMEOUT")))
    assert what.startswith("Broken at y.net, which www.x.com depends on")


def test_the_last_zone_asked_is_the_culprit():
    """x.com được hỏi trước, y.net hỏi sau (và chạy tốt), rồi quay lại x.com thì hỏng."""
    what, why = diagnose(result("SERVFAIL", ROOT, ("x.com", "3.3.3.1", "TIMEOUT"), ("y.net", "4.4.4.4", "ANSWER"),
                                ("x.com", "3.3.3.2", "TIMEOUT")))
    assert what.startswith("Broken at x.com: all 2 servers") and "y.net still answer" in why


def test_missing_cname_target_is_reported_by_its_own_zone():
    """www.x.com là CNAME của gone.com: chính .com nói gone.com không có, không phải x.com."""
    steps = [ROOT, COM, ("x.com", "3.3.3.1", "CNAME"), ("com", "2.2.2.2", "NXDOMAIN")]
    found = result("NXDOMAIN", *steps, chain=[RR("www.x.com", CNAME, IN, 60, "gone.com")])
    assert culprit(found) == ("missing", "com")
    assert diagnose(found)[1].startswith("The com server confirms")


def test_server_that_answers_udp_but_not_tcp_is_not_called_dead():
    found = result("SERVFAIL", ROOT, ("x.com", "3.3.3.1", "TIMEOUT"))
    found.steps[-1].replies = ["gói UDP có TC=1"]
    assert culprit(found) == ("refused", "x.com") and "down" not in diagnose(found)[1]


def test_error_that_is_not_a_dead_server():
    assert diagnose(result("SERVFAIL", ROOT, COM, error="CNAME loop at y")) == (
        "Could not resolve the name.", "CNAME loop at y.")
    assert diagnose(result("SERVFAIL", ("", "", "SERVFAIL")))[1] == "Some reason."  # lỗi còn trong cache


def test_missing_name_is_not_a_failure():
    what, why = diagnose(result("NXDOMAIN", ROOT, ("com", "2.2.2.2", "NXDOMAIN")))
    assert what == "DNS is fine. The name www.x.com does not exist." and why.startswith("The com server")
    assert "not registered" in why  # .com nói không có thì có thể chưa ai đăng ký
    assert "not registered" not in diagnose(result("NXDOMAIN", ROOT, COM, ("x.com", "3.3.3.1", "NXDOMAIN")))[1]
    alias = RR("www.x.com", CNAME, IN, 1, "y.net")  # tên không tồn tại là đích của CNAME
    what, why = diagnose(result("NXDOMAIN", ROOT, chain=[alias]))
    assert what == "DNS is fine, but www.x.com points to y.net, which does not exist." and "spelling" not in why
    assert "not registered" not in diagnose(result("NXDOMAIN", ("", "", "NXDOMAIN")))[1]  # đọc cache thì không biết zone nào nói
    assert "has no record of this type" in diagnose(result("NODATA", ROOT))[0]


@pytest.mark.parametrize("steps, expected", [
    ([ROOT, COM], "DNS works."),
    ([ROOT, ("com", "2.2.2.1", "TIMEOUT"), COM], "Found, although 1 server gave no usable answer."),
    ([("", "", "ANSWER")], "Already in the cache."),
])
def test_success(steps, expected):
    assert diagnose(result("NOERROR", *steps))[0] == expected


def test_a_server_shared_by_two_zones_is_counted_once():
    """.com và .net dùng chung 13 server."""
    what, _ = diagnose(result("NOERROR", ("com", "2.2.2.1", "TIMEOUT"), COM, ("net", "2.2.2.1", "TIMEOUT"), ("net", "2.2.2.2", "ANSWER")))
    assert "although 1 server gave" in what


def test_one_lost_packet_does_not_mark_a_server_as_broken():
    level, = levels(result("NOERROR", ("com", "2.2.2.2", "TIMEOUT"), COM).steps)
    assert (level.good, level.silent) == ({"2.2.2.2"}, set())


@pytest.mark.parametrize("status, steps, expected", [
    ("SERVFAIL", [("", "1.1.1.1", "TIMEOUT")], ("network", "")),
    ("SERVFAIL", [ROOT, COM, ("x.com", "3.3.3.1", "TIMEOUT")], ("silent", "x.com")),
    ("SERVFAIL", [ROOT, COM, ("x.com", "3.3.3.1", "LAME")], ("refused", "x.com")),
    ("SERVFAIL", [ROOT, ("x.com", "3.3.3.1", "TIMEOUT"), ("x.com", "3.3.3.2", "LAME")], ("refused", "x.com")),
    ("SERVFAIL", [ROOT, COM], None),  # server vẫn trả lời, lỗi nằm ở dữ liệu
    ("SERVFAIL", [("", "", "SERVFAIL")], None),
    ("NXDOMAIN", [ROOT, ("com", "2.2.2.2", "NXDOMAIN")], ("missing", "com")),
    ("NOERROR", [ROOT, COM], None),
])
def test_culprit(status, steps, expected):
    assert culprit(result(status, *steps)) == expected


@pytest.mark.parametrize("steps, failed_zone, expected", [
    # Hai NS đặt ở hai nơi: một server im lặng, tên của NS kia không tồn tại. Bước cuối là z.org, nhưng z.org không hỏng.
    ([ROOT, ("x.com", "3.3.3.1", "TIMEOUT"), ("z.org", "5.5.5.5", "NXDOMAIN")], "x.com", ("silent", "x.com")),
    # x.com chưa được hỏi vì IP của NS nằm ở y.net, mà y.net hỏng.
    ([ROOT, COM, ("y.net", "4.4.4.4", "LAME", 1)], "x.com", ("refused", "y.net")),
    # y.net hỏng nhưng đã vượt qua được từ trước, x.com kẹt vì lý do khác.
    ([ROOT, COM, ("y.net", "4.4.4.4", "LAME", 1), ("z.com", "5.5.5.5", "CNAME"), COM], "x.com", ("noaddress", "x.com")),
    # Hai zone dùng chung server và trỏ chéo nhau, hết lượt hỏi khi đang ở zone kia.
    ([ROOT, COM, ("x.com", "3.3.3.1", "TIMEOUT"), ("x.net", "3.3.3.1", "TIMEOUT")], "x.com", ("silent", "x.com")),
    # x.com chưa được hỏi dù mọi zone khác đều chạy: khai báo NS không cho biết IPv4.
    ([ROOT, COM], "x.com", ("noaddress", "x.com")),
])
def test_culprit_is_where_the_lookup_got_stuck(steps, failed_zone, expected):
    broken = result("SERVFAIL", *steps, failed_zone=failed_zone)
    assert culprit(broken) == expected
    assert diagnose(broken)[0].startswith(f"Broken at {expected[1]}")


def test_server_that_answered_other_questions_is_not_blamed():
    broken = result("SERVFAIL", ROOT, COM, ("x.com", "3.3.3.1", "CNAME"), ("x.com", "3.3.3.1", "LAME"))
    assert culprit(broken) is None
    assert diagnose(broken) == ("Could not resolve the name.", "Some reason.")
