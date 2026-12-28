"""Test dòng lệnh với kết quả dựng sẵn, không cần mạng."""

import json
import socket

import pytest

from resolver import __main__ as cli
from resolver.iterative import Result, Step
from resolver.message import A, CNAME, IN, MX, SOA, Message, MXData, RR, SOAData
from resolver.transport import Reply

REPLY = Reply(Message(1, 0x8400), "10.0.0.1", "tcp", 521, 9.0,
              earlier=[Reply(Message(1, 0x8200), "10.0.0.1", "udp", 493, 8.0)])
STEPS = [
    Step(0, "", "root", "10.0.0.1", "x.vn", A, "ANSWER", [*REPLY.earlier, REPLY], "1 bản ghi"),
    Step(1, "vn", "ns.vn", "10.0.0.2", "ns.y", A, "TIMEOUT", [], "không trả lời"),
]


@pytest.fixture
def run(monkeypatch, capsys):
    def run(status, *args, answers=(), chain=(), error=""):
        result = Result(status, list(answers), list(chain), STEPS, 3, error)
        monkeypatch.setattr(cli.Resolver, "resolve", lambda self, name, qtype: result)
        code = cli.main(["x.vn", *args])
        return code, capsys.readouterr().out
    return run


@pytest.mark.parametrize("status, code", [("NOERROR", 0), ("NXDOMAIN", 1), ("NODATA", 1), ("SERVFAIL", 2)])
def test_exit_codes(run, status, code):
    assert run(status)[0] == code


def test_plain_output(run):
    _, out = run("NOERROR", chain=[RR("x.vn", CNAME, IN, 5, "y.vn")], answers=[
        RR("y.vn", A, IN, 6, "1.2.3.4"),
        RR("y.vn", MX, IN, 7, MXData(10, "mail.vn")),
        RR("y.vn", SOA, IN, 8, SOAData("m", "r", 1, 2, 3, 4, 5)),
    ])
    assert out.splitlines()[:4] == [
        "x.vn.\t5\tIN\tCNAME\ty.vn.",
        "y.vn.\t6\tIN\tA\t1.2.3.4",
        "y.vn.\t7\tIN\tMX\t10 mail.vn.",
        "y.vn.\t8\tIN\tSOA\tm. r. 1 2 3 4 5",
    ]


def test_trace_shows_dropped_packets_and_failures(run):
    _, out = run("NOERROR", "--trace")
    assert "UDP 493 byte" in out and "TCP 521 byte" in out
    assert "TIMEOUT: không trả lời" in out


def test_json_output(run):
    _, out = run("SERVFAIL", "--json", error="some reason")
    data = json.loads(out)
    assert (data["status"], data["error"], data["queries"]) == ("SERVFAIL", "some reason", 3)
    assert [p["proto"] for p in data["steps"][0]["packets"]] == ["udp", "tcp"]
    assert data["steps"][1]["packets"] == []


@pytest.mark.parametrize("args", [
    ["a..b"], ["x.vn", "--repeat", "0"], ["x.vn", "--timeout", "0"], ["x.vn", "--timeout", "nan"],
    ["x.vn", "--timeout", "inf"], ["--serve", "0"], ["--serve", "99999"], [], ["x.vn", "--serve", "5300"],
])
def test_bad_arguments_exit_with_2(args):
    with pytest.raises(SystemExit) as info:
        cli.main(args)
    assert info.value.code == 2


def test_port_in_use(capsys):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as busy:
        busy.bind(("127.0.0.1", 0))
        with pytest.raises(SystemExit) as info:
            cli.main(["--serve", str(busy.getsockname()[1])])
    assert info.value.code == 2
    assert "cannot open port" in capsys.readouterr().err
