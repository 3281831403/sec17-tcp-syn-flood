"""Public smoke tests for the SYN cookie guard."""

from __future__ import annotations

import pytest

from syncookie import (
    MODES,
    STAGES,
    backlog_after,
    is_exempt,
    mint_cookie,
    parse_stack,
    profile,
    read_segment,
    run_segment,
)

SECRET = "c00k13s3cret"
CLIENT = "198.51.100.7"
SERVER = "203.0.113.10"


def doc(secret=SECRET, cap=4, ttl=8, mode="cookie", floor=536, ceiling=1460, budget=2,
        exempt=None):
    return {
        "stack": {"secret": secret, "max_half_open": cap, "cookie_ttl": ttl},
        "policy": {
            "mode": mode,
            "mss_floor": floor,
            "mss_ceiling": ceiling,
            "retransmit_budget": budget,
        },
        "exempt": list([] if exempt is None else exempt),
    }


def segment(kind="syn", src=CLIENT, dst=SERVER, sport=40000, dport=443, seq=1000,
            mss=1460, window=65535, cookie="", timestamp=1000, retransmits=0,
            half_open=0):
    return {
        "kind": kind,
        "src": src,
        "dst": dst,
        "sport": sport,
        "dport": dport,
        "seq": seq,
        "mss": mss,
        "window": window,
        "cookie": cookie,
        "timestamp": timestamp,
        "retransmits": retransmits,
        "half_open": half_open,
    }


def test_stack_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["modes"] == list(MODES)
    assert prof["min_mss"] == 536 and prof["max_mss"] == 1460
    state = parse_stack(doc())
    assert state["secret"] == SECRET and state["max_half_open"] == 4
    assert state["ttl"] == 8 and state["mode"] == "cookie"
    assert state["floor"] == 536 and state["ceiling"] == 1460
    assert state["budget"] == 2 and state["exempt"] == []
    for broken in (
        doc(secret="short"),
        doc(secret="C00K13S3CRET"),
        doc(cap=0),
        doc(cap=9),
        doc(ttl=0),
        doc(ttl=61),
        doc(mode="reset"),
        doc(floor=1460, ceiling=1460),
        doc(ceiling=1461),
        doc(budget=9),
        doc(exempt=[{"src": CLIENT, "port": 40000}, {"src": CLIENT, "port": 40000}]),
        doc(exempt=[{"src": "198.51.100", "port": 40000}]),
        dict(doc(), spare=1),
    ):
        with pytest.raises(ValueError):
            parse_stack(broken)


def test_segment_shape_and_mss():
    fields = read_segment(segment())
    assert fields["kind"] == "syn" and fields["mss"] == 1460
    assert fields["seq"] == 1000 and fields["half_open"] == 0
    for broken in (
        segment(kind="fin"),
        segment(seq=-1),
        segment(mss=9001),
        segment(window=65536),
        segment(sport=0),
        segment(timestamp=1000001),
        segment(retransmits=9),
        segment(half_open=9),
        segment(cookie="1.1000.aabbccdd.ff"),
        segment(cookie="x.1000.aabbccdd"),
        dict(segment(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_segment(broken)
    assert run_segment(doc(), segment(mss=1460))["state"] == "accepted"
    assert run_segment(doc(), segment(mss=536))["state"] == "accepted"
    low = run_segment(doc(), segment(mss=535))
    assert low["state"] == "dropped" and low["stage"] == "segment"
    assert low["reason"] == "bad_mss"
    assert run_segment(doc(), segment(cookie="1.1000.aabbccdd"))["reason"] == "bad_cookie"
    assert run_segment(doc(), segment(kind="ack"))["reason"] == "bad_cookie"


def test_backlog_and_retransmit_decisions():
    state = parse_stack(doc(cap=4))
    assert backlog_after(state, segment(half_open=0)) == 1
    assert backlog_after(state, segment(half_open=3)) == 4
    assert backlog_after(state, segment(half_open=4)) == 4
    assert backlog_after(state, segment(kind="ack", half_open=3,
                                       cookie="1.1000.aabbccdd")) == 3
    room = run_segment(doc(cap=4), segment(half_open=3))
    assert room["state"] == "accepted" and room["action"] == "half_open"
    assert room["backlog"] == 4 and room["stages"] == list(STAGES)
    full = run_segment(doc(cap=4), segment(half_open=4))
    assert full["state"] == "challenged" and full["stage"] == "backlog"
    assert full["reason"] == "backlog_full" and full["action"] == "cookie"
    assert full["stages"] == list(STAGES[:4])
    assert full["cookie"].startswith("1.1000.")
    assert run_segment(doc(mode="drop", cap=4), segment(half_open=4))["state"] == "dropped"
    flood = run_segment(doc(budget=2), segment(retransmits=3))
    assert flood["state"] == "dropped" and flood["reason"] == "syn_flood"
    assert run_segment(doc(budget=2), segment(retransmits=2))["state"] == "accepted"


def test_cookie_mint_and_verify():
    document = doc()
    cookie = mint_cookie(document, CLIENT, 40000, SERVER, 443, 1000)
    assert cookie.startswith("1.1000.") and len(cookie.split(".")[2]) == 8
    good = run_segment(document, segment(kind="ack", cookie=cookie, half_open=1))
    assert good["state"] == "accepted" and good["action"] == "established"
    assert good["backlog"] == 1 and good["cookie"] == cookie
    assert good["stages"] == list(STAGES) and good["mss"] == 1460
    expired = run_segment(document, segment(kind="ack", cookie=cookie, timestamp=1009,
                                            half_open=1))
    assert expired["state"] == "dropped" and expired["stage"] == "cookie"
    assert expired["reason"] == "cookie_expired"
    other_port = run_segment(document, segment(kind="ack", cookie=cookie, sport=40001,
                                               half_open=1))
    assert other_port["reason"] == "cookie_mismatch"
    other_host = run_segment(document, segment(kind="ack", cookie=cookie, dst="203.0.113.11",
                                               half_open=1))
    assert other_host["reason"] == "cookie_mismatch"
    stale = run_segment(document, segment(kind="ack", cookie="2.1000.aabbccdd", half_open=1))
    assert stale["reason"] == "cookie_version"


def test_exempt_emit_and_rollback():
    state = parse_stack(doc(exempt=[{"src": CLIENT, "port": 40000}]))
    assert is_exempt(state, CLIENT, 40000) is True
    assert is_exempt(state, CLIENT, 40001) is False
    trusted = run_segment(doc(exempt=[{"src": CLIENT, "port": 40000}]),
                          segment(half_open=4, retransmits=8))
    assert trusted["state"] == "accepted" and trusted["backlog"] == 4
    out = run_segment(doc(), segment(half_open=1))
    assert out["state"] == "accepted" and out["action"] == "half_open"
    assert out["src"] == CLIENT and out["sport"] == 40000 and out["mss"] == 1460
    assert out["mode"] == "cookie" and out["backlog"] == 2 and out["cookie"] == ""
    for broken, stage in (
        (dict(doc(), stack=None), "document"),
        (segment(mss=100), "segment"),
        (segment(kind="ack", cookie="1.1000.aabbccdd"), "cookie"),
        (segment(retransmits=3), "backlog"),
    ):
        bad = run_segment(broken, segment()) if stage == "document" else run_segment(doc(), broken)
        assert bad["state"] == "dropped" and bad["stage"] == stage
        assert bad["stages"] == list(STAGES[: STAGES.index(stage) + 1])
        assert bad["src"] == "" and bad["cookie"] == "" and bad["mode"] == ""
        assert bad["sport"] == 0 and bad["backlog"] == 0 and bad["mss"] == 0
