"""SYN cookie and half-open backlog guard for one listener."""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid syn guard request"
STAGES = ("document", "segment", "cookie", "backlog", "emit")
MODES = ("cookie", "drop")
MAX_SEQ = 4294967295
MIN_MSS = 536
MAX_MSS = 1460
HEX = frozenset("0123456789abcdef")
SECRET_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _hex8(value):
    text = _text(value, 8, 8)
    if any(char not in HEX for char in text):
        _fail()
    return text


def _ipv4(value):
    text = _text(value, 7, 15)
    parts = text.split(".")
    if len(parts) != 4:
        _fail()
    numbers = []
    for part in parts:
        if not 1 <= len(part) <= 3 or not part.isdigit():
            _fail()
        if len(part) > 1 and part[0] == "0":
            _fail()
        number = int(part)
        if number > 255:
            _fail()
        numbers.append(number)
    if not 1 <= numbers[0] <= 223:
        _fail()
    return text


def _secret(value):
    text = _text(value, 8, 32)
    if any(char not in SECRET_CHARS for char in text):
        _fail()
    return text


def profile():
    """Report the stage order, the modes and the segment bounds."""
    return {
        "stages": list(STAGES),
        "modes": list(MODES),
        "min_mss": MIN_MSS,
        "max_mss": MAX_MSS,
        "max_seq": MAX_SEQ,
    }


def parse_stack(document):
    """Validate one listener document and freeze its backlog policy."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"stack", "policy", "exempt"}:
        _fail()
    stack = document["stack"]
    if not isinstance(stack, dict) or set(stack) != {"secret", "max_half_open", "cookie_ttl"}:
        _fail()
    secret = _secret(stack["secret"])
    half_open = _count(stack["max_half_open"], 1, 8)
    ttl = _count(stack["cookie_ttl"], 1, 60)
    policy = document["policy"]
    if not isinstance(policy, dict) or set(policy) != {
        "mode",
        "mss_floor",
        "mss_ceiling",
        "retransmit_budget",
    }:
        _fail()
    mode = policy["mode"]
    if mode not in MODES:
        _fail()
    floor = _count(policy["mss_floor"], MIN_MSS, MAX_MSS)
    ceiling = _count(policy["mss_ceiling"], MIN_MSS, MAX_MSS)
    if floor >= ceiling:
        _fail()
    budget = _count(policy["retransmit_budget"], 0, 8)
    exempt = document["exempt"]
    if not isinstance(exempt, list) or len(exempt) > 4:
        _fail()
    frozen_exempt = []
    seen = set()
    for entry in exempt:
        if not isinstance(entry, dict) or set(entry) != {"src", "port"}:
            _fail()
        src = _ipv4(entry["src"])
        port = _count(entry["port"], 1, 65535)
        if (src, port) in seen:
            _fail()
        seen.add((src, port))
        frozen_exempt.append({"src": src, "port": port})
    return {
        "secret": secret,
        "max_half_open": half_open,
        "ttl": ttl,
        "mode": mode,
        "floor": floor,
        "ceiling": ceiling,
        "budget": budget,
        "exempt": frozen_exempt,
    }


def read_segment(segment):
    """Validate one TCP segment descriptor and freeze its fields."""
    if not isinstance(segment, dict):
        _fail()
    keys = {
        "kind",
        "src",
        "dst",
        "sport",
        "dport",
        "seq",
        "mss",
        "window",
        "cookie",
        "timestamp",
        "retransmits",
        "half_open",
    }
    if set(segment) != keys:
        _fail()
    kind = segment["kind"]
    if kind not in ("syn", "ack"):
        _fail()
    src = _ipv4(segment["src"])
    dst = _ipv4(segment["dst"])
    sport = _count(segment["sport"], 1, 65535)
    dport = _count(segment["dport"], 1, 65535)
    seq = _count(segment["seq"], 0, MAX_SEQ)
    mss = _count(segment["mss"], 0, 9000)
    window = _count(segment["window"], 0, 65535)
    stamp = _count(segment["timestamp"], 0, 1000000)
    retransmits = _count(segment["retransmits"], 0, 8)
    half_open = _count(segment["half_open"], 0, 8)
    cookie = segment["cookie"]
    if not isinstance(cookie, str):
        _fail()
    if cookie:
        _cookie_parts(cookie)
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
        "timestamp": stamp,
        "retransmits": retransmits,
        "half_open": half_open,
    }


def _cookie_parts(cookie):
    parts = _text(cookie, 12, 24).split(".")
    if len(parts) != 3:
        _fail()
    version = parts[0]
    if not version.isdigit() or len(version) > 2:
        _fail()
    stamp = parts[1]
    if not stamp.isdigit() or len(stamp) > 7:
        _fail()
    tag = parts[2]
    if len(tag) != 8:
        _fail()
    if any(char not in HEX for char in tag):
        _fail()
    return int(version), int(stamp), tag


def _tag(state, fields, stamp):
    # Binding material follows the contract order exactly:
    # key, issue time, source address, source port, destination address,
    # destination port -- the full four-tuple plus the cookie issuance time.
    material = ":".join(
        [
            state["secret"],
            str(stamp),
            fields["src"],
            str(fields["sport"]),
            fields["dst"],
            str(fields["dport"]),
        ]
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()[:8]


def mint_cookie(document, src, sport, dst, dport, timestamp):
    """Mint the SYN cookie this listener returns for one half-open attempt."""
    state = parse_stack(document)
    fields = {
        "src": _ipv4(src),
        "sport": _count(sport, 1, 65535),
        "dst": _ipv4(dst),
        "dport": _count(dport, 1, 65535),
    }
    stamp = _count(timestamp, 0, 1000000)
    return "1.{0}.{1}".format(stamp, _tag(state, fields, stamp))


def is_exempt(state, src, sport):
    """Report whether one peer is on the trusted list of the listener."""
    client = _ipv4(src)
    port = _count(sport, 1, 65535)
    for entry in state["exempt"]:
        if entry["src"] == client and entry["port"] == port:
            return True
    return False


def backlog_after(state, segment):
    """Report the half-open backlog after this segment has been handled."""
    fields = read_segment(segment)
    if fields["kind"] != "syn":
        return fields["half_open"]
    if is_exempt(state, fields["src"], fields["sport"]):
        return fields["half_open"]
    if fields["retransmits"] > state["budget"]:
        return fields["half_open"]
    if fields["half_open"] >= state["max_half_open"]:
        return fields["half_open"]
    return fields["half_open"] + 1


def _segment_reason(state, fields):
    # The allowed segment length is the closed interval [floor, ceiling].
    if fields["mss"] < state["floor"] or fields["mss"] > state["ceiling"]:
        return "bad_mss"
    if fields["kind"] == "syn" and fields["cookie"]:
        return "bad_cookie"
    if fields["kind"] == "ack" and not fields["cookie"]:
        return "bad_cookie"
    return ""


def _cookie_reason(state, fields):
    # Checks run in the contract order: version, freshness (issue time not in
    # the future), lifetime (age strictly greater than ttl is expired), and
    # finally the exact eight-character four-tuple-bound tag.
    version, stamp, tag = _cookie_parts(fields["cookie"])
    if version != 1:
        return "cookie_version"
    age = fields["timestamp"] - stamp
    if age < 0:
        return "cookie_future"
    if age > state["ttl"]:
        return "cookie_expired"
    expected = _tag(state, fields, stamp)
    if not hmac.compare_digest(tag, expected):
        return "cookie_mismatch"
    return ""


def _syn_decision(state, fields):
    """Decide one validated SYN in the contract's fixed order.

    Returns ``(outcome, reason)`` where outcome is one of:
    ``"exempt"`` (trusted ``(src, sport)``: not counted, no budget check),
    ``"flood"`` (retransmits strictly over the budget),
    ``"full"`` (current half-open count has reached the cap; the caller
    applies the configured mode), or ``"admit"`` (room in the queue).
    """
    if is_exempt(state, fields["src"], fields["sport"]):
        return "exempt", ""
    if fields["retransmits"] > state["budget"]:
        return "flood", "syn_flood"
    if fields["half_open"] >= state["max_half_open"]:
        return "full", "backlog_full"
    return "admit", ""


def _dropped(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "action": "",
        "src": "",
        "sport": 0,
        "cookie": "",
        "backlog": 0,
        "mode": "",
        "mss": 0,
    }


def run_segment(document, segment):
    """Walk document, segment, cookie, backlog and emit for one segment."""
    try:
        state = parse_stack(document)
    except (ValueError, TypeError):
        return _dropped("document", "bad_document")
    try:
        fields = read_segment(segment)
    except (ValueError, TypeError):
        return _dropped("segment", "bad_packet")
    reason = _segment_reason(state, fields)
    if reason:
        return _dropped("segment", reason)
    if fields["kind"] == "ack":
        reason = _cookie_reason(state, fields)
        if reason:
            return _dropped("cookie", reason)
        return {
            "state": "accepted",
            "stage": "emit",
            "reason": "",
            "stages": list(STAGES),
            "action": "established",
            "src": fields["src"],
            "sport": fields["sport"],
            "cookie": fields["cookie"],
            "backlog": fields["half_open"],
            "mode": state["mode"],
            "mss": fields["mss"],
        }
    decision, reason = _syn_decision(state, fields)
    if decision == "flood":
        return _dropped("backlog", reason)
    if decision == "full":
        # The queue is at its cap: the configured mode decides.  In drop mode
        # the segment is rejected and the rollback report clears every output
        # field; in cookie mode the listener answers a stateless challenge and
        # mints a fresh four-tuple-bound cookie, reporting only up to the
        # queue stage (the challenge does not occupy a half-open slot).
        if state["mode"] == "drop":
            return _dropped("backlog", "backlog_full")
        cookie = mint_cookie(document, fields["src"], fields["sport"], fields["dst"],
                             fields["dport"], fields["timestamp"])
        return {
            "state": "challenged",
            "stage": "backlog",
            "reason": "backlog_full",
            "stages": list(STAGES[:4]),
            "action": "cookie",
            "src": fields["src"],
            "sport": fields["sport"],
            "cookie": cookie,
            "backlog": fields["half_open"],
            "mode": state["mode"],
            "mss": fields["mss"],
        }
    # Room in the queue, or an exempt peer whose attempts are neither counted
    # nor budget-limited.  Accept and record the half-open transition; the
    # reported backlog comes from the same counting rule as backlog_after.
    return {
        "state": "accepted",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "action": "half_open",
        "src": fields["src"],
        "sport": fields["sport"],
        "cookie": "",
        "backlog": backlog_after(state, segment),
        "mode": state["mode"],
        "mss": fields["mss"],
    }
