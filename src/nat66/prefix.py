"""NAT66 prefix translation: prefix pairs, address and port mapping, MAC.

A rule is a semicolon separated key value string carrying ``inside``,
``outside``, ``proto``, ``portbase``, ``span`` and ``auth``.  Addresses are
mapped by replacing the inside prefix with the outside prefix while keeping
the host bits; ports are folded into the outside range.  The auth value is
HMAC-SHA256 over ``inside|outside|proto|portbase|span``.

``evaluate`` walks parse, proto, auth, state and settle.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress

VERSION = "1"
MAX_FIELDS = 6
MIN_PREFIX = 32
MAX_PREFIX = 64
MIN_PORT = 1024
MAX_PORT = 65535
MAX_SPAN = 1024
MIN_SPAN = 1
MIN_SECRET = 16
MAX_SECRET = 64
PROTOS = ("icmp", "tcp", "udp")
STATES = ("idle", "translated", "expired", "rejected")
EVENTS = ("translate", "expire", "reject")
TERMINAL = ("expired", "rejected")
_FIELDS = ("inside", "outside", "proto", "portbase", "span", "auth")
_HEX = set("0123456789abcdef")
_TRANSITIONS = {
    ("idle", "translate"): "translated",
    ("translated", "expire"): "expired",
    ("idle", "reject"): "rejected",
    ("translated", "reject"): "rejected",
}
_NEED_STATE = {
    "translate": ("idle",),
    "expire": ("translated",),
    "reject": ("idle", "translated"),
}
_ERROR = "invalid nat66 rule"
_EMPTY = {
    "verdict": "none",
    "stage": "parse",
    "reason": "malformed",
    "inside": None,
    "outside": None,
    "proto": None,
    "auth_ok": False,
    "state": None,
}


def _fields(text):
    if not isinstance(text, str):
        raise ValueError(_ERROR)
    fields = {}
    seen = []
    for part in (item.strip() for item in text.split(";")):
        if not part:
            continue
        key, separator, value = part.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if not separator or not key or not value:
            raise ValueError(_ERROR)
        if key in fields:
            raise ValueError(_ERROR)
        fields[key] = value
        seen.append(key)
    if len(seen) > MAX_FIELDS:
        raise ValueError(_ERROR)
    return fields, tuple(sorted(seen))


def _number(text, maximum):
    if not isinstance(text, str) or not text.isdigit():
        raise ValueError(_ERROR)
    if len(text) > 1 and text[0] == "0":
        raise ValueError(_ERROR)
    value = int(text)
    if not 0 <= value <= maximum:
        raise ValueError(_ERROR)
    return value


def parse_prefix(value):
    """Return the canonical inside or outside prefix."""
    if not isinstance(value, str):
        raise ValueError(_ERROR)
    text = value.strip()
    if "/" not in text:
        raise ValueError(_ERROR)
    try:
        network = ipaddress.IPv6Network(text, strict=True)
    except ValueError:
        raise ValueError(_ERROR) from None
    if not MIN_PREFIX <= network.prefixlen <= MAX_PREFIX:
        raise ValueError(_ERROR)
    if network.is_multicast:
        raise ValueError(_ERROR)
    return str(network)


def parse_rule(text):
    """Return one rule with checked prefix pair, protocol, ports and MAC."""
    fields, seen = _fields(text)
    if set(fields) != set(_FIELDS):
        raise ValueError(_ERROR)
    inside = parse_prefix(fields["inside"])
    outside = parse_prefix(fields["outside"])
    if ipaddress.IPv6Network(inside).prefixlen != \
            ipaddress.IPv6Network(outside).prefixlen:
        raise ValueError(_ERROR)
    proto = fields["proto"].lower()
    if proto not in PROTOS:
        raise ValueError(_ERROR)
    portbase = _number(fields["portbase"], MAX_PORT)
    if portbase < MIN_PORT:
        raise ValueError(_ERROR)
    span = _number(fields["span"], MAX_SPAN)
    if span < MIN_SPAN:
        raise ValueError(_ERROR)
    if portbase + span - 1 > MAX_PORT:
        raise ValueError(_ERROR)
    auth = fields["auth"].lower()
    if len(auth) != 64 or not set(auth) <= _HEX:
        raise ValueError(_ERROR)
    return {
        "inside": inside,
        "outside": outside,
        "proto": proto,
        "portbase": portbase,
        "span": span,
        "auth": auth,
        "fields": seen,
    }


def map_address(address, inside, outside):
    """Return the outside address keeping the host bits of the inside one."""
    source = ipaddress.IPv6Network(parse_prefix(inside), strict=True)
    target = ipaddress.IPv6Network(parse_prefix(outside), strict=True)
    if source.prefixlen != target.prefixlen:
        raise ValueError(_ERROR)
    if not isinstance(address, str):
        raise ValueError(_ERROR)
    try:
        addr = ipaddress.IPv6Address(address.strip())
    except ValueError:
        raise ValueError(_ERROR) from None
    if addr not in source:
        raise ValueError(_ERROR)
    host_bits = 128 - source.prefixlen
    host = int(addr) & ((1 << host_bits) - 1)
    mapped = int(target.network_address) | host
    return str(ipaddress.IPv6Address(mapped))


def map_port(port, portbase, span):
    """Return the outside port for one inside port."""
    if isinstance(port, bool) or not isinstance(port, int):
        raise ValueError(_ERROR)
    if not MIN_PORT <= port <= MAX_PORT:
        raise ValueError(_ERROR)
    if isinstance(portbase, bool) or not isinstance(portbase, int):
        raise ValueError(_ERROR)
    if not MIN_PORT <= portbase <= MAX_PORT:
        raise ValueError(_ERROR)
    if isinstance(span, bool) or not isinstance(span, int):
        raise ValueError(_ERROR)
    if not MIN_SPAN <= span <= MAX_SPAN:
        raise ValueError(_ERROR)
    if portbase + span - 1 > MAX_PORT:
        raise ValueError(_ERROR)
    return portbase + ((port - MIN_PORT) % span)


def rule_mac(rule, secret):
    """Return the HMAC-SHA256 hex over prefixes, protocol, base and span."""
    if not isinstance(secret, str) or not MIN_SECRET <= len(secret) <= MAX_SECRET:
        raise ValueError(_ERROR)
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    raw = "|".join((
        str(rule["inside"]),
        str(rule["outside"]),
        str(rule["proto"]),
        str(rule["portbase"]),
        str(rule["span"]),
    )).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()


def verify_mac(rule, secret):
    """Return True only when the whole rule MAC matches."""
    if not isinstance(rule, dict):
        raise ValueError(_ERROR)
    given = rule["auth"].lower()
    if len(given) != 64 or not set(given) <= _HEX:
        return False
    return hmac.compare_digest(given, rule_mac(rule, secret))


def nat_step(state, event):
    """Return the successor translation state; expired and rejected are final."""
    if state not in STATES or event not in EVENTS:
        raise ValueError(_ERROR)
    if state in TERMINAL:
        raise ValueError(_ERROR)
    if state not in _NEED_STATE[event]:
        raise ValueError(_ERROR)
    try:
        return _TRANSITIONS[(state, event)]
    except KeyError:
        raise ValueError(_ERROR) from None


def evaluate(text, ctx):
    """Walk the ordered stages and return one atomic translation verdict."""
    result = dict(_EMPTY)
    try:
        rule = parse_rule(text)
        state = ctx["state"]
        event = ctx["event"]
        secret = ctx["secret"]
        proto = ctx["proto"]
    except (ValueError, KeyError, TypeError):
        return result
    if state not in STATES or event not in EVENTS:
        return result
    if proto not in PROTOS:
        return result
    result["state"] = state
    result["inside"] = rule["inside"]
    result["outside"] = rule["outside"]
    result["stage"] = "proto"
    result["reason"] = "proto_mismatch"
    if rule["proto"] != proto:
        return result
    result["proto"] = rule["proto"]
    result["stage"] = "auth"
    result["reason"] = "bad_mac"
    try:
        signed = verify_mac(rule, secret)
    except (ValueError, KeyError, TypeError):
        return result
    if not signed:
        return result
    result["auth_ok"] = True
    result["stage"] = "state"
    result["reason"] = "event_mismatch"
    if state not in _NEED_STATE[event]:
        return result
    result["stage"] = "transition"
    result["reason"] = "bad_transition"
    try:
        settled = nat_step(state, event)
    except ValueError:
        return result
    result["state"] = settled
    result["stage"] = "settle"
    result["reason"] = ""
    result["verdict"] = "allow"
    return result


__all__ = [
    "VERSION",
    "MIN_PREFIX",
    "MAX_PREFIX",
    "MIN_PORT",
    "MAX_PORT",
    "MAX_SPAN",
    "PROTOS",
    "STATES",
    "EVENTS",
    "parse_prefix",
    "parse_rule",
    "map_address",
    "map_port",
    "rule_mac",
    "verify_mac",
    "nat_step",
    "evaluate",
]