"""Public smoke tests for NAT66 prefix translation."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress

import pytest

from nat66 import (
    evaluate,
    map_address,
    map_port,
    nat_step,
    parse_prefix,
    parse_rule,
    rule_mac,
    verify_mac,
)

SECRET = "nat66-shared-secret-1"
INSIDE = "2001:db8:1::/48"
OUTSIDE = "2001:db8:2::/48"
ADDR = "2001:db8:1:0:aaaa::5"
MAPPED = "2001:db8:2:0:aaaa::5"


def _canon(value):
    try:
        return str(ipaddress.IPv6Network(value, strict=True))
    except ValueError:
        return value


def rule_text(inside=INSIDE, outside=OUTSIDE, proto="tcp", portbase=20000,
              span=100, auth=None):
    if auth is None:
        raw = "|".join((_canon(inside), _canon(outside), proto, str(portbase),
                     str(span)))
        auth = hmac.new(SECRET.encode("utf-8"), raw.encode("utf-8"),
                        hashlib.sha256).hexdigest()
    return "inside=%s; outside=%s; proto=%s; portbase=%d; span=%d; auth=%s" % (
        inside, outside, proto, portbase, span, auth)


CTX = {"state": "idle", "event": "translate", "secret": SECRET, "proto": "tcp"}


def test_rule_surface() -> None:
    rule = parse_rule(rule_text())
    assert rule["fields"] == ("auth", "inside", "outside", "portbase", "proto",
                              "span")
    assert (rule["inside"], rule["outside"]) == (INSIDE, OUTSIDE)
    assert (rule["proto"], rule["portbase"], rule["span"]) == ("tcp", 20000, 100)
    assert parse_rule(rule_text(proto="UDP"))["proto"] == "udp"
    for bad in (
        rule_text(inside="2001:db8:1::/31"),
        rule_text(outside="2001:db8:2::/52"),
        rule_text(inside="2001:db8:1::/65"),
        rule_text(portbase=1023),
        rule_text(portbase=65500, span=100),
        rule_text(span=0),
        rule_text(span=1025),
        rule_text(proto="sctp"),
        rule_text() + "; note=1",
    ):
        with pytest.raises(ValueError):
            parse_rule(bad)


def test_prefix_and_address_mapping() -> None:
    assert parse_prefix("2001:0db8:0001::/48") == INSIDE
    assert parse_prefix("2001:db8:1::/48") == INSIDE
    assert map_address(ADDR, INSIDE, OUTSIDE) == MAPPED
    assert map_address("2001:db8:1::", INSIDE, OUTSIDE) == "2001:db8:2::"
    with pytest.raises(ValueError):
        map_address("2001:db8:2:0:aaaa::5", INSIDE, OUTSIDE)
    with pytest.raises(ValueError):
        map_address(ADDR, INSIDE, "2001:db8:2::/52")
    with pytest.raises(ValueError):
        map_address("not-an-address", INSIDE, OUTSIDE)
    with pytest.raises(ValueError):
        map_address(ADDR, "2001:db8:1::/31", "2001:db8:2::/31")


def test_port_mapping_range() -> None:
    assert map_port(1024, 20000, 100) == 20000
    assert map_port(1124, 20000, 100) == 20000
    assert map_port(1123, 20000, 100) == 20099
    assert map_port(65535, 20000, 100) == 20000 + ((65535 - 1024) % 100)
    assert map_port(1024, 30000, 1) == 30000
    for bad in ((1023, 20000, 100), (65536, 20000, 100), (1024, 1023, 100),
                (1024, 20000, 0), (1024, 65500, 100)):
        with pytest.raises(ValueError):
            map_port(*bad)
    with pytest.raises(ValueError):
        map_port(True, 20000, 100)


def test_mac_binds_span_and_whole_value() -> None:
    rule = parse_rule(rule_text())
    assert rule_mac(rule, SECRET) == rule["auth"]
    assert verify_mac(rule, SECRET) is True
    assert verify_mac(dict(rule, auth=rule["auth"].upper()), SECRET) is True
    assert verify_mac(dict(rule, span=101), SECRET) is False
    assert verify_mac(dict(rule, portbase=20001), SECRET) is False
    assert verify_mac(dict(rule, proto="udp"), SECRET) is False
    assert verify_mac(dict(rule, auth=rule["auth"][:32] + "f" * 32),
                      SECRET) is False
    with pytest.raises(ValueError):
        rule_mac(rule, "short")


def test_ladder_and_pipeline() -> None:
    assert nat_step("idle", "translate") == "translated"
    assert nat_step("translated", "expire") == "expired"
    assert nat_step("idle", "reject") == "rejected"
    assert nat_step("translated", "reject") == "rejected"
    for event in ("translate", "expire", "reject"):
        with pytest.raises(ValueError):
            nat_step("expired", event)
        with pytest.raises(ValueError):
            nat_step("rejected", event)
    with pytest.raises(ValueError):
        nat_step("idle", "expire")
    out = evaluate(rule_text(), dict(CTX))
    assert out == {
        "verdict": "allow",
        "stage": "settle",
        "reason": "",
        "inside": INSIDE,
        "outside": OUTSIDE,
        "proto": "tcp",
        "auth_ok": True,
        "state": "translated",
    }
    assert evaluate(rule_text(), dict(CTX, proto="udp"))["reason"] == \
        "proto_mismatch"
    assert evaluate(rule_text(), dict(CTX, event="expire"))["reason"] == \
        "event_mismatch"
    assert evaluate(rule_text(), dict(CTX, state="translated", event="expire"))[
        "state"] == "expired"