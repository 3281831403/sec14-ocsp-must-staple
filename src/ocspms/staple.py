"""OCSP must-staple validation: serial binding, freshness and responder trust."""

from __future__ import annotations

import hashlib

ERROR = "invalid ocsp staple"
STAGES = ("certificate", "response", "signature", "freshness", "status")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
STATUSES = ("good", "revoked", "unknown")
REASONS = ("unspecified", "key_compromise", "ca_compromise", "superseded", "cessation")
HEX = frozenset("0123456789abcdef")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
MAX_NAME = 253
MAX_LABEL = 63
MAX_AGE = 7 * 86400
MAX_SKEW = 300


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _domain(value):
    text = _text(value, MAX_NAME + 1).lower()
    if text.endswith("."):
        text = text[:-1]
    labels = text.split(".")
    if not 2 <= len(labels) <= 8:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the freshness budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "statuses": list(STATUSES),
        "reasons": list(REASONS),
        "max_age": MAX_AGE,
        "max_skew": MAX_SKEW,
    }


def parse_certificate(document):
    """Validate the leaf certificate fields that drive stapling."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"serial", "issuer", "must_staple", "request_nonce"}:
        raise ValueError(ERROR)
    serial = _hex(document["serial"], 40)
    issuer = _domain(document["issuer"])
    if not isinstance(document["must_staple"], bool):
        raise ValueError(ERROR)
    nonce = _hex(document["request_nonce"], 32)
    return {
        "serial": serial,
        "issuer": issuer,
        "must_staple": document["must_staple"],
        "request_nonce": nonce,
    }


def parse_response(document):
    """Validate one OCSP response body and freeze its clock."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {
        "status",
        "serial",
        "this_update",
        "produced_at",
        "next_update",
        "nonce",
        "responder",
        "signature",
        "revocation_time",
        "reason",
    }:
        raise ValueError(ERROR)
    if document["status"] not in STATUSES:
        raise ValueError(ERROR)
    serial = _hex(document["serial"], 40)
    this_update = _count(document["this_update"], 0, 10**10)
    produced_at = _count(document["produced_at"], 0, 10**10)
    next_update = _count(document["next_update"], 0, 10**10)
    nonce = _hex(document["nonce"], 32)
    responder = _domain(document["responder"])
    signature = _hex(document["signature"], 64)
    revocation_time = _count(document["revocation_time"], 0, 10**10)
    if document["reason"] not in REASONS:
        raise ValueError(ERROR)
    return {
        "status": document["status"],
        "serial": serial,
        "this_update": this_update,
        "produced_at": produced_at,
        "next_update": next_update,
        "nonce": nonce,
        "responder": responder,
        "signature": signature,
        "revocation_time": revocation_time,
        "reason": document["reason"],
    }


def signature_value(response):
    """Derive the stand-in responder signature over the response body."""
    parsed = parse_response(response)
    material = "|".join(
        (
            "ocsp",
            parsed["status"],
            parsed["serial"],
            str(parsed["this_update"]),
            str(parsed["produced_at"]),
            str(parsed["next_update"]),
            parsed["nonce"],
            parsed["responder"],
            str(parsed["revocation_time"]),
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def staple_verdict(certificate, response, now, responders):
    """Return the staple verdict for one certificate and response."""
    cert = parse_certificate(certificate)
    resp = parse_response(response)
    now = _count(now, 0, 10**10)
    if resp["signature"] != signature_value(response):
        raise ValueError(ERROR)
    if resp["serial"] != cert["serial"]:
        raise ValueError(ERROR)
    if resp["responder"] not in [_domain(name) for name in responders]:
        raise ValueError(ERROR)
    if resp["nonce"] != cert["request_nonce"]:
        raise ValueError(ERROR)
    if not resp["this_update"] <= resp["produced_at"] <= resp["next_update"]:
        raise ValueError(ERROR)
    if resp["next_update"] <= resp["this_update"]:
        raise ValueError(ERROR)
    if not resp["this_update"] <= now < resp["next_update"]:
        raise ValueError(ERROR)
    if now - resp["this_update"] > MAX_AGE:
        raise ValueError(ERROR)
    if resp["produced_at"] > now + MAX_SKEW:
        raise ValueError(ERROR)
    if resp["status"] == "revoked":
        if resp["revocation_time"] > now:
            raise ValueError(ERROR)
    else:
        if resp["revocation_time"] != 0:
            raise ValueError(ERROR)
    if resp["status"] == "unknown" and cert["must_staple"]:
        raise ValueError(ERROR)
    return {
        "state": resp["status"],
        "must_staple": cert["must_staple"],
        "serial": resp["serial"],
        "responder": resp["responder"],
        "next_update": resp["next_update"],
        "reason": resp["reason"] if resp["status"] == "revoked" else "",
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "serial": "",
        "responder": "",
        "next_update": 0,
        "must_staple": False,
    }


def run_staple(certificate, response, now, responders, seen=None, policy=DEFAULT_POLICY):
    """Walk certificate, response, signature, freshness and status."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        cert = parse_certificate(certificate)
    except (ValueError, TypeError):
        return _reject("certificate", "certificate_fields")
    if response is None:
        return _reject("response", "staple_missing")
    try:
        resp = parse_response(response)
    except (ValueError, TypeError):
        return _reject("response", "response_fields")
    try:
        if resp["signature"] != signature_value(response):
            raise ValueError(ERROR)
        if resp["serial"] != cert["serial"]:
            raise ValueError(ERROR)
        trusted = [_domain(name) for name in responders]
        if resp["responder"] not in trusted:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("signature", "responder_signature")
    try:
        now = _count(now, 0, 10**10)
        if resp["nonce"] != cert["request_nonce"]:
            raise ValueError(ERROR)
        if seen is not None:
            if not isinstance(seen, set):
                raise ValueError(ERROR)
            if resp["nonce"] in seen:
                raise ValueError(ERROR)
        if not resp["this_update"] <= resp["produced_at"] <= resp["next_update"]:
            raise ValueError(ERROR)
        if resp["next_update"] <= resp["this_update"]:
            raise ValueError(ERROR)
        if not resp["this_update"] <= now < resp["next_update"]:
            raise ValueError(ERROR)
        if now - resp["this_update"] > MAX_AGE:
            raise ValueError(ERROR)
        if resp["produced_at"] > now + MAX_SKEW:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("freshness", "freshness_window")
    try:
        if resp["status"] == "revoked":
            if resp["revocation_time"] > now:
                raise ValueError(ERROR)
        else:
            if resp["revocation_time"] != 0:
                raise ValueError(ERROR)
        if resp["status"] == "unknown" and cert["must_staple"]:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("status", "revocation_state")
    if seen is not None:
        seen.add(resp["nonce"])
    return {
        "state": resp["status"],
        "stage": "status",
        "reason": resp["reason"] if resp["status"] == "revoked" else "",
        "stages": list(STAGES),
        "serial": resp["serial"],
        "responder": resp["responder"],
        "next_update": resp["next_update"],
        "must_staple": cert["must_staple"],
        "policy": policy,
    }