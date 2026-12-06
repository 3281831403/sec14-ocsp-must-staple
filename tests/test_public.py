"""Public smoke tests for the OCSP must-staple exercise."""

from __future__ import annotations

import hashlib

import pytest

from ocspms import (
    MAX_AGE,
    STAGES,
    parse_certificate,
    parse_response,
    profile,
    run_staple,
    signature_value,
    staple_verdict,
)

NOW = 1_700_000_000
SERIAL = hashlib.sha256(b"leaf-certificate").hexdigest()[:40]
ISSUER = "ca.example.net"
NONCE = hashlib.sha256(b"ocsp-nonce").hexdigest()[:32]
RESPONDER = "ocsp.example.net"
THIS = NOW - 3600
PRODUCED = NOW - 1800
NEXT = NOW + 3600


def cert(must_staple=True, serial=SERIAL, request_nonce=NONCE, issuer=ISSUER):
    return {
        "serial": serial,
        "issuer": issuer,
        "must_staple": must_staple,
        "request_nonce": request_nonce,
    }


def raw(status="good", serial=SERIAL, this=THIS, produced=PRODUCED, next_=NEXT, nonce=NONCE,
        responder=RESPONDER, revocation_time=0, reason="unspecified"):
    return {
        "status": status,
        "serial": serial,
        "this_update": this,
        "produced_at": produced,
        "next_update": next_,
        "nonce": nonce,
        "responder": responder,
        "signature": "",
        "revocation_time": revocation_time,
        "reason": reason,
    }


def signed(**kwargs):
    document = raw(**kwargs)
    material = "|".join(
        (
            "ocsp",
            document["status"],
            document["serial"],
            str(document["this_update"]),
            str(document["produced_at"]),
            str(document["next_update"]),
            document["nonce"],
            document["responder"],
            str(document["revocation_time"]),
        )
    )
    document["signature"] = hashlib.sha256(material.encode("ascii")).hexdigest()
    return document


def test_certificate_and_profile():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["max_age"] == MAX_AGE and prof["max_skew"] == 300
    assert parse_certificate(cert())["serial"] == SERIAL
    assert parse_certificate(cert(must_staple=False))["must_staple"] is False
    with pytest.raises(ValueError):
        parse_certificate(cert(serial=SERIAL.upper()))
    with pytest.raises(ValueError):
        parse_certificate(cert(serial=SERIAL[:-1]))
    with pytest.raises(ValueError):
        parse_certificate(cert(must_staple=1))
    with pytest.raises(ValueError):
        parse_certificate(cert(request_nonce=NONCE[:-1]))
    with pytest.raises(ValueError):
        parse_certificate(dict(cert(), extra=1))
    with pytest.raises(ValueError):
        profile("loose")


def test_response_shape_and_clock():
    parsed = parse_response(signed())
    assert parsed["status"] == "good" and parsed["next_update"] == NEXT
    with pytest.raises(ValueError):
        parse_response(signed(status="tryLater"))
    with pytest.raises(ValueError):
        parse_response(signed(reason="stolen"))
    with pytest.raises(ValueError):
        parse_response(dict(signed(), extra=1))
    with pytest.raises(ValueError):
        parse_response(dict(signed(), signature="0" * 63))
    revoked = signed(status="revoked", revocation_time=NOW - 600, reason="superseded")
    assert parse_response(revoked)["revocation_time"] == NOW - 600


def test_signature_binds_the_status():
    expected = signed()
    assert signature_value(expected) == expected["signature"]
    assert signature_value(signed(status="revoked", revocation_time=NOW - 60)) != (
        signature_value(expected)
    )
    verdict = staple_verdict(cert(), signed(), NOW, [ISSUER, RESPONDER])
    assert verdict["state"] == "good" and verdict["serial"] == SERIAL
    tampered = dict(signed(), status="revoked", revocation_time=NOW - 60)
    with pytest.raises(ValueError):
        staple_verdict(cert(), tampered, NOW, [ISSUER, RESPONDER])
    with pytest.raises(ValueError):
        staple_verdict(cert(), expected, NOW, [ISSUER])


def test_serial_nonce_and_time_binding():
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(serial=hashlib.sha256(b"other").hexdigest()[:40]), NOW,
                       [ISSUER, RESPONDER])
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(nonce=hashlib.sha256(b"other-nonce").hexdigest()[:32]),
                       NOW, [ISSUER, RESPONDER])
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(produced=THIS - 10), NOW, [ISSUER, RESPONDER])
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(produced=NEXT + 10), NOW, [ISSUER, RESPONDER])
    assert staple_verdict(cert(), signed(produced=THIS), NOW, [ISSUER, RESPONDER])["state"] == (
        "good"
    )
    assert staple_verdict(cert(), signed(produced=NOW + 200), NOW, [ISSUER, RESPONDER])[
        "state"
    ] == "good"
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(produced=NOW + 301), NOW, [ISSUER, RESPONDER])
    with pytest.raises(ValueError):
        staple_verdict(cert(), signed(next_=THIS), NOW, [ISSUER, RESPONDER])


def test_run_staple_stages_and_replay():
    responder_list = [ISSUER, RESPONDER]
    out = run_staple(cert(), signed(), NOW, responder_list)
    assert out["state"] == "good" and out["stages"] == list(STAGES)
    assert out["responder"] == RESPONDER and out["must_staple"] is True

    revoked = run_staple(
        cert(), signed(status="revoked", revocation_time=NOW - 600, reason="key_compromise"),
        NOW, responder_list,
    )
    assert revoked["state"] == "revoked" and revoked["reason"] == "key_compromise"

    unknown = run_staple(cert(), signed(status="unknown"), NOW, responder_list)
    assert unknown["state"] == "rejected" and unknown["stage"] == "status"
    assert unknown["serial"] == "" and unknown["must_staple"] is False
    assert run_staple(cert(must_staple=False), signed(status="unknown"), NOW, responder_list)[
        "state"
    ] == "unknown"

    seen = set()
    assert run_staple(cert(), signed(), NOW, responder_list, seen=seen)["state"] == "good"
    assert seen == {NONCE}
    replay = run_staple(cert(), signed(), NOW, responder_list, seen=seen)
    assert replay["stage"] == "freshness" and replay["stages"] == list(STAGES[:4])

    assert run_staple(cert(), None, NOW, responder_list)["stage"] == "response"
    late = run_staple(cert(), signed(), NEXT, responder_list)
    assert late["stage"] == "freshness"
    with pytest.raises(ValueError):
        run_staple(cert(), signed(), NOW, responder_list, policy="loose")