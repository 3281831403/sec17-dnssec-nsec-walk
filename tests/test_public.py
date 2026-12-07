"""Public smoke tests for NSEC denial proofs."""

from __future__ import annotations

import pytest

from nsecwalk import (
    PROOF_MAX,
    STAGES,
    TYPES,
    ancestors,
    canon_key,
    covers,
    in_zone,
    new_ledger,
    parameters,
    validate_denial,
)

ZONE = "example.com"
APEX = {"owner": "example.com", "next": "*.example.com", "types": ["ns", "soa"]}
WILD = {"owner": "*.example.com", "next": "a.example.com", "types": ["a"]}
A = {"owner": "a.example.com", "next": "z.example.com", "types": ["a"]}


def rec(owner, next_owner, types):
    return {"owner": owner, "next": next_owner, "types": list(types)}


def test_parameters_and_canonical_order() -> None:
    assert parameters()["stages"] == list(STAGES)
    assert parameters()["proof_max"] == PROOF_MAX == 4
    assert parameters()["types"] == list(TYPES)
    assert canon_key("example.com") == ("com", "example")
    assert canon_key("a.example.com") == ("com", "example", "a")
    assert canon_key("A.Example.COM") == ("com", "example", "a")
    assert canon_key("example.com") < canon_key("a.example.com")
    assert canon_key("a.example.com") < canon_key("b.example.com")
    assert canon_key("*.example.com") < canon_key("a.example.com")
    assert ancestors(ZONE, "x.y.example.com") == ["x.y.example.com", "y.example.com", "example.com"]
    assert in_zone(ZONE, "www.example.com")
    assert in_zone(ZONE, "example.com")
    assert not in_zone(ZONE, "evilexample.com")
    with pytest.raises(ValueError):
        canon_key("example..com")


def test_interval_coverage() -> None:
    assert covers("a.example.com", "z.example.com", "b.example.com")
    assert not covers("a.example.com", "z.example.com", "a.example.com")
    assert not covers("a.example.com", "z.example.com", "z.example.com")
    assert not covers("a.example.com", "z.example.com", "b.other.com")
    assert covers("z.example.com", "example.com", "zz.example.com")
    assert covers("z.example.com", "example.com", "a.other.com")
    assert not covers("z.example.com", "example.com", "example.com")


def test_nodata_and_not_denial() -> None:
    proof = [rec("www.example.com", "zzz.example.com", ["a"])]
    nodata = validate_denial(new_ledger(), ZONE, "www.example.com", "aaaa", proof)
    assert (nodata["state"], nodata["stage"]) == ("nodata", "verdict")
    assert nodata["stages"] == list(STAGES)
    present = validate_denial(new_ledger(), ZONE, "www.example.com", "a", proof)
    assert (present["stage"], present["reason"]) == ("cover", "not_denial")
    assert present["stages"] == list(STAGES[:3])
    unsupported = validate_denial(new_ledger(), ZONE, "www.example.com", "srv", proof)
    assert (unsupported["stage"], unsupported["reason"]) == ("parse", "bad_proof")


def test_nxdomain_and_wildcard() -> None:
    proof = [APEX, WILD, A]
    verdict = validate_denial(new_ledger(), ZONE, "b.example.com", "a", proof)
    assert (verdict["state"], verdict["stage"]) == ("nxdomain", "verdict")
    assert verdict["record"] == "a.example.com"
    no_wild = validate_denial(new_ledger(), ZONE, "b.example.com", "a", [APEX, A])
    assert (no_wild["stage"], no_wild["reason"]) == ("encloser", "no_wildcard")
    no_cover = validate_denial(new_ledger(), ZONE, "b.example.com", "a", [rec("c.example.com", "d.example.com", ["a"])])
    assert (no_cover["stage"], no_cover["reason"]) == ("cover", "no_cover")
    no_encloser = validate_denial(new_ledger(), ZONE, "b.example.com", "a", [WILD, rec("a.example.com", "z.example.com", ["a"])])
    assert no_encloser["reason"] == "no_encloser"


def test_order_zone_and_rollback() -> None:
    ledger = new_ledger()
    assert validate_denial(ledger, ZONE, "b.example.com", "a", [APEX, WILD, A])["state"] == "nxdomain"
    snapshot = (list(ledger["proofs"]), ledger["count"])
    unsorted = validate_denial(ledger, ZONE, "b.example.com", "a", [A, APEX, WILD])
    assert (unsorted["stage"], unsorted["reason"]) == ("order", "unsorted")
    assert (ledger["proofs"], ledger["count"]) == snapshot
    outside = validate_denial(ledger, ZONE, "b.example.com", "a", [rec("a.other.com", "z.other.com", ["a"])])
    assert (outside["stage"], outside["reason"]) == ("order", "out_of_zone")
    assert (ledger["proofs"], ledger["count"]) == snapshot
    assert ledger["count"] == 1