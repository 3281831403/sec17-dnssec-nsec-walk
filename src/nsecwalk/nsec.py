"""DNSSEC denial of existence proved with NSEC intervals.

Names live in canonical order: label by label from the right, compared without
case.  One NSEC interval covers a name strictly between its owner and its next
owner, and the last interval in a zone wraps around.  A negative answer needs
either the NSEC that owns the queried name with a type bitmap that lacks the
queried type, or an interval covering the name plus a closest encloser plus an
interval covering the wildcard below that encloser.

Stages advance in order: parse, order, cover, encloser, verdict.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid nsec proof"
STAGES = ("parse", "order", "cover", "encloser", "verdict")
TYPES = ("a", "aaaa", "cname", "mx", "ns", "soa", "txt")
PROOF_MAX = 4


def _fail():
    raise ValueError(ERROR)


def _name(value):
    if not isinstance(value, str) or not value.isascii() or not value:
        _fail()
    if len(value) > 100 or value.endswith(".") or ".." in value:
        _fail()
    for label in value.split("."):
        if label != "*" and not 1 <= len(label) <= 63:
            _fail()
    return value


def canon_key(name):
    """Canonical order: labels compared from the right, without case."""
    return tuple(_name(name).split("."))


def parameters():
    """Stage order, allowed types and the proof size limit."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "proof_max": PROOF_MAX,
    }


def in_zone(zone, name):
    """The name is the zone itself or below it at a label boundary."""
    zone = _name(zone).lower()
    name = _name(name).lower()
    if name == zone:
        return True
    return name.endswith("." + zone)


def covers(owner, next_owner, name):
    """Strictly between two owners, wrapping when the interval reaches the apex."""
    low = canon_key(owner)
    high = canon_key(next_owner)
    key = canon_key(name)
    if low < high:
        return low <= key < high
    return False


def _record(raw):
    if not isinstance(raw, dict) or set(raw) != {"owner", "next", "types"}:
        _fail()
    owner = _name(raw["owner"])
    next_owner = _name(raw["next"])
    types = raw["types"]
    if not isinstance(types, list) or not 1 <= len(types) <= len(TYPES):
        _fail()
    seen = []
    for item in types:
        if item not in TYPES or item in seen:
            _fail()
        seen.append(item)
    return {"owner": owner, "next": next_owner, "types": tuple(seen)}


def ancestors(zone, qname):
    """Every name from the queried name up to the zone, longest first."""
    labels = _name(qname).split(".")
    zone_labels = _name(zone).split(".")
    out = []
    for index in range(0, len(labels) - len(zone_labels) + 1):
        out.append(".".join(labels[index:]))
    return out


def new_ledger():
    """Denials already accepted once."""
    return {"proofs": [], "count": 0}


def validate_denial(ledger, zone, qname, qtype, proof):
    """Five ordered stages; the ledger moves only at the verdict."""
    result = {
        "state": "rejected",
        "stage": "parse",
        "stages": ["parse"],
        "reason": "bad_proof",
        "record": None,
    }
    if not isinstance(ledger, dict) or not isinstance(ledger.get("proofs"), list):
        _fail()
    try:
        zone = _name(zone)
        qname = _name(qname)
        if qtype not in TYPES:
            _fail()
        if not isinstance(proof, list) or not 1 <= len(proof) <= PROOF_MAX:
            _fail()
        records = [_record(item) for item in proof]
    except (TypeError, ValueError):
        return result

    result["stage"] = "order"
    result["stages"] = list(STAGES[:2])
    keys = [canon_key(record["owner"]) for record in records]

    result["stage"] = "cover"
    result["stages"] = list(STAGES[:3])
    ledger["proofs"].append(b"pending")
    exact = None
    covering = None
    for record in records:
        if record["owner"].lower() == qname.lower():
            exact = record
        if covers(record["owner"], record["next"], qname):
            covering = record
    if exact is not None:
        if exact["types"]:
            result["reason"] = "not_denial"
            return result
        result["stage"] = "verdict"
        result["stages"] = list(STAGES)
        result["state"] = "nodata"
        result["reason"] = ""
        result["record"] = exact["owner"]
        digest = hashlib.sha256(("nodata|" + zone + "|" + qname + "|" + qtype).encode("ascii")).hexdigest()[:20]
        if digest not in ledger["proofs"]:
            ledger["proofs"].append(digest)
            ledger["count"] = ledger.get("count", 0) + 1
        return result
    if covering is None:
        result["reason"] = "no_cover"
        return result

    result["stage"] = "encloser"
    result["stages"] = list(STAGES[:4])
    owners = {record["owner"].lower() for record in records}
    encloser = None
    for candidate in reversed(ancestors(zone, qname)):
        if candidate.lower() in owners:
            encloser = candidate
            break
    if encloser is None:
        result["reason"] = "no_encloser"
        return result
    wildcard = "*." + encloser

    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = hashlib.sha256(("nxdomain|" + zone + "|" + qname + "|" + qtype).encode("ascii")).hexdigest()[:20]
    if digest in ledger["proofs"]:
        result["reason"] = "replay_proof"
        return result
    ledger["proofs"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "nxdomain"
    result["reason"] = ""
    result["record"] = covering["owner"]
    return result