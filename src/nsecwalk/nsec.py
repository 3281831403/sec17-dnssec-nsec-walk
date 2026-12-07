"""DNSSEC denial of existence proved with NSEC intervals.

Names live in canonical order: labels compared one by one from the right,
without regard to case.  One NSEC interval covers a name strictly between its
owner and its next owner; the endpoints themselves are never covered.  When a
record's next owner is not later than its own owner the interval wraps around
to the start of the zone, so everything after the owner up to the apex is
covered.  A negative answer needs either the NSEC that owns the queried name
with a type bitmap that lacks the queried type (nodata), or an interval
covering the name plus the closest existing ancestor plus an asterisk record
below that ancestor (nxdomain).

Stages advance in order: parse, order, cover, encloser, verdict.  A failure in
a stage stops the walk there, the ledger is only touched at the verdict, and a
verdict for the same name and type may be recorded at most once.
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
    return tuple(label.lower() for label in reversed(_name(name).split(".")))


def parameters():
    """Stage order, allowed types and the proof size limit."""
    return {
        "stages": list(STAGES),
        "types": list(TYPES),
        "proof_max": PROOF_MAX,
    }


def in_zone(zone, name):
    """The name is the zone itself or below it at a label boundary."""
    zone_key = canon_key(zone)
    name_key = canon_key(name)
    if len(name_key) < len(zone_key):
        return False
    return name_key[: len(zone_key)] == zone_key


def covers(owner, next_owner, name):
    """Strictly between two owners, wrapping when the interval reaches the apex."""
    low = canon_key(owner)
    high = canon_key(next_owner)
    key = canon_key(name)
    if low < high:
        return low < key < high
    # Next owner is not later than the owner: the interval wraps around the
    # apex, covering every name above the owner and every name below the next
    # owner.  The next owner itself is still outside the interval.
    return (low < key or key < high) and key != high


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
        if not isinstance(item, str) or item not in TYPES or item in seen:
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


def _digest(state, zone, qname, qtype):
    key = "|".join(
        (
            state,
            ".".join(canon_key(zone)),
            ".".join(canon_key(qname)),
            qtype,
        )
    )
    return hashlib.sha256(key.encode("ascii")).hexdigest()[:20]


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
        if not isinstance(qtype, str) or qtype not in TYPES:
            _fail()
        if not isinstance(proof, list) or not 1 <= len(proof) <= PROOF_MAX:
            _fail()
        records = [_record(item) for item in proof]
    except (TypeError, ValueError):
        return result

    # --- order: owners strictly increasing in canonical order, both ends of
    # every interval inside the zone at a label boundary ---------------------
    result["stage"] = "order"
    result["stages"] = list(STAGES[:2])
    keys = [canon_key(record["owner"]) for record in records]
    for left, right in zip(keys, keys[1:]):
        if left >= right:
            result["reason"] = "unsorted"
            return result
    for record in records:
        if not in_zone(zone, record["owner"]) or not in_zone(zone, record["next"]):
            result["reason"] = "out_of_zone"
            return result

    # --- cover: an existing name with a bitmap lacking the type is nodata;
    # otherwise some interval must cover the queried name ------------------
    result["stage"] = "cover"
    result["stages"] = list(STAGES[:3])
    qkey = canon_key(qname)
    exact = None
    for record in records:
        if canon_key(record["owner"]) == qkey:
            exact = record
            break
    if exact is not None:
        if qtype in exact["types"]:
            result["reason"] = "not_denial"
            return result
        result["stage"] = "verdict"
        result["stages"] = list(STAGES)
        digest = _digest("nodata", zone, qname, qtype)
        if digest in ledger["proofs"]:
            result["reason"] = "replay_proof"
            return result
        ledger["proofs"].append(digest)
        ledger["count"] = ledger.get("count", 0) + 1
        result["state"] = "nodata"
        result["reason"] = ""
        result["record"] = exact["owner"]
        return result

    covering = None
    for record in records:
        if covers(record["owner"], record["next"], qname):
            covering = record
            break
    if covering is None:
        result["reason"] = "no_cover"
        return result

    # --- encloser: the closest existing ancestor (most labels), never a
    # shorter one, plus an asterisk record directly below it ----------------
    result["stage"] = "encloser"
    result["stages"] = list(STAGES[:4])
    owner_keys = {canon_key(record["owner"]) for record in records}
    encloser = None
    for candidate in ancestors(zone, qname)[1:]:
        if canon_key(candidate) in owner_keys:
            encloser = candidate
            break
    if encloser is None:
        result["reason"] = "no_encloser"
        return result
    wildcard_key = canon_key("*." + encloser)
    if wildcard_key not in owner_keys:
        result["reason"] = "no_wildcard"
        return result

    # --- verdict: record the denial once, reject replays ------------------
    result["stage"] = "verdict"
    result["stages"] = list(STAGES)
    digest = _digest("nxdomain", zone, qname, qtype)
    if digest in ledger["proofs"]:
        result["reason"] = "replay_proof"
        return result
    ledger["proofs"].append(digest)
    ledger["count"] = ledger.get("count", 0) + 1
    result["state"] = "nxdomain"
    result["reason"] = ""
    result["record"] = covering["owner"]
    return result
