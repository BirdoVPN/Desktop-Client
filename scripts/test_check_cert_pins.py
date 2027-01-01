#!/usr/bin/env python3
"""test_check_cert_pins.py - proves checks 2b, 2c and 3 of scripts/check-cert-pins.sh
still fail the shapes they exist to fail.

A checker nobody has watched fail is a comment with a shell script around it.
Every case below mutates a copy of the vendored SSOT (third_party/cert-pins.json)
plus the retired dns.google fixture (third_party/retired-dns-google.json, see
below), or feeds a real measured chain to the check, and asserts BOTH the
verdict and the words it is reported in. The first case in each group is the
committed file itself. No hash is written down here: every pin is looked up in
the SSOT or the fixture by lineage and role, so check 2's sweep for
unregistered pin-bearing files has nothing to find, and a pin change upstream
cannot silently un-test a fixture.

dns.google and dns.quad9.net left the SSOT on 2026-10-01 (birdo-shared #20:
the control-plane DoH is Cloudflare-only, D5). dns.google was the one real
two-hierarchy host these checks were built against, so rather than lose
PRE_OUTAGE and the cases around it, its last shape is kept as a frozen
fixture: a byte-identical copy of birdo-shared's
scripts/fixtures/retired-dns-google.json, in third_party/ because check 2's
sweep and check 2c both skip that directory (it holds GTS Root R4, GTS Root R1
and WE1, which are live birdo.app pins; WR2 and WE2, which the SSOT retires
everywhere; and the six never-shipped siblings). BASE = the committed
SSOT as it was BEFORE that retirement: the fixture's host and its six
host-scoped records put back, and the unscoped records the retirement added
for that host's own pins taken out again, exactly as birdo-shared's own tests
build it. The committed SSOT is also checked alone, and RETIRED_HOST_PIN_IN_A_DOC
checks it under 2c: WR2 is retired everywhere there, so 2c must refuse it.

The case that matters most is PRE_OUTAGE: dns.google exactly as it shipped
before 2026-09-06 - WR2 + GTS Root R1, both live, ONE lineage. An earlier
revision of check 2b counted pins marked in_live_chain and printed
"2 of 2 ... satisfies _overlap_rule" for that file, while every user reaching a
GTS Root R4 edge could not connect. It must fail, and it must keep failing.

The next is SIBLING_IN_A_TEST_FIXTURE: the six Google sibling intermediates
were deleted from `DOH_PROVIDERS` on this branch and every check went green
while all six were still written out, hash by hash, in a `#[cfg(test)]`
block in the same file. Check 2 strips comments before it compares, so it
could not see them; check 2c reads raw text, and that fixture is what
proves it does. Since 2026-12-11 two of those six, WE1 and WR1, are in
`DOH_PROVIDERS` again - for cloudflare-dns.com, as dormant CT-logged
issuers, not for dns.google - so the R1 cases use WR3, and the R2 cases run
on R2_DOC, which names a dns.google-only pin file (see check 2c below).

The second most important is CROSS_SIGNED_ROOT: Google serves its roots
cross-signed (subject "GTS Root R1", issuer "GlobalSign Root CA"; measured
2026-09-08 from a UK consumer ISP and the production hub), so no certificate
in that chain is self-signed. An earlier revision of check 3 looked for a
self-signed certificate to decide whether the root was presented, and failed
both dns.google and birdo.app from a vantage that had the whole chain. The
root's public key - the thing the pin hashes - is right there; presence is
decided by SPKI.

Runs on every PR that touches a pin file (cert-pins.yml, job `divergence`,
step `test_check_cert_pins.py`), and locally with

    python3 scripts/test_check_cert_pins.py

Needs only python3; no third-party modules and no network.
"""
import copy
import datetime
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SSOT = os.path.join(ROOT, "third_party", "cert-pins.json")
RETIRED_DNS_GOOGLE = os.path.join(ROOT, "third_party", "retired-dns-google.json")


def load_module(name):
    path = os.path.join(ROOT, "scripts", name + ".py")
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


lineages = load_module("cert_pins_lineages")
live_chain = load_module("cert_pins_live_chain")
retired = load_module("cert_pins_retired")

with open(SSOT, encoding="utf-8") as fh:
    COMMITTED = json.load(fh)
with open(RETIRED_DNS_GOOGLE, encoding="utf-8") as fh:
    _FIXTURE = json.load(fh)
assert "dns.google" not in COMMITTED["hosts"], (
    "dns.google is back in the vendored SSOT - retire third_party/retired-dns-google.json")
_FIXTURE_HASHES = {p["hash"] for p in _FIXTURE["host"]["pins"]}
BASE = copy.deepcopy(COMMITTED)
BASE["hosts"]["dns.google"] = copy.deepcopy(_FIXTURE["host"])
BASE["_removed"] = [r for r in BASE["_removed"]
                    if r.get("host") is not None or r.get("hash") not in _FIXTURE_HASHES]
BASE["_removed"] = BASE["_removed"] + copy.deepcopy(_FIXTURE["_removed"])
# 2026-12-11: cloudflare-dns.com pins GTS WE1 and WR1 (dormant, CT-logged
# issuers) in src-tauri/src/vpn/doh.rs - the file the fixture names as
# dns.google's pin site. Check 2c's R2 keys on that file, so the fixture's
# dns.google-scoped records for those two hashes would fail the committed
# tree for pins that are correct there. BASE drops them (birdo-shared's S5 is
# host-scoped and keeps them); R2 keeps its failing case on R2_DOC below.
_CF_PINNED = {p["hash"] for p in COMMITTED["hosts"]["cloudflare-dns.com"]["pins"]}
_DROPPED_FOR_CF = [r for r in BASE["_removed"]
                   if r.get("host") == "dns.google" and r.get("hash") in _CF_PINNED]
assert sorted(r["was_labelled"][:3] for r in _DROPPED_FOR_CF) == ["WE1", "WR1"], (
    "expected exactly the WE1 and WR1 records to be pinned for cloudflare-dns.com; "
    "the SSOT changed shape - rewrite this rather than widening it")
BASE["_removed"] = [r for r in BASE["_removed"] if r not in _DROPPED_FOR_CF]

# A fixed "today" so a waiver fixture with review_by 2099 never expires and one
# with review_by 2025 is always in the past, whatever the runner's clock says.
TODAY = datetime.date(2026, 9, 8)


# ---------------------------------------------------------------- pin lookup
def pin(host, lineage=None, role=None, live=None):
    """The one pin in `host` matching every given attribute; a fixture that
    cannot find its pin is a fixture describing a different file, so fail loudly."""
    found = []
    for p in BASE["hosts"][host]["pins"]:
        if lineage is not None and p.get("lineage") != lineage:
            continue
        if role is not None and p.get("role") != role:
            continue
        if live is not None and p.get("in_live_chain") is not live:
            continue
        found.append(copy.deepcopy(p))
    if len(found) != 1:
        raise AssertionError("expected exactly one pin in %s with lineage=%r role=%r live=%r, "
                             "found %d" % (host, lineage, role, live, len(found)))
    return found[0]


WR2 = pin("dns.google", lineage="gts-r1", role="active-intermediate")
R1 = pin("dns.google", lineage="gts-r1", role="active-root")
WE2 = pin("dns.google", lineage="gts-r4", role="active-intermediate")
R4 = pin("dns.google", lineage="gts-r4", role="active-root")
# cloudflare-dns.com since 2026-12-18: SSL.com TLS Issuing ECC CA R2 under SSL.com
# TLS ECC Root CA 2022, root presented (lineage sslcom-ecc-2022). The chain it
# served until 2026-12-17 (lineage sslcom-ecc) stays pinned, dormant.
CF_TLS_R2 = pin("cloudflare-dns.com", lineage="sslcom-ecc-2022", role="active-intermediate")
CF_ROOT_2022 = pin("cloudflare-dns.com", lineage="sslcom-ecc-2022", role="active-root")


def labelled(host, label_prefix):
    """The one pin in `host` whose label starts with `label_prefix`."""
    found = [copy.deepcopy(p) for p in BASE["hosts"][host]["pins"]
             if p.get("label", "").startswith(label_prefix)]
    if len(found) != 1:
        raise AssertionError("expected exactly one pin in %s labelled %r..., found %d"
                             % (host, label_prefix, len(found)))
    return found[0]


CF_ECC_R2 = labelled("cloudflare-dns.com", "SSL.com SSL Intermediate CA ECC R2")
CF_ROOT = labelled("cloudflare-dns.com", "SSL.com Root Certification Authority ECC")
WE1 = pin("birdo.app", lineage="gts-r4", role="active-intermediate")
BIRDO_R4 = pin("birdo.app", lineage="gts-r4", role="active-root")
ISRG_X1 = pin("birdo.app", lineage="isrg-x1", role="dormant-backup", live=False) \
    if len([p for p in BASE["hosts"]["birdo.app"]["pins"] if p["lineage"] == "isrg-x1"]) == 1 \
    else next(copy.deepcopy(p) for p in BASE["hosts"]["birdo.app"]["pins"]
              if p["lineage"] == "isrg-x1" and "ISRG Root X1" in p["label"])

# Leaf SPKIs as measured (they rotate; they are here only as "a hash the pin
# set must NOT accept"). Not pins, not in the SSOT, so the sweep ignores them.
LEAF_GOOGLE_R1 = "qW3FYuXf0SK210sV5lcUYE1NGTmBA398Ee6LXLqneUY="
LEAF_GOOGLE_R4 = "wyib/Zb8QzNvhqZ9QF7LzXCMzYApj7PsLe/ZjlfJzuI="
LEAF_CLOUDFLARE = "LthmteW0BvMC+26+NbWvJcHtEyU7R6ZzwZ0/VLMKU10="
LEAF_CLOUDFLARE_UNTIL_2026_12_17 = "ltQ6aXy3tqpNZKJdnevMD7oR+IsI5rNWbOssFDrl+Ew="
LEAF_BIRDO = "nyzbCYB1+JcItoSGtxXfjT7t2Cm023p3pk0NmqGnyYo="
UNPINNED = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="


def waiver(review_by="2099-01-01", matchable_pins=2, live_lineages=1, accepted=True):
    return {
        "id": "test-waiver",
        "accepted": accepted,
        "measured": "2026-09-06",
        "matchable_pins": matchable_pins,
        "live_lineages": live_lineages,
        "why": "test fixture",
        "mitigation": "test fixture",
        "review_by": review_by,
    }


# ----------------------------------------------------- check 2b: mutators
def committed(doc):
    """The vendored SSOT exactly as committed, without the retired fixture."""
    return copy.deepcopy(COMMITTED)


def unchanged(doc):
    return doc


def pre_outage(doc):
    """dns.google as shipped before the outage: WR2 + GTS Root R1 live, one
    lineage, plus one dormant pin from a second lineage. No waiver. This is the
    shape the pin-counting revision of check 2b graded 'ok ... 2 of 3'."""
    g = doc["hosts"]["dns.google"]
    g["pins"] = [p for p in g["pins"] if p["lineage"] == "gts-r1"]
    assert len(g["pins"]) == 2 and all(p["in_live_chain"] for p in g["pins"])
    dormant = copy.deepcopy(ISRG_X1)
    dormant.update(role="dormant-backup", in_live_chain=False, lineage_evidence="published")
    g["pins"].append(dormant)
    g.pop("_overlap_risk", None)
    return doc


def pre_outage_bare(doc):
    """The reviewer's reproduction: WR2 + GTS Root R1 and nothing else. The
    pin-counting revision printed 'ok dns.google: 2 of 2 ... satisfies
    _overlap_rule' for exactly this file."""
    g = doc["hosts"]["dns.google"]
    g["pins"] = [p for p in g["pins"] if p["lineage"] == "gts-r1"]
    g.pop("_overlap_risk", None)
    return doc


def pre_outage_waived(doc):
    pre_outage(doc)
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver()
    return doc


def pre_outage_waiver_expired(doc):
    pre_outage(doc)
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver(review_by="2025-01-01")
    return doc


def pre_outage_waiver_lies_about_lineages(doc):
    pre_outage(doc)
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver(live_lineages=2)
    return doc


def pre_outage_waiver_lies_about_pins(doc):
    pre_outage(doc)
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver(matchable_pins=3)
    return doc


def pre_outage_waiver_not_accepted(doc):
    pre_outage(doc)
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver(accepted=False)
    return doc


def two_live_pins_two_lineages(doc):
    """The contrast case for PRE_OUTAGE: still exactly two live pins, but from
    two hierarchies (WR2 and WE2; both roots demoted to dormant). Counting pins
    cannot tell this from PRE_OUTAGE; counting lineages must pass this one."""
    for p in doc["hosts"]["dns.google"]["pins"]:
        if p["role"] == "active-root":
            p["role"] = "dormant-backup"
            p["in_live_chain"] = False
    return doc


def stale_waiver(doc):
    """dns.google satisfies the rule today; a waiver on it is a stale exemption
    that reads as coverage the next time the host regresses."""
    doc["hosts"]["dns.google"]["_overlap_risk"] = waiver(matchable_pins=4, live_lineages=2)
    return doc


def no_live_pin(doc):
    for p in doc["hosts"]["dns.google"]["pins"]:
        p["in_live_chain"] = False
    return doc


def pin_without_lineage(doc):
    del doc["hosts"]["dns.google"]["pins"][0]["lineage"]
    return doc


def birdo_app_without_gts_r1(doc):
    """birdo.app as it was until 2026-12-22, without the waiver it had then: ONE
    live lineage (WE1 + GTS Root R4; the Let's Encrypt pins are dormant). The
    pin-counting revision graded it 'ok 2 of 8'. It must fail. The asserts keep
    the case honest: the two pins it takes out must be there, and no waiver may
    be left to excuse the result."""
    b = doc["hosts"]["birdo.app"]
    kept = [p for p in b["pins"] if p["lineage"] != "gts-r1"]
    assert len(b["pins"]) - len(kept) == 2 and "_overlap_risk" not in b
    b["pins"] = kept
    return doc


def new_host_single_lineage(doc):
    """The debt must not spread: a NEW host with intermediate + its own root,
    both live, and no waiver, fails - there is no allow-list to forget."""
    doc["hosts"]["dns.example"] = {
        "pins": [
            dict(WR2, hash=UNPINNED),
            dict(R1),
        ]
    }
    return doc


# (name, mutator, expected failed?, substrings that MUST appear, substrings that must NOT)
LINEAGE_CASES = [
    ("committed file passes: waived host named, no retired host left",
     committed, False,
     ["ok    birdo.app: 2 live lineages", "KNOWN, ACCEPTED, DATED",
      "ok    cloudflare-dns.com: 1 live lineage sslcom-ecc-2022"],
     ["FAIL", "ok    dns.google", "dns.quad9.net"]),
    ("committed file + the retired dns.google fixture passes (the base every case below mutates)",
     unchanged, False,
     ["ok    dns.google: 2 live lineages", "gts-r1", "gts-r4",
      "ok    birdo.app: 2 live lineages",
      "ok    cloudflare-dns.com: 1 live lineage sslcom-ecc-2022"],
     ["FAIL"]),
    ("PRE_OUTAGE: WR2 + R1 live in one lineage + dormant foreign pin, no waiver -> FAIL",
     pre_outage, True,
     ["FAIL  dns.google: 1 live lineage gts-r1", "dormant lineages held: isrg-x1",
      "took dns.google dark"],
     ["ok    dns.google"]),
    ("PRE_OUTAGE_BARE: WR2 + R1 only (the reviewer's reproduction) -> FAIL",
     pre_outage_bare, True,
     ["FAIL  dns.google: 1 live lineage gts-r1", "2 of 2 pins presented"],
     ["ok    dns.google"]),
    ("pre-outage shape with a dated, accepted waiver passes, and says so",
     pre_outage_waived, False,
     ["ok    dns.google: 1 live lineage gts-r1", "KNOWN, ACCEPTED, DATED", "'test-waiver'"],
     ["FAIL"]),
    ("pre-outage shape, waiver review_by in the past -> FAIL",
     pre_outage_waiver_expired, True, ["FAIL  dns.google", "is in the past"], []),
    ("pre-outage shape, waiver lies about live_lineages -> FAIL",
     pre_outage_waiver_lies_about_lineages, True, ["FAIL  dns.google", "live_lineages says 2"], []),
    ("pre-outage shape, waiver lies about matchable_pins -> FAIL",
     pre_outage_waiver_lies_about_pins, True, ["FAIL  dns.google", "matchable_pins says 3"], []),
    ("pre-outage shape, waiver not accepted -> FAIL",
     pre_outage_waiver_not_accepted, True, ["FAIL  dns.google", "accepted is not true"], []),
    ("two live pins across TWO lineages passes (contrast with PRE_OUTAGE)",
     two_live_pins_two_lineages, False,
     ["ok    dns.google: 2 live lineages", "2 of 4 pins presented"], ["FAIL"]),
    ("stale waiver on a host that satisfies the rule -> FAIL (ratchet, other direction)",
     stale_waiver, True, ["FAIL  dns.google", "stale exemption"], []),
    ("no live pin at all -> FAIL (_enforcement_rule)",
     no_live_pin, True, ["FAIL  dns.google: NO pin is marked in_live_chain"], []),
    ("pin without a lineage label -> FAIL (a control that cannot run must not pass)",
     pin_without_lineage, True, ["FAIL  dns.google", "lineage label"], []),
    ("birdo.app without its second live lineage -> FAIL (WE1 + its own root)",
     birdo_app_without_gts_r1, True, ["FAIL  birdo.app: 1 live lineage gts-r4"], []),
    ("a NEW host with intermediate + own root and no waiver -> FAIL (no allow-list to forget)",
     new_host_single_lineage, True, ["FAIL  dns.example: 1 live lineage gts-r1"], []),
]


# ----------------------------------------------------- check 3: fixtures
def row(p, subject, issuer):
    return (p["hash"] if isinstance(p, dict) else p, subject, issuer)


def entry(host, mutate=None):
    e = copy.deepcopy(BASE["hosts"][host])
    if mutate:
        mutate(e)
    return e


def mark_gts_r1_dormant(e):
    for p in e["pins"]:
        if p["lineage"] == "gts-r1":
            p["in_live_chain"] = False


GOOGLE_R1_CHAIN = [
    row(LEAF_GOOGLE_R1, "CN=dns.google", "CN=WR2"),
    row(WR2, "CN=WR2", "CN=GTS Root R1"),
    # CROSS_SIGNED_ROOT: subject GTS Root R1, issuer GlobalSign Root CA - as
    # measured 2026-09-08 from a UK consumer ISP over 8.8.8.8 and 8.8.4.4.
    row(R1, "CN=GTS Root R1", "CN=GlobalSign Root CA"),
]
GOOGLE_R4_CHAIN = [
    row(LEAF_GOOGLE_R4, "CN=dns.google", "CN=WE2"),
    row(WE2, "CN=WE2", "CN=GTS Root R4"),
    # As measured 2026-09-08 from the production hub, 6 of 6 samples.
    row(R4, "CN=GTS Root R4", "CN=GlobalSign Root CA"),
]
# As measured 2026-12-19 from a UK consumer ISP, all four Cloudflare addresses,
# 16 of 16 handshakes: the root comes CROSS-SIGNED (subject SSL.com TLS ECC Root
# CA 2022, issuer SecureTrust CA); the self-signed root has the same SPKI.
CLOUDFLARE_CHAIN = [
    row(LEAF_CLOUDFLARE, "CN=cloudflare-dns.com", "CN=SSL.com TLS Issuing ECC CA R2"),
    row(CF_TLS_R2, "CN=SSL.com TLS Issuing ECC CA R2", "CN=SSL.com TLS ECC Root CA 2022"),
    row(CF_ROOT_2022, "CN=SSL.com TLS ECC Root CA 2022", "CN=SecureTrust CA"),
]
# The two-certificate chain served until 2026-12-17.
CLOUDFLARE_CHAIN_UNTIL_2026_12_17 = [
    row(LEAF_CLOUDFLARE_UNTIL_2026_12_17, "CN=cloudflare-dns.com",
        "CN=SSL.com SSL Intermediate CA ECC R2"),
    row(CF_ECC_R2, "CN=SSL.com SSL Intermediate CA ECC R2",
        "CN=SSL.com Root Certification Authority ECC"),
]
BIRDO_CHAIN = [
    row(LEAF_BIRDO, "CN=birdo.app", "CN=WE1"),
    row(WE1, "CN=WE1", "CN=GTS Root R4"),
    row(BIRDO_R4, "CN=GTS Root R4", "CN=GlobalSign Root CA"),
]

# (name, host, entry, observed chain, expected failed?, MUST appear, must NOT appear)
LIVE_CASES = [
    ("CROSS_SIGNED_ROOT: dns.google R1 chain, root cross-signed by GlobalSign -> ok, R4 not observed",
     "dns.google", entry("dns.google"), GOOGLE_R1_CHAIN, False,
     ["ok    dns.google: live chain satisfies pin", "(lineage gts-r1)",
      "NOT OBSERVED from this vantage point: lineage(s) gts-r4"],
     ["FAIL", "SHORTENED"]),
    ("dns.google R4 chain (the hub's) -> ok, R1 not observed",
     "dns.google", entry("dns.google"), GOOGLE_R4_CHAIN, False,
     ["ok    dns.google: live chain satisfies pin", "(lineage gts-r4)",
      "NOT OBSERVED from this vantage point: lineage(s) gts-r1"],
     ["FAIL"]),
    ("cloudflare-dns.com three-certificate chain (2026-12-19), root cross-signed -> ok, "
     "nothing unobserved",
     "cloudflare-dns.com", entry("cloudflare-dns.com"), CLOUDFLARE_CHAIN, False,
     ["ok    cloudflare-dns.com: live chain satisfies pin", "(lineage sslcom-ecc-2022)"],
     ["FAIL", "NOT OBSERVED", "SHORTENED", "presented but not pinned", "note:"]),
    ("cloudflare-dns.com SHORTENED chain: the SSOT says the root is presented, the wire has "
     "leaf + issuing CA only -> FAIL",
     "cloudflare-dns.com", entry("cloudflare-dns.com"), CLOUDFLARE_CHAIN[:2], True,
     ["ok    cloudflare-dns.com: live chain satisfies pin", "(lineage sslcom-ecc-2022)",
      "FAIL  cloudflare-dns.com", "SHORTENED chain", "no active-root pin"], []),
    ("the chain served until 2026-12-17 turns up again -> clients still connect (its pins are "
     "kept) but the flags are stale -> FAIL, re-measure",
     "cloudflare-dns.com", entry("cloudflare-dns.com"), CLOUDFLARE_CHAIN_UNTIL_2026_12_17, True,
     ["ok    cloudflare-dns.com: live chain satisfies pin " + CF_ECC_R2["hash"],
      "(lineage sslcom-ecc)", "FAIL  cloudflare-dns.com: presented pin " + CF_ECC_R2["hash"],
      "is marked in_live_chain: false", "SHORTENED chain",
      "NOT OBSERVED from this vantage point: lineage(s) sslcom-ecc-2022"],
     ["CANNOT CONNECT"]),
    ("birdo.app WE1 chain, root cross-signed -> ok (the other shape the self-signed test failed)",
     "birdo.app", entry("birdo.app"), BIRDO_CHAIN, False,
     ["ok    birdo.app: live chain satisfies pin", "(lineage gts-r4)"], ["FAIL", "SHORTENED"]),
    ("chain matches only pins the SSOT marks dormant -> FAIL (the flag check 2b trusted is wrong)",
     "dns.google", entry("dns.google", mark_gts_r1_dormant), GOOGLE_R1_CHAIN, True,
     ["FAIL  dns.google: presented pin", "is marked in_live_chain: false"], []),
    ("SHORTENED chain: SSOT says the root is presented, the wire has leaf + WR2 only -> FAIL",
     "dns.google", entry("dns.google"), GOOGLE_R1_CHAIN[:2], True,
     ["FAIL  dns.google", "SHORTENED chain", "no active-root pin"], []),
    ("chain matching no pin at all -> FAIL, clients CANNOT CONNECT",
     "dns.google", entry("dns.google"),
     [row(LEAF_GOOGLE_R1, "CN=dns.google", "CN=Other"), row(UNPINNED, "CN=Other", "CN=Other Root")],
     True, ["FAIL  dns.google: NO pinned SPKI is present", "CANNOT CONNECT"], []),
    ("one chain whose pins the SSOT files under two lineages -> FAIL (labels wrong, 2b over-counts)",
     "dns.google", entry("dns.google"),
     [row(LEAF_GOOGLE_R1, "CN=dns.google", "CN=WR2"), row(WR2, "CN=WR2", "CN=GTS Root R1"),
      row(R4, "CN=GTS Root R4", "CN=GlobalSign Root CA")],
     True, ["FAIL  dns.google", "2 different lineages"], []),
    ("a root the SSOT marks dormant turns up on the wire -> FAIL: the flag (and the waiver's "
     "matchable_pins) are stale, re-measure",
     "cloudflare-dns.com", entry("cloudflare-dns.com"),
     CLOUDFLARE_CHAIN + [row(CF_ROOT, "CN=SSL.com Root Certification Authority ECC",
                             "CN=SSL.com Root Certification Authority ECC")],
     True, ["ok    cloudflare-dns.com: live chain satisfies pin",
            "FAIL  cloudflare-dns.com: presented pin " + CF_ROOT["hash"],
            "is marked in_live_chain: false",
            "presented 4 certificate(s); chain_shape.presented lists 3"], []),
]


# ------------------------------------------------- check 2c: retired pins
#
# cert_pins_retired.py reads RAW text, comments included, so a fixture here is a
# {path: text} map rather than a mutated SSOT. The first case is the committed
# tree itself; the rest paste a retired hash back the ways it would realistically
# survive - a comment, a test const, a doc - plus the one place a hash retired
# for one host is still legitimate for another.
NL = chr(10)
TREE = retired.collect(ROOT)
DOH_RS = "src-tauri/src/vpn/doh.rs"
CERT_PIN_RS = "src-tauri/src/api/cert_pin.rs"


def removed_hash(label_prefix, host=None):
    """A hash out of the SSOT's own _removed[]; still nothing written down here."""
    found = [r for r in BASE["_removed"]
             if r.get("was_labelled", "").startswith(label_prefix)
             and (host is None or r.get("host") == host)]
    if len(found) != 1:
        raise AssertionError("expected exactly one _removed record labelled %r "
                             "(host=%r), found %d" % (label_prefix, host, len(found)))
    return found[0]["hash"]


def tree_with(path, addition):
    t = dict(TREE)
    t[path] = t.get(path, "") + addition
    return t


# WR3: retired for dns.google and pinned for no host -> rule R1, forbidden
# repo-wide. (WR1 until 2026-12-11, when cloudflare-dns.com pinned WR1 as a
# dormant CT-logged issuer: a hash pinned for any host is not R1's.)
WR3 = removed_hash("WR3", host="dns.google")
assert WR3 not in {p["hash"] for e in COMMITTED["hosts"].values() for p in e["pins"]}, (
    "the R1 example must be pinned for no host")
# WE1: retired for dns.google, still the live birdo.app intermediate -> rule R2,
# forbidden in a file that enforces dns.google and untouched where it is live.
# Since 2026-12-11 doh.rs also pins WE1 for cloudflare-dns.com, so no real file
# here enforces dns.google alone: R2_DOC puts the fixture's WE1 record back and
# has dns.google enforced by DNS_GOOGLE_PINS, a dns.google-only pin file the
# cases supply.
WE1_RECORD = next(copy.deepcopy(r) for r in _FIXTURE["_removed"]
                  if r.get("host") == "dns.google" and r["was_labelled"].startswith("WE1"))
WE1_RETIRED = WE1_RECORD["hash"]
WE1_LIVE = pin("birdo.app", lineage="gts-r4", role="active-intermediate")["hash"]
assert WE1_RETIRED == WE1_LIVE, (
    "this fixture exists because WE1 is retired for dns.google AND live for "
    "birdo.app; if that stops being true, rewrite it rather than deleting it")
DNS_GOOGLE_PINS = "src-tauri/src/vpn/doh_dns_google.rs"
R2_DOC = copy.deepcopy(BASE)
R2_DOC["hosts"]["dns.google"]["enforced_by"] = ["birdo-client-desktop:" + DNS_GOOGLE_PINS]
R2_DOC["_removed"].append(WE1_RECORD)
R2_CASES = ("WE1_BACK_IN_A_DNS_GOOGLE_PIN_FILE", "WE1_STAYS_IN_THE_API_FILE")

RETIRED_CASES = [
    # name, files, want_failed, needles, forbidden
    ("COMMITTED_TREE", TREE, False,
     ["ok    2c: no retired pin survives outside the SSOT"], ["FAIL"]),

    ("SIBLING_IN_A_COMMENT",
     tree_with(DOH_RS, NL + '// kept for reference: "' + WR3 + '"' + NL),
     True, ["FAIL  2c: " + DOH_RS, "carries RETIRED pin",
            "Never measured serving dns.google"], []),

    # The exact shape that survived on this branch: not a pin declaration, a
    # test fixture. Check 2 strips comments and reads only the pin array, so it
    # cannot see this; 2c must.
    ("SIBLING_IN_A_TEST_FIXTURE",
     tree_with(DOH_RS, NL + '#[cfg(test)]' + NL +
               'const SIBLINGS: &[&str] = &["' + WR3 + '"];' + NL),
     True, ["FAIL  2c: " + DOH_RS, "carries RETIRED pin"], []),

    # R1 is repo-wide, not pin-site-scoped: a hash retired outright has no home
    # here at all, including a doc that only quotes it.
    ("SIBLING_IN_A_DOC",
     tree_with("SECURITY.md", NL + "We used to pin `" + WR3 + "`." + NL),
     True, ["FAIL  2c: SECURITY.md", "carries RETIRED pin"], []),

    # R2 (on R2_DOC): forbidden in the file the SSOT's enforced_by calls a
    # dns.google pin site, even though the hash is a live pin somewhere else.
    ("WE1_BACK_IN_A_DNS_GOOGLE_PIN_FILE",
     tree_with(DNS_GOOGLE_PINS, NL + '// "' + WE1_RETIRED + '", // WE1' + NL),
     True, ["FAIL  2c: " + DNS_GOOGLE_PINS, "retired for dns.google",
            "enforced_by names this file as a dns.google pin site"], []),

    # ...and untouched in the file that pins birdo.app, where it is live, and in
    # doh.rs, where cloudflare-dns.com pins it. A rule that simply grepped every
    # _removed hash would brick both pin sets; this is the case that says it
    # must not.
    ("WE1_STAYS_IN_THE_API_FILE", tree_with(DNS_GOOGLE_PINS, ""), False,
     ["ok    2c:"], ["FAIL  2c: " + CERT_PIN_RS, "FAIL  2c: " + DOH_RS]),

    # Degrade honestly: an SSOT with nothing retired must say so, not print a
    # green line that reads like coverage.
    ("NO_RETIRED_RECORDS", TREE, False,
     ["ok    2c: the SSOT records no retired pins"], ["FAIL"]),

    # Against the COMMITTED SSOT, not BASE: dns.google is gone and its WR2 is
    # recorded in _removed with no host, so R1 forbids it repo-wide. This is
    # what recording a retired host's pins buys over simply deleting them.
    ("RETIRED_HOST_PIN_IN_A_DOC",
     tree_with("SECURITY.md", NL + "Desktop <=1.4.45 pinned `" + WR2["hash"] + "`." + NL),
     True, ["FAIL  2c: SECURITY.md", "carries RETIRED pin", "Retired with host dns.google"], []),
]


def run():
    passed = failed = 0

    def report(name, problems, text):
        nonlocal passed, failed
        if problems:
            failed += 1
            print("FAIL  %s: %s" % (name, "; ".join(problems)))
            for line in text.rstrip().splitlines()[-12:]:
                print("      | " + line)
        else:
            passed += 1
            print("ok    %s" % name)

    print("== check 2b (cert_pins_lineages.py) against %d fixtures ==" % len(LINEAGE_CASES))
    for name, mutate, want_failed, needles, forbidden in LINEAGE_CASES:
        doc = mutate(copy.deepcopy(BASE))
        got_failed, lines = lineages.check(doc, today=TODAY)
        text = "\n".join(lines)
        problems = []
        if got_failed != want_failed:
            problems.append("failed=%r, expected %r" % (got_failed, want_failed))
        problems += ["output lacks %r" % n for n in needles if n not in text]
        problems += ["output unexpectedly contains %r" % n for n in forbidden if n in text]
        report(name, problems, text)

    print()
    print("== check 3 (cert_pins_live_chain.py) against %d measured or mutated chains =="
          % len(LIVE_CASES))
    for name, host, e, observed, want_failed, needles, forbidden in LIVE_CASES:
        got_failed, lines = live_chain.analyse(e, host, observed)
        text = "\n".join(lines)
        problems = []
        if got_failed != want_failed:
            problems.append("failed=%r, expected %r" % (got_failed, want_failed))
        problems += ["output lacks %r" % n for n in needles if n not in text]
        problems += ["output unexpectedly contains %r" % n for n in forbidden if n in text]
        report(name, problems, text)

    print()
    print("== check 2c (cert_pins_retired.py) against %d trees ==" % len(RETIRED_CASES))
    for name, files, want_failed, needles, forbidden in RETIRED_CASES:
        doc = copy.deepcopy(BASE)
        if name == "NO_RETIRED_RECORDS":
            doc["_removed"] = []
        elif name in R2_CASES:
            doc = copy.deepcopy(R2_DOC)
        elif name == "RETIRED_HOST_PIN_IN_A_DOC":
            doc = copy.deepcopy(COMMITTED)
        got_failed, lines = retired.scan(doc, files)
        text = chr(10).join(lines)
        problems = []
        if got_failed != want_failed:
            problems.append("failed=%r, expected %r" % (got_failed, want_failed))
        problems += ["output lacks %r" % n for n in needles if n not in text]
        problems += ["output unexpectedly contains %r" % n for n in forbidden if n in text]
        report(name, problems, text)

    print()
    print("test_check_cert_pins: %d passed, %d failed" % (passed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(run())
