#!/usr/bin/env python3
"""Self-test for scripts/extract-acvp-ml-kem-1024.py (ACVP-EXTRACT-MISSING-FIELD-FAILS).

An upstream test that lacks a field the fixture keeps must fail the run, with
a message that names the field and the test's tcId.

The extractor pins the sha256 of NIST's two files, so at the pinned commit no
field can go missing. It can at the next pin move: a newer ACVP-Server commit
where NIST dropped or renamed a field. The extractor used to keep only the
fields a test had (`if k in t`), so it would have written those tests without
the field and exited 0. birdo_pq_acvp.rs would then fail far from the cause,
or, for a field it reads only for a message (the key checks' `reason`), not at
all.

Each case is a pair of small synthetic upstream files, and the extractor's
pins are moved to them, as a pin move would do. Nothing is downloaded and no
real vector is needed.

Run from the repo root (CI: .github/workflows/tests.yml, cross-check, Linux):

    python3 -I scripts/test_extract_acvp_ml_kem_1024.py
"""
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

# Loading the extractor as a module must not leave a __pycache__ in scripts/.
sys.dont_write_bytecode = True

EXTRACTOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "extract-acvp-ml-kem-1024.py")

# Loads the extractor, moves its pins to the given files and runs its main() in
# a process of its own: the exit code, stdout and stderr are what a
# regeneration sees.
DRIVER = (
    "import importlib.util, json, sys\n"
    "spec = importlib.util.spec_from_file_location('extractor', sys.argv[1])\n"
    "m = importlib.util.module_from_spec(spec)\n"
    "spec.loader.exec_module(m)\n"
    "m.UPSTREAM_SHA256 = json.loads(sys.argv[2])\n"
    "m.main(sys.argv[3], sys.argv[4])\n"
)


def load_extractor():
    spec = importlib.util.spec_from_file_location("extractor", EXTRACTOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


X = load_extractor()
# The test in each kept group that the missing-field cases take a field from.
VICTIM = 1


def name(function):
    """The function name the fixture uses (keyGen groups have none upstream)."""
    return function or "keyGen"


def value(field, tc_id):
    if field == "tcId":
        return tc_id
    if field == "testPassed":
        return tc_id % 2 == 0
    if field == "reason":
        return "synthetic"
    return format(tc_id, "02x") * 4


def tests_with(fields, first_tc_id):
    tests = []
    for tc_id in range(first_tc_id, first_tc_id + 3):
        t = {field: value(field, tc_id) for field in fields}
        t["notKept"] = "an upstream field the fixture does not keep"
        tests.append(t)
    return tests


def upstream_docs():
    """A keyGen and an encapDecap file shaped like NIST's: one ML-KEM-1024
    group per kept function, plus an ML-KEM-512 group (left out), whose test
    lacks fields."""
    docs = {}
    for mode in ("keyGen", "encapDecap"):
        groups = []
        for i, ((m, function), keep) in enumerate(sorted(X.KEEP.items(), key=lambda kv: (kv[0][0], kv[0][1] or ""))):
            if m != mode:
                continue
            group = {
                "tgId": i + 1,
                "testType": "AFT" if name(function) in ("keyGen", "encapsulation") else "VAL",
                "parameterSet": X.PARAMETER_SET,
                "tests": tests_with(keep, 100 * (i + 1)),
            }
            if function is not None:
                group["function"] = function
            groups.append(group)
        groups.append({
            "tgId": 91,
            "testType": "AFT",
            "parameterSet": "ML-KEM-512",
            "tests": [{"tcId": 910}],
        })
        if mode == "encapDecap":
            groups[-1]["function"] = "encapsulation"
        docs[mode] = {
            "vsId": 0,
            "algorithm": "ML-KEM",
            "mode": mode,
            "revision": "FIPS203",
            "isSample": True,
            "testGroups": groups,
        }
    return docs


def kept_group(docs, mode, function):
    for group in docs[mode]["testGroups"]:
        if group["parameterSet"] == X.PARAMETER_SET and group.get("function") == function:
            return group
    raise AssertionError("no %s group in the synthetic %s file" % (name(function), mode))


def run_extractor(docs):
    pins = {}
    with tempfile.TemporaryDirectory() as d:
        paths = []
        for mode in ("keyGen", "encapDecap"):
            raw = json.dumps(docs[mode], indent=1).encode("ascii")
            path = os.path.join(d, "ML-KEM-%s-FIPS203.json" % mode)
            with open(path, "wb") as f:
                f.write(raw)
            pins[mode] = hashlib.sha256(raw).hexdigest()
            paths.append(path)
        p = subprocess.run(
            [sys.executable, "-I", "-B", "-c", DRIVER, EXTRACTOR, json.dumps(pins)] + paths,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
    return p.returncode, p.stdout.decode("ascii", "replace"), p.stderr.decode("ascii", "replace")


class CompleteFiles(unittest.TestCase):
    def test_complete_files_are_extracted_with_the_kept_fields_only(self):
        rc, out, err = run_extractor(upstream_docs())
        self.assertEqual(rc, 0, "complete files were refused: " + err)
        self.assertEqual(err, "")
        fixture = json.loads(out)
        self.assertEqual(
            sorted((g["mode"], g["function"]) for g in fixture["groups"]),
            sorted((mode, name(function)) for mode, function in X.KEEP),
        )
        keep_by_name = {(mode, name(function)): keep for (mode, function), keep in X.KEEP.items()}
        for group in fixture["groups"]:
            keep = keep_by_name[(group["mode"], group["function"])]
            self.assertEqual(len(group["tests"]), 3)
            for t in group["tests"]:
                self.assertEqual(list(t), keep)


class MissingKeptField(unittest.TestCase):
    def check_refused(self, mode, function, field):
        docs = upstream_docs()
        victim = kept_group(docs, mode, function)["tests"][VICTIM]
        tc_id = victim["tcId"]
        del victim[field]
        rc, out, err = run_extractor(docs)
        if rc == 0:
            written = [t for g in json.loads(out)["groups"] if g["function"] == name(function) for t in g["tests"]]
            self.fail(
                "exit 0: %s test %d of %d was written without %r (keys %s), not refused"
                % (name(function), VICTIM + 1, len(written), field, sorted(written[VICTIM]))
            )
        self.assertEqual(rc, 1, err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "", "nothing may be written when the run fails")
        self.assertIn(repr(field), err)
        self.assertIn(name(function), err)
        if field == "tcId":
            self.assertIn("test %d" % (VICTIM + 1), err)
        else:
            self.assertIn("tcId %d" % tc_id, err)


def add_cases():
    for (mode, function), keep in sorted(X.KEEP.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        for field in keep:
            def case(self, mode=mode, function=function, field=field):
                self.check_refused(mode, function, field)
            test_name = "test_%s_without_%s_is_refused" % (name(function), field)
            case.__name__ = test_name
            setattr(MissingKeptField, test_name, case)


add_cases()

if __name__ == "__main__":
    unittest.main(verbosity=2)
