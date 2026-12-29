#!/usr/bin/env python3
# Copyright (c) 2026 TUM Trust Security. All rights reserved.
# Copyright (c) 2026 Pasit Boonpanase and Patchanon Wongtangton. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0 (AGPL-3.0-or-later). See LICENSE in the project root for license information.
"""Write proof-manifest.json for a release from the test results (.trx) of the same workflow run.

Every claim names the test classes behind it. The script fails, and so does the release, when a claim has a failed
test or no passing test, so the file never states something this run did not check.

  python scripts/proof-manifest.py <results-dir> <output.json>   (env: SEMVER, GITHUB_SHA, GITHUB_RUN_ID, ...)
  python scripts/proof-manifest.py --self-test
"""
import collections
import glob
import json
import os
import sys
import tempfile
import xml.etree.ElementTree as ET

NS = {"t": "http://microsoft.com/schemas/VisualStudio/TeamTest/2010"}

# id: (what the tests show, "Class" or "Class.Method" entries)
CLAIMS = {
    "sigmahq-compatibility": ("SigmaHQ rule compatibility and external rule validation",
                              ["SigmaHqCompatFixesTests", "SigmaExternalRuleLoaderTests"]),
    "yara": ("YARA scan results become findings (in-process tests)", ["YaraFimScannerTests", "AgentYaraScannerTests"]),
    "suricata": ("Suricata EVE events are decoded (in-process tests)", ["SuricataEveDecoderTests", "SuricataEvePackTests"]),
    "falco": ("Falco alerts and rules are read (in-process tests)", ["FalcoAlertReaderTests", "FalcoRuleAdapterTests"]),
    "protected-rule-groups": ("TC-C02d: protected rule groups need the purple:operate permission",
                              ["SigmaLogsourceRoutingTests.Api_SigmaRuleGroups_GetAndToggle_RespectsPermissionsAndGroups"]),
    "worm-tamper-detection": ("Changing a sealed ledger entry on disk is detected",
                              ["TumLogEngineTests.TamperProofLogChain_SurvivesRestart_AndDetectsTamperingOnDisk",
                               "TumLogEngineTests.TamperProofLogChain_DetectsDeletedEntryOrDeletedLedgerFile",
                               "TamperProofLogChainBoundedWindowTests"]),
}


def read_results(folder):
    """[(Class, Method, outcome)] from every .trx file in the folder."""
    rows = []
    for path in glob.glob(os.path.join(folder, "**", "*.trx"), recursive=True):
        root = ET.parse(path).getroot()
        methods = {}
        for test in root.iterfind(".//t:UnitTest", NS):
            method = test.find("t:TestMethod", NS)
            # A nested class is written Outer+Inner; a theory's name carries its arguments.
            cls = method.get("className").split(",")[0].split(".")[-1].split("+")[0]
            methods[test.get("id")] = (cls, method.get("name").split("(")[0].split(".")[-1])
        for result in root.iterfind(".//t:UnitTestResult", NS):
            rows.append((*methods[result.get("testId")], result.get("outcome")))
    return rows


def count(rows):
    outcomes = collections.Counter(outcome for _, _, outcome in rows)
    passed, skipped = outcomes.pop("Passed", 0), outcomes.pop("NotExecuted", 0)
    return {"passed": passed, "failed": sum(outcomes.values()), "skipped": skipped}


def build(rows, env):
    problems, claims = [], []
    for claim, (title, tests) in CLAIMS.items():
        for test in tests:
            counts = count([r for r in rows if test in (r[0], f"{r[0]}.{r[1]}")])
            if counts["failed"] or not counts["passed"]:
                problems.append(f"{claim}: {test} has {counts}")
        counts = count([r for r in rows if r[0] in tests or f"{r[0]}.{r[1]}" in tests])
        claims.append({"id": claim, "title": title, "status": "CI-VERIFIED", "tests": tests, **counts})
    total = count(rows)
    if total["failed"]:
        problems.append(f"the test run has {total['failed']} failed tests")
    repo = f"{env['GITHUB_SERVER_URL']}/{env['GITHUB_REPOSITORY']}"
    return {
        "schemaVersion": 1,
        "version": env["SEMVER"],
        "commit": env["GITHUB_SHA"],
        "runUrl": f"{repo}/actions/runs/{env['GITHUB_RUN_ID']}",
        "allTests": total,
        "claims": claims,
    }, problems


def self_test():
    env = {"SEMVER": "1.2.3", "GITHUB_SHA": "abc", "GITHUB_RUN_ID": "7",
           "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "o/r"}
    good = [(*(t.split(".") + ["Any"])[:2], "Passed") for _, tests in CLAIMS.values() for t in tests]
    manifest, problems = build(good + [("Other", "X", "NotExecuted")], env)
    assert not problems, problems
    assert manifest["runUrl"] == "https://github.com/o/r/actions/runs/7"
    assert manifest["allTests"] == {"passed": len(good), "failed": 0, "skipped": 1}
    assert build(good[1:], env)[1], "a claim without a passing test must be refused"
    assert build(good + [(good[0][0], "Y", "Failed")], env)[1], "a failed test must be refused"
    assert build(good + [("Other", "Y", "Timeout")], env)[1], "any other outcome counts as failed"
    trx = f'''<TestRun xmlns="{NS['t']}"><Results><UnitTestResult testId="1" outcome="Passed"/></Results>
      <TestDefinitions><UnitTest id="1"><TestMethod className="A.B.Outer+Inner" name="A.B.Outer.M(x: 1.5)"/></UnitTest>
      </TestDefinitions></TestRun>'''
    with tempfile.TemporaryDirectory() as folder:
        with open(os.path.join(folder, "a.trx"), "w", encoding="utf-8") as f:
            f.write(trx)
        assert read_results(folder) == [("Outer", "M", "Passed")], read_results(folder)
    print("proof-manifest self-test passed")


def main():
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    manifest, problems = build(read_results(sys.argv[1]), os.environ)
    if problems:
        sys.exit("No proof manifest written:\n  " + "\n  ".join(problems))
    with open(sys.argv[2], "w", encoding="utf-8", newline="\n") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
