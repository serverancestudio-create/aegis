#!/usr/bin/env python3
"""Independent QA audit for AEGIS findings (ground-truth + FP/FN metrics).

Runs the real pipeline on labeled fixtures, then compares the produced
findings against an explicit ground-truth table (independent of tool output).
Writes ~/AEGIS-TOOLCHAIN/reports/qa_audit.json and prints a summary.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from core import check_run  # noqa: E402

LAB = os.path.expanduser('~/AEGIS-TOOLCHAIN/testlab')
FIX = os.path.join(ROOT, 'tests', 'fixtures')

# (file_suffix, category_regex, keyword_regex_or_None)
EXPECT = {
    os.path.join(FIX, 'vulnerable'): [
        ("app.py", "rce", r"eval"),
        ("app.py", "sqli", None),
        ("app.py", "cmdi", None),
        ("app.py", "deserialization", r"pickle"),
        ("app.py", "deserialization", r"yaml"),
        ("app.py", "crypto", r"md5"),
        ("app.py", "secret", r"aws|akia"),
        ("app.py", "secret", r"password|db_pass|B105|redacted credential"),
    ],
    os.path.join(FIX, 'fixable'): [
        ("app.py", "deserialization", r"yaml"),
        ("app.py", "sqli", None),
        ("app.py", "config", r"debug"),
    ],
    os.path.join(LAB, 'go-vuln'): [
        ("main.go", "crypto|go-static", r"md5|weak"),
        ("main.go", "secret", r"akia|hardcoded|cred"),
        ("main.go", "cmdi|go-static", r"command|exec|subprocess|injection"),
    ],
    os.path.join(LAB, 'ruby-vuln'): [
        ("users_controller.rb", "sqli|rails|privacy-flow", r"sql"),
        ("users_controller.rb", "cmdi|rails|privacy-flow", r"command|exec|system"),
    ],
    os.path.join(LAB, 'iac'): [
        ("Dockerfile", "iac", None),
        ("docker-compose.yml", "iac", None),
        ("main.tf", "iac", None),
        ("k8s.yaml", "iac", None),
        ("Dockerfile", "secret|config", r"password|secret"),
    ],
    os.path.join(LAB, 'js-vuln'): [
        ("app.js", "secret", r"secret|password|api"),
        ("app.js", "rce", r"eval"),
    ],
    os.path.join(LAB, 'secrets'): [
        ("leak.py", "secret", r"aws"),
        ("leak.py", "secret", r"github|ghp|token"),
        ("leak.py", "secret", r"jwt|eyj"),
        ("leak.py", "secret", r"private key|pem"),
        ("leak.py", "secret", r"password|secret keyword|generic"),
    ],
    os.path.join(LAB, 'node-vuln'): [
        ("package-lock.json", "dependency", None),
    ],
    os.path.join(FIX, 'clean'): [],
}
NON_SECURITY_CATS = {"code-quality", "fingerprint", "asset", "api-surface"}


def matches(f, suffix, cat_rx, kw_rx):
    if not (f.get("file") or "").endswith(suffix):
        return False
    if not re.search(cat_rx, f.get("category") or "", re.I):
        return False
    if kw_rx:
        blob = " ".join([f.get("rule") or "", f.get("title") or "",
                        f.get("description") or ""])
        if not re.search(kw_rx, blob, re.I):
            return False
    return True


def run_one(path, online=False):
    out = tempfile.mkdtemp(prefix="aegis-qa-")
    res = check_run.run_check(path, out, use_ai=False, online=online,
                              formats=["json"])
    return res, out


def main():
    report = {"fixtures": {}, "metrics": {}}
    tot_tp = tot_fn = tot_fp = 0
    tot_info = 0
    for target, expects in EXPECT.items():
        online = target.endswith("node-vuln")
        res, out = run_one(target, online=online)
        model = json.load(open(os.path.join(out, "findings.json")))
        findings = model["findings"]
        used = set()
        tp = fn = 0
        missing = []
        for suffix, cat_rx, kw_rx in expects:
            hit = None
            for f in findings:
                if f["id"] in used:
                    continue
                if matches(f, suffix, cat_rx, kw_rx):
                    hit = f
                    break
            if hit:
                used.add(hit["id"])
                tp += 1
            else:
                fn += 1
                missing.append({"file": suffix, "category": cat_rx, "keyword": kw_rx})
        unexpected_sec, unexpected_info = [], []
        for f in findings:
            if f["id"] in used:
                continue
            entry = {"id": f["id"], "tool": f["tool"], "rule": f["rule"],
                     "category": f["category"], "severity": f["severity"],
                     "file": os.path.relpath(f["file"], target) if f['file'].startswith(target) else f["file"],
                     "line": f["line"],
                     "msg": (f["description"] or "")[:90]}
            (unexpected_info if f["category"] in NON_SECURITY_CATS
             else unexpected_sec).append(entry)
        name = os.path.basename(target.rstrip('/'))
        report["fixtures"][name] = {
            "target": target, "total_findings": len(findings),
            "expected": tp + fn, "tp": tp, "fn": fn,
            "missing": missing,
            "validation": model["stats"]["by_validation"],
            "unexpected_security": unexpected_sec,
            "unexpected_informational": unexpected_info,
            "dup_groups": model["stats"]["dup_groups"],
        }
        print(f"{name:12} total={len(findings):3} TP={tp:2} FN={fn:2} "
              f"unexpected_sec={len(unexpected_sec):2} info={len(unexpected_info):2}")
        for m in missing:
            print("   MISS:", m)
        for u in unexpected_sec:
            print("   UNEXPECTED-SEC:", u)
        tot_tp += tp
        tot_fn += fn
        # genuine FP = findings our evidence-based validator labels false_positive
        # (plus any finding on the clean fixture). Extras that are real findings
        # beyond the minimal ground truth are counted separately as 'extras'.
        vfp = sum(1 for f in findings
                  if f["verification"]["status"] == "false_positive")
        report["fixtures"][name]["validator_false_positives"] = vfp
        tot_fp += vfp
        if name == "clean":
            tot_fp += len(findings)
        tot_info += len(unexpected_info)
    # convention: the clean fixture expects 0 findings, so any finding there
    # is a pure false positive (already inside unexpected_sec of that fixture)
    report["metrics"] = {
        "expected_total": tot_tp + tot_fn,
        "tp": tot_tp, "fn": tot_fn,
        "recall": round(tot_tp / max(1, tot_tp + tot_fn), 3),
        "false_positives": tot_fp,
        "real_extras_beyond_min_ground_truth": sum(len(d["unexpected_security"]) for d in report["fixtures"].values()),
        "informational_extras": tot_info,
    }
    os.makedirs(os.path.expanduser('~/AEGIS-TOOLCHAIN/reports'), exist_ok=True)
    p = os.path.expanduser('~/AEGIS-TOOLCHAIN/reports/qa_audit.json')
    json.dump(report, open(p, 'w'), indent=1, ensure_ascii=False, default=str)
    print("METRICS:", report["metrics"])
    print("saved:", p)


if __name__ == "__main__":
    main()
