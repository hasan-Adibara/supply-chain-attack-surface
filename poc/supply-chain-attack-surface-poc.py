# LAB-ONLY: audits the supply-chain surface of repos and package inventories
# YOU control. Offline mode reads local fixture files only. Live mode performs
# unauthenticated GET requests against public package registries (PyPI) for
# package names you supply -- the same query a pip install performs. Never
# run it against packages you do not own the context for, and NEVER publish
# anything to a registry as part of testing.
#
# What it proves (defensive artifact -- the POC is the audit method):
#   1. Dependency confusion is checkable offline: an internal-only package
#      name that is NOT yet registered on the public registry is an open
#      squatting candidate -- anyone can register it and ship attacker code
#      into your CI. The fix (reserve the names) costs minutes.
#   2. CI credential exposure is pattern-checkable: pull_request_target on
#      checkout of untrusted forks, broad-scope PATs in env, unpinned
#      third-party actions -- the three patterns behind most pipeline
#      takeover findings.
#   3. Version pinning drift: requirements without exact pins resolve to
#      attacker-chosen code at build time, which is the whole game.
#
# Expected output shape:
#   [name ] internal-asset-mapper   NOT on PyPI   -> SQUAT RISK (reserve now)
#   [name ] requests               on PyPI        -> ok (public dep)
#   [ci   ] deploy.yml             FAIL: pull_request_target + untrusted ref
#   [ci   ] deploy.yml             WARN: env contains a *_TOKEN secret
#   [pins ] 2 of 6 requirements unpinned -> attacker-chosen resolution
#
# Run: python supply-chain-attack-surface-poc.py            (fixture audit)
#      python supply-chain-attack-surface-poc.py --live     (query PyPI too)

import argparse
import csv
import json
import os
import re
import urllib.request

# --- Fixtures -------------------------------------------------------------

REQS = [
    # name, pinned_version ("-" = unpinned)
    ["requests", "2.31.0"],
    ["flask", "3.0.0"],
    ["internal-asset-mapper", "-"],
    ["corp-deploy-tools", "1.4.2"],
    ["yamlloader", "-"],
    ["internal-metrics-client", "-"],
]

WORKFLOW_FIXTURE = {
    "deploy.yml": """
name: deploy
on:
  pull_request_target:
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.ref }}
      - run: npm install
    env:
      DEPLOY_TOKEN: ${{ secrets.DEPLOY_PAT }}
""",
    "test.yml": """
name: test
on: [pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: pytest
""",
}


def write_fixtures():
    if not os.path.exists("requirements_fixture.csv"):
        with open("requirements_fixture.csv", "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["name", "pinned"])
            w.writerows(REQS)
    os.makedirs("workflows_fixture", exist_ok=True)
    for name, content in WORKFLOW_FIXTURE.items():
        with open(os.path.join("workflows_fixture", name), "w") as fh:
            fh.write(content)


def pypi_has(name, timeout=5):
    """Unauthenticated registry metadata query -- the same call pip makes."""
    try:
        with urllib.request.urlopen(
                "https://pypi.org/pypi/%s/json" % name, timeout=timeout) as r:
            return r.status == 200
    except Exception:
        return False


def check_names(names, live):
    squat = 0
    for name, _ in names:
        if not live:
            # Fixture knowledge: the two internal-* names are unregistered.
            on_pypi = name.startswith("internal-") is False
        else:
            on_pypi = pypi_has(name)
        if on_pypi:
            print("[name ] %-24s on PyPI     -> ok (public dep)" % name)
        else:
            squat += 1
            print("[name ] %-24s NOT on PyPI  -> SQUAT RISK (reserve now)"
                  % name)
    return squat


def check_workflows(wf_dir):
    findings = 0
    for fname in sorted(os.listdir(wf_dir)):
        path = os.path.join(wf_dir, fname)
        with open(path) as fh:
            text = fh.read()
        problems = []
        if "pull_request_target" in text and "head.ref" in text:
            problems.append("FAIL: pull_request_target + untrusted head ref "
                            "(fork code runs with repo secrets)")
        elif "pull_request_target" in text:
            problems.append("WARN: pull_request_target present -- verify the "
                            "checkout ref is trusted")
        m = re.findall(r"secrets\.([A-Z_]+)", text)
        for secret in m:
            if "TOKEN" in secret or "PAT" in secret or "KEY" in secret:
                problems.append("WARN: env carries secret %s -- check scope "
                                "and whether the job needs it" % secret)
        for pin in re.findall(r"uses:\s*(\S+)@(\S+)", text):
            ref = pin[1]
            if ref.startswith("v") and ref.count(".") == 0:
                problems.append("WARN: action %s@%s pinned to tag only -- "
                                "pin to a full SHA" % (pin[0], ref))
        if not problems:
            print("[ci   ] %-14s ok" % fname)
        for p in problems:
            findings += 1
            print("[ci   ] %-14s %s" % (fname, p))
    return findings


def check_pins(rows):
    unpinned = [r[0] for r in rows if r[1] == "-"]
    print("[pins ] %d of %d requirements unpinned -> attacker-chosen "
          "resolution" % (len(unpinned), len(rows)))
    if unpinned:
        print("[pins ] unpinned: %s" % ", ".join(unpinned))
    return len(unpinned)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--live", action="store_true",
                    help="query pypi.org for each name (read-only GET)")
    ap.add_argument("--reqs", default="requirements_fixture.csv")
    ap.add_argument("--workflows", default="workflows_fixture")
    args = ap.parse_args()

    write_fixtures()
    with open(args.reqs, newline="") as fh:
        rows = list(csv.reader(fh))[1:]

    print("[audit] dependency inventory: %d packages" % len(rows))
    squat = check_names(rows, args.live)
    ci = check_workflows(args.workflows)
    pins = check_pins(rows)

    total = squat + ci + pins
    print("[verdict] %d finding(s): %d squat-risks, %d CI issues, "
          "%d unpinned" % (total, squat, ci, pins))
    if squat:
        print("[verdict] reserve the internal names on the public registry "
          "today -- the fix is two minutes and closes the whole class")


if __name__ == "__main__":
    main()
