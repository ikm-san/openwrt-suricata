#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the packaged rule profiles without fetching a ruleset."""
import collections
import csv
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
IPS = ROOT / "suricata-ips"
META = json.loads((ROOT / "profiles/profiles.json").read_text())


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def validate(path, counts=None):
    run = subprocess.run(["awk", "-v", "validate_only=1", "-f",
                          str(IPS / "files/select.awk"), str(path)],
                         env=dict(os.environ, LC_ALL="C"), capture_output=True, text=True)
    if counts is None:
        require(run.returncode != 0, "Malformed selection accepted")
    else:
        require(run.returncode == 0 and run.stdout.split() == list(map(str, counts)),
                "Rule selector and metadata disagree")


def profile(name, directory):
    selection = directory / "selection.tsv"
    rows = list(csv.reader(selection.read_text().splitlines(), delimiter="\t"))
    categories = dict(csv.reader((directory / "categories.tsv").read_text().splitlines(),
                                  delimiter="\t"))
    require(all(re.fullmatch("[0-9a-f]{64}", h) for h in categories.values()),
            "Missing category notice digest")
    require(len({r[0] for r in rows}) == len(rows), "Duplicate signature ID")
    for sid, category, action, rev, digest in rows:
        require(sid.isdecimal() and category in categories, "Unknown category or invalid ID")
        if action == "drop":
            require(rev.isdecimal() and re.fullmatch("[0-9a-f]{64}", digest),
                    "Blocking action needs a revision and a digest")
        else:
            require(action == "alert" and rev == digest == "-", "Unexpected action")
    actions = collections.Counter(r[2] for r in rows)
    record = META[name]
    require((len(rows), actions["drop"], actions["alert"]) ==
            (record["rules"], record["drop_rules"], record["alert_rules"]),
            "Profile counts disagree")
    validate(selection, (len(rows), actions["drop"]))
    with tempfile.TemporaryDirectory() as tmp:
        bad = Path(tmp) / "bad.tsv"
        first = "\t".join(rows[0]) + "\n"
        for example in (first + first, "bad\n", "2000001\temerging-dns\tdrop\t-\t-\n"):
            bad.write_text(example)
            validate(bad)
    print(f"{name} passed with {len(rows)} signatures and {actions['drop']} blocking entries")


def check_rule_options(selector):
    """Exercise option parsing and reject ambiguous identity or policy changes."""
    identity = "sid:2000001; rev:1;"
    valid = [
        identity,
        'msg:"lab; sample"; ' + identity,
        r'msg:"lab \"quoted; text\""; ' + identity,
        'msg:"sid:2000001; flowbits:set,x;"; ' + identity,
        'gid : 1; sid:2000001; rev \t: 1;',
        r'msg:"a\\b"; ' + identity + ' metadata: sample;',
        r'msg:"literal; x"; TestMode:enabled; ' + identity,
    ]
    invalid = [
        "sid:2000001;", "rev:1;", identity + " sid:2000001;",
        identity + " rev:2;", identity + " gid:2;", "gid;" + identity,
        "sid:2000001; rev:001b;", identity + ' msg:"open;',
        'msg:"one; two"; sid:2000001; rev:1', identity + " bypass;",
        "sid:2000001; gid:1; gid:1; rev:1;",
    ]
    denied = ("flowbits flowint xbits flowvar pktvar dataset datarep lua luajit "
              "bypass filestore requires replace noalert").split()
    invalid.extend(identity + " \t" + key + "  :sample;" for key in denied)
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        policy = work / "policy"
        policy.write_text("2000001\temerging-test\talert\t-\t-\n")
        category = work / "category"
        dest = work / "0.rules"
        args = ["awk", "-v", "category=emerging-test", "-v", f"outdir={work}",
                "-v", "expected_total=1", "-v", "expected_drops=0",
                "-v", "byte_limit=65536", "-f", str(selector), str(policy), str(category)]
        for number, body in enumerate(valid + invalid):
            line = f"alert ip any any -> any any ({body})\n"
            category.write_text(line)
            dest.unlink(missing_ok=True)
            run = subprocess.run(args, env=dict(os.environ, LC_ALL="C"),
                                 capture_output=True, text=True, timeout=5)
            if number < len(valid):
                require(run.returncode == 0 and dest.read_text() == "1\t" + line,
                        f"Selector changed valid test rule {number}")
            else:
                require(run.returncode != 0 and not dest.exists(),
                        f"Selector accepted invalid test rule {number}")
    print(f"Rule options passed with {len(valid)} positive and {len(invalid)} negative cases")


def check_order(selector):
    """Reopen output blocks and verify exact policy order and byte limits."""
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        policy = work / "selection.tsv"
        groups = {"emerging-alpha": [], "emerging-beta": []}
        rows, expected, pins = [], [], {}
        for index in range(259):
            sid = 2000001 + index
            rule = f'alert ip any any -> any any (msg:"Sample {index}"; sid:{sid}; rev:1;)'
            category = "emerging-alpha" if index % 2 else "emerging-beta"
            groups[category].append(rule)
            if index in (0, 127, 128, 255, 256, 258):
                digest = hashlib.sha256(rule.encode()).hexdigest()
                pins[digest] = rule
                action = f"drop\t1\t{digest}"
                expected.append("drop " + rule[6:])
            else:
                action = "alert\t-\t-"
                expected.append(rule)
            rows.append(f"{sid}\t{category}\t{action}\n")
        policy.write_text("".join(rows))
        drops = work / "drops.tsv"
        total = sum(len(rule) + 1 for group in groups.values() for rule in group)

        def run(limit, category=None, rules=None):
            args = ["awk", "-v", f"outdir={work}", "-v", f"dropfile={drops}",
                    "-v", f"expected_total={len(rows)}", "-v", f"expected_drops={len(pins)}",
                    "-v", f"byte_limit={limit}", "-v", f"category={category}" if category else "assemble=1",
                    "-f", str(selector), str(policy)]
            if rules:
                args.append(str(rules))
            return subprocess.run(args, env=dict(os.environ, LC_ALL="C"),
                                  capture_output=True, text=True, timeout=10)

        for category, rules in groups.items():
            src = work / category
            # Cross both block boundaries repeatedly, including the short final block.
            order = sorted(range(len(rules)), key=lambda i: (i % 64, i // 64))
            src.write_text("".join(rules[i] + "\n" for i in order))
            require(run(total, category, src).returncode == 0, "Category selection failed")
        result = run(total)
        require(result.returncode == 0 and result.stdout.splitlines() == expected,
                "The assembled policy differs from the selection")
        written = drops.read_text().splitlines()
        require(len(written) == len(pins) and dict(row.split("\t", 1) for row in written) == pins,
                "Incorrect blocking rule pins")
        require(run(total - 1).returncode != 0, "Exceeded rule byte budget")
        print("Rule ordering, block reuse, blocking pins and byte limits passed")


def check_queue():
    """Feed the actual watchdog helper one sample at a time, without privileges."""
    shell = """
set -eu
. "$1"
while read -r now peer depth kd ud seq sd; do
 if queue_progress "$now" "$peer" "$depth" "$kd" "$ud" "$seq" "$sd"; then
  echo ok
 else
  echo hold
 fi
done
"""
    def check(rows, holds=()):
        actual = subprocess.check_output(
            ["sh", "-c", shell, "watchdog", str(IPS / "files/common")],
            input="".join(" ".join(map(str, row)) + "\n" for row in rows), text=True)
        require(actual.splitlines() == ["hold" if i in holds else "ok" for i in range(len(rows))],
                "Unexpected queue watchdog result")

    def series(depth, packet, loss=None):
        return [(5*i, 71, depth(i), *(loss(i) if loss else (0, 0)), packet(i), 0)
                for i in range(10)]

    steady = series(lambda i: 100, lambda i: 1000 + 100*i)
    check(steady)
    check(series(lambda i: 100 + i % 3, lambda i: 1000 + 50*i))
    check(series(lambda i: 30-i, lambda i: 800))
    check(series(lambda i: 0, lambda i: 0))
    check(series(lambda i: 10, lambda i: (4294967000 + 100*i) % 4294967296))
    held = (6, 7, 8, 9)
    check(series(lambda i: i+1, lambda i: i+1), held)
    check(series(lambda i: 100, lambda i: 100, lambda i: (0, 0)), held)
    check(series(lambda i: 100, lambda i: 600-i), held)
    # Queue-full drops happen before ID allocation. Even after counting
    # every drop against the advance, there must be proven departures.
    check(series(lambda i: 1024, lambda i: 1000 + 100*i, lambda i: (i, 0)))
    check(series(lambda i: 1024, lambda i: 1000 + i, lambda i: (i, 0)), held)
    check(series(lambda i: 1024, lambda i: 1000, lambda i: (i, 0)), held)
    check(series(lambda i: 1024, lambda i: 1000 + 10*i,
                 lambda i: ((4294967294+i) % 4294967296, 0)))
    for index in (4, 6):
        check([(*row[:index], i, *row[index+1:]) for i, row in enumerate(steady)], held)
    check([(i, 71, 5, 0, 0, 100, 0) for i in (0, 29, 30, 31)] +
          [(32, 71, 5, 0, 0, 101, 0), (33, 71, 0, 0, 0, 101, 0)], (2, 3))
    check([(0, 71, 1, 0, 0, 10, 0), (29, 72, 1, 0, 0, 1, 0),
           (30, 72, 1, 0, 0, 1, 0), (59, 72, 1, 0, 0, 1, 0)], (3,))
    check([(0, 71, 1, 0, 0, n, 0) for n in ("bad", -1, "012", 4294967296)], range(4))
    print("Queue progress, loss, wrap, timeout, restart and recovery checks passed")


def main():
    check_queue()
    require("  fail-open: no" in (IPS / "files/render").read_text(),
            "A saturated inspection queue must not accept unchecked traffic")
    require("counter queue num %s bypass" in (IPS / "files/prepare").read_text(),
            "Preserve recovery when no listener is present")
    check_order(IPS / "files/select.awk")
    check_rule_options(IPS / "files/select.awk")
    require(META["fresh_install_enabled"] is False, "Unexpected startup setting")
    for cfg in (ROOT / "suricata/files/suricata.config", IPS / "files/config"):
        require(re.findall(r"^\s*option\s+enabled\s+['\"]?([01])", cfg.read_text(), re.M)
                == ["0"], "Protection must be disabled on first install")
    for name, directory in (("default", IPS / "policy"), ("extended", IPS / "extended")):
        profile(name, directory)
    notices = IPS / "licenses/et-open"
    value = (IPS / "policy/source-notices.sha256").read_text().strip()
    both = (notices / "LICENSE").read_bytes() + b"\0" + (notices / "BSD-License.txt").read_bytes()
    require(hashlib.sha256(both).hexdigest() == value, "Source notice mismatch")
    luci = ROOT / "luci-app-suricata"
    require((luci / "po/ja/suricata.po").is_file(), "Japanese catalog missing")
    for path in (luci / "root").rglob("*.json"):
        json.loads(path.read_text())
    require(not list((ROOT / "community").rglob("*.patch")), "Duplicate package source")
    print("Defaults, selector rejection cases, notices and LuCI metadata passed")


if __name__ == "__main__":
    main()
