#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Pau Aliagas <linuxnow@gmail.com>
#
# Every package in every cell (owner ruling 2026-11-26, the full matrix): the release builds each binary
# package this source declares, as an RPM and as a DEB. Devel wave n4 published 0.1.11 as RPMs only, because
# the deb job passed `enabled: false` to the shared build-deb workflow (b7dfd92, a ruling of 2026-11-19 the
# full matrix replaced), and the release went green with no Debian package at all (run 46159610686: every
# deb job skipped). libdiginet#36.
#
# Over .github/workflows/release.yml, packaging/libdiginet.spec and debian/control:
#   ARM 1  the jobs rpm and deb call the shared build-rpm.yml and build-deb.yml, and neither passes an
#          `enabled` input other than true: a disabled build is a cell with no package;
#   ARM 2  the rpm job's binary-names are exactly the spec's packages (Name, Name-<sub>, and each -n name);
#   ARM 3  the deb job's binary-names are exactly debian/control's Package: stanzas.
# A planted copy of release.yml whose deb job passes `enabled: false` runs first and must be refused, so the
# check cannot pass vacuously.
#
# Exit 0 conforms, 1 an arm found an offence, 2 the planted copy was not refused (NOT A RESULT), 77 nothing
# to read (a release tarball, or no python3 yaml module).
set -u
top=$(cd "$(dirname "$0")/.." && pwd)
python3 -c 'import yaml' 2>/dev/null || { echo "no python3 yaml module: nothing tested"; exit 77; }
rel="$top/.github/workflows/release.yml"
[ -f "$rel" ] || { echo "no release workflow (a release tarball): nothing tested"; exit 77; }

check() { # release.yml
	python3 - "$1" "$top/packaging/libdiginet.spec" "$top/debian/control" <<'PY'
import re, sys, yaml
rel, spec, control = sys.argv[1:4]
jobs = (yaml.safe_load(open(rel)) or {}).get("jobs") or {}
bad = 0
def no(msg):
    global bad
    print("  " + msg); bad = 1

name = None
rpm = []
for line in open(spec):
    m = re.match(r"Name:\s*(\S+)", line)
    if m and name is None:
        name = m.group(1); rpm.append(name)
    m = re.match(r"%package\s+(-n\s+)?(\S+)", line)
    if m:
        rpm.append(m.group(2) if m.group(1) else "%s-%s" % (name, m.group(2)))
deb = re.findall(r"^Package:\s*(\S+)\s*$", open(control).read(), re.M)

for jn, shared, want in (("rpm", "build-rpm.yml", rpm), ("deb", "build-deb.yml", deb)):
    job = jobs.get(jn) or {}
    if shared not in str(job.get("uses", "")):
        no("ARM 1: job %s does not call the shared %s" % (jn, shared)); continue
    w = job.get("with") or {}
    if "enabled" in w and w["enabled"] is not True:
        no("ARM 1: job %s passes enabled: %s, so no %s is built" % (jn, w["enabled"], jn.upper()))
    got = str(w.get("binary-names", "")).split()
    arm = "ARM 2" if jn == "rpm" else "ARM 3"
    src = "the spec" if jn == "rpm" else "debian/control"
    if sorted(got) != sorted(want):
        no("%s: job %s builds %s, %s declares %s" % (arm, jn, " ".join(got) or "nothing", src, " ".join(want)))
if not bad:
    print("release-packages: rpm %s; deb %s" % (" ".join(rpm), " ".join(deb)))
sys.exit(bad)
PY
}

tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
# the planted copy: the deb job disabled, as b7dfd92 left it
python3 - "$rel" "$tmp/release.yml" <<'PY' || exit 2
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]))
doc["jobs"]["deb"].setdefault("with", {})["enabled"] = False
yaml.safe_dump(doc, open(sys.argv[2], "w"))
PY
if check "$tmp/release.yml" >/dev/null; then
	echo "NOT A RESULT: a release.yml whose deb job passes enabled: false was not refused"
	exit 2
fi
check "$rel"
