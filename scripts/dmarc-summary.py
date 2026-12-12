#!/usr/bin/env python3
"""Summary of the saved DMARC aggregate reports (card 8ae9de1f), Markdown on stdout.

Usage: python3 scripts/dmarc-summary.py [--dir store/dmarc-reports] [--since YYYY-MM-DD]

Reads .xml, .xml.gz, .gz and .zip files of the directory (written by `graph-mail.ts dmarc-sweep`).
Reads only: nothing is written, extracted to disk, sent or fetched. The files are untrusted
mail attachments, so: a decompressed document is capped at 20 MiB, a zip may hold at most 5
members and only .xml members are read (never extracted), and a document containing a
DOCTYPE or ENTITY declaration (or a NUL byte, i.e. UTF-16/32) is refused BEFORE it reaches
the XML parser. Python 3.9 compatible.
"""
import argparse
import datetime
import gzip
import hashlib
import ipaddress
import os
import re
import sys
import zipfile
import xml.etree.ElementTree as ET

MAX_DOC = 20 * 1024 * 1024
MAX_ZIP_MEMBERS = 5
EXTENSIONS = (".xml", ".xml.gz", ".gz", ".zip")


class Refused(Exception):
    pass


NUMBER_RE = re.compile(r"[0-9]{1,12}")
UNSAFE_RE = re.compile(r"[^A-Za-z0-9 ._@:-]")
DISPOSITIONS = ("none", "quarantine", "reject")
RESULTS = ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror")


EPOCH_MIN, EPOCH_MAX = 946684800, 4102444800  # 2000-01-01 .. 2100-01-01 UTC
HASH_CAP = 64 * 1024 * 1024  # a file id never reads more than this (the file is untrusted)
HASH_NAME_RE = re.compile(r"[0-9a-f]{64}\.(xml|xml\.gz|gz|zip)")


def _file_id(fname, path):
    """The file name when it already is a content-hash name, else the first 12 chars of its sha256."""
    if HASH_NAME_RE.fullmatch(fname):
        return fname
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read(HASH_CAP)).hexdigest()[:12]
    except Exception:
        return "ismeretlen"


def _safe(text):
    """Free text of the report: only letters, digits, space and . _ - @ : survive (others become _), 80 chars."""
    return UNSAFE_RE.sub("_", str(text))[:80]


def _ip(text):
    """The normalised address, or None when it is not exactly an IP address."""
    if "%" in text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _clean(text):
    return "".join(c if c.isprintable() else "?" for c in str(text))[:120]


def _read_capped(fh):
    data = fh.read(MAX_DOC + 1)
    if len(data) > MAX_DOC:
        raise Refused("a kicsomagolt dokumentum nagyobb, mint 20 MiB")
    return data


def read_documents(path):
    """The XML documents (bytes) of one file."""
    name = path.lower()
    if name.endswith(".zip"):
        docs = []
        with zipfile.ZipFile(path) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_MEMBERS:
                raise Refused("a zip tobb, mint %d tagot tartalmaz" % MAX_ZIP_MEMBERS)
            for info in infos:
                if not info.filename.lower().endswith(".xml") or info.is_dir():
                    raise Refused("a zip nem .xml tagot is tartalmaz")
                if info.file_size > MAX_DOC:
                    raise Refused("a zip egy tagja nagyobb, mint 20 MiB")
                with zf.open(info) as fh:
                    docs.append(_read_capped(fh))
        return docs
    if name.endswith(".gz"):
        with gzip.open(path, "rb") as fh:
            return [_read_capped(fh)]
    with open(path, "rb") as fh:
        return [_read_capped(fh)]


def parse_report(data):
    """The report as a dict; Refused for a document the parser must never see."""
    low = data.lower()
    if b"\x00" in data or b"<!doctype" in low or b"<!entity" in low:
        raise Refused("DOCTYPE/ENTITY (vagy nem UTF-8) dokumentum, nem olvasom")
    try:
        root = ET.fromstring(data)
    except ET.ParseError:
        raise Refused("nem ertelmezheto XML")
    meta = root.find("report_metadata")
    if meta is None:
        raise Refused("nincs report_metadata")

    def text(node, path, default=""):
        found = node.find(path) if node is not None else None
        return (found.text or "").strip() if found is not None and found.text else default

    def number(value):
        """int of a plain 1-12 digit ASCII string, else None (never int() on attacker text)."""
        return int(value) if NUMBER_RE.fullmatch(value) else None

    def result(value):
        value = value.lower()
        return value if value in RESULTS else "ismeretlen"

    rows, dropped = [], 0
    for rec in root.findall("record"):
        row = rec.find("row")
        ev = row.find("policy_evaluated") if row is not None else None
        ip, count = _ip(text(row, "source_ip")), number(text(row, "count"))
        if ip is None or count is None:
            dropped += 1
            continue
        disposition = text(ev, "disposition").lower()
        spf, dkim = result(text(ev, "spf")), result(text(ev, "dkim"))
        rows.append({
            "ip": ip,
            "count": count,
            "disposition": disposition if disposition in DISPOSITIONS else "ismeretlen",
            "spf": spf,
            "dkim": dkim,
            "dmarc": "pass" if "pass" in (spf, dkim) else "fail",
        })
    begin, end = number(text(meta, "date_range/begin")), number(text(meta, "date_range/end"))
    if begin is None or end is None:
        raise Refused("ervenytelen datumtartomany")
    if not (EPOCH_MIN <= begin <= end <= EPOCH_MAX):
        raise Refused("a datumtartomany kivul esik a 2000-2100 tartomanyon")
    return {
        "org": _safe(text(meta, "org_name")),
        "id": _safe(text(meta, "report_id")),
        "begin": begin,
        "end": end,
        "domain": _safe(text(root, "policy_published/domain")),
        "rows": rows,
        "dropped": dropped,
    }


def day(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%d")


def collect(directory, since):
    reports, skipped, seen = [], [], set()
    for fname in sorted(os.listdir(directory)):
        path = os.path.join(directory, fname)
        if not fname.lower().endswith(EXTENSIONS) or os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            found = []
            for data in read_documents(path):
                rep = parse_report(data)
                key = (rep["org"], rep["id"])
                if key in seen:
                    continue
                seen.add(key)
                if since and day(rep["end"]) < since:
                    continue
                found.append(rep)
            reports += found
        except Refused as exc:
            skipped.append((_file_id(fname, path), str(exc)))
        except Exception as exc:  # one bad file must never stop the run (zlib.error, ValueError, RuntimeError, ...)
            skipped.append((_file_id(fname, path), "nem olvashato (%s)" % type(exc).__name__))
    reports.sort(key=lambda r: (r["begin"], r["org"], r["id"]))
    return reports, skipped


def render(reports, skipped):
    out = ["# DMARC osszesito", ""]
    total = {"pass": 0, "fail": 0}
    failing = {}
    for rep in reports:
        out += ["## %s, %s - %s (jelentes: %s, domain: %s)" % (
            _clean(rep["org"]), day(rep["begin"]), day(rep["end"]), _clean(rep["id"]), _clean(rep["domain"])), "",
            "| Forras IP | Db | Disposition | SPF | DKIM | DMARC |", "|---|---|---|---|---|---|"]
        for r in rep["rows"]:
            out.append("| %s | %d | %s | %s | %s | %s |" % (
                _clean(r["ip"]), r["count"], _clean(r["disposition"]), _clean(r["spf"]), _clean(r["dkim"]), r["dmarc"]))
            total[r["dmarc"]] += r["count"]
            if r["dmarc"] == "fail":
                failing[(_clean(r["ip"]), _clean(rep["org"]))] = failing.get((_clean(r["ip"]), _clean(rep["org"])), 0) + r["count"]
        out.append("")
    out += ["## Osszesen", "", "Jelentesek: %d" % len(reports), "DMARC pass: %d level" % total["pass"],
            "DMARC fail: %d level" % total["fail"], "", "## Nem megy at", ""]
    if failing:
        out += ["| Forras IP | Jelento | Db |", "|---|---|---|"]
        out += ["| %s | %s | %d |" % (ip, org, n) for (ip, org), n in sorted(failing.items(), key=lambda kv: (-kv[1], kv[0]))]
    else:
        out.append("Nincs.")
    notes = ["%s %s: %d ervenytelen rekord eldobva" % (rep["org"], rep["id"], rep["dropped"])
             for rep in reports if rep["dropped"]]
    if notes:
        out += ["", "## Figyelmeztetesek", ""] + ["- " + w for w in notes]
    if skipped:
        out += ["", "## Kihagyott fajlok", ""] + ["- %s: %s" % (fid, _clean(reason)) for fid, reason in skipped]
    return "\n".join(out) + "\n"


def main(argv=None):
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ap = argparse.ArgumentParser(description="DMARC aggregate report summary")
    ap.add_argument("--dir", default=os.path.join(here, "store", "dmarc-reports"))
    ap.add_argument("--since", default=None, help="YYYY-MM-DD: only reports ending on or after this UTC day")
    args = ap.parse_args(argv)
    if args.since is not None:
        try:
            datetime.datetime.strptime(args.since, "%Y-%m-%d")
        except ValueError:
            ap.error("--since must be YYYY-MM-DD")
    if not os.path.isdir(args.dir):
        print("dmarc-summary: nincs ilyen mappa: %s" % _clean(args.dir), file=sys.stderr)
        return 2
    reports, skipped = collect(args.dir, args.since)
    sys.stdout.write(render(reports, skipped))
    return 0


if __name__ == "__main__":
    sys.exit(main())
