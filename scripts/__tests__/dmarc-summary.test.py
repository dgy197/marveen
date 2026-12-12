#!/usr/bin/env python3
"""Behaviour tests for scripts/dmarc-summary.py (card 8ae9de1f).

Run: python3 scripts/__tests__/dmarc-summary.test.py

Fixtures are tiny XML documents built inside the test, in a temp directory; nothing is
read from or written to the real store/dmarc-reports, and there is no network.
"""
import contextlib
import gzip
import hashlib
import importlib.util
import io
import os
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SPEC = importlib.util.spec_from_file_location("dmarc_summary", os.path.join(ROOT, "scripts", "dmarc-summary.py"))
ds = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ds)

BEGIN, END = 1700000000, 1700086399  # 2023-11-14 / 2023-11-15 UTC


def report(org="google.com", rid="111", rows=(("1.2.3.4", 5, "pass", "pass"),), end=END, prefix=""):
    recs = "".join(
        "<record><row><source_ip>%s</source_ip><count>%d</count><policy_evaluated><disposition>none</disposition>"
        "<dkim>%s</dkim><spf>%s</spf></policy_evaluated></row></record>" % (ip, n, dkim, spf)
        for ip, n, dkim, spf in rows)
    return (prefix + "<feedback><report_metadata><org_name>%s</org_name><report_id>%s</report_id>"
            "<date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>"
            "<policy_published><domain>fireeng.hu</domain></policy_published>%s</feedback>"
            % (org, rid, BEGIN, end, recs)).encode()


class SummaryTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def put(self, name, data):
        with open(os.path.join(self.dir, name), "wb") as fh:
            fh.write(data)
        return hashlib.sha256(data).hexdigest()[:12]  # how a skipped file is named in the output

    def hash_of(self, name):
        with open(os.path.join(self.dir, name), "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()[:12]

    def run_main(self, *extra):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = ds.main(["--dir", self.dir] + list(extra))
        return code, buf.getvalue()

    def test_plain_gz_and_zip_are_read(self):
        self.put("a.xml", report(rid="1"))
        self.put("b.xml.gz", gzip.compress(report(rid="2", org="yahoo.com")))
        with zipfile.ZipFile(os.path.join(self.dir, "c.zip"), "w") as zf:
            zf.writestr("inner.xml", report(rid="3", org="microsoft.com"))
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("Jelentesek: 3", out)
        for org in ("google.com", "yahoo.com", "microsoft.com"):
            self.assertIn("## " + org, out)
        self.assertIn("2023-11-14 - 2023-11-15", out)
        self.assertIn("| 1.2.3.4 | 5 | none | pass | pass | pass |", out)
        self.assertIn("DMARC pass: 15 level", out)

    def test_failing_source_is_listed_under_nem_megy_at(self):
        self.put("a.xml", report(rows=(("1.2.3.4", 5, "pass", "fail"), ("9.9.9.9", 7, "fail", "fail"))))
        _, out = self.run_main()
        section = out.split("## Nem megy at")[1]
        self.assertIn("| 9.9.9.9 | google.com | 7 |", section)
        self.assertNotIn("1.2.3.4", section)
        self.assertIn("DMARC fail: 7 level", out)

    def test_no_failures_says_nincs(self):
        self.put("a.xml", report())
        _, out = self.run_main()
        self.assertIn("## Nem megy at\n\nNincs.", out)

    def test_doctype_and_entity_documents_are_refused_before_parsing(self):
        evil = b'<!DOCTYPE feedback [<!ENTITY x "boom">]>'
        a = self.put("evil.xml", report(rid="9", prefix=evil.decode()))
        b = self.put("evil2.xml.gz", gzip.compress(report(rid="8", prefix='<!doctype a>')))
        self.put("ok.xml", report(rid="1"))
        _, out = self.run_main()
        self.assertIn("Jelentesek: 1", out)
        self.assertIn("- %s: DOCTYPE/ENTITY" % a, out)
        self.assertIn("- %s: DOCTYPE/ENTITY" % b, out)

    def test_utf16_document_is_refused(self):
        a = self.put("u16.xml", report().decode().encode("utf-16"))
        _, out = self.run_main()
        self.assertIn("- %s: DOCTYPE/ENTITY" % a, out)

    def test_duplicates_are_counted_once_by_org_and_report_id(self):
        self.put("a.xml", report(rid="1"))
        self.put("b.xml.gz", gzip.compress(report(rid="1")))
        self.put("c.xml", report(rid="1", org="yahoo.com"))
        _, out = self.run_main()
        self.assertIn("Jelentesek: 2", out)
        self.assertIn("DMARC pass: 10 level", out)

    def test_zip_limits(self):
        with zipfile.ZipFile(os.path.join(self.dir, "many.zip"), "w") as zf:
            for i in range(6):
                zf.writestr("m%d.xml" % i, report(rid=str(i)))
        with zipfile.ZipFile(os.path.join(self.dir, "other.zip"), "w") as zf:
            zf.writestr("run.sh", b"echo hi")
        ids = {n: self.hash_of(n) for n in ("many.zip", "other.zip")}
        _, out = self.run_main()
        self.assertIn("Jelentesek: 0", out)
        self.assertIn("- %s: a zip tobb" % ids["many.zip"], out)
        self.assertIn("- %s: a zip nem .xml" % ids["other.zip"], out)

    def test_decompressed_size_cap(self):
        old = ds.MAX_DOC
        ds.MAX_DOC = 200
        try:
            a = self.put("big.xml.gz", gzip.compress(report(rows=tuple(("1.1.1.%d" % i, 1, "pass", "pass") for i in range(20)))))
            _, out = self.run_main()
        finally:
            ds.MAX_DOC = old
        self.assertIn("- %s: a kicsomagolt dokumentum nagyobb" % a, out)

    def test_garbage_and_bad_zip_are_warnings_not_crashes(self):
        a = self.put("junk.xml", b"not xml at all")
        b = self.put("bad.zip", b"PK\x03\x04 broken")
        self.put("note.txt", b"ignored")
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("- %s: nem ertelmezheto XML" % a, out)
        self.assertIn("- %s: nem olvashato" % b, out)
        self.assertNotIn("note.txt", out)

    def test_bad_files_are_skipped_listed_and_do_not_stop_the_run(self):
        self.put("good.xml", report(rid="1"))
        corrupt = self.put("corrupt.gz", gzip.compress(report(rid="2"))[:-12] + b"\x00garbage")
        utf7 = self.put("utf7.xml", b'<?xml version="1.0" encoding="utf-7"?>' + report(rid="3"))
        early = self.put("early.xml", report(rid="4").replace(b"1700000000", b"100"))
        late = self.put("late.xml", report(rid="5").replace(b"1700000000", b"99999999999"))
        neg = self.put("neg.xml", report(rid="6").replace(b"1700000000", b"-5"))
        enc = os.path.join(self.dir, "enc.zip")
        with zipfile.ZipFile(enc, "w") as zf:
            zf.writestr("a.xml", report(rid="7"))
        with open(enc, "rb") as fh:  # set the "encrypted" flag bit: reading it raises RuntimeError
            raw = bytearray(fh.read())
        for sig, off in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            raw[raw.index(sig) + off] |= 1
        with open(enc, "wb") as fh:
            fh.write(bytes(raw))
        encid = self.hash_of("enc.zip")
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertIn("Jelentesek: 1", out)
        self.assertIn("DMARC pass: 5 level", out)
        section = out.split("## Kihagyott fajlok")[1]
        for fid in (corrupt, utf7, early, late, neg, encid):
            self.assertIn("- %s: " % fid, section)
        self.assertEqual(len([l for l in section.splitlines() if l.startswith("- ")]), 6)

    def test_content_hash_named_file_is_listed_by_its_name(self):
        name = "a" * 64 + ".xml"
        self.put(name, b"not xml")
        _, out = self.run_main()
        self.assertIn("- %s: nem ertelmezheto XML" % name, out)

    def test_since_filters_on_the_end_day(self):
        self.put("old.xml", report(rid="1", end=END))
        self.put("new.xml", report(rid="2", end=END + 10 * 86400))
        _, out = self.run_main("--since", "2023-11-20")
        self.assertIn("Jelentesek: 1", out)
        self.assertIn("jelentes: 2", out)

    def test_attacker_fields_are_allowlisted_not_rendered(self):
        def rec(ip, count, disp="none"):
            return ("<record><row><source_ip>%s</source_ip><count>%s</count><policy_evaluated><disposition>%s</disposition>"
                    "<dkim>pass</dkim><spf>pass</spf></policy_evaluated></row></record>" % (ip, count, disp))
        xml = ("<feedback><report_metadata><org_name>Evil | x [klikk](https://evil.example)\n**SURGOS**</org_name>"
               "<report_id>r|1</report_id><date_range><begin>%d</begin><end>%d</end></date_range></report_metadata>"
               "<policy_published><domain>fireeng.hu</domain></policy_published>%s</feedback>"
               % (BEGIN, END, rec("1.2.3.4", "-500") + rec("1.2.3.4", "9" * 20) + rec("1.2.3.4 | x", "3")
                  + rec("8.8.8.8", "4", "&lt;b&gt;") + rec("2001:db8::1", "6")))
        self.put("evil.xml", xml.encode())
        code, out = self.run_main()
        self.assertEqual(code, 0)
        self.assertNotIn("](", out)
        self.assertNotIn("-500", out)
        self.assertNotIn("9" * 20, out)
        self.assertNotIn("x [", out)
        self.assertNotIn("<b>", out)
        self.assertNotIn("**", out)
        self.assertIn("3 ervenytelen rekord eldobva", out)
        heading = [l for l in out.splitlines() if l.startswith("## Evil")]
        self.assertEqual(len(heading), 1)
        self.assertNotIn("|", heading[0])
        rows = [l for l in out.splitlines() if l.startswith("| 8.8.8.8") or l.startswith("| 2001:db8::1")]
        self.assertEqual(rows, ["| 8.8.8.8 | 4 | ismeretlen | pass | pass | pass |",
                                "| 2001:db8::1 | 6 | none | pass | pass | pass |"])
        self.assertIn("Jelentesek: 1", out)
        self.assertIn("DMARC pass: 10 level", out)

    def test_missing_directory_is_exit_2(self):
        self.assertEqual(ds.main(["--dir", os.path.join(self.dir, "nope")]), 2)


if __name__ == "__main__":
    unittest.main()
