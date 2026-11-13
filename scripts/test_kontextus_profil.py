"""Argument-parsing tests for kontextus-profil.py (card d7351007).

No network, no live state: api() is replaced by a recorder, STATE/LOG point into a temp dir.
Run: /usr/bin/python3 -m unittest scripts/test_kontextus_profil.py  (from the repo root)
"""
import importlib.util
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))


def load():
    spec = importlib.util.spec_from_file_location('kontextus_profil', os.path.join(HERE, 'kontextus-profil.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ArgParsing(unittest.TestCase):
    def setUp(self):
        self.kp = load()
        self.tmp = tempfile.TemporaryDirectory()
        self.kp.STATE = os.path.join(self.tmp.name, 'state.json')
        self.kp.LOG = os.path.join(self.tmp.name, 'log.jsonl')
        self.deep = {'tuzvedelem': {'profil': 'mely', 'ok': 'teszt', 'ota': 1, 'lejar': 4102444800}}
        with open(self.kp.STATE, 'w') as f:
            json.dump(self.deep, f)
        self.calls = []

        def fake_api(method, path, body=None):
            self.calls.append((method, path, body))
            if method == 'GET':
                return {'contextGuard': {'enabled': True}}
            return {'contextGuard': body}

        self.kp.api = fake_api

    def tearDown(self):
        self.tmp.cleanup()

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                self.kp.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def writes(self):
        return [c for c in self.calls if c[0] != 'GET']

    def state(self):
        with open(self.kp.STATE) as f:
            return json.load(f)

    def assert_untouched(self):
        self.assertEqual(self.writes(), [])
        self.assertEqual(self.state(), self.deep)
        self.assertFalse(os.path.exists(self.kp.LOG))

    def assert_failed(self, code):
        self.assertNotIn(code, (0, None))

    # --- the 2026-11-12 incident -------------------------------------------------
    def test_agent_allapot_is_read_only(self):
        code, out, _ = self.run_main('tuzvedelem', '--allapot')
        self.assertIn(code, (0, None))
        self.assertEqual(json.loads(out), {'tuzvedelem': self.deep['tuzvedelem']})
        self.assertEqual(self.calls, [])
        self.assert_untouched()

    def test_agent_allapot_with_dry_is_read_only(self):
        code, _, _ = self.run_main('tuzvedelem', '--allapot', '--dry')
        self.assertIn(code, (0, None))
        self.assert_untouched()

    def test_agent_allapot_unknown_agent_prints_null(self):
        code, out, _ = self.run_main('paragrafus', '--allapot')
        self.assertIn(code, (0, None))
        self.assertEqual(json.loads(out), {'paragrafus': None})
        self.assert_untouched()

    def test_agent_allapot_combined_fails(self):
        for extra in (['--vege'], ['--profil', 'konnyu'], ['valami.pdf'], ['--feladat', 'x']):
            self.calls.clear()
            code, _, _ = self.run_main('tuzvedelem', '--allapot', *extra)
            self.assert_failed(code)
            self.assert_untouched()

    # --- unknown / valueless switches --------------------------------------------
    def test_unknown_switch_fails_without_write(self):
        for argv in (['tuzvedelem', '--status'], ['tuzvedelem', '--allapotx'], ['tuzvedelem', '-x'],
                     ['tuzvedelem', '--feladat', 'x', '--bogus'], ['--bogus'], ['--bogus', 'tuzvedelem']):
            self.calls.clear()
            code, _, _ = self.run_main(*argv)
            self.assert_failed(code)
            self.assert_untouched()

    def test_valueless_switch_fails_without_write(self):
        for argv in (['tuzvedelem', '--feladat'], ['tuzvedelem', '--ok'], ['tuzvedelem', '--profil'],
                     ['tuzvedelem', '--feladat', '--allapot']):
            self.calls.clear()
            code, _, _ = self.run_main(*argv)
            self.assert_failed(code)
            self.assert_untouched()

    def test_vege_with_profil_or_path_fails(self):
        for extra in (['--profil', 'mely'], ['a.pdf']):
            self.calls.clear()
            code, _, _ = self.run_main('tuzvedelem', '--vege', *extra)
            self.assert_failed(code)
            self.assert_untouched()

    # --- the legitimate writes still work ----------------------------------------
    def test_vege_sets_konnyu(self):
        code, out, _ = self.run_main('tuzvedelem', '--vege')
        self.assertIn(code, (0, None))
        self.assertEqual(len(self.writes()), 1)
        self.assertEqual(self.state()['tuzvedelem']['profil'], 'konnyu')
        self.assertIn('OK tuzvedelem: KONNYU', out)

    def test_profil_mely_with_ok(self):
        code, _, _ = self.run_main('paragrafus', '--profil', 'mély', '--ok', 'szerződéscsomag')
        self.assertIn(code, (0, None))
        self.assertEqual(self.state()['paragrafus']['profil'], 'mely')
        self.assertEqual(self.state()['paragrafus']['ok'], 'szerződéscsomag')

    def test_estimate_with_feladat_and_path(self):
        doc = os.path.join(self.tmp.name, 'a.txt')
        with open(doc, 'w') as f:
            f.write('x' * 100)
        code, _, _ = self.run_main('paragrafus', '--feladat', 'rövid kérdés', doc)
        self.assertIn(code, (0, None))
        self.assertEqual(self.state()['paragrafus']['profil'], 'konnyu')
        self.assertEqual(self.state()['paragrafus']['becsles']['fajl'], 1)

    def test_dry_estimate_writes_nothing(self):
        code, out, _ = self.run_main('tuzvedelem', '--dry', '--feladat', 'tervellenőrzés')
        self.assertIn(code, (0, None))
        self.assertEqual(json.loads(out)['profil'], 'mely')
        self.assert_untouched()

    def test_global_allapot_unchanged(self):
        code, out, _ = self.run_main('--allapot')
        self.assertIn(code, (0, None))
        self.assertEqual(json.loads(out), self.deep)
        self.assert_untouched()


if __name__ == '__main__':
    unittest.main()
