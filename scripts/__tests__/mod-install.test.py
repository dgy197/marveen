#!/usr/bin/env python3
"""Tests for scripts/mod-install.py (card ed54404d, s3).

Everything is built in a tempfile.mkdtemp() dir: a temp git repo, a temp store,
a temp settings file. No network, no live store, no live settings.
Run: /usr/bin/python3 -I scripts/__tests__/mod-install.test.py
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(os.path.dirname(HERE), "mod-install.py")
LIVE_REGISTRY = "/Users/gyorgydecsi/marveen/store/mods/REGISTRY.json"

os.environ["GIT_CONFIG_NOSYSTEM"] = "1"
os.environ["GIT_CONFIG_GLOBAL"] = "/dev/null"
os.environ["GIT_AUTHOR_NAME"] = "t"
os.environ["GIT_AUTHOR_EMAIL"] = "t@example.invalid"
os.environ["GIT_COMMITTER_NAME"] = "t"
os.environ["GIT_COMMITTER_EMAIL"] = "t@example.invalid"


def load_module():
    spec = importlib.util.spec_from_file_location("mod_install", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def git(repo, *args):
    return subprocess.run(["git", "-C", repo] + list(args), check=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout.decode().strip()


def rmtree_force(path):
    for dirpath, dirnames, filenames in os.walk(path):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def plugin_files(version, extra=None):
    files = {
        "plugins/demo/.claude-plugin/plugin.json": json.dumps({"name": "demo", "version": version}),
        "plugins/demo/hooks/demo.py": "print('demo %s')\n" % version,
        "plugins/demo/hooks/hooks.json": "{}\n",
        "plugins/demo/tests/x.py": "# test %s\n" % version,
    }
    if extra:
        files.update(extra)
    return files


def make_commit(repo, files, links=None, msg="c"):
    plugdir = os.path.join(repo, "plugins")
    if os.path.isdir(plugdir):
        shutil.rmtree(plugdir)
    for rel, text in files.items():
        p = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            f.write(text)
    for rel, target in (links or {}).items():
        p = os.path.join(repo, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        os.symlink(target, p)
    git(repo, "add", "-A")
    git(repo, "-c", "commit.gpgsign=false", "commit", "-q", "-m", msg)
    return git(repo, "rev-parse", "HEAD")


def snapshot(*paths):
    snap = {}
    for base in paths:
        if os.path.isfile(base):
            with open(base, "rb") as f:
                snap[base] = (stat.S_IMODE(os.stat(base).st_mode), sha256(f.read()))
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            snap[dirpath] = (stat.S_IMODE(os.stat(dirpath).st_mode), None)
            for n in filenames:
                p = os.path.join(dirpath, n)
                with open(p, "rb") as f:
                    snap[p] = (stat.S_IMODE(os.stat(p).st_mode), sha256(f.read()))
    return snap


class ModInstallTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self.root = os.path.realpath(tempfile.mkdtemp(prefix="modinst-"))
        self.addCleanup(rmtree_force, self.root)
        self.repo = os.path.join(self.root, "repo")
        os.makedirs(self.repo)
        git(self.repo, "init", "-q")
        self.c1 = make_commit(self.repo, plugin_files("1.0.0"), msg="v1")
        self.c2 = make_commit(self.repo, plugin_files("2.0.0"), msg="v2")
        self.store = os.path.join(self.root, "store", "mods")
        os.makedirs(self.store)
        self.settings = os.path.join(self.root, "settings.json")
        self.other_entry = {
            "commit": "c" * 40,
            "enabled": {"at": "2026-10-16T02:50:29Z", "at_epoch": 1792119029, "mod_a": ["/x"],
                        "mode": "shadow", "settings_backup": "/x/b.json", "value": "/x/y"},
            "files": {"a.txt": {"blob": "b" * 40, "mode": "100644", "sha256": "d" * 64}},
            "installed_at": "2026-10-16T02:50:24Z",
            "mod": "other", "path": self.store + "/other/abc", "script_sha": "x" * 12,
            "sha": "abc", "source_repo": "/r", "tree": "t" * 40, "version": "0.1.0",
        }
        self.v1 = self.c1[:12]
        self.v2 = self.c2[:12]
        with open(os.path.join(self.store, "REGISTRY.json"), "w") as f:
            f.write(self.mod.dump_registry({"entries": [self.other_entry], "schema": 1}))
        self.write_settings("%s/demo/%s:%s/other/abc" % (self.store, self.v1, self.store))
        # install v1 with the script itself
        rc, out, err = self.run_main("--mod", "demo", "--repo", self.repo, "--commit", self.c1, "--apply")
        self.assertEqual(rc, 0, err)
        self.pre_settings_bytes = None

    # helpers -------------------------------------------------------------
    def write_settings(self, dirs, env_extra=True):
        obj = {"env": {"CLAUDE_CODE_PLUGIN_DIRS": dirs}, "permissions": {"allow": ["a"]}, "zkey": 1}
        if env_extra:
            obj["env"]["OTHER"] = "1"
        with open(self.settings, "w") as f:
            f.write(json.dumps(obj, indent=2) + "\n")

    def read_settings(self):
        with open(self.settings) as f:
            return json.load(f)

    def read_registry(self):
        with open(os.path.join(self.store, "REGISTRY.json")) as f:
            return json.load(f)

    def reg_bytes(self):
        with open(os.path.join(self.store, "REGISTRY.json"), "rb") as f:
            return f.read()

    def set_bytes(self):
        with open(self.settings, "rb") as f:
            return f.read()

    def backups(self):
        d = os.path.join(self.store, "backups")
        return sorted(os.listdir(d)) if os.path.isdir(d) else []

    def run_main(self, *argv):
        full = list(argv) + ["--store", self.store, "--settings", self.settings]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = self.mod.main(full)
            except SystemExit as e:
                rc = e.code
        return rc, out.getvalue(), err.getvalue()

    def install(self, commit, mode="--apply", repo=None):
        return self.run_main("--mod", "demo", "--repo", repo or self.repo, "--commit", commit, mode)

    # tests ---------------------------------------------------------------
    def test_registry_format_reproduces_live_file(self):
        if not os.path.isfile(LIVE_REGISTRY):
            self.skipTest("live registry not readable here")
        with open(LIVE_REGISTRY, "rb") as f:
            raw = f.read().decode("utf-8")
        self.assertEqual(self.mod.dump_registry(json.loads(raw)), raw)

    def test_dry_run_writes_nothing_and_reports(self):
        os.unlink(os.path.join(self.store, ".mod-install.lock"))
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2, "--dry-run")
        self.assertEqual(rc, 0, err)
        after = snapshot(os.path.join(self.root, "store"), self.settings)
        self.assertEqual(before, after)
        self.assertFalse(os.path.exists(os.path.join(self.store, ".mod-install.lock")))
        rep = json.loads(out)
        self.assertEqual(rep["status"], "would_install")
        self.assertEqual(rep["action"], "install")
        self.assertEqual(rep["mod"], "demo")
        self.assertEqual(rep["commit"], self.c2)
        self.assertEqual(rep["sha"], self.v2)
        self.assertEqual(rep["target"], "%s/demo/%s" % (self.store, self.v2))
        self.assertFalse(rep["target_exists"])
        self.assertEqual(rep["files_count"], 4)
        self.assertEqual(rep["version"], "2.0.0")
        self.assertEqual(rep["tree"], git(self.repo, "rev-parse", self.c2 + ":plugins/demo"))
        self.assertEqual(rep["registry_entries_before"], 2)
        self.assertEqual(rep["registry_entries_after"], 3)
        self.assertEqual(sorted(rep["unchanged_entries"]), ["demo/" + self.v1, "other/abc"])
        self.assertIn(rep["target"], rep["plugin_dirs_after"])
        self.assertIn(self.v1, rep["plugin_dirs_before"])
        for k in ("script_sha", "backup_would_be"):
            self.assertIn(k, rep)

    def test_apply_v2(self):
        old_settings = self.set_bytes()
        old_reg = self.read_registry()
        nb = len(self.backups())
        rc, out, err = self.install(self.c2)
        self.assertEqual(rc, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["status"], "installed")
        target = "%s/demo/%s" % (self.store, self.v2)
        # files 0444, sha match, dirs 0555
        for rel in ("hooks/demo.py", ".claude-plugin/plugin.json", "tests/x.py", "hooks/hooks.json"):
            p = os.path.join(target, rel)
            self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o444)
        want = ("print('demo 2.0.0')\n").encode()
        with open(os.path.join(target, "hooks/demo.py"), "rb") as f:
            self.assertEqual(f.read(), want)
        self.assertEqual(stat.S_IMODE(os.stat(target).st_mode), 0o555)
        self.assertEqual(stat.S_IMODE(os.stat(target + "/hooks").st_mode), 0o555)
        # no temp leftovers
        self.assertEqual(sorted(os.listdir(os.path.join(self.store, "demo"))), sorted([self.v1, self.v2]))
        # registry
        reg = self.read_registry()
        self.assertEqual(reg["schema"], 1)
        self.assertEqual(reg["entries"][:2], old_reg["entries"])
        new = reg["entries"][2]
        self.assertEqual(sorted(new), sorted(["commit", "enabled", "files", "installed_at", "mod", "path",
                                              "script_sha", "sha", "source_repo", "tree", "version"]))
        self.assertEqual(new["commit"], self.c2)
        self.assertEqual(new["sha"], self.v2)
        self.assertEqual(new["path"], target)
        self.assertEqual(new["version"], "2.0.0")
        self.assertEqual(new["script_sha"], sha256(want)[:12])
        self.assertEqual(new["source_repo"], self.repo)
        self.assertEqual(new["tree"], git(self.repo, "rev-parse", self.c2 + ":plugins/demo"))
        self.assertEqual(sorted(new["files"]), sorted([".claude-plugin/plugin.json", "hooks/demo.py",
                                                       "hooks/hooks.json", "tests/x.py"]))
        self.assertEqual(new["files"]["hooks/demo.py"]["sha256"], sha256(want))
        self.assertEqual(new["files"]["hooks/demo.py"]["mode"], "100644")
        en = new["enabled"]
        self.assertEqual(sorted(en), ["at", "at_epoch", "settings_backup", "value"])
        self.assertEqual(new["installed_at"], en["at"])
        self.assertIsInstance(en["at_epoch"], int)
        self.assertEqual(en["value"], "%s:%s/other/abc" % (target, self.store))
        # settings: only the demo element swapped
        s = self.read_settings()
        self.assertEqual(s["env"]["CLAUDE_CODE_PLUGIN_DIRS"], en["value"])
        self.assertEqual(s["env"]["OTHER"], "1")
        self.assertEqual(s["permissions"], {"allow": ["a"]})
        self.assertEqual(s["zkey"], 1)
        # backup bytes = old settings
        self.assertEqual(len(self.backups()), nb + 1)
        with open(en["settings_backup"], "rb") as f:
            self.assertEqual(f.read(), old_settings)
        self.assertEqual(os.path.dirname(en["settings_backup"]), os.path.join(self.store, "backups"))
        # second apply: already installed, nothing written
        snap = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2)
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["status"], "already_installed")
        self.assertEqual(snap, snapshot(os.path.join(self.root, "store"), self.settings))
        rc, out, err = self.install(self.c2, "--dry-run")
        self.assertEqual(json.loads(out)["status"], "already_installed")

    def test_rollback_then_already_active(self):
        self.assertEqual(self.install(self.c2)[0], 0)
        v2_settings = self.set_bytes()
        reg_before = self.read_registry()
        rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--dry-run")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["status"], "would_roll_back")
        self.assertEqual(self.set_bytes(), v2_settings)
        rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--apply")
        self.assertEqual(rc, 0, err)
        rep = json.loads(out)
        self.assertEqual(rep["status"], "rolled_back")
        s = self.read_settings()
        self.assertEqual(s["env"]["CLAUDE_CODE_PLUGIN_DIRS"],
                         "%s/demo/%s:%s/other/abc" % (self.store, self.v1, self.store))
        reg = self.read_registry()
        self.assertEqual(reg["entries"][0], reg_before["entries"][0])
        self.assertEqual(reg["entries"][2], reg_before["entries"][2])
        v1e = dict(reg["entries"][1])
        re_en = v1e.pop("reenabled")
        self.assertEqual(v1e, reg_before["entries"][1])
        self.assertEqual(len(re_en), 1)
        self.assertEqual(sorted(re_en[0]), ["at", "at_epoch", "settings_backup", "value"])
        with open(re_en[0]["settings_backup"], "rb") as f:
            self.assertEqual(f.read(), v2_settings)
        snap = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--apply")
        self.assertEqual(rc, 0, err)
        self.assertEqual(json.loads(out)["status"], "already_active")
        self.assertEqual(snap, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_rollback_unknown_or_tampered_refused(self):
        rc, out, err = self.run_main("--mod", "demo", "--rollback", "0" * 12, "--apply")
        self.assertEqual(rc, 2)
        self.assertEqual(self.install(self.c2)[0], 0)
        p = "%s/demo/%s/hooks/demo.py" % (self.store, self.v1)
        os.chmod(p, 0o644)
        with open(p, "a") as f:
            f.write("# tamper\n")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--apply")
        self.assertEqual(rc, 2)
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_refuse_zero_or_two_matching_elements(self):
        for dirs in ("%s/other/abc" % self.store,
                     "%s/demo/%s:%s/demo/%s" % (self.store, self.v1, self.store, "ffffffffffff")):
            self.write_settings(dirs)
            before = snapshot(os.path.join(self.root, "store"), self.settings)
            rc, out, err = self.install(self.c2)
            self.assertEqual(rc, 2, dirs)
            self.assertTrue(err.strip())
            self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_refuse_symlink_in_tree(self):
        c3 = make_commit(self.repo, plugin_files("3.0.0"), links={"plugins/demo/link": "hooks/demo.py"}, msg="v3")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(c3)
        self.assertEqual(rc, 2)
        self.assertIn("symlink", err.lower())
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_refuse_missing_version(self):
        files = plugin_files("x")
        files["plugins/demo/.claude-plugin/plugin.json"] = json.dumps({"name": "demo"})
        c3 = make_commit(self.repo, files, msg="noversion")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(c3)
        self.assertEqual(rc, 2)
        self.assertIn("version", err)
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_refuse_missing_hook_script(self):
        files = plugin_files("3.0.0")
        del files["plugins/demo/hooks/demo.py"]
        c3 = make_commit(self.repo, files, msg="nohook")
        rc, out, err = self.install(c3)
        self.assertEqual(rc, 2)

    def test_refuse_empty_plugin_dir(self):
        c3 = make_commit(self.repo, {"README": "x"}, msg="empty")
        rc, out, err = self.install(c3)
        self.assertEqual(rc, 2)

    def test_refuse_target_exists_tampered(self):
        self.assertEqual(self.install(self.c2)[0], 0)
        p = "%s/demo/%s/tests/x.py" % (self.store, self.v2)
        os.chmod(p, 0o644)
        with open(p, "a") as f:
            f.write("# tamper\n")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2)
        self.assertEqual(rc, 2)
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_refuse_target_exists_without_registry_entry(self):
        self.assertEqual(self.install(self.c2)[0], 0)
        path = os.path.join(self.store, "REGISTRY.json")
        reg = self.read_registry()
        reg["entries"] = reg["entries"][:2]
        with open(path, "w") as f:
            f.write(self.mod.dump_registry(reg))
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2)
        self.assertEqual(rc, 2)
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_failure_on_settings_write_restores_everything(self):
        reg_before = self.reg_bytes()
        set_before = self.set_bytes()
        backups_before = sorted(self.backups())
        real = self.mod.replace_file
        settings = self.settings

        def failing(src, dst):
            if dst == settings:
                raise OSError("injected settings write failure")
            return real(src, dst)

        self.mod.replace_file = failing
        try:
            rc, out, err = self.install(self.c2)
        finally:
            self.mod.replace_file = real
        self.assertEqual(rc, 1)
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertEqual(self.set_bytes(), set_before)
        self.assertFalse(os.path.exists("%s/demo/%s" % (self.store, self.v2)))
        left = [n for n in os.listdir(os.path.join(self.store, "demo")) if n.startswith(".tmp-")]
        self.assertEqual(left, [])
        self.assertEqual(sorted(self.backups()), backups_before)

    def test_restore_failure_keeps_target_and_backup_and_says_so(self):
        real_replace = self.mod.replace_file
        real_restore = self.mod.restore_bytes
        settings = self.settings
        regpath = os.path.join(self.store, "REGISTRY.json")
        nb = len(self.backups())

        def failing_replace(src, dst):
            if dst == settings:
                raise OSError("injected settings write failure")
            return real_replace(src, dst)

        def failing_restore(path, data):
            if path == regpath:
                raise OSError("injected registry restore failure")
            return real_restore(path, data)

        self.mod.replace_file = failing_replace
        self.mod.restore_bytes = failing_restore
        try:
            rc, out, err = self.install(self.c2)
        finally:
            self.mod.replace_file = real_replace
            self.mod.restore_bytes = real_restore
        self.assertEqual(rc, 1)
        self.assertIn("RESTORE FAILED", err)
        self.assertNotIn("registry and settings restored", err)
        self.assertTrue(os.path.isdir("%s/demo/%s" % (self.store, self.v2)))
        self.assertEqual(len(self.backups()), nb + 1)

    def test_refuses_settings_format_it_cannot_reproduce(self):
        with open(self.settings, "rb") as f:
            obj = json.loads(f.read().decode("utf-8"))
        obj["note"] = "\u00e9"
        with open(self.settings, "w") as f:
            f.write(json.dumps(obj, indent=2, ensure_ascii=True) + "\n")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2)
        self.assertEqual(rc, 2, err)
        self.assertIn("formatting", err)
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_failure_on_registry_write_restores_everything(self):
        reg_before = self.reg_bytes()
        set_before = self.set_bytes()
        real = self.mod.replace_file
        regpath = os.path.join(self.store, "REGISTRY.json")

        def failing(src, dst):
            if dst == regpath:
                raise OSError("injected registry write failure")
            return real(src, dst)

        self.mod.replace_file = failing
        try:
            rc, out, err = self.install(self.c2)
        finally:
            self.mod.replace_file = real
        self.assertEqual(rc, 1)
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertEqual(self.set_bytes(), set_before)
        self.assertFalse(os.path.exists("%s/demo/%s" % (self.store, self.v2)))

    # R2 failure-injection tests --------------------------------------------
    def fail_settings_write(self):
        """Patch replace_file so the write to the settings path fails; returns an undo callable."""
        real = self.mod.replace_file
        settings = self.settings

        def failing(src, dst):
            if dst == settings:
                raise OSError("injected settings write failure")
            return real(src, dst)

        self.mod.replace_file = failing
        return lambda: setattr(self.mod, "replace_file", real)

    def test_failing_settings_restore_keeps_target_and_backup(self):
        real_restore = self.mod.restore_bytes
        settings = self.settings
        nb = len(self.backups())

        def failing_restore(path, data):
            if path == settings:
                raise OSError("injected settings restore failure")
            return real_restore(path, data)

        reg_before = self.reg_bytes()
        undo = self.fail_settings_write()
        self.mod.restore_bytes = failing_restore
        try:
            rc, out, err = self.install(self.c2)
        finally:
            undo()
            self.mod.restore_bytes = real_restore
        self.assertEqual(rc, 1)
        self.assertIn("RESTORE FAILED", err)
        self.assertNotIn("registry and settings restored", err)
        self.assertTrue(os.path.isdir("%s/demo/%s" % (self.store, self.v2)))
        self.assertEqual(len(self.backups()), nb + 1)
        self.assertEqual(self.reg_bytes(), reg_before)

    def test_rollback_settings_write_failure_restores_everything(self):
        self.assertEqual(self.install(self.c2)[0], 0)
        reg_before = self.reg_bytes()
        set_before = self.set_bytes()
        backups_before = self.backups()
        undo = self.fail_settings_write()
        try:
            rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--apply")
        finally:
            undo()
        self.assertEqual(rc, 1, err)
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertEqual(self.set_bytes(), set_before)
        self.assertEqual(self.backups(), backups_before)
        self.assertTrue(os.path.isdir("%s/demo/%s" % (self.store, self.v1)))
        self.assertTrue(os.path.isdir("%s/demo/%s" % (self.store, self.v2)))

    def test_rollback_with_failing_restore_says_restore_failed(self):
        self.assertEqual(self.install(self.c2)[0], 0)
        real_restore = self.mod.restore_bytes
        settings = self.settings
        backups_before = self.backups()

        def failing_restore(path, data):
            if path == settings:
                raise OSError("injected settings restore failure")
            return real_restore(path, data)

        undo = self.fail_settings_write()
        self.mod.restore_bytes = failing_restore
        try:
            rc, out, err = self.run_main("--mod", "demo", "--rollback", self.v1, "--apply")
        finally:
            undo()
            self.mod.restore_bytes = real_restore
        self.assertEqual(rc, 1)
        self.assertIn("RESTORE FAILED", err)
        self.assertNotIn("registry and settings restored", err)
        self.assertEqual(len(self.backups()), len(backups_before) + 1)

    def test_backup_unlink_failure_after_clean_restore_still_exit_1(self):
        real_unlink = os.unlink
        bdir = os.path.join(self.store, "backups")
        reg_before = self.reg_bytes()
        set_before = self.set_bytes()
        failed = []

        def failing_unlink(path, *a, **kw):
            if os.path.dirname(str(path)) == bdir:
                failed.append(str(path))
                raise OSError("injected backup unlink failure")
            return real_unlink(path, *a, **kw)

        undo = self.fail_settings_write()
        os.unlink = failing_unlink
        try:
            rc, out, err = self.install(self.c2)
        finally:
            os.unlink = real_unlink
            undo()
        self.assertEqual(rc, 1, err)
        self.assertEqual(len(failed), 1)
        self.assertIn("restored", err)
        self.assertNotIn("RESTORE FAILED", err)
        self.assertIn(failed[0], err)
        self.assertIn("injected backup unlink failure", err)
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertEqual(self.set_bytes(), set_before)
        self.assertFalse(os.path.exists("%s/demo/%s" % (self.store, self.v2)))

    def test_target_cleanup_failure_after_clean_restore_still_exit_1(self):
        real_rm = self.mod.rmtree_force
        target = "%s/demo/%s" % (self.store, self.v2)
        reg_before = self.reg_bytes()
        set_before = self.set_bytes()

        def failing_rm(path):
            if path == target:
                raise OSError("injected target removal failure")
            return real_rm(path)

        undo = self.fail_settings_write()
        self.mod.rmtree_force = failing_rm
        try:
            rc, out, err = self.install(self.c2)
        finally:
            self.mod.rmtree_force = real_rm
            undo()
        self.assertEqual(rc, 1, err)
        self.assertIn("restored", err)
        self.assertIn(target, err)
        self.assertIn("injected target removal failure", err)
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertEqual(self.set_bytes(), set_before)
        # the backup is still cleaned up even though the target could not be
        self.assertEqual(len(self.backups()), 1)

    def test_restore_bytes_leaves_no_temp_file_on_failure(self):
        real_replace = os.replace
        victim = os.path.join(self.root, "victim.json")
        with open(victim, "wb") as f:
            f.write(b"old")

        def failing_replace(src, dst, *a, **kw):
            if dst == victim:
                raise OSError("injected replace failure")
            return real_replace(src, dst, *a, **kw)

        os.replace = failing_replace
        try:
            with self.assertRaises(OSError):
                self.mod.restore_bytes(victim, b"new")
        finally:
            os.replace = real_replace
        self.assertEqual([n for n in os.listdir(self.root) if ".restore-" in n], [])
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), b"old")

    def test_make_backup_failure_leaves_no_partial_file_and_no_fd(self):
        bdir = os.path.join(self.store, "backups")
        before = self.backups()
        real_fsync, real_fdopen, real_open = os.fsync, os.fdopen, os.open
        opened = []

        def spy_open(path, *a, **kw):
            fd = real_open(path, *a, **kw)
            opened.append(fd)
            return fd

        def failing_fsync(fd):
            raise OSError("injected fsync failure")

        def failing_fdopen(*a, **kw):
            raise OSError("injected fdopen failure")

        for label, patch_name, patched in (("write", "fsync", failing_fsync), ("fdopen", "fdopen", failing_fdopen)):
            del opened[:]
            os.open = spy_open
            setattr(os, patch_name, patched)
            try:
                with self.assertRaises(OSError, msg=label):
                    self.mod.make_backup(self.store, b"data", "20260101T000000Z")
            finally:
                os.open = real_open
                os.fsync, os.fdopen = real_fsync, real_fdopen
            self.assertEqual(self.backups(), before, label)
            self.assertEqual(len(opened), 1, label)
            with self.assertRaises(OSError, msg=label + " fd still open"):
                os.fstat(opened[0])
        self.assertTrue(os.path.isdir(bdir))

    def test_settings_text_is_built_before_any_write(self):
        reg_before = self.reg_bytes()
        calls = []
        real_replace, real_restore = self.mod.replace_file, self.mod.restore_bytes

        def spy_replace(src, dst):
            calls.append(("replace", dst))
            return real_replace(src, dst)

        def spy_restore(path, data):
            calls.append(("restore", path))
            return real_restore(path, data)

        def broken_dump(obj, original_text):
            raise ValueError("injected format error")

        real_dump = self.mod.dump_settings
        self.mod.replace_file = spy_replace
        self.mod.restore_bytes = spy_restore
        self.mod.dump_settings = broken_dump
        try:
            rc, out, err = self.install(self.c2)
        finally:
            self.mod.replace_file = real_replace
            self.mod.restore_bytes = real_restore
            self.mod.dump_settings = real_dump
        self.assertEqual(rc, 1, err)
        self.assertEqual([c for c in calls if c[0] == "replace"], [])
        self.assertEqual(self.reg_bytes(), reg_before)
        self.assertFalse(os.path.exists("%s/demo/%s" % (self.store, self.v2)))
        self.assertEqual(len(self.backups()), 1)

    def test_unreproducible_settings_format_refused_under_dry_run_too(self):
        with open(self.settings, "rb") as f:
            obj = json.loads(f.read().decode("utf-8"))
        obj["note"] = "\u00e9"
        with open(self.settings, "w") as f:
            f.write(json.dumps(obj, indent=2, ensure_ascii=True) + "\n")
        before = snapshot(os.path.join(self.root, "store"), self.settings)
        rc, out, err = self.install(self.c2, "--dry-run")
        self.assertEqual(rc, 2, err)
        self.assertIn("formatting", err)
        self.assertEqual(out, "")
        self.assertEqual(before, snapshot(os.path.join(self.root, "store"), self.settings))

    def test_cli_requires_exactly_one_of_dry_run_apply(self):
        base = ["/usr/bin/python3", "-I", SCRIPT, "--mod", "demo", "--repo", self.repo, "--commit", self.c2,
                "--store", self.store, "--settings", self.settings]
        r = subprocess.run(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 2)
        r = subprocess.run(base + ["--dry-run", "--apply"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 2)
        r = subprocess.run(base + ["--dry-run"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout.decode())["status"], "would_install")


if __name__ == "__main__":
    unittest.main(verbosity=1)
