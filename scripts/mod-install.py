#!/usr/bin/env python3
"""Install or roll back a hook mod into the immutable mod store (card ed54404d, s3).

  mod-install.py --mod <name> --repo <git repo> --commit <rev> (--dry-run|--apply)
  mod-install.py --mod <name> --rollback <sha12> (--dry-run|--apply)

The mod lives at plugins/<mod>/ in the repo at <rev>. An install builds the tree
from git blobs into <store>/<mod>/<sha12> (files 0444, dirs 0555), appends a
registry entry and swaps this mod's element in env.CLAUDE_CODE_PLUGIN_DIRS of the
channels settings. Exit codes: 0 ok, 2 refused before writing, 1 failed and restored.
Python 3.9 compatible (no `X | None`, no match).
"""
import argparse
import fcntl
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import time

DEFAULT_STORE = "/Users/gyorgydecsi/marveen/store/mods"
DEFAULT_SETTINGS = "/Users/gyorgydecsi/marveen/.channels-config/settings.json"
ENV_KEY = "CLAUDE_CODE_PLUGIN_DIRS"


class Refuse(Exception):
    """Refused before anything was written (exit 2)."""


def replace_file(src, dst):
    os.replace(src, dst)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def dump_registry(obj):
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def settings_format(original_text):
    """(indent, trailing newline) that reproduce the settings text byte-exact, or None."""
    nl = "\n" if original_text.endswith("\n") else ""
    for indent in (2, 4, 1):
        if json.dumps(json.loads(original_text), indent=indent, ensure_ascii=False) + nl == original_text:
            return indent, nl
    return None


def dump_settings(obj, original_text):
    """Re-dump settings in the original format; refuses a format it cannot reproduce."""
    fmt = settings_format(original_text)
    if fmt is None:
        raise ValueError("settings format is not reproducible")
    return json.dumps(obj, indent=fmt[0], ensure_ascii=False) + fmt[1]


def git(repo, *args):
    try:
        r = subprocess.run(["git", "-C", repo] + list(args), stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, check=False)
    except OSError as e:
        raise Refuse("cannot run git: %s" % e)
    if r.returncode != 0:
        raise Refuse("git %s failed: %s" % (" ".join(args[:2]), r.stderr.decode("utf-8", "replace").strip()))
    return r.stdout


def now_parts():
    t = time.time()
    g = time.gmtime(t)
    return (time.strftime("%Y-%m-%dT%H:%M:%SZ", g), int(t), time.strftime("%Y%m%dT%H%M%SZ", g))


def rmtree_force(path):
    for dirpath, dirnames, filenames in os.walk(path):
        try:
            os.chmod(dirpath, 0o755)
        except OSError:
            pass
    shutil.rmtree(path, ignore_errors=True)


def safe_rel(path):
    if not path or path.startswith("/") or "\\" in path:
        return False
    return all(p not in ("", ".", "..") for p in path.split("/"))


def read_source(repo, mod, commit):
    """Return (full_commit, tree, files{rel: {blob, mode, sha256}}, contents{rel: bytes})."""
    full = git(repo, "rev-parse", "--verify", commit + "^{commit}").decode().strip()
    prefix = "plugins/%s/" % mod
    tree = git(repo, "rev-parse", "%s:plugins/%s" % (full, mod)).decode().strip()
    raw = git(repo, "ls-tree", "-r", "-z", full, "--", prefix)
    files, contents = {}, {}
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta, _, path = rec.decode("utf-8", "surrogateescape").partition("\t")
        mode, typ, blob = meta.split(" ")
        if mode == "120000":
            raise Refuse("symlink in plugin tree: %s" % path)
        if mode == "160000":
            raise Refuse("submodule in plugin tree: %s" % path)
        if typ != "blob":
            raise Refuse("unexpected tree entry %s %s" % (typ, path))
        rel = path[len(prefix):]
        if not path.startswith(prefix) or not safe_rel(rel):
            raise Refuse("unsafe path in plugin tree: %r" % path)
        data = git(repo, "cat-file", "blob", blob)
        files[rel] = {"blob": blob, "mode": mode, "sha256": sha256(data)}
        contents[rel] = data
    if not files:
        raise Refuse("no files under %s at %s" % (prefix, full[:12]))
    return full, tree, dict(sorted(files.items())), contents


def verify_dir(target, files):
    """Return a list of problems comparing the dir on disk with files{rel: {sha256}}."""
    problems = []
    seen = set()
    for dirpath, dirnames, filenames in os.walk(target):
        for n in filenames + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            p = os.path.join(dirpath, n)
            rel = os.path.relpath(p, target)
            seen.add(rel)
            if os.path.islink(p) or not os.path.isfile(p):
                problems.append("not a regular file: %s" % rel)
                continue
            if rel not in files:
                problems.append("extra file: %s" % rel)
                continue
            with open(p, "rb") as f:
                if sha256(f.read()) != files[rel]["sha256"]:
                    problems.append("sha256 differs: %s" % rel)
    for rel in files:
        if rel not in seen:
            problems.append("missing file: %s" % rel)
    return problems


def load_state(store, settings_path):
    reg_path = os.path.join(store, "REGISTRY.json")
    try:
        with open(reg_path, "rb") as f:
            reg_bytes = f.read()
        registry = json.loads(reg_bytes.decode("utf-8"))
        with open(settings_path, "rb") as f:
            set_bytes = f.read()
        settings = json.loads(set_bytes.decode("utf-8"))
    except (OSError, ValueError) as e:
        raise Refuse("cannot read registry/settings: %s" % e)
    if not isinstance(registry, dict) or not isinstance(registry.get("entries"), list):
        raise Refuse("registry has no entries list")
    env = settings.get("env") if isinstance(settings, dict) else None
    if not isinstance(env, dict) or not isinstance(env.get(ENV_KEY), str):
        raise Refuse("settings has no env.%s string" % ENV_KEY)
    if settings_format(set_bytes.decode("utf-8")) is None:
        raise Refuse("settings formatting cannot be reproduced (indent 2/4/1, no \\u escapes); "
                     "refusing to re-format it")
    return reg_path, reg_bytes, registry, set_bytes, settings


def swap_element(plugin_dirs, store, mod, target):
    prefix = "%s/%s/" % (store, mod)
    parts = plugin_dirs.split(":")
    idx = [i for i, e in enumerate(parts) if e.startswith(prefix)]
    if len(idx) != 1:
        raise Refuse("%s has %d elements under %s (need exactly 1)" % (ENV_KEY, len(idx), prefix))
    old = parts[idx[0]]
    parts[idx[0]] = target
    return ":".join(parts), old


def write_atomic(path, data, mode):
    tmp = "%s.tmp-%d" % (path, os.getpid())
    fd = os.open(tmp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        replace_file(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def restore_bytes(path, data):
    """Restore without the (possibly failing) replace_file hook."""
    mode = stat.S_IMODE(os.stat(path).st_mode) if os.path.exists(path) else 0o600
    tmp = "%s.restore-%d" % (path, os.getpid())
    try:
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def build_tree(store, mod, sha, contents, files):
    parent = os.path.join(store, mod)
    os.makedirs(parent, exist_ok=True)
    tmp = os.path.join(parent, ".tmp-%s-%d" % (sha, os.getpid()))
    os.mkdir(tmp, 0o700)
    try:
        dirs = set()
        for rel, data in contents.items():
            p = os.path.join(tmp, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
            with open(p, "rb") as f:
                if sha256(f.read()) != files[rel]["sha256"]:
                    raise OSError("sha256 mismatch after write: %s" % rel)
            d = os.path.dirname(rel)
            while d:
                dirs.add(d)
                d = os.path.dirname(d)
        for rel in contents:
            os.chmod(os.path.join(tmp, rel), 0o444)
        for d in sorted(dirs, key=lambda x: -x.count("/")):
            os.chmod(os.path.join(tmp, d), 0o555)
        os.chmod(tmp, 0o555)
    except BaseException:
        rmtree_force(tmp)
        raise
    return tmp


def make_backup(store, set_bytes, stamp):
    bdir = os.path.join(store, "backups")
    os.makedirs(bdir, exist_ok=True)
    base = "channels-settings-pre-enable-%s-%d" % (stamp, os.getpid())
    n = 0
    while True:
        path = os.path.join(bdir, base + (".json" if n == 0 else "-%d.json" % n))
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except FileExistsError:
            n += 1
            if n > 50:
                raise
    try:
        with os.fdopen(fd, "wb") as f:
            fd = None  # now owned by the file object
            f.write(set_bytes)
            f.flush()
            os.fsync(f.fileno())
    except BaseException:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(path)
        except OSError:
            pass
        raise
    return path


def backup_pattern(store):
    return os.path.join(store, "backups", "channels-settings-pre-enable-<UTC-stamp>-<pid>.json")


def plan_install(args, store, settings_path):
    full, tree, files, contents = read_source(args.repo, args.mod, args.commit)
    sha = full[:12]
    pj = contents.get(".claude-plugin/plugin.json")
    if pj is None:
        raise Refuse("missing .claude-plugin/plugin.json")
    try:
        version = json.loads(pj.decode("utf-8")).get("version")
    except (ValueError, AttributeError):
        version = None
    if not isinstance(version, str) or not version:
        raise Refuse("plugin.json has no version")
    hook = contents.get("hooks/%s.py" % args.mod)
    if hook is None:
        raise Refuse("missing hooks/%s.py" % args.mod)
    script_sha = sha256(hook)[:12]
    target = os.path.join(store, args.mod, sha)

    reg_path, reg_bytes, registry, set_bytes, settings = load_state(store, settings_path)
    before = settings["env"][ENV_KEY]
    after, _old = swap_element(before, store, args.mod, target)
    entries = registry["entries"]
    same = [e for e in entries if e.get("mod") == args.mod and e.get("commit") == full]
    clash = [e for e in entries if e.get("mod") == args.mod and e.get("sha") == sha and e.get("commit") != full]
    if clash:
        raise Refuse("registry already has %s/%s for a different commit" % (args.mod, sha))
    exists = os.path.lexists(target)
    status = "would_install"
    if exists:
        problems = verify_dir(target, files)
        if problems:
            raise Refuse("target %s exists but differs (%s); not repairing" % (target, "; ".join(problems[:5])))
        if not same:
            raise Refuse("target %s exists, matches the commit, but the registry has no entry (unknown provenance)" % target)
        if before != after:
            raise Refuse("target and registry entry exist but settings do not point at it; use --rollback %s" % sha)
        status = "already_installed"
    elif same:
        raise Refuse("registry has an entry for %s but %s is missing on disk" % (full[:12], target))

    return {
        "kind": "install", "status": status, "full": full, "sha": sha, "tree": tree, "files": files,
        "contents": contents, "version": version, "script_sha": script_sha, "target": target,
        "target_exists": exists, "before": before, "after": after,
        "reg_path": reg_path, "reg_bytes": reg_bytes, "registry": registry,
        "set_bytes": set_bytes, "settings": settings,
        "unchanged": ["%s/%s" % (e.get("mod"), e.get("sha")) for e in entries],
        "entries_after": len(entries) + (0 if status == "already_installed" else 1),
    }


def plan_rollback(args, store, settings_path):
    reg_path, reg_bytes, registry, set_bytes, settings = load_state(store, settings_path)
    entries = registry["entries"]
    found = [e for e in entries if e.get("mod") == args.mod and e.get("sha") == args.rollback]
    if len(found) != 1:
        raise Refuse("registry has %d entries for %s/%s" % (len(found), args.mod, args.rollback))
    entry = found[0]
    target = os.path.join(store, args.mod, args.rollback)
    if entry.get("path") != target or not os.path.isdir(target):
        raise Refuse("registry path %r does not match an existing %s" % (entry.get("path"), target))
    problems = verify_dir(target, entry.get("files") or {})
    if problems or not entry.get("files"):
        raise Refuse("target %s does not match its registry entry (%s)" % (target, "; ".join(problems[:5])))
    before = settings["env"][ENV_KEY]
    after, _old = swap_element(before, store, args.mod, target)
    status = "already_active" if before == after else "would_roll_back"
    return {
        "kind": "rollback", "status": status, "full": entry.get("commit"), "sha": args.rollback,
        "tree": entry.get("tree"), "files": entry["files"], "version": entry.get("version"),
        "script_sha": entry.get("script_sha"), "target": target, "target_exists": True,
        "before": before, "after": after, "entry": entry,
        "reg_path": reg_path, "reg_bytes": reg_bytes, "registry": registry,
        "set_bytes": set_bytes, "settings": settings,
        "unchanged": ["%s/%s" % (e.get("mod"), e.get("sha")) for e in entries if e is not entry],
        "entries_after": len(entries),
    }


def report(plan, args, store, status):
    return {
        "action": plan["kind"], "mod": args.mod, "commit": plan["full"], "sha": plan["sha"],
        "target": plan["target"], "target_exists": plan["target_exists"],
        "files_count": len(plan["files"]), "version": plan["version"], "script_sha": plan["script_sha"],
        "tree": plan["tree"], "plugin_dirs_before": plan["before"], "plugin_dirs_after": plan["after"],
        "registry_entries_before": len(plan["registry"]["entries"]),
        "registry_entries_after": plan["entries_after"],
        "unchanged_entries": plan["unchanged"],
        "backup_would_be": backup_pattern(store), "status": status,
    }


def apply_plan(plan, args, store, settings_path):
    """Write phase. Returns the final status; raises on failure after restoring."""
    at, at_epoch, stamp = now_parts()
    created_target = False
    tmp = None
    backup = None
    try:
        if plan["kind"] == "install":
            tmp = build_tree(store, args.mod, plan["sha"], plan["contents"], plan["files"])
            os.rename(tmp, plan["target"])
            tmp = None
            created_target = True
        backup = make_backup(store, plan["set_bytes"], stamp)
        registry = json.loads(plan["reg_bytes"].decode("utf-8"))
        enabled = {"at": at, "at_epoch": at_epoch, "settings_backup": backup, "value": plan["after"]}
        if plan["kind"] == "install":
            registry["entries"].append({
                "commit": plan["full"], "enabled": enabled, "files": plan["files"], "installed_at": at,
                "mod": args.mod, "path": plan["target"], "script_sha": plan["script_sha"], "sha": plan["sha"],
                "source_repo": args.source_repo_label or os.path.realpath(args.repo),
                "tree": plan["tree"], "version": plan["version"],
            })
        else:
            for e in registry["entries"]:
                if e.get("mod") == args.mod and e.get("sha") == plan["sha"]:
                    e.setdefault("reenabled", []).append(enabled)
        # Build every text first: a formatting error then needs no registry restore.
        reg_text = dump_registry(registry)
        new_settings = json.loads(plan["set_bytes"].decode("utf-8"))
        new_settings["env"][ENV_KEY] = plan["after"]
        text = dump_settings(new_settings, plan["set_bytes"].decode("utf-8"))
        reg_mode = stat.S_IMODE(os.stat(plan["reg_path"]).st_mode)
        set_mode = stat.S_IMODE(os.stat(settings_path).st_mode)
        write_atomic(plan["reg_path"], reg_text.encode("utf-8"), reg_mode)
        write_atomic(settings_path, text.encode("utf-8"), set_mode)
    except BaseException as e:
        errors = []
        for path, data in ((plan["reg_path"], plan["reg_bytes"]), (settings_path, plan["set_bytes"])):
            try:
                restore_bytes(path, data)
            except OSError as e2:
                errors.append("restore of %s failed: %s" % (path, e2))
        if tmp:
            rmtree_force(tmp)
        if errors:
            # The registry or settings may still point at the new target: keep it and the backup.
            raise RuntimeError("apply failed (%s: %s); RESTORE FAILED, fix by hand: %s; kept target=%s backup=%s" % (
                type(e).__name__, e, "; ".join(errors), plan["target"] if created_target else "-", backup or "-"))
        leftovers = []
        if created_target:
            try:
                rmtree_force(plan["target"])
            except BaseException as e3:
                leftovers.append("could not remove %s: %s" % (plan["target"], e3))
        if backup:
            try:
                os.unlink(backup)
            except OSError as e3:
                leftovers.append("could not remove %s: %s" % (backup, e3))
        msg = "apply failed (%s: %s); registry and settings restored" % (type(e).__name__, e)
        if leftovers:
            msg += "; cleanup incomplete, remove by hand: %s" % "; ".join(leftovers)
        raise RuntimeError(msg)
    return "installed" if plan["kind"] == "install" else "rolled_back"


def parse_args(argv):
    ap = argparse.ArgumentParser(description="Install or roll back a hook mod in the mod store.")
    ap.add_argument("--mod", required=True)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--commit", help="git rev of the mod source")
    src.add_argument("--rollback", metavar="SHA12", help="re-enable an installed version")
    ap.add_argument("--repo", help="git repo holding plugins/<mod>/ (needed with --commit)")
    ap.add_argument("--store", default=DEFAULT_STORE)
    ap.add_argument("--settings", default=DEFAULT_SETTINGS)
    ap.add_argument("--source-repo-label", default=None)
    act = ap.add_mutually_exclusive_group(required=True)
    act.add_argument("--dry-run", action="store_true")
    act.add_argument("--apply", action="store_true")
    args = ap.parse_args(argv)
    if args.commit and not args.repo:
        ap.error("--commit needs --repo")
    if not args.mod or "/" in args.mod or args.mod.startswith("."):
        ap.error("bad --mod")
    if args.rollback is not None and (len(args.rollback) != 12 or not all(c in "0123456789abcdef" for c in args.rollback)):
        ap.error("--rollback needs a 12-char lowercase hex sha")
    return args


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    store = os.path.abspath(args.store).rstrip("/")
    settings_path = os.path.abspath(args.settings)
    planner = plan_install if args.commit else plan_rollback
    lock = None
    try:
        if args.apply:
            if not os.path.isdir(store):
                raise Refuse("store %s does not exist" % store)
            lock = open(os.path.join(store, ".mod-install.lock"), "w")
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        plan = planner(args, store, settings_path)
        status = plan["status"]
        if args.apply and status in ("would_install", "would_roll_back"):
            status = apply_plan(plan, args, store, settings_path)
        print(json.dumps(report(plan, args, store, status), indent=2, sort_keys=True))
        if status in ("already_installed", "already_active"):
            print("%s: nothing written" % status.replace("_", " "), file=sys.stderr)
        return 0
    except Refuse as e:
        print("refused: %s" % e, file=sys.stderr)
        return 2
    except RuntimeError as e:
        print("failed: %s" % e, file=sys.stderr)
        return 1
    finally:
        if lock is not None:
            lock.close()


if __name__ == "__main__":
    sys.exit(main())
