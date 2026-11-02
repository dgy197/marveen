#!/usr/bin/env python3
"""In-process test driver for scripts/sms/seeme-send.py (card bba8ca34).

Usage: python3 seeme-send-driver.py <seeme-send.py or a mutated copy> <paths.json> [seeme-send args...]

The production script reads no environment variable for its store paths, dashboard
address or log. Tests that need a fixture list, a fake dashboard or a fake gateway load
the module here and pass the paths to main(paths=...). paths.json holds the keys
internal_file, dash_token_file, env_file, log_file, dash_base (all optional).
stdin, stdout and the exit code are the script's own.
"""
import importlib.util
import json
import sys

script, paths_file = sys.argv[1], sys.argv[2]
with open(paths_file, encoding="utf-8") as fh:
    paths = json.load(fh)
spec = importlib.util.spec_from_file_location("seeme_send_under_test", script)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
sys.argv = [script] + sys.argv[3:]
mod.main(paths=paths)
