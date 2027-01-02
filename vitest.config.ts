import { defineConfig, configDefaults } from 'vitest/config'

// The Playwright suites are driven by their own configs, not by `vitest run`:
// tests/smoke/** by `npm run smoke` (playwright.config.ts, a running dashboard)
// and tests/browser/** by `npm run browser-verify`
// (playwright.browser.config.ts, the static front end). Playwright's test() API
// throws when collected under vitest, which fails the unit gate. Keep all
// vitest defaults; only carve out the e2e directories.
export default defineConfig({
  test: {
    // vendor/**: vendored third-party trees carry their OWN test files with
    // their own dependencies (the gmail fork's tests import nodemailer etc.,
    // which the root npm ci never installs) -- collecting them makes CI red
    // with zero failing tests, just three unloadable files (Marveen, #1224).
    // Running a vendor's suite is a separate workflow with the vendor's own
    // install, never this one.
    // dist/**: `npm run build` compiled every src/__tests__/*.test.ts into
    // dist/__tests__/*.test.js until it moved to tsconfig.build.json, an existing
    // install keeps those copies, and vitest collects them too -- measured
    // 2026-09-16: 888 files / 10723 tests instead of 444 / 5633, with 67 files
    // RED and not one real failure in them. The upgrade procedure is exactly
    // build-then-test, so this lands precisely where a red suite is least
    // affordable: either someone stops on a regression that does not exist, or
    // -- worse -- learns that "this many reds is normal", and a real failure
    // stops standing out among them.
    //
    // It is not covered by "keep all vitest defaults" above: as of vitest 4,
    // configDefaults.exclude is ONLY ['**/node_modules/**', '**/.git/**']
    // (measured, not assumed). Whatever the defaults used to carry, they do not
    // carry this, and the comment's premise quietly stopped holding.
    // plugins/*/tests/**: a Claude Code mod's own tests import
    // 'claude-code/testing', which exists only under `claude plugin test`
    // (the engine supplies it); under vitest they cannot even load. They are
    // run with `claude plugin test plugins/<mod>` (MODSTERMEK1005).
    // email-send-gate-script-exception / -self-gated: upstream tests of the named-script send exception, a feature
    // deliberately absent from this fork (card ff8723f2), so they are all red here. The absence is pinned by
    // send-exception-not-in-fork.test.ts. If the feature is ever taken, take both entries out.
    exclude: [
      ...configDefaults.exclude, 'dist/**', 'tests/smoke/**', 'tests/browser/**', 'vendor/**', 'plugins/*/tests/**',
      'src/__tests__/email-send-gate-script-exception.test.ts',
      'src/__tests__/email-send-gate-self-gated.test.ts',
    ],
    // vitest 4 enforces the 5s default testTimeout on tests that vitest 2 let
    // run long. Measured 2026-09-04 on the v2->v4 bump: three subprocess-spawning
    // tests (send-honesty-final, send-honesty-round2) took 15-30s, because they
    // shell out to the watchdog's Python replay script and waited for it; without
    // this line they red out as timeouts. That script and those three tests are
    // gone (REPLAYNOENVELOPE1114), but the budget stays: tests added since may
    // rely on it, and only a full suite run alone can show it is safe to lower.
    // This is a timeout budget, not a behavioural change.
    testTimeout: 60000,
    // global-live-install-gate: refuse the whole run ONCE, in the main process,
    // before any worker starts, when the checkout is a live install (same marker
    // list as the per-worker gate below, which stays as the second layer).
    // safe-vitest-sandbox-gate (card 9b4d8a33): refuse the run outside the scripts/safe-vitest.sh sandbox
    // (TMPDIR run dir + a refused $HOME write); first, so nothing else starts outside it. Off darwin it is
    // exempt (no sandbox-exec there: CI on ubuntu).
    // tmpdir-run-dir makes this run's scratch directory for the worker seams below; after the two gates.
    globalSetup: ['./src/__tests__/setup/safe-vitest-sandbox-gate.ts', './src/__tests__/setup/global-live-install-gate.ts', './src/__tests__/setup/tmpdir-run-dir.ts'],
    // Hard gates, run in every worker before any test module is imported:
    //  - assert-not-live-install: refuse to run inside a live install (see that
    //    setup file's header for the 2026-07-27 incident it prevents).
    //  - rm-guard: refuse recursive or forced deletes outside the temp dir, /tmp and
    //    this checkout (and inside the checkout's .git), for every in-process
    //    fs.rm*/rmdir* caller however it imports fs (child processes are not
    //    covered). Must stay AFTER assert-not-live-install.
    //  - assert-supported-node: refuse to run on a Node whose ABI the installed
    //    native modules were not built for, which otherwise reds out 40 files
    //    with errors that look like bugs in those files (2026-08-17).
    //  - default-ssh-dir-seam: point MARVEEN_SSH_DIR at a scratch directory so no
    //    test can write the operator's REAL ~/.ssh/authorized_keys. Not covered by
    //    the live-install gate above: that one inspects the CHECKOUT, and ~/.ssh is
    //    HOME-scoped -- a clean worktree run leaked 62 real keys (ENROLL813,
    //    2026-09-15). A seam, not a gate: it sets state, so it lives in its own file.
    //  - keychain-spawn-guard: no test may spawn the macOS `security` CLI, so no
    //    test can overwrite the live vault master key (card 31a6e54d). First, so
    //    the other setup files are covered too.
    //  - no-live-ollama: no test reaches a real Ollama (port 11434, and the
    //    launch-time EMBED_URL / OLLAMA_URL). The embedding call is answered
    //    "backend down" without a socket; any other connect there is refused and
    //    fails the test that made it. Suite runs reached the live Ollama
    //    unnoticed, because the embedding path swallows its own failures (MT1,
    //    card d4e7fea7, 2026-10-17).
    //  - embed-endpoint-seam: any fetch to an /api/embeddings or /api/embed path
    //    fails like a dead port, so no test run drives the operator's real
    //    embedding server (EMBEDSEAM1123). A test that stubs fetch itself
    //    (vi.stubGlobal) still gets its stub; MARVEEN_TEST_REAL_EMBED=1 turns
    //    the seam off.
    //  - user-systemd-seam: point XDG_RUNTIME_DIR at a per-slot scratch dir and
    //    the session bus at a dead socket, so no test can daemon-reload or
    //    otherwise drive the developer's live systemd user manager
    //    (USERSYSTEMDSEAM1208). MARVEEN_TEST_REAL_USER_SYSTEMD=1 turns it off.
    //  - tmpdir-seam: every worker gets its own TMPDIR, emptied before each test
    //    file, so a test that mkdtemp()s without a teardown stops piling up
    //    entries in the real /tmp (110k measured after weeks of runs, 2026-12-15).
    //    The worker dirs sit in a directory of the run's own (globalSetup above),
    //    so two runs at the same time do not empty each other's.
    //    MARVEEN_TEST_REAL_TMPDIR=1 turns it off.
    setupFiles: [
      './src/__tests__/setup/keychain-spawn-guard.ts',
      './src/__tests__/setup/assert-not-live-install.ts',
      // These three empty their own slots in the run directory, so they come before rm-guard; the guard then pins the
      // worker's own TMPDIR as its root.
      './src/__tests__/setup/default-ssh-dir-seam.ts',
      './src/__tests__/setup/user-systemd-seam.ts',
      './src/__tests__/setup/tmpdir-seam.ts',
      './src/__tests__/setup/rm-guard.ts',
      './src/__tests__/setup/assert-supported-node.ts',
      './src/__tests__/setup/no-live-ollama.ts',
      './src/__tests__/setup/embed-endpoint-seam.ts',
      './src/__tests__/setup/inbound-sig-test-key.ts',
    ],
  },
})
