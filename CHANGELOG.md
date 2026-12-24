# Changelog

All notable changes to Sentinel will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.14.0] - 2026-12-24

- Add an optional SwiftUI Monitor for macOS 14 or later. Review important changes, group repeated activity, and reopen individual events from urgent notifications.
- Review local Codex Desktop, CLI and subagent activity by task. Inspect file changes, explanations and on-demand comparisons. Codex session collection is opt-in.
- Track sensitive file moves and register newly available watch paths. Separate pre-boot and post-boot coverage gaps, identify sleep only with clock evidence and recheck the first agent scan.
- Route local alerts through the installed Monitor. Serialize concurrent delivery attempts and preserve the latest notification click across an in-flight refresh.
- Install the daemon with pipx and optionally add the matching Monitor ZIP. The app uses an ad-hoc signature and is not notarized. See [installation and recovery](monitor/INSTALL.md).

## [0.14.0rc3] - 2026-12-22

- Keep Monitor refresh scheduling independent of view updates and recheck delayed status after wake.
- Group local Codex Desktop, CLI and subagent edits by task. Show review evidence and optional local before-and-after comparisons without saving conversation or file bodies in the audit log.

- Record protected destinations of file moves, including AI instructions and MCP settings, even when the source is an ignored draft. Match incoming and outgoing trace evidence separately.
- Preserve Codex read positions across unrelated settings reloads. Watch for the first session in an initially missing directory, skip validated parent history in child threads, and recover metadata from large encoded tool responses.
- Recheck overdue parser status once after four seconds and keep the historical gap visible.

- Reserve Home previews and the activity badge for unresolved cautions. Keep lower-priority checks accessible in Activity and make Codex work summaries available on demand.
- Distinguish deletion signals from confirmed removals and moves. Keep narrowly matched Herdr statistics changes in review without asserting which app made them.

## [0.14.0rc2] - 2026-12-19

- Show Claude Code recording, Bash registration, local probe and past invocation evidence separately from Codex session collection and project boundary configuration.
- Prioritize important changes, classify targets locally and summarize repeated file operations without counting bulk observations as distinct files. Keep individual audit IDs searchable.
- Deliver one alert for overlapping rules on one event. Keep new critical targets and escalations visible during cooldown. Coalesce paired create and modify notifications for the same write within two seconds.
- See [installation and recovery](monitor/INSTALL.md).

## [0.14.0rc1] - 2026-12-19

- Add the versioned snapshot CLI and a separate macOS 14+ SwiftUI Monitor with local review state, timeline, coverage diagnostics and event detail navigation.
- Register optional watch paths when they appear. Distinguish waiting, partial, expired and unavailable coverage.
- Route saved critical events to Monitor by UUID. Redact local fallback notifications. The viewer is an optional architecture-specific, ad-hoc signed ZIP.
- See [installation and recovery](monitor/INSTALL.md).

## [0.13.1] - 2026-12-19

- Monitor established TCP connections of recognized AI processes owned by the current user when macOS denies system-wide access.
- Show network scope in `sentinel doctor` and report partial coverage when a matching process cannot be inspected. Short-lived connections between polls can be missed.

## [0.13.0] - 2026-12-19

- Separate live daemon evidence, stale collector snapshots, local Bash decisions and one-time Claude Code hook receipts.
- Add local heartbeat history, opt-in Codex CLI exec records and explicit project boundary review for Claude Write/Edit requests.
- Review local exceptions and uncertain intervals with `sentinel sessions --since 12h` or the menu bar. See [usage and downgrade notes](docs/usage/v0.13-review.md).

## [0.12.0] - 2026-12-18

**Before upgrading** — A failed first upgrade from v0.11.2 can leave the service stopped even after package rollback. Check the service before resuming monitoring. If an installed `terminal-notifier` lacks permission, macOS alerts can fail without a second attempt through `osascript`. See the [recovery and notification checks](docs/usage/v0.12-upgrade.md).

- Preserve existing LaunchAgents across reinstall failures and reject mismatched installation targets.
- Reload unrelated settings even when optional session directories are missing.
- Verify service state before upgrades and check the new PID after restart. The menu bar distinguishes current, installed, locked and failed updates.
- Report per-channel notification test results and exit with an error on incomplete delivery.

- Removed implicit working-directory config and audit storage. Use `--config ./config.yaml` for project settings.
- Keep delivering critical alerts when audit writes fail and expose `storage_failures` separately from queue drops.

- Managed installation paths, restricted local file permissions and explicit remote notification configuration.
- External summaries omit command text, paths and repository details. Legacy generated topics require review.
- Fixed scoring before logging, timezone filters, session tailing, reload propagation and update recovery.
- Added queue and collector diagnostics in doctor. Python 3.9+ required.

## [0.11.2] - 2026-05-07

Patch release. Quality-of-life fix for users intentionally running with
one of the macOS security controls disabled.

### Added
- **`security_posture.ignore` config key** — suppresses the
  recurring "Security Posture Risk" warning for controls the user
  intentionally keeps disabled (e.g., Firewall off for VPN tooling
  / dev workflows; FileVault off on a personal Mac for key-recovery
  reasons). Valid entries: `firewall`, `gatekeeper`, `filevault`
  (case-insensitive). Default `[]` — no behavior change for users
  who do not opt in.

  ```yaml
  security_posture:
    ignore: [firewall]   # Firewall warning silenced; Gatekeeper /
                         # FileVault still warn if disabled
  ```

  Validation is fail-soft per ADR 0005 §D3 — invalid types
  (non-list, non-string elements) and unknown control names are
  dropped with a `WARNING` so a typo never aborts daemon startup.
  9 new tests cover positive / negative paths, case-insensitive
  matching, multi-control combos, and every fail-soft branch.

## [0.11.1] - 2026-05-07

Critical bug fix. **All v0.11.0 PyPI users running `sentinel-app`
should upgrade.**

### Fixed
- **`rumps` and `ruamel.yaml` were not declared as required runtime
  dependencies** — they sat in `[project.optional-dependencies] app`
  while `[project.scripts] sentinel-app` was unconditionally exposed.
  Users running `sentinel-app` after a default `pipx install
  sentinel-mac` (or any clean PyPI install) hit
  `ModuleNotFoundError: No module named 'rumps'` immediately, then
  after `pipx inject sentinel-mac rumps`, hit `No module named
  'ruamel'` on the next import. The menu bar app — a flagship
  feature of sentinel-mac — was effectively broken on every clean
  install. Same shape of bug as v0.10.3 (`packaging` missing).
- Fix: promoted both `rumps>=0.4.0,<1` and `ruamel.yaml>=0.18,<1`
  to `[project] dependencies`. The `[app]` extras alias is kept
  empty for backwards compatibility (no-op so existing
  `pipx install "sentinel-mac[app]"` invocations still work).

### Changed
- **AST-scanner regression test** — `tests/test_dependencies.py`
  gained `test_all_top_level_imports_declared` which walks every
  `.py` under `sentinel_mac/`, parses imports, and asserts every
  external package is declared in `pyproject.toml`. Catches both
  v0.10.3 and v0.11.1 bug shapes automatically — no hand-curated
  list to keep in sync. Verified the same scanner would have
  flagged `rumps` and `ruamel.yaml` as missing under the v0.11.0
  state.
- Two new explicit-import smoke tests (`test_rumps_is_importable`,
  `test_ruamel_yaml_is_importable`) and an end-to-end import test
  for `sentinel_mac.menubar_app` so the failure surfaces with a
  clear assertion message rather than as a downstream
  ModuleNotFoundError.

## [0.11.0] - 2026-05-06

The "first install" release. Closes the symmetric counterpart to
v0.10's self-update — direct response to the user signal "이번
업그레이드 경험은 매우 간단했어. 그런데 첫 설치 경험은 너무 복잡하고
어려웠어." Single-theme cycle, single ADR (0011 — First-Install Flow).
907 → 975 tests (+68).

### Highlights for users

- **`sentinel install` — one-shot first install**. Prior to this
  version, a fresh PyPI install required four manual steps
  (`sentinel --init-config` → write a LaunchAgent plist by hand →
  `launchctl load` → `sentinel doctor` to verify). v0.11 collapses
  all four into a single command:

  ```bash
  pipx install sentinel-mac
  sentinel install
  ```

  Behind the scenes: detect install method (PIPX / pip-venv) →
  ensure config exists → create data dir → render LaunchAgent plist
  with the correct binary path → `launchctl load` → verify daemon
  via `launchctl list` + `sentinel --version` subprocess + run
  `sentinel doctor` for a final health check. Idempotent (re-running
  shows "already installed"); rolls back on any step failure;
  detects existing dev `install.sh` deployments and refuses to
  silently overwrite them without `--force`.
- **`sentinel uninstall` — symmetric teardown.** Default mode stops
  the daemon and removes the LaunchAgent plist while preserving
  config and event history. `--purge` additionally deletes config
  and all events with a strong "**THIS WILL DELETE YOUR EVENT
  LOG**" confirmation. Non-TTY invocation auto-cancels with a
  `WARNING` so cron / CI never accidentally wipe data.
- **EDITABLE / SYSTEM_UNSAFE / Homebrew installs are explicitly
  rejected** (exit 3 + manual guidance). `sentinel install` is for
  operational PyPI deployments; dev workflows continue to use
  `install.sh`. Homebrew support lands in v0.12+ once a formula is
  published.
- **Quick Start reordered**: `pipx install sentinel-mac && sentinel
  install` is now Option 1 (Recommended). `install.sh` moved to
  Option 3 (source-tree development only) — it remains supported
  for contributors but the README and the script's own header
  point most users at the new path.

### Added (v0.11 ADR 0011 Track A — `sentinel install`)
- New `sentinel install [--force | --no-launchagent | --yes | --json]`
  command. Exit codes: 0 (success), 1 (error), 2 (already
  installed), 3 (unsupported install method). 7-step sequence
  enforced (D2): detect → config → data dir → plist → launchctl
  load → verify → banner. Per-step rollback so a failed install
  does not leave half-applied state.
- New `sentinel_mac/installer/` package: `plist.py` (pure XML
  rendering + parsing for D5 dev-conflict detection), `config_init.py`
  (template-driven config bootstrap via `importlib.resources`),
  `verify.py` (`launchctl list` + version-subprocess + doctor-subprocess
  health verification — same `subprocess` pattern as ADR 0010 §D3
  `verify_running_version` for consistency).
- `sentinel_mac/config.example.yaml` is now bundled in the wheel
  (declared in `[tool.setuptools.package-data]`) so a clean PyPI
  install has the template available without a separate `pip
  download`.
- ADR 0004 §D2 envelope `kind="install"` / `kind="install_error"`
  for `--json` output.

### Added (v0.11 ADR 0011 Track B — `sentinel uninstall`)
- New `sentinel uninstall [--purge | --keep-launchagent | --yes | --json]`
  command. Exit codes: 0 (success), 1 (error), 2 (not installed).
  Standard mode: `launchctl bootout` (modern) → `unload` fallback,
  remove plist, preserve config + events. `--purge` mode:
  additionally remove config + `events/*.jsonl` +
  `updater/skipped_versions.txt`. Data directory itself is NOT
  removed (user may store unrelated files there).
- New `sentinel_mac/installer/uninstall.py` helpers covering
  bootout/unload fallback, plist deletion, purge target enumeration,
  and batch removal with separated error reporting.
- ADR 0004 §D2 envelope `kind="uninstall"` / `kind="uninstall_error"`.
- ADR 0011 Status: Proposed → **Accepted** — Track A + B together
  freeze the install/uninstall contract.

### Changed (v0.11 ADR 0011 Track C — Documentation reorder)
- **README "Quick Start"** restructured: `pipx install sentinel-mac
  && sentinel install` is now Option 1 (Recommended). Old Option 2
  (`install.sh`) moved to Option 3 (development only). Old Option 3
  (manual pip + handwritten plist) is now Option 2.
- **`install.sh` header**: marked "for SOURCE-TREE DEVELOPMENT
  only" with direct pointer to `pipx install + sentinel install`
  for operational use. The script itself is unchanged — just
  surfaced the dev-only intent that was already implicit.

## [0.10.3] - 2026-05-05

Critical bug fix. **All v0.10.x users running `sentinel update` should
upgrade.**

### Fixed
- **Missing `packaging` runtime dependency** — v0.10 Track A added
  `from packaging.version import Version` to `updater/version.py`
  for PEP 440 version comparison, but `packaging` was not added to
  `[project] dependencies`. PyPI installs (pipx / pip-venv) created
  via `pipx install sentinel-mac` got a minimal venv that does not
  include `packaging` transitively. As a result, **every call to
  `sentinel update --check` or `--apply` from a clean PyPI install
  raised `ModuleNotFoundError: No module named 'packaging'`** and
  exited 1 — the self-update feature was effectively broken for the
  exact users it was built for.
- The bug was masked during development because dev environments
  (editable install + `pip install -e .`) get `packaging` from
  setuptools/pip transitively.

### Changed
- `pyproject.toml` `dependencies` now lists `packaging>=21,<26`.
  Added a regression test (`tests/test_dependencies.py`) that
  imports `packaging` from a clean process to fail-fast on this
  shape of bug in the future.

## [0.10.2] - 2026-05-05

Patch release. Single-purpose perf fix carried over from v0.9 Track 1
deferred work.

### Performance
- **`FSWatcher._identify_actor` lsof cache fixed** — the prior cache
  was functionally a no-op: it only stored positive results (paths
  with a known holder) under a single global timestamp, so the most
  common case (fs events on freshly-created files with no holder)
  paid the macOS `lsof` cost on every call (~290ms each, measured).
  Fix: per-path TTL with LRU eviction, both positive and negative
  results cached, TTL bumped from 2s to 30s (lsof on macOS is too
  slow for a 10-path rotation to complete inside 2s). Speedup on the
  three measured burst patterns:
    - `repeat` (1 path × 100): 33.9s → 0.28s — **121×**
    - `mixed`  (10 paths × 10): 36.0s → 2.9s — **12.5×**
    - `unique` (100 unique): 33.6s → 29.6s — 1.13× (bound by
      fundamental lsof per-file cost; directory-batch is a Phase 2
      follow-up)
  Public API unchanged. Reproducer at `scripts/profile_lsof.py`,
  full investigation at `docs/perf/v0.11-lsof-2026-05-05.md`.

## [0.10.1] - 2026-05-05

Patch release. No new features, two follow-ups to v0.10.0 work:

### Added
- **`event_log_retention_days` config key** — exposes the JSONL audit
  log retention window (`<data_dir>/events/YYYY-MM-DD.jsonl`) to
  `config.yaml`. Default 90 (unchanged). Validated as a positive
  integer; invalid values (zero, negative, string, float, bool) fall
  back to 90 with a `WARNING` (fail-soft per ADR 0005 §D3). Picked
  up live by SIGHUP reload via the existing `_event_logger.close()
  → reopen` path. Surfaced from `EventLogger`'s constructor kwarg
  that already existed but had no config wiring through v0.10.0.

### Documentation
- **`docs/usage/event-logs.md`** — new how-to guide for inspecting
  the JSONL audit log: file location resolution (pipx / pip / source
  / `SENTINEL_DATA_DIR`), event shape with ADR 0004 §D3 additive
  detail policy, `sentinel --report` filter combinations, `jq`
  recipes (count by type, PID tracing, forensic context extraction,
  time-range slicing, live tail, CSV export), optional one-shot
  SQLite import, and the rationale for choosing JSONL over a
  database. README "Commands" section gains a one-line pointer to
  the new doc.

## [0.10.0] - 2026-05-05

The "self-update" release. Single-theme cycle, single ADR (0010 —
Self-Update). Closes the UX gap noted by users with the menu bar app:
prior to this version, updating required four terminal commands
(`launchctl unload` → `pip install -U` → `launchctl load` → verify);
now it is one CLI command or one menu click. 779 tests → 877 (+98).

### Highlights for users

- **`sentinel update` CLI** — one command replaces the four-step
  manual upgrade dance. `--check` queries PyPI for the latest
  version (on-demand only — the daemon never polls autonomously,
  preserving the "nothing leaves the machine without user action"
  invariant from ADR 0001~0007). `--apply` runs the full sequence:
  exclusive lock → stop daemon → install (pipx or pip-venv) →
  restart daemon → verify. Best-effort rollback on upgrade failure.
- **Menu bar "Check for Updates…"** — new menu item just above
  Quit. Click → background `--check`. If a new version is found, a
  modal dialog offers "Update Now" / "Skip This Version" / "Cancel".
  "Update Now" runs `--apply --yes` and notifies on success or
  failure. "Skip This Version" records the version in
  `<data_dir>/updater/skipped_versions.txt` so it does not prompt
  again. The menu bar icon does **not** gain an update badge —
  that visual remains reserved for active security alerts.
- **Install-method auto-detection** — distinguishes pipx, pip-venv,
  Homebrew, editable/source, and system-Python installs by pure
  path heuristics on `sys.executable` and `sentinel_mac.__file__`
  (no subprocess to `pip show`). Each method routes to the right
  upgrade command; editable installs and system-Python configs
  early-exit with manual guidance instead of risking a broken
  state.
- **Skipped versions** — versions chosen via "Skip This Version"
  persist between sessions in `<data_dir>/updater/skipped_versions.txt`
  (one version per line, sorted on write). Future `--check`
  invocations from the menu bar respect the list silently.
- **Menu bar app self-update note** — when the menu bar app
  initiates an upgrade, the daemon is restarted automatically but
  the menu bar process itself stays on the old code; the success
  notification asks the user to "Quit and relaunch the menu bar
  app to load the new code." Auto-relaunch is deferred to v0.11
  (rumps lifecycle complications).

### Known limitations

- Homebrew install method is detected but `--apply` exits with
  manual guidance (`brew upgrade sentinel-mac`); the formula does
  not exist yet. Real Homebrew upgrade lands in v0.11+ once a
  formula is published.
- `pip` is not atomic — a network cut mid-install can leave a
  partial upgrade. Best-effort rollback (re-pin to old version)
  mitigates but cannot fully eliminate; the failure path prints
  manual recovery commands.
- The menu bar process must be quit and relaunched manually after
  a successful update; auto-relaunch is a v0.11 candidate.

### Added (v0.10 ADR 0010 Track C)

- **Menu bar "Check for Updates…" item** — new menu item positioned before Quit. Clicking spawns a background thread to run `sentinel update --check --json` without blocking the UI.
- **Update availability dialog** — when a new version is detected, a macOS native modal shows three options: "Update Now" (launches `--apply --yes`), "Skip This Version" (records version in `<data_dir>/updater/skipped_versions.txt`), or "Cancel".
- **Success/failure notifications** — after `--apply` completes, shows native notification with outcome (success → "Quit and relaunch menu bar app to load new code"; failure → error message and recovery guidance).
- **Skipped versions persistence** — versions recorded in `<data_dir>/updater/skipped_versions.txt` are read on startup and suppressed from re-prompting until cleared by user. File is created on first skip and persisted atomically.
- **Background thread synchronization** — pending dialog results are stored on the instance and processed by the main `_on_tick` timer, ensuring all rumps UI calls happen on the main thread (no threading violations).
- **No badge on icon** — update notifications use only native macOS notifications and alerts; the menubar icon badge semantics (= active security alert) are preserved.
- **ADR 0010 v0.10 complete** — Track A (detection + `--check`) + Track B (apply + daemon restart) + Track C (menu bar UI) all merged. Self-update feature is now end-to-end functional for menu bar users (pipx/pip-venv; Homebrew support deferred to v0.11).

### Added (v0.10 ADR 0010 Track B)

- **`sentinel update --apply` flag** — implements full self-update sequence: exclusive lock (`fcntl.flock`) → stop daemon (`launchctl unload`) → install new version (pipx/pip-venv) → restart daemon (`launchctl load`) → verify version. Rollback on upgrade failure: records old version and reinstalls on non-zero exit (best-effort; documents limitation).
- **Interactive confirmation prompt** — `--apply` without `--yes` prompts user before proceeding. Non-interactive invocation (stdin not TTY + no `--yes`) auto-cancels with warning.
- **JSON envelope support** — `--apply --json` emits ADR 0004 §D2 versioned envelope (`kind=update_apply`) with fields: `from_version`, `to_version`, `install_method`, `result` (success|failure|cancelled|already_up_to_date|locked), `steps_completed` (list of strings), `error` (optional).
- **ADR 0010 Status promoted to Accepted** — Track A (detection + `--check`) + Track B (apply + daemon restart) now complete and frozen. Menu bar integration (Track C) deferred to v0.11.

### Added (v0.10 ADR 0010 freeze + Track A)

- **`sentinel update` command** — check for and apply self-updates without manual `pip` / `launchctl` steps. Detects install method (pipx, pip-venv, Homebrew, editable, system Python) and routes to appropriate upgrade path.
- **`--check` flag** — query PyPI for the latest version and report if an update is available. Exit code 0 (up to date), 2 (update available), 1 (error), or 3 (unsupported install method).
- **Install method detection** — pure-function heuristics on `sys.executable` and `sentinel_mac.__file__` paths (no subprocess calls). Supports editable/pipx/Homebrew/pip-venv/system-Python scenarios.
- **JSON output** — `sentinel update --check --json` emits ADR 0004 §D2 versioned envelope (`kind=update_check`) for scripting.
- **ADR 0010** — freezes self-update interface, version comparison strategy, daemon restart sequence, menu bar UI, and CLI surface. Tracks A (detection + `--check`) separate from B (apply + daemon restart) and C (menu bar).

## [0.9.0] - 2026-05-05

The "polish + performance" release. Two themes — measurable
performance + UX (Tracks 1 & 3) and tooling/type-safety ratchet
(Track 2) — shipped over ~10 PRs since v0.8.0. 680 tests → 779
(+99). Two new ADRs (0008 — Notification Context Level, 0009 —
Backup Retention Policy) and one §D4 amendment (ADR 0007 —
mtime invalidation for ProjectContext) freeze the contracts that
landed this cycle. The mypy/ruff floor is now strict enough that
new untyped code or mutable-default-arg bugs fail CI.

### Highlights for users

- **Real false-positive fix for the `Suspected Stuck Process`
  warning** — the heuristic now consults the agent log parser's
  most-recent user/assistant message timestamp before firing, so
  long interactive sessions (local model thinking, batch
  processing) with high CPU + low network are no longer flagged
  as runaway when there has been activity in the last 5 minutes.
  The alert still fires when the session is truly idle.
- **`sentinel --version` is now a fast sanity check** — first
  line keeps the legacy `sentinel-mac X.Y.Z` shape for grep, but
  three new lines below report config path, data dir, daemon
  status (with PID), and Claude Code hook installation. Each
  enrichment line degrades to a short "not …" status on missing
  files / permission errors instead of crashing — `sentinel
  doctor` is still the right surface for full diagnosis.
- **Three notification context levels** — new
  `notifications.context_level` config key with `minimal` /
  `standard` / `full`. Default `standard` matches v0.8.0 alert
  text exactly (no upgrade-time surprise). `full` adds the git
  `Repo: owner/repo` line under `Project:`; `minimal` strips the
  whole `[ctx]` block for privacy-strict setups. Unknown values
  fall back to `standard` with a `WARNING`.
- **`sentinel doctor --cleanup-backups --keep N`** — user-initiated
  cleanup for `<config>.bak.<epoch>` files. `--keep` is mandatory
  (no safe default), interactive `[y/N]` prompt unless `--yes`,
  non-TTY stdin auto-cancels with a `WARNING` so cron jobs never
  hang. JSON envelope `kind=backup_cleanup` matching ADR 0004 §D2.
- **Faster `git checkout` reaction in alert ctx** — ProjectContext
  now `os.stat()`s `<root>/.git/HEAD` on every `lookup()` and drops
  cached entries when `st_mtime_ns` advances. Branch / head changes
  show up immediately in alerts instead of waiting for the 5-min
  TTL. Non-git projects skip the check.
- **Typosquatting list refreshed** to the 2026-05 PyPI top-300
  snapshot.

### Changed (v0.9 Track 2c)
- mypy ratchet: `disallow_untyped_defs = true`. Every `def` in
  `sentinel_mac/` now carries parameter and return-type
  annotations; future PRs that add an unannotated function will
  fail mypy. 48 missing annotations were added across 9 files
  (`core.py`, `menubar_app.py`, `collectors/agent_log_parser.py`,
  `collectors/fs_watcher.py`, `notifier.py`, `event_logger.py`,
  `commands/doctor.py`, `collectors/system.py`,
  `collectors/net_tracker.py`).
- The Track 2 ratchet sequence (Track 2a ruff `B`/`UP`/`SIM`,
  Track 2b `check_untyped_defs`, Track 2c `disallow_untyped_defs`)
  is now complete.
- `EventLogger.__init__(data_dir)` is now annotated
  `Union[str, Path]` to match the test fixtures that pass
  `tempfile.mkdtemp()` strings — runtime accepted both before, the
  signature was the lie.
- `Sentinel._pid_file` is annotated `Optional[IO[str]]` so the
  flock handle adoption path (`adopt_lock`, `_acquire_lock`) is
  type-safe end-to-end.
- All rumps callbacks (`_on_quit`, `_on_tick`, `_on_toggle_rule`,
  …) take `sender: Any` because rumps ships no type stubs and the
  runtime accepts the same untyped object the caller passes
  through `callback=`.

### Changed (v0.9 Track 2b)
- mypy ratchet: `check_untyped_defs = true` (was `false`). All
  untyped function bodies are now type-checked across the
  codebase. The four modules behind the
  `[[tool.mypy.overrides]] ignore_errors = true` block (`core`,
  `menubar_app`, `agent_log_parser`, `fs_watcher`) all lost the
  override in this PR — the override block itself was removed
  from `pyproject.toml`:
    - `fs_watcher`: override removed; 5 mypy errors fixed
      (`Observer` is a watchdog factory binding, not a class —
      `_observer` re-typed against `BaseObserver`; `detail` dict
      annotated `dict[str, object]` so a project_meta dict can
      coexist with bool flags per ADR 0007 §D3 contract;
      `sorted(..., key=dict.get)` replaced with a lambda since
      `dict.get` returns `Optional[V]` which is not sortable).
    - `menubar_app`: override removed; 3 errors fixed
      (`Sentinel(config_path=...)` signature corrected to
      `Optional[str]` to match its actual call sites; two stale
      `# type: ignore[attr-defined]` comments — left over from
      when rumps had no stubs — dropped because rumps is now
      `Any` and the comments were flagged as unused).
    - `core`: override removed; 13 errors fixed (`DEFAULT_CONFIG`
      annotated `dict[str, Any]` so `.copy()` and `**unpack`
      work; three `Foo | None` instance-var annotations rewritten
      as `Optional[Foo]` because `python_version = "3.9"`
      rejects PEP 604 in mypy even though the runtime tolerates
      it inside method bodies; `resolve_config_path` /
      `load_config` defaults corrected to `Optional[...]` to
      match the documented "None means use defaults" behavior).
    - `agent_log_parser`: override removed; 1 error fixed
      (`events: list[SecurityEvent] = []` annotation in
      `_check_typosquatting`).
- The earlier 3-step pre-mypy fixes (`event_logger._current_file:
  Optional[IO[str]]`, `notifier._retry_queue:
  deque[tuple[Alert, int]]`) are not behavior changes either —
  they only narrow types that were previously inferred as `Any`.
- All 779 pytest tests pass; ruff is clean. No public API or
  on-disk schema changes; the only signature touched is
  `Sentinel.__init__(config_path)` and `resolve_config_path` /
  `load_config`, all three of which always accepted `None` at
  runtime — the annotations were the bug.

### Changed (v0.9 Track 2a)
- Ruff lint ratchet — added rule sets:
  - `B` (bugbear) — surface real bugs (mutable default args,
    unused loop variables, raise-from, etc.).
  - `UP` (pyupgrade) — Python 3.8+ syntax modernization
    (`Optional[X]` → `X | None` under
    `from __future__ import annotations`, `open(..., "r")` →
    `open(...)`, `str.format` → f-string).
  - `SIM` (simplify) — minor cleanup (`try/except/pass` →
    `contextlib.suppress`, ternary collapses, nested-`if` flattening,
    `any(...)` collapses, Yoda-condition swaps).
  - 212 violations across the three rule sets were resolved
    (B: 1, UP: 106, SIM: 33 surface + 72 follow-ups via
    auto-fixers); 4 `# noqa: SIM115` annotations were retained
    with explicit rationale (long-lived daemon / app / log file
    handles whose ownership is intentionally hand-managed).
- Per-file-ignores cleanup — v0.6 Track C's temporary
  `sentinel_mac/{collectors,core,engine,models,notifier,menubar_app}`
  per-file `F401` / `F541` / `F841` / `I001` ignores were dropped:
  the underlying violations are gone after the auto-fix pass.
  `tests/*` keeps `E402` only (path-manipulation-then-import is a
  legitimate test pattern).

### Changed (v0.9 Track 1)
- Profile pass on three representative workloads (busy JSONL with
  1000 mixed Claude Code records, fs_watcher 100-event bulk_change
  spike, NetTracker 50-connection burst). Results captured at
  `docs/perf/v0.9-profile-2026-05-03.md` for future comparison;
  reproducible via `python3 scripts/profile_workload.py`.
- `_merge_joined_detail`: lock layering tightened. `EventLogger`
  gains `update_event_detail_by_id` which performs partial detail
  patches under the same lock as `write_event` (shared
  `_rewrite_one_locked` implementation). FSWatcher's download-join
  path now calls it instead of doing a two-phase
  read-then-wholesale-replace, so concurrent joins on the same
  `event_id` no longer have a last-write-wins window. The legacy
  `update_event_by_id` API is unchanged for back-compat.
- `_pending_downloads`: replaced inline-only GC at register/lookup
  time with a 30-second background sweeper thread owned by
  `FSWatcher.start()`/`stop()`. Memory bound is now deterministic
  regardless of register frequency or whether matching fs events
  ever arrive. `sweeper_interval_seconds` is configurable under
  `security.download_tracking` (default 30s; tests use 50ms).
- `_extract_url` consolidated. A new single-token recognizer
  `_token_as_url(str)` is now shared by `_extract_url`,
  `_extract_curl_download`, and `_extract_wget_download` (each
  previously had its own copy of `tok.startswith(("http://", …))`
  and could drift independently). Drift risk eliminated; the only
  externally observable change is that quote-wrapped URL tokens
  (`'https://x.com/y'` from a logging shell) are now recognized in
  the curl `-o` and wget `-O` flag-loop bodies, matching the
  pre-existing redirect-only-branch behavior.
- `update_event_by_id` O(N) JSONL rewrite kept as-is. The
  2026-05-03 profile pass showed it sub-millisecond on
  representative workloads (top-20 cumulative entries did NOT
  include it on any of the three scenarios; a hand-shaped trace of
  a 1000-line rewrite stayed at ~1.2ms). An inline `MONITOR`
  comment at the function explains the deferral with a back-link
  to the profile report. The in-memory `event_id → line_offset`
  index remains the right answer if a future profile pass shows
  this call in the top-20.

### Added (v0.9 Track 3b)
- stuck_process false-positive fix (PR #28 follow-up): the
  AlertEngine now consults the agent log parser's last
  user/assistant message timestamp before firing the "Suspected
  Stuck Process" warning. Active interactive sessions (local
  models thinking, batch processing) with high CPU + low network
  no longer false-positive when there has been agent activity in
  the last 5 minutes. The heuristic still fires when the session
  is truly idle (no recent messages + sustained high CPU + near-zero
  network). Wired via a new `AlertEngine.set_agent_activity_callback`
  setter; existing callers / tests that build a bare `AlertEngine`
  see no behavior change because the callback defaults to None
  (legacy CPU+net heuristic preserved).
- `sentinel --version` now prints the config path, data dir,
  daemon status (with PID when readable), and Claude Code hook
  installation state in addition to the version string. The first
  line still matches the legacy `sentinel-mac X.Y.Z` shape so
  scripts that grep the version out keep working. Each subsequent
  line is best-effort — missing files / permission errors degrade
  to a short "not …" / "unknown" status instead of crashing the
  command. Use this for fast sanity checks; `sentinel doctor` is
  still the right surface for full diagnosis with remediation.

### Changed (v0.9 Track 3b)
- `install.sh` now opens with a comment recommending `pipx install
  sentinel-mac` for most users while explicitly listing the cases
  where install.sh is still the right choice (launchd auto-setup,
  shell-alias install, source-tree development). The same nudge
  appears as a one-line note under the README Quick Start
  "Option 2" header. Per the Q3 user signal, install.sh remains
  fully supported with no deprecation warning printed at runtime —
  the comment / README note is the only behavior change.

### Added (v0.9 Track 3a)
- ADR 0008 implementation: `notifications.context_level` config key
  with three values (`minimal` / `standard` / `full`). Default
  `standard` matches v0.8.0 behavior; `full` adds a "Repo:
  owner/repo" line under `Project:` in the alert `[ctx]` block;
  `minimal` strips the entire `[ctx]` block from alerts. Unknown
  values fall back to `standard` with a `WARNING` (fail-soft per
  ADR 0005 §D3 — also normalized at SIGHUP reload time, never
  aborts the reload).
- ADR 0009 implementation: `sentinel doctor --cleanup-backups
  --keep N [--dry-run] [--yes]` for user-initiated config-backup
  cleanup. Mandatory `--keep` (no safe default), interactive
  `[y/N]` prompt unless `--yes`, non-TTY stdin auto-cancels with
  stderr `WARNING` (cron-safe — never hangs), JSON envelope
  `kind=backup_cleanup` matching ADR 0004 §D2. Exit codes 0 / 1 / 2
  per ADR 0009 §D7. Mutually exclusive with the standard 9-check
  doctor mode.
- ADR 0007 §D4 amendment implementation: `ProjectContext` now
  `os.stat()`s `<root>/.git/HEAD` on every `lookup()` and drops
  cached entries when `st_mtime_ns` advances — `git checkout`
  shows up immediately instead of waiting for the 5-min TTL.
  Non-git projects skip the check; `os.stat` failures fall back
  silently to TTL behavior with a single DEBUG log line per cwd
  per session. Public API unchanged (additive amendment).

### Added (v0.9 freeze)
- **ADR 0008 — Notification Context Level**. Freezes the new
  `notifications.context_level` setting (`minimal` / `standard` /
  `full`). Default `standard` matches v0.8.0 alert text exactly
  (no upgrade-time surprise). `full` opts in to a `Repo:
  owner/repo` line under `Project:`, narrowing the ADR 0007 §D7
  "git.remote audit-log-only forever" commitment to "audit-log-only
  in `minimal` and `standard` modes only". `minimal` strips the
  entire `[ctx]` block from the alert body for privacy-strict
  setups. Single global key (no per-channel granularity yet).
  Validation is fail-soft (unknown value → `standard` + WARNING).
  Implementation in v0.9 Track 3.
- **ADR 0009 — Backup Retention Policy**. Freezes `sentinel doctor
  --cleanup-backups --keep N`, the user-initiated counterpart to
  ADR 0006 §D5's "backups never auto-deleted by the daemon". `--keep`
  is mandatory (no safe default — explicit user intent required).
  Selection sorts the `<config>.bak.<epoch>` files by the trailing
  integer in the filename (mtime ignored). Interactive `[y/N]`
  prompt by default, `--yes` to skip, `--dry-run` to preview.
  JSON envelope `kind=backup_cleanup` matching ADR 0004 §D2.
  Exit codes 0 / 1 / 2. Implementation in v0.9 Track 3.
- **ADR 0007 §D4 amendment — mtime invalidation**. Adopts the
  "v0.9 candidate" inline note: ProjectContext now stat()s
  `<root>/.git/HEAD` on each `lookup()` and drops cached entries
  when `st_mtime_ns` advances, so `git checkout`-driven
  branch/head changes show up immediately instead of waiting for
  the 5-min TTL. Additive amendment — public API unchanged, no
  supersede required. The 5-min TTL stays as the second-line
  guard for non-git changes.

## [0.8.0] - 2026-05-02

The "polish + performance" release. Three themes — context-aware
detection (v0.6), user-facing power features (v0.7), and operational
correctness + forensic visibility (v0.8) — shipped over 17 PRs since
v0.5.3. 256 tests → 680 (+424). Seven Architecture Decision Records
(ADR 0001–0007) freeze the contracts that future contributors must
not silently break.

### Highlights for users

- **Smart alerts** — `~/.ssh/known_hosts` and frequency learning let
  Sentinel downgrade alerts on hosts you have actually been working
  with. Off by default; opt in via `security.context_aware.enabled`.
- **Forensic context in every alert** — when a typosquat, MCP
  injection, or sensitive write fires, the alert now answers WHO /
  WHERE / WHAT / HOW with project name, git branch + commit, Claude
  Code session id + model, and the cwd at the time of the command.
- **Real-time daemon reload** — `sentinel context block evil.com`
  takes effect sub-second, no `sentinel restart` needed (SIGHUP).
- **`sentinel doctor`** — one-shot health check across daemon,
  config, permissions, hooks, cache integrity, and dependencies.
- **`sentinel context …` CLI** — `status` / `forget` / `block` /
  `unblock` for the host-trust cache, with `--json` output.
- **Filtered audit reports** — `sentinel --report --since 7d
  --severity critical --type agent_command --json` for triage
  (versioned envelope per ADR 0004 §D2).
- **Download tracking** — `curl -o`, `wget`, `git clone` source URL
  is paired with the resulting file via a 5-minute FSWatcher join.
- **`pip install sentinel-mac`** (no extras) is now sufficient for
  the full mutating-CLI surface — `block`/`unblock` automatically
  fall back to PyYAML if `[app]`'s ruamel is missing.
- **Privacy promise unchanged** — nothing leaves your machine
  unless you opt in. Even the alert `[ctx]` block omits the git
  remote URL by design.

### Added (v0.8 Track 2 freeze)
- ADR 0007 — Forensic Context Enrichment. Direct response to a user
  report ("로그에서 알 수 있는 정보들이 너무 한정적이야 … 누가, 어느
  프로젝트에서, 뭐를 어떻게"): freezes the contract for surfacing
  **who / where / what / how** in both the audit log and the
  user-visible Alert message. `detail.session` (Claude Code session
  id / model / version / cwd) and `detail.project_meta` (project
  name / root / git branch / head / remote) added to every relevant
  SecurityEvent. New `[ctx]` block in Alert messages renders
  `Project:` / `Session:` / `Where:` / `What:` lines (with macOS
  truncation guards). Privacy boundary: `git.remote` is
  audit-log-only, never sent to opt-in notification channels
  (ntfy / Slack / Telegram). The legacy `bulk_change.detail.project`
  string field is preserved untouched — the new structured field is
  named `project_meta` per ADR 0004 §D3 (no key repurposing).
  Implementation in v0.8 Track 2.

### Fixed
- Typosquatting detector no longer false-positives on package-like
  tokens that appear inside quoted strings (e.g., `git commit -m "...pip
  install foo..."` was previously treating "foo" as an install
  candidate). Token extraction now uses `shlex.shlex` with
  `punctuation_chars=True` to respect quotes AND correctly tokenize
  shell operators without surrounding whitespace
  (`pip install foo&&pip install bar`, `pip install requets;rm -rf /`).
  Redirect / pipe targets (`pip install foo > out.txt`,
  `... | tee log`) are no longer mistaken for package names. Each
  candidate is validated against PEP 503 / npm naming rules and pure
  numeric tokens are rejected. Resolves a 20-event false-positive
  burst observed during the v0.7/v0.8 release work. The same fix
  applies to the `sentinel hooks install` Claude Code pre-tool-use
  hook (it shares the extractor) — commit messages no longer trigger
  the hook either.
- Typosquatting `risk_score` is now set by the collector before the
  event is written to the JSONL audit log, so `sentinel --report
  --severity critical` correctly surfaces high-confidence typosquatting
  events. Previously the engine mutated `risk_score` post-write so the
  audit log stored 0 (severity "info") while the desktop alert showed
  "critical". Other event types (`agent_command`, `agent_tool_use`,
  `mcp_injection_suspect`, `mcp_tool_call`) still have the same
  collector-vs-engine `risk_score` divergence — tracked as a v0.8
  Track 2 follow-up; only `typosquatting_suspect` is fixed in this
  patch because it is the one currently observed in production.
- Audit log severity now matches user-visible alert severity for the
  remaining 4 event types (`agent_command`, `agent_tool_use`,
  `mcp_injection_suspect`, `mcp_tool_call`) — same defect class as
  PR #18 typosquatting fix, applied to the rest of the agent_log
  pipeline. `sentinel --report --severity critical` now correctly
  surfaces high-risk Bash commands (curl-pipe-to-shell, rm -rf, eval,
  base64 -d, nc -l, inline code exec, arbitrary package installs) and
  MCP injection suspects; `--severity warning` surfaces sensitive
  file writes/reads; `--severity info` correctly buckets MCP tool
  calls and WebFetch events. SSH/SCP commands downgraded by host
  trust persist with `risk_score=0.2` (info) so the audit log mirrors
  the suppressed-alert state. Closes the v0.8 Track 2 follow-up TODO
  from PR #18.

### Added (v0.8 Track 1b)
- `sentinel doctor` — one-shot health check (daemon status, config
  validity, file permissions, hook installation, cache integrity,
  backup file accumulation, optional dependencies). Text output by
  default, `--json` envelope (kind=`health_check`) for tooling.
- ruamel→PyYAML automatic fallback for `sentinel context block /
  unblock` (ADR 0006). `pip install sentinel-mac` (no extras) is now
  sufficient for the full mutating-CLI surface; the `[app]` extra
  remains the preferred path because PyYAML loses comments.

### Changed (v0.8 Track 1b)
- ADR 0003 §D6 exit code 3 for the ruamel-missing case is superseded
  by ADR 0006 §D4: ruamel-missing now triggers automatic PyYAML
  fallback and returns exit 0 if the write succeeds. A single-line
  stderr warning surfaces the fallback + backup path. JSON envelope
  gains uniform additive fields `yaml_backend`, `backup_path`,
  `comment_preservation` on both backends (ADR 0006 §D3).
- README updated to drop the `[app]`-extra requirement note for
  `block`/`unblock` and to document `sentinel doctor`.

### Added (v0.8 Track 1a)
- SIGHUP-driven daemon reload (ADR 0005). The daemon now picks up
  `config.yaml` mutations without a restart. `sentinel context block /
  unblock / forget` automatically signals the running daemon via
  SIGHUP after the file write succeeds; manual `kill -HUP $(cat
  ~/.local/share/sentinel/sentinel.lock)` also works.
- Sub-second reload latency via a dedicated worker thread that
  `wait()`s on a `threading.Event`. Multiple SIGHUPs in rapid
  succession coalesce to one reload (event clear()ed before each
  iteration).
- Atomic-or-nothing reload (ADR 0005 §D3): config parse / validation
  / new-component construction are all done into local variables;
  only the final swap mutates `self.*`. Any failure leaves the
  daemon on the old config and logs a warning.
- `sentinel context` mutation envelopes gain an additive
  `daemon_reload` field per ADR 0005 §D7 with values
  `{"applied", "skipped_not_running", "failed_unreachable"}`.

### Changed (v0.8 Track 1a)
- `sentinel context block / unblock / forget` now print
  `Applied to running daemon (PID NNN).` (or
  `Daemon not reachable; restart manually...`) on stderr after the
  mutation, replacing the previous `Restart the daemon` notice.

### Changed (v0.8 Track 1c)
- Main loop and queue drainer now take `_reload_lock` briefly to
  snapshot live references (engine / host_ctx / event_logger /
  security_rules) at cycle start, ensuring a mid-cycle SIGHUP reload
  cannot surface partially-swapped state. Closes the inline TODO
  from PR #16 (Track 1a). Implements ADR 0005 §D5 verbatim
  (previously deferred to Track 1c). No user-visible behavior
  change — pure correctness reinforcement under concurrent reload.

### Added (v0.8 freeze)
- ADR 0005 — Daemon Reload Protocol. Freezes the SIGHUP-driven reload
  contract: which sources reload (config / known_hosts / host_context),
  which in-memory state survives (cooldowns / rate-limits / log offsets),
  the atomic-or-nothing failure mode, multi-SIGHUP coalescing, and the
  CLI integration that auto-signals the daemon after `sentinel context`
  mutations. Implementation in v0.8 Track 1.
- ADR 0006 — Config Mutation Fallback. Lifts ADR 0003 §D2's hard
  ruamel requirement: `sentinel context block` / `unblock` now falls
  back to PyYAML automatically when ruamel is missing, with a
  backup-then-write safety net, single-line stderr warning, and
  uniform `--json` envelope additions (`yaml_backend`, `backup_path`,
  `comment_preservation`). Supersedes ADR 0003 §D6 exit code 3 for
  the ruamel-missing case. Implementation in v0.8 Track 1.

### Added (v0.7 freeze)
- ADR 0002 — Agent Download Tracking. Freezes the new
  `agent_download` SecurityEvent type, detail schema, FSWatcher join
  logic (5-minute window), extraction patterns (curl / wget / git clone),
  and severity escalation rules. Implementation in v0.7 Track B.
- ADR 0003 — `sentinel context` CLI subcommands. Freezes the four
  verbs (`status` / `forget` / `block` / `unblock`), config-inline
  blocklist persistence via ruamel, daemon-independent operation,
  `--json` envelope, and exit-code map. Implementation in v0.7 Track C.
- ADR 0004 — Pro Branch Optionality. Cross-cutting constraints applied
  during v0.7 (and beyond unless superseded): no license plumbing
  until a Pro feature lands; all `--json` uses a versioned envelope
  (`{version, kind, generated_at, data}`); `SecurityEvent.detail`
  schemas are additive; blocklist / custom_rules / notification
  channels stay layer-able for future Pro extension; audit log
  forwarding wraps the OSS `event_logger`, never modifies it.

### Added
- HostContext API frozen for v0.6 context-aware detection
  (`sentinel_mac/collectors/context.py` skeleton). Opt-in, default OFF.
  4-level `TrustLevel`: UNKNOWN / LEARNED / KNOWN / BLOCKED. Negative
  override via config `blocklist:`. Implementation lands in a follow-up
  PR; signatures are frozen by [ADR 0001](docs/decisions/0001-host-context.md).
- ADR (Architecture Decision Records) directory at `docs/decisions/`.
  ADR 0001 captures v0.6 host-context decisions (Q1–Q5: 4-level enum,
  flush schedule, CLI deferral to v0.7, SSH/SCP-only scope, download
  tracking moved to v0.7).

### Deferred
- `sentinel context forget|block|list|status` CLI — moved to v0.7
  (see ADR 0001 D3).
- Download tracking (`curl -o`, `wget`, `git clone` source-URL ↔ output-path
  pairing) — moved to v0.7 as a side-track of the `--report` filter
  expansion (see ADR 0001 D5).

### Tooling
- Added `ruff` lint (lenient: `E`, `F`, `W`, `I` only; stricter rules
  ratcheted up in v0.8) and `mypy` type check (lenient: ignore_missing_imports,
  check_untyped_defs=false). Both run in CI on Python 3.9–3.13 matrix.

### Documentation
- Added "Privacy & Data" section to README.md and README_KR.md documenting
  exactly what Sentinel watches, what it writes to disk, and what leaves
  the machine (nothing by default — opt-in notification channels only).

### Fixed
- agent_download events were being logged to JSONL with correct risk
  scores but never converted to user-facing Alerts (PR #12 follow-up).
  AlertEngine now dispatches agent_download to critical / warning / info
  per ADR 0002 §D5 severity matrix.

## [0.5.3] - 2026-04-30

### Added
- Agent log parser now flags `Read` and `Edit` tool calls against sensitive files
  (previously only `Write` was checked)
- Sensitive-file detection broadened to filename patterns: `.env*`, `*.pem`,
  `*.key`, `id_rsa/dsa/ecdsa/ed25519`, `.netrc`, `credentials`, `.secret(s)`,
  `*.p12`, `*.pfx` — catches project-level secrets, not just home-directory ones

### Fixed
- AI process scan now detects Claude Code's VS Code extension native binary
  (process name `claude`). The unambiguous-binary CPU floor is also relaxed so
  idle AI processes still appear in `--once` mode

### Changed
- Refreshed PyPI typosquatting reference list to top-300 (2026-04 snapshot,
  +95 packages including `google-genai`, `uv`, `mcp`, opentelemetry exporters)

### Added
- Config validation with safe range clamping
- Security posture monitoring (Firewall, Gatekeeper, FileVault)
- Unit test suite (46 tests covering alerts, config, notifier)
- GitHub Actions CI (Python 3.9–3.13 on macOS)
- GitHub Actions PyPI auto-publish on release
- CHANGELOG.md and CONTRIBUTING.md

### Fixed
- Lock file directory not created before first daemon startup
- Battery drain rate crash when battery_percent is None
- Cooldown timestamps now use metric timestamp for consistent behavior

### Changed
- All alert messages translated from Korean to English
- README translated to English for global audience

## [0.1.0] - 2025-07-15

### Added
- Initial release
- Battery, thermal, memory, disk, network monitoring
- 3-tier AI process detection (process name → cmdline keyword → any cmdline)
- Smart composite alerts (critical, warning, info)
- Night watch mode (12AM–6AM unattended session detection)
- ntfy.sh push notifications with retry queue
- Per-category alert cooldowns (critical alerts get 1/3 shorter cooldown)
- Hourly status reports
- Log rotation (5MB x 3 files)
- Single-instance PID file lock
- Config file with XDG path resolution and default fallback
- `sentinel --once` one-shot system snapshot
- `sentinel --test-notify` notification test
- `sentinel --init-config` auto-generate config with unique topic
- `install.sh` one-command setup with launchd auto-start
- `uninstall.sh` clean removal
- PyPI package: `pip install sentinel-mac`

[Unreleased]: https://github.com/raunplaymore/sentinel/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/raunplaymore/sentinel/compare/v0.5.3...v0.8.0
[0.5.3]: https://github.com/raunplaymore/sentinel/releases/tag/v0.5.3
[0.1.0]: https://github.com/raunplaymore/sentinel/releases/tag/v0.1.0
