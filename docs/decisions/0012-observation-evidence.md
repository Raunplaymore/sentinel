# ADR 0012 — Local coverage and session evidence

Accepted for v0.13.0 development, 2026-12-18.

The local daemon can be stopped while the Claude Code hook still runs. Report the two independently. A hook registration, an offline decision probe and receipt of an opt-in challenge are separate observations. No test executes a command taken from settings. Receipt does not demonstrate that a client enforced a block.

Keep the v1 health_check and report_events contracts. Add data.coverage and a read-only report_sessions kind. Never rewrite prior events. Group recorded sessions by agent, session and project. Keep unresolved file and network events separate. A request does not prove execution. Explicit roots govern new boundary checks. A local transcript cannot establish remote execution coverage.

Persist only instance, polling state, timestamps and counters under the managed coverage directory with the audit retention limit. Missing samples, invalid data, restarts and expired samples leave gaps. Disabled and unsupported sources cannot contribute evidence of healthy monitoring. No external delivery for new review-only records. Codex parsing requires explicit configuration and a tested session header. Store only opaque IDs, timestamps, version, tool classification and request/result stage. Do not persist conversation, raw arguments, command output or environment variables.
