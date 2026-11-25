# POKROV Core Repository Contract

This repository owns the POKROV client runtime core. It produces the Android, Windows and future Apple runtime libraries consumed by `POKROV-app`. The app owns the UI. `C:/Users/kiwun/Documents/ai/POKROV-node` owns server-side behavior.

The current queue is `C:/Users/kiwun/Downloads/POKROV_RELEASE_2026-11.md`: at most 40 lines, open items only; a closed item is deleted, not described. `POKROV_KNOWN_PROBLEMS_2026-10-13.md` and the execution plan dated 2026-09-24 are archives: do not read or extend them.

Use [README layout](README.md#layout) for code ownership, [architecture](docs/architecture.md)
for runtime contracts, and [release](docs/release.md) for build pins and checks.
`POKROV-app` owns client runtime acceptance. Use the actual library selected by its runtime manifest, including any explicit override, to verify shipped client behavior.

## Verification

- Use focused package tests with matching client tags. Run `scripts/test.ps1` before a release commit.
- Build only the affected platform artifacts when code changes require them. Check the exported ABI when it changes. Keep acceptance logs in Git history.

## Architecture Rules

- Keep `platform/mobile` and `platform/desktop` as thin adapters.
- Put lifecycle and runtime behavior in `v2/`; keep embedded transport changes in `engine/sing-box`.
- Keep the desktop C ABI small, caller-owned and backward compatible within a major release.
- Import reference fixes one at a time and record the source issue or commit in the commit message.

## Runtime Security

- Never print, commit or expose secrets, keys, tokens or raw connection material. Keep raw profiles, full generated configurations, WARP registration data and provider payloads out of logs.
- Runtime configuration files stay owner-only where the platform supports it.
- Treat FFI allocation ownership, shutdown ordering, resolver behavior and VPN lifecycle as security-sensitive.
- Do not silently downgrade encrypted DNS or weaken TLS or REALITY verification.

## Git And GitHub

- Check `git status` and the relevant diff first. Preserve unrelated work.
- GitHub is plain storage for code and history. Actions results, PR reviews, commit signatures and LFS are not gates, and nothing paid is used.
- Work on `main` or a short-lived branch; merge right after local checks and delete the branch. Never force-push `main`.
- Do not commit build outputs. Release libraries go to GitHub Releases.
- A release: version in `VERSION` and `config/release.json`, a tag, libraries attached to the GitHub Release.
- Keep license notices.

## Safety

- Work only on POKROV-owned repos, servers and devices. Third-party systems are out of scope.
- Get the owner's approval for Git operations that could discard work or rewrite shared history, for deploys, and for release publication.
