# POKROV Core · main

- Check Git status, worktree and scoped diff. Search the affected Go package, then its test. For unknown ownership use a matching [Layout](README.md#layout) row. Read only the needed section of [contracts](docs/architecture.md) or [release pins](docs/release.md). With sibling checkouts use `python ../VPN/scripts/context.py lifecycle`. Use `--lsp references PATH:LINE:NAME` for typed references. Check the target repo’s AGENTS.md before crossing.
- Thin Android/Apple and desktop adapters in `platform/`. Runtime lifecycle in `v2/hcore`, profiles in `v2/config`, embedded transports in `engine/sing-box`. POKROV-node owns servers. POKROV-app owns UI and acceptance against the manifest-selected library including overrides.
- Queue only: `C:/Users/kiwun/Downloads/POKROV_RELEASE_2026-11.md`, ≤40 open lines, remove closed items. Leave the 2026-10-13 known problems and 2026-09-24 plan archives unread and untouched.

## Checks and boundaries

- Run focused tests with matching client tags, `scripts/test.ps1` before release commits. Build affected artifacts and check ABI changes. Keep desktop C ABI small, caller-owned and major-compatible. Review FFI ownership, shutdown order, resolver and VPN lifecycle carefully.
- For a runtime fix, identify the caller-visible symptom and verify it through the affected adapter. If the change crosses the Core/client boundary, distinguish a passing Go test from acceptance by the consuming host. State which boundary you actually checked.
- Keep configs owner-only where supported. Never expose or commit secrets, connection material, generated configs, WARP registrations or provider payloads. Preserve encrypted DNS, TLS and REALITY verification.
- Work only on POKROV-owned repos, devices and servers. Owner approval for deploys, publication, discarding work or rewriting shared history. Preserve unrelated work. Deliver on main, merge and remove short branches after checks. Never force-push main. No paid features or Actions/PR/signature/LFS gates.
- Keep licenses. Import reference fixes individually with issue or commit in Git history. Release via VERSION, config/release.json, tag and GitHub Release libraries. No build outputs in Git. Keep acceptance logs in Git history.
