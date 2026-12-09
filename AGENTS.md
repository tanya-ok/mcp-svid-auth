# AGENTS.md

Instructions for AI coding agents (and humans) working in this repository. Vendor-neutral; `CLAUDE.md` points here. Project skills live in `.agents/skills/` (`roadmap-export`, `invariant-check`), in the open Agent Skills `SKILL.md` format; `.claude/skills` is a symlink to it.

## Local maintainer instructions

- At the start of every task, check whether `AGENTS.local.md` exists in the repository root.
- If it exists, read it and follow it together with this file. It is git-ignored: never commit it and never quote it in tracked files, commit messages, issues or pull requests.
- It may add restrictions. It must not relax or contradict this file. If the two conflict, follow this file and report the conflict to the maintainer.

## What this project is

SPIFFE JWT-SVIDs used as OAuth client credentials for MCP servers, so agents never hold static API keys. Not yet production-ready: `docs/production-readiness.md` lists closed and remaining gaps. Never describe it as production-ready while that table has open items. Read `README.md` and `docs/security.md` before changing behaviour.

| Module | Role |
|---|---|
| `src/mcp_svid_auth/authz.py` | Token endpoint. Validates the JWT-SVID assertion, applies `policy.py`, issues 5-minute ES256 access tokens bound to one `resource` |
| `src/mcp_svid_auth/mcp_server.py` | MCP server (Streamable HTTP). Validates tokens, enforces per-tool scopes, writes audit lines |
| `src/mcp_svid_auth/agent_client.py` | Agent side. Fetches its SVID, gets a token, calls tools. `--steal-token` demo |
| `src/mcp_svid_auth/stdio_wrapper.py` | Local stdio launcher that hands the child a short-lived token file |
| `src/mcp_svid_auth/spiffe_keys.py` | Workload API and static-JWKS key sources |
| `src/mcp_svid_auth/tls.py` | HTTPS and mTLS listener flags, private CA for outbound clients |
| `src/mcp_svid_auth/revocation.py` | Revocation file and per-token call limits |
| `src/mcp_svid_auth/signing_keys.py` | Persistent signing key and published previous keys |
| `src/mcp_svid_auth/signers.py` | Signer seam and OpenBao or Vault transit signer |
| `src/mcp_svid_auth/state.py` | Shared replay and rate-limit state (Valkey or Redis) |
| `src/mcp_svid_auth/metrics.py` | Prometheus metrics with a fixed reason vocabulary |
| `src/mcp_svid_auth/files.py` | Bounded, no-follow file reads for keys and configuration |
| `deploy/` | Shared Kubernetes/containerd lab in CNCF Lima, SPIRE registration |

## Commands

| Task | Command |
|---|---|
| Install | `uv sync --locked` |
| Optional test servers | `redis-server` or `valkey-server`, and `vault` or `bao` on `PATH`; their tests skip otherwise |
| Lint, types, tests | `make check` |
| Integration demo (needs running Lima VM) | `make demo`, then `make down` |
| Docs build | `uv run --locked --only-group docs zensical build --strict --clean` |

Run `make check` before every commit. Run `make demo` after any change to `deploy/`, token formats, or the auth flow, and update the README Status table with the real result.

## Documentation

- The flag tables, fixed values and policy schema in `docs/configuration.md` are generated from the code between `<!-- BEGIN GENERATED: config -->` and `<!-- END GENERATED: config -->`. Do not edit that block by hand; prose outside the markers is hand-written.
- After changing CLI flags, help text, the fixed values it lists, or the policy format (`policy.py`, `deploy/policy.yaml`), run `uv run python scripts/gen_config_docs.py --write` and commit the result.
- `make check` and CI run `--check` and fail on drift.

## Security invariants (do not weaken)

1. **Deny by default.** A tool without a declared scope must stop the server from starting. Unknown tools and unparseable bodies get 400. Oversized bodies get 413.
2. **Audience binding.** Access tokens carry exactly one `aud`, the MCP server's canonical URI. Servers reject any other audience.
3. **No token passthrough.** A server never forwards an incoming token anywhere. If a server needs to call something upstream, it gets its own credential.
4. **Strict token checks.** Resource side accepts only `typ: at+jwt`, ES256, and requires `iss`, `aud`, `exp`, `iat`. SVIDs must carry `iat` and stay under the configured maximum lifetime.
5. **No secrets in output.** Error responses use fixed strings. Exception text, tokens and keys never reach responses or audit lines.
6. **Fail closed.** If a credential cannot be refreshed before expiry, the stdio wrapper deletes the token file, stops the child and exits non-zero.
7. **Keys are generated at runtime.** Never commit a private key, a real JWKS, or a join token.

Any change that touches one of these needs a test that proves the invariant still holds.

## Originality and privacy

- Original work. Do not copy code, text, rule names or structure from any private third-party repository, internal plugin or private project. Write from public standards and this repository only.
- Fixtures and examples use `example.org` trust domains only.
- `tests/test_no_identifiers.py` scans the tree and full history. It reads a git-ignored `tests/denylist.txt`; never commit that file and never put its contents anywhere tracked.
- Commit author email must be the maintainer's personal address. Check before the first commit in a new clone.
- Beads task exports stay local and untracked. A public roadmap requires an explicitly reviewed minimal projection. Labels `local`, `private`, `security` or `personal` always block public export; omit actor fields and task details.

## Style

- Python 3.12+, `ruff` and `mypy --strict` clean, tests in `pytest`.
- Dependencies: upper-bound every major; images pinned by digest; GitHub Actions pinned by full commit SHA with a version comment.
- No em dashes or en dashes anywhere, including code, docs and commit messages. Use a plain hyphen.
- English only in the repository.
- Shell examples for the maintainer use fish syntax.
- `examples/typescript-client` uses npm on purpose: it shows a plain npm consumer. Any new Node code uses pnpm. JS or TS there follows the repo's existing checks (`npm ci --ignore-scripts` and `make interop`, as in CI); do not add ESLint or Prettier.

## Commits

- Format `type(scope): Subject`, where type is one of `feat fix docs ci chore refactor test security perf` (`security`, never `sec`). Capitalized subject, no trailing period, about 50 to 72 characters.
- Small logical commits; each should pass `make check` on its own.
- Never bypass hooks (`--no-verify`). If a hook fails, fix the cause.
- Normal pushes only. `main` is protected against force pushes and deletion.

## Model routing

- Bulk mechanical work (reading many files, classification, summaries, first drafts) goes to a local model when one is available. Design decisions and the final review stay with the strongest available model and a human reviewer.
- Optional local helpers, not required for contributors: `ask-local` (one local model call over files or stdin), `quorum` (several local models answer one design question, a chair summarizes), `pair` (an independent second reader for a brief). They are personal scripts of the maintainer and are not part of this repository; the `scripts/quorum*.py` files here are unrelated. Without them, do the work directly.
- Local model output is a draft: spot-check it against the source and never present it as verified.

## Out of scope for agents

- Changing repository visibility, security settings, or GitHub Pages settings.
- Publishing releases or packages.
- Anything that sends data to an external service beyond fetching public documentation.
