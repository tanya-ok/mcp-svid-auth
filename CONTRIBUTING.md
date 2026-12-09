# Contributing

Small, focused changes are welcome. Read `docs/production-readiness.md` for open gaps.

## Setup and checks

```fish
uv sync --locked
make check
```

`make check` runs ruff, formatting, strict mypy, the configuration docs drift check and pytest. Tests for the shared store and the transit signer start a local `valkey-server` or `redis-server` and a `bao` or `vault` dev server when those binaries are on `PATH`, and skip otherwise. It must pass before every commit. Changes to `deploy/`, token formats or the auth flow also need the lab demo described in [docs/kubernetes-lab.md](docs/kubernetes-lab.md).

## Rules

- Read [AGENTS.md](AGENTS.md). Do not weaken a security invariant; any change that touches one needs a test proving it still holds.
- Use synthetic data only: `example.org` trust domains, runtime-generated keys, no real tokens, JWKS, join tokens or personal data.
- English only. No em dashes or en dashes.
- Commit format `type(scope): Subject`. Types: `feat fix docs ci chore refactor test security perf` (`security`, never `sec`). Capitalized subject, no trailing period, about 50 to 72 characters.
- Never bypass hooks with `--no-verify`.

## Security issues

Do not open a public issue. Follow [SECURITY.md](SECURITY.md).
