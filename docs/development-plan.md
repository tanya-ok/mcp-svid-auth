# Roadmap

mcp-svid-auth is a small, inspectable reference for SPIFFE to OAuth authentication with MCP. It is a proof of concept, not a production deployment.

## Done

- Machine-checked failure demos: all 18 shared Kubernetes scenarios have expected exits and outcomes.
- Profile compatibility: [compatibility matrix](compatibility.md) with stated draft deviations and a TypeScript SDK 1.32.2 JWT-SVID adapter.
- Cached SVID operation: reuse, renewal through SVID expiry and expired-assertion denial.
- Address-bound URL protection with original Host and TLS server name, separate origin pools and proxy environment disabled.
- Audit checkpoints, suffix deletion and chain replacement tests ([audit integrity](audit.md)).
- Shared CNCF lab on a Lima VM with k3s and containerd; SPIRE denies the copied-label impostor ([Kubernetes lab](kubernetes-lab.md), [Headlamp](headlamp-ui.md)).
- TLS and mTLS listeners, revocation, persistent signing keys and signed checkpoints.
- Planned signing key rotation and request budgets ([cost budgets and rotation](auth-cost-rotation.md)).
- DPoP sender-constrained access tokens (`--dpop-required`).
- Revocation by token `jti` and by SPIFFE ID (`--revocation-file`); unreadable state fails closed.

## Next

- Key and trust lifecycle: a combined lab scenario covering signing key rotation, SPIRE bundle and JWKS refresh, a stale key after rotation and clock skew.
- Real operator enrollment: verify real Google linking and physical passkey enrollment ([passwordless identity](passwordless-identity.md)).
- Stronger Kubernetes admission: restrict who can launch a workload that uses an authorized ServiceAccount.
- General SPIFFE profile integration: trusted bundle publication and client registration against a selected draft revision, exercised against an independently operated implementation.
- Delegation: a bounded upstream credential for the original subject and acting workload, only with a concrete two-hop workflow. Chains and `actor_token` stay refused until then.

Open gaps are listed in [production readiness](production-readiness.md).
