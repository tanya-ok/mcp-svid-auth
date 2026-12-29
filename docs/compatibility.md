# Compatibility and integration boundaries

This is a reproducible reference flow for JWT-SVID client authentication and MCP resource protection. Support is deliberately bounded as follows.

## Profiles

| Surface | Supported here | Boundary |
|---|---|---|
| [MCP authorization, 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) | Protected Resource Metadata, RFC 8707 resource parameter, audience and tool-scope checks, no token passthrough | Machine credentials only; no user authorization flow or delegation |
| [OAuth SPIFFE Client Authentication, draft -03](https://datatracker.ietf.org/doc/draft-ietf-oauth-spiffe-client-auth/) | JWT-SVID assertion type `urn:ietf:params:oauth:client-assertion-type:jwt-spiffe`, method `spiffe_jwt`, issuer-only SVID audience, trust-domain validation | Draft, not an RFC; no X.509-SVID, WIT-SVID, URL client identifiers or federation discovery |
| Draft -03 section 6.3.1 | The authorization server itself is a workload and uses the local Workload API to fetch trusted JWT bundles | The draft does not recommend this alternative for general interoperability. Trust is configured out of band for one `example.org` domain; this is a deliberate local-demo limitation, not full draft conformity |
| [MCP Client Credentials extension, 2026-07-28](https://github.com/modelcontextprotocol/ext-auth/blob/main/specification/stable/oauth-client-credentials/2026-07-28/oauth-client-credentials.mdx) | Uses the `client_credentials` grant | The extension's generic `private_key_jwt` / client-secret profile is separate. A JWT-SVID has a distinct assertion type and trust model. This server does not advertise generic methods it does not implement |
| RFC 9068 access token | ES256, `typ: at+jwt`, required issuer, audience, expiry and issue time; one resource audience | Locally verified bearer tokens, no introspection or immediate revocation |

### Review against draft -03

Revision -03 was published on 2026-11-02. The implementation was written against -02 and compared with -03 on 2026-12-17, for JWT-SVID client authentication only.

| Draft -03 | Implementation | Result |
|---|---|---|
| 3.1: `client_id` is optional; without it, the SPIFFE ID is the client identifier | `client_id` may be absent; the client is the SVID `sub` | Conforms |
| 3.1: a `client_id` must be associated with the SPIFFE ID | A `client_id` must equal `sub`. Registered aliases and Client ID Metadata Documents are not supported and get `invalid_client` | Conforms for clients identified by their SPIFFE ID |
| 3.1: every other case is refused with `invalid_client` | A SPIFFE ID missing from the policy got 400 `unauthorized_client`; it now gets 401 `invalid_client` | Mismatch, corrected |
| 3.2: `aud` holds the issuer identifier as its sole value | The issuer as a string or a one-element array; anything else is refused | Conforms |
| 3.2: `sub`, `aud` and `exp` are required | Also requires `iat`, a maximum lifetime and, in `reject` mode, `jti` | Conforms, stricter |
| 4: supported methods are advertised in the server metadata | `token_endpoint_auth_methods_supported` is `["spiffe_jwt"]` | Conforms |
| 6: signing keys come from the trust domain of the SPIFFE ID, and bundles are keyed by trust domain | Keys are looked up by the trust domain of `sub`; one configured trust domain; no system trust store and no `iss` discovery | Conforms |
| 6.2: SPIFFE Bundle Endpoint with the `https_web` profile | Not implemented. Bundles come from the Workload API, which 6.3.1 does not recommend | Known limitation |
| 8.1: replay resistance needs a `jti` that is not reused, and repeats refused | Default `--svid-replay reject` does this. The lab runs `allow-reuse-within-lifetime` because the SPIRE agent returns cached SVIDs | Conforms by default; the lab accepts reuse |

X.509-SVID and WIT-SVID authentication (3.3, 3.4) are optional in the draft and are not implemented.

Do not rename `spiffe_jwt` to `private_key_jwt` to make an SDK accept it. The latter authenticates a registered client key; this flow validates a workload assertion against a separately trusted SPIFFE bundle.

## Independently exercised client

`examples/typescript-client/client.mjs` uses the public TypeScript MCP SDK **1.32.2**. Its explicit JWT-SVID adapter performs discovery and the token exchange; the SDK then negotiates MCP, lists scoped tools, calls `notes.search` and verifies that `notes.write` receives 403. The local harness creates runtime test keys, sends the assertion through stdin and keeps credentials out of output.

```sh
cd examples/typescript-client
npm ci --ignore-scripts --no-audit --no-fund
cd ../..
make interop
```

The test proves interoperability with this adapter, not built-in SPIFFE support in generic OAuth SDKs. The harness uses `LocalSvidIssuer`, not SPIRE. `make demo` independently exercises the real Workload API source. The example is a local compatibility fixture, not a hardened general network client; use the Python client's address-bound transport when evaluating its URL security controls.

The Python client uses `mcp==2.2.0` and `httpx2==2.13.1` from `uv.lock`; the live demo pins SPIRE server and agent **1.16.1** by digest. Consult the lock files for all transitive versions. Supported Python minimum is 3.12; the publication validation ran on Python 3.13, not every supported interpreter.

## Where a gateway fits

[agentgateway documents native SPIFFE integration](https://agentgateway.dev/docs/kubernetes/latest/reference/api/). This project adds a small, inspectable OAuth exchange and failure demonstrations; it does not replace a gateway.

| Owner | Responsibility |
|---|---|
| SPIRE / platform operator | Attest workloads, issue short-lived SVIDs and protect the Workload API socket |
| Authorization server | Establish bundle trust out of band; map workload, resource and requested scopes to a grant |
| MCP resource server or gateway | Validate its own audience, issuer, token type and expiry; enforce every tool's scope |
| Upstream caller | Obtain its own upstream credential; never forward a received access token |
| Audit operator | Preserve a terminal checkpoint in storage the log writer cannot change |

A real gateway integration must verify which component accepts JWT-SVID assertions and which component verifies the resulting access token. Gateway SPIFFE transport support alone does not establish compatibility with this OAuth profile. No deployed agentgateway integration is claimed here.

## CNCF runtime compatibility

The macOS integration demo uses Lima, k3s Kubernetes and containerd. SPIRE's
Kubernetes attestor verifies namespace and ServiceAccount identity without a
container runtime API socket. The old Podman backend was retired on 2026-10-13;
its earlier validation is historical evidence. See [Runtime](runtime.md).
