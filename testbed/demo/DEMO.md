# Advisor demo: authenticated DNS-over-TLS in Hickory

**Issuance update:** A separate [integration experiment](ISSUANCE.md) now verifies
fresh certificate requests through enforced DNS. The endpoint runner below
continues to test DNS authentication independently.

**Step 4 update:** Zone enforcement, approved secure failover and cache/connection
isolation are now implemented. See [the enforcement demo](ENFORCEMENT.md).
The counts and rehearsal below document the earlier step-3 checkpoint; the same
endpoint runner also serves as a regression check for the current build.

Verified October 16, 2026. **This is a good point to pause implementation and present progress.**

The checkpoint is authenticated connections to explicitly configured authoritative
addresses. It demonstrates working Rust code, real TLS verification, and a
repeatable Docker experiment with packet evidence.

## What you can say

“Grace's baseline reads the encryption policy but still uses plaintext DNS. I
extended the resolver so configured endpoints use DoT with their expected DNS
name and CA certificates. Valid certificates work; wrong names, untrusted issuers,
expired certificates, and unavailable TLS fail. I verified those failures with
Hickory's own TLS errors and captured its traffic while plaintext DNS remained available.”

## Verified results

- 155 Rust library tests passed; 5 existing tests remain ignored.
- Real loopback tests exercise production Rustls handshakes, expected SNI, the
  configured CA, certificate failures, and authenticated NXDOMAIN. Certificate
  cases run with opportunistic mode both disabled and enabled.
- 21 recursive-resolver tests passed in the TLS-disabled build.
- Real authentication tests also passed with QUIC compiled in.
- 23/23 independent Docker fixture controls passed.
- 15/15 modified-resolver Docker checks passed. Captures had zero kernel drops
  and zero outbound port-53 packets to protected authoritative addresses.

Successful rehearsal:

```text
/home/ca0977/ece498-acme-lab/auth-dot-fixture/results/authenticated-20261016T150226Z-5c8ea9
```

The checked results include positive and negative certificate cases, a wrong
client trust anchor, DoT unavailable with plaintext available, ordinary NXDOMAIN,
and strict endpoint requirements while opportunistic mode is enabled. The demo
sets the opportunistic probe budget to zero; strict endpoint connections do not
depend on probing.

## Before the meeting

Use the **Ubuntu terminal**:

```bash
cd ~/ece498-acme-lab/auth-dot-fixture
python3 demo/demo.py prepare
python3 demo/demo.py run
```

`prepare` builds the current Rust code and creates a separately named modified
image. It preserves the Grace baseline image and existing fixture certificates.
Run it again after changing source. `run` starts services, verifies independent
controls and the baseline, restarts each modified resolver to clear caches, and
saves a fresh comparison and packet captures. A failing check exits unsuccessfully
and retains partial evidence.

| Resolver | Loopback port | Purpose |
|---|---:|---|
| Unchanged Grace baseline | 19530 | Show the original policy-enforcement gap |
| Modified, required authenticated DoT | 19540 | Show authentication and endpoint transport selection |
| Modified, opportunistic mode enabled | 19541 | Show strict endpoint verification still wins |
| Modified, incorrect configured CA | 19542 | Show the configured trust anchor matters |

Normal fixture server certificates expire **November 8, 2026**. Before a later
meeting, rerun the independent controls. If certificates have expired, follow the
fixture README's renewal/archive procedure and prepare this demo again. Do not
overwrite old certificates or treat an expired positive control as a security result.

## A five-minute live demonstration

1. Explain the path: client → Hickory → lab root → `.test` → authoritative server.
   Explain that this checkpoint authenticates the configured authoritative endpoint.
2. Show the baseline accepting the wrong-name endpoint.
3. Show the modified resolver accepting the valid endpoint.
4. Show the modified resolver rejecting the same wrong-name endpoint.
5. Run the complete matrix and show zero port-53 packets to the protected endpoints.

Use a fresh label for the manual queries:

```bash
cd ~/ece498-acme-lab/auth-dot-fixture
DEMO_ID=$(date +%s)

# Baseline: DNS answer despite the server's wrong TLS identity.
dig -r @127.0.0.1 -p 19530 advisor-${DEMO_ID}.probes.wrong-name.test A \
  +tcp +time=5 +tries=1 +noall +answer +comments

# Modified: the valid authenticated endpoint returns 192.0.2.20.
dig -r @127.0.0.1 -p 19540 advisor-${DEMO_ID}.probes.valid.test A \
  +tcp +time=5 +tries=1 +noall +answer +comments

# Modified: wrong certificate name produces SERVFAIL and no answer.
dig -r @127.0.0.1 -p 19540 advisor-${DEMO_ID}.probes.wrong-name.test A \
  +tcp +time=5 +tries=1 +noall +answer +comments

# Same rejection while opportunistic mode is enabled globally.
dig -r @127.0.0.1 -p 19541 advisor-${DEMO_ID}.probes.wrong-name.test A \
  +tcp +time=5 +tries=1 +noall +answer +comments

# Repeat the measured experiment, including packet captures and TLS error checks.
python3 demo/demo.py run
```

The client's connection to Hickory is ordinary DNS. Hickory's outgoing connection
to the configured authoritative endpoint is DoT. That is the hop being demonstrated.

For a readable certificate error from Hickory itself:

```bash
docker compose -f runtime/authenticated-demo/compose.json logs --no-color hickory-authenticated \
  | grep 'required authoritative DoT connection failed' | tail -5
```

`dig` can exit successfully after receiving SERVFAIL. Judge the DNS status and
answer, then confirm the specific TLS error in the resolver log. The automated
runner performs all three checks.

## Evidence to open

Each run prints its result directory and writes:

- `RESULTS.md`: advisor-readable table of all 15 checks.
- `summary.json`: commands, responses, error lines, packet counts, and build identity.
- `authenticated.pcap`, `opportunistic.pcap`, `wrong-anchor.pcap`: traffic captures.
- `*-resolver.log`: Hickory's own certificate errors and successful connections.
- `*-capture.json`: packet-drop statistics; accepted captures require zero drops.
- `build-state.json`, `source.patch`, `compose.json`: binary, image, source changes,
  and configuration used for the experiment.

`runtime/authenticated-demo/latest-results.json` points to the latest run.
The referenced baseline results contain the 23 independent controls and baseline capture.

For the successful rehearsal, inspect only outgoing traffic to the protected endpoints:

```bash
tcpdump -nn -r results/authenticated-20261016T150226Z-5c8ea9/authenticated.pcap \
  'src host 172.31.98.31 and dst net 172.31.98.48/28 and (dst port 53 or dst port 853)'
```

The filter covers this fixture's authoritative endpoint addresses `.53` through `.58`.
The result table counts exact endpoint addresses; it does not count TCP packets as DNS queries.
You can also open the PCAP in Wireshark.

## Code to explain if asked

In `~/ece498-acme-lab/hickory-dns`:

- `crates/resolver/src/recursor/mod.rs`: policy preservation and startup validation.
- `crates/resolver/src/recursor/handle.rs`: required transport selection and a
  separate client TLS configuration containing only the configured trust anchors.
- `crates/resolver/src/connection_provider.rs`: use the endpoint's TLS settings
  and report successful authentication or the connection's failure reason.
- `crates/net/src/tls.rs`: honor the supplied SNI setting.
- `crates/resolver/src/recursor/tests/authenticated_dot.rs`: real TLS tests.

The TLS library checks the chain, expected name, certificate dates, acceptable
algorithms, and handshake signatures. This work integrates that verification with
Grace's policy and connection path; it does not introduce new cryptography.

Run the real authentication regression tests:

```bash
cd ~/ece498-acme-lab/hickory-dns
cargo test --locked --offline -p hickory-resolver --lib \
  --features recursor,serde,toml,dnssec-ring,tls-ring authenticated_dot
```

## Be precise about what remains

The root and TLD referrals in this fixture are plaintext. The policy is pinned to
explicit addresses and immutable for a resolver instance. A changed referral to
an unlisted address is outside this checkpoint's protection claim.

Strict-zone rules for insecure siblings, secure-server failover, broader cache
isolation, authenticated referral/dependency paths, ACME issuance, and performance
measurements remain later milestones. This demo does not establish full Crypto-DV
security or production readiness. A CA trust anchor is not an exact leaf-key pin.

**Present this checkpoint now; you do not need to finish the entire thesis first.**

Stop only the added demo resolvers when finished:

```bash
cd ~/ece498-acme-lab/auth-dot-fixture
python3 demo/demo.py stop
```

The original fixture services remain available. To stop those as well, use the
original fixture compose file and its README procedure.
