# Advisor demo: required authenticated DNS

Step 4 adds security enforcement to the modified Ubuntu checkout on
`thesis/authenticated-dot`. Grace's original image remains available separately.

## What changed

- A trusted local zone binding names the approved authenticated servers for a zone.
  Its requirement applies to descendants; a more specific binding takes priority.
- Selection and retries use only those approved DoT endpoints. A failed secure
  server can be replaced by an approved secure backup. Plaintext cannot rescue
  the lookup. Attempts have a time limit.
- Certificate and policy errors retain their security meaning during recursion.
- Ordinary response caches and weak/opportunistic connections cannot satisfy
  protected lookups. Connection reuse distinguishes protocol, port, TLS name and
  the configured TLS trust context.
- An A/AAAA lookup following a protected CNAME requires a protected target.
  Target records are resolved under that target's binding rather than accepted
  from inline data belonging to a different binding. Unbound child referrals fail.
- A DS query for a protected child requires an authenticated parent binding.
  This is a guard, not automatic discovery of all DNSSEC dependencies.

The existing `servers` list still protects individual endpoints. **Add `zones`
to obtain zone enforcement.** A certificate authenticates a nameserver; the local
binding establishes which zones that nameserver is allowed to serve.

Example policy, using the same PEM CA contents as the endpoint authentication demo:

```json
{
  "servers": [
    {"name": "ns.valid.test", "address": "172.31.98.60",
     "protocol": "dot", "trust_anchor": "<PEM CA certificate contents>"},
    {"name": "ns.secondary.test", "address": "172.31.98.61",
     "protocol": "dot", "trust_anchor": "<PEM CA certificate contents>"}
  ],
  "zones": [
    {"name": "multi.test", "servers": ["ns.valid.test", "ns.secondary.test"]},
    {"name": "mixed.test", "servers": ["ns.valid.test"]}
  ]
}
```

Names are normalized. Empty zone server lists, unknown server references,
wildcard zone names and conflicting bindings fail startup. Explicit addresses
remain required. Trust is supplied locally, not learned from ordinary DNS.
Restart the resolver after changing policy; policy reload is not implemented.

## Verified checkpoint: October 16, 2026

- 172 resolver library tests passed; 5 existing tests were ignored.
- All 21 TLS-disabled recursive-resolver tests passed with the Tokio runtime.
- All 59 focused recursive-resolver tests passed with QUIC compiled in. Required
  DoQ remains explicitly unsupported and is rejected during policy validation.
- Builds without Serde, with and without TLS, passed. The metrics build and
  formatting/whitespace checks also passed.
- All 23 independent fixture controls, 15 endpoint authentication checks and
  16 zone enforcement checks passed on the current implementation.
- Zone enforcement checks had zero outbound plaintext DNS packets, zero traffic
  to the unlisted sibling and zero capture kernel drops, in both operating modes.

## Run the complete rehearsal

Use the Ubuntu terminal:

The demo reuses existing certificates and needs no `cryptography` package.
Certificate generation in `setup.py` requires that package only when creating
the initial fixture. Shared DNS text helpers live in `dns_config.py`.

```bash
cd ~/ece498-acme-lab/auth-dot-fixture
python3 demo/demo.py prepare
python3 demo/demo.py run
python3 demo/enforcement.py prepare
python3 demo/enforcement.py run
```

The first pair rebuilds the current implementation and checks the original
certificate matrix: 23 independent controls plus 15 endpoint checks. The second
pair starts the dedicated enforcement servers and runs 16 zone checks.
The local fixture certificates normally expire November 8, 2026; rerun the
independent controls before presenting after a long break.

| Resolver | Host port |
|---|---:|
| Unchanged Grace baseline | 19530 |
| Modified endpoint authentication | 19540 |
| Required zone authentication | 19543 |
| Required zone authentication, opportunistic mode enabled | 19544 |

The zone experiment runs eight cases in both modes:

| Situation | Required result |
|---|---|
| Valid configured server | NOERROR and the expected answer |
| CNAME to another protected zone | NOERROR; authenticated connections to both servers |
| CNAME to an unbound zone | SERVFAIL; no plaintext traversal |
| TLS unavailable, plaintext UDP/TCP still answering | SERVFAIL |
| Required server stalled, unlisted plaintext sibling answering | SERVFAIL; no sibling traffic |
| One approved server stalled, approved backup works | NOERROR through the backup |
| Both approved servers stalled | SERVFAIL |
| Root/TLD offline, locally bound server available | NOERROR |

For stalling tests the runner pauses only the dedicated primary/secondary
containers, retaining their network presence. It restores them and the root/TLD
in a `finally` block. Each case restarts its resolver, records its own packet
capture and requires zero kernel drops. Every protected case requires zero
outbound port-53 packets and zero packets to the unlisted sibling. Separate
direct UDP/TCP checks prove plaintext alternatives remain available.

If the runner is interrupted externally before cleanup, restore the services:

```bash
docker compose -f runtime/authenticated-enforcement/compose.json unpause enforcement-primary enforcement-secondary
docker compose -f runtime/authenticated-enforcement/compose.json up -d enforcement-primary enforcement-secondary enforcement-sibling root tld
```

## Short live demonstration

After a successful rehearsal, show a valid answer:

```bash
dig -r @127.0.0.1 -p 19543 probe.valid.test A +tcp +noall +answer +comments
```

Show plaintext still answers at the TLS-disabled endpoint, then show the
required resolver refusing it:

```bash
dig -r @127.0.0.1 -p 19536 probe.plaintext.test A +tcp +noall +answer +comments
dig -r @127.0.0.1 -p 19543 probe.plaintext.test A +tcp +noall +answer +comments
```

Show a permitted and a blocked CNAME:

```bash
dig -r @127.0.0.1 -p 19543 alias.valid.test A +tcp +noall +answer +comments
dig -r @127.0.0.1 -p 19543 escape.valid.test A +tcp +noall +answer +comments
```

Then run `python3 demo/enforcement.py run` and open the printed `RESULTS.md`.
The evidence includes per-case captures, resolver logs, DNS responses, packet
counts, the image/binary identity, policy, source patch and new source/test files.

## Claim and limits

You can say: “I added a trusted list of approved servers for each protected zone.
Hickory authenticates their TLS connections, uses an approved backup when possible,
and fails when security cannot be maintained. Reachable plaintext alternatives
do not bypass the requirement, including with opportunistic mode enabled.”

**This is a useful advisor-demo checkpoint.** Protected lookups use locally
configured addresses directly, so they bypass parent referrals. Parent-offline
success demonstrates that bootstrap choice. It does not demonstrate automatic
authenticated delegation discovery, an authenticated Internet root-to-leaf path,
complete Crypto-DV, or certificate issuance. The separate
[issuance integration](ISSUANCE.md) now tests fresh Pebble/Certbot HTTP-01 orders
through enforced DNS. Full-path protection and performance evaluation remain.
