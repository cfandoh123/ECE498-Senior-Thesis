# Authenticated DNS-over-TLS fixture

**Performance update:** A separate release-build benchmark completed 45 timed
trials and 28,827 healthy queries across plaintext, opportunistic and authenticated
DNS. It measures latency, resolver/server CPU, sampled memory and failure behavior.
Availability matched 14/15 expectations; authenticated referral discovery failed
to use a reachable backup after a primary address-dependency failure. See the
[measurement procedure and results](demo/PERFORMANCE.md).

**Referral traversal update:** An opt-in `authenticated_referrals` mode follows
actual referrals from a configured root through authenticated parent and child
servers. Nameserver-address and CNAME dependencies receive the same protection.
See the [referral runbook](demo/REFERRALS.md). This uses curated server identities
without direct customer-zone bindings; automatic signed SVCB/DELEG discovery
remains separate work.

The referral extension passed **17/17 DNS cases**, **18/18 independent controls**
and **6/6 fresh HTTP-01 issuance cases** (two issued certificates; four blocked).
The current resolver library passes **184 tests**, with five existing tests ignored.

**Issuance integration update:** Fresh Certbot/Pebble HTTP-01 requests now use the
modified Hickory resolver. All **21/21 issuance cases** and **21/21 independent
integration controls** passed. Valid secure DNS permits issuance, failed required
authentication prevents it, and approved secure failover works. See the
[issuance runbook](demo/ISSUANCE.md). Full-path DNS and complete Crypto-DV remain
separate work.

**Step 4 update:** The modified branch now supports required authentication for
locally bound zones, approved secure failover, failure without plaintext fallback,
and isolation from ordinary caches and weak connections. See the
[enforcement runbook](demo/ENFORCEMENT.md). The original Grace baseline is preserved.

**October 16 update:** Authenticated DoT is now implemented and tested in the
modified Hickory checkout. The advisor demonstration passed **15/15 live resolver
checks**, alongside **23/23 independent fixture controls**. See
[the demo runbook](demo/DEMO.md) for commands, evidence, and the scope of the claim.
The original baseline and its evidence remain preserved. The sections below
describe the original fixture and baseline experiment.

Completed October 9, 2026: implementation-plan steps 3 and 4.

The security rules are written and the fixture is built and tested. **All 23 independent-client checks passed.** This establishes that the test environment can distinguish encrypted DNS from DNS that authenticates the server.

The unchanged Grace baseline loaded its policy, then answered queries using plaintext DNS to all six authoritative endpoints. Packet capture recorded three outbound port-53 packets per endpoint and zero port-853 packets per endpoint, with zero kernel drops. This is evidence of missing enforcement in this configuration.

The October 9 baseline used the unchanged Grace build at
`c8dcdf866aa76dc21adeadb56f9428e366bf09bb`. The current `thesis/authenticated-dot`
checkout contains the subsequent implementation; the demo uses a separate image.

## 1. Read the security contract

Open [SECURITY-RULES.md](<SECURITY-RULES.md>).

The main rules are:

- Accept a protected server only when its certificate has the expected name, a valid chain to the configured CA, and valid dates.
- Reject wrong names, untrusted issuers, expired certificates, and unavailable TLS.
- Keep plaintext DNS available in the experiment, but forbid its use for protected connections once enforcement is implemented.
- Retry another approved secure server when possible; otherwise return a resolution failure.
- Keep strict connections and cached answers separate from insecure ones.
- Obtain a zone's protection requirement from trusted policy or authenticated delegation. A certificate alone does not prove that a server is authorized for a zone.

The endpoint and enforcement runbooks distinguish the verified local-policy
requirements from the remaining full-path and ACME work.

## 2. Work in Ubuntu

The runnable fixture lives at:

```text
/home/ca0977/ece498-acme-lab/auth-dot-fixture
```

Open Ubuntu and run:

```bash
cd /home/ca0977/ece498-acme-lab/auth-dot-fixture
python3 setup.py --check
docker compose -f runtime/compose.json up -d
docker compose -f runtime/compose.json ps
```

It is already initialized. Do not run `python3 setup.py` again against the existing runtime: it deliberately refuses to overwrite certificates.

Your current Ubuntu user can access Docker directly; these commands do not need `sudo`.

The Windows folder contains the source scripts, documentation, and a copy of the successful evidence. Certificates and private keys used by the running servers remain in Ubuntu. Edit the Windows source only if you also copy the changed file to Ubuntu before running it.

## 3. Understand the setup

Tools used: Docker Desktop with Ubuntu/WSL integration; Docker Compose; CoreDNS authoritative servers; the preserved Grace Hickory image; Python with `cryptography` for certificate generation; `dig` for DNS queries; Python's OpenSSL-backed `ssl` verifier for independent certificate-error classification; and `tcpdump` for packet capture.

The fixture has its own Docker project, `ece498-auth-fixture`, and network, `172.31.98.0/24`. Published ports bind to `127.0.0.1`. It uses a regular Docker bridge because an internal bridge did not expose the published ports in the tested Docker Desktop environment. Existing certificate-issuance services are separate.

The recursive path is:

```text
DNS client -> Hickory -> lab root -> lab .test server -> authoritative endpoint
               .30         .40            .41              .53 through .58
```

Each address is within `172.31.98.0/24`. Root and TLD referrals currently use plaintext. Direct authentication tests bypass Hickory and connect to an authoritative server through its published loopback port.

| Endpoint | DNS name used for certificate verification | Plaintext host port, UDP/TCP | DoT host port, TCP | Independent authenticated result |
|---|---|---|---|---|
| Valid | `ns.valid.test` | 19531 | 18531 | Accept |
| Wrong name | `ns.wrong-name.test` | 19532 | 18532 | Reject: hostname mismatch |
| Untrusted issuer | `ns.untrusted.test` | 19533 | 18533 | Reject: unknown issuer |
| Expired | `ns.expired.test` | 19534 | 18534 | Reject: expired certificate |
| Second secure server | `ns.secondary.test` | 19535 | 18535 | Accept |
| Plaintext only | `ns.plaintext.test` | 19536 | 18536 | Reject: no TLS listener |

Inside Docker, authoritative DNS uses port 53 and DoT uses port 853. Hickory listens on container port 5300, published as host port 19530. The valid answer is the documentation address `192.0.2.20`; no web server runs at that address in this fixture.

The `multi.test` zone is installed on the valid and secondary servers for later secure-failover testing. The `mixed.test` zone is installed on the valid and plaintext servers for later insecure-sibling testing. Hickory failover behavior has not been evaluated yet.

## 4. Repeat the complete experiment

From the Ubuntu fixture directory:

```bash
python3 run_tests.py
```

The runner waits for DNS readiness, makes 23 independent checks, restarts only the fixture's Hickory container to clear caches, and captures six fresh recursive lookups. It saves a new timestamped results directory on every run.

Expected summary:

```text
Fixture checks: 23/23 passed
```

The 23 checks consist of 12 plaintext availability checks, six authenticated endpoint checks, three encryption-only controls, one wrong-client-anchor rejection, and one authenticated NXDOMAIN response. A `PASS` for an invalid certificate means that the independent client correctly rejected it.

The runner uses both the DNS client's error text and the independent TLS verifier. On the installed `dig` version, a certificate-verification error can return exit code zero. Exit code alone is therefore insufficient. A generic timeout is not counted as a successful certificate rejection.

The baseline observation is reported separately. A plaintext answer from unchanged Hickory is evidence of the enforcement gap, even though the independent fixture checks pass. Before accepting a capture, the runner requires decoded traffic, zero kernel drops, fresh answers, a logged policy load, and outgoing traffic to every endpoint.

## 5. Inspect three tests manually

Run these from the Ubuntu fixture directory. The flags explicitly choose the CA and expected TLS name.

Valid authenticated DNS should return `192.0.2.20`:

```bash
dig -r @127.0.0.1 -p 18531 probe.valid.test A \
  +tls +tls-hostname=ns.valid.test \
  +tls-ca=runtime/pki/ca/trusted-ca.pem +norecurse +time=2 +tries=1
```

The wrong-name server should produce a certificate-verification error and no DNS answer:

```bash
dig -r @127.0.0.1 -p 18532 probe.wrong-name.test A \
  +tls +tls-hostname=ns.wrong-name.test \
  +tls-ca=runtime/pki/ca/trusted-ca.pem +norecurse +time=2 +tries=1
```

The same server should answer when verification is explicitly disabled. This is an experimental control showing that encryption alone does not authenticate the server:

```bash
dig -r @127.0.0.1 -p 18532 probe.wrong-name.test A \
  +notls-ca +tls +norecurse +time=2 +tries=1
```

Keep this option order: `+notls-ca` resets TLS options in the tested client, so `+tls` follows it.

## 6. Review the saved evidence

Verified successful run:

```text
/home/ca0977/ece498-acme-lab/auth-dot-fixture/results/20261009T193022Z-f8c7c7
```

The Windows copy is available through [RESULTS.md](<../results/local/20261009T193022Z-f8c7c7/RESULTS.md>).

| Evidence | Purpose |
|---|---|
| `summary.json` and `checks.csv` | Test verdicts, queries, and expected outcomes |
| Individual case JSON files | DNS output and TLS verification reasons |
| `baseline-observations.json` | Observed transport for each endpoint |
| `hickory-baseline.pcap` | Packet-level evidence, readable in Wireshark |
| `capture-log.json` | 116 packets captured; zero kernel drops |
| `hickory-log.json` and `server-logs.json` | Policy-loading and DNS-server activity |
| `manifest.json`, image and binary records | Certificate fingerprints and executable identities |
| `fixture-snapshot/` | Public configuration, certificates, and scripts used for this successful run |

Read the capture in Ubuntu:

```bash
tcpdump -nn -r results/20261009T193022Z-f8c7c7/hickory-baseline.pcap \
  'src host 172.31.98.30 and (dst port 53 or dst port 853)'
```

Two earlier setup/debug runs remain in Ubuntu. One failed DNS readiness; the other exposed the client's exit-code behavior and capture-buffer problem. They are not successful security experiments. Use the verified run above for reporting.

## 7. Stop and resume

Stop only these services:

```bash
docker compose -f runtime/compose.json stop
```

Resume them:

```bash
docker compose -f runtime/compose.json up -d
```

Normal fixture certificates expire 30 days after creation. Exact dates are saved in the manifest. When they expire, stop and remove this fixture's containers/network with `docker compose -f runtime/compose.json down`, rename `runtime` to a unique archive directory, then run `python3 setup.py` to generate fresh certificates. Retain old results and do not overwrite old private keys. This creates a new experiment identity.

The fixture's CA is used only by explicit test-client configuration; it has not been installed in Windows, browser, or system trust stores. Private keys are ignored by the fixture's Git rules and excluded from the evidence copy.

## Rebuilding the fixture later

The one-time initialization already performed was:

```bash
docker build -f Dockerfile.capture -t ece498-dot-capture:local .
python3 setup.py
docker compose -f runtime/compose.json up -d
python3 run_tests.py
```

This assumes the existing `coredns/coredns:latest` and `ece498-hickory:grace-c8dcdf866` images, Docker Compose, `dig` with TLS support, Python 3 with `cryptography`, and host `tcpdump`. The generator resolves the available image tags to immutable image IDs and records them. It rejects overlapping Docker subnets and refuses to overwrite an initialized fixture. Use the recorded IDs for exact image comparisons across future runs; a freshly pulled `latest` image may differ.

## Next implementation step

The explicit-address policy, startup validation, per-endpoint DoT selection, and
certificate authentication are now implemented. The next milestones concern
strict-zone enforcement, failover, cache isolation, and the protected resolution path.

The demo verifies strict endpoint requirements while opportunistic mode is enabled.
Secure failover, authenticated referrals, broader cache isolation, ACME issuance,
and performance remain future tests. The root/TLD path in this fixture is not authenticated.
