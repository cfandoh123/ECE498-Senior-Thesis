# Certificate issuance through authenticated Hickory

This experiment connects the certificate issuance lab to the modified Hickory
resolver. It uses Certbot, Pebble, Nginx and CoreDNS in a separate Docker project.
The earlier issuance and DNS experiments remain available for comparison.

## Verified result: October 16, 2026

**21/21 fresh issuance cases passed**, alongside **21/21 independent fixture
controls**. The run issued eight expected certificates and blocked thirteen
requests. Every issued certificate passed chain and hostname verification.
Protected cases sent zero outgoing plaintext DNS packets and zero traffic to
the unlisted sibling. Accepted captures had zero kernel drops.

The updated resolver also passed 175 library tests (five existing tests ignored),
22 TLS-disabled recursor tests and 62 focused tests with QUIC compiled in.
Builds without Serde, the metrics build, formatting and whitespace checks passed.

See the [complete issuance results](../../results/local/issuance-20261016T205028Z-e7f33c/RESULTS.md).

## What happens

1. Certbot requests a certificate for a new local test domain.
2. Pebble asks the selected Hickory resolver for the domain's address.
3. Required Hickory authenticates the approved DNS server over TLS and obtains
   the address, or fails without switching to plaintext.
4. If DNS succeeds, Pebble fetches Certbot's proof file from Nginx over HTTP.
5. Pebble issues the certificate only after validation succeeds.
6. The runner verifies every issued certificate against that case's current
   Pebble root and checks that it covers the requested domain.

The baseline cases use Grace's unchanged Hickory image. The required cases use
the separately built modified image.

Integration exposed a timeout mismatch: Pebble's DNS client allows roughly two
seconds, while the default connection budget can consume those two seconds on a
stalled primary alone. The resolver now accepts an optional, nonzero
`connect_timeout_ms` setting. This lab sets it to **500 ms**, leaving time to try
an approved backup. Omitting it preserves the previous connection timeout.
This is a lab timeout choice, not a production tuning recommendation.

## Run in Ubuntu

```bash
cd ~/ece498-acme-lab/auth-dot-fixture

# Needed after changing Rust source or if no modified build exists yet.
python3 demo/demo.py prepare

# Create the isolated integration lab, then run the complete matrix.
python3 -S demo/issuance.py prepare
python3 -S demo/issuance.py run
```

`-S` demonstrates that this runner needs only Python's standard library. It does
not import the certificate-generation code or require the `cryptography` package.
It reuses the existing DNS test certificates without regenerating them. The
normal positive DNS certificates expire November 8, 2026. Independent checks
stop the run if the positive controls no longer work.

The runner also needs the already installed Docker, Certbot, dig, curl, OpenSSL
and tcpdump tools. It verifies the local Pebble HTTPS certificate using the
existing Pebble test root, without disabling HTTPS verification.

## Isolated setup

Docker project: `ece498-auth-issuance`.
Network: `172.31.99.0/24`. Preparation rejects overlap with another project.

| Service | Host port | Purpose |
|---|---:|---|
| Pebble | 19600 | ACME certificate requests |
| Pebble management | 19650 | Retrieve the current issuing root |
| Nginx | 19680 | HTTP-01 proof files |
| Original Hickory | 19630 | Plaintext baseline |
| Required authenticated Hickory | 19640 | Main implementation |
| Required Hickory with opportunistic mode enabled | 19641 | Check that strict requirements prevail |
| Required Hickory with a wrong trust anchor | 19642 | Check the configured CA matters |

CoreDNS hosts the lab root, `.test` and the authoritative zones. Authoritative
servers have separate valid, wrong-name, untrusted and expired certificates.
Another endpoint offers plaintext DNS with no TLS listener. A secure backup and
an unlisted plaintext sibling exercise server selection.

Integration A records point to this lab's Nginx at `172.31.99.20`. The earlier
DNS-only fixture still returns its original `192.0.2.20` marker address.

## What makes each order fresh

- A new domain name and separate Certbot account/configuration directory.
- A restarted Hickory resolver, clearing its caches and connections.
- A fresh Pebble process and issuing hierarchy for every case.
- `PEBBLE_AUTHZREUSE=0`, with challenge validation actually enabled.
- A packet capture covering that particular certificate request.

The independent controls test UDP/TCP reachability for all endpoint cases,
classify valid and invalid TLS certificates using Python's TLS verifier, and
confirm that the plaintext sibling and Nginx are available.

The Certbot child runs with `TZ=UTC` so HTTP-date `Retry-After` values from Pebble
do not cause incorrect long waits with the installed Certbot version.

The runner inspects Pebble's actual command and environment to confirm it uses
the intended resolver and does not bypass validation.

## Test groups

| Group | What it checks |
|---|---|
| Original Hickory | Valid issuance and acceptance despite a wrong DNS TLS name or unavailable TLS |
| Required authenticated DNS | Valid issuance and rejection for wrong name, issuer, expiry or configured CA |
| Downgrade prevention | No plaintext fallback when TLS is unavailable or a plaintext sibling can answer |
| Approved failover | A secure backup can support issuance when the primary secure server fails |
| Total secure failure | No certificate when no approved secure server works |
| HTTP negative controls | Correct DNS alone cannot rescue a missing proof file or unavailable web server |
| DNS negative answer | A missing domain prevents issuance |
| CNAME boundaries | Protected targets work, while an unprotected target cannot bypass the requirement |
| Recovery | Valid issuance works after restoring failed components |
| Opportunistic mode enabled | Required authentication still accepts valid servers and rejects invalid ones |

To run a short advisor demonstration after preparation:

```bash
python3 -S demo/issuance.py run \
  --case baseline-wrong-name \
  --case strict-valid \
  --case strict-wrong-name
```

These are actual certificate orders, rather than only `dig` queries.

## Evidence

Every run prints a new `results/issuance-...` directory containing:

- `RESULTS.md` and `summary.json`: expected and observed outcomes.
- Independent plaintext, TLS and web-server controls.
- Per-case Certbot output and ACME authorization/order statuses.
- Public issued certificates and their chain-verification result, when issued.
- Hickory, Pebble and Nginx logs, correlated by the fresh domain name.
- Per-case resolver captures, with zero kernel drops required.
- Decoded TCP DNS messages between Pebble and Hickory on port 5300.
- Outgoing plaintext/DoT counts and the image, source and configuration identity.

`pcap_dns.py` reassembles TCP DNS messages using the standard library because
tcpdump does not automatically decode DNS on the lab's nonstandard port 5300.
The original captures remain unchanged. Certificate-negative cases require the
specific Rustls error, not merely a timeout. Rejection also requires an invalid
ACME authorization and no certificate saved.

Certbot account keys and issued certificate private keys stay under
`runtime/authenticated-issuance/clients`. The results omit those private keys.

The runner restores paused or stopped services in cleanup. After an external
interruption, restore the isolated lab with:

```bash
docker compose -f runtime/authenticated-issuance/compose.json unpause auth-valid auth-secondary web
docker compose -f runtime/authenticated-issuance/compose.json up -d
```

To stop only this experiment:

```bash
python3 -S demo/issuance.py stop
```

## Scope

This tests fresh **HTTP-01 issuance using authenticated DNS**. The protected zones
use trusted local server bindings and bypass parent referrals. The challenge
fetch from Pebble to Nginx still uses ordinary HTTP.

This does not implement authenticated delegation discovery, full-path DNS
protection, domain-owner Crypto-DV CAA policies, or complete Crypto-DV. It also
does not establish production performance. Those remain separate milestones.
