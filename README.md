# Authenticated DNS for Hickory: Experiment Artifacts

This repository holds the test scripts, configurations, packet captures, logs, and result
records for the senior thesis interim report

> **Web PKI: Mitigating Network-Level Attacks via Authenticated Authoritative DNS**
> Calvin Andoh, ECE 498, Princeton University, Fall 2026. Adviser: Professor Prateek Mittal.

The work extends the [Hickory DNS](https://github.com/hickory-dns/hickory-dns) recursive
resolver so that it reaches configured authoritative servers only over authenticated
DNS-over-TLS (DoT) or DNS-over-QUIC (DoQ), with no fallback to plaintext.

## Where the code is

The resolver changes are in a separate repository:

- Branch: <https://github.com/cfandoh123/hickory-dns/tree/feature/authenticated-dns>
- Commit used for the November and December experiments: `cd9c3c3374df4efcbbb25d5f28ee5116bcbf241b`
- Design notes and configuration reference: `crates/resolver/AUTHENTICATED_DNS.md` on that branch

## What is in this repository

| Folder | Contents |
|---|---|
| `testbed/` | Scripts and runbooks for the local Docker testbed: certificate setup, DNS test cases, certificate issuance, and the performance benchmark |
| `results/local/` | Result folders from the local Docker experiments (October 2026) |
| `results/doq-tests/` | Test logs for the DoQ implementation, including the QUIC-enabled resolver test suite |
| `results/manual-lab/` | Configuration and captures from the hand-built three-level DNS lab |
| `results/aws/` | Evidence from the multi-host AWS deployment (December 4, 2026) |
| `figures/` | Figures used in the report and poster, with the scripts that generate them |

## Which results back which part of the report

| Report section | Result folder |
|---|---|
| 6.1 Local Docker Testbed | `testbed/`, `results/local/` |
| 6.2 Multi-Host AWS Deployment | `results/aws/` |
| 7.1 Authenticated referrals: DNS cases | `results/local/referrals-20261016T214138Z-cd835a/` |
| 7.1 Authenticated referrals: certificate issuance | `results/local/referral-issuance-20261016T214245Z-0048b3/` |
| 8 Performance and availability | `results/local/performance-20261016T215506Z-af5ce6/` |

Each result folder has a `RESULTS.md` that summarizes the run. The other folders under
`results/local/` are earlier stages of the same work:

| Folder | What it shows |
|---|---|
| `20261009T193022Z-f8c7c7/` | Independent checks of the test servers, and a baseline capture taken before enforcement was implemented |
| `authenticated-20261016T155200Z-0d53ff/` | Certificate checks for individual servers (15 cases) |
| `enforcement-20261016T155347Z-4ec3b7/` | Zone enforcement, approved failover, and no-downgrade cases (16 cases) |
| `issuance-20261016T205028Z-e7f33c/` | Certificate issuance with locally bound zones (21 cases) |

The remaining folders under `results/local/` are repeat runs of the first two rows.

The AWS evidence is organized by experiment:

| Folder | Experiment |
|---|---|
| `aws-issuance-20261204-session1/` | Certificate issuance over authenticated DoT, with a wrong-trust-anchor control |
| `aws-doq-issuance-20261204-session1/` | Certificate issuance over authenticated DoQ, with a wrong-trust-anchor control |
| `aws-failover-20261204-session1/` | DoQ failover to a backup authoritative server |
| `aws-failover-20261204-diagnosis/` | Diagnosis of the failover failure, and regression-test results for the fix |
| `aws-failover-retry-budget-20261204/` | The retry-budget patch (`retry-budget.patch`) and the repeated failover test |

## Requirements

- Linux, or Windows with WSL (the experiments were run on Ubuntu under WSL)
- Docker with Docker Compose
- Rust toolchain, to build the resolver
- Python 3 (the `cryptography` package is needed once, to generate test certificates)
- `dig` with TLS support, `openssl`, `tcpdump`, `curl`, and `certbot`

## Building and testing the resolver

```sh
git clone https://github.com/cfandoh123/hickory-dns.git
cd hickory-dns
git checkout feature/authenticated-dns

# Resolver tests with DoT
cargo test --locked -p hickory-resolver --lib \
  --features recursor,serde,toml,dnssec-ring,tls-ring

# Resolver tests with DoT and DoQ
cargo test --locked -p hickory-resolver --lib \
  --features recursor,serde,toml,dnssec-ring,quic-ring
```

## Running the local experiments

The scripts look for the resolver checkout in a folder named `hickory-dns` next to
`testbed/`, so clone it into the root of this repository first (the folder is ignored
by Git). Then, from `testbed/`:

```sh
# One-time setup: build the capture image, generate test certificates, start the servers
docker build -f Dockerfile.capture -t ece498-dot-capture:local .
python3 setup.py
docker compose -f runtime/compose.json up -d
python3 run_tests.py

# DNS cases through authenticated referrals
python3 -S demo/referrals.py prepare
python3 -S demo/referrals.py run

# Certificate issuance through authenticated referrals
python3 -S demo/referral_issuance.py prepare
python3 -S demo/referral_issuance.py run

# Performance and availability benchmark
python3 -S demo/performance.py prepare
python3 -S demo/performance.py run
```

`setup.py` expects two Docker images to exist already: `coredns/coredns:latest` and a
baseline resolver image tagged `ece498-hickory:grace-c8dcdf866`, built from commit
`c8dcdf866` of the resolver repository. The section "Rebuilding the fixture later" in
`testbed/README.md` gives the details.

Each run writes a new timestamped folder under `testbed/results/` and does not overwrite
an earlier one. `testbed/README.md` and the runbooks in `testbed/demo/` describe each
experiment, its test cases, and what counts as a pass.

## Checking the AWS evidence

Each AWS folder can be checked without access to the servers. From inside a folder:

```sh
# Confirm the files are unchanged since the experiment
sha256sum -c SHA256SUMS

# Verify the issued certificate chain (the README in each folder gives the exact time)
openssl verify -attime <issuance time> -purpose sslserver \
  -verify_hostname www.lab.test -CAfile root.pem \
  -untrusted intermediate.pem leaf.pem

# Confirm the capture contains no plaintext DNS
tcpdump -nn -r issuance.pcap 'port 53'
```

## Notes

- **No private keys.** Private keys of the test CA, the DNS servers, and the ACME accounts
  are not included. `setup.py` generates a new test CA and new certificates, so a rerun
  uses a different CA from the one in the saved results.
- **Test certificates have expired.** The saved server certificates were valid for 30 days.
  They are kept as evidence, not for reuse.
- **Source snapshots are omitted.** The original result folders contained copies of the
  resolver source at the time of each run. They are left out here because the code is in
  the branch linked above.
- **Regenerating the figures.** `figures/make_figures.py` reads the performance and AWS
  results in this repository and needs Python 3 with Matplotlib.
