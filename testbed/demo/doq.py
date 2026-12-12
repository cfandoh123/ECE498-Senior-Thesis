#!/usr/bin/env python3
"""A fresh Docker DoQ hierarchy, DNS client and HTTP-01 issuance experiment.

Run the earlier DoT referral/issuance preparation first. This copies its public
zone layout into a separate project, with separate containers and image identity.
CoreDNS supplies zone data behind a lab-only DoQ listener in the same container
network namespace. Operational keys remain under runtime; evidence contains public
certificates, configuration, captures and hashes only.
"""
import argparse
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
import shutil
import time
import tomllib
import uuid

import demo as common
import issuance as acme
import referrals

BASE, RUNTIME, REPO = common.BASE, common.RUNTIME, common.REPO
WORK = RUNTIME / "authenticated-doq"
PREFIX = "172.31.102"
PROJECT = "ece498-auth-doq"
MODES = {"strict": (30, 20040), "opportunistic": (31, 20041),
         "wrong-root": (32, 20042), "wrong-parent": (33, 20043),
         "plaintext-control": (34, 20044), "bindings": (35, 20045)}
CA_PORT, MANAGEMENT_PORT, WEB_PORT = 20200, 20250, 20280
ENDPOINTS = {**referrals.ENDPOINTS,
             "expired": (56, "ns.expired.test", "expired", ["expired.test"])}
command, save = common.command, common.save


def compose(file=None):
    """Always address this experiment's Compose project, including per-case files."""
    return ["docker", "compose", "-f", file or WORK / "compose.json"]


def text(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value, encoding="utf-8")


def resolver_text():
    """Plain client-facing DNS; outgoing transport is selected by the JSON policy."""
    return f'''listen_addrs_ipv4 = ["0.0.0.0"]
listen_addrs_ipv6 = []
listen_port = 5300
disable_tls = true
disable_quic = true
drop_privileges = false
directory = "/etc/hickory"
[[zones]]
zone = "."
zone_type = "External"
[zones.stores]
type = "recursor"
roots = "root.hints"
forced_encrypted_authoritatives = "servers.json"
dnssec_policy = "SecurityUnaware"
opportunistic_encryption = "disabled"
allow_server = ["{PREFIX}.0/24"]
ns_cache_size = 1024
response_cache_size = 4096
recursion_limit = 24
ns_recursion_limit = 24
connect_timeout_ms = 300
'''


def prepare(no_start=False):
    """Create a distinct QUIC image/configuration, preserving the DoT lab and results."""
    if (WORK / "state.json").exists():
        raise RuntimeError("DoQ lab already prepared. Reuse it or create a fresh lab directory.")
    source_config = json.loads((referrals.WORK / "compose.json").read_text())
    if not all(name in source_config["services"] for name in ["web", "pebble"]):
        raise RuntimeError("First prepare demo/referrals.py and demo/referral_issuance.py")
    intended = ipaddress.ip_network(PREFIX + ".0/24")
    for network in command(["docker", "network", "ls", "-q"], check=True)["stdout"].split():
        data = json.loads(command(["docker", "network", "inspect", network], check=True)["stdout"])[0]
        for config in data.get("IPAM", {}).get("Config", []) or []:
            if config.get("Subnet") and intended.overlaps(ipaddress.ip_network(config["Subnet"])):
                raise RuntimeError("Network overlap: " + data["Name"])
    if command(["git", "-C", REPO, "status", "--porcelain"], check=True)["stdout"].strip():
        raise RuntimeError("Use a clean committed resolver checkout for this experiment")
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    WORK.mkdir(parents=True, exist_ok=True)
    print("Building QUIC-enabled Hickory...", flush=True)
    save(WORK / "build.json", command([
        "cargo", "build", "--locked", "--offline", "--manifest-path", REPO / "Cargo.toml",
        "-p", "hickory-dns", "--no-default-features", "--features", "recursor,dnssec-ring,quic-ring",
    ], timeout=900, check=True))
    binary = REPO / "target/debug/hickory-dns"
    binary_sha = common.sha(binary)
    # Compile a small authoritative QUIC listener using the same Hickory net
    # crate. CoreDNS remains responsible for exact referral/glue semantics.
    authority_source = WORK / "authority-source"
    (authority_source / "src").mkdir(parents=True, exist_ok=True)
    lock = tomllib.loads((REPO / "Cargo.lock").read_text())
    versions = {p["name"]: p["version"] for p in lock["package"] if p["name"] in ["rustls", "tokio"]}
    text(authority_source / "Cargo.toml", f'''[package]
name = "doq-authority"
version = "0.1.0"
edition = "2024"
[dependencies]
hickory-net = {{ path = {json.dumps(str(REPO / 'crates/net'))}, default-features = false, features = ["quic-ring", "tokio"] }}
rustls = {{ version = "={versions['rustls']}", default-features = false, features = ["ring", "std"] }}
tokio = {{ version = "={versions['tokio']}", features = ["macros", "rt-multi-thread", "net", "io-util"] }}
''')
    shutil.copy2(Path(__file__).with_name("doq_authority.rs"), authority_source / "src/main.rs")
    # Start from the tested workspace lockfile, including versions that have
    # since been yanked from new resolution but remain valid locked inputs.
    shutil.copy2(REPO / "Cargo.lock", authority_source / "Cargo.lock")
    save(WORK / "authority-build.json", command([
        "cargo", "build", "--offline", "--manifest-path", authority_source / "Cargo.toml",
        "--target-dir", REPO / "target",
    ], timeout=900, check=True))
    authority_binary = REPO / "target/debug/doq-authority"
    image_dir = WORK / "image"
    image_dir.mkdir(exist_ok=True)
    shutil.copy2(binary, image_dir / "hickory-dns")
    shutil.copy2(authority_binary, image_dir / "doq-authority")
    base = "ece498-hickory:doq-base-" + manifest["images"]["hickory"].split(":")[1][:12]
    command(["docker", "tag", manifest["images"]["hickory"], base], check=True)
    text(image_dir / "Dockerfile", f"FROM {base}\nCOPY hickory-dns doq-authority /usr/local/bin/\n")
    tag = "ece498-hickory:authenticated-doq-" + binary_sha[:12]
    command(["docker", "build", "-t", tag, image_dir], timeout=180, check=True)
    image = command(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], check=True)["stdout"].strip()

    # A separately named tools image supplies the interactive Docker DNS client.
    client_dir = WORK / "client-image"
    client_dir.mkdir(exist_ok=True)
    text(client_dir / "Dockerfile", f'''FROM {base}
USER 0:0
RUN apt-get update && apt-get install -y --no-install-recommends bind9-dnsutils openssl curl \\
    && rm -rf /var/lib/apt/lists/*
ENTRYPOINT []
CMD ["sleep", "infinity"]
''')
    client_tag = "ece498-dns-client:doq-" + binary_sha[:12]
    command(["docker", "build", "-t", client_tag, client_dir], timeout=600, check=True)
    client_image = command(["docker", "image", "inspect", client_tag, "--format", "{{.Id}}"], check=True)["stdout"].strip()

    zones = WORK / "zones"
    zones.mkdir(exist_ok=True)
    for source in (referrals.WORK / "zones").iterdir():
        if source.is_file():
            text(zones / source.name, source.read_text().replace(referrals.PREFIX, PREFIX))
    parent = zones / "db.test"
    text(parent, parent.read_text() + f"expired IN NS ns.expired.test.\nns.expired IN A {PREFIX}.56\n")
    text(zones / "db.expired.test", referrals.header("expired.test", "ns.expired.test")
         + f"ns IN A {PREFIX}.56\nprobe IN A 192.0.2.20\n*.issuance IN A {PREFIX}.20\n")
    # Static bindings exercise approved failover without depending on parent/NS-address discovery.
    for zone, names in [("multi.test", ["ns.valid.test", "ns.secondary.test"]),
                        ("mixed.test", ["ns.valid.test", "ns.plaintext.test"])]:
        text(zones / ("db." + zone), referrals.header(zone, names[0])
             + f"@ IN NS {names[1]}.\nprobe IN A 192.0.2.20\n")
    config = {"name": PROJECT, "services": {}, "networks": {
        "lab": {"ipam": {"config": [{"subnet": PREFIX + ".0/24"}]}}}}
    for service, (suffix, ns, cert, served) in ENDPOINTS.items():
        served = list(served)
        if service in ["leaf", "provider"]:
            served.append("multi.test")
        if service in ["leaf", "plaintext"]:
            served.append("mixed.test")
        directory = WORK / "dns" / service
        blocks = []
        for zone in served:
            filename = "db.root" if zone == "." else "db." + zone
            blocks.append(f"{zone}:53 {{\n errors\n log\n file /zones/{filename} {zone}\n}}\n")
        text(directory / "Corefile", "".join(blocks))
        volumes = [f"{directory / 'Corefile'}:/etc/coredns/Corefile:ro", f"{zones}:/zones:ro"]
        if cert:
            pki_source = referrals.WORK / "pki" / cert if cert in ["root", "parent", "glueless"] else RUNTIME / "pki" / cert
            pki = WORK / "pki" / service
            pki.mkdir(parents=True, exist_ok=True)
            shutil.copy2(pki_source / "server.crt", pki / "server.pem")
            shutil.copy2(pki_source / "server.key", pki / "server-key.pem")
            (pki / "server-key.pem").chmod(0o600)
            config["services"][service + "-doq"] = {
                "image": image, "pull_policy": "never", "user": "0:0",
                "entrypoint": ["/usr/local/bin/doq-authority"],
                "command": ["/certs/server.pem", "/certs/server-key.pem"],
                "network_mode": "service:" + service, "depends_on": [service],
                "volumes": [f"{pki}:/certs:ro"],
            }
        config["services"][service] = {
            "image": manifest["images"]["coredns"], "pull_policy": "never", "user": "0:0",
            "command": ["-conf", "/etc/coredns/Corefile"], "volumes": volumes,
            "ports": [f"127.0.0.1:{20100+suffix}:53/tcp", f"127.0.0.1:{20100+suffix}:53/udp"],
            "networks": {"lab": {"ipv4_address": f"{PREFIX}.{suffix}"}},
        }
    trusted = (RUNTIME / "pki/ca/trusted-ca.pem").read_text()
    for mode, (suffix, port) in MODES.items():
        directory = WORK / mode
        policy = {"authenticated_referrals": True, "servers": [
            dict(name=ns, address=f"{PREFIX}.{ip}", protocol="doq", trust_anchor=trusted)
            for ip, ns, _, _ in ENDPOINTS.values()]}
        if mode == "plaintext-control":
            policy = {"servers": []}
        elif mode == "bindings":
            policy.pop("authenticated_referrals")
            policy["zones"] = [dict(name=zone, servers=names) for zone, names in [
                ("valid.test", ["ns.valid.test"]), ("multi.test", ["ns.valid.test", "ns.secondary.test"]),
                ("mixed.test", ["ns.valid.test"])]]
        elif mode in ["wrong-root", "wrong-parent"]:
            bad = 40 if mode == "wrong-root" else 41
            for server in policy["servers"]:
                if server["address"] == f"{PREFIX}.{bad}":
                    server["trust_anchor"] = (RUNTIME / "pki/ca/rogue-ca.pem").read_text()
        save(directory / "servers.json", policy)
        text(directory / "root.hints", f". 3600 IN NS ns.root.test.\nns.root.test. 3600 IN A {PREFIX}.40\n")
        toml = resolver_text()
        if mode == "opportunistic":
            toml = toml.replace('opportunistic_encryption = "disabled"',
                'opportunistic_encryption = { enabled = { max_concurrent_probes = 0 } }')
        text(directory / "hickory.toml", toml)
        config["services"][mode] = {
            "image": image, "pull_policy": "never", "user": "0:0",
            "command": ["--config", "/etc/hickory/hickory.toml", "--workers", "2"],
            "environment": {"RUST_LOG": "info,hickory_resolver=debug"},
            "volumes": [f"{directory}:/etc/hickory:ro"],
            "ports": [f"127.0.0.1:{port}:5300/tcp", f"127.0.0.1:{port}:5300/udp"],
            "networks": {"lab": {"ipv4_address": f"{PREFIX}.{suffix}"}},
        }
    config["services"]["client"] = {"image": client_image, "pull_policy": "never",
        "networks": {"lab": {"ipv4_address": PREFIX + ".5"}}}
    # Preserve the proven Pebble TLS configuration and web-root layout, but use
    # distinct ports, addresses and mounts for this new experiment.
    for name in ["web", "pebble"]:
        service = json.loads(json.dumps(source_config["services"][name]).replace(referrals.PREFIX, PREFIX))
        service["volumes"] = []
        service["networks"] = {"lab": {"ipv4_address": PREFIX + (".20" if name == "web" else ".10")}}
        if name == "web":
            shutil.copy2(referrals.WORK / "nginx.conf", WORK / "nginx.conf")
            (WORK / "webroot").mkdir(exist_ok=True)
            text(WORK / "webroot/health.txt", "doq-issuance-ready\n")
            service["volumes"] = [f"{WORK / 'nginx.conf'}:/etc/nginx/conf.d/default.conf:ro",
                                  f"{WORK / 'webroot'}:/usr/share/nginx/html:ro"]
            service["ports"] = [f"127.0.0.1:{WEB_PORT}:80"]
        else:
            shutil.copy2(referrals.WORK / "pebble.json", WORK / "pebble.json")
            service["volumes"] = [f"{WORK / 'pebble.json'}:/lab/pebble.json:ro",
                                  f"{BASE.parent / 'pebble/test/certs'}:/test/certs:ro"]
            service["ports"] = [f"127.0.0.1:{CA_PORT}:14000", f"127.0.0.1:{MANAGEMENT_PORT}:15000"]
            service["command"][-1] = PREFIX + ".30:5300"
        config["services"][name] = service
    save(WORK / "compose.json", config)
    state = dict(source_commit=command(["git", "-C", REPO, "rev-parse", "HEAD"], check=True)["stdout"].strip(),
                 binary_sha256=binary_sha, image_id=image, client_image=client_image,
                 authority_binary_sha256=common.sha(authority_binary),
                 authority_lock_sha256=common.sha(authority_source / "Cargo.lock"),
                 build_features=["recursor", "dnssec-ring", "quic-ring"],
                 trusted_ca_sha256=common.sha(RUNTIME / "pki/ca/trusted-ca.pem"),
                 harness_sha256=common.sha(Path(__file__)), project=PROJECT)
    save(WORK / "state.json", state)
    if not no_start:
        command(compose() + ["up", "-d"], timeout=120, check=True)
    print("DoQ lab prepared. Strict 20040; plaintext control 20044; bindings 20045.", flush=True)


def packets(directory, expression):
    return len(command(["tcpdump", "-nn", "-r", directory / "resolver.pcap", expression], check=True)["stdout"].splitlines())


def restart_authority(service):
    """Rejoin the backend's current network namespace after restarting CoreDNS.

    Docker can replace a restarted backend's network namespace. A running DoQ
    sidecar must be restarted too, even though it still appears 'Up'.
    """
    command(compose() + ["restart", service], check=True)
    common.wait_listener(20100 + ENDPOINTS[service][0])
    if ENDPOINTS[service][2]:
        command(compose() + ["restart", service + "-doq"], check=True)


def transport_checks(directory, mode, required, forbidden=()):
    """QUIC must use UDP 853; plaintext and DoT are independently excluded."""
    ip = f"{PREFIX}.{MODES[mode][0]}"
    plain = packets(directory, f"src host {ip} and dst port 53")
    dot = packets(directory, f"src host {ip} and tcp and dst port 853")
    quic = {hop: packets(directory, f"src host {ip} and dst host {PREFIX}.{hop} and udp and dst port 853") for hop in required}
    blocked = {hop: packets(directory, f"src host {ip} and dst host {PREFIX}.{hop}") for hop in forbidden}
    checks = {"no_dot_fallback": dot == 0, "forbidden_not_contacted": not any(blocked.values())}
    if mode == "plaintext-control":
        checks.update(expected_plaintext=plain > 0, no_quic=not any(quic.values()))
    else:
        checks.update(no_plaintext=plain == 0, required_quic_hops=all(quic.values()))
    return checks, dict(plaintext_packets=plain, dot_packets=dot, quic_packets=quic, forbidden_packets=blocked)


def result_directory(prefix):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    out = BASE / "results" / (prefix + "-" + run_id)
    out.mkdir(parents=True)
    return out, run_id


def evidence(out, rows):
    """Keep public evidence and source identities; never export operational private keys."""
    save(out / "summary.json", dict(passed=sum(r["passed"] for r in rows), total=len(rows), checks=rows))
    for name in ["compose.json", "state.json", "build.json", "authority-build.json"]:
        shutil.copy2(WORK / name, out / name)
    for mode in MODES:
        shutil.copytree(WORK / mode, out / "configuration" / mode)
    shutil.copytree(WORK / "zones", out / "configuration/zones")
    for source in (WORK / "pki").glob("*/server.pem"):
        target = out / "public-certificates" / (source.parent.name + ".pem")
        target.parent.mkdir(exist_ok=True)
        shutil.copy2(source, target)
    shutil.copy2(RUNTIME / "pki/ca/trusted-ca.pem", out / "public-certificates/trusted-ca.pem")
    shutil.copy2(Path(__file__), out / "doq.py")
    shutil.copytree(WORK / "authority-source", out / "authority-source")
    lines = ["# Docker authenticated DoQ results", "",
             f'{sum(r["passed"] for r in rows)}/{len(rows)} cases passed.', "",
             "| Case | Passed |", "|---|---|"]
    lines += [f'| {r["case"]} | {r["passed"]} |' for r in rows]
    lines += ["", "Transport evidence distinguishes UDP 853 (DoQ), TCP 853 (DoT) and port 53.",
              "Curated authenticated channels do not sign DNS records or implement full Crypto-DV."]
    text(out / "RESULTS.md", "\n".join(lines) + "\n")
    print("Evidence: " + str(out), flush=True)


def require_prepared():
    """Existing containers use the snapshotted image, even if another build changes target/."""
    state = json.loads((WORK / "state.json").read_text())
    if state["harness_sha256"] != common.sha(Path(__file__)):
        raise RuntimeError("Harness changed since preparation; use a fresh experiment")
    command(["docker", "image", "inspect", state["image_id"]], check=True)
    command(compose() + ["up", "-d"], timeout=120, check=True)
    # Also repairs the namespace relationship after an interrupted prior run.
    listeners = [name + "-doq" for name, endpoint in ENDPOINTS.items() if endpoint[2]]
    command(compose() + ["restart", *listeners], timeout=90, check=True)
    return json.loads((RUNTIME / "manifest.json").read_text())


def run_dns(selected):
    manifest = require_prepared()
    out, run_id = result_directory("doq-dns")
    cases = list(referrals.CASES) + [
        ("expired", "strict", "probe.expired.test", "SERVFAIL", [40, 41, 56], [], []),
        ("plaintext-valid", "plaintext-control", "probe.valid.test", "NOERROR", [40, 41, 53], [], []),
        ("plaintext-wrong-name", "plaintext-control", "probe.badname.test", "NOERROR", [40, 41, 54], [], []),
        ("plaintext-only-control", "plaintext-control", "probe.plain.test", "NOERROR", [40, 41, 58], [], []),
        ("binding-valid", "bindings", "probe.valid.test", "NOERROR", [53], [40, 41], []),
        ("binding-backup", "bindings", "probe.multi.test", "NOERROR", [57], [40, 41], ["leaf"]),
        ("binding-insecure-sibling", "bindings", "probe.mixed.test", "SERVFAIL", [53], [40, 41, 58], ["leaf"]),
    ]
    if selected:
        if set(selected) - {c[0] for c in cases}:
            raise RuntimeError("Unknown DNS case")
        cases = [c for c in cases if c[0] in selected]
    rows, controls = [], []
    try:
        # Prove that each authoritative server answers independently over UDP/TCP.
        for service, (suffix, _, _, served) in ENDPOINTS.items():
            common.wait_listener(20100 + suffix)
            qname = "test." if service == "root" else "valid.test." if service == "parent" else "probe." + served[0]
            kind = "NS" if service in ["root", "parent"] else "A"
            for flag in ["+tcp", "+notcp"]:
                result = command(["dig", "-r", "@127.0.0.1", "-p", 20100 + suffix, qname, kind,
                                  flag, "+norecurse", "+time=2", "+tries=1", "+noall", "+answer", "+authority", "+comments"])
                passed = result["returncode"] == 0 and "status: NOERROR" in result["stdout"] and (
                    bool(re.search(r"\bIN\s+NS\s+", result["stdout"])) if kind == "NS" else common.answer_received(result))
                controls.append(dict(service=service, transport=flag, passed=passed, result=result))
                save(out / "controls.json", controls)
                if not passed:
                    raise RuntimeError("Independent authority control failed: " + service)
        for label, mode, qname, expected, hops, forbidden, paused in cases:
            directory = out / label
            directory.mkdir()
            parent = WORK / "zones/db.test"
            original = parent.read_text()
            capture = None
            try:
                if label == "wrong-referral-address":
                    text(parent, original.replace(f"ns.valid.test. IN A {PREFIX}.53", f"ns.valid.test. IN A {PREFIX}.58"))
                    restart_authority("parent")
                if paused:
                    command(compose() + ["pause", *paused], check=True)
                command(compose() + ["restart", mode], check=True)
                common.wait_listener(MODES[mode][1])
                cid = command(compose() + ["ps", "-q", mode], check=True)["stdout"].strip()
                started = command(["docker", "inspect", cid, "--format", "{{.State.StartedAt}}"], check=True)["stdout"].strip()
                capture = acme.start_capture(directory, cid, manifest["images"]["capture"])
                # Every case restarts the resolver. Use the exact fixture record
                # so CNAME and negative cases exercise their intended DNS paths.
                name = qname
                result = command(["dig", "-r", "@127.0.0.1", "-p", MODES[mode][1], name, "A",
                                  "+tcp", "+time=8", "+tries=1", "+noall", "+answer", "+comments"], timeout=12)
                acme.stop_capture(capture, directory)
                capture = None
                logs = command(["docker", "logs", "--since", started, cid], check=True)
                log = logs["stdout"] + logs["stderr"]
                text(directory / "resolver.log", log)
                status = re.search(r"status: ([A-Z]+)", result["stdout"])
                status = status[1] if status else "NO_RESPONSE"
                checks, traffic = transport_checks(directory, mode, hops, forbidden)
                checks["dns_outcome"] = (result["returncode"] == 0 and status == expected
                    and common.answer_received(result) == (expected == "NOERROR"))
                patterns = {"wrong-leaf-name": "NotValidForName|not valid for name|not valid for",
                            "bad-address-dependency": "NotValidForName|not valid for name|not valid for",
                            "untrusted-leaf": "UnknownIssuer|unknown issuer", "expired": "expired",
                            "wrong-root-ca": "UnknownIssuer|unknown issuer", "wrong-parent-ca": "UnknownIssuer|unknown issuer"}
                if label in patterns:
                    checks["specific_certificate_error"] = bool(re.search(patterns[label], log, re.I))
                row = dict(case=label, passed=all(checks.values()), checks=checks, status=status,
                           query=result, traffic=traffic)
                rows.append(row)
                save(directory / "summary.json", row)
                print(("PASS " if row["passed"] else "FAIL ") + label + ": " + status, flush=True)
            finally:
                if capture:
                    command(["docker", "rm", "-f", capture])
                if paused:
                    command(compose() + ["unpause", *paused], check=True)
                if parent.read_text() != original:
                    text(parent, original)
                    restart_authority("parent")
    finally:
        evidence(out, rows)
    if len(rows) != len(cases) or not all(r["passed"] for r in rows):
        raise RuntimeError("DoQ DNS tests failed; inspect retained evidence")


def run_issuance(selected):
    """Fresh accounts, CA processes and certificates; do not count timeouts as rejections."""
    manifest = require_prepared()
    cases = [
        ("valid", "strict", "valid.test", True, [40, 41, 53], None),
        ("glueless", "strict", "glueless.test", True, [40, 41, 57, 60], None),
        ("wrong-parent", "wrong-parent", "valid.test", False, [40, 41], "UnknownIssuer|unknown issuer"),
        ("wrong-leaf", "strict", "badname.test", False, [40, 41, 54], "NotValidForName|not valid for"),
        ("plaintext", "strict", "plain.test", False, [40, 41, 58], "refused|reset|unreachable|timed out|timeout"),
        ("bad-dependency", "strict", "badglue.test", False, [40, 41, 61], "NotValidForName|not valid for"),
        ("expired", "strict", "expired.test", False, [40, 41, 56], "expired"),
    ]
    if selected:
        if set(selected) - {c[0] for c in cases}:
            raise RuntimeError("Unknown issuance case")
        cases = [c for c in cases if c[0] in selected]
    out, run_id = result_directory("doq-issuance")
    rows = []
    try:
        for label, mode, zone, issue, hops, pattern in cases:
            directory = out / label
            directory.mkdir()
            domain = f"{label}-{run_id.lower()}.issuance.{zone}"
            resolver_ip = f"{PREFIX}.{MODES[mode][0]}"
            config = json.loads((WORK / "compose.json").read_text())
            config["services"]["pebble"]["command"][-1] = resolver_ip + ":5300"
            save(directory / "compose.json", config)
            command(compose() + ["restart", mode], check=True)
            common.wait_listener(MODES[mode][1])
            command(compose(directory / "compose.json") + ["up", "-d", "--force-recreate", "pebble"], timeout=60, check=True)
            common.wait_listener(CA_PORT)
            deadline = time.monotonic() + 15
            while True:
                try:
                    root = acme.get_https(f"https://localhost:{MANAGEMENT_PORT}/roots/0")
                    acme.get_https(f"https://localhost:{CA_PORT}/dir")
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(.2)
            (directory / "issuing-root.pem").write_bytes(root)
            inspected = json.loads(command(["docker", "inspect", command(compose() + ["ps", "-q", "pebble"], check=True)["stdout"].strip()], check=True)["stdout"])[0]
            env = dict(item.split("=", 1) for item in inspected["Config"]["Env"] if "=" in item)
            if (env.get("PEBBLE_AUTHZREUSE") != "0"
                or env.get("PEBBLE_VA_ALWAYS_VALID", "0").lower() not in ["0", "false"]
                or inspected["Config"]["Cmd"][-1] != resolver_ip + ":5300"):
                raise RuntimeError("Unexpected Pebble validation or DNS settings")
            save(directory / "pebble-settings.json", dict(command=inspected["Config"]["Cmd"],
                 environment={k:v for k,v in env.items() if k.startswith("PEBBLE_")}))
            cid = command(compose() + ["ps", "-q", mode], check=True)["stdout"].strip()
            started = command(["docker", "inspect", cid, "--format", "{{.State.StartedAt}}"], check=True)["stdout"].strip()
            capture = acme.start_capture(directory, cid, manifest["images"]["capture"])
            client = WORK / "clients" / run_id / label
            client.mkdir(parents=True, mode=0o700)
            try:
                result = command(["env", "TZ=UTC", "REQUESTS_CA_BUNDLE=" + str(acme.PEBBLE_CA),
                    "certbot", "certonly", "--non-interactive", "--agree-tos", "--register-unsafely-without-email",
                    "--server", f"https://localhost:{CA_PORT}/dir", "--preferred-challenges", "http",
                    "--webroot", "-w", WORK / "webroot", "--config-dir", client / "config",
                    "--work-dir", client / "work", "--logs-dir", client / "logs", "--cert-name", domain, "-d", domain], timeout=90)
                save(directory / "certbot.json", result)
            finally:
                acme.stop_capture(capture, directory)
            logs = {}
            for name, service in [("hickory", mode), ("pebble", "pebble"), ("nginx", "web")]:
                service_id = command(compose() + ["ps", "-q", service], check=True)["stdout"].strip()
                data = command(["docker", "logs", "--since", started, service_id], check=True)
                save(directory / (name + ".json"), data)
                logs[name] = data["stdout"] + data["stderr"]
            debug = (client / "logs/letsencrypt.log").read_text()
            text(directory / "acme-debug.log", debug)
            statuses = acme.status_objects(debug)
            save(directory / "acme-statuses.json", statuses)
            leaf = client / "config/live" / domain / "cert.pem"
            chain = leaf.with_name("chain.pem")
            verified = False
            if leaf.exists():
                verify = command(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
                    "-CAfile", directory / "issuing-root.pem", "-untrusted", chain, leaf])
                save(directory / "chain-verification.json", verify)
                verified = verify["returncode"] == 0
                shutil.copy2(leaf, directory / "issued-cert.pem")
                shutil.copy2(chain, directory / "issued-chain.pem")
            messages = acme.read_dns_tcp(directory / "resolver.pcap")
            save(directory / "ca-dns-messages.json", messages)
            forbidden = [53] if label == "wrong-parent" else [60] if label == "bad-dependency" else []
            checks, traffic = transport_checks(directory, mode, hops, forbidden)
            hits = [line for line in logs["nginx"].splitlines() if f"host={domain} " in line and "/.well-known/acme-challenge/" in line]
            checks.update(
                fresh_account="Account registered." in result["stdout"] + result["stderr"],
                ca_used_hickory=any(not m["response"] and m["source"] == PREFIX + ".10" and m["destination"] == resolver_ip
                                   and m["name"] == domain + "." for m in messages),
                certificate_outcome=(result["returncode"] == 0 and verified and any(v.get("status") == "valid" and "certificate" in v for v in statuses))
                    if issue else (result["returncode"] != 0 and not leaf.exists() and any(v.get("status") == "invalid" and "challenges" in v for v in statuses)),
                http_proof=any("status=200 " in line for line in hits) if issue else not hits,
            )
            if not issue:
                checks["dns_servfail"] = any(m["response"] and m["source"] == resolver_ip and m["destination"] == PREFIX + ".10"
                    and m["name"] == domain + "." and m["rcode"] == 2 for m in messages)
                checks["specific_security_failure"] = bool(re.search(pattern, logs["hickory"], re.I))
            row = dict(case=label, domain=domain, passed=all(checks.values()), checks=checks, traffic=traffic,
                       certificate_saved=leaf.exists(), chain_verified=verified)
            save(directory / "summary.json", row)
            rows.append(row)
            print(("PASS " if row["passed"] else "FAIL ") + label + f": certificate={leaf.exists()}", flush=True)
    finally:
        command(compose() + ["up", "-d", "pebble"], timeout=60, check=True)
        evidence(out, rows)
    if len(rows) != len(cases) or not all(r["passed"] for r in rows):
        raise RuntimeError("DoQ issuance tests failed; inspect retained evidence")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "dns", "issuance", "stop"])
    parser.add_argument("--case", action="append", help="Select a case; repeat for several")
    parser.add_argument("--no-start", action="store_true", help="Prepare images/configuration without starting services")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare(args.no_start)
    elif args.action == "dns":
        run_dns(args.case)
    elif args.action == "issuance":
        run_issuance(args.case)
    else:
        command(compose() + ["down"], timeout=120, check=True)
