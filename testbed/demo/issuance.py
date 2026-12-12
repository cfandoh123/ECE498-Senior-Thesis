#!/usr/bin/env python3
"""Fresh HTTP-01 certificate orders through baseline and authenticated Hickory."""
import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import sys
import time
import urllib.request
import uuid

import demo as common
from pcap_dns import read_dns_tcp

sys.path.insert(0, str(common.BASE))
import dns_config

BASE, RUNTIME = common.BASE, common.RUNTIME
LAB = BASE.parent
WORK = RUNTIME / "authenticated-issuance"
PREFIX = "172.31.99"
WEB_IP = PREFIX + ".20"
PROJECT = "ece498-auth-issuance"
PEBBLE_CA = LAB / "pebble/test/certs/pebble.minica.pem"
TLS_CASES = [
    ("valid", 53, 19631, 18631, "accept"),
    ("wrong-name", 54, 19632, 18632, "hostname"),
    ("untrusted", 55, 19633, 18633, "issuer"),
    ("expired", 56, 19634, 18634, "expired"),
    ("secondary", 57, 19635, 18635, "accept"),
    ("plaintext", 58, 19636, 18636, "no_tls"),
]
MODES = {
    "baseline": (PREFIX + ".30", 19630),
    "strict": (PREFIX + ".31", 19640),
    "opportunistic": (PREFIX + ".32", 19641),
    "wrong-anchor": (PREFIX + ".33", 19642),
}
# label, resolver mode, zone, expected outcome, failure reason, paused services
CASES = [
    ("baseline-valid", "baseline", "valid.test", True, "accept", []),
    ("baseline-wrong-name", "baseline", "wrong-name.test", True, "accept", []),
    ("baseline-plaintext", "baseline", "plaintext.test", True, "accept", []),
    ("strict-valid", "strict", "valid.test", True, "accept", []),
    ("strict-wrong-name", "strict", "wrong-name.test", False, "hostname", []),
    ("strict-untrusted", "strict", "untrusted.test", False, "issuer", []),
    ("strict-expired", "strict", "expired.test", False, "expired", []),
    ("strict-wrong-anchor", "wrong-anchor", "valid.test", False, "issuer", []),
    ("strict-plaintext", "strict", "plaintext.test", False, "no_tls", []),
    ("strict-backup", "strict", "multi.test", True, "accept", ["auth-valid"]),
    ("strict-all-down", "strict", "multi.test", False, "unavailable", ["auth-valid", "auth-secondary"]),
    ("strict-insecure-sibling", "strict", "mixed.test", False, "unavailable", ["auth-valid"]),
    ("strict-missing-proof", "strict", "valid.test", False, "http404", []),
    ("strict-web-down", "strict", "valid.test", False, "httpdown", ["web"]),
    ("strict-missing-domain", "strict", "valid.test", False, "nxdomain", []),
    ("strict-protected-cname", "strict", "valid.test", True, "accept", []),
    ("strict-cname-escape", "strict", "valid.test", False, "policy", []),
    ("strict-recovered", "strict", "valid.test", True, "accept", []),
    ("opportunistic-valid", "opportunistic", "valid.test", True, "accept", []),
    ("opportunistic-wrong-name", "opportunistic", "wrong-name.test", False, "hostname", []),
    ("opportunistic-plaintext", "opportunistic", "plaintext.test", False, "no_tls", []),
]
command, save = common.command, common.save


def compose(file=None):
    """Address the isolated issuance project, optionally using a per-case Pebble DNS
    selection.
    """
    return ["docker", "compose", "-f", file or WORK / "compose.json"]


def digest(data):
    """Hash public evidence bytes such as a peer certificate or source patch."""
    return hashlib.sha256(data).hexdigest()


def get_https(url):
    """Read a Pebble endpoint with its existing test CA; HTTPS verification remains
    enabled.
    """
    context = ssl.create_default_context(cafile=str(PEBBLE_CA))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                        urllib.request.HTTPSHandler(context=context))
    with opener.open(url, timeout=5) as response:
        return response.read()


def check_network():
    """Reject subnet overlap with another project before starting the issuance lab."""
    intended = ipaddress.ip_network(PREFIX + ".0/24")
    network_ids = command(["docker", "network", "ls", "-q"], check=True)["stdout"].split()
    for network_id in network_ids:
        network = json.loads(command(["docker", "network", "inspect", network_id], check=True)["stdout"])[0]
        for conf in network.get("IPAM", {}).get("Config", []) or []:
            if conf.get("Subnet") and intended.overlaps(ipaddress.ip_network(conf["Subnet"])):
                if network["Name"] != PROJECT + "_lab":
                    raise RuntimeError("Refusing overlapping Docker network: " + network["Name"])


def prepare():
    """Prepare pinned-image DNS, Nginx, Pebble and resolver services for fresh HTTP-01
    orders.
    """
    if not common.STATE.exists():
        raise RuntimeError("First run python3 demo/demo.py prepare")
    state = json.loads(common.STATE.read_text())
    patch = command(["git", "-C", common.REPO, "diff", "--binary"], check=True)["stdout"]
    if digest(patch.encode()) != state["source_patch_sha256"]:
        raise RuntimeError("Hickory source changed; run python3 demo/demo.py prepare first")
    if common.sha(common.REPO / "target/debug/hickory-dns") != state["binary_sha256"]:
        raise RuntimeError("Hickory binary changed; run python3 demo/demo.py prepare first")
    check_network()
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    images = {**manifest["images"], "modified": state["image_id"]}
    for name in ["nginx", "pebble"]:
        tag = "nginx:stable-alpine" if name == "nginx" else "ghcr.io/letsencrypt/pebble:latest"
        images[name] = command(["docker", "image", "inspect", tag, "--format", "{{.Id}}"], check=True)["stdout"].strip()
    for image in images.values():
        command(["docker", "image", "inspect", image], check=True)
    WORK.mkdir(parents=True, exist_ok=True)
    zones = WORK / "zones"
    zones.mkdir(exist_ok=True)
    services = {}
    def dns_service(name, octet, served, cert=None, port=None):
        directory = WORK / "dns" / name
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "Corefile").write_text("".join(
            dns_config.block(zone) + (dns_config.block(zone, tls=True) if cert else "") for zone in served))
        services[name] = {
            "image": images["coredns"], "pull_policy": "never", "user": "0:0",
            "command": ["-conf", "/etc/coredns/Corefile"],
            "volumes": [f"{directory / 'Corefile'}:/etc/coredns/Corefile:ro", f"{zones}:/zones:ro"]
                       + ([f"{RUNTIME / 'pki' / cert}:/certs:ro"] if cert else []),
            "ports": ([f"127.0.0.1:{port}:53/udp", f"127.0.0.1:{port}:53/tcp"]
                      + ([f"127.0.0.1:{port - 1000}:853/tcp"] if cert else [])) if port else [],
            "networks": {"lab": {"ipv4_address": f"{PREFIX}.{octet}"}},
        }
    bindings = {name + ".test": [("ns." + name + ".test", f"{PREFIX}.{octet}")]
                for name, octet, *_ in TLS_CASES}
    bindings["multi.test"] = [("ns.valid.test", PREFIX + ".53"), ("ns.secondary.test", PREFIX + ".57")]
    bindings["mixed.test"] = [("ns.valid.test", PREFIX + ".53"), ("ns.insecure.test", PREFIX + ".59")]
    for zone, servers in bindings.items():
        text = dns_config.zone_text(zone, servers).replace("192.0.2.20", WEB_IP)
        if zone == "valid.test":
            text += "*.alias IN CNAME probe.secondary.test.\n*.escape IN CNAME probe.unlisted.test.\n"
        (zones / ("db." + zone)).write_text(text)
    for name, octet, port, _, _ in TLS_CASES:
        served = [name + ".test"]
        if name in ("valid", "secondary"):
            served.append("multi.test")
        if name == "valid":
            served.append("mixed.test")
        dns_service("auth-" + name, octet, served, name if name != "plaintext" else None, port)
    dns_service("auth-insecure", 59, ["mixed.test"], port=19637)
    (zones / "db.test").write_text(
        "$ORIGIN test.\n$TTL 30\n@ IN SOA ns.test. hostmaster.test. (1 60 30 3600 30)\n"
        f"@ IN NS ns.test.\nns IN A {PREFIX}.41\n" + "".join(
            f"{zone}. IN NS {name}.\n{name}. IN A {ip}\n"
            for zone, servers in bindings.items() for name, ip in servers))
    (zones / "db.root").write_text(
        "$ORIGIN .\n$TTL 30\n@ IN SOA a.root.test. hostmaster.root.test. (1 60 30 3600 30)\n"
        f"@ IN NS a.root.test.\na.root.test. IN A {PREFIX}.40\ntest. IN NS ns.test.\nns.test. IN A {PREFIX}.41\n")
    # Root zone '.' needs filename 'db..' to match dns_config.block().
    shutil.copy2(zones / "db.root", zones / "db..")
    dns_service("root", 40, ["."])
    dns_service("tld", 41, ["test"])
    trusted = (RUNTIME / "pki/ca/trusted-ca.pem").read_text()
    policy = {"servers": [dict(name="ns." + name + ".test", address=f"{PREFIX}.{octet}",
                               protocol="dot", trust_anchor=trusted) for name, octet, *_ in TLS_CASES],
              "zones": [dict(name=zone, servers=[name for name, _ in servers if name != "ns.insecure.test"])
                        for zone, servers in bindings.items()]}
    for mode, (ip, port) in MODES.items():
        directory = WORK / "hickory" / mode
        directory.mkdir(parents=True, exist_ok=True)
        local_policy = json.loads(json.dumps(policy))
        if mode == "baseline":
            del local_policy["zones"]
        if mode == "wrong-anchor":
            for server in local_policy["servers"]:
                server["trust_anchor"] = (RUNTIME / "pki/ca/rogue-ca.pem").read_text()
        save(directory / "servers.json", local_policy)
        (directory / "root.hints").write_text(f". 3600 IN NS a.root.test.\na.root.test. 3600 IN A {PREFIX}.40\n")
        toml = (RUNTIME / "hickory/hickory.toml").read_text().replace("172.31.98.", PREFIX + ".")
        toml = toml.replace('allow_server = [', f'allow_server = ["{PREFIX}.59/32", ')
        if mode == "opportunistic":
            toml = toml.replace('opportunistic_encryption = "disabled"',
                                'opportunistic_encryption = { enabled = { max_concurrent_probes = 0 } }')
        if mode != "baseline":
            # Pebble's DNS client allows two seconds. A stalled primary must
            # leave time for the approved backup to complete within that limit.
            toml += "\nconnect_timeout_ms = 500\n"
        (directory / "hickory.toml").write_text(toml)
        services["hickory-" + mode] = {
            "image": images["hickory"] if mode == "baseline" else images["modified"], "pull_policy": "never",
            "command": ["--config", "/etc/hickory/hickory.toml", "--workers", "2"],
            "environment": {"RUST_LOG": "info,hickory_resolver=debug"},
            "volumes": [f"{directory}:/etc/hickory:ro"],
            "ports": [f"127.0.0.1:{port}:5300/udp", f"127.0.0.1:{port}:5300/tcp"],
            "networks": {"lab": {"ipv4_address": ip}},
        }
    for name in ["webroot", "wrong-webroot"]:
        (WORK / name).mkdir(exist_ok=True)
    (WORK / "webroot/health.txt").write_text("issuance-web-ready\n")
    (WORK / "nginx.conf").write_text(
        "log_format issuance '$time_iso8601 host=$host status=$status \"$request\"';\n"
        "server {\n listen 80;\n server_name _;\n root /usr/share/nginx/html;\n"
        " access_log /dev/stdout issuance;\n error_log /dev/stderr info;\n"
        " location / { try_files $uri =404; }\n}\n")
    services["web"] = {
        "image": images["nginx"], "pull_policy": "never",
        "volumes": [f"{WORK / 'nginx.conf'}:/etc/nginx/conf.d/default.conf:ro",
                    f"{WORK / 'webroot'}:/usr/share/nginx/html:ro"],
        "ports": ["127.0.0.1:19680:80"], "networks": {"lab": {"ipv4_address": WEB_IP}},
    }
    pebble_config = json.loads((LAB / "config/pebble.json").read_text())
    save(WORK / "pebble.json", pebble_config)
    services["pebble"] = {
        "image": images["pebble"], "pull_policy": "never",
        "command": ["-config", "/lab/pebble.json", "-strict=false", "-dnsserver", MODES["strict"][0] + ":5300"],
        "environment": {"PEBBLE_VA_NOSLEEP": "1", "PEBBLE_AUTHZREUSE": "0", "PEBBLE_WFE_NONCEREJECT": "0"},
        "volumes": [f"{WORK / 'pebble.json'}:/lab/pebble.json:ro", f"{LAB / 'pebble/test/certs'}:/test/certs:ro"],
        "ports": ["127.0.0.1:19600:14000", "127.0.0.1:19650:15000"],
        "networks": {"lab": {"ipv4_address": PREFIX + ".10"}},
    }
    config = {"name": PROJECT, "services": services,
              "networks": {"lab": {"driver": "bridge", "ipam": {"config": [{"subnet": PREFIX + ".0/24"}]}}}}
    save(WORK / "compose.json", config)
    save(WORK / "state.json", dict(build=state, images=images, prepared_utc=datetime.now(timezone.utc).isoformat()))
    command(compose() + ["up", "-d"], timeout=90, check=True)
    print("Issuance lab ready: Pebble 19600; strict Hickory 19640; Nginx 19680.", flush=True)


def dns_query(port, name, tcp=True):
    """Issue a bounded plaintext client-to-resolver DNS query for an independent control.
    """
    return command(["dig", "-r", "@127.0.0.1", "-p", port, name, "A", "+tcp" if tcp else "+notcp",
                    "+time=3", "+tries=1", "+noall", "+answer", "+comments"])


def has_web_answer(result):
    """Require the Nginx address, rather than accepting an arbitrary successful DNS answer.
    """
    return result["returncode"] == 0 and bool(re.search(r"\bIN\s+A\s+" + re.escape(WEB_IP) + r"\b", result["stdout"]))


def preflight(out):
    """Verify reachable DNS/HTTP alternatives and independently classify each TLS endpoint.
    """
    controls = []
    for name, octet, port, tls_port, expected in TLS_CASES:
        for tcp in [False, True]:
            result = dns_query(port, "probe." + name + ".test", tcp)
            controls.append(dict(case=name, kind="plaintext-tcp" if tcp else "plaintext-udp",
                                 passed=has_web_answer(result), result=result))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_verify_locations(cafile=str(RUNTIME / "pki/ca/trusted-ca.pem"))
        try:
            with socket.create_connection(("127.0.0.1", tls_port), timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname="ns." + name + ".test") as tls:
                    observed = "accept"
                    detail = dict(version=tls.version(), certificate_sha256=digest(tls.getpeercert(binary_form=True)))
        except ssl.SSLCertVerificationError as error:
            observed = {62: "hostname", 20: "issuer", 21: "issuer", 18: "issuer", 19: "issuer", 10: "expired"}.get(error.verify_code, "other")
            detail = str(error)
        except OSError as error:
            observed, detail = "no_tls", str(error)
        controls.append(dict(case=name, kind="independent-tls", expected=expected, observed=observed,
                             passed=observed == expected, details=detail))
    for tcp in [False, True]:
        result = dns_query(19637, "probe.mixed.test", tcp)
        controls.append(dict(case="unlisted-sibling", kind="plaintext", passed=has_web_answer(result), result=result))
    result = command(["curl", "--noproxy", "*", "--fail", "--silent", "http://127.0.0.1:19680/health.txt"])
    controls.append(dict(case="web", kind="http", passed=result["stdout"] == "issuance-web-ready\n", result=result))
    save(out / "independent-controls.json", controls)
    if not all(row["passed"] for row in controls):
        raise RuntimeError("Independent issuance fixture controls failed; inspect independent-controls.json")
    print(f"Independent issuance controls: {len(controls)}/{len(controls)} passed.", flush=True)
    return len(controls)


def start_capture(directory, resolver_cid, capture_image):
    """Start a capture in the resolver network namespace and wait for readiness.

    Include CA traffic on port 5300 as well as authoritative ports 53/853; use a large
    buffer to reduce capture loss.
    """
    name = "ece498-issuance-capture-" + uuid.uuid4().hex[:10]
    command(["docker", "run", "-d", "--name", name, "--network", f"container:{resolver_cid}",
             "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--user", "0:0", "-v", f"{directory}:/capture",
             capture_image, "-B", "16384", "-i", "any", "--immediate-mode", "-U", "-s", "0", "-Z", "root", "-w",
             "/capture/resolver.pcap", "port 53 or port 853 or port 5300"], check=True)
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        logs = command(["docker", "logs", name])
        if "listening on" in logs["stdout"] + logs["stderr"]:
            return name
        time.sleep(0.2)
    command(["docker", "rm", "-f", name])
    raise RuntimeError("Packet capture did not become ready")


def stop_capture(name, directory):
    """Stop and retain a capture, rejecting evidence that reports any kernel packet drops.
    """
    time.sleep(1.2)
    command(["docker", "kill", "--signal=SIGINT", name])
    command(["docker", "wait", name], timeout=10)
    logs = command(["docker", "logs", name])
    save(directory / "capture.json", logs)
    command(["docker", "rm", name])
    drops = re.search(r"(\d+) packets dropped by kernel", logs["stdout"] + logs["stderr"])
    if not drops or int(drops[1]):
        raise RuntimeError("Capture integrity failed: require zero kernel drops")


def status_objects(text):
    """Extract ACME JSON objects from Certbot logs without treating other log text as
    instructions.
    """
    decoder = json.JSONDecoder()
    results = []
    for match in re.finditer(r"(?m)^\s*\{", text):
        try:
            value, _ = decoder.raw_decode(text[match.start():].lstrip())
        except ValueError:
            continue
        if isinstance(value, dict) and "status" in value:
            results.append(value)
    return results


def run_case(out, run_id, case, state):
    """Create a fresh account, domain and CA process, then require matching ACME, HTTP and
    DNS evidence.

    A rejection requires an invalid authorization and no certificate; a generic client
    timeout alone is insufficient.
    """
    label, mode, zone, issue, reason, paused = case
    directory = out / label
    directory.mkdir()
    domain = f"{label}-{run_id.lower()}.probes.{zone}"
    if label == "strict-missing-domain":
        domain = f"missing-{run_id.lower()}.{zone}"
    elif "cname" in label:
        domain = f"c-{run_id.lower()}." + ("escape" if reason == "policy" else "alias") + ".valid.test"
    resolver_ip, resolver_port = MODES[mode]
    resolver_service = "hickory-" + mode
    config = json.loads((WORK / "compose.json").read_text())
    config["services"]["pebble"]["command"][-1] = resolver_ip + ":5300"
    save(directory / "compose.json", config)
    # New CA process, account, order and hostname, plus empty resolver caches.
    command(compose() + ["restart", resolver_service], check=True)
    common.wait_listener(resolver_port)
    command(compose(directory / "compose.json") + ["up", "-d", "--force-recreate", "pebble"], timeout=45, check=True)
    common.wait_listener(19600)
    deadline = time.monotonic() + 15
    while True:
        try:
            directory_data = get_https("https://localhost:19600/dir")
            root = get_https("https://localhost:19650/roots/0")
            break
        except (OSError, urllib.error.URLError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.2)
    (directory / "acme-directory.json").write_bytes(directory_data)
    (directory / "issuing-root.pem").write_bytes(root)
    pebble_id = command(compose() + ["ps", "-q", "pebble"], check=True)["stdout"].strip()
    inspected = json.loads(command(["docker", "inspect", pebble_id], check=True)["stdout"])[0]
    env = dict(item.split("=", 1) for item in inspected["Config"]["Env"] if "=" in item)
    if env.get("PEBBLE_AUTHZREUSE") != "0":
        raise RuntimeError("Authorization reuse must be disabled")
    if env.get("PEBBLE_VA_ALWAYS_VALID", "0") in ("1", "true", "True", "TRUE"):
        raise RuntimeError("Pebble must actually validate challenges")
    if inspected["Config"]["Cmd"][-1] != resolver_ip + ":5300":
        raise RuntimeError("Pebble is not using the selected Hickory resolver")
    save(directory / "pebble-settings.json", dict(command=inspected["Config"]["Cmd"],
                                                environment={key: value for key, value in env.items() if key.startswith("PEBBLE_")}))
    resolver_id = command(compose() + ["ps", "-q", resolver_service], check=True)["stdout"].strip()
    started = command(["docker", "inspect", resolver_id, "--format", "{{.State.StartedAt}}"], check=True)["stdout"].strip()
    web_id = command(compose() + ["ps", "-q", "web"], check=True)["stdout"].strip()
    capture = None
    try:
        if paused:
            command(compose() + ["stop" if reason == "httpdown" else "pause", *paused], check=True)
        if label == "strict-insecure-sibling":
            result = dns_query(19637, domain)
            save(directory / "reachable-plaintext-sibling.json", result)
            if not has_web_answer(result):
                raise RuntimeError("Plaintext sibling must remain reachable")
        if reason in ("hostname", "issuer", "expired", "no_tls"):
            port = next(entry[2] for entry in TLS_CASES if zone == entry[0] + ".test")
            control = dns_query(port, domain)
            save(directory / "reachable-plaintext-endpoint.json", control)
            if not has_web_answer(control):
                raise RuntimeError("Plaintext endpoint must remain reachable")
        capture = start_capture(directory, resolver_id, state["images"]["capture"])
        client = WORK / "clients" / run_id / label
        client.mkdir(parents=True, mode=0o700)
        webroot = WORK / ("wrong-webroot" if reason == "http404" else "webroot")
        # Certbot 4 can interpret HTTP-date Retry-After using local wall time.
        # Keep this child in UTC so GMT polling dates do not cause hours of sleep.
        args = ["env", "TZ=UTC", "REQUESTS_CA_BUNDLE=" + str(PEBBLE_CA), "certbot", "certonly", "--non-interactive",
                "--agree-tos", "--register-unsafely-without-email", "--server", "https://localhost:19600/dir",
                "--preferred-challenges", "http", "--webroot", "-w", webroot, "--config-dir", client / "config",
                "--work-dir", client / "work", "--logs-dir", client / "logs", "--cert-name", domain, "-d", domain]
        result = command(args, timeout=90)
        save(directory / "certbot.json", result)
        (directory / "certbot.txt").write_text(result["stdout"] + result["stderr"])
    finally:
        if capture:
            stop_capture(capture, directory)
        if paused:
            command(compose() + (["up", "-d", *paused] if reason == "httpdown" else ["unpause", *paused]), check=True)
    logs = {}
    for name, cid in [("hickory", resolver_id), ("pebble", pebble_id), ("nginx", web_id)]:
        result_log = command(["docker", "logs", "--since", started, cid], check=True)
        save(directory / (name + ".json"), result_log)
        logs[name] = re.sub(r"\x1b\[[0-9;]*m", "", result_log["stdout"] + result_log["stderr"])
        (directory / (name + ".log")).write_text(logs[name])
    debug = (client / "logs/letsencrypt.log").read_text()
    (directory / "acme-debug.log").write_text(debug)
    statuses = status_objects(debug)
    save(directory / "acme-statuses.json", statuses)
    leaf = client / "config/live" / domain / "cert.pem"
    intermediate = client / "config/live" / domain / "chain.pem"
    verification = None
    if leaf.exists():
        verification = command(["openssl", "verify", "-purpose", "sslserver", "-verify_hostname", domain,
                                "-CAfile", directory / "issuing-root.pem", "-untrusted", intermediate, leaf])
        save(directory / "chain-verification.json", verification)
        shutil.copy2(leaf, directory / "issued-cert.pem")
        shutil.copy2(intermediate, directory / "issued-chain.pem")
    decoded = command(["tcpdump", "-nn", "-vv", "-r", directory / "resolver.pcap"], check=True)
    save(directory / "packets.json", decoded)
    dns_messages = read_dns_tcp(directory / "resolver.pcap")
    save(directory / "ca-dns-messages.json", dns_messages)
    def packets(expression):
        return len(command(["tcpdump", "-nn", "-r", directory / "resolver.pcap", expression], check=True)["stdout"].splitlines())
    plaintext = packets(f"src host {resolver_ip} and dst port 53")
    dot = {f"{PREFIX}.{octet}": packets(f"src host {resolver_ip} and dst host {PREFIX}.{octet} and dst port 853")
           for _, octet, *_ in TLS_CASES}
    sibling = packets(f"src host {resolver_ip} and dst host {PREFIX}.59")
    ca_queries = packets(f"src host {PREFIX}.10 and dst host {resolver_ip} and dst port 5300")
    web_hits = [line for line in logs["nginx"].splitlines() if f"host={domain} " in line and "/.well-known/acme-challenge/" in line]
    order_valid = any(value.get("status") == "valid" and "certificate" in value for value in statuses)
    authz_invalid = any(value.get("status") == "invalid" and "challenges" in value for value in statuses)
    checks = {
        "fresh_account": "Account registered." in result["stdout"] + result["stderr"],
        "ca_used_hickory": ca_queries > 0 and any(
            not message["response"] and message["source"] == PREFIX + ".10"
            and message["destination"] == resolver_ip and message["name"] == domain + "."
            for message in dns_messages),
        "transport": (plaintext > 0 and not any(dot.values())) if mode == "baseline" else (plaintext == 0 and any(dot.values()) and sibling == 0),
        "certificate_outcome": (result["returncode"] == 0 and leaf.exists() and verification["returncode"] == 0 and order_valid)
                               if issue else (result["returncode"] != 0 and not leaf.exists() and authz_invalid),
    }
    if issue:
        checks["http_proof"] = any("status=200 " in line for line in web_hits)
        if label == "strict-backup":
            checks["approved_backup_used"] = dot[PREFIX + ".53"] > 0 and dot[PREFIX + ".57"] > 0
    elif reason in ("hostname", "issuer", "expired", "no_tls", "unavailable", "policy", "nxdomain"):
        checks["no_http_proof_fetch"] = not web_hits
        checks["dns_failure_observed"] = any(
            message["response"] and message["source"] == resolver_ip
            and message["destination"] == PREFIX + ".10" and message["name"] == domain + "."
            and message["rcode"] == (3 if reason == "nxdomain" else 2) for message in dns_messages)
        if reason in ("hostname", "issuer", "expired", "no_tls"):
            pattern = {"hostname": "NotValidForName|not valid for name", "issuer": "UnknownIssuer|unknown issuer",
                       "expired": "expired", "no_tls": "refused|reset|unreachable"}[reason]
            checks["specific_tls_failure"] = any(re.search(pattern, line, re.I) for line in logs["hickory"].splitlines()
                                                  if "required authoritative DoT connection failed" in line)
    elif reason == "http404":
        checks["missing_proof_404"] = any("status=404 " in line for line in web_hits)
    elif reason == "httpdown":
        error_text = result["stdout"] + result["stderr"]
        checks["web_failure"] = (not web_hits and WEB_IP + ":80" in error_text
                                  and bool(re.search("timeout|refused|deadline exceeded|no route to host|network is unreachable", error_text, re.I)))
    if reason in ("http404", "httpdown"):
        checks["authenticated_dns_succeeded"] = any(
            message["response"] and message["source"] == resolver_ip and message["destination"] == PREFIX + ".10"
            and message["name"] == domain + "." and message["qtype"] == 1
            and message["rcode"] == 0 and message["answer_count"] > 0 for message in dns_messages)
    row = dict(case=label, mode=mode, domain=domain, expected="issue" if issue else "reject", reason=reason,
               passed=all(checks.values()), checks=checks, client_exit=result["returncode"], certificate_saved=leaf.exists(),
               chain_verified=verification is not None and verification["returncode"] == 0,
               connect_timeout_ms=500 if mode != "baseline" else None,
               plaintext_packets=plaintext, dot_packets=dot, sibling_packets=sibling, ca_dns_packets=ca_queries,
               http_proof_log=web_hits, client_state=str(client))
    save(directory / "summary.json", row)
    print(f"{'PASS' if row['passed'] else 'FAIL'} {label:27} certificate={'issued' if leaf.exists() else 'absent':6} "
          f"port53={plaintext} DoT={sum(dot.values())} CA-DNS={ca_queries}", flush=True)
    return row


def run(selected):
    """Run the selected issuance matrix, save public evidence and restore fault-injected
    services.
    """
    state = json.loads((WORK / "state.json").read_text())
    current = json.loads(common.STATE.read_text())
    if state["build"]["image_id"] != current["image_id"]:
        raise RuntimeError("Modified build changed; run python3 demo/issuance.py prepare again")
    command(compose() + ["up", "-d"], timeout=90, check=True)
    for port in [19631, 19632, 19633, 19634, 19635, 19636, 19637, 19680]:
        common.wait_listener(port)
    cases = CASES if not selected else [case for case in CASES if case[0] in selected]
    if selected and set(selected) != {case[0] for case in cases}:
        raise RuntimeError("Unknown case name")
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    out = BASE / "results" / ("issuance-" + run_id)
    out.mkdir(parents=True)
    rows = []
    controls = 0
    try:
        controls = preflight(out)
        for case in cases:
            rows.append(run_case(out, run_id, case, state))
    except Exception as error:
        (out / "ERROR.txt").write_text(repr(error) + "\n")
        raise
    finally:
        command(compose() + ["unpause", "auth-valid", "auth-secondary", "web"])
        command(compose() + ["up", "-d", "auth-valid", "auth-secondary", "web", "pebble"], timeout=90, check=True)
        summary = dict(run_id=run_id, build=state, checks=rows, total=len(rows), requested_total=len(cases),
                       passed=sum(row["passed"] for row in rows), independent_controls=controls,
                       scope="Fresh Pebble HTTP-01 orders using static local zone bindings. No authenticated referral, CAA-policy or complete Crypto-DV claim.")
        save(out / "summary.json", summary)
        shutil.copy2(Path(__file__), out / "issuance.py")
        shutil.copy2(Path(__file__).with_name("pcap_dns.py"), out / "pcap_dns.py")
        shutil.copy2(Path(__file__).with_name("demo.py"), out / "demo.py")
        shutil.copy2(BASE / "dns_config.py", out / "dns_config.py")
        shutil.copy2(WORK / "compose.json", out / "compose.json")
        shutil.copy2(common.DEMO / "source.patch", out / "source.patch")
        extra = state["build"].get("source_extra_directory")
        if extra:
            shutil.copytree(extra, out / "source-extra")
        for directory in ["hickory", "dns", "zones"]:
            shutil.copytree(WORK / directory, out / "configuration" / directory)
        if (WORK / "validation").exists():
            shutil.copytree(WORK / "validation", out / "rust-validation")
        lines = [f"# Certificate issuance integration: {run_id}", "", f"**{summary['passed']}/{len(rows)} issuance cases passed.**",
                 f"Independent fixture controls: {controls} passed.", "",
                 "| Case | Expected | Certificate saved | Verified chain | Outbound port 53 | Result |",
                 "|---|---|---|---|---:|---|"]
        lines += [f"| {r['case']} | {r['expected']} | {r['certificate_saved']} | {r['chain_verified']} | {r['plaintext_packets']} | {'PASS' if r['passed'] else 'FAIL'} |" for r in rows]
        lines += ["", "Each case uses a new domain, a new Certbot account, a fresh Pebble process, and a restarted resolver.",
                  "Authorization reuse is disabled. Successful certificates must verify against that case's current Pebble root.",
                  "Rejected orders require an invalid ACME authorization and no certificate, plus DNS/TLS or HTTP evidence explaining the failure.",
                  "Private account and website keys stay in runtime/clients and are not copied into these results.",
                  "This is an HTTP-01 integration experiment. Static DNS bindings bypass referrals, and the HTTP challenge remains plain HTTP.",
                  "No domain-owner Crypto-DV CAA policy or complete Crypto-DV implementation is claimed."]
        (out / "RESULTS.md").write_text("\n".join(lines) + "\n")
        print(f"Results: {out}", flush=True)
    if len(rows) != len(cases) or not all(row["passed"] for row in rows):
        raise RuntimeError("Some integration checks failed; inspect per-case summary.json")
    save(WORK / "latest-results.json", dict(path=str(out), full_matrix=not bool(selected)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "run", "stop"])
    parser.add_argument("--case", action="append", dest="cases", help="Run one named case (repeat for several)")
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "run":
        run(args.cases)
    else:
        command(compose() + ["stop"], timeout=90, check=True)
