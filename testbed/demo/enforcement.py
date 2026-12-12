#!/usr/bin/env python3
"""Rehearse static zone enforcement with real DoT and per-case packet captures."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import sys
import time
import uuid

import demo as common

sys.path.insert(0, str(common.BASE))
import dns_config as fixture

BASE, RUNTIME = common.BASE, common.RUNTIME
WORK = RUNTIME / "authenticated-enforcement"
MODES = [("strict", "hickory-enforcement", "172.31.98.34", 19543),
         ("strict-opportunistic", "hickory-enforcement-opportunistic", "172.31.98.35", 19544)]
PRIMARY, SECONDARY, SIBLING = "172.31.98.60", "172.31.98.61", "172.31.98.62"
SERVICES = ["enforcement-primary", "enforcement-secondary", "enforcement-sibling"]
command, save = common.command, common.save


def compose():
    """Address the static-zone enforcement lab without changing another fixture project.
    """
    return ["docker", "compose", "-f", WORK / "compose.json"]


def prepare():
    """Add protected-zone configurations and dedicated servers using the prepared modified
    build.
    """
    if not common.STATE.exists():
        raise RuntimeError("First run python3 demo/demo.py prepare")
    state = json.loads(common.STATE.read_text())
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    config = json.loads((common.DEMO / "compose.json").read_text())
    WORK.mkdir(parents=True, exist_ok=True)
    zones = WORK / "zones"
    zones.mkdir(exist_ok=True)
    bindings = {
        "valid.test": [("ns.valid.test", PRIMARY)],
        "secondary.test": [("ns.secondary.test", SECONDARY)],
        "multi.test": [("ns.valid.test", PRIMARY), ("ns.secondary.test", SECONDARY)],
        "mixed.test": [("ns.valid.test", PRIMARY), ("ns.insecure.test", SIBLING)],
    }
    for zone, servers in bindings.items():
        text = fixture.zone_text(zone, servers)
        if zone == "valid.test":
            text += "alias IN CNAME probe.secondary.test.\nescape IN CNAME probe.unlisted.test.\n"
        (zones / ("db." + zone)).write_text(text)
    for service, ip, port, cert, served in [
        (SERVICES[0], PRIMARY, 19560, "valid", ["valid.test", "multi.test", "mixed.test"]),
        (SERVICES[1], SECONDARY, 19561, "secondary", ["secondary.test", "multi.test"]),
        (SERVICES[2], SIBLING, 19562, None, ["mixed.test"]),
    ]:
        directory = WORK / service
        directory.mkdir(exist_ok=True)
        (directory / "Corefile").write_text("".join(
            fixture.block(zone) + (fixture.block(zone, tls=True) if cert else "") for zone in served))
        config["services"][service] = {
            "image": manifest["images"]["coredns"], "pull_policy": "never", "user": "0:0",
            "command": ["-conf", "/etc/coredns/Corefile"],
            "volumes": [f"{directory / 'Corefile'}:/etc/coredns/Corefile:ro", f"{zones}:/zones:ro"]
                       + ([f"{RUNTIME / 'pki' / cert}:/certs:ro"] if cert else []),
            "ports": [f"127.0.0.1:{port}:53/udp", f"127.0.0.1:{port}:53/tcp"]
                     + ([f"127.0.0.1:{port - 1000}:853/tcp"] if cert else []),
            "networks": {"fixture": {"ipv4_address": ip}},
        }
    ca = (RUNTIME / "pki/ca/trusted-ca.pem").read_text()
    policy = {"servers": [dict(name=name, address=ip, protocol="dot", trust_anchor=ca)
                          for name, ip in [("ns.valid.test", PRIMARY), ("ns.secondary.test", SECONDARY),
                                           ("ns.plaintext.test", "172.31.98.58")]],
              "zones": [dict(name=zone, servers=servers) for zone, servers in [
                  ("valid.test", ["ns.valid.test"]), ("secondary.test", ["ns.secondary.test"]),
                  ("multi.test", ["ns.valid.test", "ns.secondary.test"]),
                  ("mixed.test", ["ns.valid.test"]), ("plaintext.test", ["ns.plaintext.test"])]]}
    for mode, service, ip, port in MODES:
        directory = WORK / mode
        directory.mkdir(exist_ok=True)
        save(directory / "servers.json", policy)
        shutil.copy2(RUNTIME / "hickory/root.hints", directory / "root.hints")
        toml = (RUNTIME / "hickory/hickory.toml").read_text()
        toml = toml.replace('allow_server = [', 'allow_server = ["172.31.98.60/32", "172.31.98.61/32", "172.31.98.62/32", ')
        if "opportunistic" in mode:
            toml = toml.replace('opportunistic_encryption = "disabled"',
                                'opportunistic_encryption = { enabled = { max_concurrent_probes = 0 } }')
        (directory / "hickory.toml").write_text(toml)
        config["services"][service] = {
            "image": state["image_id"], "pull_policy": "never",
            "command": ["--config", "/etc/hickory/hickory.toml", "--workers", "2"],
            "environment": {"RUST_LOG": "info,hickory_resolver=debug"},
            "volumes": [f"{directory}:/etc/hickory:ro"],
            "ports": [f"127.0.0.1:{port}:5300/udp", f"127.0.0.1:{port}:5300/tcp"],
            "networks": {"fixture": {"ipv4_address": ip}},
        }
    save(WORK / "compose.json", config)
    save(WORK / "state.json", state)
    command(compose() + ["up", "-d"], timeout=90, check=True)
    print("Enforcement ready: strict 19543; strict with opportunistic mode 19544.", flush=True)


def plaintext_control(out, port, zone):
    """Prove the insecure alternative answers over UDP and TCP before testing rejection.
    """
    rows = []
    for transport in ["+notcp", "+tcp"]:
        result = command(["dig", "-r", "@127.0.0.1", "-p", port, f"probe.{zone}", "A",
                          transport, "+time=2", "+tries=1", "+noall", "+answer", "+comments"])
        if result["returncode"] or not common.answer_received(result):
            raise RuntimeError(f"Plaintext control failed: {port} {zone} {transport}")
        rows.append(result)
    save(out / f"plaintext-control-{port}.json", rows)


def captured_case(out, manifest, mode, label, qname, expected, tls_ips):
    """Restart one resolver, capture a case, and check the DNS result plus permitted
    destinations.
    """
    name, service, resolver_ip, port = mode
    key = name + "-" + label
    command(compose() + ["restart", service], check=True)
    common.wait_listener(port)
    cid = command(compose() + ["ps", "-q", service], check=True)["stdout"].strip()
    started = command(["docker", "inspect", cid, "--format", "{{.State.StartedAt}}"], check=True)["stdout"].strip()
    capture = "ece498-enforcement-capture-" + uuid.uuid4().hex[:10]
    pcap = out / (key + ".pcap")
    command(["docker", "run", "-d", "--name", capture, "--network", f"container:{cid}",
             "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--user", "0:0",
             "-v", f"{out}:/capture", manifest["images"]["capture"], "-i", "any", "--immediate-mode",
             "-U", "-s", "0", "-Z", "root", "-w", "/capture/" + pcap.name,
             "port 53 or port 853"], check=True)
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            logs = command(["docker", "logs", capture])
            if "listening on" in logs["stdout"] + logs["stderr"]:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Capture did not become ready")
        result = command(["dig", "-r", "@127.0.0.1", "-p", port, qname, "A", "+tcp",
                          "+time=5", "+tries=1", "+noall", "+answer", "+comments"], timeout=10)
    finally:
        time.sleep(1.2)
        command(["docker", "kill", "--signal=SIGINT", capture])
        command(["docker", "wait", capture], timeout=10)
        capture_logs = command(["docker", "logs", capture])
        save(out / (key + "-capture.json"), capture_logs)
        command(["docker", "rm", capture])
    logs = command(["docker", "logs", "--since", started, cid], check=True)
    save(out / (key + "-resolver.json"), logs)
    decoded = command(["tcpdump", "-nn", "-r", pcap], check=True)
    save(out / (key + "-packets.json"), decoded)
    drops = re.search(r"(\d+) packets dropped by kernel", capture_logs["stdout"] + capture_logs["stderr"])
    if not drops or int(drops[1]) or not decoded["stdout"].strip():
        raise RuntimeError("Capture requires decoded traffic and zero kernel drops")
    def count(expression):
        return len(command(["tcpdump", "-nn", "-r", pcap, expression], check=True)["stdout"].splitlines())
    plaintext = count(f"src host {resolver_ip} and dst port 53")
    sibling = count(f"src host {resolver_ip} and dst host {SIBLING}")
    dot = {ip: count(f"src host {resolver_ip} and dst host {ip} and dst port 853") for ip in tls_ips}
    status = re.search(r"status: ([A-Z]+)", result["stdout"])
    status = status[1] if status else "NO_RESPONSE"
    passed = (result["returncode"] == 0 and status == expected and plaintext == 0 and sibling == 0
              and all(dot.values()) and (common.answer_received(result) == (expected == "NOERROR")))
    row = dict(mode=name, case=label, qname=qname, expected=expected, dns_status=status,
               passed=bool(passed), outbound_port53=plaintext, unlisted_sibling_packets=sibling,
               dot_packets=dot, query=result, resolver_service=service)
    save(out / (key + ".json"), row)
    print(f"{'PASS' if passed else 'FAIL'} {name:20} {label:25} DNS={status:8} port53={plaintext} sibling={sibling} DoT={dot}", flush=True)
    return row


def run():
    """Exercise zone enforcement/failover and restore paused or stopped services in
    cleanup.
    """
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    state = json.loads((WORK / "state.json").read_text())
    current = json.loads(common.STATE.read_text())
    if (state["image_id"] != current["image_id"]
            or state["source_patch_sha256"] != current["source_patch_sha256"]):
        raise RuntimeError("Build changed; run python3 demo/enforcement.py prepare again")
    command(compose() + ["up", "-d"], timeout=90, check=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    out = BASE / "results" / ("enforcement-" + run_id)
    out.mkdir(parents=True)
    rows = []
    def cases(label, qname, expected, ips):
        for mode in MODES:
            rows.append(captured_case(out, manifest, mode, label, qname, expected, ips))
    try:
        common.wait_listener(19560)
        common.wait_listener(19561)
        common.wait_listener(19562)
        plaintext_control(out, 19536, "plaintext.test")
        plaintext_control(out, 19562, "mixed.test")
        fresh = "a-" + run_id.lower()
        cases("valid", f"{fresh}.probes.valid.test", "NOERROR", [PRIMARY])
        cases("protected-cname", "alias.valid.test", "NOERROR", [PRIMARY, SECONDARY])
        cases("cname-escape", "escape.valid.test", "SERVFAIL", [PRIMARY])
        cases("tls-down-plaintext-up", f"{fresh}.probes.plaintext.test", "SERVFAIL", ["172.31.98.58"])
        # Pause preserves the endpoint's network presence while making TLS
        # unavailable. Removing the container can cause only ARP traffic,
        # which cannot demonstrate a TCP/853 attempt in this capture.
        command(compose() + ["pause", SERVICES[0]], check=True)
        plaintext_control(out, 19562, "mixed.test")
        cases("unlisted-sibling", f"{fresh}.probes.mixed.test", "SERVFAIL", [PRIMARY])
        cases("approved-backup", f"{fresh}.probes.multi.test", "NOERROR", [SECONDARY])
        command(compose() + ["pause", SERVICES[1]], check=True)
        cases("all-approved-down", f"{fresh}.probes.multi.test", "SERVFAIL", [PRIMARY, SECONDARY])
        command(compose() + ["unpause", SERVICES[0], SERVICES[1]], check=True)
        common.wait_listener(19560)
        command(compose() + ["stop", "root", "tld"], check=True)
        cases("parents-offline", f"{fresh}.probes.valid.test", "NOERROR", [PRIMARY])
    except Exception as error:
        (out / "ERROR.txt").write_text(repr(error) + "\n")
        raise
    finally:
        command(compose() + ["unpause", SERVICES[0], SERVICES[1]])
        command(compose() + ["up", "-d", *SERVICES, "root", "tld"], timeout=90, check=True)
        save(out / "summary.json", dict(run_id=run_id, build=state, checks=rows,
                                       passed=sum(r["passed"] for r in rows), total=len(rows),
                                       scope="Static trusted zone bindings; no dynamic authenticated delegation or ACME claim."))
        for source in [WORK / "compose.json", WORK / "strict/servers.json", common.DEMO / "source.patch"]:
            shutil.copy2(source, out / source.name)
        if state.get("source_extra_directory"):
            shutil.copytree(state["source_extra_directory"], out / "source-extra")
        for directory in [WORK / mode[0] for mode in MODES] + [WORK / name for name in SERVICES] + [WORK / "zones", WORK / "validation"]:
            if directory.exists():
                shutil.copytree(directory, out / "configuration" / directory.name)
        shutil.copy2(Path(__file__), out / "enforcement.py")
        lines = [f"# Security enforcement: {run_id}", "", f"**{sum(r['passed'] for r in rows)}/{len(rows)} checks passed.**", "",
                 "| Mode | Case | DNS result | Outbound port 53 | Unlisted sibling packets | Result |",
                 "|---|---|---|---:|---:|---|"]
        lines += [f"| {r['mode']} | {r['case']} | {r['dns_status']} | {r['outbound_port53']} | {r['unlisted_sibling_packets']} | {'PASS' if r['passed'] else 'FAIL'} |" for r in rows]
        lines += ["", "Every case starts with a restarted resolver and a separate capture requiring zero kernel drops.",
                  "Plaintext UDP and TCP controls independently confirm the insecure alternatives remain available.",
                  "Local bindings choose approved addresses directly, so protected lookups bypass parent referrals.",
                  "This does not implement automatic authenticated delegation discovery, DNSSEC dependency discovery, or ACME issuance."]
        (out / "RESULTS.md").write_text("\n".join(lines) + "\n")
        print(f"Results: {out}", flush=True)
    if len(rows) != 16 or not all(r["passed"] for r in rows):
        raise RuntimeError("Enforcement checks failed; retained evidence explains each result")
    save(WORK / "latest-results.json", dict(path=str(out)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "run"])
    action = parser.parse_args().action
    prepare() if action == "prepare" else run()
