#!/usr/bin/env python3
"""Build and demonstrate authenticated Hickory alongside the preserved baseline."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import time
import uuid

BASE = Path(__file__).resolve().parents[1]
REPO = BASE.parent / "hickory-dns"
RUNTIME = BASE / "runtime"
DEMO = RUNTIME / "authenticated-demo"
STATE = DEMO / "state.json"
MODES = [
    ("authenticated", "hickory-authenticated", "172.31.98.31", 19540),
    ("opportunistic", "hickory-authenticated-opportunistic", "172.31.98.32", 19541),
    ("wrong-anchor", "hickory-wrong-anchor", "172.31.98.33", 19542),
]


def command(args, timeout=30, check=False):
    """Run a bounded subprocess and retain its output, exit status and wall-clock duration.

    When check is true, fail immediately rather than classifying an infrastructure error
    as a DNS result.
    """
    started = time.monotonic()
    proc = subprocess.run([str(a) for a in args], capture_output=True, text=True, timeout=timeout)
    data = {"command": [str(a) for a in args], "returncode": proc.returncode,
            "elapsed_seconds": round(time.monotonic() - started, 4),
            "stdout": proc.stdout, "stderr": proc.stderr}
    if check and proc.returncode:
        raise RuntimeError(f"Command failed: {args}\n{proc.stdout}\n{proc.stderr}")
    return data


def save(path, value):
    """Write structured evidence, creating parent directories as needed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def sha(path):
    """Hash file contents for build/source provenance; never infer identity from a mutable
    image tag.
    """
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compose():
    """Address only the prepared authenticated-demo Compose project."""
    return ["docker", "compose", "-f", DEMO / "compose.json"]


def prepare():
    """Build and snapshot the modified resolver while preserving the recorded Grace
    baseline image.
    """
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    DEMO.mkdir(parents=True, exist_ok=True)
    print("Building modified Hickory (the baseline image is preserved)...", flush=True)
    build = command(["cargo", "build", "--locked", "--offline", "--manifest-path", REPO / "Cargo.toml",
                     "-p", "hickory-dns", "--no-default-features", "--features", "recursor,tls-ring"],
                    timeout=600, check=True)
    save(DEMO / "build.json", build)
    binary = REPO / "target/debug/hickory-dns"
    binary_hash = sha(binary)
    image = "ece498-hickory:authenticated-dot-" + binary_hash[:12]
    build_dir = DEMO / "image"
    build_dir.mkdir(exist_ok=True)
    shutil.copy2(binary, build_dir / "hickory-dns")
    # Dockerfile FROM needs a local tag or registry digest, not a bare image ID.
    # Give the recorded baseline ID its own demo tag without changing its old tag.
    base_tag = "ece498-hickory:demo-base-" + manifest["images"]["hickory"].split(":")[1][:12]
    command(["docker", "tag", manifest["images"]["hickory"], base_tag], check=True)
    (build_dir / "Dockerfile").write_text(
        f"FROM {base_tag}\nCOPY hickory-dns /usr/local/bin/hickory-dns\n")
    save(DEMO / "image-build.json", command(["docker", "build", "-t", image, build_dir], timeout=120, check=True))
    image_id = command(["docker", "image", "inspect", image, "--format", "{{.Id}}"], check=True)["stdout"].strip()
    config = json.loads((RUNTIME / "compose.json").read_text())
    for mode, service, ip, port in MODES:
        directory = DEMO / mode
        directory.mkdir(exist_ok=True)
        shutil.copy2(RUNTIME / "hickory/root.hints", directory / "root.hints")
        policy = json.loads((RUNTIME / "hickory/servers.json").read_text())
        if mode == "wrong-anchor":
            for server in policy["servers"]:
                server["trust_anchor"] = (RUNTIME / "pki/ca/rogue-ca.pem").read_text()
        save(directory / "servers.json", policy)
        toml = (RUNTIME / "hickory/hickory.toml").read_text()
        if mode == "opportunistic":
            # The global opportunistic verifier is enabled. No background probes
            # are needed for the required-DoT endpoints in this focused demo.
            toml = toml.replace('opportunistic_encryption = "disabled"',
                                'opportunistic_encryption = { enabled = { max_concurrent_probes = 0 } }')
        (directory / "hickory.toml").write_text(toml)
        config["services"][service] = {
            "image": image_id, "pull_policy": "never",
            "command": ["--config", "/etc/hickory/hickory.toml", "--workers", "2"],
            "environment": {"RUST_LOG": "info,hickory_resolver=debug"},
            "volumes": [f"{directory}:/etc/hickory:ro"],
            "ports": [f"127.0.0.1:{port}:5300/udp", f"127.0.0.1:{port}:5300/tcp"],
            "networks": {"fixture": {"ipv4_address": ip}},
        }
    save(DEMO / "compose.json", config)
    patch = command(["git", "-C", REPO, "diff", "--binary"], check=True)["stdout"]
    (DEMO / "source.patch").write_text(patch)
    # A diff omits new, untracked tests and their public test certificates.
    # Preserve these as well so the recorded working tree is reproducible.
    extra_files = {}
    extra_dir = DEMO / ("source-extra-" + binary_hash[:12])
    # A clean committed checkout has no untracked files. Keep an empty snapshot
    # directory so evidence collection works for both clean and development trees.
    extra_dir.mkdir(parents=True, exist_ok=True)
    for relative in command(["git", "-C", REPO, "ls-files", "--others", "--exclude-standard", "-z"], check=True)["stdout"].split("\0"):
        if not relative:
            continue
        source = (REPO / relative).resolve()
        source.relative_to(REPO.resolve())
        if not source.is_file():
            raise RuntimeError(f"Cannot snapshot untracked source: {relative}")
        target = extra_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        extra_files[relative] = sha(source)
    state = {"prepared_utc": datetime.now(timezone.utc).isoformat(), "image": image,
             "image_id": image_id, "binary_sha256": binary_hash,
             "source_commit": command(["git", "-C", REPO, "rev-parse", "HEAD"], check=True)["stdout"].strip(),
             "source_status": command(["git", "-C", REPO, "status", "--short"], check=True)["stdout"],
             "source_patch_sha256": sha(DEMO / "source.patch"),
             "build_features": ["recursor", "tls-ring"], "baseline_image": manifest["images"]["hickory"],
             "source_extra_directory": str(extra_dir), "source_extra_sha256": extra_files}
    save(STATE, state)
    command(compose() + ["up", "-d"], timeout=90, check=True)
    print(f"Ready: baseline port 19530; authenticated 19540; opportunistic 19541; wrong-anchor 19542.\nImage: {image}", flush=True)


def answer_received(result):
    """Recognize the expected fixture A record in a dig response."""
    return bool(re.search(r"\bIN\s+A\s+192\.0\.2\.20\b", result["stdout"]))


def wait_listener(port):
    """Wait for a TCP listener without sending DNS queries that would warm caches."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError(f"Resolver port {port} did not become ready")


def captured_mode(out, run_id, manifest, mode):
    """Exercise one resolver mode under a separate capture and retain
    transport/authentication evidence.
    """
    name, service, resolver_ip, port = mode
    command(compose() + ["restart", service], check=True)
    cid = command(compose() + ["ps", "-q", service], check=True)["stdout"].strip()
    started_at = command(["docker", "inspect", cid, "--format", "{{.State.StartedAt}}"], check=True)["stdout"].strip()
    wait_listener(port)
    capture_name = f"ece498-auth-demo-capture-{name}-{run_id[-6:]}"
    capture_path = out / f"{name}.pcap"
    command(["docker", "run", "-d", "--name", capture_name, "--network", f"container:{cid}",
             "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--user", "0:0",
             "-v", f"{out}:/capture", manifest["images"]["capture"],
             "-i", "any", "--immediate-mode", "-U", "-s", "0", "-Z", "root", "-w", f"/capture/{name}.pcap",
             "port 53 or port 853"], check=True)
    rows = []
    try:
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            logs = command(["docker", "logs", capture_name])
            if "listening on" in logs["stderr"] + logs["stdout"]:
                break
            time.sleep(0.2)
        else:
            raise RuntimeError("Packet capture did not become ready")
        endpoints = manifest["endpoints"][:1] if name == "wrong-anchor" else manifest["endpoints"]
        for ep in endpoints:
            query_name = f"a-{run_id.lower()}.probes.{ep['zone']}"
            result = command(["dig", "-r", "@127.0.0.1", "-p", str(port), query_name, "A", "+tcp",
                              "+time=5", "+tries=1", "+noall", "+answer", "+comments"], timeout=10)
            expected = "issuer" if name == "wrong-anchor" else ep["expected"]
            rows.append({"mode": name, "case": ep["case"], "ip": ep["ip"], "qname": query_name,
                         "expected": expected, "query": result})
        if name != "wrong-anchor":
            ep = manifest["endpoints"][0]
            query_name = f"missing-{run_id.lower()}.valid.test"
            result = command(["dig", "-r", "@127.0.0.1", "-p", str(port), query_name, "A", "+tcp",
                              "+time=5", "+tries=1", "+noall", "+answer", "+comments"], timeout=10)
            rows.append({"mode": name, "case": "authenticated-nxdomain", "ip": ep["ip"],
                         "qname": query_name, "expected": "nxdomain", "query": result})
    finally:
        time.sleep(1.2)
        command(["docker", "kill", "--signal=SIGINT", capture_name])
        command(["docker", "wait", capture_name], timeout=10)
        capture_log = command(["docker", "logs", capture_name])
        save(out / f"{name}-capture.json", capture_log)
        command(["docker", "rm", capture_name])
    logs = command(["docker", "logs", "--since", started_at, cid], check=True)
    save(out / f"{name}-resolver-log.json", logs)
    text = re.sub(r"\x1b\[[0-9;]*m", "", logs["stdout"] + logs["stderr"])
    (out / f"{name}-resolver.log").write_text(text)
    drops = re.search(r"(\d+) packets dropped by kernel", capture_log["stdout"] + capture_log["stderr"])
    decoded = command(["tcpdump", "-nn", "-r", capture_path], check=True)
    save(out / f"{name}-packets.json", decoded)
    if not drops or int(drops[1]) or not decoded["stdout"].strip():
        raise RuntimeError("Packet capture integrity failed (require decoded packets and zero kernel drops)")
    patterns = {"hostname": r"NotValidForName|not valid for name", "issuer": r"UnknownIssuer|unknown issuer",
                "expired": r"expired", "no_tls": r"refused|reset|unreachable"}
    for row in rows:
        for number, label in [(53, "plaintext_packets"), (853, "dot_packets")]:
            count = command(["tcpdump", "-nn", "-r", capture_path,
                             f"src host {resolver_ip} and dst host {row['ip']} and dst port {number}"], check=True)
            row[label] = len(count["stdout"].splitlines())
        status = re.search(r"status: ([A-Z]+)", row["query"]["stdout"])
        row["dns_status"] = status[1] if status else "NO_RESPONSE"
        failures = [line for line in text.splitlines()
                    if "required authoritative DoT connection failed" in line and row["ip"] in line]
        row["tls_error_logs"] = failures
        expected = row["expected"]
        if expected == "accept":
            outcome = row["dns_status"] == "NOERROR" and answer_received(row["query"]) and not failures
        elif expected == "nxdomain":
            outcome = row["dns_status"] == "NXDOMAIN" and not answer_received(row["query"]) and not failures
        else:
            outcome = (row["dns_status"] == "SERVFAIL" and not answer_received(row["query"])
                       and any(re.search(patterns[expected], line, re.I) for line in failures))
        row["passed"] = bool(outcome and row["query"]["returncode"] == 0
                             and row["plaintext_packets"] == 0 and row["dot_packets"] > 0)
        save(out / f"{name}-{row['case']}.json", row)
        print(f"{'PASS' if row['passed'] else 'FAIL'} {name:14} {row['case']:24} "
              f"DNS={row['dns_status']:8} port53={row['plaintext_packets']} port853={row['dot_packets']}", flush=True)
    return rows


def run():
    """Run independent fixture checks and the authenticated endpoint demonstration."""
    if not STATE.exists():
        raise RuntimeError("First run: python3 demo/demo.py prepare")
    state = json.loads(STATE.read_text())
    manifest = json.loads((RUNTIME / "manifest.json").read_text())
    command(compose() + ["up", "-d"], timeout=90, check=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    out = BASE / "results" / ("authenticated-" + run_id)
    out.mkdir(parents=True)
    try:
        print("Verifying independent controls and the preserved Grace baseline...", flush=True)
        baseline_run = command([sys.executable, BASE / "run_tests.py"], timeout=180, check=True)
        save(out / "baseline-run.json", baseline_run)
        match = re.search(r"^Results: (.+)$", baseline_run["stdout"], re.M)
        if not match:
            raise RuntimeError("Could not identify baseline evidence directory")
        baseline_path = Path(match[1])
        baseline = json.loads((baseline_path / "summary.json").read_text())
        if baseline["failed"]:
            raise RuntimeError("Independent certificate fixture controls failed")
        print(f"Independent fixture: {baseline['passed']}/{baseline['fixture_checks']} passed. "
              "Baseline accepts all six cases over plaintext.", flush=True)
        rows = []
        for mode in MODES:
            rows.extend(captured_mode(out, run_id, manifest, mode))
        summary = {"run_id": run_id, "build": state, "baseline_evidence": str(baseline_path),
                   "independent_controls_passed": baseline["passed"], "checks": rows,
                   "passed": sum(row["passed"] for row in rows), "total": len(rows),
                   "scope": "Configured authoritative endpoints only. Root/TLD are plaintext. No ACME, strict-zone, or performance claim."}
        save(out / "summary.json", summary)
        shutil.copy2(STATE, out / "build-state.json")
        shutil.copy2(DEMO / "source.patch", out / "source.patch")
        if state.get("source_extra_directory"):
            shutil.copytree(state["source_extra_directory"], out / "source-extra")
        shutil.copy2(DEMO / "compose.json", out / "compose.json")
        shutil.copy2(RUNTIME / "manifest.json", out / "fixture-manifest.json")
        lines = [f"# Authenticated Hickory demo: {run_id}", "",
                 f"Modified resolver checks: **{summary['passed']}/{len(rows)} passed**.",
                 f"Independent fixture checks: **{baseline['passed']}/{baseline['fixture_checks']} passed**.", "",
                 "| Mode | Case | DNS result | Outbound port 53 packets | Outbound port 853 packets | Result |",
                 "|---|---|---|---:|---:|---|"]
        lines += [f"| {r['mode']} | {r['case']} | {r['dns_status']} | {r['plaintext_packets']} | {r['dot_packets']} | {'PASS' if r['passed'] else 'FAIL'} |" for r in rows]
        lines += ["", f"Baseline evidence: `{baseline_path}`.",
                  f"Modified image: `{state['image_id']}`.", f"Binary SHA-256: `{state['binary_sha256']}`.", "",
                  "Each modified resolver is restarted before its test group. Queries use fresh names. Captures require zero kernel drops.",
                  "Certificate failures require the corresponding Rustls error in Hickory's own logs; a timeout alone does not pass.", "",
                  "This demonstrates endpoint authentication and no plaintext fallback to the configured endpoints.",
                  "Root/TLD referrals are plaintext. Strict-zone sibling enforcement, authenticated referrals, ACME issuance and performance remain later milestones."]
        (out / "RESULTS.md").write_text("\n".join(lines) + "\n")
        save(DEMO / "latest-results.json", {"path": str(out)})
        print(f"\nModified Hickory: {summary['passed']}/{len(rows)} passed.\nResults: {out}", flush=True)
        if summary["passed"] != len(rows):
            raise RuntimeError("Some authenticated resolver checks failed; inspect saved evidence")
    except Exception as error:
        (out / "ERROR.txt").write_text(repr(error) + "\n")
        print(f"Partial evidence: {out}", flush=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "run", "stop"])
    args = parser.parse_args()
    if args.action == "prepare":
        prepare()
    elif args.action == "run":
        run()
    else:
        command(compose() + ["stop", *[mode[1] for mode in MODES]], check=True)
