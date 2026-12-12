#!/usr/bin/env python3
"""Validate the DoT fixture and characterize the unmodified Grace binary."""
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import time
import uuid

BASE = Path(__file__).resolve().parent
RUNTIME = BASE / "runtime"
MANIFEST = json.loads((RUNTIME / "manifest.json").read_text())
RUN_ID = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + '-' + uuid.uuid4().hex[:6]
OUT = BASE / "results" / RUN_ID
OUT.mkdir(parents=True)
CA = RUNTIME / "pki" / "ca" / "trusted-ca.pem"
ROGUE_CA = RUNTIME / "pki" / "ca" / "rogue-ca.pem"
COMPOSE = ["docker", "compose", "-f", str(RUNTIME / "compose.json")]
ROWS = []


def command(args, timeout=15):
    """Capture command output and elapsed time, preserving timeouts as explicit failures.
    """
    start = time.monotonic()
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return {"command": args, "returncode": proc.returncode,
                "elapsed_seconds": round(time.monotonic() - start, 5),
                "stdout": proc.stdout, "stderr": proc.stderr}
    except subprocess.TimeoutExpired as exc:
        def decode(value):
            return value.decode(errors="replace") if isinstance(value, bytes) else (value or '')
        return {"command": args, "returncode": 124,
                "elapsed_seconds": round(time.monotonic() - start, 5),
                "stdout": decode(exc.stdout), "stderr": decode(exc.stderr), "timeout": True}


def log_command(label, result):
    """Save raw command evidence separately from a test classification."""
    (OUT / f"{label}.json").write_text(json.dumps(result, indent=2) + '\n')


def record(label, passed, expected, details):
    """Persist one expected/observed result and add it to the final fixture summary."""
    row = {"case": label, "passed": bool(passed), "expected": expected, **details}
    ROWS.append(row)
    (OUT / f"{label}.json").write_text(json.dumps(row, indent=2) + '\n')
    print(f"{'PASS' if passed else 'FAIL'} {label}", flush=True)


def dig(ep, transport="udp", secure=True, qname=None, ca=CA):
    """Query one authoritative endpoint with the requested transport and optional CA/name
    verification.
    """
    port = ep['tls_port'] if transport == 'tls' else ep['dns_port']
    args = ["dig", "-r", "@127.0.0.1", "-p", str(port),
            qname or f"probe.{ep['zone']}", "A", "+norecurse", "+time=2", "+tries=1",
            "+noall", "+answer", "+comments"]
    if transport == 'tcp':
        args += ["+tcp"]
    elif transport == 'tls':
        if secure:
            args += ["+tls", f"+tls-hostname={ep['tls_name']}", f"+tls-ca={ca}"]
        else:
            # BIND's +notls-ca resets TLS options; enable TLS AFTER this option.
            args += ["+notls-ca", "+tls"]
    return command(args, timeout=8)


def has_answer(result):
    """Require both successful execution and the fixture marker address."""
    return result['returncode'] == 0 and bool(re.search(r"\bIN\s+A\s+192\.0\.2\.20\b", result['stdout']))


def certificate_rejected(result):
    # dig 9.20 may exit 0 on verification failure. Require its explicit error,
    # no answer, and (at the call site) the independent SSL verification reason.
    """Recognize an explicit TLS-verification rejection without treating silence as proof.
    """
    output = result['stdout'] + result['stderr']
    return (result['returncode'] != 124 and not has_answer(result) and
            bool(re.search(r"TLS peer certificate verification.*failed", output)))


def tls_verify(ep, ca=CA):
    # Independent classification using the system TLS verifier, with no default CA roots.
    """Classify the handshake independently using only the supplied CA and expected DNS
    name.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cafile=str(ca))
    try:
        with socket.create_connection(("127.0.0.1", ep['tls_port']), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname=ep['tls_name']) as tls:
                cert = tls.getpeercert(binary_form=True)
                return {"kind": "accept", "tls_version": tls.version(),
                        "peer_certificate_sha256": hashlib.sha256(cert).hexdigest()}
    except ssl.SSLCertVerificationError as exc:
        kind = {62: "hostname", 20: "issuer", 21: "issuer", 18: "issuer", 19: "issuer", 10: "expired"}.get(exc.verify_code, "other_certificate_failure")
        return {"kind": kind, "verify_code": exc.verify_code, "message": exc.verify_message}
    except (OSError, ssl.SSLError) as exc:
        return {"kind": "no_tls", "message": str(exc)}


def ready():
    """Wait for actual authoritative DNS answers before running negative controls."""
    deadline = time.monotonic() + 45
    pending = list(MANIFEST['endpoints'])
    while pending and time.monotonic() < deadline:
        pending = [ep for ep in pending if not has_answer(dig(ep, 'tcp'))]
        if pending:
            time.sleep(0.4)
    if pending:
        raise RuntimeError("DNS readiness failed for: " + ', '.join(ep['case'] for ep in pending))


def baseline():
    """Capture the unchanged Grace resolver with fresh caches and classify its outbound
    transport.
    """
    restart = command(COMPOSE + ["restart", "hickory"], timeout=30)
    log_command("baseline-restart", restart)
    if restart['returncode']:
        raise RuntimeError("Could not restart fixture Hickory")
    cid_result = command(COMPOSE + ["ps", "-q", "hickory"])
    cid = cid_result['stdout'].strip()
    if not cid:
        raise RuntimeError("Fixture Hickory container not found")
    capture_name = "ece498-dot-capture-" + RUN_ID.lower()
    capture_start = command([
        "docker", "run", "-d", "--name", capture_name,
        "--network", f"container:{cid}", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
        "--user", "0:0", "-v", f"{OUT}:/capture", MANIFEST['images']['capture'],
        "-i", "any", "--immediate-mode", "-U", "-s", "0", "-Z", "root", "-w", "/capture/hickory-baseline.pcap",
        "port 53 or port 853 or port 5300"], timeout=20)
    log_command("capture-start", capture_start)
    if capture_start['returncode']:
        raise RuntimeError("Could not start capture")
    observations = []
    try:
        capture_ready = False
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            logs = command(["docker", "logs", capture_name])
            if 'listening on' in logs['stderr'] + logs['stdout']:
                capture_ready = True
                break
            time.sleep(0.2)
        if not capture_ready:
            raise RuntimeError("Capture did not become ready")

        # A socket check avoids pre-warming any DNS answers before the capture.
        deadline = time.monotonic() + 20
        while True:
            try:
                with socket.create_connection(("127.0.0.1", 19530), timeout=1):
                    break
            except OSError:
                if time.monotonic() > deadline:
                    raise RuntimeError("Hickory listener did not become ready")
                time.sleep(0.2)
        for ep in MANIFEST['endpoints']:
            qname = f"b-{RUN_ID.lower()}.probes.{ep['zone']}"
            query = command(["dig", "-r", "@127.0.0.1", "-p", "19530", qname,
                             "A", "+tcp", "+time=3", "+tries=1", "+noall", "+answer", "+comments"])
            obs = {"case": ep['case'], "qname": qname, "ip": ep['ip'],
                   "answer_received": has_answer(query), "query": query}
            observations.append(obs)
            log_command("baseline-query-" + ep['case'], obs)
    finally:
        # Allow the capture process to drain traffic before requesting a clean exit.
        time.sleep(1.2)
        log_command("capture-stop", command(["docker", "kill", "--signal=SIGINT", capture_name]))
        log_command("capture-wait", command(["docker", "wait", capture_name], timeout=10))
        capture_log = command(["docker", "logs", capture_name])
        log_command("capture-log", capture_log)
        command(["docker", "rm", capture_name])

    logs = command(COMPOSE + ["logs", "--no-color", "hickory"])
    log_command("hickory-log", logs)
    loaded = 'loaded authoritative encryption policy' in logs['stdout'] + logs['stderr']
    packets = command(["tcpdump", "-nn", "-r", str(OUT / "hickory-baseline.pcap")])
    log_command("capture-decoded", packets)
    capture_text = capture_log['stdout'] + capture_log['stderr']
    dropped = re.search(r"(\d+) packets dropped by kernel", capture_text)
    if packets['returncode'] or not packets['stdout'].strip() or not dropped or int(dropped[1]):
        raise RuntimeError("Capture integrity failed: require decoded traffic and zero kernel drops")
    for obs in observations:
        counts = {}
        for port, label in [(53, 'plaintext_outbound_packets'), (853, 'tls_outbound_packets')]:
            decoded = command(["tcpdump", "-nn", "-r", str(OUT / "hickory-baseline.pcap"),
                               f"src host 172.31.98.30 and dst host {obs['ip']} and dst port {port}"])
            if decoded['returncode']:
                raise RuntimeError("Packet capture could not be decoded")
            counts[label] = len([line for line in decoded['stdout'].splitlines() if line.strip()])
        obs.update(counts)
        obs['interpretation'] = (
            "SECURITY GAP OBSERVED: loaded policy did not prevent plaintext resolution"
            if loaded and obs['answer_received'] and counts['plaintext_outbound_packets'] > 0
            else "Different baseline behavior: inspect logs and packets; do not infer enforcement")
    if not loaded or not all(o['answer_received'] and
                            o['plaintext_outbound_packets'] + o['tls_outbound_packets'] > 0
                            for o in observations):
        raise RuntimeError("Baseline incomplete: policy load, fresh answers, and per-endpoint traffic required")
    data = {"mode": "unchanged Grace branch; opportunistic encryption disabled; policy loaded",
            "policy_load_logged": loaded, "observations": observations,
            "capture_integrity": {"decoded_packets": len(packets['stdout'].splitlines()),
                                  "kernel_dropped_packets": int(dropped[1])},
            "scope": "Root and TLD are plaintext. This characterizes policy enforcement, not full-path security."}
    (OUT / "baseline-observations.json").write_text(json.dumps(data, indent=2) + '\n')
    return data


def main():
    """Run independent endpoint controls and preserve baseline behavior with packet
    evidence.
    """
    shutil.copyfile(RUNTIME / "manifest.json", OUT / "manifest.json")
    shutil.copyfile(CA, OUT / "trusted-ca.pem")
    log_command("versions", command(["bash", "-lc", "dig -v; openssl version; python3 --version; docker version --format '{{.Server.Version}}'"]))
    for name, args in [
        ("compose-config", COMPOSE + ["config"]),
        ("image-hickory", ["docker", "image", "inspect", MANIFEST['images']['hickory']]),
        ("binary-sha256", ["docker", "run", "--rm", "--entrypoint", "sha256sum", MANIFEST['images']['hickory'], "/usr/local/bin/hickory-dns"]),
        ("hickory-git", ["git", "-C", str(BASE.parent / "hickory-dns"), "status", "--short"]),
        ("hickory-commit", ["git", "-C", str(BASE.parent / "hickory-dns"), "rev-parse", "HEAD"]),
    ]:
        log_command(name, command(args))
    ready()
    for ep in MANIFEST['endpoints']:
        for transport in ('udp', 'tcp'):
            result = dig(ep, transport)
            record(f"{ep['case']}-{transport}", has_answer(result), "plaintext authoritative answer available", {"query": result})
        tls_result = tls_verify(ep)
        dns_result = dig(ep, 'tls')
        expected = ep['expected']
        if expected == 'accept':
            dns_expected = has_answer(dns_result)
        elif expected == 'no_tls':
            dns_expected = dns_result['returncode'] not in (0, 124) and not has_answer(dns_result)
        else:
            dns_expected = certificate_rejected(dns_result)
        good = tls_result['kind'] == expected and dns_expected
        record(f"{ep['case']}-authenticated-dot", good, expected,
               {"tls_verification": tls_result, "query": dns_result})
        if expected in ('hostname', 'issuer', 'expired'):
            weak = dig(ep, 'tls', secure=False)
            record(f"{ep['case']}-encryption-only-control", has_answer(weak),
                   "DNS works over TLS when verification is explicitly disabled (control only)", {"query": weak})

    valid = MANIFEST['endpoints'][0]
    wrong_anchor = tls_verify(valid, ROGUE_CA)
    wrong_anchor_query = dig(valid, 'tls', ca=ROGUE_CA)
    record("valid-server-wrong-client-anchor", wrong_anchor['kind'] == 'issuer' and
           certificate_rejected(wrong_anchor_query), "issuer",
           {"tls_verification": wrong_anchor, "query": wrong_anchor_query})
    nx = dig(valid, 'tls', qname="does-not-exist.valid.test")
    record("authenticated-nxdomain", nx['returncode'] == 0 and 'status: NXDOMAIN' in nx['stdout'],
           "authenticated NXDOMAIN remains a normal DNS response", {"query": nx})
    baseline_data = baseline()
    log_command("server-logs", command(COMPOSE + ["logs", "--no-color"], timeout=25))

    summary = {"run_id": RUN_ID, "created_utc": datetime.now(timezone.utc).isoformat(),
               "fixture_checks": len(ROWS), "passed": sum(r['passed'] for r in ROWS),
               "failed": sum(not r['passed'] for r in ROWS), "checks": ROWS,
               "baseline": baseline_data,
               "not_tested": ["patched Hickory enforcement", "Hickory secure failover",
                              "authenticated referrals", "ACME issuance", "performance"]}
    (OUT / "summary.json").write_text(json.dumps(summary, indent=2) + '\n')
    with (OUT / "checks.csv").open('w', newline='') as out:
        writer = csv.DictWriter(out, fieldnames=['case', 'passed', 'expected'])
        writer.writeheader()
        writer.writerows({k: row[k] for k in writer.fieldnames} for row in ROWS)
    lines = [f"# Authentication fixture results: {RUN_ID}", '',
             f"Fixture checks: **{summary['passed']}/{summary['fixture_checks']} passed**.", '',
             "These checks validate the test fixture and independent clients. They do not show Hickory enforcement.", '',
             "| Check | Result | Expected |", "|---|---|---|"]
    lines += [f"| {r['case']} | {'PASS' if r['passed'] else 'FAIL'} | {r['expected']} |" for r in ROWS]
    lines += ['', '## Unchanged Grace branch', '',
              f"Policy load confirmed in logs: **{baseline_data['policy_load_logged']}**.", '',
              '| Endpoint | DNS answer | Outbound port 53 packets | Outbound port 853 packets |',
              '|---|---|---|---|']
    lines += [f"| {o['case']} | {o['answer_received']} | {o['plaintext_outbound_packets']} | {o['tls_outbound_packets']} |"
              for o in baseline_data['observations']]
    lines += ['', 'A successful answer with port 53 traffic despite the loaded required-DoT policy is an observed security gap.',
              'The TLS certificates are not tested by Hickory when it uses plaintext DNS.', '',
              '## Evidence', '', '- summary.json: complete results and commands',
              '- checks.csv: fixture test matrix', '- hickory-baseline.pcap: capture from the Hickory network namespace',
              '- capture-log.json: capture status and packet-drop counters',
              '- baseline-observations.json: measured baseline transport behavior',
              '- hickory-log.json and server-logs.json: resolver and authoritative logs',
              '- manifest.json and binary-sha256.json: image/certificate/binary identities', '',
              'No Hickory source edits, enforcement tests, issuance tests, or performance claims are part of this run.']
    (OUT / "RESULTS.md").write_text('\n'.join(lines) + '\n')
    print(f"\nResults: {OUT}", flush=True)
    print(f"Fixture checks: {summary['passed']}/{summary['fixture_checks']} passed", flush=True)
    if summary['failed']:
        raise SystemExit(1)


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        (OUT / "ERROR.txt").write_text(repr(exc) + '\n')
        print(f"ERROR: {exc}; partial evidence retained in {OUT}", flush=True)
        raise
