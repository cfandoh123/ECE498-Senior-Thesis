#!/usr/bin/env python3
"""Generate an isolated authoritative-DoT fixture; never edit Hickory source."""
import argparse
import hashlib
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

BASE = Path(__file__).resolve().parent
RUNTIME = BASE / "runtime"
PREFIX = "172.31.98"
CASES = [
    ("valid", 53, 19531, 18531, "accept"),
    ("wrong-name", 54, 19532, 18532, "hostname"),
    ("untrusted", 55, 19533, 18533, "issuer"),
    ("expired", 56, 19534, 18534, "expired"),
    ("secondary", 57, 19535, 18535, "accept"),
    ("plaintext", 58, 19536, 18536, "no_tls"),
]


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def save(path, text, private=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if private:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as out:
            out.write(text)
        path.chmod(0o600)
    else:
        path.write_text(text, encoding="utf-8")


def new_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def pem_key(key):
    return key.private_bytes(serialization.Encoding.PEM,
                             serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode()


def pem_cert(cert):
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def authority(label, now):
    key = new_key()
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, label)])
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=30))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(x509.KeyUsage(False, False, False, False, False,
                                         True, True, False, False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
            .sign(key, hashes.SHA256()))
    return key, cert


def certificate(name, issuer_key, issuer_cert, now, expired=False):
    key = new_key()
    cert = (x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(issuer_cert.subject).public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=3 if expired else 1))
            .not_valid_after(now - timedelta(days=1) if expired else now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
            .add_extension(x509.KeyUsage(True, False, True, False, False,
                                         False, False, False, False), True)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(
                issuer_key.public_key()), False)
            .sign(issuer_key, hashes.SHA256()))
    return key, cert


def zone_text(zone, servers):
    rows = [f"$ORIGIN {zone}.", "$TTL 30",
            f"@ IN SOA {servers[0][0]}. hostmaster.{zone}. ( 1 60 30 3600 30 )"]
    rows += [f"@ IN NS {name}." for name, _ in servers]
    rows += [f"{name}. IN A {ip}" for name, ip in servers if name.endswith('.' + zone)]
    rows += ["probe IN A 192.0.2.20", "*.probes IN A 192.0.2.20",
             '@ IN CAA 0 issue "fixture-ca.invalid"', 'marker IN TXT "ece498-dot-fixture"']
    return '\n'.join(rows) + '\n'


def block(zone, tls=False):
    address = f"tls://{zone}:853" if tls else f"{zone}:53"
    tls_line = "    tls /certs/server.crt /certs/server.key\n" if tls else ""
    return (f"{address} {{\n    errors\n    log\n{tls_line}"
            f"    file /zones/db.{zone} {zone}\n}}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="check an existing fixture without regenerating keys")
    args = parser.parse_args()
    if (RUNTIME / "manifest.json").exists():
        if args.check:
            data = json.loads((RUNTIME / "manifest.json").read_text())
            print(f"Existing fixture: {data['created_utc']}; {len(data['endpoints'])} endpoints")
            return
        raise SystemExit("Fixture already exists. Reuse it; do not overwrite its certificates or evidence.")
    if args.check:
        raise SystemExit("No initialized fixture found.")

    coredns = run("docker", "image", "inspect", "coredns/coredns:latest", "--format", "{{.Id}}")
    hickory = run("docker", "image", "inspect", "ece498-hickory:grace-c8dcdf866", "--format", "{{.Id}}")
    capture = run("docker", "image", "inspect", "ece498-dot-capture:local", "--format", "{{.Id}}")
    intended = ipaddress.ip_network(f"{PREFIX}.0/24")
    for network_id in run("docker", "network", "ls", "-q").splitlines():
        network = json.loads(run("docker", "network", "inspect", network_id))[0]
        for conf in network.get("IPAM", {}).get("Config", []) or []:
            if conf.get("Subnet") and intended.overlaps(ipaddress.ip_network(conf['Subnet'])):
                raise SystemExit(f"Refusing overlapping network: {network['Name']} {conf['Subnet']}")

    now = datetime.now(timezone.utc)
    trusted_key, trusted = authority("ECE498 Fixture Trusted CA", now)
    rogue_key, rogue = authority("ECE498 Fixture Untrusted CA", now)
    for label, key, cert in [("trusted", trusted_key, trusted), ("rogue", rogue_key, rogue)]:
        save(RUNTIME / "pki" / "ca" / f"{label}-ca.pem", pem_cert(cert))
        save(RUNTIME / "pki" / "private" / f"{label}-ca.key", pem_key(key), True)

    services, endpoints, policy_servers = {}, [], []
    def service(name, octet, corefile, extra_volumes=(), ports=()):
        return {
            "image": coredns, "pull_policy": "never", "user": "0:0",
            "command": ["-conf", "/etc/coredns/Corefile"],
            "volumes": [f"{corefile}:/etc/coredns/Corefile:ro",
                        f"{RUNTIME / 'zones'}:/zones:ro", *extra_volumes],
            "ports": list(ports),
            "networks": {"fixture": {"ipv4_address": f"{PREFIX}.{octet}"}},
        }

    for name, octet, dns_port, tls_port, expected in CASES:
        zone, tls_name = f"{name}.test", f"ns.{name}.test"
        cert_name = "unexpected.test" if name == "wrong-name" else tls_name
        issuer_key, issuer_cert = (rogue_key, rogue) if name == "untrusted" else (trusted_key, trusted)
        key, cert = certificate(cert_name, issuer_key, issuer_cert, now, name == "expired")
        certdir = RUNTIME / "pki" / name
        save(certdir / "server.crt", pem_cert(cert))
        save(certdir / "server.key", pem_key(key), True)
        save(RUNTIME / "zones" / f"db.{zone}", zone_text(zone, [(tls_name, f"{PREFIX}.{octet}")]))
        zones = [zone]
        if name in ("valid", "secondary"):
            zones.append("multi.test")
        if name in ("valid", "plaintext"):
            zones.append("mixed.test")
        core = ''.join(block(z) for z in zones)
        if name != "plaintext":
            core += ''.join(block(z, tls=True) for z in zones)
        corefile = RUNTIME / "config" / name / "Corefile"
        save(corefile, core)
        services[f"auth-{name}"] = service(name, octet, corefile,
            [f"{certdir}:/certs:ro"],
            [f"127.0.0.1:{dns_port}:53/udp", f"127.0.0.1:{dns_port}:53/tcp",
             f"127.0.0.1:{tls_port}:853/tcp"])
        endpoints.append({"case": name, "zone": zone, "tls_name": tls_name,
                          "ip": f"{PREFIX}.{octet}", "dns_port": dns_port,
                          "tls_port": tls_port, "expected": expected,
                          "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex(),
                          "not_after": cert.not_valid_after_utc.isoformat()})
        policy_servers.append({"name": tls_name + '.', "address": f"{PREFIX}.{octet}",
                               "protocol": "dot", "trust_anchor": pem_cert(trusted),
                               "comment": f"fixture case: {name}"})

    for zone, ns in [("multi.test", [("ns.valid.test", f"{PREFIX}.53"), ("ns.secondary.test", f"{PREFIX}.57")]),
                     ("mixed.test", [("ns.valid.test", f"{PREFIX}.53"), ("ns.plaintext.test", f"{PREFIX}.58")])]:
        save(RUNTIME / "zones" / f"db.{zone}", zone_text(zone, ns))

    root = (f"$ORIGIN .\n$TTL 30\n@ IN SOA a.root.test. hostmaster.root.test. (1 60 30 3600 30)\n"
            f"@ IN NS a.root.test.\na.root.test. IN A {PREFIX}.40\n"
            f"test. IN NS ns.test.\nns.test. IN A {PREFIX}.41\n")
    tld = (f"$ORIGIN test.\n$TTL 30\n@ IN SOA ns.test. hostmaster.test. (1 60 30 3600 30)\n"
           f"@ IN NS ns.test.\nns IN A {PREFIX}.41\n")
    for ep in endpoints:
        tld += f"{ep['zone']}. IN NS {ep['tls_name']}.\n{ep['tls_name']}. IN A {ep['ip']}\n"
    for zone, names in [("multi.test", ["ns.valid.test", "ns.secondary.test"]),
                        ("mixed.test", ["ns.valid.test", "ns.plaintext.test"])]:
        tld += ''.join(f"{zone}. IN NS {name}.\n" for name in names)
    save(RUNTIME / "zones" / "db.root", root)
    save(RUNTIME / "zones" / "db.test", tld)
    for name, zone, filename, octet in [("root", ".", "root", 40), ("tld", "test", "test", 41)]:
        corefile = RUNTIME / "config" / name / "Corefile"
        save(corefile, f"{zone}:53 {{\n    errors\n    log\n    file /zones/db.{filename} {zone}\n}}\n")
        services[name] = service(name, octet, corefile)

    hdir = RUNTIME / "hickory"
    save(hdir / "root.hints", f". 3600 IN NS a.root.test.\na.root.test. 3600 IN A {PREFIX}.40\n")
    save(hdir / "servers.json", json.dumps({"servers": policy_servers}, indent=2) + '\n')
    allow = ', '.join(json.dumps(f"{PREFIX}.{ip}/32") for ip in [40, 41, 53, 54, 55, 56, 57, 58])
    save(hdir / "hickory.toml", f'''listen_addrs_ipv4 = ["0.0.0.0"]
listen_addrs_ipv6 = []
listen_port = 5300
disable_tls = true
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
allow_server = [{allow}]
ns_cache_size = 1024
response_cache_size = 4096
recursion_limit = 24
ns_recursion_limit = 24
''')
    services["hickory"] = {
        "image": hickory, "pull_policy": "never",
        "command": ["--config", "/etc/hickory/hickory.toml", "--workers", "2"],
        "environment": {"RUST_LOG": "info,hickory_resolver::recursor=debug"},
        "volumes": [f"{hdir}:/etc/hickory:ro"],
        "ports": ["127.0.0.1:19530:5300/udp", "127.0.0.1:19530:5300/tcp"],
        "networks": {"fixture": {"ipv4_address": f"{PREFIX}.30"}},
    }
    compose = {"name": "ece498-auth-fixture", "services": services,
               "networks": {"fixture": {"driver": "bridge",
                 "ipam": {"config": [{"subnet": f"{PREFIX}.0/24"}]}}}}
    save(RUNTIME / "compose.json", json.dumps(compose, indent=2) + '\n')
    manifest = {"created_utc": now.isoformat(), "project": compose["name"],
                "images": {"coredns": coredns, "hickory": hickory, "capture": capture},
                "hickory_source_commit": "c8dcdf866aa76dc21adeadb56f9428e366bf09bb",
                "network": f"{PREFIX}.0/24", "endpoints": endpoints,
                "trusted_ca_sha256": trusted.fingerprint(hashes.SHA256()).hex(),
                "claim": "Fixture and unchanged-branch observation; enforcement is not implemented."}
    save(RUNTIME / "manifest.json", json.dumps(manifest, indent=2) + '\n')
    print(f"Generated {len(endpoints)} endpoints in {RUNTIME}")
    print("Private keys remain in runtime/pki; do not commit or include them in reports.")


if __name__ == "__main__":
    main()
