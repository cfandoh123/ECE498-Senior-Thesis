"""CoreDNS configuration text shared by fixture setup and the demo.

Keep this module free of certificate-generation dependencies: the demo reuses
existing certificates and should run with the Python standard library alone.
"""


def zone_text(zone, servers):
    """Render an authoritative test zone with NS records, usable glue and fixed marker
    answers.
    """
    rows = [f"$ORIGIN {zone}.", "$TTL 30",
            f"@ IN SOA {servers[0][0]}. hostmaster.{zone}. ( 1 60 30 3600 30 )"]
    rows += [f"@ IN NS {name}." for name, _ in servers]
    rows += [f"{name}. IN A {ip}" for name, ip in servers if name.endswith('.' + zone)]
    rows += ["probe IN A 192.0.2.20", "*.probes IN A 192.0.2.20",
             '@ IN CAA 0 issue "fixture-ca.invalid"', 'marker IN TXT "ece498-dot-fixture"']
    return '\n'.join(rows) + '\n'


def block(zone, tls=False):
    """Render a CoreDNS file-backed zone listener, optionally with its TLS certificate/key
    paths.
    """
    address = f"tls://{zone}:853" if tls else f"{zone}:53"
    tls_line = "    tls /certs/server.crt /certs/server.key\n" if tls else ""
    return (f"{address} {{\n    errors\n    log\n{tls_line}"
            f"    file /zones/db.{zone} {zone}\n}}\n")
