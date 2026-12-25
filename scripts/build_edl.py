#!/usr/bin/env python3
"""Baut die EDLs aus sources/. Nur Python-Standardbibliothek."""
import argparse
import csv
import io
import ipaddress
import re
import sys
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC, OUT = ROOT / "sources", ROOT / "edl"
ASN_URL = ("https://media.githubusercontent.com/media/iplocate/"
           "ip-address-databases/main/ip-to-asn/ip-to-asn.csv.zip")
MAX_IP_ENTRIES = 15000   # Obergrenze, damit kleine Firewalls nicht ueberlaufen
MAX_SHRINK = 0.5         # Abbruch, wenn die Hoster-Liste um mehr als die Haelfte schrumpft
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def fail(msg):
    sys.exit(f"FEHLER: {msg}")


def read_list(name):
    for no, line in enumerate((SRC / name).read_text(encoding="utf-8").splitlines(), 1):
        value = line.split("#", 1)[0].strip()
        if value:
            yield no, value


def to_net(value, where):
    try:
        net = ipaddress.ip_network(value)
    except ValueError as exc:
        fail(f"{where}: {exc}")
    if net.version != 4:
        fail(f"{where}: {value} ist kein IPv4")
    return net


def load_protected():
    nets, domains = [], set()
    for no, value in read_list("never-block.txt"):
        if re.match(r"^[\d./]+$", value):
            nets.append(to_net(value, f"never-block.txt:{no}"))
        else:
            domains.add(value.lower())
    return nets, domains


def clean_nets(nets, protected, label):
    good = []
    for net in nets:
        if not net.is_global or net.prefixlen < 8:
            print(f"  {label}: {net} uebersprungen (nicht oeffentlich oder zu gross)")
        elif any(net.overlaps(p) for p in protected):
            print(f"  {label}: {net} uebersprungen (Schutzliste)")
        else:
            good.append(net)
    return list(ipaddress.collapse_addresses(good))


def fmt(net):
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def build_hoster(zip_path, protected):
    asns = set()
    for no, value in read_list("asn-block.txt"):
        if not value.isdigit():
            fail(f"asn-block.txt:{no}: '{value}' ist keine ASN")
        asns.add(value)
    if zip_path:
        data = Path(zip_path).read_bytes()
    else:
        with urllib.request.urlopen(ASN_URL, timeout=180) as resp:
            data = resp.read()
    found = {a: [] for a in asns}
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        name = next((n for n in zf.namelist() if n.endswith(".csv")), None)
        if not name:
            fail("keine CSV im Download")
        with zf.open(name) as raw:
            for row in csv.DictReader(io.TextIOWrapper(raw, encoding="utf-8")):
                if row["asn"] in found and ":" not in row["network"]:
                    found[row["asn"]].append(ipaddress.ip_network(row["network"]))
    for asn in sorted(asns, key=int):
        note = "" if found[asn] else "  <- keine Netze gefunden, ASN pruefen"
        print(f"  AS{asn}: {len(found[asn])} Netze{note}")
    return clean_nets([n for v in found.values() for n in v], protected, "hoster")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--zip", help="lokale ip-to-asn.csv.zip statt Download")
    ap.add_argument("--force", action="store_true", help="Schrumpf-Schutz abschalten")
    args = ap.parse_args()
    OUT.mkdir(exist_ok=True)
    nets, protected_domains = load_protected()

    hoster = [fmt(n) for n in build_hoster(args.zip, nets)]
    raw_ips = [to_net(v, f"ioc-ip.txt:{no}") for no, v in read_list("ioc-ip.txt")]
    ioc_ip = [fmt(n) for n in clean_nets(raw_ips, nets, "ioc-ip")]
    domains = set()
    for no, value in read_list("ioc-domain.txt"):
        value = value.lower().rstrip(".")
        if not DOMAIN_RE.match(value):
            fail(f"ioc-domain.txt:{no}: '{value}' ist keine gueltige Domain")
        if value in protected_domains:
            print(f"  ioc-domain: {value} uebersprungen (Schutzliste)")
        else:
            domains.add(value)

    if not hoster or not ioc_ip or not domains:
        fail("eine Liste waere leer, nichts geschrieben")
    if len(hoster) + len(ioc_ip) > MAX_IP_ENTRIES:
        fail(f"{len(hoster) + len(ioc_ip)} IP-Eintraege, erlaubt sind {MAX_IP_ENTRIES}")
    target = OUT / "hoster-ipv4.txt"
    if target.exists() and not args.force:
        old = len(target.read_text().split())
        if len(hoster) < old * (1 - MAX_SHRINK):
            fail(f"Hoster-Liste schrumpft von {old} auf {len(hoster)}, nichts geschrieben (--force)")

    outputs = {
        "hoster-ipv4.txt": hoster,
        "ioc-ip.txt": ioc_ip,
        "ioc-domain.txt": sorted(domains),
        "pihole-ioc.txt": [f"||{d}^" for d in sorted(domains)],
    }
    for name, lines in outputs.items():
        (OUT / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"{name}: {len(lines)} Eintraege")


if __name__ == "__main__":
    main()
