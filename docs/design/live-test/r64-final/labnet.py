#!/usr/bin/env python3
"""The lab's outside world, inside the machine aa-net only.

  labnet.py zone DIR     make DIR/root.zone (signed with keys made here), DIR/root.key (its trust anchor)
  labnet.py units DIR ADDRESS...   NSD for the zone and a file server for the package repository, as services
                         (every address by name: a wildcard socket would answer from another address than the one asked)

One signed zone is the whole DNS of the lab: the root itself. It holds the names the agent's own proof asks for (a correctly signed one, and one
whose signature is broken on purpose) and one name that exists nowhere else, which shows that an answer came from here.
"""
import base64
import datetime
import pathlib
import subprocess
import sys

GOOD = ("cloudflare.com.", "nlnetlabs.nl.", "example.com.", "signed.lab.")
BROKEN = "dnssec-failed.org."


def zone(d):
    import dns.dnssec
    import dns.name
    import dns.rdatatype
    import dns.zone
    from cryptography.hazmat.primitives.asymmetric import ec
    d.mkdir(parents=True, exist_ok=True)
    text = ["$ORIGIN .", "$TTL 3600", ". IN SOA a.root-servers.net. lab.invalid. 1 1800 900 604800 60", ". IN NS a.root-servers.net.",
            "a.root-servers.net. IN A 198.41.0.4", "a.root-servers.net. IN AAAA 2001:503:ba3e::2:30"]
    for i, n in enumerate((*GOOD, BROKEN)):
        text += [f"{n} IN A 192.0.2.{77 + i}", f"www.{n} IN A 192.0.2.{77 + i}"]
    z = dns.zone.from_text("\n".join(text) + "\n", origin=".", relativize=False)
    keys = []
    for flags in (257, 256):
        k = ec.generate_private_key(ec.SECP256R1())
        keys.append((k, dns.dnssec.make_dnskey(k.public_key(), dns.dnssec.Algorithm.ECDSAP256SHA256, flags=flags)))
    now = datetime.datetime.now(datetime.timezone.utc)
    with z.writer() as txn:
        dns.dnssec.sign_zone(z, txn, keys=keys, inception=now - datetime.timedelta(days=2), expiration=now + datetime.timedelta(days=60), add_dnskey=True, dnskey_ttl=3600)
    out = []
    for line in z.to_text(relativize=False).splitlines():
        p = line.split()
        if len(p) > 12 and p[0] == BROKEN and p[3] == "RRSIG" and p[4] == "A":
            line = " ".join(p[:12] + [base64.b64encode(base64.b64decode("".join(p[12:]))[::-1]).decode()])       # a signature that cannot be right
        out.append(line)
    (d / "root.zone").write_text("\n".join(out) + "\n")
    ksk = keys[0][1]
    (d / "root.key").write_text(f". 172800 IN DNSKEY {ksk.to_text()}\n")
    print("lab root zone:", len(out), "records; key tag", dns.dnssec.key_id(ksk))


def units(d, *addresses):
    s = pathlib.Path("/etc/systemd/system")
    pathlib.Path("/etc/nsd/nsd.conf").write_text(f"""server:
    username: nsd
    hide-version: yes
    zonesdir: "{d}"
    database: ""
    ip-freebind: yes
{chr(10).join('    interface: ' + a for a in addresses)}
remote-control:
    control-enable: no
zone:
    name: "."
    zonefile: "root.zone"
""")
    (s / "lab-files.service").write_text(f"[Unit]\nAfter=lab-net.service\n[Service]\nExecStart=/usr/bin/python3 -m http.server 80 --bind 10.77.0.53 --directory {d}/repo\nRestart=always\n[Install]\nWantedBy=multi-user.target\n")
    w = s / "multi-user.target.wants"
    w.mkdir(exist_ok=True)
    for u, t in (("lab-files.service", s / "lab-files.service"), ("nsd.service", "/usr/lib/systemd/system/nsd.service")):
        (w / u).unlink(missing_ok=True)
        (w / u).symlink_to(t)
    subprocess.run(["nsd-checkconf", "/etc/nsd/nsd.conf"], check=True)


if __name__ == "__main__":
    {"zone": zone, "units": units}[sys.argv[1]](pathlib.Path(sys.argv[2]), *sys.argv[3:])
