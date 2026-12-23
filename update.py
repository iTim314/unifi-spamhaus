
#!/usr/bin/env python3
"""Convert Spamhaus DROP JSON feeds into plain CIDR lists for UniFi."""
import ipaddress
import json
import os
import sys
import urllib.request

# (url, output file, IP version, minimum sane entry count, shortest sane prefix)
FEEDS = [
    ("https://www.spamhaus.org/drop/drop_v4.json", "spamhaus-v4.txt", 4, 500, 8),
    ("https://www.spamhaus.org/drop/drop_v6.json", "spamhaus-v6.txt", 6, 20, 16),
]


def build(url, version, minimum, shortest):
    req = urllib.request.Request(url, headers={"User-Agent": "drop-to-unifi/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        lines = resp.read().decode("utf-8").splitlines()

    nets = set()
    for line in lines:
        if not line.strip():
            continue
        record = json.loads(line)
        if "cidr" not in record:  # trailing metadata record
            continue
        net = ipaddress.ip_network(record["cidr"])
        # Never let a bad feed block private space or huge ranges
        if net.version != version or not net.is_global or net.prefixlen < shortest:
            raise ValueError(f"suspicious entry: {net}")
        nets.add(net)

    if len(nets) < minimum:
        raise ValueError(f"only {len(nets)} entries from {url}")
    return sorted(nets)


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else "."
    # Build both before writing, so a failure leaves the last good files alone
    results = [(out, build(url, ver, mn, sp)) for url, out, ver, mn, sp in FEEDS]
    for out, nets in results:
        path = os.path.join(outdir, out)
        tmp = path + ".tmp"
        with open(tmp, "w", newline="\n") as f:
            f.write("".join(f"{n}\n" for n in nets))
        os.chmod(tmp, 0o644)  # readable by the web server
        os.replace(tmp, path)  # atomic: UniFi never sees a partial file
        print(f"{path}: {len(nets)} networks")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        sys.exit(f"update failed: {exc}")
