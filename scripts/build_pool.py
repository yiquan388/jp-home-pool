#!/usr/bin/env python3
"""Build a Japan-only Mihomo proxy-provider pool from VPN Gate public nodes.

Selection: JP, TCP only, public-vpn relays excluded, one node per IP,
ranked by ip-api tier (clean, then proxy-only, then unknown; hosting excluded)
and VPN Gate score. Output is a provider file containing only `proxies:`.
No user credentials are read or written.
"""
import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import sys
import urllib.request

OFFICIAL_URL = "https://www.vpngate.net/api/iphone/"
MIRROR_LATEST_URL = (
    "https://raw.githubusercontent.com/GeorgeXie2333/"
    "vpngate-list-mirror/main/latest.json"
)
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def fetch(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_csv(csv_path):
    if csv_path:
        return open(csv_path, "rb").read().decode("utf-8", "replace")
    try:
        text = fetch(OFFICIAL_URL).decode("utf-8", "replace")
        if "#HostName" in text:
            print("source: official VPN Gate HTTPS", file=sys.stderr)
            return text
        raise ValueError("official response missing CSV header")
    except Exception as exc:
        print(f"official fetch failed ({exc}); trying mirror", file=sys.stderr)
    latest = json.loads(fetch(MIRROR_LATEST_URL, timeout=30).decode("utf-8"))
    commit = latest["data_commit"]
    info = latest["files"]["data/vpngate.csv"]
    url = (
        "https://cdn.jsdelivr.net/gh/GeorgeXie2333/"
        f"vpngate-list-mirror@{commit}/data/vpngate.csv"
    )
    data = fetch(url)
    digest = hashlib.sha256(data).hexdigest()
    if digest != info["sha256"] or len(data) != info["bytes"]:
        raise SystemExit("mirror CSV hash/size mismatch; keeping old pool")
    print(f"source: mirror snapshot fetched_at={latest.get('fetched_at')}",
          file=sys.stderr)
    return data.decode("utf-8", "replace")


def parse_rows(raw):
    lines = [line for line in raw.splitlines()
             if line.strip() and not line.startswith("*")]
    lines = [line[1:] if line.startswith("#") else line for line in lines]
    rows = []
    for row in csv.DictReader(io.StringIO("\n".join(lines))):
        if row.get("CountryShort") != "JP":
            continue
        if row.get("HostName", "").startswith("public-vpn"):
            continue
        try:
            row["_score"] = int(row["Score"])
        except Exception:
            continue
        rows.append(row)
    rows.sort(key=lambda r: -r["_score"])
    seen, deduped = set(), []
    for row in rows:
        if row["IP"] in seen:
            continue
        seen.add(row["IP"])
        deduped.append(row)
    return deduped


def parse_ovpn(b64):
    cfg = base64.b64decode(b64).decode("utf-8", "replace")

    def block(tag):
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
        return m.group(1).strip() if m else None

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else 1194,
        "proto": proto.group(1).lower() if proto else "tcp",
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"),
        "cert": block("cert"),
        "key": block("key"),
    }


def ip_check(ips):
    """Return ip -> verdict dict or None. Failure degrades to score order."""
    if os.environ.get("VPNGATE_IP_CHECK", "1") == "0":
        return {ip: None for ip in ips}
    try:
        body = json.dumps([{"query": ip} for ip in ips]).encode()
        req = urllib.request.Request(
            "http://ip-api.com/batch?fields=query,status,proxy,hosting",
            data=body,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=25) as resp:
            data = json.loads(resp.read().decode("utf-8", "replace"))
        out = {ip: None for ip in ips}
        for item in data:
            if item.get("status") == "success" and item.get("query") in out:
                out[item["query"]] = {
                    "proxy": bool(item.get("proxy")),
                    "hosting": bool(item.get("hosting")),
                }
        return out
    except Exception as exc:
        print(f"ip-api check failed ({exc}); ranking by score", file=sys.stderr)
        return {ip: None for ip in ips}


def clean_name(host):
    name = re.sub(r"[^A-Za-z0-9._-]", "-", host or "node")
    name = re.sub(r"-{2,}", "-", name).strip("-._")[:24].strip("-._")
    return name or "node"


def indent(text, spaces):
    pad = " " * spaces
    return "\n".join(pad + line for line in text.splitlines())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", default=None)
    ap.add_argument("--out", default="pool.yaml")
    ap.add_argument("--top-n", type=int, default=10)
    args = ap.parse_args()

    rows = parse_rows(fetch_csv(args.csv))
    candidates = []
    for row in rows:
        try:
            ovpn = parse_ovpn(row["OpenVPN_ConfigData_Base64"])
        except Exception:
            continue
        if ovpn["proto"] != "tcp" or not ovpn["server"] or not ovpn["ca"]:
            continue
        if not all(TOKEN_RE.match(str(ovpn[k]))
                   for k in ("server", "cipher", "auth")):
            continue
        candidates.append((row, ovpn))
        if len(candidates) >= 24:
            break

    verdicts = ip_check([row["IP"] for row, _ in candidates])

    def tier(item):
        verdict = verdicts.get(item[0]["IP"])
        if verdict is None:
            return 2
        if verdict["hosting"]:
            return 3
        return 1 if verdict["proxy"] else 0

    ordered = [item for item in sorted(
        candidates, key=lambda x: (tier(x), -x[0]["_score"])) if tier(item) < 3]
    selected = ordered[:args.top_n]
    if len(selected) < 3:
        print("too few usable JP nodes; keeping old pool", file=sys.stderr)
        return 1

    blocks = []
    for i, (row, ovpn) in enumerate(selected, 1):
        suffix = hashlib.sha1(
            f"{row['IP']}|{row['HostName']}".encode()).hexdigest()[:4]
        name = f"JP-{i:02d}-{clean_name(row['HostName'])}-{suffix}"
        lines = [
            f'  - name: "{name}"',
            "    type: openvpn",
            f"    server: {ovpn['server']}",
            f"    port: {ovpn['port']}",
            "    proto: tcp",
            "    udp: false",
            '    username: "vpn"',
            '    password: "vpn"',
            f"    cipher: {ovpn['cipher']}",
            f"    data-ciphers: [{ovpn['cipher']}]",
            f"    data-ciphers-fallback: {ovpn['cipher']}",
            f"    auth: {ovpn['auth']}",
            '    comp-lzo: "no"',
            "    ca: |",
            indent(ovpn["ca"], 6),
        ]
        if ovpn["cert"]:
            lines += ["    cert: |", indent(ovpn["cert"], 6)]
        if ovpn["key"]:
            lines += ["    key: |", indent(ovpn["key"], 6)]
        blocks.append("\n".join(lines))
        print(name, row["IP"], "tier", tier((row, ovpn)),
              "score", row["_score"], file=sys.stderr)

    text = ("# Japan residential pool provider "
            "(auto-generated; public VPN Gate volunteer nodes)\n"
            "proxies:\n" + "\n".join(blocks) + "\n")
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.replace(tmp, args.out)
    print(json.dumps({"nodes": len(blocks), "out": args.out}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
