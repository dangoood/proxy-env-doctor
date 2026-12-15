#!/usr/bin/env python3
"""proxy-env-doctor: inspect proxy environment variables, zero dependencies.

Checks HTTP(S)_PROXY / ALL_PROXY / NO_PROXY for common mistakes:
missing scheme, embedded credentials, upper/lowercase conflicts,
and whether a given host would bypass the proxy via NO_PROXY.
"""
import argparse
import ipaddress
import os
import sys
from urllib.parse import urlparse

KEYS = ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
        "http_proxy", "https_proxy", "all_proxy", "no_proxy"]
SCHEMES = {"http", "https", "socks5", "socks5h", "socks4"}


def redact(url):
    p = urlparse(url)
    if p.password:
        netloc = f"{p.username or ''}:***@{p.hostname or ''}"
        if p.port:
            netloc += f":{p.port}"
        return p._replace(netloc=netloc).geturl()
    return url


def check_value(key, value):
    issues = []
    if key.lower() == "no_proxy":
        for entry in value.split(","):
            entry = entry.strip()
            if entry and "://" in entry:
                issues.append(f"{key}: entry {entry!r} should be a bare host, not a URL")
        return issues
    p = urlparse(value)
    if p.scheme not in SCHEMES:
        issues.append(f"{key}: scheme {p.scheme or '(none)'!r} is unusual; expected one of {sorted(SCHEMES)}")
    if not p.hostname:
        issues.append(f"{key}: no hostname parsed from {redact(value)!r}")
    if p.password:
        issues.append(f"{key}: contains a plaintext password (shown redacted: {redact(value)})")
    try:
        _ = p.port
    except ValueError:
        issues.append(f"{key}: invalid port in {redact(value)!r}")
    return issues


def bypassed(host, no_proxy):
    host = host.lower().strip(".")
    for entry in (no_proxy or "").split(","):
        entry = entry.strip().lower()
        if not entry:
            continue
        if entry == "*":
            return True
        if "/" in entry:  # CIDR
            try:
                if ipaddress.ip_address(host) in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                pass
            continue
        entry = entry.lstrip(".")
        if host == entry or host.endswith("." + entry):
            return True
    return False


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--host", help="also report whether this host bypasses the proxy")
    args = ap.parse_args(argv)

    found = {k: os.environ[k] for k in KEYS if os.environ.get(k)}
    if not found:
        print("No proxy environment variables are set.")
        return 0
    for k, v in found.items():
        print(f"{k}={redact(v) if k.lower() != 'no_proxy' else v}")

    issues = []
    for upper in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        lower = upper.lower()
        if upper in found and lower in found and found[upper] != found[lower]:
            issues.append(f"{upper} and {lower} disagree; tools pick one unpredictably")
    for k, v in found.items():
        issues += check_value(k, v)

    if args.host:
        no_proxy = found.get("NO_PROXY") or found.get("no_proxy") or ""
        verdict = "bypasses the proxy (direct)" if bypassed(args.host, no_proxy) else "goes through the proxy"
        print(f"\n{args.host}: {verdict}")

    if issues:
        print("\nIssues:")
        for i in issues:
            print(f"  - {i}")
        return 1
    print("\nNo issues found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
