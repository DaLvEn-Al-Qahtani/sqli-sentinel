#!/usr/bin/env python3
"""sqli-sentinel: heuristic SQL-injection indicator scanner for authorized testing.

Uses error-based and boolean-based differential signals. It does NOT exploit or
extract data; it only flags parameters that behave like they may be injectable.
"""
import argparse
import re
import sys
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

SQL_ERRORS = [
    r"you have an error in your sql syntax",
    r"warning:\s+mysql",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\):",
    r"sqlite3?::",
    r"ora-\d{5}",
    r"microsoft ole db provider for sql server",
    r"odbc sql server driver",
    r"sqlstate\[",
    r"sqlite3?\.(operational|programming|integrity)error",
    r"near \".*\": syntax error",
    r"unrecognized token",
    r"sql error:",
]
ERR_RE = re.compile("|".join(SQL_ERRORS), re.IGNORECASE)


def fetch(url, timeout, ua):
    r = requests.get(url, timeout=timeout, headers={"User-Agent": ua})
    return r.text


def set_param(url, param, value):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [value]
    return urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))


def similarity(a, b):
    la, lb = len(a), len(b)
    if max(la, lb) == 0:
        return 1.0
    return 1 - abs(la - lb) / max(la, lb)


def test_param(url, param, base_val, timeout, ua):
    findings = []
    # Error-based: inject a single quote.
    err_url = set_param(url, param, base_val + "'")
    try:
        body = fetch(err_url, timeout, ua)
    except requests.RequestException as e:
        return [{"type": "error", "note": f"request failed: {e}"}]
    if ERR_RE.search(body):
        findings.append({"type": "error-based", "severity": "high",
                         "note": "Database error message triggered by a single quote"})
    # Boolean-based differential.
    try:
        true_body = fetch(set_param(url, param, base_val + "' AND '1'='1"), timeout, ua)
        false_body = fetch(set_param(url, param, base_val + "' AND '1'='2"), timeout, ua)
        base_body = fetch(set_param(url, param, base_val), timeout, ua)
    except requests.RequestException:
        return findings
    sim_tf = similarity(true_body, false_body)
    sim_tb = similarity(true_body, base_body)
    if sim_tb > 0.95 and sim_tf < 0.9:
        findings.append({"type": "boolean-based", "severity": "high",
                         "note": f"TRUE page matches baseline (~{sim_tb:.2f}) "
                                 f"but differs from FALSE page (~{sim_tf:.2f})"})
    return findings


def main():
    ap = argparse.ArgumentParser(description="Heuristic SQLi indicator scan (non-exploitative)")
    ap.add_argument("url", help="URL with query parameters")
    ap.add_argument("--timeout", type=int, default=10)
    ap.add_argument("--ua", default="sqli-sentinel/1.0")
    a = ap.parse_args()
    url = a.url if a.url.startswith("http") else "https://" + a.url
    qs = parse_qs(urlparse(url).query, keep_blank_values=True)
    if not qs:
        sys.exit("[!] No query parameters. Example: https://site/item?id=1")
    print(f"\n  Target: {url}\n")
    risky = False
    for param, vals in qs.items():
        res = test_param(url, param, vals[0] if vals else "1", a.timeout, a.ua)
        hits = [r for r in res if r.get("severity")]
        if hits:
            risky = True
            print(f"  [VULN] '{param}':")
            for h in hits:
                print(f"         - {h['type']}: {h['note']}")
        else:
            print(f"  [ OK ] '{param}' no injection indicators")
    print("\n  Note: heuristic only. Confirm manually before reporting.")
    sys.exit(1 if risky else 0)


if __name__ == "__main__":
    main()
