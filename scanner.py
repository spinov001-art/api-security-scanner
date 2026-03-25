#!/usr/bin/env python3
"""API Security Scanner — check deps, URLs, and IPs using free APIs"""

import requests
import argparse
import sys

def scan_pypi_deps(filepath):
    vulns_found = 0
    with open(filepath) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '==' not in line:
                continue
            package, version = line.split('==', 1)
            resp = requests.post('https://api.osv.dev/v1/query', json={
                'package': {'name': package.strip(), 'ecosystem': 'PyPI'},
                'version': version.strip()
            })
            vulns = resp.json().get('vulns', [])
            if vulns:
                vulns_found += len(vulns)
                print(f"⚠️  {package}=={version}: {len(vulns)} vulnerabilities")
                for v in vulns[:3]:
                    print(f"    [{v['id']}] {v.get('summary', '')[:80]}")
            else:
                print(f"✅ {package}=={version}: clean")
    return vulns_found

def check_url(url):
    resp = requests.post('https://urlhaus-api.abuse.ch/v1/url/', data={'url': url})
    data = resp.json()
    if data.get('query_status') == 'no_results':
        print(f"✅ {url} — clean")
    else:
        print(f"⚠️  {url} — {data.get('threat', 'flagged')}")

def scan_ip(ip):
    resp = requests.get(f'https://internetdb.shodan.io/{ip}')
    data = resp.json()
    print(f"IP: {ip} | Ports: {data.get('ports',[])} | Vulns: {data.get('vulns',[])}")

def main():
    parser = argparse.ArgumentParser(description='Security scanner using free APIs')
    parser.add_argument('--check-deps', help='Scan requirements.txt for vulns')
    parser.add_argument('--check-url', help='Check URL against malware DBs')
    parser.add_argument('--check-ip', help='Scan IP for open ports/vulns')
    args = parser.parse_args()
    
    if args.check_deps:
        total = scan_pypi_deps(args.check_deps)
        print(f"\nTotal: {total} vulnerabilities")
        sys.exit(1 if total > 0 else 0)
    elif args.check_url:
        check_url(args.check_url)
    elif args.check_ip:
        scan_ip(args.check_ip)
    else:
        parser.print_help()

if __name__ == '__main__':
    main()
