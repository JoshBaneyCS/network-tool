import argparse
import asyncio
import csv
import json
import os
import re
import socket
import ssl
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

import dns.resolver
import dns.query
import dns.zone
import httpx
import tldextract
from cryptography import x509
from cryptography.hazmat.backends import default_backend

DEFAULT_PORTS = [80, 443]
COMMON_WORDLIST_LIMIT = 5000  # safety cap if a huge list is provided
HTTP_TIMEOUT = 10.0
DNS_TIMEOUT = 5.0
TLS_TIMEOUT = 10.0
CONNECT_TIMEOUT = 5.0

SECURITY_HEADER_SET = [
    "Strict-Transport-Security",
    "Content-Security-Policy",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy",
]

COMMON_DKIM_SELECTORS = ["default", "selector1", "selector2", "s1", "s2", "google", "mail", "mx"]


def uniq(seq):
    return list(dict.fromkeys(seq))


def safe_filename(s: str) -> str:
    return re.sub(r"[^\w\-.]+", "_", s)


async def fetch_crtsh_subdomains(domain: str) -> Set[str]:
    """
    Query crt.sh JSON endpoint for subdomains of the given domain. No API key required.
    """
    url = f"https://crt.sh/?q=%25.{domain}&output=json"
    subdomains: Set[str] = set()
    async with httpx.AsyncClient(timeout=HTTP_TIMEOUT) as client:
        try:
            r = await client.get(url)
            if r.status_code == 200:
                try:
                    data = r.json()
                    for entry in data:
                        name = entry.get("name_value", "")
                        # name_value can be multiline with SANs; split and normalize
                        for n in name.splitlines():
                            n = n.strip().lower().rstrip(".")
                            if n.endswith("." + domain) or n == domain:
                                subdomains.add(n)
                except Exception:
                    pass
        except Exception:
            pass
    return subdomains


def dns_query(domain: str, rtype: str) -> List[str]:
    answers = []
    try:
        res = dns.resolver.Resolver()
        res.lifetime = DNS_TIMEOUT
        res.timeout = DNS_TIMEOUT
        a = res.resolve(domain, rtype, raise_on_no_answer=False)
        if a.rrset:
            for rr in a:
                answers.append(rr.to_text())
    except Exception:
        pass
    return answers


def dns_zone_transfer(domain: str) -> List[str]:
    """
    Attempts AXFR against each NS. Returns discovered names (RR owner names).
    """
    names = []
    try:
        ns_records = dns_query(domain, "NS")
        for ns in ns_records:
            ns_host = ns.strip().rstrip(".")
            try:
                # get NS IP
                ns_ips = []
                for t in ("A", "AAAA"):
                    for ip in dns_query(ns_host, t):
                        ns_ips.append(ip.split()[0])
                for ip in ns_ips:
                    try:
                        xfr = dns.query.xfr(where=ip, zone=domain, timeout=DNS_TIMEOUT, lifetime=DNS_TIMEOUT)
                        zone = dns.zone.from_xfr(xfr)
                        if zone:
                            for name, node in zone.nodes.items():
                                fqdn = f"{name}.{domain}".strip(".")
                                names.append(fqdn.lower())
                    except Exception:
                        continue
            except Exception:
                continue
    except Exception:
        pass
    return uniq(names)


def parse_cert_pem(pem_bytes: bytes) -> Optional[x509.Certificate]:
    try:
        return x509.load_pem_x509_certificate(pem_bytes, backend=default_backend())
    except Exception:
        return None


async def fetch_tls_cert(host: str, port: int = 443) -> Optional[Dict]:
    """
    Fetch the leaf certificate via TLS and parse basic attributes.
    """
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: _blocking_fetch_cert(host, port))


def _blocking_fetch_cert(host: str, port: int) -> Optional[Dict]:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=CONNECT_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                der = ssock.getpeercert(binary_form=True)
        cert = x509.load_der_x509_certificate(der, backend=default_backend())
        subject = ", ".join([f"{n.oid._name}={n.value}" for n in cert.subject])
        issuer = ", ".join([f"{n.oid._name}={n.value}" for n in cert.issuer])
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = san.value.get_values_for_type(x509.DNSName)
        except Exception:
            sans = []
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        days_left = (not_after - datetime.now(timezone.utc)).days
        return {
            "host": host,
            "port": port,
            "subject": subject,
            "issuer": issuer,
            "sans": sans,
            "not_before": not_before.isoformat(),
            "not_after": not_after.isoformat(),
            "days_to_expiry": days_left,
            "serial_number": hex(cert.serial_number),
            "signature_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
            "version": str(cert.version.name) if cert.version else None,
        }
    except Exception:
        return None


async def http_probe(client: httpx.AsyncClient, url: str) -> Dict:
    result = {
        "url": url,
        "ok": False,
        "status": None,
        "final_url": None,
        "headers": {},
        "cookies": {},
        "security_headers_present": {},
        "robots_txt": None,
        "sitemap_xml": None,
        "security_txt": None,
        "server": None,
        "x_powered_by": None,
    }
    try:
        r = await client.get(url, follow_redirects=True)
        result["ok"] = True
        result["status"] = r.status_code
        result["final_url"] = str(r.url)
        # headers to dict (case-insensitive)
        result["headers"] = {k: v for k, v in r.headers.items()}
        result["cookies"] = {k: v for k, v in r.cookies.items()}
        result["server"] = r.headers.get("Server")
        result["x_powered_by"] = r.headers.get("X-Powered-By")
        # security headers presence
        for h in SECURITY_HEADER_SET:
            result["security_headers_present"][h] = h in r.headers

        # fetch robots.txt / sitemap.xml / .well-known/security.txt (best-effort)
        base = str(r.url)
        base_root = f"{r.url.scheme}://{r.url.host}"
        async def get_text(path: str) -> Optional[str]:
            try:
                rr = await client.get(base_root + path, follow_redirects=True)
                if rr.status_code == 200 and rr.headers.get("content-type", "").startswith("text"):
                    return rr.text[:100000]  # cap to 100k chars
            except Exception:
                pass
            return None

        result["robots_txt"] = await get_text("/robots.txt")
        result["sitemap_xml"] = await get_text("/sitemap.xml")
        # security.txt may be at /.well-known/security.txt per RFC 9116
        sec_txt = await get_text("/.well-known/security.txt")
        if not sec_txt:
            sec_txt = await get_text("/security.txt")
        result["security_txt"] = sec_txt

    except Exception as e:
        result["ok"] = False
    return result


def build_urls_for_host(host: str, ports: List[int]) -> List[str]:
    urls = []
    for p in ports:
        if p == 443:
            urls.append(f"https://{host}")
        elif p == 80:
            urls.append(f"http://{host}")
        else:
            # assume http on non-standard ports; try both if you want more coverage
            urls.append(f"http://{host}:{p}")
    return urls


async def resolve_host_ips(host: str) -> Dict[str, List[str]]:
    return {
        "A": dns_query(host, "A"),
        "AAAA": dns_query(host, "AAAA"),
    }


async def gather_dns(domain: str, include_dkim: bool) -> Dict[str, Dict[str, List[str]]]:
    records = {}
    for rtype in ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA"]:
        records[rtype] = dns_query(domain, rtype)
    # DMARC
    records["DMARC"] = dns_query(f"_dmarc.{domain}", "TXT")
    # DKIM (optional)
    if include_dkim:
        dkim = {}
        for sel in COMMON_DKIM_SELECTORS:
            d = dns_query(f"{sel}._domainkey.{domain}", "TXT")
            if d:
                dkim[sel] = d
        records["DKIM"] = dkim
    return records


async def brute_force_subdomains(domain: str, wordlist_path: str, concurrency: int) -> Set[str]:
    sem = asyncio.Semaphore(concurrency)
    found: Set[str] = set()

    async def try_name(name: str):
        fqdn = f"{name.strip().lower()}.{domain}"
        async with sem:
            # try A or AAAA to see if it resolves
            a = dns_query(fqdn, "A")
            aaaa = dns_query(fqdn, "AAAA")
            if a or aaaa:
                found.add(fqdn)

    # read and cap
    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        words = [w.strip() for w in f if w.strip() and not w.startswith("#")]
    if len(words) > COMMON_WORDLIST_LIMIT:
        words = words[:COMMON_WORDLIST_LIMIT]

    await asyncio.gather(*[try_name(w) for w in words])
    return found


async def main():
    parser = argparse.ArgumentParser(description="External perimeter recon (DNS + HTTP/TLS)")
    parser.add_argument("--domain", required=True, help="Root domain to assess (e.g., example.com)")
    parser.add_argument("--ports", default="80,443", help="Comma-separated ports to probe (default: 80,443)")
    parser.add_argument("--concurrency", type=int, default=30, help="Concurrent tasks (default: 30)")
    parser.add_argument("--wordlist", help="Optional subdomain wordlist for brute-force")
    parser.add_argument("--no-crtsh", action="store_true", help="Skip crt.sh subdomain enumeration")
    parser.add_argument("--include-dkim", action="store_true", help="Also check common DKIM selectors")
    parser.add_argument("--out", default="recon_out", help="Output directory")
    args = parser.parse_args()

    domain = args.domain.strip().lower().rstrip(".")
    ports = sorted({int(p) for p in args.ports.split(",") if p.strip().isdigit()})
    outdir = args.out
    os.makedirs(outdir, exist_ok=True)

    # Normalize domain
    ext = tldextract.extract(domain)
    if not ext.registered_domain:
        print(f"[!] '{domain}' does not look like a registrable domain.")
        return
    root_domain = ext.registered_domain

    report = {
        "meta": {
            "domain": root_domain,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "ports": ports,
            "concurrency": args.concurrency,
        },
        "dns": {},
        "zone_transfer_names": [],
        "subdomains": [],
        "hosts": {},         # host -> {"A":[], "AAAA":[]}
        "endpoints": [],     # list of HTTP probe results
        "certificates": [],  # list of cert dicts
    }

    print(f"[*] DNS sweep for {root_domain} ...")
    report["dns"] = await gather_dns(root_domain, include_dkim=args.include_dkim)

    print("[*] Attempting zone transfer (AXFR) …")
    zt_names = dns_zone_transfer(root_domain)
    report["zone_transfer_names"] = uniq(zt_names)

    discovered: Set[str] = set([root_domain])

    for rec in report["dns"].get("NS", []):
        ns = rec.strip().rstrip(".")
        if ns.endswith("." + root_domain) or ns == root_domain:
            discovered.add(ns.lower())
    for rec in report["dns"].get("MX", []):
        # MX format: "priority host."
        parts = rec.split()
        if len(parts) >= 2:
            mxh = parts[-1].rstrip(".").lower()
            if mxh.endswith("." + root_domain) or mxh == root_domain:
                discovered.add(mxh)

    if report["zone_transfer_names"]:
        for n in report["zone_transfer_names"]:
            if n.endswith("." + root_domain) or n == root_domain:
                discovered.add(n)

    if not args.no_crtsh:
        print("[*] Enumerating from crt.sh (CT logs) …")
        crt_names = await fetch_crtsh_subdomains(root_domain)
        for n in crt_names:
            if n.endswith("." + root_domain) or n == root_domain:
                discovered.add(n)

    if args.wordlist:
        print("[*] Brute-forcing subdomains (capped) …")
        bf = await brute_force_subdomains(root_domain, args.wordlist, args.concurrency)
        discovered.update(bf)

    # Resolve IPs for all discovered names
    print("[*] Resolving IPs for discovered names …")
    sem = asyncio.Semaphore(args.concurrency)
    async def resolve_and_store(name: str):
        async with sem:
            ips = await resolve_host_ips(name)
            if ips["A"] or ips["AAAA"] or name == root_domain:
                report["hosts"][name] = ips

    await asyncio.gather(*[resolve_and_store(h) for h in sorted(discovered)])

    # Build endpoint URLs and probe them
    all_hosts = sorted(report["hosts"].keys())
    target_urls = []
    for h in all_hosts:
        target_urls.extend(build_urls_for_host(h, ports))
    target_urls = uniq(target_urls)

    print(f"[*] Probing {len(target_urls)} endpoints …")
    endpoints: List[Dict] = []
    certs: List[Dict] = []

    limits = httpx.Limits(max_keepalive_connections=args.concurrency, max_connections=args.concurrency)
    async with httpx.AsyncClient(timeout=httpx.Timeout(HTTP_TIMEOUT),
                                 limits=limits,
                                 headers={"User-Agent": "perimeter-recon/1.0 (+https://example.org)"},
                                 verify=True) as client:
        # HTTP probes
        async def probe_url(u: str):
            async with sem:
                ep = await http_probe(client, u)
                endpoints.append(ep)

        await asyncio.gather(*[probe_url(u) for u in target_urls])

    # TLS certs 
    https_hosts: Set[Tuple[str, int]] = set()
    for u in target_urls:
        if u.startswith("https://"):
            host = u.split("://", 1)[1].split("/", 1)[0]
            if ":" in host:
                h, p = host.rsplit(":", 1)
                if p.isdigit():
                    https_hosts.add((h, int(p)))
            else:
                https_hosts.add((host, 443))

    print(f"[*] Fetching TLS certs for {len(https_hosts)} hosts …")
    async def get_cert_task(h: str, p: int):
        async with sem:
            c = await fetch_tls_cert(h, p)
            if c:
                certs.append(c)
    await asyncio.gather(*[get_cert_task(h, p) for (h, p) in sorted(https_hosts)])

    report["endpoints"] = endpoints
    report["certificates"] = certs
    report["subdomains"] = sorted(all_hosts)

    # Write outputs
    print(f"[*] Writing outputs to {outdir} …")
    # JSON
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    # CSVs
    # DNS records
    with open(os.path.join(outdir, "dns_records.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "type", "value"])
        for rtype, vals in report["dns"].items():
            if isinstance(vals, dict):
                # DKIM map
                for sel, vlist in vals.items():
                    for v in vlist:
                        w.writerow([f"{sel}._domainkey.{root_domain}", "TXT", v])
            else:
                for v in vals:
                    w.writerow([root_domain, rtype, v])

    # hosts
    with open(os.path.join(outdir, "hosts.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["host", "A", "AAAA"])
        for host, recs in sorted(report["hosts"].items()):
            w.writerow([host, ";".join(recs.get("A", [])), ";".join(recs.get("AAAA", []))])

    # endpoints
    with open(os.path.join(outdir, "endpoints.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["url", "ok", "status", "final_url", "server", "x_powered_by",
                    "has_hsts", "has_csp", "has_xcto", "has_xfo", "has_referrer_policy",
                    "has_permissions_policy", "has_coop", "has_coep", "has_corp"])
        for ep in report["endpoints"]:
            sh = ep.get("security_headers_present", {})
            w.writerow([
                ep.get("url"),
                ep.get("ok"),
                ep.get("status"),
                ep.get("final_url"),
                ep.get("server"),
                ep.get("x_powered_by"),
                sh.get("Strict-Transport-Security", False),
                sh.get("Content-Security-Policy", False),
                sh.get("X-Content-Type-Options", False),
                sh.get("X-Frame-Options", False),
                sh.get("Referrer-Policy", False),
                sh.get("Permissions-Policy", False),
                sh.get("Cross-Origin-Opener-Policy", False),
                sh.get("Cross-Origin-Embedder-Policy", False),
                sh.get("Cross-Origin-Resource-Policy", False),
            ])

    # certificates
    with open(os.path.join(outdir, "certificates.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["host", "port", "issuer", "subject", "sans", "not_before", "not_after", "days_to_expiry", "serial_number", "signature_hash", "version"])
        for c in report["certificates"]:
            w.writerow([
                c.get("host"), c.get("port"), c.get("issuer"), c.get("subject"),
                ";".join(c.get("sans", [])), c.get("not_before"), c.get("not_after"),
                c.get("days_to_expiry"), c.get("serial_number"), c.get("signature_hash"), c.get("version")
            ])

    print("[+] Done. Review report.json and CSVs for your findings.")

if __name__ == "__main__":
    asyncio.run(main())
