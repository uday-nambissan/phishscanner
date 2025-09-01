import argparse
import json
import re
import requests
from datetime import datetime
import tldextract
import whois

# Suspicious TLDs and Shortener services
SUSPICIOUS_TLDS = {"xyz", "top", "club", "pw", "work", "gq", "ml"}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly",
    "rebrand.ly", "shorte.st", "cutt.ly", "ow.ly", "soo.gd", "s2r.co"
}

def is_idn(domain):
    """Detect if a domain uses punycode (IDN)."""
    return "xn--" in domain

def is_shortened(url):
    """Detect if URL is from a known shortener."""
    ext = tldextract.extract(url)
    domain = ext.top_domain_under_public_suffix

    return domain in SHORTENERS

def is_ip_domain(domain):
    """Check if the domain is an IP address."""
    return bool(re.match(r'^\d{1,3}(\.\d{1,3}){3}$', domain))

def get_domain_age(domain):
    """Return domain age in days if available."""
    try:
        w = whois.whois(domain)
        created = w.creation_date
        if isinstance(created, list):
            created = created[0]
        if created:
            return (datetime.now() - created).days
    except:
        pass
    return None

def check_virustotal(domain, api_key):
    """Check VirusTotal for domain reputation (optional)."""
    if not api_key:
        return None
    try:
        headers = {"x-apikey": api_key}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/domains/{domain}",
            headers=headers, timeout=10
        )
        if resp.status_code == 200:
            data = resp.json()
            return data.get("data", {}).get("attributes", {}).get(
                "last_analysis_stats", {}
            ).get("malicious", 0)
    except:
        pass
    return None

def analyze_url(url, vt_key=None):
    """Analyze URL with hard indicators first, then weighted scoring."""
    ext = tldextract.extract(url)
    domain = f"{ext.domain}.{ext.suffix}"
    subdomain_count = len(ext.subdomain.split(".")) if ext.subdomain else 0
    age = get_domain_age(domain)
    vt_result = check_virustotal(domain, vt_key) if vt_key else None

    # Feature extraction
    features = {
        "long_url": len(url) > 75,
        "at_symbol": "@" in url,
        "hyphen": "-" in domain,
        "many_subdomains": subdomain_count > 2,
        "suspicious_tld": ext.suffix in SUSPICIOUS_TLDS,
        "idn": is_idn(domain),
        "new_domain": age is not None and age < 180 if age is not None else False,
        "vt_malicious": vt_result if vt_result and vt_result > 0 else False,
        "shortened": is_shortened(url),
        "ip_in_domain": is_ip_domain(domain)
    }

    # Weighted scoring
    score = sum([
        10 if features["at_symbol"] else 0,
        10 if features["idn"] else 0,
        5 if features["shortened"] else 0,
        5 if features["suspicious_tld"] else 0,
        3 if features["new_domain"] else 0,
        2 if features["many_subdomains"] else 0,
        1 if features["long_url"] else 0,
        1 if features["hyphen"] else 0
])

    # 🚨 Hard decision logic
    if features["vt_malicious"] or features["ip_in_domain"]:
        verdict = "Malicious"
    elif score >= 5:
        verdict = "Likely Phishing"
    elif score >= 2:
        verdict = "Suspicious"
    else:
        verdict = "Likely Legitimate"

    return {
        "url": url,
        "verdict": verdict,
        "score": score,
        "features": features,
        "domain_age_days": age,
        "vt_malicious_count": vt_result
    }

def main():
    parser = argparse.ArgumentParser(description="PhishCheck Lite: Simple CLI Phishing URL Checker")
    parser.add_argument("url", nargs="?", help="URL to analyze")
    parser.add_argument("--file", help="File with URLs (one per line)")
    parser.add_argument("--json", action="store_true", help="Print output in JSON")
    parser.add_argument("--vt", help="VirusTotal API key (optional)")
    args = parser.parse_args()

    urls = []
    if args.url:
        urls = [args.url]
    elif args.file:
        with open(args.file) as f:
            urls = [line.strip() for line in f if line.strip()]
    else:
        parser.error("Please provide a URL or --file")

    results = [analyze_url(u, args.vt) for u in urls]

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for r in results:
            print(f"\nURL: {r['url']}")
            print(f"Verdict: {r['verdict']} (Score: {r['score']})")
            if r['vt_malicious_count'] is not None:
                print(f"VirusTotal: {r['vt_malicious_count']} engines flagged this domain")
            print(f"Domain Age: {r['domain_age_days']} days" if r['domain_age_days'] else "Domain Age: Unknown")
            print("Triggered Features:")
            for k, v in r["features"].items():
                if v:
                    if k == "shortened":
                        print(f"  - shortened (Consider adding '+' to Bitly/TinyURL links for safe preview)")
                    else:
                        print(f"  - {k}")

if __name__ == "__main__":
    main()
