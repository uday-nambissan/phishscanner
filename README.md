# Phishing URL Scanner

A Python-based CLI tool to analyze URLs for phishing indicators using heuristic checks, WHOIS data, and optional VirusTotal integration.  

---

## Features
- Detects suspicious TLDs, subdomains, and patterns  
- Checks domain age using WHOIS  
- Flags shortened URLs  
- Optional VirusTotal API scan for additional threat intelligence  
- Simple CLI interface with JSON output option  

---

## Usage

Analyze a single URL:  
```bash
python phishscanner.py https://example.com
```
Analyze multiple URLs from a file (one URL per line):
```bash
python phishscanner.py --file urls.txt
```

Get output in JSON format:
```bash
python phishscanner.py https://example.com --json
```

Use a VirusTotal API key for enhanced detection:
```bash
python phishscanner.py https://example.com --vt YOUR_API_KEY
```
