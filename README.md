# asm-discover

[![tests](https://github.com/appsec01ey/asm-discover/actions/workflows/tests.yml/badge.svg)](https://github.com/appsec01ey/asm-discover/actions/workflows/tests.yml)

`asm-discover` is a passive-first replacement for older SubEnum-style wrappers. It combines actively maintained collectors, normalizes and deduplicates their results, enforces root-domain boundaries, records source provenance, and produces CSV/JSON evidence for an asset inventory.

## Recommended stack

- `subfinder`: fast passive subdomain collection
- CertSpotter: built-in certificate-transparency source; no local binary required
- OWASP Amass: optional deeper passive mapping
- `findomain` and `assetfinder`: optional additional collectors
- `dnsx`: DNS validation and wildcard-aware resolution
- `httpx`: low-rate HTTP metadata

The tool does not brute-force DNS, scan ports, crawl applications, or run vulnerability templates.

## Install the maintained CLI tools

Use official releases or the official Go installation paths. Pin reviewed versions in production rather than installing `latest` blindly.

```bash
go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install -v github.com/projectdiscovery/dnsx/cmd/dnsx@latest
go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest
```

OWASP Amass is optional; follow its current installation documentation because major versions may change CLI and database behavior.

Install the Python command locally after cloning:

```bash
python -m pip install .
asm-discover --help
```

## Passive discovery

This queries passive sources and does not connect to the discovered hosts:

```bash
python asm_discover.py --domain example.com --output ./recon-output
```

Use additional installed collectors:

```bash
python asm_discover.py \
  --domain example.com \
  --sources subfinder,amass,findomain,assetfinder,certspotter \
  --output ./recon-output
```

Each run creates a timestamped directory containing:

- `candidates.txt`: normalized candidate hostnames
- `candidates.csv`: source provenance and scope status
- `run_manifest.json`: tool versions, commands, timings, warnings, and run metadata

Candidate assets remain pending ownership validation. A certificate or subdomain under a client root does not prove that the client controls the hosting provider or has authorized testing.

## DNS and HTTP validation

Use validation only for assets you are authorized to assess. Add exclusions for third-party or sensitive hosts before running:

```bash
python asm_discover.py \
  --domain example.com \
  --validate \
  --http \
  --exclude "support.example.com" \
  --exclude "*.vendor.example.com" \
  --rate 5 \
  --threads 5 \
  --output ./recon-output
```

Validation adds:

- `dns.jsonl`: DNS records from `dnsx`
- `http.jsonl`: status, title, technology, server, IP, CNAME, CDN, and redirect metadata from `httpx`

The tool does not determine whether a target is authorized. Keep the approved scope and Rules of Engagement with the engagement record.

## API keys

Configure passive-source API keys through each upstream tool's native configuration. Do not place keys in command-line arguments, source files, or engagement reports. The run manifest records tool versions but does not copy upstream configuration files.

## Test locally

```bash
python -m unittest discover -s tests -v
python asm_discover.py --help
```
