# Secure Email Authentication Gateway (SPF, DKIM & DMARC)

A small, vendor-neutral email-authentication lab with a Flask web interface and CLI parser. It analyzes the `Authentication-Results` and related fields in a raw email header, summarizes SPF/DKIM/DMARC outcomes, and explains common alignment signals.

> **Important:** This project parses authentication results added by a receiving mail server. It does not independently validate DNS, cryptographic DKIM signatures, SPF sender IP authorization, or DMARC policy. A header can be forged if it is not obtained from a trusted receiver. For reliable testing, inspect the original message in a mailbox you control and trust the receiving provider's `Authentication-Results` header.

## Features

- Paste a raw email header into a browser form.
- Parse `Authentication-Results`, `Received-SPF`, `From`, `Return-Path`, `DKIM-Signature`, and `Authentication-Results-Original`.
- Display SPF, DKIM, and DMARC results with domains and alignment hints.
- CLI mode for analyzing saved `.eml` files or header text.
- DNS record templates for SPF, DKIM, and DMARC.
- DKIM key-generation helper using OpenSSL.
- Unit tests for the parsing logic.

## Project structure

```text
secure-email-auth-gateway/
├── app/
│   ├── __init__.py
│   ├── parser.py
│   └── web.py
├── docs/
│   ├── dns-configuration.md
│   ├── testing-and-deployment.md
│   └── security-notes.md
├── scripts/
│   └── generate_dkim_keys.sh
├── tests/
│   └── test_parser.py
├── templates/
│   └── index.html
├── requirements.txt
├── run.py
└── cli.py
```

## Requirements

- Python 3.8+
- Flask 3.x
- OpenSSL (for DKIM key generation)
- A domain you control and access to its DNS provider for real SPF/DKIM/DMARC deployment

## Run locally

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell
# .venv\\Scripts\\Activate.ps1

pip install -r requirements.txt
python run.py
```

Open `http://127.0.0.1:5000`.

## CLI usage

Analyze a header file:

```bash
python cli.py sample_headers/sample.eml
```

Or pipe raw header text:

```bash
cat headers.txt | python cli.py -
```

On Windows PowerShell:

```powershell
Get-Content .\\headers.txt -Raw | python .\\cli.py -
```

## DNS configuration

Read [docs/dns-configuration.md](docs/dns-configuration.md). Replace every placeholder with values from your real mail provider. Never publish the example `example.com` records as-is.

## Testing

```bash
python -m unittest discover -s tests -v
```

## Deployment notes

The included Flask development server is for a local lab only. For a hosted deployment, use a production WSGI server behind HTTPS, authentication/rate limiting if exposed publicly, request-size limits, logging hygiene, and a maintained dependency set. Do not paste confidential email headers into an untrusted public instance.
