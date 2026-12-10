# Zoth OSINT (`zoth-osint`)

Zero-key Python OSINT engine, 32-tool recon runner, HTTP workstation, and JSON-RPC 2.0 MCP server.

## What It Does

- **Multi-Pivot Reconnaissance (`engine/osint_core.py`)**: Classifies `@username`, `domain.tld`, `IPv4`, `email@domain.tld`, Solana/EVM/Bitcoin wallets, and E.164 phone numbers; computes Favicon MurmurHash3 (`mmh3`), SHA-256, and MD5 digests; queries `rdap.org`, `.well-known` manifests (`security.txt`, `/llms.txt`, `atproto-did`, `nostr.json`), Shodan InternetDB, BGP/ASN routes, Bluesky ATProto, ENS, and 14 developer platforms.
- **Breach & Leak Correlation (`engine/breach_intel.py`)**: Performs SHA-1 5-character prefix k-anonymity lookups against HIBP Pwned Passwords, XposedOrNot/LeakCheck correlation, public Gist/paste checks, and 0–100 risk scoring.
- **Subdomain Takeover Auditing (`engine/takeover.py`)**: Checks CNAME delegations over DNS-over-HTTPS against 23+ dangling SaaS and cloud fingerprints (GitHub Pages, AWS S3, Heroku, and others).
- **MITRE ATT&CK Mapping & Case Exports (`engine/mitre_attack.py`, `engine/case_store.py`)**: Maps discovered exposures to MITRE ATT&CK Enterprise techniques (`T1592`, `T1595`, `T1190`, `T1552.001`), persists cases in SQLite (`~/.zoth-osint/cases.db`), and exports OASIS STIX 2.1 (`.stix.json`), GEXF graphs, and Obsidian JSON Canvas (`.canvas`).
- **32-Tool Runner & MCP Server**: Executes automated recon workflows (`engine/arsenal_runner.py`), serves a local HTTP workstation (`127.0.0.1:8149`), and exposes JSON-RPC 2.0 MCP tools (`zoth-osint mcp`).

## Tech Stack & Structure

- **Language & Runtime**: Python 3 (`server.py`, `mcp_server.py`, `engine/`), SQLite case storage
- **Static Web UI**: `public/index.html` configured for Netlify (`netlify.toml`, `publish = "public"`)

| Path | Role |
| :--- | :--- |
| `engine/osint_core.py` | 6-way target classifier, `mmh3` favicon fingerprinting, RDAP, `.well-known`, and InternetDB pivots |
| `engine/breach_intel.py` | k-anonymity breach correlation, paste checks, and risk scoring |
| `engine/takeover.py` | DoH CNAME subdomain takeover auditor |
| `engine/mitre_attack.py` | MITRE ATT&CK Enterprise technique mapper |
| `engine/case_store.py` | SQLite case store (`~/.zoth-osint/cases.db`) and STIX 2.1 / GEXF / `.canvas` exporters |
| `engine/arsenal_runner.py` | 32-tool reconnaissance orchestrator |
| `engine/voice_announcer.py` | Spoken reconnaissance status announcer |
| `mcp_server.py` | JSON-RPC 2.0 Model Context Protocol server |
| `server.py` | Local HTTP workstation (`127.0.0.1:8149`) |
| `bin/zoth-osint` | CLI and MCP entrypoint |
| `tests/` | Unit tests (`test_zoth_osint.py`, `test_investigation_links.py`) |
| `OSINT_MASTERCLASS.md` | Reference methodology guide |

## Quickstart

```bash
git clone https://github.com/1nc0gn30/zoth-osint.git
cd zoth-osint

# Start the local HTTP workstation on http://127.0.0.1:8149
python3 server.py

# Or run the CLI / JSON-RPC 2.0 MCP server
./bin/zoth-osint mcp
```

---

Engineered by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech)
