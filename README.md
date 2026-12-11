<div align="center">

# Zoth OSINT (`zoth-osint`)

Zero-key Python OSINT engine, 32-tool recon runner, HTTP workstation, and JSON-RPC 2.0 MCP server.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Python 3](https://img.shields.io/badge/Python-3-green.svg?style=flat-square)](server.py)
[![MCP: JSON-RPC 2.0](https://img.shields.io/badge/MCP-JSON--RPC_2.0-orange.svg?style=flat-square)](mcp_server.py)
[![CLI: v4.0](https://img.shields.io/badge/CLI-v4.0-lightgrey.svg?style=flat-square)](bin/zoth-osint)

</div>

| Recon tools | MCP tools | Target classes | Takeover signatures |
| ---: | ---: | ---: | ---: |
| 32 | 9 | 6 | 23+ |

## What It Does

- **Multi-Pivot Reconnaissance (`engine/osint_core.py`)**: Classifies `@username`, `domain.tld`, `IPv4`, `email@domain.tld`, Solana/EVM/Bitcoin wallets, and E.164 phone numbers; computes Favicon MurmurHash3 (`mmh3`), SHA-256, and MD5 digests; queries `rdap.org`, `.well-known` manifests (`security.txt`, `/llms.txt`, `atproto-did`, `nostr.json`), Shodan InternetDB, BGP/ASN routes, Bluesky ATProto, ENS, and 14 developer platforms.
- **Breach & Leak Correlation (`engine/breach_intel.py`)**: Performs SHA-1 5-character prefix k-anonymity lookups against HIBP Pwned Passwords, XposedOrNot/LeakCheck correlation, public Gist/paste checks, and 0–100 risk scoring.
- **Subdomain Takeover Auditing (`engine/takeover.py`)**: Checks CNAME delegations over DNS-over-HTTPS against 23+ dangling SaaS and cloud fingerprints (GitHub Pages, AWS S3, Heroku, and others).
- **MITRE ATT&CK Mapping & Case Exports (`engine/mitre_attack.py`, `engine/case_store.py`)**: Maps discovered exposures to MITRE ATT&CK Enterprise techniques (`T1592`, `T1595`, `T1190`, `T1552.001`), persists cases in SQLite (`~/.zoth-osint/cases.db`), and exports OASIS STIX 2.1 (`.stix.json`), GEXF graphs, and Obsidian JSON Canvas (`.canvas`).
- **32-Tool Runner & MCP Server**: Executes automated recon workflows (`engine/arsenal_runner.py`), serves a local HTTP workstation (`127.0.0.1:8149`), and exposes JSON-RPC 2.0 MCP tools (`zoth-osint mcp`).

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/zoth-osint.git
cd zoth-osint

# Start the local HTTP workstation on http://127.0.0.1:8149
python3 server.py

# Or run the CLI / JSON-RPC 2.0 MCP server
./bin/zoth-osint mcp
```

```bash
# Classify and scan a target, list tools, check status
./bin/zoth-osint scan nullai.tech
./bin/zoth-osint arsenal --target nullai.tech
./bin/zoth-osint --status
```

## How It Fits Together

```mermaid
flowchart LR
    T[target] --> C[classify_target\n6 classes]
    C --> P[recon pivots\nRDAP, InternetDB, BGP,\nBreach, Takeover, Web3]
    P --> O[(SQLite cases\n~/.zoth-osint/cases.db)]
    P --> E[exports\nSTIX 2.1, GEXF, .canvas]
    P --> W[server.py\n127.0.0.1:8149]
    P --> M[mcp_server.py\nModel Context Protocol\n9 tools over STDIO]
```

## CLI & API

CLI entrypoint: `bin/zoth-osint` (v4.0.0). Every command accepts `--json` for machine-readable output.

| Command | Purpose |
| :--- | :--- |
| `scan <target>` | Auto-classify target and run full scan (`--canvas`, `--stix`) |
| `username <handle>` | Username enumeration across platforms |
| `domain <domain>` | DNS, SPF/DMARC, TLS, crt.sh, Wayback, InternetDB |
| `ip <ipv4>` | InternetDB ports/CVEs plus GeoIP/ASN |
| `email <address>` | Gravatar/OpenPGP/GitHub commit/MX checks |
| `breach <target>` | Breach, leak archive, and paste checks |
| `wallet <address>` | Solana / EVM / Bitcoin RPC inspection |
| `phone <number>` | E.164 normalization and area-code lookup |
| `wayback <domain>` | Wayback CDX historical endpoints |
| `favicon <domain>` | `mmh3` / SHA-256 favicon fingerprint |
| `web3 <target>` | ATProto DIDs, ENS, HuggingFace |
| `rdap <target>` | IETF RDAP registry data |
| `tech <domain>` | HTTP header grade (0–100) and stack fingerprint |
| `takeover <target>` | CNAME takeover audit, 23+ signatures |
| `asn <asn>` | RIPE Stat BGP holder and prefixes |
| `correlate [targets]` | Multi-target supergraph (`--gexf`) |
| `dorks <target>` | 18 search queries (Google, GitHub, Shodan, CT) |
| `mitre <target>` | ATT&CK mapping (`--stix`) |
| `cases [--id N]` | List or fetch saved cases |
| `exif <file>` | File forensics: hashes, entropy, MIME |
| `arsenal [--target]` | Tool list and install status |
| `run <tool_id> <target>` | Execute an installed recon binary |
| `serve [--host] [--port]` | Workstation daemon (default `127.0.0.1:8149`) |
| `mcp` | Model Context Protocol JSON-RPC 2.0 STDIO server |

HTTP workstation: `python3 server.py [--port 8149]` (defaults to `127.0.0.1:8149`; loopback-only CORS).

| Method & Route | Purpose |
| :--- | :--- |
| `GET /health` | Status, service name, arsenal total |
| `GET /api/scan?target=` / `POST /api/scan` | Unified multi-pivot scan |
| `GET /api/arsenal?target=` / `POST /api/arsenal/run` | Tool list / tool execution |
| `POST /api/forensics` | File forensics analysis |
| `GET /api/wayback?domain=` | Wayback history |
| `GET /api/mitre?target=` / `POST /api/mitre` | ATT&CK mapping |
| `GET /api/dorks?target=` | Search-query synthesis |
| `GET /api/cases` / `GET /api/cases/<id>` | Saved cases |

The Model Context Protocol server (`mcp_server.py`, `zoth-osint-mcp` v3.0.0) exposes 9 tools over STDIO: `osint_scan`, `osint_favicon_mmh3`, `osint_web3_identity`, `osint_rdap`, `osint_wallet`, `osint_wayback`, `osint_subdomain_takeovers`, `osint_breach`, `osint_mitre`.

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

<details>
<summary>Repository tree</summary>

```
zoth-osint/
├── bin/zoth-osint          # CLI and MCP entrypoint
├── engine/
│   ├── osint_core.py       # classifier, pivots, dorks, forensics
│   ├── breach_intel.py     # k-anonymity breach correlation
│   ├── takeover.py         # DoH CNAME takeover auditor
│   ├── mitre_attack.py     # ATT&CK mapper
│   ├── case_store.py       # SQLite cases + STIX/GEXF/canvas
│   ├── arsenal_runner.py   # 32-tool orchestrator
│   └── voice_announcer.py  # spoken status announcer
├── mcp_server.py           # JSON-RPC 2.0 MCP server (STDIO)
├── server.py               # HTTP workstation (127.0.0.1:8149)
├── public/index.html       # static web UI (Netlify)
├── netlify.toml            # publish = "public"
├── prompts/                # prompt assets
├── tests/                  # test_zoth_osint.py, test_investigation_links.py
├── OSINT_MASTERCLASS.md    # methodology reference
└── README.md
```

</details>

## License

MIT. Engineered by Neal Frazier Tech ([@1nc0gn30](https://github.com/1nc0gn30)) • [NullAI Platform](https://nullai.tech)
