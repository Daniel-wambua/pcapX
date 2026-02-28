```
                         ___  __
    ____  _________ _____  \/ /
   / __ \/ ___/ __ `/ __ \ \  /
  / /_/ / /__/ /_/ / /_/ / /  \
 / .___/\___/\__,_/ .___/ /__/\\
/_/              /_/
```

# pcapX — Automated CTF PCAP Analysis Engine

**pcapX** is a production-grade CLI tool that automates the tedious parts of PCAP analysis during CTF competitions. It intelligently combines multiple analysis engines — **tshark**, **dpkt**, and **binwalk** — to extract flags, credentials, encoded data, and indicators of compromise from network captures.

---

## Features

| Category | What it does |
|----------|-------------|
| **HTTP Analysis** | Extracts methods, hosts, URIs, POST bodies, cookies, Authorization headers; auto-decodes Basic Auth |
| **DNS Analysis** | Extracts queries & TXT records; detects base32/64 subdomains, high-entropy labels, DNS tunneling patterns |
| **Credential Hunting** | Multi-protocol — HTTP, FTP, SMTP, POP3, IMAP, Telnet; finds JWT, AWS keys (`AKIA…`), API keys, Bearer tokens |
| **TCP Stream Extraction** | Enumerates and dumps every TCP stream; scans each for flags, secrets, and encoded blobs |
| **Encoding Detection** | Recursive decode of Base64, Base32, hex, URL encoding, gzip; single-byte XOR brute-force |
| **Entropy Analysis** | Shannon entropy scoring on streams, DNS labels, and raw blobs with configurable threshold |
| **File Carving** | Runs `binwalk -e`, inspects extracted files with `strings`, searches for flags (graceful skip if binwalk is absent) |
| **Flag Detection** | Matches `flag{…}`, `CTF{…}`, `picoCTF{…}`, `HTB{…}`, `THM{…}`, and generic `Prefix{…}` patterns |

---

## Multi-Engine Architecture

pcapX is **not** a tshark wrapper — it fuses three independent analysis engines:

```
┌──────────────────────────────────────────────────┐
│                    pcapX CLI                      │
├──────────┬──────────────────┬────────────────────┤
│  tshark  │      dpkt        │     binwalk        │
│ (fields, │ (raw packets,    │ (file carving,     │
│  streams,│  protocol-aware  │  embedded file     │
│  follow) │  payload scan)   │  extraction)       │
├──────────┴──────────────────┴────────────────────┤
│             Python Analysis Core                  │
│  regex · base64 · entropy · gzip · XOR brute     │
└──────────────────────────────────────────────────┘
```

- **tshark** — structured field extraction (HTTP, DNS, FTP, SMTP/POP3/IMAP fields), TCP stream following
- **dpkt** — raw packet iteration, protocol-aware payload inspection, DNS resource-record parsing
- **binwalk** — embedded file extraction + recursive `strings` inspection
- **Python stdlib** — `re`, `base64`, `binascii`, `gzip`, `math` (entropy), `concurrent.futures` (threaded streams)

If tshark or binwalk is missing, pcapX degrades gracefully — it logs a warning and continues with the engines that are available.

---

## Project Structure

```
pcapX/
├── main.py                  # CLI entry point, orchestrator, report generator
├── modules/
│   ├── tshark_engine.py     # tshark subprocess wrapper
│   ├── packet_parser.py     # dpkt raw packet parsing (pcap + pcapng)
│   ├── http_analyzer.py     # HTTP: tshark fields + dpkt deep scan
│   ├── dns_analyzer.py      # DNS: queries, entropy, tunneling detection
│   ├── credential_hunter.py # Multi-protocol credential & secret hunting
│   ├── encoding_detector.py # Base64/32, hex, URL, gzip, XOR brute
│   ├── entropy_analyzer.py  # Shannon entropy for streams, labels, blobs
│   ├── stream_extractor.py  # Threaded TCP stream extraction & scanning
│   ├── file_carver.py       # binwalk extraction + strings inspection
│   └── utils.py             # Flag patterns, subprocess helper, entropy
├── reports/                 # Generated reports land here
└── requirements.txt
```

---

## Installation

### Prerequisites

| Tool | Required | Install |
|------|----------|---------|
| **Python 3.11+** | Yes | — |
| **tshark** | Recommended | `sudo apt install tshark` / `brew install wireshark` |
| **binwalk** | Optional | `sudo apt install binwalk` / `pip install binwalk` |
| **strings / file** | Optional | Pre-installed on most Linux distros |

### Setup

```bash
git clone https://github.com/Daniel-wambua/pcapX.git && cd pcapX
pip install -r requirements.txt
```

The only Python dependency is **dpkt** — everything else is stdlib.

---

## Usage

### Basic

```bash
python main.py -f capture.pcap
```

This runs full analysis and writes the report to `reports/report.md`.

### Custom output

```bash
python main.py -f capture.pcap -o results/my_report.md
```

### Quick mode (skip streams + carving)

```bash
python main.py -f capture.pcap --quick
```

### Disable file carving only

```bash
python main.py -f capture.pcap --no-carve
```

### Tune threading & entropy threshold

```bash
python main.py -f capture.pcap --threads 8 --entropy-threshold 7.0
```

### Verbose / debug logging

```bash
python main.py -f capture.pcap -v
```

### All options

```
usage: pcapX [-h] -f FILE [-o OUTPUT] [--quick] [--no-carve]
             [--threads THREADS] [--entropy-threshold ENTROPY_THRESHOLD]
             [-v] [--version]

options:
  -f, --file              Path to PCAP/PCAPNG file (required)
  -o, --output            Markdown report output path (default: reports/report.md)
  --quick                 Skip stream extraction and file carving
  --no-carve              Disable binwalk file carving
  --threads               Worker threads for stream extraction (default: 4)
  --entropy-threshold     Shannon entropy alert threshold (default: 7.5)
  -v, --verbose           Debug-level logging
  --version               Show version and exit
```

---

## Report Output

pcapX generates a structured Markdown report containing:

- **Summary table** — counts of requests, queries, credentials, streams, flags
- **🚩 Flag Candidates** — all matched CTF flag patterns
- **🔑 Credentials** — table with timestamp, IPs, protocol, type, value
- **🌐 HTTP Analysis** — requests, auth headers, file downloads
- **📡 DNS Analysis** — unique queries, suspicious domains, TXT records
- **🔥 High Entropy Data** — streams and labels exceeding the entropy threshold
- **🔐 Encoded Data** — decoded Base64/32, hex, URL, XOR results
- **📁 Carved Files** — binwalk-extracted files with interesting strings
- **🔄 Stream Findings** — credentials, headers, tokens found in TCP streams
- **🎯 Indicators of Compromise** — suspicious domains, leaked keys/tokens
- **📊 Protocol Statistics** — packet counts by protocol

---

## Example Terminal Output

```
                         ___  __
    ____  _________ _____  \/ /
   / __ \/ ___/ __ `/ __ \ \  /
  / /_/ / /__/ /_/ / /_/ / /  \
 / .___/\___/\__,_/ .___/ /__/\ v1.0.0
/_/              /_/
 ╔══════════════════════════════════════════╗
 ║   Automated CTF PCAP Analysis Engine    ║
 ║   tshark · dpkt · binwalk · entropy     ║
 ╚══════════════════════════════════════════╝

12:34:56 [INFO] pcapX: pcapX 1.0.0 — analysing challenge.pcap
12:34:56 [INFO] pcapX: Tools — tshark: True | binwalk: True
12:34:56 [INFO] pcapX: Gathering protocol statistics …
12:34:57 [INFO] pcapX: Analysing HTTP traffic …
12:34:58 [INFO] pcapX: Analysing DNS traffic …
12:34:58 [INFO] pcapX: Hunting credentials …
12:34:59 [INFO] pcapX: Extracting TCP streams …
12:35:02 [INFO] pcapX: Report written to reports/report.md (8432 bytes)

============================================================
  pcapX Analysis Complete
============================================================
  Report : reports/report.md
  Time   : 6.2s
  Flags  : 2
  Creds  : 5
============================================================

🚩 Flag Candidates:
   → flag{p4ck3t_m4st3r}
   → CTF{dns_3xf1l}

🔑 Credentials:
   → [HTTP] basic_auth_decoded: admin:s3cretP@ss
   → [FTP] ftp_user: anonymous
   → [FTP] ftp_pass: guest@
```

---

## License

MIT

---

> **Tip:** For best results, always install tshark — it provides the richest structured extraction. dpkt handles the rest when tshark fields don't cover a protocol, and binwalk catches embedded files other engines miss.
