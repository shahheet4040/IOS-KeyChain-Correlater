# 🛡️ iOS Keychain Correlator — Digital Forensic & AI Cryptanalytic Suite

<div align="center">

[![CI](https://github.com/shahheet4040/IOS-KeyChain-Correlater/actions/workflows/forensic_ci.yml/badge.svg)](https://github.com/shahheet4040/IOS-KeyChain-Correlater/actions/workflows/forensic_ci.yml)
[![Release Build](https://github.com/shahheet4040/IOS-KeyChain-Correlater/actions/workflows/build_release.yml/badge.svg)](https://github.com/shahheet4040/IOS-KeyChain-Correlater/actions/workflows/build_release.yml)
[![Tests Passing](https://img.shields.io/badge/Tests-237%2F237%20Passed%20(100%25)-brightgreen.svg)](https://github.com/shahheet4040/IOS-KeyChain-Correlater/actions)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST%20API-009688.svg)](https://fastapi.tiangolo.com/)
[![SQLCipher](https://img.shields.io/badge/SQLCipher-v1--v4-orange.svg)](https://www.zetetic.net/sqlcipher/)
[![Forensic Standards](https://img.shields.io/badge/Standards-ISO%2FIEC%2027037%20%7C%20NIST%20SP%20800--86-blueviolet.svg)](#-forensic-standards--legal-compliance)
[![Platforms](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)](#-quick-start-guide)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**An enterprise-grade, offline digital forensics and cryptanalytic suite designed for Scientific Officers, Law Enforcement, and DFIR Examiners to correlate isolated iOS Keychain dumps with encrypted application databases, decrypt databases, triage leads with offline Neural Networks, and generate court-admissible forensic evidence.**

[Key Capabilities](#-key-capabilities) • [Architecture](#%EF%B8%8F-system-architecture) • [Quick Start](#-quick-start-guide) • [CLI Reference](#-command-line-interface-cli-reference) • [Forensic Standards](#-forensic-standards--legal-compliance) • [Releases](https://github.com/shahheet4040/IOS-KeyChain-Correlater/releases)

</div>

---

## 📑 Table of Contents

- [The Forensic Problem It Solves](#-the-forensic-problem-it-solves)
- [System Architecture](#%EF%B8%8F-system-architecture)
- [Key Capabilities](#-key-capabilities)
  - [1. Offline Neural Network Suite (100% Zero-Cloud)](#1-offline-neural-network-suite-100-zero-cloud)
  - [2. Multi-Protocol Decryption & Anti-Hang Circuit Breakers](#2-multi-protocol-decryption--anti-hang-circuit-breakers)
  - [3. Modern iOS 16–18 Sandboxing & Backup Ingestion](#3-modern-ios-1618-sandboxing--backup-ingestion)
  - [4. Deep Forensic Analytics & Intelligence Synthesis](#4-deep-forensic-analytics--intelligence-synthesis)
  - [5. Evidence Integrity & Chain of Custody (Rule 902(14))](#5-evidence-integrity--chain-of-custody-rule-90214)
- [User Interfaces (3 Ways to Run)](#-user-interfaces-3-ways-to-run)
  - [Desktop GUI (Native Tkinter / Standalone EXE)](#1-desktop-gui)
  - [Cyber Forensic Web Application (FastAPI Dashboard)](#2-cyber-forensic-web-application)
  - [Command-Line Interface (Automation & Scripting)](#3-command-line-interface)
- [Quick Start Guide](#-quick-start-guide)
  - [Option A: Standalone Windows Binary (No Python Required)](#option-a-standalone-windows-binary-no-python-required)
  - [Option B: From Python Source (Cross-Platform)](#option-b-from-python-source-cross-platform)
- [Command-Line Interface (CLI) Reference](#-command-line-interface-cli-reference)
  - [Subcommand Catalog](#subcommand-catalog)
  - [Detailed Command Recipes & Examples](#detailed-command-recipes--examples)
- [Automated Testing & Validation](#-automated-testing--validation)
- [Repository & Project Structure](#-repository--project-structure)
- [Forensic Standards & Legal Compliance](#-forensic-standards--legal-compliance)
- [Contributing & License](#-contributing--license)

---

## 🔍 The Forensic Problem It Solves

During mobile forensic investigations (involving iPhone 8 through iPhone 16/17+ on iOS 14 through iOS 18+), physical and logical extraction tools (Cellebrite UFED/PA, GrayKey, Oxygen, Magnet AXIOM, iTunes/Finder) extract gigabytes of data and thousands of raw Keychain entries. Examiners face critical roadblocks:

1. **The Manual Correlation Bottleneck**: Raw Keychain dumps contain thousands of generic passwords, certificates, tokens, and base64 strings. Manually identifying and pairing the correct 256-bit AES key to the corresponding encrypted SQLite/SQLCipher database takes hours or days.
2. **Cryptographic Diversity**: Different apps use different cryptographic implementations:
   - **Signal**: SQLCipher 4 with 4,096-byte pages and custom PBKDF2 salt derivatives (`GRDB.swift`).
   - **WhatsApp**: Custom AES-256-GCM / CBC with zlib decompression (`msgstore.db.crypt12/14/15`).
   - **Telegram & Custom Vaults**: PBKDF2 iterations ranging from 4,000 to 64,000 rounds.
3. **Modern iOS 16–18 Sandboxing**: In iOS 16, 17, and 18, Apple prepends 10-character developer Team ID prefixes (`ABC123XYZ0.group...`) and distributes files across `SystemGroup`, `SystemData`, and `PluginKitPlugin` containers, breaking naive path matching.
4. **Data Corruption & Deadlocks**: Corrupted SQLite database headers or uncommitted Write-Ahead Logs (`-wal`) often cause traditional tools to deadlock or enter infinite loops.
5. **Information Overload**: Decrypted databases often hold 100,000+ messages that human analysts cannot manually read before statutory deadlines.

**iOS Keychain Correlator solves all of these challenges**, automating container discovery, neural key ranking, multi-cipher decryption, and lead triage in seconds.

---

## 🏛️ System Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│                             1. EVIDENCE INGESTION                                │
│  • Full File System (FFS) Extractions        • iTunes / Finder Backups           │
│  • Raw Keychain Dumps (Plist/XML/CSV/JSON)   • Volatile Process RAM Dumps (.raw) │
│  • Cellebrite UFED / GrayKey Extractions     • Live USB Devices via usbmuxd      │
└────────────────────────────────────────┬─────────────────────────────────────────┘
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                  2. NORMALIZATION & CONTAINER MAPPING (iOS 16–18)                │
│  • 10-char Team ID Prefix Stripping          • SystemGroup / SystemData Indexing │
│  • Manifest.db Virtual Tree Mapping          • Apple Data Protection Class Tags  │
│  • Lockdown Pairing Record Discovery         • Application Inventory Profiler    │
└────────────────────────────────────────┬─────────────────────────────────────────┘
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                 3. NEURAL SCORING & CRYPTANALYTIC CORRELATION                    │
│  • 12-D Feature MLP Neural Key Scorer        • Shannon Entropy & Chi-Sq Uniformity│
│  • Access Group & Bundle ID Fuzzy Matching   • Anti-OAuth / Anti-Session Filter  │
│  • Candidate Key Ranking Matrix              • Heuristic Container Secrets Probe │
└────────────────────────────────────────┬─────────────────────────────────────────┘
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                   4. ZERO-LOOP DECRYPTION & CARVING MATRIX                       │
│  • SQLCipher 1–4 Compatibility Matrix        • WhatsApp Crypt12/14/15 Engine     │
│  • 5s/10s Hardware Timeout Circuit Breakers  • Signal & Telegram Custom Profiles │
│  • Active WAL Journal Frame Replay           • Slack Space & B-Tree Record Carver│
└────────────────────────────────────────┬─────────────────────────────────────────┘
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                  5. COGNITIVE AI & FORENSIC ANALYTICS LAYER                      │
│  • 128-D Semantic Neural Vector Search       • Multi-Label Lead Triage Classifier│
│  • Crypto Wallet Extractor (BTC, ETH, etc.)  • Computer Vision Media Categorizer │
│  • Chronological Master Timeline (Bursts)    • Geospatial Journey Drawer (Map)   │
│  • Social Comms Graph & Centrality Scoring   • Consolidated SQLite Master Store  │
└────────────────────────────────────────┬─────────────────────────────────────────┘
                                         │
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────────┐
│                  6. EVIDENCE INTEGRITY & COURT PRESENTATION                      │
│  • ISO/IEC 27037:2012 Digital Evidence Cert  • NIST SP 800-86 Preservation Chain │
│  • Federal Rules of Evidence Rule 902(14)    • SHA-256 Non-Repudiation Audit Log│
│  • Zero Key Leakage (RAM Sanitization)       • Reports: PDF, HTML, JSON, Excel   │
└──────────────────────────────────────────────────────────────────────────────────┘
```

---

## ✨ Key Capabilities

### 1. Offline Neural Network Suite (100% Zero-Cloud)
All machine learning and cryptanalytic models run **locally without external API calls or network connections**, strictly preserving evidence security in air-gapped forensic labs:

- **12-D Feature MLP Neural Key Scorer (`neural_key_scorer.py`)**:
  A multi-layer perceptron trained on cryptographic randomness signatures. Analyzes Shannon entropy, byte variance, transition diversity, and 4-quartile Chi-square uniformity. Assigns $P \ge 0.85$ to genuine 256-bit AES master keys while suppressing ephemeral OAuth/session tokens ($P \le 0.35$).
- **128-D Semantic Neural Vector Search (`neural_semantic_search.py`)**:
  A dense vector space allowing examiners to search evidence by **conceptual intent** rather than strict keywords (e.g., searching *"stolen funds"* surfaces messages like *"wired the cash to Zurich"*).
- **Forensic Lead Triage Head (`neural_lead_triage.py`)**:
  Performs automatic multi-label triage into critical investigation categories: `FINANCIAL`, `CREDENTIALS`, `THREATS_VIOLENCE`, `CONTRABAND`, and `RENDEZVOUS`. Features regex-backed address extraction for Bitcoin (`bc1...`, `1...`, `3...`) and Ethereum (`0x...`) wallets.
- **Offline Computer Vision Classifier (`neural_vision_classifier.py`)**:
  Categorizes extracted images into **Payment/ID Cards** (ISO/IEC 7810 ID-1 standard), **Screenshots**, **Documents**, and **Natural Photos**.

### 2. Multi-Protocol Decryption & Anti-Hang Circuit Breakers
- **Zero-Loop Circuit Breakers (`sqlcipher_util.py`)**: Every database probe is bounded by strict **5.0-second** (`try_key`) and **10.0-second** (`export_decrypted`) connection timeouts, eliminating hangs or deadlocks on corrupted or locked databases.
- **WhatsApp Crypt Engine (`whatsapp_crypt.py`)**: Full offline decryption of WhatsApp `msgstore.db.crypt12`, `crypt14`, and `crypt15` databases using AES-256-GCM / CBC and zlib decompression.
- **Dedicated Application Profiles (`messaging_profiles.py`)**: Custom parameters for **Signal Messenger** (`GRDB.swift` / SQLCipher 4 / 4096-byte page size), **Telegram**, and **WhatsApp**.
- **Slack Space & Freeblock Carver (`carver.py`)**: Recovers deleted records and orphaned strings directly from unallocated SQLite B-tree pages when database headers are corrupt.
- **Active WAL Journal Parser (`wal.py`)**: Scans SQLite Write-Ahead Logs (`-wal`), extracting uncommitted frames before checkpointing.

### 3. Modern iOS 16–18 Sandboxing & Backup Ingestion
- **Apple Data Protection Class Tagging (`keychain.py`)**: Tags keys with their exact Protection Class: **Class C** (*ProtectedUntilFirstUserAuthentication*), **Class A** (*CompleteProtection*), and **Biometric Requirements** (*Touch ID / Face ID*).
- **Modern Container Normalizer (`scanner.py`)**: Strips 10-character Apple Developer Team ID prefixes (`^[A-Z0-9]{10}\.`) and scans `SystemGroup`, `SystemData`, and `PluginKitPlugin` app extensions.
- **Native iTunes / Finder Backup Parser (`itunes_backup.py`)**: Ingests `Manifest.db` directly, mapping two-character SHA-1 hashed folders (`3d/3d0d7e5fb2...`) to virtual iOS container trees without unpacking.
- **Volatile Memory (RAM) Key Carver (`ram_carver.py`)**: Carves 32- and 48-byte cryptographic keys from raw process memory dumps (`.dmp`, `.raw`, `.bin`) using Shannon entropy filtering.
- **Live USB Acquisition Engine (`acquisition.py`)**: Connects to physical iOS devices over USB via `usbmuxd`, dumps hardware & OS profiles, and executes end-to-end acquisition pipelines.
- **Lockdown Pairing Inspector (`pairing.py`)**: Locates and validates host-side iOS lockdown pairing certificates (`.plist`) on Windows (`%ProgramData%\Apple\Lockdown`) and macOS (`/var/db/lockdown`).

### 4. Deep Forensic Analytics & Intelligence Synthesis
- **Geospatial Route Drawer (`geospatial.py`)**: Harvests GPS waypoints from EXIF metadata and CoreLocation caches, generating interactive Leaflet maps with chronological path lines and Google Street View links. Exports to **GeoJSON** (QGIS) and **KML** (Google Earth).
- **Unified Master Timeline (`timeline.py`)**: Consolidates messages, calls, notes, and records across multiple messaging apps into a single chronological timeline, automatically detecting multi-channel burst anomalies.
- **Forensic Suspect Dossier Synthesizer (`lead_synthesis.py`)**: Profiles suspects, assesses threat tiers (`CRITICAL`, `HIGH`, `MEDIUM`), correlates watchlist hits (`watchlists.py`), and flags critical behavioral anomalies.
- **Social Network Communication Graph (`network_graph.py`)**: Visualizes communication networks, identifying central actors and betweenness centrality.
- **Consolidated SQLite Master Store (`consolidated_db.py`)**: Aggregates all decrypted records into a single unified SQLite database for SQL analysis and external eDiscovery tools.

### 5. Evidence Integrity & Chain of Custody (Rule 902(14))
- **ISO/IEC 27037:2012 & NIST SP 800-86 Certificates (`certificate.py`)**: Produces court-admissible PDF Chain of Custody Certificates satisfying Federal Rules of Evidence Rule 902(14).
- **Cryptographic Provenance Chains (`provenance.py`, `sha256_custom.py`)**: Maintains a strict SHA-256 hash-chain audit log of every operation.
- **Zero Key Leakage in Memory (`test_no_key_leak.py`)**: Master keys and candidate passphrases are zeroized in RAM to prevent exposure in logs, crash dumps, or swap files.
- **Independent Integrity Verifier (`verify_integrity.py`)**: Independent verification script allowing opposing counsel or peer examiners to mathematically verify evidence hashes.

---

## 💻 User Interfaces (3 Ways to Run)

### 1. Desktop GUI
A native desktop interface with real-time progress indicators, file pickers, and interactive results viewers:
```bash
python -m correlator.gui
```
*(Or launch directly by double-clicking `run_gui.bat` or `IOSCorrelator.exe` on Windows).*

### 2. Cyber Forensic Web Application
A modern, responsive web application backed by FastAPI with interactive charts, map viewers, and Swagger/ReDoc REST API documentation:
```bash
python run_webapp.py 8888
```
- Web Dashboard: **`http://127.0.0.1:8888`**
- REST API Documentation (Swagger): **`http://127.0.0.1:8888/docs`**
- Alternative ReDoc: **`http://127.0.0.1:8888/redoc`**

### 3. Command-Line Interface
A scriptable CLI designed for automated forensic pipelines, headless analysis servers, and batch processing.

---

## 🚀 Quick Start Guide

### Option A: Standalone Windows Binary (No Python Required)
For courtrooms, triage workstations, or field machines where installing Python is restricted:

1. Download the latest release from [GitHub Releases](https://github.com/shahheet4040/IOS-KeyChain-Correlater/releases):
   - `IOSCorrelator.exe` (Single-file executable, ~43 MB)
   - `IOSCorrelator-v2.4-Windows-x64.zip` (Complete portable archive)
2. Double-click `IOSCorrelator.exe` to launch the Desktop GUI immediately.
3. Or use from Windows Terminal / PowerShell:
   ```powershell
   .\dist\IOSCorrelator.exe run --root .\cases\case_01\extraction --keychain .\cases\case_01\keychain.json --out .\cases\case_01\out
   ```

### Option B: From Python Source (Cross-Platform)

#### 1. Prerequisites
- Python **3.10**, **3.11**, or **3.12**
- Git

#### 2. Clone Repository
```bash
git clone https://github.com/shahheet4040/IOS-KeyChain-Correlater.git
cd IOS-KeyChain-Correlater
```

#### 3. Setup Virtual Environment
```bash
# Create virtual environment
python -m venv .venv

# Activate environment:
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Windows (CMD):
.\.venv\Scripts\activate.bat
# Linux / macOS:
source .venv/bin/activate
```

#### 4. Install Dependencies
```bash
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
pip install -e .
```

*Linux Note (Ubuntu/Debian):*
```bash
sudo apt-get update && sudo apt-get install -y python3-tk libsqlcipher-dev libssl-dev
```

#### 5. Verify Installation
```bash
python -m correlator.cli doctor --fix
```

---

## 📖 Command-Line Interface (CLI) Reference

### Subcommand Catalog

| Subcommand | Description |
|:---|:---|
| `correlator run` | Execute end-to-end correlation, key scoring, decryption, and reporting pipeline |
| `correlator web` | Launch the FastAPI cyber forensic dashboard and REST API |
| `correlator gui` | Launch the native interactive Desktop GUI |
| `correlator ingest-dump` | Auto-ingest and normalize Cellebrite UFED, GrayKey, or iTunes backup dumps |
| `correlator search` | 128-D semantic vector search & keyword search across decrypted SQLite databases |
| `correlator map` | Harvest GPS waypoints and generate interactive Leaflet journey maps |
| `correlator timeline` | Extract cross-application chronological master timeline & detect multi-channel bursts |
| `correlator dossier` | Synthesize suspect profiles, threat levels, behavioral anomalies, and intelligence dossiers |
| `correlator carve` | Carve deleted records, freelists, and slack space from damaged SQLite databases |
| `correlator orphan` / `unlock` | Recover locked/orphan databases using container secrets, PIN dictionaries, and residual carving |
| `correlator acquire` | Live USB acquisition and hardware profiling from connected iOS devices via usbmuxd |
| `correlator pairing` | Discover and inspect host-side iOS lockdown pairing trust certificates |
| `correlator import-keychain` | Import & normalize raw Keychain exports (Frida, Cellebrite, Plist, XML, CSV) |
| `correlator doctor` | Run automated diagnostic health checks and self-healing fixes |
| `correlator evaluate` | Benchmark and evaluate generated reports against known ground-truth datasets |

---

### Detailed Command Recipes & Examples

#### 1. Full Correlation & Decryption Pipeline
```bash
python -m correlator.cli run \
  --root /path/to/ios_extraction \
  --keychain /path/to/keychain.json \
  --out out/case_001 \
  --export-dir out/case_001/decrypted \
  --deep-recover
```

#### 2. Auto-Ingest an iTunes / Finder Backup
```bash
python -m correlator.cli ingest-dump \
  --dump /path/to/iTunes_Backup_Folder \
  --out out/itunes_case \
  --analyze
```

#### 3. Semantic Neural Vector Search
```bash
python -m correlator.cli search \
  --dir out/case_001/decrypted \
  --keyword "offshore bank wire transfer" \
  --html out/case_001/search_report.html \
  --export out/case_001/search_hits.json
```

#### 4. Harvest GPS & Build Interactive Route Map
```bash
python -m correlator.cli map \
  --root /path/to/ios_extraction \
  --out out/case_001/geospatial \
  --open
```

#### 5. Cross-Application Master Timeline
```bash
python -m correlator.cli timeline \
  --dir out/case_001/decrypted \
  --out out/case_001/timeline \
  --max 25000 \
  --open
```

#### 6. Suspect Intelligence Dossiers & Leads
```bash
python -m correlator.cli dossier \
  --dir out/case_001/decrypted \
  --out out/case_001/dossiers \
  --open
```

#### 7. Carve Deleted Records from SQLite Freeblocks
```bash
python -m correlator.cli carve \
  --dir out/case_001/decrypted \
  --out out/case_001/carved_evidence
```

#### 8. Recover an Orphan Locked Database
```bash
python -m correlator.cli orphan \
  --db /path/to/locked_app.db \
  --container /path/to/AppContainer \
  --wordlist /path/to/pin_wordlist.txt \
  --out out/case_001/recovered_db
```

#### 9. Discover Connected iOS Devices (Live USB)
```bash
python -m correlator.cli acquire --devices
```

#### 10. Check Host Lockdown Pairing Records
```bash
python -m correlator.cli pairing --scan
```

#### 11. Normalize Raw Keychain Dump
```bash
python -m correlator.cli import-keychain \
  --input /path/to/raw_keychain.plist \
  --out out/case_001/keychain_normalized.json
```

---

## 🧪 Automated Testing & Validation

The suite is backed by an automated regression test suite covering all forensic modules, neural heads, and circuit breakers:

```bash
# Run full test suite:
python run_tests.py
# Or via pytest:
python -m pytest -v
```

```
============================= 237 passed in 82.32s =============================
```

### Forensic Hash Verification
An independent verification script is provided to verify that evidence files remain untampered relative to `report.json`:
```bash
python verify_integrity.py
```

---

## 📁 Repository & Project Structure

```
├── .github/
│   └── workflows/
│       ├── forensic_ci.yml          # Multi-OS CI matrix (Windows & Ubuntu, Python 3.10–3.12)
│       └── build_release.yml        # Automated PyInstaller executable & release bundle builder
├── dist/
│   ├── IOSCorrelator.exe            # Precompiled single-file Windows executable (43 MB)
│   └── IOSCorrelator-v2.4-Windows-x64.zip # Release bundle archive
├── src/correlator/
│   ├── acquisition.py               # Live USB device discovery & usbmuxd acquisition
│   ├── advanced_decryptor.py        # Multi-cipher SQLCipher compatibility matrix & orphan recovery
│   ├── carver.py                    # SQLite slack space & freeblock record carver
│   ├── case_compare.py              # Differential case comparison & delta tracker
│   ├── case_manager.py              # Multi-case lifecycle and audit state management
│   ├── certificate.py               # ISO/IEC 27037 & NIST SP 800-86 Forensic Certificates
│   ├── cli.py                       # Unified command-line interface (14 subcommands)
│   ├── consolidated_db.py           # Unified master SQLite evidence aggregator
│   ├── correlate.py / engine.py     # Correlation scoring & candidate pairing engine
│   ├── diagnostics.py               # System Doctor & automated environment healer
│   ├── dump_ingest.py               # Cellebrite / GrayKey / iTunes backup normalizer
│   ├── entity_recognition.py        # PII, crypto wallet, and suspect entity extractor
│   ├── evaluate.py                  # Ground-truth evaluation against forensic benchmarks
│   ├── export_formats.py            # Multi-format exports (Excel, JSON, CSV, GeoJSON, KML)
│   ├── geospatial.py                # GPS harvesting, Leaflet maps, & Journey Drawer
│   ├── gui.py                       # Native Desktop Tkinter Graphical User Interface
│   ├── importer.py / keychain.py    # Universal Keychain parser & Protection Class tagger
│   ├── inventory.py                 # Application container inventory & metadata collector
│   ├── itunes_backup.py             # Native Manifest.db iTunes / Finder backup parser
│   ├── lead_synthesis.py            # Suspect dossiers, threat ranking, & anomaly detection
│   ├── media_gallery.py             # Media extraction, EXIF analyzer, & gallery generator
│   ├── messaging_profiles.py        # Dedicated Signal, Telegram, and WhatsApp profiles
│   ├── network_graph.py             # Social network communications graph & centrality
│   ├── neural_key_scorer.py         # 12-D MLP neural network for key probability ranking
│   ├── neural_lead_triage.py        # Intent & contraband classifier + crypto wallet extractor
│   ├── neural_semantic_search.py    # 128-D conceptual vector search engine
│   ├── neural_vision_classifier.py  # Image classifier (Payment/ID Cards, Screenshots, Documents)
│   ├── pairing.py                   # Host-side iOS lockdown pairing record scanner
│   ├── pdf_report.py / report.py    # Executive PDF and HTML forensic reports
│   ├── pipeline.py                  # Core 11-step forensic correlation pipeline
│   ├── provenance.py                # SHA-256 audit log & hash-chain integrity
│   ├── ram_carver.py                # Volatile RAM / memory dump key carver
│   ├── scanner.py                   # iOS 16–18 container & Team ID normalizer
│   ├── search_engine.py             # SQL evidence keyword and pattern search engine
│   ├── sha256_custom.py             # Standalone SHA-256 algorithm implementation
│   ├── sqlcipher_util.py            # SQLite/SQLCipher connection timeout circuit breakers
│   ├── timeline.py                  # Cross-application chronological master timeline
│   ├── triage.py                    # Entity triage and alert generator
│   ├── wal.py                       # SQLite Write-Ahead Log journal frame parser
│   ├── watchlists.py                # Watchlist cross-referencing & suspect alerting
│   ├── whatsapp_crypt.py            # WhatsApp Crypt12/14/15 AES-GCM decryptor
│   └── web/                         # FastAPI backend & HTML5/JS cyber forensic dashboard
├── tests/                           # Complete automated test suite (237 tests)
├── build_exe.py                     # Standalone PyInstaller build script
├── run_webapp.py                    # Forensic Web App launcher with port conflict auto-switch
└── verify_integrity.py              # Independent evidence hash verifier
```

---

## ⚖️ Forensic Standards & Legal Compliance

This software is developed strictly for **authorized digital forensics investigations, law enforcement, corporate incident response, and lawful academic research**. It operates strictly within established digital evidence frameworks:

- **Federal Rules of Evidence Rule 902(14)**: Meets the requirements for self-authenticating digital evidence through cryptographically secure SHA-256 hash chains and deterministic repeatability.
- **ISO/IEC 27037:2012**: Adheres to the principles of digital evidence handling (authorization, preservation, documentation, and repeatability).
- **NIST SP 800-86**: Adheres to the NIST *Guide to Integrating Forensic Techniques into Incident Response*.
- **SEP Boundary**: Operates exclusively on lawfully acquired, decrypted physical or logical extractions. It does not tamper with or bypass hardware Secure Enclave Processors (SEP).

---

## 🤝 Contributing & License

Contributions, bug reports, and feature requests are welcome! Feel free to check the [Issues page](https://github.com/shahheet4040/IOS-KeyChain-Correlater/issues).

Distributed under the **MIT License**. See [`LICENSE`](LICENSE) for details.
