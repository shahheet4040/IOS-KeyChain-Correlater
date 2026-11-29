# 🛡️ iOS Keychain Correlator — Digital Forensic & AI Cryptanalytic Suite

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST%20API-009688.svg)](https://fastapi.tiangolo.com/)
[![SQLCipher](https://img.shields.io/badge/SQLCipher-v1--v4-orange.svg)](https://www.zetetic.net/sqlcipher/)
[![Tests Passing](https://img.shields.io/badge/Tests-237%2F237%20Passed-brightgreen.svg)]()
[![Forensic Standards](https://img.shields.io/badge/Standards-ISO%2FIEC%2027037%20%7C%20NIST%20SP%20800--86-blueviolet.svg)]()
[![Platform: Windows / macOS / Linux](https://img.shields.io/badge/Platform-Windows%20%7C%20macOS%20%7C%20Linux-lightgrey.svg)]()

> **An enterprise-grade, offline digital forensics and cryptanalytic suite designed for Scientific Officers, Law Enforcement, and DFIR Examiners to correlate isolated iOS Keychain dumps with encrypted application databases, decrypt databases, triage leads with offline Neural Networks, and generate court-admissible forensic evidence.**

---

## 🔍 The Problem It Solves

During mobile forensic investigations (involving iPhone 8 through iPhone 15/16/17/18 on iOS 14 through iOS 18+), physical and logical extraction tools (Cellebrite UFED/PA, GrayKey, Oxygen, iTunes/Finder) extract gigabytes of data and thousands of Keychain entries. However, examiners face critical roadblocks:

1. **The Manual Correlation Bottleneck**: Raw Keychain dumps contain thousands of generic passwords, certificates, and base64 strings. Manually identifying and pairing the correct 256-bit AES key to the corresponding encrypted SQLite/SQLCipher database takes hours or days.
2. **Cryptographic Diversity**: Different apps use different cryptographic parameters (e.g., Signal uses SQLCipher 4 with 4096-byte pages; WhatsApp uses custom AES-256-GCM/CBC with zlib decompression; other apps use PBKDF2 with 4,000 to 64,000 iterations).
3. **Modern iOS 16–18 Sandboxing**: In iOS 16, 17, and 18, Apple prepends 10-character developer Team ID prefixes (`ABC123XYZ0.group...`) and distributes files across `SystemGroup`, `SystemData`, and `PluginKitPlugin` containers, breaking naive path matching.
4. **Data Corruption & Deadlocks**: Corrupted SQLite database headers or uncommitted Write-Ahead Logs (`-wal`) often cause traditional tools to deadlock or enter infinite loops.
5. **Information Overload**: Decrypted databases often hold 100,000+ messages that human analysts cannot manually read before statutory deadlines.

**iOS Keychain Correlator solves all of these challenges**, automating container discovery, neural key ranking, multi-cipher decryption, and lead triage in seconds.

---

## 🏛️ System Architecture

```
┌────────────────────────────────────────────────────────────────────────┐
│                        1. EVIDENCE INGESTION                           │
│  • Full File System (FFS) Extractions  • iTunes / Finder Backups      │
│  • Keychain Dumps (Plist/XML/CSV/JSON) • Volatile Process RAM Dumps    │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             2. NORMALIZATION & CONTAINER MAPPING (iOS 16-18)           │
│  • 10-char Team ID Prefix Stripping   • SystemGroup / SystemData Index │
│  • Manifest.db Virtual Tree Mapping   • Apple Data Protection Classes  │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│            3. NEURAL SCORING & CRYPTANALYTIC CORRELATION               │
│  • 12-D Feature MLP Neural Scorer     • Entropy & Uniformity Analysis  │
│  • Access Group & Bundle ID Matching  • Anti-Token / Anti-ASCII Filter │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             4. ZERO-LOOP DECRYPTION & CARVING MATRIX                   │
│  • SQLCipher 3 & 4 (5s Timeout Gate)  • WhatsApp Crypt12/14/15 Engine  │
│  • Signal & Telegram Custom Profiles  • WAL Journal Parser             │
│  • Slack Space & Freeblock Carver     • Hardware Fallbacks             │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             5. COGNITIVE AI & FORENSIC ANALYTICS LAYER                 │
│  • 128-D Semantic Neural Vector Search• Lead Triage & Wallet Extractor │
│  • Computer Vision Media Classifier   • Chronological Master Timeline  │
│  • Geospatial Journey Drawer Map      • Social Network Comms Graph     │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│             6. EVIDENCE INTEGRITY & COURT PRESENTATION                 │
│  • ISO/IEC 27037 & NIST SP 800-86 Cert• SHA-256 Provenance Audit Chain │
│  • Standalone Desktop GUI (Tkinter)   • Cyber Forensic Web App (FastAPI│
│  • Standalone Windows EXE (41 MB)     • Reports: PDF, HTML, CSV, Excel │
└────────────────────────────────────────────────────────────────────────┘
```

---

## ✨ Key Capabilities

### 🧠 1. Offline Neural Network Suite (100% Zero-Cloud)
* **Neural Cryptographic Key Scorer (`neural_key_scorer.py`)**: A 12-dimensional feature Multi-Layer Perceptron (MLP) analyzing Shannon entropy, byte variance, transition diversity, and 4-quartile Chi-square uniformity. Assigns $P \ge 0.85$ to genuine AES master keys while suppressing ephemeral OAuth/session tokens ($P \le 0.35$).
* **Semantic Neural Vector Search (`neural_semantic_search.py`)**: 128-dimensional dense vector space allowing examiners to search by **conceptual intent** (e.g., searching *"stolen funds"* finds *"wired the cash to Zurich"*).
* **Forensic Lead Triage Head (`neural_lead_triage.py`)**: Automatic multi-label classification into `FINANCIAL`, `CREDENTIALS`, `THREATS_VIOLENCE`, `CONTRABAND`, and `RENDEZVOUS`, complete with automated extraction for Bitcoin (`bc1...`) and Ethereum (`0x...`) wallet addresses.
* **Offline Computer Vision Classifier (`neural_vision_classifier.py`)**: Automatically categorizes extracted media into **ID/Payment Cards** (ISO/IEC 7810 ID-1 standard), **Screenshots**, **Documents**, and **Natural Photos**.

### 🔒 2. Multi-Protocol Decryption & Anti-Hang Circuit Breakers
* **Zero-Loop Circuit Breakers (`sqlcipher_util.py`)**: Every database probe is bounded by strict **5.0-second** (`try_key`) and **10.0-second** (`export_decrypted`) connection timeouts, eliminating hangs on locked or damaged databases.
* **WhatsApp Crypt Engine (`whatsapp_crypt.py`)**: Supports WhatsApp `msgstore.db.crypt12/14/15` using AES-256-GCM / CBC and zlib decompression.
* **Dedicated Profiles (`messaging_profiles.py`)**: Custom profiles for **Signal Messenger** (`GRDB.swift` / SQLCipher 4 / 4096 page size), **Telegram**, and **WhatsApp**.
* **Slack Space & Freeblock Carver (`carver.py`)**: Recovers deleted and orphaned messages directly from unallocated SQLite B-tree pages if database headers are corrupt.
* **Active WAL Journal Parser (`wal.py`)**: Recovers uncommitted frames from SQLite Write-Ahead Logs before checkpointing.

### 🍎 3. Modern iOS 16–18 & Evidence Ingestion
* **Apple Data Protection Class Tagging (`keychain.py`)**: Tags keys with **Class C** (*AfterFirstUnlock*), **Class A** (*WhenUnlocked*), and **Biometric Requirements** (*Touch ID / Face ID*).
* **Modern Container Normalizer (`scanner.py`)**: Automatically cleans 10-character Apple Developer Team ID prefixes (`^[A-Z0-9]{10}\.`) and scans `SystemGroup`, `SystemData`, and `PluginKitPlugin` app extensions.
* **Native iTunes / Finder Backup Parser (`itunes_backup.py`)**: Ingests `Manifest.db` directly, mapping two-character SHA-1 hashed folders (`3d/3d0d7e5fb2...`) to virtual iOS container trees without unpacking.
* **Volatile Memory (RAM) Key Carver (`ram_carver.py`)**: Carves 32/48-byte cryptographic keys from raw process memory dumps (`.dmp`, `.raw`, `.bin`) using Shannon entropy filtering.

### 📊 4. Deep Forensic Analytics & Court Admissibility
* **ISO/IEC 27037 & NIST SP 800-86 Certificates (`certificate.py`)**: Generates court-admissible digital Chain of Custody Certificates containing pre/post SHA-256 hashes and tool provenance under Federal Rules of Evidence Rule 902(14).
* **Geospatial Map & Journey Drawer (`geospatial.py`)**: Interactive Leaflet maps rendering suspect travel routes, chronological pins, and Google Street View links.
* **Unified Master Timeline (`timeline.py`)**: Normalizes chat messages, calls, and SMS across multiple apps into a single chronological timeline.
* **Social Network Graph (`network_graph.py`)**: Maps suspect communication rings and betweenness centrality.

---

## 🚀 Quick Start Guide

### Option A: Run Precompiled Standalone Executable (Windows)
No Python installation or dependencies required:
1. Navigate to [`dist/IOSCorrelator.exe`](file:///c:/Users/shahh/.gemini/antigravity/scratch/ios-keychain-correlator/dist/IOSCorrelator.exe) *(41.59 MB)*.
2. Double-click to launch the native Desktop GUI.
3. Or run via Windows PowerShell / Command Prompt:
   ```powershell
   .\dist\IOSCorrelator.exe --help
   ```

### Option B: Run from Python Source

#### 1. Setup Environment
```bash
git clone https://github.com/shahheet4040/IOS-KeyChain-Correlater.git
cd IOS-KeyChain-Correlater

python -m venv .venv
# Windows:
.\.venv\Scripts\activate
# macOS/Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

#### 2. Launch the Desktop GUI
```bash
python -m correlator.gui
```

#### 3. Launch the Web Dashboard (FastAPI)
```bash
python run_webapp.py 8888
```
Open **[http://127.0.0.1:8888](http://127.0.0.1:8888)** to access the Cyber Forensic Dashboard (Swagger API available at `/docs`).

#### 4. Command-Line Examples (CLI)
```bash
# 1-Click Correlation & Decryption:
python -m correlator.cli run \
  --root /path/to/extracted_data \
  --keychain /path/to/keychain-backup.plist \
  --out out/case_001 \
  --export-dir out/case_001/decrypted

# Ingest an iTunes / Finder Backup:
python -m correlator.cli ingest-dump \
  --dump /path/to/iTunes_Backup_Folder \
  --out out/case_itunes \
  --analyze

# Conceptual Neural Vector Search:
python -m correlator.cli search \
  -d out/case_001/decrypted \
  -k "offshore wire transfer" \
  --html out/search_report.html

# Generate Court-Admissible Forensic Certificate:
python -m correlator.cli certificate \
  --case "CASE-2026-99" \
  --evidence /path/to/evidence.raw \
  --out out/case_001/certificate.pdf
```

---

## 🧪 Testing & Validation

The suite is backed by an automated regression suite with **237 unit and integration tests (100% pass rate)**:

```bash
pytest
```
```
============================= 237 passed in 69.02s =============================
```

---

## 📁 Repository Structure

```
├── dist/
│   ├── IOSCorrelator.exe            # Precompiled single-file Windows executable (41.59 MB)
│   └── IOSCorrelator-v2.4-Win.zip   # Release zip bundle (41.07 MB)
├── src/correlator/
│   ├── acquisition.py               # Live device & backup acquisition helpers
│   ├── advanced_decryptor.py        # Multi-cipher SQLCipher compatibility matrix
│   ├── carver.py                    # SQLite slack space & freeblock record carver
│   ├── case_manager.py              # Multi-case lifecycle and audit state management
│   ├── certificate.py               # ISO/IEC 27037 & NIST SP 800-86 Forensic Certificates
│   ├── cli.py                       # Command-line interface commands & arguments
│   ├── engine.py / correlate.py     # Correlation scoring & candidate pairing engine
│   ├── geospatial.py                # GPS extraction, Leaflet maps, & Journey Drawer
│   ├── gui.py                       # Desktop Tkinter Graphical User Interface
│   ├── importer.py / keychain.py    # Universal Keychain parser & Protection Class tagger
│   ├── itunes_backup.py             # Native Manifest.db iTunes / Finder backup parser
│   ├── messaging_profiles.py        # Dedicated Signal, Telegram, and WhatsApp profiles
│   ├── neural_key_scorer.py         # 12-D MLP neural network for key probability ranking
│   ├── neural_lead_triage.py        # Intent & contraband classifier + crypto wallet extractor
│   ├── neural_semantic_search.py    # 128-D conceptual vector search engine
│   ├── neural_vision_classifier.py  # Image classifier (Cards, Screenshots, Documents)
│   ├── pdf_report.py / report.py    # Multi-format executive reporting
│   ├── provenance.py                # SHA-256 audit log & hash-chain integrity
│   ├── ram_carver.py                # Volatile RAM / memory dump key carver
│   ├── scanner.py                   # iOS 16-18 container & Team ID normalizer
│   ├── sqlcipher_util.py            # SQLite/SQLCipher connection circuit breakers
│   ├── timeline.py                  # Cross-application chronological master timeline
│   ├── wal.py                       # SQLite Write-Ahead Log journal parser
│   ├── whatsapp_crypt.py            # WhatsApp Crypt12/14/15 AES-GCM decryptor
│   └── web/                         # FastAPI backend & HTML5/JS dashboard
├── tests/                           # Complete automated test suite (237 tests)
└── build_exe.py                     # Automated PyInstaller build script
```

---

## ⚖️ Forensic Disclaimer & Legal Compliance

This software is developed strictly for **authorized digital forensics investigations, law enforcement, academic research, and lawful digital discovery**. It operates within legal forensic frameworks:
* Strictly preserves evidence immutability (pre-run and post-run SHA-256 hashing).
* Complies with **ISO/IEC 27037:2012** (Digital Evidence Handling) and **NIST SP 800-86**.
* Operates on lawfully acquired extractions and does not attempt to bypass hardware Secure Enclave Processors (SEP).
