# MISP DDoS CLI Tool

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue)](https://www.python.org/downloads/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A production-ready command-line tool for creating and managing **DDoS** and **Artex** events in MISP, following the **Streamlined MISP DDoS Playbook** for shared MISP instances.

## 🎯 Purpose

This tool enables SOC analysts to efficiently create DDoS and Artex events in MISP with proper structure and tagging, ensuring consistency across multiple organizations sharing a MISP instance. It supports both **interactive manual entry** and **bulk CSV uploads** while enforcing security best practices and comprehensive validation.

## ✨ Features

### Core Functionality
- ✅ **Interactive Mode** - Guided prompts for manual event creation
- ✅ **Bulk Upload** - Process multiple events from CSV files (DDoS and Artex, mixed files allowed)
- ✅ **Update Check** - Tells you at startup when a newer version is available (never updates by itself)
- ✅ **Export Events** - Export all MISP events to JSON for SIEM ingestion
- ✅ **TLS Fingerprinting** - Support for JA3, JA4, JARM, HASSH and more
- ✅ **Playbook Compliance** - Automatic enforcement of MISP DDoS Playbook standards
- ✅ **Rich UI** - Beautiful terminal interface with progress tracking
- ✅ **Comprehensive Validation** - Input validation at all trust boundaries
- ✅ **Retry Logic** - Exponential backoff for transient failures
- ✅ **Detailed Logging** - Structured logging for debugging and auditing

### Security Features
- 🔒 **Defense-in-Depth** - Multiple layers of validation
- 🔒 **Secure-by-Design** - No hardcoded credentials, secure defaults
- 🔒 **Input Sanitization** - SQL injection and path traversal prevention
- 🔒 **SSL/TLS Support** - Configurable certificate verification
- 🔒 **Secret Management** - Environment variable-based configuration

### MISP DDoS Playbook Compliance
Automatically applies standardized tags and structure:
- **TLP Tag** (user-selected): `tlp:clear`, `tlp:green`, `tlp:amber`, or `tlp:red`
- **Workflow Tag** (automatic): `workflow:state="draft"` - All events start as drafts for LLM review
- **Event-type galaxy tag** (automatic, depends on the event type, see [Event Types](#event-types))
- **Structured Objects**: `ip-port` object with `ip-src` attributes for attackers and optional `ip-dst` for destinations, `annotation` for detailed information
- **TLS Fingerprints** (optional): JA3, JA3S, JA4 family, JARM, HASSH for encrypted traffic analysis
- **Streamlined Data**: Focus on attacker IPs (threat intelligence sharing), with optional destination IPs and annotation objects for context

### Event Types

Every event is either **DDoS** or **Artex**. The type decides which galaxy tags the event gets. Everything else (TLP, `workflow:state="draft"`, `ip-port` object, annotation, TLS fingerprints) is identical.

| | DDoS (default) | Artex |
|---|---|---|
| Fixed tag | `misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"` | `misp-galaxy:tool="ARTEX"` |
| Techniques | Not allowed | Optional, 0 to 3 |

Artex techniques (CSV: semicolon-separated; the key or the T-ID both work, case-insensitive):

| Key | Also accepted | Tag added |
|---|---|---|
| `scanning` | `T1595` | `misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"` |
| `exploitation` | `T1190` | `misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"` |
| `brute-force` | `T1110` | `misp-galaxy:mitre-attack-pattern="Brute Force - T1110"` |

Techniques are optional: if you only have an IP list and do not know what each IP did, leave them out. After upload the tool checks that MISP attached every expected tag **as a galaxy cluster** (a plain tag with the same name does not count); if the upload reply does not list the clusters, it reads the event back once. If a tag is missing (for example the server's galaxies are out of date, or the API user cannot tag), the event still exists as a draft. Bulk mode lists it under **Created, tags incomplete** with its full URL and the missing tags (it is not counted as Successful or Failed, and the run exits non-zero); interactive mode shows **Event created but tags incomplete**. Fix the tags in MISP and do not upload those rows again, or you get duplicate events.

**Note**: The workflow state is automatically set to "draft" for all new events. An LLM agent will review events and update the state to "complete" or "rejected" as part of the automated review workflow.

## 📋 Requirements

- **Python**: 3.8 - 3.13+ (tested with 3.13.7)
- **MISP Instance**: Accessible MISP server with API access
- **Network**: Connectivity to MISP instance (Tailscale, VPN, or direct)
- **Dependencies**: All have pre-built wheels (no compilation required)

## 🚀 Installation

### Quick Start (Recommended)

**Windows PowerShell:**
```powershell
git clone https://github.com/mispquickshareorg/misp-ddos-cli.git
cd misp-ddos-cli
.\setup.ps1
```

The `setup.ps1` script will:
1. ✅ Create a virtual environment
2. ✅ Install all dependencies (compatible with Python 3.8-3.13+)
3. ✅ Prompt you for MISP credentials (URL and API key)
4. ✅ Create `.env` configuration file
5. ✅ Test the connection to your MISP instance

**Note**: The script will NOT overwrite an existing `.env` file. To reconfigure, delete `.env` first or answer "y" when prompted.

**Troubleshooting Setup:**
- If dependencies fail to install, see [TROUBLESHOOTING.md](TROUBLESHOOTING.md)
- If you get "module not found" errors, delete `venv` folder and re-run `.\setup.ps1`
- Make sure to activate the virtual environment: `.\venv\Scripts\Activate.ps1`

**Linux/macOS:**
```bash
git clone https://github.com/mispquickshareorg/misp-ddos-cli.git
cd misp-ddos-cli
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python main.py test-connection  # Will prompt for credentials
```

**See [QUICKSTART.md](QUICKSTART.md) for detailed 5-minute setup guide.**

---

### Manual Installation (Advanced)

<details>
<summary>Click to expand manual installation steps</summary>

#### 1. Clone the Repository

```bash
git clone https://github.com/mispquickshareorg/misp-ddos-cli.git
cd misp-ddos-cli
```

#### 2. Create Virtual Environment

```powershell
# Windows PowerShell
python -m venv venv
.\venv\Scripts\Activate.ps1

# Linux/macOS
python3 -m venv venv
source venv/bin/activate
```

#### 3. Install Dependencies

**All Platforms (Python 3.8-3.13+):**
```bash
pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

**Note:** pandas and numpy have been removed from this project. CSV processing uses Python's built-in `csv` module for maximum compatibility.

#### 4. Configure Environment

Create a `.env` file in the project root:

```bash
# Manual creation
notepad .env  # Windows
nano .env     # Linux/macOS
```
</details>

#### Required Configuration (.env)

```ini
# MISP Instance Configuration
MISP_URL=https://your-misp-instance.example.com
MISP_API_KEY=your_api_key_here

# Security Settings
MISP_VERIFY_SSL=false  # Set to true for production with valid certs
MISP_TIMEOUT=30
MISP_MAX_RETRIES=3

# Check GitHub for a newer version at startup (notice only, never pulls)
MISP_CHECK_UPDATES=true

# Optional: Logging
LOG_LEVEL=INFO
LOG_FILE=misp_cli.log
```

---

## 📦 Dependencies

### Core Dependencies (Always Installed)
All dependencies are pure Python with pre-built wheels for Windows/Linux/macOS:

- **pymisp** (>=2.4.182) - MISP API client
- **requests** (>=2.31.0) - HTTP library
- **python-dotenv** (>=1.0.0) - Environment variable management
- **click** (>=8.1.7) - CLI framework
- **rich** (>=13.7.0) - Beautiful terminal formatting
- **tabulate** (>=0.9.0) - Table output
- **pydantic** (>=2.5.0) - Data validation
- **validators** (>=0.22.0) - Input validation utilities

**Total installation size:** ~50MB (vs ~250MB with pandas/numpy)

### Development/Testing Dependencies (Included)

The following testing dependencies are included in `requirements.txt`:
- **pytest** (>=7.4.3) - Testing framework
- **pytest-cov** (>=4.1.0) - Coverage reporting
- **pytest-mock** (>=3.12.0) - Mocking utilities
- **responses** (>=0.24.1) - HTTP response mocking

### What's NOT Included (Intentionally)

**pandas and numpy** were removed because:
- ❌ No pre-built wheels for Python 3.13 on Windows
- ❌ Require Visual Studio Build Tools to compile
- ❌ Add ~200MB to installation size
- ✅ Not needed - Python's `csv` module handles all CSV operations
- ✅ Built-in `csv.DictReader` is faster for our use case

**CSV processing** uses stdlib only:
- `csv.DictReader` - Read CSV files
- `pathlib.Path` - File handling
- `re` - Pattern matching for validation
- `datetime` - Date parsing

**Result:** Zero compilation dependencies, works on all Python versions 3.8-3.13+

---

## 📖 Usage
```

⚠️ **Security Note**: Never commit `.env` to version control!

---

## 📖 Usage

### Daily Usage

**Every time you want to use the tool:**

```powershell
# Windows - Activate virtual environment
.\venv\Scripts\Activate.ps1

# Linux/macOS - Activate virtual environment  
source venv/bin/activate

# Now use the tool
python main.py --help
```

💡 **Note**: You only run `setup.ps1` once during installation. For daily use, just activate the virtual environment.

---

### Quick Examples

#### Test Connection

First, verify your MISP connection:

```bash
python main.py test-connection
```

#### Interactive Mode

Create events manually with guided prompts:

```bash
python main.py interactive
```

**Features:**
- Step-by-step prompts with validation
- Real-time input validation
- Helpful hints and examples
- Summary before submission
- Rich terminal UI

**Example Session** (the first prompt is the event type; for Artex a techniques prompt appears after TLP, press Enter to skip):
```
Event type 1) DDoS  2) Artex [1]: 1
Event name: DDoS Attack from Botnet Infrastructure
Event date [2024-01-15]: 2024-01-15
Annotation text: Large-scale volumetric attack from known botnet infrastructure with sustained traffic
Attacker IP #1: 203.0.113.10
Attacker IP #2: 203.0.113.11
Attacker IP #3: [Enter to finish]
Destination IP #1 (Optional): [press Enter to skip]
TLP level (1-4): 2  # green
Fingerprint type (or Enter to skip): ja4
JA4 #1: t13d190900_9dc949149365_97f8aa674fd9
JA4 #2: [Enter to finish]
Fingerprint type (or Enter to skip): [Enter to skip]
```

### Bulk Upload Mode

Process multiple events from a CSV file:

```bash
# Upload events from CSV
python main.py bulk events.csv

# Validate without uploading (dry run)
python main.py bulk events.csv --dry-run

# Skip invalid rows instead of failing
python main.py bulk events.csv --skip-invalid

```

**Try the samples first.** Files in `templates/` named `sample_*.csv` are complete, valid examples (documentation IPs only). Check them, then upload:

```bash
# Artex only
python main.py bulk templates/sample_artex_events.csv --dry-run
python main.py bulk templates/sample_artex_events.csv

# DDoS and Artex in one file
python main.py bulk templates/sample_mixed_events.csv --dry-run
python main.py bulk templates/sample_mixed_events.csv
```

Uploads create real draft events on the MISP server in `.env`, so use a test instance for practice.

### Export Events to JSON

Export all MISP events for SIEM ingestion or sharing:

```bash
# Export to timestamped JSON file
python main.py export

# Export to specific file
python main.py export -o misp_events.json

# Export with pretty formatting (human-readable)
python main.py export -o events.json --pretty

# Export to custom directory
python main.py export -o exports/full_export.json --pretty
```

**Features:**
- Exports ALL events with complete details (attributes, objects, tags, galaxies)
- SIEM-ready JSON format
- Automatic timestamped filenames
- Progress tracking and statistics
- Compact or pretty-printed output

**Use Cases:**
- Import events into SIEM platforms (Splunk, ELK, QRadar, Sentinel)
- Share intelligence with other organizations
- Backup MISP event data
- Offline analysis and reporting

### CSV Template

Get information about the CSV format:

```bash
python main.py template
```

#### CSV File Format

**Templates vs samples** (both in `templates/`):

- `ddos_event_template.csv` and `artex_event_template.csv` are **templates**: instructions and example rows are commented out with `#`, and only the header line is live. Copy one, add your own rows. They are not meant to upload as-is (a template alone gives "No valid events").
- `sample_artex_events.csv`, `sample_mixed_events.csv`, `sample_events.csv` and `bulk_test_50_events.csv` are **samples**: ready-to-run files that pass `--dry-run`. `sample_events.csv` and `bulk_test_50_events.csv` are old-format DDoS files (no `event_type` column) and prove that old CSVs still work.

`python main.py template` prints the full field help.

**Required Columns:**
- `date` - Event date (YYYY-MM-DD or YYYY-MM-DD HH:MM:SS)
- `event_name` - Event title/name
- `attacker_ips` - Semicolon-separated attacker/source IPs launching the attack
- `annotation_text` - Detailed annotation text about the attack

**Optional Columns:**
- `event_type` - `ddos` or `artex` (case-insensitive). Blank or column missing = `ddos`
- `techniques` - Semicolon-separated Artex techniques: `scanning`, `exploitation`, `brute-force` or `T1595`, `T1190`, `T1110`. **Artex rows only**; a DDoS row with techniques is rejected
- `tlp` - TLP level: `clear`, `green`, `amber`, `red` (default: green)
- `destination_ips` - Semicolon-separated destination IPs being targeted (usually not shared)
- `destination_ports` - Semicolon-separated destination ports (usually not shared)
- `ja3` - JA3 client TLS fingerprints (32-char MD5, semicolon-separated)
- `ja3s` - JA3S server TLS fingerprints (32-char MD5)
- `ja4`, `ja4s`, `ja4h`, `ja4x`, `ja4t`, `ja4ts`, `ja4ssh` - JA4 family fingerprints
- `jarm` - JARM server fingerprints (62-char hex)
- `hassh`, `hasshserver` - SSH fingerprints (32-char MD5)

Notes: UTF-8 files saved by Excel (with a BOM) are accepted. Column names are matched case-insensitively with spaces trimmed (`Event_Type` works). A column that looks like a type or technique column but is not exactly `event_type` or `techniques` (for example `type` or `Event Type`) stops the file with an error, so Artex rows are never uploaded as DDoS by mistake; other unknown columns are ignored. A row with more filled cells than the header has columns, or a value under a header column with no name (for example after trailing commas in the header), is rejected (empty cells there are fine); a short row counts its missing cells as empty. Unknown event types, unknown techniques, or techniques on a DDoS row are reported with the row number. Domains and file hashes have no field of their own; put them in `annotation_text`.

**Example CSV** (a DDoS row without a type, a DDoS row with explicit type, and Artex rows):
```csv
date,event_name,event_type,techniques,tlp,attacker_ips,destination_ips,destination_ports,annotation_text
2026-03-10,Volumetric UDP Flood,ddos,,green,203.0.113.60;203.0.113.61,,,UDP flood sustained for 40 minutes
2026-03-11,HTTP Flood on Login API,,,amber,198.51.100.80,192.0.2.5,443,Blank event_type means DDoS
2026-03-03,Artex Port Scanning Campaign,artex,scanning,green,198.51.100.20,,,Wide port sweep across the perimeter
2026-03-04,Artex Multi-Stage Attempt,artex,scanning;exploitation;brute-force,amber,203.0.113.30,,,Scan then exploit then credential guessing
2026-03-05,Artex Exploit Attempt,Artex,T1190; T1110,amber,192.0.2.44,,,Exploit and password guessing using T-IDs
```
(Wrap annotation text containing commas in double quotes.)

### Update Check

At startup the tool runs `git fetch` in its own folder and compares with `origin/main`. If you are behind it prints:

```
Update available: N new commit(s) on main. Run 'git pull' in <dir> to update.
```

and carries on. It **never pulls or changes any file itself**; you decide when to run `git pull`. If git is missing, the folder is not a git checkout, you are offline, or the check times out, it is skipped quietly. To turn it off (offline or CI use), set `MISP_CHECK_UPDATES=false` in `.env`.

### Advanced Options

```bash
# Use custom .env file
python main.py --env-file /path/to/.env interactive

# Enable debug logging
python main.py --debug bulk events.csv

# Show version
python main.py --version

# Show help
python main.py --help
python main.py bulk --help
python main.py export --help
```

### Available Commands

- `interactive` - Create events manually with guided prompts
- `bulk` - Upload multiple events from CSV file
- `export` - Export all MISP events to JSON format
- `test-connection` - Verify MISP connectivity
- `template` - Display CSV template information

## 🏗️ Project Structure

```
misp-ddos-cli/
├── src/
│   ├── __init__.py
│   ├── misp_client.py       # MISP API client with retry logic
│   ├── csv_processor.py     # CSV validation and processing
│   ├── cli_interactive.py   # Interactive CLI interface
│   ├── cli_bulk.py          # Bulk upload CLI interface
│   ├── update_check.py      # Startup update notice (check only, never pulls)
│   └── config.py            # Configuration management
├── tests/
│   ├── __init__.py
│   └── test_misp_cli.py     # Comprehensive test suite
├── templates/
│   ├── ddos_event_template.csv   # Template: DDoS (header live, examples commented)
│   ├── artex_event_template.csv  # Template: Artex (header live, examples commented)
│   ├── sample_artex_events.csv   # Sample: Artex rows, ready to upload
│   ├── sample_mixed_events.csv   # Sample: DDoS and Artex in one file
│   ├── sample_events.csv         # Sample: old-format DDoS file
│   └── bulk_test_50_events.csv   # Sample: 50 DDoS rows
├── main.py                  # CLI entry point
├── requirements.txt         # Python dependencies
├── .env.example            # Example environment configuration
├── .gitignore              # Git ignore rules
└── README.md               # This file
```

## 🧪 Testing

Run the comprehensive test suite:

```bash
# Install test dependencies (already in requirements.txt)
pip install pytest pytest-cov pytest-mock

# Run all tests
pytest tests/ -v

# Run with coverage report
pytest tests/ --cov=src --cov-report=html

# Run specific test class
pytest tests/test_misp_cli.py::TestMISPClient -v
```

**Test Coverage:**
- ✅ Security validation (SQL injection, path traversal)
- ✅ Input validation (IPs, ports, dates, TLP levels)
- ✅ CSV processing (valid/invalid data, edge cases, event types and techniques)
- ✅ MISP client operations (connection, event creation)
- ✅ Configuration loading and validation
- ✅ Error handling and retries

## 🔒 Security Considerations

### Known Limitations
1. **API Key Security**: API keys are stored in `.env` - ensure proper file permissions
2. **SSL Verification**: Can be disabled for self-hosted instances - use only on trusted networks
3. **Input Validation**: Event names and descriptions are not sanitized for display (assumed trusted)
4. **Rate Limiting**: No built-in rate limiting - MISP server may enforce limits

### Best Practices
- ✅ Store `.env` outside version control
- ✅ Use SSL verification in production (`MISP_VERIFY_SSL=true`)
- ✅ Rotate API keys regularly
- ✅ Review logs for security events
- ✅ Limit CSV file sizes (default: 10MB max)
- ✅ Validate data sources before bulk upload
- ✅ Use TLP tags appropriately for data sensitivity

## 🐛 Troubleshooting

### Connection Issues

**Problem**: `Connection Error: Failed to connect to MISP`

**Solutions:**
1. Verify `MISP_URL` is correct in `.env`
2. Check `MISP_API_KEY` is valid
3. Ensure MISP instance is running and accessible
4. For Tailscale: Verify Tailscale is connected
5. For self-signed certs: Set `MISP_VERIFY_SSL=false`
6. Check firewall/network settings

### CSV Validation Errors

**Problem**: `CSV Validation Error: Invalid IP address`

**Solutions:**
1. Verify IP addresses are in correct format (IPv4: `192.168.1.1` or IPv6: `2001:db8::1`)
2. Check for extra spaces or special characters
3. Ensure semicolons (`;`) are used to separate multiple IPs
4. Validate date format: `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`
5. Check `event_type` is `ddos` or `artex`, and that `techniques` are only on Artex rows (`scanning`, `exploitation`, `brute-force`, or `T1595`, `T1190`, `T1110`)

### Import Errors

**Problem**: `ModuleNotFoundError: No module named 'pymisp'`

**Solution:**
```bash
# Ensure virtual environment is activated
# Windows
.\venv\Scripts\Activate.ps1

# Install dependencies
pip install -r requirements.txt
```

### Permission Errors

**Problem**: `PermissionError: [Errno 13] Permission denied: '.env'`

**Solution:**
```bash
# Windows - Set file permissions
icacls .env /grant:r "%USERNAME%:(R,W)"

# Linux/macOS
chmod 600 .env
```

## 📝 Contributing

We welcome contributions! Please follow these guidelines:

1. **Security First**: All contributions must follow secure coding practices
2. **Test Coverage**: Add tests for new features
3. **Documentation**: Update README and docstrings
4. **Code Style**: Follow PEP 8, use Black formatter
5. **Commit Messages**: Use clear, descriptive commit messages

### Development Setup

```bash
# Install development dependencies
pip install -r requirements.txt
pip install black pylint mypy

# Format code
black src/ tests/

# Lint code
pylint src/

# Type check
mypy src/
```

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- MISP Project - https://www.misp-project.org/
- MITRE ATT&CK Framework - https://attack.mitre.org/
- Traffic Light Protocol (TLP) - https://www.first.org/tlp/

## 📞 Support

For issues and questions:
- **GitHub Issues**: https://github.com/mispquickshareorg/misp-ddos-cli/issues
- **Documentation**: See [USAGE.md](USAGE.md) for detailed examples
- **MISP Project**: https://www.misp-project.org/documentation/

---

**Built with ❤️ for SOC Analysts**

*Following defense-in-depth principles and secure-by-design practices*
