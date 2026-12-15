# MISP DDoS CLI - Detailed Usage Guide

This guide provides comprehensive examples and workflows for using the MISP DDoS CLI tool to create **DDoS** and **Artex** events.

## Table of Contents

1. [Quick Start](#quick-start)
   - [Event Types](#event-types)
   - [Update Check](#update-check)
2. [Interactive Mode Examples](#interactive-mode-examples)
3. [Bulk Upload Examples](#bulk-upload-examples)
4. [Export Events Examples](#export-events-examples)
5. [CSV Template Guide](#csv-template-guide)
6. [Common Workflows](#common-workflows)
7. [Error Handling](#error-handling)
8. [Best Practices](#best-practices)

## Quick Start

### First-Time Setup

```powershell
# 1. Clone and navigate to repository
git clone https://github.com/mispquickshareorg/misp-ddos-cli.git
cd misp-ddos-cli

# 2. Create virtual environment
python -m venv venv
.\venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure MISP connection
cp .env.example .env
notepad .env  # Edit with your MISP details

# 5. Test connection
python main.py test-connection
```

### Verify Installation

```bash
# Check version
python main.py --version

# View help
python main.py --help

# Test MISP connectivity
python main.py test-connection
```

### Event Types

Every event is **DDoS** (default) or **Artex**. The type decides the galaxy tag(s) added automatically:

| | DDoS | Artex |
|---|---|---|
| Fixed tag | `misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"` | `misp-galaxy:tool="ARTEX"` |
| Techniques | Not allowed | Optional, 0 to 3 |

Artex techniques (key or T-ID, case-insensitive):

| Key | Also accepted | Tag added |
|---|---|---|
| `scanning` | `T1595` | `misp-galaxy:mitre-attack-pattern="Active Scanning - T1595"` |
| `exploitation` | `T1190` | `misp-galaxy:mitre-attack-pattern="Exploit Public-Facing Application - T1190"` |
| `brute-force` | `T1110` | `misp-galaxy:mitre-attack-pattern="Brute Force - T1110"` |

All events also get a `tlp:` tag (your choice) and `workflow:state="draft"`. Techniques are optional; leave them out if you do not know what each IP did. After upload the tool verifies that MISP attached every expected tag as a galaxy cluster (a plain tag with the same name does not count; if the upload reply lacks the clusters the event is read back once). If one is missing the event still exists as a draft: bulk mode lists it under **Created, tags incomplete** with its full URL and missing tags (not Successful, not Failed; the run exits non-zero), interactive mode shows **Event created but tags incomplete**. Usually the server's galaxies need updating or the API user lacks tagger rights. Fix the tags in MISP; do not upload those rows again.

### Update Check

At startup the tool fetches from GitHub in its own folder and, if you are behind `origin/main`, prints:

```
Update available: N new commit(s) on main. Run 'git pull' in <dir> to update.
```

It then carries on. It never pulls or modifies any file; run `git pull` yourself when you want the update. No git, not a checkout, offline or timeout all skip the check quietly. Disable it with `MISP_CHECK_UPDATES=false` in `.env`.

## Interactive Mode Examples

### Example 1: Simple DDoS Event

Create a basic DDoS event with minimal information:

```bash
python main.py interactive
```

**Input:**
```
Event type 1) DDoS  2) Artex [1]: 1
Event name: Web Server DDoS Attack
Event date [2024-10-26]: 2024-10-26
Annotation text: HTTP flood from botnet targeting e-commerce platform with sustained volumetric traffic
Attacker IP #1: 203.0.113.50
Attacker IP #2: 203.0.113.51
Attacker IP #3: [press Enter to finish]
Destination IP #1 (Optional): [press Enter to skip]
TLP level (1-4): 2  # green
Fingerprint type (or Enter to skip): [press Enter to skip]
Submit this event to MISP? [Y/n]: Y
```

**Output:**
```
✅ Event created successfully!

Event ID:       1234
Event UUID:     5f4dcc3b-5aa7-65d3-b6d5-3bd4e8b9e8a1
Event URL:      https://your-misp-instance.example.com/events/view/1234
```

### Example 1b: Artex Event

The first prompt is the event type. Choose `2` for Artex. After the TLP prompt you are asked for techniques (comma-separated numbers, Enter to skip):

```
Event type 1) DDoS  2) Artex [1]: 2
Event name: Scan and exploit attempts against web servers
...
TLP level (1-4): 2  # green
Techniques (Optional)
  1. Active Scanning - T1595
  2. Exploit Public-Facing Application - T1190
  3. Brute Force - T1110
Techniques: 1,2
```

The summary shows the Event Type and Techniques before you confirm. The event is tagged `misp-galaxy:tool="ARTEX"` plus the chosen techniques.

### Example 2: Multi-Source DDoS with Ports

Create an event with multiple attackers and port information:

```bash
python main.py interactive
```

**Input:**
```
Event name: Multi-Vector DDoS Campaign
Event date: 2024-10-26 14:30:00
Annotation text: Coordinated botnet attack targeting critical infrastructure services
Attacker IP #1: 203.0.113.100
Attacker IP #2: 203.0.113.101
Attacker IP #3: 203.0.113.102
Attacker IP #4: 203.0.113.103
Attacker IP #5: [press Enter to finish]
Destination IP #1 (Optional): [press Enter to skip]
TLP level: 2  # green
```

### Example 3: High-Sensitivity Event

Create an event with restricted sharing:

```bash
python main.py interactive
```

**Input:**
```
Event name: Nation-State APT DDoS
Event date: 2024-10-26
Annotation text: Suspected nation-state actor conducting reconnaissance via DDoS with sophisticated patterns
Attacker IP #1: 203.0.113.200
Attacker IP #2: 203.0.113.201
Attacker IP #3: [press Enter to finish]
Destination IP #1 (Optional): [press Enter to skip]
TLP level: 4  # red (restricted sharing)
```

### Example 4: Event with TLS Fingerprints

Create an event with encrypted traffic indicators:

```bash
python main.py interactive
```

**Input:**
```
Event name: Encrypted Botnet C2 DDoS
Event date: 2024-10-26
Annotation text: DDoS traffic with known malicious JA4 fingerprint from Mirai variant
Attacker IP #1: 198.51.100.50
Attacker IP #2: [press Enter to finish]
Destination IP #1 (Optional): [press Enter to skip]
TLP level: 2  # green
Fingerprint type (or Enter to skip): ja4
JA4 #1: t13d190900_9dc949149365_97f8aa674fd9
JA4 #2: [press Enter to finish]
Fingerprint type (or Enter to skip): ja3
JA3 #1: a0e9f5d64349fb13f5e0cd8c6e6e6e6e
JA3 #2: [press Enter to finish]
Fingerprint type (or Enter to skip): [press Enter to finish]
```

**Supported TLS Fingerprint Types:**
| Type | MISP Attribute | Format | Description |
|------|---------------|--------|-------------|
| `ja3` | `ja3-fingerprint-md5` | 32-char MD5 | JA3 client TLS fingerprint |
| `ja3s` | `ja3-fingerprint-md5` | 32-char MD5 | JA3S server TLS fingerprint |
| `ja4` | `text` | Alphanumeric | JA4 client fingerprint (modern) |
| `ja4s`, `ja4h`, `ja4x`, `ja4t`, `ja4ts`, `ja4ssh` | `text` | Alphanumeric | JA4 family variants |
| `jarm` | `jarm-fingerprint` | 62-char hex | JARM active server fingerprint |
| `hassh` | `hassh-md5` | 32-char MD5 | HASSH SSH client fingerprint |
| `hasshserver` | `hasshserver-md5` | 32-char MD5 | HASSH SSH server fingerprint |

**Note:** JA4 family fingerprints don't have native MISP types yet, so they're stored as `text` with format `JA4: <value>` for searchability.

## Bulk Upload Examples

### Example 1: Basic Bulk Upload

Upload multiple events from a CSV file:

```bash
# Create CSV file with events
# (Use template: templates/ddos_event_template.csv)

# Upload all events
python main.py bulk events.csv
```

**Sample CSV (events.csv):**
```csv
date,event_name,tlp,attacker_ips,destination_ips,destination_ports,annotation_text,ja3,ja4
2024-10-26,Retail DDoS Wave 1,green,203.0.113.10;203.0.113.11,,,First wave of retail sector attacks from botnet infrastructure,,
2024-10-26,Encrypted Botnet DDoS,green,198.51.100.20;198.51.100.21,,,Encrypted C2 traffic with known JA4,a0e9f5d64349fb13f5e0cd8c6e6e6e6e,t13d190900_9dc949149365_97f8aa674fd9
2024-10-27,DNS Amplification,green,203.0.113.30,,,DNS amplification attack exploiting open resolvers,,
```

**Output:**
```
📊 Upload Results

Metric              Value
──────────────────────────
Total Events            3
Successful              3
Failed                  0
Duration           4.52s
Avg Time/Event     1.51s

✅ Successfully Created Events:
Event Name                          Event ID    UUID
────────────────────────────────────────────────────
Retail DDoS Wave 1                     1235    a1b2c3d4...
Retail DDoS Wave 2                     1236    e5f6g7h8...
DNS Amplification                      1237    i9j0k1l2...

🎉 All 3 events uploaded successfully!
```

### Example 1b: Sample Files (DDoS and Artex)

`templates/` holds two kinds of CSV:

- **Templates** (`ddos_event_template.csv`, `artex_event_template.csv`): instructions and examples are commented out with `#`, only the header is live. Copy one and add your rows. A template alone has no data rows, so it will not upload.
- **Samples** (`sample_artex_events.csv`, `sample_mixed_events.csv`, plus the older DDoS-only `sample_events.csv` and `bulk_test_50_events.csv`): complete files that pass `--dry-run`.

```bash
# Artex samples
python main.py bulk templates/sample_artex_events.csv --dry-run
python main.py bulk templates/sample_artex_events.csv

# Mixed DDoS + Artex samples
python main.py bulk templates/sample_mixed_events.csv --dry-run
python main.py bulk templates/sample_mixed_events.csv
```

The results table has a Type column so a mixed upload is easy to read. Uploads create real draft events on the server configured in `.env`; use a test instance for practice.

### Example 2: Dry Run Validation

Validate CSV without uploading to MISP:

```bash
python main.py bulk events.csv --dry-run
```

**Use Case:** Validate large CSV files before committing to upload.

### Example 3: Skip Invalid Rows

Process valid rows and skip invalid ones:

```bash
python main.py bulk events_with_errors.csv --skip-invalid
```

**Sample Output:**
```
⚠️  Invalid Rows Detected:

Row    Error
────────────────────────────────────────────────────
  3    Row 3: Invalid attacker IP address '999.999.999.999'
  5    Row 5: Missing required field 'annotation_text'
  7    Row 7: Techniques are only allowed for Artex events

📊 Upload Results

Metric              Value
──────────────────────────
Total Events            7
Successful              4
Failed                  0
Duration           5.23s

⚠️  Partial success: 4 uploaded, 3 failed validation
```

### Example 3b: Event Created but Tags Incomplete

If MISP creates an event but does not attach a galaxy tag (old galaxies on the server, or no tagger rights), the event is listed separately:

```
⚠️  Created, tags incomplete:

These events exist as drafts — fix tags in MISP, do NOT re-upload these rows.

Event Name                   Event ID  URL                                      Missing Tags
Artex Port Scanning Campaign     1240  https://misp.example.com/events/view/1240  misp-galaxy:tool="ARTEX"
  Event 1240: https://misp.example.com/events/view/1240
```

These events count neither as Successful nor as Failed, and the command exits with code 1. Fix the tags on those events in MISP (or delete them) instead of uploading the rows again.

### Example 4: Validate Everything First

To avoid a partly uploaded file, validate first and fix every reported row:

```bash
python main.py bulk events.csv --dry-run
```

**Use Case:** Strict checking for production uploads. Upload only after the dry run is clean.

## Export Events Examples

### Example 1: Basic Export

Export all MISP events to JSON with automatic timestamped filename:

```bash
python main.py export
```

**Output:**
```
📥 MISP Event Export

Output file: C:\path\to\misp_events_export_2024-10-27_143025.json
Pretty print: No

🔗 Connecting to MISP instance...
✓ Connected successfully

📤 Exporting all events from MISP...
✓ Successfully retrieved 249 events

┏━━━━━━━━━━━━━━━━━━┳━━━━━━━┓
┃ Metric           ┃ Count ┃
┡━━━━━━━━━━━━━━━━━━╇━━━━━━━┩
│ Events           │   249 │
│ Total Attributes │  1461 │
│ Total Objects    │   117 │
└──────────────────┴───────┘

💾 Writing to JSON file...
✓ Export complete!

📄 File saved: C:\path\to\misp_events_export_2024-10-27_143025.json
File size: 25.49 MB
```

### Example 2: Pretty-Printed Export

Export with human-readable JSON formatting:

```bash
python main.py export -o misp_events.json --pretty
```

**Benefits:**
- ✅ Indented JSON (easier to read/debug)
- ✅ Better for version control diffs
- ⚠️ Larger file size (~30-40% increase)

**File Size Comparison:**
- Compact: 25.49 MB
- Pretty: 37.26 MB

### Example 3: Custom Output Directory

Export to organized directory structure:

```bash
# Create exports directory
mkdir exports

# Export to specific location
python main.py export -o exports/misp_full_export_2024-10-27.json --pretty
```

### Example 4: SIEM Integration Export

Export for Splunk, ELK Stack, or other SIEM platforms:

```bash
# Compact JSON for faster ingestion
python main.py export -o siem_import/misp_events.json

# The JSON contains:
# - All event attributes (IPs, ports, indicators)
# - All objects (ip-port, annotation)
# - All tags (TLP, MITRE ATT&CK, workflow states)
# - All galaxies (threat actor, malware, techniques)
# - Complete event metadata
```

**JSON Structure (per event):**
```json
{
  "id": "1234",
  "uuid": "5f4dcc3b-5aa7-65d3-b6d5-3bd4e8b9e8a1",
  "info": "DDoS Attack on Web Infrastructure",
  "date": "2024-10-26",
  "threat_level_id": "2",
  "analysis": "1",
  "Attribute": [
    {
      "type": "ip-src",
      "value": "192.168.1.100",
      "category": "Network activity",
      "to_ids": true
    }
  ],
  "Object": [
    {
      "name": "ip-port",
      "description": "Attacker IP and Port",
      "Attribute": [...]
    },
    {
      "name": "annotation",
      "description": "Event annotation",
      "Attribute": [...]
    }
  ],
  "Tag": [
    {"name": "tlp:green"},
    {"name": "workflow:state=\"draft\""}
  ],
  "Galaxy": [
    {"name": "misp-galaxy:mitre-attack-pattern=\"Network Denial of Service - T1498\""}
  ]
}
```

### Example 5: Scheduled Export for Backup

Create a scheduled task for regular exports:

**Windows Task Scheduler:**
```powershell
# Create backup script (backup_misp.ps1)
cd C:\path\to\misp-ddos-cli
.\venv\Scripts\Activate.ps1
$date = Get-Date -Format "yyyy-MM-dd"
python main.py export -o "backups\misp_backup_$date.json"
```

**Linux Cron Job:**
```bash
# Add to crontab (daily at 2 AM)
0 2 * * * cd /path/to/misp-ddos-cli && source venv/bin/activate && python main.py export -o backups/misp_backup_$(date +\%Y-\%m-\%d).json
```

### Example 6: Export for Cross-Organization Sharing

Export events for sharing with partner organizations:

```bash
# Export all events
python main.py export -o shared/all_events.json --pretty

# Review the JSON and filter by TLP if needed
# Only share TLP:green or TLP:clear events with external parties
```

**Security Considerations:**
- ⚠️ Review TLP levels before sharing
- ⚠️ Filter out TLP:red and TLP:amber events for restricted sharing
- ⚠️ Sanitize descriptions for sensitive information
- ✅ This export includes ALL events visible to your API key

## CSV Template Guide

### Template Location

```bash
templates/ddos_event_template.csv    # DDoS template
templates/artex_event_template.csv   # Artex template
templates/sample_artex_events.csv    # ready-to-run Artex samples
templates/sample_mixed_events.csv    # ready-to-run mixed samples
```

Templates have commented-out examples and a live header; samples are complete files (see "Sample Files" above). Run `python main.py template` for the field help.

### Field Descriptions

#### Required Fields

**date**
- Format: `YYYY-MM-DD` or `YYYY-MM-DD HH:MM:SS`
- Example: `2024-10-26` or `2024-10-26 14:30:00`
- Description: When the activity occurred

**event_name**
- Format: String (max 255 characters)
- Example: `DDoS Attack on Financial Services`
- Description: Descriptive name for the event

**attacker_ips** (REQUIRED)
- Format: Semicolon-separated IP addresses
- Example: `203.0.113.10;203.0.113.11;198.51.100.20`
- Description: Source/attacker IPs behind the activity
- Supports: IPv4 and IPv6
- Limit: Maximum 1000 IPs per event

**destination_ips** (OPTIONAL)
- Format: Semicolon-separated IP addresses
- Example: `10.0.50.100;10.0.50.101`
- Description: Target/destination IPs being attacked (usually not shared with external orgs)
- Supports: IPv4 and IPv6
- Limit: Maximum 1000 IPs per event

**destination_ports** (OPTIONAL)
- Format: Semicolon-separated integers (1-65535)
- Example: `443;80;8080`
- Description: Target ports being attacked (usually not available)

**annotation_text** (REQUIRED)
- Format: String (max 5000 characters)
- Example: `Large-scale volumetric attack from botnet infrastructure targeting critical services`
- Description: Detailed annotation about the activity

#### Optional Fields

**event_type**
- Format: `ddos` or `artex` (case-insensitive, spaces around it are ignored)
- Default: blank or column missing means `ddos`
- Description: Chooses the fixed galaxy tag (see Event Types)

**techniques**
- Format: Semicolon-separated: `scanning`, `exploitation`, `brute-force` or `T1595`, `T1190`, `T1110` (case-insensitive; duplicates and empty pieces are ignored)
- Example: `scanning;exploitation` or `T1190; T1110`
- Description: Optional extra ATT&CK tags. **Artex rows only**; a DDoS row with techniques is rejected with its row number

**tlp**
- Format: `clear`, `green`, `amber`, or `red`
- Default: `green`
- Example: `green`
- Description: Traffic Light Protocol sharing level

#### TLS Fingerprint Fields (All Optional)

**ja3**
- Format: 32-character MD5 hash (hexadecimal)
- Example: `a0e9f5d64349fb13f5e0cd8c6e6e6e6e`
- Description: JA3 client TLS fingerprint
- Multiple values: Semicolon-separated

**ja3s**
- Format: 32-character MD5 hash
- Description: JA3S server TLS fingerprint

**ja4, ja4s, ja4h, ja4x, ja4t, ja4ts, ja4ssh**
- Format: Alphanumeric with underscores (10-50 chars)
- Example: `t13d190900_9dc949149365_97f8aa674fd9`
- Description: JA4 family fingerprints (stored as text in MISP)

**jarm**
- Format: 62-character hexadecimal
- Example: `2ad2ad16d2ad2ad22c2ad2ad2ad2ad...` (62 chars)
- Description: JARM active server fingerprint

**hassh**
- Format: 32-character MD5 hash
- Description: HASSH SSH client fingerprint

**hasshserver**
- Format: 32-character MD5 hash
- Description: HASSH SSH server fingerprint

**Note on Workflow State**: All events are automatically tagged with `workflow:state="draft"` for LLM review. An automated LLM agent will review events and update the state to "complete" or "rejected". Manual workflow state selection is not available.

**Note on column names**: Header names are matched case-insensitively with spaces trimmed (`Event_Type` works). A header that looks like a type or technique column but is not exactly `event_type` or `techniques` (for example `type`, `Event Type`, `technique`) stops the file with an error instead of being ignored, so Artex rows are never uploaded as DDoS by mistake. Other unknown columns are ignored. A row with more filled cells than the header has columns, or with a value under a header column that has no name (for example after trailing commas in the header), is rejected with its row number (empty cells there are fine); a short row counts its missing cells as empty, so a missing required value is reported as a normal row error.

**Note on galaxy tags**: Tags come from the event type, not from a column: DDoS events get `misp-galaxy:mitre-attack-pattern="Network Denial of Service - T1498"`, Artex events get `misp-galaxy:tool="ARTEX"` plus any techniques. There is no field for domains or file hashes; put them in `annotation_text`.

### CSV Best Practices

1. **UTF-8 Encoding**: Save CSV files as UTF-8 (Excel's "CSV UTF-8" with a BOM is fine)
2. **No Extra Commas**: Ensure descriptions don't contain unescaped commas
3. **Semicolon Separator**: Use semicolons (`;`) for multiple values
4. **No Empty Lines**: Remove blank rows between data
5. **Header Required**: First row must be column headers
6. **File Size**: Keep under 10MB for optimal performance

## Common Workflows

### Workflow 1: Daily SOC Incident Reporting

```bash
# 1. Export incidents from SIEM to CSV
# 2. Validate CSV structure
python main.py bulk daily_incidents.csv --dry-run

# 3. Upload to MISP
python main.py bulk daily_incidents.csv

# 4. Review in MISP web interface
# Navigate to: https://your-misp-instance.example.com/events
```

### Workflow 2: Rapid Incident Response

```bash
# During active incident - use interactive mode for speed
python main.py interactive

# Quick entry:
# - Event name: Active DDoS - [Target Name]
# - Date: Use default (today)
# - Add known attacker IPs
# - Upload immediately (workflow state automatically set to "draft")
```

### Workflow 3: Weekly Intelligence Sharing

```bash
# 1. Collect DDoS indicators from various sources
# 2. Consolidate into standardized CSV
# 3. Validate before sharing
python main.py bulk weekly_intel.csv --dry-run

# 4. Upload to shared MISP
python main.py bulk weekly_intel.csv

# 5. Verify TLP:green for sharing
```

### Workflow 4: Bulk Import from Threat Feed

```bash
# 1. Convert threat feed to CSV format
# 2. Set appropriate TLP levels
# 3. Upload with skip-invalid for resilience
python main.py bulk threat_feed_ddos.csv --skip-invalid

# 4. Review failed rows
# 5. Fix and re-upload failures
```

### Workflow 5: SIEM Integration Pipeline

```bash
# 1. Export all MISP events to JSON
python main.py export -o siem/misp_events.json

# 2. Import JSON into SIEM platform
# For Splunk:
# - Upload to $SPLUNK_HOME/etc/apps/search/lookups/
# - Create lookup definition
# - Use in searches: | inputlookup misp_events.json

# For ELK Stack:
# - Use Logstash with json codec
# - Index into Elasticsearch
# - Visualize in Kibana

# 3. Schedule regular exports (daily/weekly)
# 4. Automate SIEM ingestion process
```

### Workflow 6: Cross-Organization Intelligence Sharing

```bash
# 1. Export events from your MISP instance
python main.py export -o exports/org_events.json --pretty

# 2. Filter for shareable TLP levels (green/clear)
# Review JSON and remove TLP:red or TLP:amber events if needed

# 3. Share JSON file with partner organizations
# 4. Partners can import into their MISP instances or SIEM platforms
# 5. Establish regular sharing cadence (weekly/monthly)
```

## Error Handling

### Connection Errors

**Error:**
```
❌ MISP Connection Error:
Failed to connect to MISP: Connection refused
```

**Solutions:**
1. Verify MISP instance is running
2. Check Tailscale connection: `tailscale status`
3. Test connectivity: `ping your-misp-instance.example.com`
4. Verify `MISP_URL` in `.env`

### Authentication Errors

**Error:**
```
❌ MISP Connection Error:
Failed to connect to MISP: Invalid API key
```

**Solutions:**
1. Verify `MISP_API_KEY` in `.env`
2. Check API key in MISP: My Profile → Auth Keys
3. Ensure API key has proper permissions
4. Regenerate API key if needed

### Validation Errors

**Error:**
```
❌ Validation Error:
Invalid attacker IP address: '999.999.999.999'
```

**Solutions:**
1. Verify IP address format (IPv4: `192.168.1.1`, IPv6: `2001:db8::1`)
2. Check for typos or copy-paste errors
3. Validate against IP address standards

### CSV Parsing Errors

**Error:**
```
❌ CSV Validation Error:
CSV missing required columns: {'date', 'annotation_text'}
```

**Solutions:**
1. Verify CSV has all required column headers: date, event_name, attacker_ips, annotation_text
2. Check spelling of column names (case-sensitive)
3. Use provided template as reference
4. Ensure no extra spaces in headers

**Error:**
```
Row 4: Unknown event type 'ddoss'. Must be one of: ddos, artex
```
Fix `event_type` (`ddos` or `artex`, or leave blank for DDoS). An unknown technique or techniques on a DDoS row are reported the same way, with the row number; techniques are for Artex rows only.

## Best Practices

### Security

1. **API Key Protection**
   ```bash
   # Set restrictive permissions on .env
   icacls .env /inheritance:r /grant:r "%USERNAME%:(R,W)"
   ```

2. **SSL Verification**
   ```bash
   # Production: Use valid SSL certificates
   MISP_VERIFY_SSL=true
   
   # Development/Testing only:
   MISP_VERIFY_SSL=false
   ```

3. **Sensitive Data**
   - Use TLP:red for sensitive intelligence
   - Review events before setting TLP:clear or TLP:green
   - Sanitize descriptions to remove PII

### Performance

1. **Bulk Uploads**
   - Process in batches of 100-500 events
   - Use `--skip-invalid` for large datasets
   - Monitor MISP server load

2. **Network Optimization**
   ```bash
   # Increase timeout for slow networks
   MISP_TIMEOUT=60
   
   # Increase retries for unstable connections
   MISP_MAX_RETRIES=5
   ```

### Data Quality

1. **Validation**
   - Always run `--dry-run` first for bulk uploads
   - Review validation errors before fixing
   - Use high confidence only for verified data

2. **Consistency**
   - Use standardized event naming: `[Attack Type] - [Target] - [Date]`
   - Consistent descriptions: Include attack vector, impact, duration
   - Proper workflow states: Update as investigation progresses

### Collaboration

1. **Shared MISP**
   - Default to TLP:green for community sharing
   - Include detailed descriptions for context
   - Tag with appropriate MITRE ATT&CK techniques

2. **Documentation**
   - Log all uploads for audit trail
   - Document special cases in event descriptions
   - Keep CSV source files for reference

---

## Additional Resources

- **MISP DDoS Playbook**: See `Requirements.MD` for full playbook
- **CSV Templates**: `templates/ddos_event_template.csv`, `templates/artex_event_template.csv`
- **Sample Data**: `templates/sample_artex_events.csv`, `templates/sample_mixed_events.csv`
- **Troubleshooting**: See README.md Troubleshooting section

## Support

For additional help:
- GitHub Issues: https://github.com/mispquickshareorg/misp-ddos-cli/issues
- MISP Documentation: https://www.misp-project.org/documentation/

---

**Happy Hunting! 🎯**
