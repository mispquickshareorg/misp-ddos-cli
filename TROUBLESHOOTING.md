# Troubleshooting Guide

## Common Issues and Solutions

### Issue: "pandas build is failing" or "pyproject.toml errors"

**Cause**: Pandas has been removed from this project. If you see these errors, you're using an old `requirements.txt`.

**Solution**:
```powershell
# Pull latest code
git pull origin main

# Remove old venv
Remove-Item -Recurse -Force venv

# Run setup
.\setup.ps1
```

---

### Issue: "No module named 'click'" after running setup

**Cause**: Dependencies were installed to global Python instead of virtual environment.

**Solution**:
1. Delete the `venv` folder manually
2. Close ALL terminal windows
3. Re-run `.\setup.ps1`
4. Always activate the virtual environment before running commands:
   ```powershell
   .\venv\Scripts\Activate.ps1
   python main.py test-connection
   ```

---

### Issue: "The process cannot access the file 'python.exe'"

**Cause**: Virtual environment is locked by another process.

**Solution**:
```powershell
# Close all terminals and VS Code
# Manually delete the venv folder in File Explorer
# OR use Task Manager to kill python.exe processes
# Then run setup again
.\setup.ps1
```

---

### Issue: Setup prompts don't appear

**Cause**: A `.env` file already exists.

**Solution**:
```powershell
# Check if .env exists
Test-Path .env

# If it exists and you want to reconfigure:
Remove-Item .env
.\setup.ps1

# OR manually edit .env file:
notepad .env
```

---

### Issue: "SSL: CERTIFICATE_VERIFY_FAILED"

**Cause**: Using self-signed certificates.

**Solution**:
Edit `.env` and set:
```
MISP_VERIFY_SSL=false
```

---

### Issue: Connection timeout or "Cannot reach MISP instance"

**Checklist**:
1. ✅ Is Tailscale connected? (if using Tailscale)
2. ✅ Can you ping the MISP server?
   ```powershell
   Test-NetConnection your-misp-instance.example.com -Port 443
   ```
3. ✅ Is the MISP URL correct in `.env`?
4. ✅ Is the API key valid?

**Test**:
```powershell
python main.py test-connection
```

---

### Issue: "Python not found"

**Cause**: Python not in PATH.

**Solution**:
1. Install Python from [python.org](https://www.python.org/downloads/)
2. Check "Add Python to PATH" during installation
3. Verify: `python --version`

---

### Issue: Dependencies install but to wrong location

**Symptoms**:
- Warnings about scripts not on PATH
- "No module named..." errors when running

**Solution**:
```powershell
# Ensure virtual environment is activated (you should see (venv) in prompt)
.\venv\Scripts\Activate.ps1

# Reinstall dependencies
pip install -r requirements.txt

# Verify installation
pip list | Select-String "click|pymisp|rich"
```

---

## Python Version Compatibility

| Python Version | Status | Notes |
|----------------|--------|-------|
| 3.8 - 3.12 | ✅ Fully Supported | Recommended |
| 3.13+ | ✅ Supported | Latest version (tested with 3.13.7) |
| < 3.8 | ❌ Not Supported | Use Python 3.8+ |

---

## Dependency Management

**Core dependencies** (always required):
- pymisp (MISP API client)
- click (CLI framework)
- rich (terminal UI)
- pydantic (validation)

---

## TLS Fingerprint Issues

### Issue: "ja4-fingerprint is invalid" error

**Cause**: MISP doesn't have native support for JA4 fingerprints yet.

**Solution**: This is handled automatically by the CLI. JA4 family fingerprints are stored as `text` type with the format `JA4: <fingerprint>`. No action needed.

**Supported native MISP types:**
| Fingerprint | MISP Type | Status |
|------------|-----------|--------|
| JA3, JA3S | `ja3-fingerprint-md5` | ✅ Native |
| JARM | `jarm-fingerprint` | ✅ Native |
| HASSH | `hassh-md5` | ✅ Native |
| HASSH-Server | `hasshserver-md5` | ✅ Native |
| JA4 family | `text` | ⚠️ Stored as text |

### Issue: Invalid fingerprint format

**Symptoms**: "Invalid JA3 format" or similar validation error

**Solution**: Verify fingerprint format:
- **JA3/JA3S/HASSH**: 32-character hexadecimal (MD5 hash)
  - Valid: `a0e9f5d64349fb13f5e0cd8c6e6e6e6e`
  - Invalid: `a0e9f5d6` (too short)
- **JA4 family**: 10-50 alphanumeric characters with underscores
  - Valid: `t13d190900_9dc949149365_97f8aa674fd9`
- **JARM**: 62-character hexadecimal
  - Valid: 62 hex characters
- requests, python-dotenv

**Removed dependencies**:
- pandas (no longer needed - using Python's built-in csv module)
- numpy (no longer needed)

**Testing dependencies** (included in requirements.txt):
- pytest, pytest-cov, pytest-mock, responses

---

## CSV Errors for Event Types

### Issue: "Unknown event type" or "Techniques are only allowed for Artex events"

`event_type` must be `ddos` or `artex` (case-insensitive; blank means DDoS). The `techniques` column is for Artex rows only and accepts `scanning`, `exploitation`, `brute-force` or `T1595`, `T1190`, `T1110`, separated by `;`. Errors name the CSV row. Validate before uploading:

```powershell
python main.py bulk your_events.csv --dry-run
```

A copied template with no rows of your own gives "No valid events": the examples in templates are commented out on purpose.

### Issue: Upload error says a tag is missing (event already created)

After upload the tool checks that MISP attached the type tag (`misp-galaxy:tool="ARTEX"` or the T1498 tag) and every technique tag as a **galaxy cluster**; a plain tag with the same name does not count. If one is missing the event **already exists as a draft**. Bulk mode lists it under **Created, tags incomplete** with its full URL and missing tags (not as Failed; the run exits with code 1); interactive mode shows **Event created but tags incomplete**. Update the galaxies on the MISP server and check the API user has tagger rights, then fix the tags on that event or delete it. **Do not re-upload those rows**: that creates duplicate events.

### Issue: CSV column is not recognised / row has more cells than the header

Header names are matched case-insensitively with spaces trimmed. A header such as `type`, `Event Type` or `technique` is rejected because it looks like `event_type` / `techniques` but is not; rename it. A row with more filled cells than the header has columns (for example `,artex,scanning` appended to an old file without those columns) is rejected: add `event_type` and `techniques` to the header. The same applies to a value under a header column with no name, for example when the header row ends in `,,`.

## Update Check

The tool prints `Update available: N new commit(s) on main ...` when your copy is behind GitHub. It never pulls by itself; run `git pull` in the tool folder. If you see no notice it is up to date, or the check was skipped (no git, offline, not a git checkout). Set `MISP_CHECK_UPDATES=false` in `.env` to disable it.

---

## Getting Help

1. Check this troubleshooting guide
2. Review [QUICKSTART.md](QUICKSTART.md)
3. Check [USAGE.md](USAGE.md) for command examples
4. Enable debug logging:
   ```powershell
   # Edit .env
   LOG_LEVEL=DEBUG
   
   # Run command
   python main.py test-connection
   
   # Check logs
   cat misp_cli.log
   ```

---

## Clean Reinstall

If all else fails, start fresh:

```powershell
# 1. Close all terminals
# 2. Close VS Code
# 3. Delete folders
Remove-Item -Recurse -Force venv
Remove-Item .env

# 4. Pull latest code
git pull origin main

# 5. Run setup
.\setup.ps1
```
