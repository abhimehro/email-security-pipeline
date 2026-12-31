[![CodeScene general](https://codescene.io/images/analyzed-by-codescene-badge.svg)](https://codescene.io/projects/80823)
[![Changelog Status](https://github.com/abhimehro/email-security-pipeline/actions/workflows/changelog.yml/badge.svg)](https://github.com/abhimehro/email-security-pipeline/actions/workflows/changelog.yml)

[![CodeScene Average Code Health](https://codescene.io/projects/80823/status-badges/average-code-health)](https://codescene.io/projects/80823)
[![CodeScene Hotspot Code Health](https://codescene.io/projects/80823/status-badges/hotspot-code-health)](https://codescene.io/projects/80823)
[![CodeScene System Mastery](https://codescene.io/projects/80823/status-badges/system-mastery)](https://codescene.io/projects/80823)
[![CodeScene Missed Goals](https://codescene.io/projects/80823/status-badges/missed-goals)](https://codescene.io/projects/80823)
![CodeRabbit Pull Request Reviews](https://img.shields.io/coderabbit/prs/github/abhimehro/email-security-pipeline?utm_source=oss&utm_medium=github&utm_campaign=abhimehro%2Femail-security-pipeline&labelColor=171717&color=FF570A&link=https%3A%2F%2Fcoderabbit.ai&label=CodeRabbit+Reviews)

[![Quality gate](https://sonarcloud.io/api/project_badges/quality_gate?project=abhimehro_email-security-pipeline)](https://sonarcloud.io/summary/new_code?id=abhimehro_email-security-pipeline)

A self-hosted, containerized email security analysis system that monitors IMAP
folders for suspicious messages using multi-layered threat detection.

## Features

### Multi-Layer Threat Detection

1. **Layer 1: Traditional Spam Detection**
   - Header analysis (SPF, DKIM validation)
   - Content pattern matching
   - URL reputation checking
   - Sender verification

2. **Layer 2: NLP-Based Threat Detection**
   - Social engineering pattern recognition
   - Urgency and psychological trigger detection
   - Authority impersonation identification
   - Linguistic manipulation analysis

3. **Layer 3: Media Authenticity Verification**
   - Attachment file type validation
   - Magic byte verification
   - Size anomaly detection
   - Deepfake indicator analysis (placeholder for ML models)

### Alert & Response System

- Console notifications
- Webhook integration
- Slack notifications
- Customizable threat thresholds
- Actionable threat recommendations

### Observability & Monitoring

- **Structured Logging**: JSON format for log aggregation tools (Splunk, ELK,
  CloudWatch)
- **Metrics Collection**: Track emails processed, threats detected, and
  processing performance
- **Log Rotation**: Automatic log file rotation to prevent disk space issues
- **Configurable Formats**: Switch between human-readable text and
  machine-parseable JSON

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     Email Accounts                          │
│          (Gmail, Outlook, Proton Mail via IMAP)            │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              Email Ingestion Module                         │
│         (IMAP Client + Rate Limiting)                       │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│              Analysis Engine Stack                          │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ Layer 1: Spam Detection (Headers, URLs, Patterns)   │  │
│  ├──────────────────────────────────────────────────────┤  │
│  │ Layer 2: NLP Threat Detection (Social Engineering)  │  │
│  ├──────────────────────────────────────────────────────┤  │
│  │ Layer 3: Media Authenticity (Attachments, Deepfake) │  │
│  └──────────────────────────────────────────────────────┘  │
└────────────────────┬────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────┐
│           Alert & Response System                           │
│     (Console, Webhooks, Slack, Threat Reports)             │
└─────────────────────────────────────────────────────────────┘
```

## Quick Start

### Prerequisites

- Python 3.13+ preferred (CI/Docker use 3.13); Python 3.11+ may work for local
  non-ML runs
- Email account(s) with IMAP access
- App passwords for email accounts (if 2FA enabled)
- On macOS, Colima is supported as a lightweight Docker backend
  (`brew install colima docker docker-compose`)

### Option 1: Docker Deployment (Recommended)

1. **Clone the repository**

   ```bash
   cd ~/Documents/dev
   git clone <repository-url> email-security-pipeline
   cd email-security-pipeline
   ```

2. **Configure environment**

   ```bash
   cp .env.example .env
   nano .env  # Edit with your credentials
   ```

3. **Build and run with Docker Compose**

   ```bash
   docker compose up -d
   ```

   On macOS without Docker Desktop, you can use Colima:

   ```bash
   brew install colima docker docker-compose
   brew services start colima
   docker context use colima
   docker compose up -d
   ```

4. **View logs**
   ```bash
   docker compose logs -f
   ```

### Option 2: Local Python

For development without Docker (prefer `requirements-ci.txt` unless you need
optional ML deps):

```bash
python3 -m pip install -r requirements-ci.txt
cp .env.example .env
# edit .env with IMAP credentials
python3 src/main.py
```

### Option 3: Background Execution (macOS/Darwin)

If you are on macOS, you can run the pipeline as a background service (launchd
daemon) that starts automatically on login. The current setup supports Colima
and starts the Compose stack in detached mode.

1. **Install the daemon**

   ```bash
   chmod +x install_daemon.sh
   ./install_daemon.sh
   ```

2. **Manage the service**

   ```bash
   # View logs
   tail -f ~/Library/Logs/email-security-pipeline/pipeline.out

   # Restart service
   launchctl stop com.abhimehrotra.email-security-pipeline
   launchctl start com.abhimehrotra.email-security-pipeline

   # Uninstall daemon
   chmod +x uninstall_daemon.sh
   ./uninstall_daemon.sh
   ```

## Configuration

### Email Account Setup

#### Gmail

1. Enable IMAP: Settings → Forwarding and POP/IMAP → Enable IMAP
2. Generate App Password: Google Account → Security → 2-Step Verification → App
   passwords
3. Update `.env`:
   ```env
   GMAIL_ENABLED=true
   GMAIL_EMAIL=your-email@gmail.com
   GMAIL_APP_PASSWORD=your-16-char-app-password
   ```

#### Outlook/Hotmail

**⚠️ CRITICAL: Personal Outlook accounts (outlook.com, hotmail.com, live.com,
msn.com) NO LONGER support app passwords as of October 1, 2024.**

- **Personal Accounts**: App passwords do NOT work. Requires OAuth2 (not
  currently supported).
- **Microsoft 365 Business**: May still work with app passwords (depends on
  tenant configuration).

**For Microsoft 365 Business accounts only:**

1. Enable IMAP: Settings → Sync email → Let devices use IMAP
2. Generate App Password: Account security → Advanced security options → App
   passwords
3. Update `.env`:
   ```env
   OUTLOOK_ENABLED=true
   OUTLOOK_EMAIL=your-email@outlook.com
   OUTLOOK_APP_PASSWORD=your-app-password
   ```

**Recommendation:** Use Gmail or Proton Mail instead of personal Outlook
accounts.

See `OUTLOOK_TROUBLESHOOTING.md` for more details.

#### Proton Mail

1. Install Proton Mail Bridge: https://proton.me/mail/bridge
2. Configure Bridge and get credentials
3. Update `.env` (Bridge ports as currently configured):
   ```env
   PROTON_ENABLED=true
   PROTON_EMAIL=abhimehro@pm.me
   PROTON_IMAP_SERVER=127.0.0.1
   PROTON_IMAP_PORT=143      # Bridge local IMAP; use 1143 if your Bridge expects STARTTLS
   PROTON_APP_PASSWORD=your-bridge-password
   PROTON_FOLDERS=INBOX
   ```
   **Note:** Proton Mail requires the Bridge application running locally; adjust
   the IMAP port if your Bridge uses 1143/STARTTLS instead of 143/SSL.

#### Connectivity sanity checks (Bridge + Gmail)

```bash
# Proton IMAP (adjust port if needed)
openssl s_client -connect 127.0.0.1:143 -quiet </dev/null | head -5

# Gmail IMAP
openssl s_client -connect imap.gmail.com:993 -quiet </dev/null | head -5
```

### IMAP/SMTP quick check CLI

- Script: `scripts/check_mail_connectivity.py`
- Prereq: `.env` populated (GMAIL*\* / PROTON*\* vars).
- Run:
  ```bash
  python scripts/check_mail_connectivity.py
  ```
- It issues NOOP on IMAP/SMTP for Gmail and Proton Bridge using your .env
  settings; no messages are fetched or sent.

### Analysis Configuration

Adjust detection sensitivity in `.env`:

```env
# Layer 1: Spam Detection
SPAM_THRESHOLD=5.0              # Lower = more sensitive
SPAM_CHECK_HEADERS=true
SPAM_CHECK_URLS=true

# Layer 2: NLP Threat Detection
NLP_THRESHOLD=0.7               # 0.0 to 1.0
CHECK_SOCIAL_ENGINEERING=true
CHECK_URGENCY_MARKERS=true
CHECK_AUTHORITY_IMPERSONATION=true

# Layer 3: Media Authenticity
CHECK_MEDIA_ATTACHMENTS=true
DEEPFAKE_DETECTION_ENABLED=true
```

### Alert Configuration

```env
# Console alerts
ALERT_CONSOLE=true

# Webhook alerts
ALERT_WEBHOOK_ENABLED=false
ALERT_WEBHOOK_URL=https://your-webhook-url.com/alerts

# Slack alerts
ALERT_SLACK_ENABLED=false
ALERT_SLACK_WEBHOOK=https://hooks.slack.com/services/YOUR/WEBHOOK/URL

# Threat score thresholds
THREAT_LOW=30
THREAT_MEDIUM=60
THREAT_HIGH=80
```

### System Configuration

```env
LOG_LEVEL=INFO                  # DEBUG, INFO, WARNING, ERROR
CHECK_INTERVAL=300              # Seconds between email checks
MAX_EMAILS_PER_BATCH=50        # Max emails to process per cycle
RATE_LIMIT_DELAY=1              # Delay between IMAP operations (seconds)
MAX_PARALLEL_ACCOUNTS=3        # Max accounts processed simultaneously (default: 3)
```

### Parallel Account Processing

Multiple email accounts are fetched **concurrently** using a
`ThreadPoolExecutor`. Each account runs in its own thread with an isolated IMAP
connection, so credentials and session state are never shared.

**Performance impact (example with 3 accounts at 30 s each):**

| Mode                                        | Total time |
| ------------------------------------------- | ---------- |
| Sequential (before)                         | ~90 s      |
| Parallel (after, `MAX_PARALLEL_ACCOUNTS=3`) | ~30 s      |

- Per-account errors are caught and logged without interrupting other accounts.
- Rate limiting (`RATE_LIMIT_DELAY`) is applied independently per account
  thread.
- Memory footprint scales linearly with the number of parallel accounts and
  emails fetched.

### Logging Configuration

The pipeline supports both text and JSON logging formats:

```env
# Logging format
LOG_FORMAT=text                 # Options: "text" (colored console) or "json" (structured)
LOG_ROTATION_SIZE_MB=10        # Max size per log file before rotation
LOG_ROTATION_KEEP_FILES=5      # Number of rotated log files to keep
LOG_FILE=logs/email_security.log
```

#### Text Format (Default)

Best for local development and human reading. Includes colored output for better
visibility:

```
2024-02-15 10:30:45 - EmailSecurityPipeline - INFO - Analyzing email: Important update...
2024-02-15 10:30:45 - EmailSecurityPipeline - INFO - Analysis complete: overall_score=25.50, risk=LOW, time=150ms
```

#### JSON Format

Best for production and log aggregation tools (Splunk, ELK, CloudWatch):

```json
{
  "timestamp": "2024-02-15 10:30:45",
  "level": "INFO",
  "logger": "EmailSecurityPipeline",
  "message": "Analysis complete: overall_score=25.50, risk=LOW, time=150ms",
  "module": "main",
  "function": "_analyze_email",
  "line": 291
}
```

**Querying JSON logs:**

```bash
# Find all ERROR level logs
grep '"level":"ERROR"' logs/email_security.log | jq .

# Find logs from specific module
grep '"module":"main"' logs/email_security.log | jq .

# Find all analysis completion messages
grep 'Analysis complete' logs/email_security.log | jq .

# Count log messages by level
grep -o '"level":"[A-Z]*"' logs/email_security.log | sort | uniq -c

# View recent logs (Linux: use -d, macOS: use -v)
# Linux:
grep "$(date -u -d '1 hour ago' '+%Y-%m-%d %H')" logs/email_security.log | jq .
# macOS:
grep "$(date -u -v-1H '+%Y-%m-%d %H')" logs/email_security.log | jq .
```

### Metrics Collection

The pipeline tracks operational metrics when `ENABLE_METRICS=true`:

```env
ENABLE_METRICS=true
```

**Metrics tracked:**

- **Emails processed**: Total count since startup
- **Threats detected**: Breakdown by type (spam, phishing, malware) and severity
- **Processing time**: Min, max, average, p50, p95, p99 percentiles
- **Errors**: Categorized error counts

**Viewing metrics:** Metrics are logged every 10 monitoring cycles:

```
INFO - Metrics Summary: 150 emails processed, 12 threat types detected, avg processing time: 145ms
```

**Use cases:**

- **Performance monitoring**: Identify slow processing
- **Threat patterns**: Track threat types over time
- **Capacity planning**: Understand email volume
- **Alerting**: Set up monitoring for metric thresholds (e.g., "alert if avg
  processing time > 1000ms")

## Project Structure

```
email-security-pipeline/
├── src/
│   ├── main.py                 # Main orchestrator
│   ├── modules/
│   │   ├── email_ingestion.py  # IMAP client
│   │   ├── email_parser.py     # Message parse
│   │   ├── imap_connection.py  # IMAP session
│   │   ├── spam_analyzer.py    # Layer 1: Spam detection
│   │   ├── nlp_analyzer.py     # Layer 2: NLP threat detection
│   │   ├── media_analyzer.py   # Layer 3: Media authenticity
│   │   └── alert_system.py     # Alert & notification system
│   └── utils/
│       ├── config.py            # Configuration management
│       ├── structured_logging.py  # JSON logging formatter
│       ├── metrics.py           # Metrics collection
│       └── logging_utils.py     # Colored console logging
├── logs/                        # Application logs
├── scripts/                     # Diagnostics and helper CLIs
├── .env                         # Configuration (create from .env.example)
├── .env.example                 # Configuration template
├── requirements-ci.txt          # CI / local-dev dependencies
├── requirements.txt             # Full pin set (optional ML extras)
├── Dockerfile                   # Multi-stage Docker build
├── docker-compose.yml           # Docker Compose configuration
└── README.md                    # This file
```

## Security Considerations

### Credential Management

- **Never** commit `.env` file to version control
- Use app-specific passwords (not account passwords)
- Store credentials securely using environment variables
- Consider using secret management tools (e.g., HashiCorp Vault)

### Docker Security

- Runs as non-root user (`emailsec`)
- Read-only root filesystem
- Resource limits enforced
- Security options enabled (`no-new-privileges`)

### Rate Limiting

- Configurable delays between IMAP operations
- Prevents server throttling/blocking
- Respects email provider limits

## Monitoring & Logs

### View Logs

**Docker:**

```bash
docker compose logs -f email-security-pipeline
```

**Local:**

```bash
tail -f logs/email_security.log
```

### Log Levels

- **DEBUG**: Detailed analysis scores and decisions
- **INFO**: Email processing and alerts
- **WARNING**: Configuration issues, connection problems
- **ERROR**: Critical failures

## Troubleshooting

### Connection Issues

**Problem:** Can't connect to IMAP server

**Solutions:**

- Verify credentials in `.env`
- Check IMAP is enabled in email account settings
- For Gmail/Outlook: Ensure app password is correctly generated
- For Proton Mail: Verify Bridge is running
- Check firewall/network settings

### Authentication Errors

**Problem:** Login failed

**Solutions:**

- Regenerate app password
- Verify 2FA is properly configured
- Check for account security alerts
- Ensure IMAP access is enabled

### No Emails Detected

**Problem:** Pipeline runs but finds no emails

**Solutions:**

- Check folder names in config (case-sensitive)
- Verify emails exist in monitored folders
- Check email is marked as "unread" (pipeline monitors UNSEEN)
- Increase `MAX_EMAILS_PER_BATCH` if needed

## Development

### Setting Up Development Environment

1. **Clone and install dependencies**

   ```bash
   git clone <repository-url> email-security-pipeline
   cd email-security-pipeline
   python -m pip install -r requirements-ci.txt
   ```

2. **Install pre-commit hooks**

   ```bash
   pre-commit install
   ```

   This will automatically run code quality checks before each commit,
   including:
   - Trailing whitespace removal
   - End-of-file fixing
   - YAML/JSON validation
   - Security scanning (bandit)
   - Python syntax checks
   - Large file detection

3. **Run pre-commit manually**

   ```bash
   # Run on all files
   pre-commit run --all-files

   # Run on specific files
   pre-commit run --files src/main.py
   ```

4. **Bypass hooks (use sparingly)**
   ```bash
   git commit --no-verify -m "Emergency fix"
   ```

### Running Tests

```bash
# Run all tests
python3 -m pytest

# Run with coverage (requires pytest-cov, not included in requirements-ci.txt)
python3 -m pip install pytest-cov
python3 -m pytest --cov=src --cov-report=html

# Run specific config tests
python3 -m pytest tests/test_config_edge_cases.py tests/test_config_security.py

# Run the standalone configuration diagnostic (uses the local .env)
python3 test_config.py
```

### Code Quality Tools

The project uses the following tools (configured in `.pre-commit-config.yaml`):

- **bandit**: Security linting (`.bandit` config)
- **pre-commit-hooks**: Basic file quality checks
- **pygrep-hooks**: Python-specific linting

### Troubleshooting Pre-commit

**Hooks failing?**

- Update hooks: `pre-commit autoupdate`
- Clear cache: `pre-commit clean`
- Reinstall: `pre-commit uninstall && pre-commit install`

**Need to skip a specific hook?**

```bash
SKIP=bandit git commit -m "Message"
```

## Advanced Features

### Adding Custom Analysis Rules

Extend `spam_analyzer.py`, `nlp_analyzer.py`, or `media_analyzer.py` with custom
patterns:

```python
# Example: Add custom spam keyword
SPAM_KEYWORDS = [
    # ... existing patterns
    r'\b(your-custom-pattern)\b',
]
```

### Integrating ML Models

Optional ML libraries (`transformers`, `torch`, `sentencepiece`) are **not** in
`requirements.txt` (runtime pins used by Docker) or `requirements-ci.txt`.
Install them separately in a local venv only if you need model-backed NLP; the
pipeline falls back to regex analysis without them.

Do not add those packages to `requirements.txt` / `requirements-ci.txt` without
an explicit product choice — they are multi-GB and excluded from CI.

Then update `nlp_analyzer.py` to load models in `_initialize_model()`.

### Custom Alert Channels

Extend `alert_system.py` with additional notification methods:

```python
def _custom_alert(self, report: ThreatReport):
    # Your custom alert logic
    pass
```

## Performance Tuning

### Configuration Parameters

Adjust these settings in `.env` to optimize performance for your environment:

- **Check Interval**: Increase `CHECK_INTERVAL` for less frequent checks to
  reduce load
- **Rate Limit Delay**: Increase `RATE_LIMIT_DELAY` if experiencing throttling
- **Batch Size**: Reduce `MAX_EMAILS_PER_BATCH` if processing is slow
- **Analysis Layers**: Disable unused layers for faster processing:
  - Set `CHECK_MEDIA_ATTACHMENTS=false` to skip media analysis
  - Set `CHECK_SOCIAL_ENGINEERING=false` to skip NLP analysis
  - Set `SPAM_CHECK_URLS=false` to skip URL extraction

### Recent Performance Optimizations

The pipeline has undergone significant performance improvements:

#### Email Parsing Efficiency (Feb 2026)

- **String Concatenation**: Replaced O(N²) string concatenation with O(N) list
  accumulation
  - Uses `list.append()` + `"".join()` instead of `+=` for building email bodies
  - Prevents DoS vulnerabilities from large multipart emails
  - Reduces memory allocation overhead

#### Media Analysis Performance (Feb 2026)

- **Frequency Domain Analysis**: cv2.dft is ~2x faster than numpy FFT for
  deepfake detection
  - Switched from `np.fft.fft2()` to `cv2.dft()` for compression artifact
    analysis
- **Frame Sampling**: Reduced from 20 to 10 frames for video analysis
  - Statistical sampling provides equivalent detection with 50% fewer frames
  - **Combined impact**: Video processing reduced from ~20s to ~3.5s (5.7x
    speedup)

#### NLP Pattern Matching (2025)

- **Regex Optimization**: Combined multiple pattern searches into single-pass
  operations
  - Pre-compiled regex patterns at module scope
  - Hybrid approach: fast detection pass + detailed identification pass
  - Memory-efficient match counting with generators instead of `findall()`

#### Input Truncation (2025)

- **LRU Cache Efficiency**: Truncate large text to processing limits before
  caching
  - Transformer models typically process first 512 tokens only
  - Truncating before caching achieves ~300x speedup on repeated large inputs

### Runtime Dependencies

**Docker remains canonical** (verified green build 2026-09-13). Dockerfile
references `requirements.txt` (runtime-only), which now contains all pinned
runtime deps: `requests`, `numpy`, `opencv-python-headless`, `python-dotenv`,
`pyahocorasick`.

`requirements-ci.txt` and `requirements-dev.txt` layer additional tools on top
via `-r requirements.txt`.

See **VENV_MIGRATION_GUIDE.md** for local development setup, Colima recovery,
and version pinning strategy.

### Performance Monitoring

To measure performance in your environment:

```bash
# Email parsing benchmark (requires test emails)
python3 -m pytest tests/test_ingestion_optimization.py -v

# Media analysis benchmark (requires test videos)
python3 tests/benchmark_media.py  # If available

# Full analysis with timing
LOG_LEVEL=DEBUG python src/main.py
```

### Optimization Guidelines

When optimizing for your use case:

1. **Profile First**: Use `LOG_LEVEL=DEBUG` to identify bottlenecks
2. **Disable Unused Features**: Turn off unnecessary analysis layers
3. **Adjust Limits**: Reduce `MAX_BODY_SIZE` and attachment limits for faster
   processing
4. **Batch Processing**: Balance `MAX_EMAILS_PER_BATCH` vs processing time
5. **Resource Allocation**: Ensure adequate CPU/memory for media analysis if
   enabled

## Limitations

- **Personal Outlook Accounts**: Not supported due to Microsoft's
  discontinuation of app password authentication (October 2024). Only OAuth2 is
  supported, which is not yet implemented.
- **Proton Mail**: Requires Bridge application running locally (Bridge provides
  localhost IMAP server)
- **Deepfake Detection**: Basic heuristics only; ML models not included
- **Transformer Models**: Not enabled by default (requires additional
  dependencies)
- **IMAP Only**: Does not support POP3 or proprietary APIs (e.g., Microsoft
  Graph)

## Future Enhancements

- [ ] **OAuth2 Authentication** for personal Outlook/Microsoft accounts (high
      priority)
- [ ] Full transformer model integration for NLP analysis
- [ ] Advanced deepfake detection using specialized ML models
- [ ] Database persistence for threat history
- [ ] Web dashboard for monitoring and configuration
- [ ] Email quarantine and automatic remediation
- [ ] Integration with SIEM systems
- [ ] Support for Microsoft Graph API (Exchange/O365)
- [ ] Sandboxed attachment analysis

## GitHub Actions & Agentic Workflows

This repository includes automated workflows powered by GitHub Actions and AI
agents:

- **Daily Perf Improver** - Identifies and implements performance optimizations
- **Daily QA** - Performs quality assurance checks and suggests improvements
- **Daily Backlog Burner** - Helps work through backlog items systematically

When CodeScene fails on a PR during review/salvage sessions, comment:

```bash
/cs-agent skill:fix-code-health-degradations
```

Then continue salvage verification after the CodeScene remediation run
completes.

### Prerequisites for Agentic Workflows

Some workflows require **GitHub Discussions** to be enabled for coordination and
planning.

**⚠️ If you see workflow failures** about "Failed to create discussion", you
need to enable Discussions:

1. Go to your repository **Settings**
2. Scroll to **Features** section
3. Enable **Discussions**

For detailed setup instructions, see
[Agentic Workflows Setup Guide](.github/AGENTIC_WORKFLOWS_SETUP.md).

## License

MIT License - See LICENSE file for details

## Support

For issues, questions, or contributions, please open an issue on GitHub.

## Acknowledgments

Built with security and privacy in mind for self-hosted email threat detection.
