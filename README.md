# AI Security Incident Analyst

Collects security findings from 5 AWS sources, sends each one to GPT-4o-mini for SOC-style triage, stores results in a local database, and generates a daily incident digest.

Built as a research project exploring AI-assisted security operations (SecOps automation).

## How It Works

```
AWS Sources                  AI Triage               Storage + Report
─────────────                ─────────               ────────────────
GuardDuty findings    ──┐
CloudTrail events     ──┤
Security Group rules  ──┼──▶  OpenAI API  ──▶  SQLite DB  ──▶  Digest
IAM misconfigs        ──┤    (per finding)
S3 public buckets     ──┘
```

For each finding, GPT-4o-mini returns:
- Plain English summary of what happened
- Risk score (1–10)
- Whether it's likely a false positive
- Specific remediation recommendation

## Why This Matters

SOC analysts are overwhelmed with alerts — most are false positives. This tool automates the first-pass triage layer, letting analysts focus on what actually matters.

## Tech Stack

- Python 3.8+
- AWS boto3 (GuardDuty, CloudTrail, EC2, IAM, S3)
- OpenAI API (gpt-4o-mini — fast, cheap, native JSON output mode)
- SQLite (incident persistence)
- rich (terminal UI)

## Setup

```bash
git clone <your-repo-url>
cd ai-security-analyst
pip install -r requirements.txt
cp .env.example .env
```

Edit `.env`:
```
AWS_ACCESS_KEY_ID=...
AWS_SECRET_ACCESS_KEY=...
AWS_REGION=us-east-1
OPENAI_API_KEY=...      # from platform.openai.com/api-keys
```

## Run

```bash
# full pipeline: collect → triage → store → digest
python scripts/main.py

# just view digest from stored incidents
python scripts/digest.py
```

## Sample Output

```
  AI Security Incident Analyst
  Collects AWS findings → AI triage → stores in DB → digest

Step 1 — Collecting findings from AWS...
Collected 4 finding(s)

Step 2 — Sending findings to GPT-4o-mini for triage...

  CLOUDTRAIL | HIGH | Risk: 9/10
  Root account logged into AWS Console from IP 14.139.209.14.
  → Immediately rotate root credentials and enable MFA on the root account.

  IAM | MEDIUM | Risk: 6/10
  IAM user 'dev-user' has no MFA device configured.
  → Enable MFA for this user via IAM Console or enforce it via SCP.

  S3 | HIGH | Risk: 8/10
  S3 bucket 'my-app-assets' has no public access block.
  → Enable Block Public Access on the bucket and audit its bucket policy.
```

## AWS Permissions Required

```
AmazonEC2ReadOnlyAccess
IAMReadOnlyAccess
AmazonS3ReadOnlyAccess
AmazonGuardDutyReadOnlyAccess
AWSCloudTrail_ReadOnlyAccess
```

## Project Structure

```
├── config.py
├── requirements.txt
├── .env.example
└── scripts/
    ├── main.py           # orchestrator
    ├── collector.py      # pulls findings from 5 AWS sources
    ├── ai_analyst.py     # OpenAI GPT triage engine
    ├── database.py       # SQLite incident store
    └── digest.py         # summary dashboard
```
