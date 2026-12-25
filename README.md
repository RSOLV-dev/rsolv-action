# RSOLV: Test-First AI Security Fixes

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-RSOLV-blue.svg?colorA=24292e&colorB=0366d6&style=flat&longCache=true&logo=github)](https://github.com/marketplace/actions/rsolv-test-first-ai-security-fixes)

> We confirm it with a failing test, then ship the fix that makes it pass.

## Why RSOLV?

- **No Proof, No PR** — Every confirmed finding gets tests describing secure behavior. If VALIDATE can't prove the vulnerability, MITIGATE doesn't touch it.
- **Fixes That Stick** — Fixes ship as PRs with the test that caught the vulnerability. It stays in your repo and keeps the bug from coming back.
- **Close Issues, Not Tabs** — No triage queue to review. No dashboard to check. Proven vulnerabilities get fix PRs. You merge or don't.
- **Works With What You Have** — GitHub Action, one workflow file. Runs alongside your existing security tools without replacing them.

## Quick Start

### 1. Get Your API Key
- [Sign up at rsolv.dev/signup](https://rsolv.dev/signup)

### 2. Add API Key to GitHub Secrets
In your repository: Settings → Secrets → New repository secret
- Name: `RSOLV_API_KEY`
- Value: Your API key from step 1

### 3. Add the Workflow

Create `.github/workflows/rsolv-security.yml`:

```yaml
name: RSOLV Security Pipeline

on:
  push:
    branches: [main]
  schedule:
    - cron: '0 0 * * 0'  # Weekly scan
  workflow_dispatch:

jobs:
  scan:
    runs-on: ubuntu-latest
    outputs:
      pipeline_run_id: ${{ steps.rsolv.outputs.pipeline_run_id }}
      issue_numbers: ${{ steps.rsolv.outputs.issue_numbers }}
    permissions:
      contents: write
      issues: write
    steps:
      - uses: actions/checkout@v4
      - id: rsolv
        uses: RSOLV-dev/RSOLV-action@v4
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        with:
          rsolvApiKey: ${{ secrets.RSOLV_API_KEY }}
          mode: 'scan'
          max_issues: '3'

  process:
    needs: scan
    if: needs.scan.outputs.issue_numbers != '[]'
    strategy:
      matrix:
        issue_number: ${{ fromJSON(needs.scan.outputs.issue_numbers) }}
      fail-fast: false
      max-parallel: 1
    runs-on: ubuntu-latest
    permissions:
      contents: write
      issues: write
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: RSOLV-dev/RSOLV-action@v4
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        with:
          rsolvApiKey: ${{ secrets.RSOLV_API_KEY }}
          mode: 'process'
          pipeline_run_id: ${{ needs.scan.outputs.pipeline_run_id }}
          issue_number: ${{ matrix.issue_number }}
```

**Why this pattern?**

- Each matrix cell gets a fresh `actions/checkout` — no shared working directory
- One vulnerability per PR, no scope leak between fixes
- `fail-fast: false` ensures one failure does not block other fixes
- `max-parallel: 1` avoids branch conflicts (increase if your repo can handle concurrent PRs)
- `max_issues: '3'` caps how many findings the SCAN step creates, which also limits how many issues the `process` job receives — adjust the `max_issues` value in the workflow YAML to fit your budget without changing the workflow logic

**Scan Only** (Assessment mode)

Run scan without processing fixes. Good for understanding your security posture first.

```yaml
- uses: RSOLV-dev/RSOLV-action@v4
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  with:
    rsolvApiKey: ${{ secrets.RSOLV_API_KEY }}
    mode: 'scan'
```

## How It Works

SCAN finds it. VALIDATE proves it with tests. MITIGATE ships the fix.

1. **SCAN** — Security patterns for JavaScript, TypeScript, Python, Ruby, Java, PHP, and Elixir. AST checks cut false positives before you see them.
2. **VALIDATE** — Writes tests describing secure behavior against the real code path. If they can't prove the vulnerability, no fix is attempted.
3. **MITIGATE** — Writes the fix, makes the tests pass, and opens a PR with an educational explanation.

You can inspect every step. Nothing hidden.

## Configuration

### Inputs

| Input | Description | Required | Default |
|-------|-------------|----------|---------|
| `rsolvApiKey` | RSOLV API key ([get one here](https://rsolv.dev/signup)) | Yes | — |
| `mode` | `scan` or `process` | No | `scan` |
| `pipeline_run_id` | Pipeline run ID from scan step (required for `process` mode) | No | — |
| `issue_number` | Issue number to process (used with matrix strategy) | No | — |
| `max_issues` | Maximum issues to create per scan | No | `3` |
| `scan_output` | Where findings go: `issues` (default), `report` (artifact only) | No | `issues` |
| `enable_ast_validation` | AST validation to reduce false positives | No | `true` |
| `enable_educational_pr` | Include security explanations in PRs | No | `true` |
| `api_url` | RSOLV API endpoint (override for staging/enterprise) | No | `https://api.rsolv.dev` |

### Outputs

| Output | Description |
|--------|-------------|
| `pipeline_run_id` | Pipeline run ID for passing from scan to process jobs |
| `issue_numbers` | JSON array of issue numbers for matrix strategy (e.g. `[230,231,232]`) |
| `issues_created` | Count of GitHub issues created |
| `created_issues` | GitHub issues created (JSON array with full metadata) |
| `scan_results` | Scan results in JSON format |
| `has_issues` | Whether any issues were found |

### Scan Output Modes

By default, RSOLV creates GitHub issues for each finding (`scan_output: 'issues'`). This triggers the full validate/mitigate pipeline.

For **audit or discovery scans** where you want findings without creating issues, use report mode:

```yaml
- uses: RSOLV-dev/RSOLV-action@v4
  env:
    GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
  with:
    rsolvApiKey: ${{ secrets.RSOLV_API_KEY }}
    mode: 'scan'
    scan_output: 'report'
```

This uploads a structured JSON + markdown report as a workflow artifact — useful for security audits, compliance reviews, or evaluating RSOLV before enabling automated fixes.

## Security Coverage

### Security Patterns

OWASP Top 10 coverage for JavaScript, TypeScript, Python, Ruby, Java, PHP, and Elixir:

- **Injection** — SQL, NoSQL, Command, LDAP, Template, XPath
- **XSS** — DOM manipulation, unsafe HTML assignment, framework-specific patterns
- **Authentication** — JWT vulnerabilities, weak sessions, missing auth
- **Access Control** — Missing authorization, CSRF, unvalidated redirects
- **Cryptographic Failures** — Weak encryption, hardcoded secrets
- **Misconfiguration** — CORS, security headers, debug mode
- **Vulnerable Components** — Outdated dependencies, dangerous functions
- **SSRF** — Server-side request forgery with DNS rebinding protection

### Three-Layer Noise Reduction

**Layer 1: AST Analysis** filters the noise before you see it:
- Comment detection (filters out documentation)
- String literal analysis (ignores example code)
- Data flow analysis (validates reachability)

**Layer 2: AI Defense Detection** — during validation, the AI identifies
existing defenses: input sanitization, parameterized queries, framework-level
protections. Findings with confirmed defenses never generate a fix PR.
Any finding RSOLV could not prove is labeled `rsolv:unconfirmed` and stays
open for review; only a human dismisses a finding (`rsolv:false-positive`,
`rsolv:wont-fix`, `rsolv:accepted-risk`, `rsolv:deferred`).

**Layer 3: Executable Proof** — every remaining finding gets a generated
test that exercises the actual code path. If the test can't prove the
vulnerability, no fix is attempted.

The result: only proven, exploitable vulnerabilities make it to your review queue.

## What You Get in a PR

Each fix PR includes:
- The **fix** itself — minimal, targeted changes
- **Tests** that proved the vulnerability (failed before the fix, pass with it)
- **Educational content** — what the vulnerability is, why it matters, and how the fix works
- **Validation context** — how the vulnerability was confirmed and what was tested
- **CWE and OWASP references** for compliance tracking

## Pricing

Pay for proven results, not noise. Start free, no card required.

- **Free**: $0/month — 5 validations/month
- **Pro**: $59/month — 25 validations/month, fixes included ($10/additional validation)
- **Team**: $249/month — 100 validations/month, fixes included ($7/additional validation)

[View full pricing](https://rsolv.dev/pricing)

## v5 (no secrets) — preview

v5 replaces the API key with GitHub Actions OIDC: no RSOLV secret is configured anywhere. It isn't released yet. Until a `v5.x.y` tag exists, the reusable workflows pin no host release and refuse to run; keep using v4 above.

Copy [`.github/workflows/TEMPLATE-rsolv-v5.yml`](.github/workflows/TEMPLATE-rsolv-v5.yml) into your repository. It calls the reusable workflows by full commit SHA:

| Workflow | Role | Token permissions |
|---|---|---|
| `rsolv-scan.yml` | Scan, register the run, file issues | `contents: read`, `issues: write`, `id-token: write` |
| `rsolv-issue.yml` | Per issue: calls `rsolv-work.yml`, then `rsolv-verify.yml` when a fix was uploaded, then `rsolv-publish.yml` on a verified fix, or on a verify or VALIDATE refusal from a job that succeeded | what its jobs need |
| `rsolv-work.yml` | VALIDATE and MITIGATE one issue in the sandbox | `contents: read`, `id-token: write` |
| `rsolv-verify.yml` | RED, then GREEN, for the uploaded fix on a fresh checkout | `contents: read`, `id-token: write` |
| `rsolv-publish.yml` | The verified test and fix as a pull request; or, when RSOLV couldn't verify the finding, the issue labelled `rsolv:unconfirmed` with the reason as a comment | `contents: write`, `pull-requests: write`, `issues: write`, `id-token: write` |

Each job downloads the [`rsolv-host`](https://github.com/RSOLV-dev/rsolv-host) client, checks it against a SHA-256 pinned in the workflow before every run, and starts it with a minimal environment. The pins are written only after the release's build provenance verifies (`scripts/pin-host.sh`).

Releasing, pinning and allowlisting them follows [docs/V5-RELEASE.md](docs/V5-RELEASE.md).

The workflows talk to `https://api.rsolv.ai.` by default; `https://api.rsolv.dev.` is the same service under its other permanent name (`api_url` input).

`rsolv-work.yml` sets two outputs: `has_patch` (`true` or `false`) and `outcome`:
- `mitigated`: a fix was produced and uploaded;
- `mitigation_failed`: the vulnerability was confirmed but no usable fix was produced;
- `false_positive`: VALIDATE found the finding isn't a vulnerability;
- `not_validated`: VALIDATE couldn't confirm it;
- `validated`: VALIDATE confirmed it, then the job failed before MITIGATE reported.

`rsolv-verify.yml` sets `outcome`:
- `verified`: RED failed and GREEN passed as the platform requires;
- `verify_failed`: the platform judged RED and GREEN and refused the fix;
- `rejected`: the platform's policy rejected the fix, or it has no runnable RED test.

Every model outcome exits 0. Failures exit with one of:

| Exit code | Meaning |
|---|---|
| 1 | Bug in the host client |
| 2 | Configuration, or something you can fix (the annotation says what) |
| 3 | Transient platform or network failure (see below) |
| 4 | Sandbox or runner infrastructure |

Only `rsolv-work.yml` retries an exit 3, once, with `--resume`, inside the same job. `rsolv-verify.yml` and `rsolv-scan.yml` fail the job on exit 3: a verify retry would repeat RED and GREEN, which doesn't fit its 120-minute job. Re-running the failed workflow is safe, because the platform's endpoints are write-once per run attempt and replay an identical request.

## Support

- Email: [support@rsolv.dev](mailto:support@rsolv.dev)
- Docs: [rsolv.dev/docs](https://rsolv.dev/docs)
- GitHub Issues: [Report bugs or request features](https://github.com/RSOLV-dev/RSOLV-action/issues)

## License

Copyright © 2026 RSOLV. All rights reserved.

This software is proprietary. See [LICENSE](LICENSE) for terms.

---

**Review the proof, not a pile of alerts.** RSOLV writes tests describing secure behavior, proves your code fails them, and ships the fix. Start free at [rsolv.dev/signup](https://rsolv.dev/signup).
