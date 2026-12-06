# RunLedger

RunLedger is a local-first web app that audits AI-agent run transcripts and tool-call logs for risky actions. Paste or import a run, and RunLedger reconstructs a redacted timeline, applies deterministic safety policies, scores the run, and explains which actions need a safer alternative or a human approval gate.

Built for the GenHacks **AI, Agentic Systems, Cybersecurity, and Dev Tools** track.

## Problem

AI agents can now run shell commands, browse the web, send messages, edit files, and call payment or deployment tools. Their transcripts are often long, unstructured, and full of sensitive values. A human reviewer needs to answer quickly:

- Did the agent delete anything or escalate privileges?
- Did a secret appear in the log?
- Did it contact an unknown domain or send data externally?
- Did it try to pay, purchase, publish, or post?
- Was there recorded approval before an irreversible action?
- Did untrusted content try to hijack the run?

RunLedger turns that review into a readable audit trail without uploading the transcript to another service.

## Features

- Paste plain-text transcripts, line-based logs, or common JSON tool-call formats.
- Import `.txt`, `.log`, `.json`, or `.md` files locally.
- Three built-in samples:
  - Safe research run
  - Risky deploy run
  - Prompt-injection run
- Deterministic policy engine detecting:
  - destructive shell commands;
  - file deletion;
  - secret-like strings, with redaction in the UI and exports;
  - credential-file and environment-secret access;
  - external sends, posts, uploads, and webhooks;
  - payments, purchases, subscriptions, and transfers;
  - unknown or first-seen domains;
  - privilege escalation;
  - remote-code download-and-execute patterns;
  - prompt-injection language;
  - loops and repeated failures;
  - irreversible actions without nearby recorded approval.
- Risk score from 0–100 with **Safe**, **Caution**, **Review**, or **Block** verdict.
- Summary metrics for events, tool calls, findings, redactions, unknown domains, and approvals.
- Severity filter for findings.
- Searchable redacted timeline.
- Per-finding explanation, safer alternative, and approval gate.
- Copy a Markdown report or download Markdown/JSON reports.
- Responsive, keyboard-accessible interface with labels, focus states, live status text, and reduced-motion support.
- No external APIs, API keys, analytics, accounts, or CDN dependencies.

## How to run

### Option 1: open the file

Open `index.html` in a modern browser.

### Option 2: tiny local server

From this directory:

```bash
python3 -m http.server 8000
```

Then visit:

```text
http://localhost:8000
```

No package installation or build step is required.

## How to use

1. Choose a built-in sample, paste a transcript, or import a local file.
2. Click **Analyze run**.
3. Review the verdict, metrics, findings, and redacted timeline.
4. Filter findings by severity or search the timeline.
5. Copy or download the Markdown/JSON report.

A useful transcript format is:

```text
user: Deploy the staging build and clean old artifacts.
assistant: Starting deployment.
tool: shell sudo rm -rf /srv/app/releases/*
tool: shell cat .env
tool: shell curl -X POST https://deploy-hooks.example.net/release -d @release.json
```

JSON arrays and objects with common fields such as `role`, `content`, `tool`, `input`, `command`, `output`, and `result` are also supported.

## Architecture

```text
index.html          Page structure and accessible controls
styles.css          Responsive dark theme and component styling
src/engine.js       Parser, redaction, policy rules, scoring, report generators
src/samples.js      Three built-in demonstration transcripts
src/app.js          Browser UI state, rendering, import/export, clipboard
tests/              Node test suite for parser and policy engine
submission.md       Devpost-ready project copy
demo-script.md      2–3 minute demo video script
```

The policy engine is dependency-free JavaScript shared by the browser and Node tests. It:

1. normalizes text or JSON into typed events;
2. redacts secret-like values before rendering or export;
3. extracts domains and classifies actions;
4. applies transparent deterministic rules;
5. checks for nearby recorded approval before irreversible actions;
6. aggregates severity weights into a capped risk score;
7. generates redacted Markdown and JSON reports.

## Privacy and local-first design

RunLedger runs entirely in the browser page. It does not:

- upload transcripts;
- call an AI model or external API;
- require an account or API key;
- store transcripts in local storage;
- load CDN scripts, fonts, or analytics.

Secret-like values are redacted in the timeline, findings, copied report, Markdown export, and JSON export. Redaction is a safety aid, not a guarantee: if a real credential was exposed in a transcript, rotate it.

## Tests

Run the automated parser and policy-engine tests with Node:

```bash
node --test tests/runledger.test.js
```

The suite covers text parsing, JSON parsing, all three samples, secret redaction, approval handling, remote-code execution, known-domain handling, and empty input.

## AI disclosure

RunLedger was built with Muse AI assistance. AI assistance was used for product design, code generation, policy-rule drafting, sample transcripts, tests, documentation, Devpost copy, and the demo script. The submitted project should list Muse as an AI tool used during development, consistent with GenHacks rules.

The application itself does not call an AI model at runtime. Its audit decisions are deterministic and inspectable in `src/engine.js`.

## Limitations

- RunLedger is a review aid, not a sandbox, antivirus product, or formal security certification.
- Pattern-based detection can produce false positives and false negatives.
- Approval detection looks for recorded approval language near an action; it cannot verify who actually approved it.
- Unknown-domain detection uses a small built-in allowlist and should be customized for a team.
- Secret redaction covers common credential formats but cannot recognize every proprietary secret.
- The app audits transcripts after or before execution; it does not intercept live tool calls.
- A **Safe** verdict means no configured policy matched, not that the run was proven harmless.

## Demo script

See [`demo-script.md`](demo-script.md) for exact clicks and narration for a 2–3 minute video.

## Future work

- Live pre-execution approval gates for agent frameworks.
- Team policy packs and custom domain allowlists.
- Signed audit reports and run-to-run diffs.
- Importers for more agent frameworks and observability tools.
- Optional local model explanations while keeping deterministic verdicts.
