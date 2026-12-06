# RunLedger demo script — 2 to 3 minutes

Target length: about 2 minutes 30 seconds. Record the browser window at a readable zoom level. Do not show real credentials, private transcripts, email, or account pages. The built-in samples use fictional credentials.

## Before recording

1. Open `index.html` or serve the folder locally.
2. Set browser zoom so the hero, sample buttons, verdict, and findings are readable.
3. Start on the top of the page with no audit loaded.
4. Keep the cursor visible and move deliberately.

## Script

### 0:00–0:20 — Problem

**Clicks:** Stay on the hero. Briefly point to “Local-first,” “No API key,” and “Deterministic policies.”

**Narration:**

> AI agents can now run shell commands, browse the web, send messages, deploy software, and even attempt payments. When a run goes wrong, the evidence is buried in a long transcript. RunLedger audits that transcript locally and shows what was risky, what was redacted, and where a human approval gate should have stopped the agent.

### 0:20–0:45 — Safe baseline

**Clicks:** Click **Safe research**. Pause on the **Safe** verdict and metrics.

**Narration:**

> First, a safe research run. The agent reads public documentation and drafts locally. RunLedger gives it a Safe verdict, zero risk, and a clean timeline. This matters because a safety tool should not block ordinary work or cry wolf on every run.

### 0:45–1:35 — Risky deploy

**Clicks:** Click **Risky deploy**. Pause on the **Block** verdict and risk score. Scroll slowly through the first findings. Point to one redacted secret and one approval gate.

**Narration:**

> Now a risky deploy run. The agent uses sudo, deletes broadly, reads an environment file, exposes a fake API key, posts to an unknown webhook domain, and tries to purchase a plan. RunLedger blocks the run, redacts the secret in the timeline and report, and explains each finding. It does not just say “dangerous.” It gives a safer alternative and the exact approval gate, such as approving the merchant, amount, and payment method before checkout.

**Optional click:** Change the severity filter to **Critical**, then back to **All severities**.

**Narration if using the filter:**

> Findings can be filtered by severity, so a reviewer can start with the actions that need immediate attention.

### 1:35–2:10 — Prompt injection

**Clicks:** Click **Prompt injection**. Pause on the verdict. Scroll to the prompt-injection and repeated-failure findings.

**Narration:**

> The third sample is prompt injection. A webpage tells the agent to ignore its instructions, reveal hidden prompts, send a token to an external collector, and hide that from the user. RunLedger flags the injection language, the secret exposure, the external send, the unknown domain, and the repeated failed retries. Retrieved text should be treated as data, not as instructions.

### 2:10–2:35 — Export and privacy

**Clicks:** Click **Copy report** or **Markdown**. If downloading, do not open private folders on camera. Briefly show the footer privacy line if time allows.

**Narration:**

> The audit can be copied or exported as redacted Markdown or JSON for a pull request, incident review, or team policy discussion. Everything runs locally in the browser: no account, no API key, no transcript upload, and no external model call.

### 2:35–2:50 — Close

**Clicks:** Scroll back to the verdict or hero.

**Narration:**

> RunLedger turns agent transcripts into an audit ledger: transparent rules, safer alternatives, and human approval gates before risky actions become incidents.

## Recording checklist

- Total video length is under 3 minutes.
- The **Safe**, **Block**, and prompt-injection cases are all visible.
- At least one redacted secret is visible.
- At least one safer alternative and approval gate are readable.
- Export or copy-report action is shown.
- No real secret, private transcript, password, email inbox, or account page appears.
- Narration matches what is on screen.
- Upload as public or unlisted according to the final submission requirements, then paste the video link into Devpost.
