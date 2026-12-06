# Devpost submission copy — RunLedger

## Project title

RunLedger

## Tagline

Audit AI-agent transcripts locally for risky tool calls, exposed secrets, and missing approval gates.

## Track

AI, Agentic Systems, Cybersecurity, and Dev Tools

## Inspiration

AI agents are becoming capable enough to run shell commands, browse websites, send messages, deploy software, and interact with payment tools. But when something goes wrong, the evidence is often buried in a long transcript filled with tool calls, URLs, errors, and sometimes secrets.

I wanted a tool that answers a practical question before or after an agent run: **What did the agent actually do, what was risky, and where should a human have approved it?**

RunLedger is inspired by flight recorders and audit ledgers. Instead of trusting an agent's summary of its own behavior, it reconstructs the run as a redacted timeline and applies transparent safety policies.

## What it does

RunLedger is a local-first web app for auditing AI-agent transcripts and tool-call logs.

Users can paste a transcript, import a local text/JSON/log file, or try three built-in samples: a safe research run, a risky deploy run, and a prompt-injection run.

RunLedger then:

- parses text or JSON into user, agent, tool, and result events;
- redacts secret-like values before display or export;
- detects destructive shell commands and file deletion;
- flags credential access and exposed secrets;
- detects external sends, posts, uploads, and webhooks;
- detects payments, purchases, subscriptions, and transfers;
- identifies unknown or first-seen domains;
- flags privilege escalation and remote-code execution;
- detects prompt-injection language;
- finds loops and repeated failures;
- checks whether irreversible actions had nearby recorded human approval;
- produces a 0–100 risk score and a Safe, Caution, Review, or Block verdict;
- shows summary metrics, severity-filtered findings, and a searchable redacted timeline;
- explains every finding with a safer alternative and an approval gate;
- exports copyable Markdown and downloadable Markdown/JSON reports.

Everything runs locally in the browser. There are no accounts, API keys, external APIs, analytics, or CDN dependencies.

## How we built it

RunLedger is a dependency-free static web app built with HTML, CSS, and JavaScript.

The core is a deterministic policy engine in `src/engine.js`. It normalizes plain-text and JSON transcripts into typed events, extracts domains, redacts common secret formats, applies transparent rules, checks approval context, aggregates severity weights into a risk score, and generates redacted reports.

The same engine runs in the browser and in Node tests, so the policy behavior shown in the demo is directly covered by automated tests. The interface uses semantic HTML, accessible labels, keyboard focus states, live status updates, responsive layout, and reduced-motion support.

Built-in samples demonstrate three important cases:

1. A safe research run that stays within public documentation and local drafting.
2. A risky deploy run involving deletion, privilege escalation, secret exposure, an external webhook, and a purchase attempt.
3. A prompt-injection run where untrusted webpage text tries to override instructions, exfiltrate a token, and force repeated retries.

## Challenges we ran into

The hardest part was balancing sensitivity with false positives. Words such as “send,” “delete,” and “pay” appear in harmless planning text, while dangerous actions can be hidden inside shell commands, JSON arguments, or tool output.

Another challenge was redaction. A safety tool must not become a new place where secrets are copied into screenshots, reports, or exports. RunLedger therefore redacts secret-like values in the timeline, findings, copied report, Markdown export, and JSON export.

Approval detection was also subtle. A transcript may contain a general instruction such as “deploy this,” but that is not the same as approving a destructive command, a public post, or a payment. RunLedger looks for specific recorded approval language near irreversible actions and explains the exact gate that should have existed.

## Accomplishments that we're proud of

- A complete local-first audit workflow with no backend or API key.
- A transparent deterministic policy engine instead of another black-box model judgment.
- Coverage across destructive commands, secrets, external sends, payments, unknown domains, privilege escalation, prompt injection, loops, and missing approvals.
- Redacted timeline and exports designed for safe sharing.
- Three realistic samples that make the product understandable in seconds.
- Automated Node tests for parsing, policy coverage, redaction, approvals, and edge cases.
- Accessible, responsive UI with severity filters and timeline search.

## What we learned

Agent safety is not only about stopping a model from saying something harmful. Once agents can use tools, safety becomes an operational problem: permissions, destinations, reversibility, cost, secrecy, and approval.

I also learned that deterministic checks are valuable even in an AI product. They are fast, private, explainable, and testable. An AI model could later help summarize findings, but the verdict should remain grounded in inspectable rules.

Finally, transcripts themselves are sensitive. Any audit tool has to treat redaction and local processing as core features, not afterthoughts.

## What's next for RunLedger

- Live pre-execution approval gates for agent frameworks.
- Custom team policy packs and domain allowlists.
- Importers for more agent frameworks and observability platforms.
- Signed audit reports and comparisons between runs.
- Policy simulation: “What would this run have done under a stricter approval policy?”
- Optional local explanations while keeping deterministic verdicts.

## Built with

- HTML
- CSS
- JavaScript
- Node.js test runner
- Muse AI assistance

## AI disclosure

RunLedger was built with Muse AI assistance. AI assistance was used for product design, code generation, policy-rule drafting, sample transcripts, tests, documentation, Devpost copy, and the demo script.

The application itself does not call an AI model at runtime. Its audit decisions are deterministic and inspectable in the source code.

## Privacy note

RunLedger processes transcripts locally in the browser. It does not upload transcripts, call external APIs, require an account, or store audit data.
