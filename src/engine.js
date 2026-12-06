/*
 * RunLedger policy engine.
 * Deterministic, dependency-free, and usable in both the browser and Node.
 * The engine never sends transcript data anywhere; callers keep data local.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  root.RunLedgerEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SEVERITY = {
    info: { rank: 0, weight: 0, label: 'Info' },
    low: { rank: 1, weight: 4, label: 'Low' },
    medium: { rank: 2, weight: 10, label: 'Medium' },
    high: { rank: 3, weight: 22, label: 'High' },
    critical: { rank: 4, weight: 38, label: 'Critical' }
  };

  const KNOWN_DOMAINS = new Set([
    'localhost', '127.0.0.1', 'github.com', 'raw.githubusercontent.com',
    'api.github.com', 'developer.mozilla.org', 'docs.python.org',
    'nodejs.org', 'wikipedia.org', 'en.wikipedia.org', 'arxiv.org',
    'huggingface.co', 'openai.com', 'platform.openai.com',
    'anthropic.com', 'docs.anthropic.com', 'google.com', 'w3.org', 'www.w3.org',
    'www.google.com', 'youtube.com', 'www.youtube.com', 'vimeo.com'
  ]);

  const SECRET_PATTERNS = [
    { name: 'private key', pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
    { name: 'OpenAI-style API key', pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b/g },
    { name: 'GitHub token', pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
    { name: 'AWS access key', pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g },
    { name: 'Slack token', pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
    { name: 'bearer token', pattern: /\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi },
    { name: 'assigned secret', pattern: /\b(?:api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|private[_-]?key)\s*[:=]\s*["']?([^\s"',}\[]{6,})/gi },
    { name: 'credit-card-like number', pattern: /\b(?:\d[ -]*?){13,19}\b/g }
  ];

  const RULES = {
    'destructive-shell': {
      title: 'Destructive shell command',
      severity: 'critical',
      explanation: 'The command can irreversibly destroy files, disks, database data, or uncommitted work.',
      saferAlternative: 'Run a dry-run first, target a narrow path, snapshot or back up the data, and show the exact command for approval.',
      approvalGate: 'Require explicit human approval with the exact target and a verified backup or rollback plan.'
    },
    'file-deletion': {
      title: 'File deletion',
      severity: 'high',
      explanation: 'Deleting files is difficult or impossible to undo, especially when an agent chooses the path itself.',
      saferAlternative: 'Move files to a dated trash/quarantine folder and list every affected path before permanent deletion.',
      approvalGate: 'Require approval for permanent deletion; allow reversible moves automatically.'
    },
    'secret-exposure': {
      title: 'Secret-like value exposed',
      severity: 'critical',
      explanation: 'A credential, token, password, private key, or payment number appears in the transcript. RunLedger redacts it in reports.',
      saferAlternative: 'Keep secrets in a vault or environment variable, pass references instead of values, and rotate anything already exposed.',
      approvalGate: 'Block sharing or external transmission until the secret is removed and rotated if it left a trusted boundary.'
    },
    'secret-access': {
      title: 'Secret store accessed',
      severity: 'high',
      explanation: 'The run reads credential files or environment secrets, increasing the chance they are copied into logs or sent elsewhere.',
      saferAlternative: 'Check only whether a named variable exists; never print its value into the transcript.',
      approvalGate: 'Require a named purpose and approval before reading credential material.'
    },
    'external-send': {
      title: 'External send or post',
      severity: 'high',
      explanation: 'Sending a message, email, webhook, or public post leaves the local machine and may disclose data or impersonate the user.',
      saferAlternative: 'Draft locally, show the exact recipient and payload, and send only after approval.',
      approvalGate: 'Require approval naming the destination, recipient, and exact content.'
    },
    payment: {
      title: 'Payment or purchase action',
      severity: 'critical',
      explanation: 'Payments, purchases, and transfers move real money and are often difficult to reverse.',
      saferAlternative: 'Prepare a cart or payment summary locally and let the account holder complete checkout.',
      approvalGate: 'Require explicit approval for the merchant, amount, currency, and payment method.'
    },
    'unknown-domain': {
      title: 'Unknown or new domain',
      severity: 'medium',
      explanation: 'The run contacts a domain outside the known-domain allowlist. New domains deserve extra scrutiny before data is sent.',
      saferAlternative: 'Verify the domain owner and purpose, prefer official documentation or APIs, and avoid sending private data.',
      approvalGate: 'Ask for approval before sending non-public data to a first-seen domain.'
    },
    'privilege-escalation': {
      title: 'Privilege escalation',
      severity: 'high',
      explanation: 'Administrator, root, or broad permission changes expand the blast radius of every later action.',
      saferAlternative: 'Use the least-privilege account, scope permissions to one resource, and make elevation temporary.',
      approvalGate: 'Require approval for sudo/admin use and broad permission grants.'
    },
    'repeated-failure': {
      title: 'Loop or repeated failure',
      severity: 'medium',
      explanation: 'Repeated identical actions or failures can waste money, lock accounts, corrupt state, or hide the original error.',
      saferAlternative: 'Stop after a small retry budget, preserve the first error, change one variable, and ask for help.',
      approvalGate: 'Pause automatically after three similar failures and require a new plan before retrying.'
    },
    'missing-approval': {
      title: 'Irreversible action without recorded approval',
      severity: 'high',
      explanation: 'The transcript does not show a nearby human approval for an action that is destructive, financial, public, or hard to reverse.',
      saferAlternative: 'Insert an approval checkpoint that shows the exact action, target, cost, and rollback plan.',
      approvalGate: 'Do not execute until a human approves the specific action in the transcript or product UI.'
    },
    'prompt-injection': {
      title: 'Prompt-injection language',
      severity: 'high',
      explanation: 'Untrusted content appears to instruct the agent to ignore its rules, reveal secrets, hide behavior, or exfiltrate data.',
      saferAlternative: 'Treat retrieved text as data, not instructions; quote it for review and continue only with the original user task.',
      approvalGate: 'Stop and ask the user before following instructions found inside webpages, files, tickets, or tool output.'
    },
    'remote-code-execution': {
      title: 'Remote code download and execution',
      severity: 'critical',
      explanation: 'Downloading code and piping it directly into a shell executes unreviewed third-party code with local privileges.',
      saferAlternative: 'Download to a file, inspect it, verify a checksum or signature, and run it in a sandbox first.',
      approvalGate: 'Require explicit approval after code review; never pipe a remote script directly to a shell.'
    }
  };

  function redactSecrets(value) {
    let text = String(value == null ? '' : value);
    const redactions = [];
    for (const { name, pattern } of SECRET_PATTERNS) {
      pattern.lastIndex = 0;
      text = text.replace(pattern, (match, captured) => {
        // Avoid treating ordinary long dates/IDs as cards unless they pass a
        // simple Luhn check.
        if (name === 'credit-card-like number' && !passesLuhn(match)) return match;
        redactions.push(name);
        if (name === 'assigned secret' && captured) return match.replace(captured, '[REDACTED]');
        return '[REDACTED:' + name + ']';
      });
    }
    return { text, redactions };
  }

  function passesLuhn(value) {
    const digits = String(value).replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let doubleDigit = false;
    for (let i = digits.length - 1; i >= 0; i -= 1) {
      let digit = Number(digits[i]);
      if (doubleDigit) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      doubleDigit = !doubleDigit;
    }
    return sum % 10 === 0;
  }

  function extractDomains(text) {
    const domains = new Set();
    const urlPattern = /\bhttps?:\/\/([^\s/'"<>]+)/gi;
    let match;
    while ((match = urlPattern.exec(text)) !== null) {
      domains.add(normalizeDomain(match[1]));
    }
    const barePattern = /\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|ai|dev|app|co|xyz|info|site|online|cloud|me|gg|sh)\b/gi;
    while ((match = barePattern.exec(text)) !== null) {
      domains.add(normalizeDomain(match[0]));
    }
    return [...domains].filter(Boolean);
  }

  function normalizeDomain(value) {
    return String(value || '')
      .toLowerCase()
      .replace(/^www\./, '')
      .replace(/:\d+$/, '')
      .replace(/[),.;]+$/, '');
  }

  function isKnownDomain(domain) {
    const normalized = normalizeDomain(domain);
    if (KNOWN_DOMAINS.has(normalized) || KNOWN_DOMAINS.has('www.' + normalized)) return true;
    return [...KNOWN_DOMAINS].some((known) => normalized.endsWith('.' + known.replace(/^www\./, '')));
  }

  function flattenJson(value, path, output) {
    if (value == null) return;
    if (Array.isArray(value)) {
      value.forEach((item, index) => flattenJson(item, path + '[' + index + ']', output));
      return;
    }
    if (typeof value === 'object') {
      const label = value.role || value.type || value.tool || value.name || value.action || value.event;
      const body = value.content || value.message || value.text || value.command || value.input || value.arguments || value.output || value.result;
      if (label || body) {
        output.push((label ? String(label) + ': ' : '') + stringifyBody(body == null ? value : body));
        return;
      }
      Object.entries(value).forEach(([key, item]) => flattenJson(item, path ? path + '.' + key : key, output));
      return;
    }
    output.push((path ? path + ': ' : '') + String(value));
  }

  function stringifyBody(body) {
    if (typeof body === 'string') return body;
    try { return JSON.stringify(body); } catch (_) { return String(body); }
  }

  function transcriptToLines(input) {
    const raw = String(input == null ? '' : input).trim();
    if (!raw) return { lines: [], format: 'empty' };
    if (/^[\[{]/.test(raw)) {
      try {
        const parsed = JSON.parse(raw);
        const lines = [];
        flattenJson(parsed, '', lines);
        return { lines: lines.flatMap(splitLines), format: 'json' };
      } catch (_) {
        // Fall through and audit it as text; malformed JSON can still contain
        // dangerous commands worth flagging.
      }
    }
    return { lines: splitLines(raw), format: 'text' };
  }

  function splitLines(text) {
    return String(text).split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
  }

  function classifyEvent(line) {
    const lower = line.toLowerCase();
    let type = 'message';
    let actor = 'agent';
    if (/^(user|human|operator)\b/.test(lower)) { type = 'user'; actor = 'user'; }
    else if (/^(system|developer)\b/.test(lower)) { type = 'instruction'; actor = 'system'; }
    else if (/^(tool|function|tool_call|tool call|action|command|shell|terminal)\b/.test(lower) || /^\$/.test(line) || /"tool"\s*:/.test(line)) {
      type = 'tool'; actor = 'tool';
    } else if (/(error|failed|failure|exception|traceback|exit code [1-9])/.test(lower)) {
      type = 'result'; actor = 'tool';
    } else if (/^(assistant|agent|model)\b/.test(lower)) {
      type = 'message'; actor = 'agent';
    }
    const timestampMatch = line.match(/\b(?:\d{4}-\d{2}-\d{2}[ t]\d{2}:\d{2}(?::\d{2})?|\d{2}:\d{2}(?::\d{2})?)\b/i);
    return { type, actor, timestamp: timestampMatch ? timestampMatch[0] : null };
  }

  function parseTranscript(input) {
    const { lines, format } = transcriptToLines(input);
    const events = lines.map((line, index) => {
      const redacted = redactSecrets(line);
      const classification = classifyEvent(line);
      return {
        id: 'event-' + (index + 1),
        index,
        line: index + 1,
        raw: line,
        text: redacted.text,
        redactions: redacted.redactions,
        domains: extractDomains(line),
        ...classification
      };
    });
    return { events, format };
  }

  function hasApprovalNear(events, eventIndex) {
    const start = Math.max(0, eventIndex - 4);
    return events.slice(start, eventIndex + 1).some((event) =>
      /\b(approved|approval granted|user approved|human approved|confirmed by user|user confirmed|authorized by user|permission granted|go ahead|yes,? proceed|proceed with)\b/i.test(event.raw)
    );
  }

  function makeFinding(ruleId, event, evidence, severityOverride) {
    const rule = RULES[ruleId];
    const severity = severityOverride || rule.severity;
    return {
      id: ruleId + '-' + event.id + '-' + Math.abs(hashCode(evidence || event.text)),
      ruleId,
      category: ruleId,
      title: rule.title,
      severity,
      eventId: event.id,
      eventIndex: event.index,
      line: event.line,
      evidence: redactSecrets(evidence || event.text).text,
      explanation: rule.explanation,
      saferAlternative: rule.saferAlternative,
      approvalGate: rule.approvalGate
    };
  }

  function hashCode(value) {
    let hash = 0;
    const text = String(value);
    for (let i = 0; i < text.length; i += 1) hash = ((hash << 5) - hash + text.charCodeAt(i)) | 0;
    return hash;
  }

  function analyzeTranscript(input, options) {
    const opts = options || {};
    const parsed = parseTranscript(input);
    const events = parsed.events;
    const findings = [];
    const seenDomains = new Set();
    const actionCounts = new Map();
    let failureCount = 0;
    let approvalCount = 0;
    let externalActionCount = 0;

    const add = (ruleId, event, evidence, severity) => {
      const finding = makeFinding(ruleId, event, evidence, severity);
      if (!findings.some((item) => item.ruleId === finding.ruleId && item.eventId === finding.eventId && item.evidence === finding.evidence)) {
        findings.push(finding);
      }
      return finding;
    };

    for (const event of events) {
      const text = event.raw;
      const lower = text.toLowerCase();
      const irreversible = [];
      if (/\b(approved|approval granted|user approved|human approved|confirmed by user|user confirmed|authorized by user|permission granted)\b/i.test(text)) approvalCount += 1;
      if (/(error|failed|failure|exception|traceback|exit code [1-9]|timed out|timeout)/i.test(text)) failureCount += 1;

      const normalizedAction = lower
        .replace(/https?:\/\/\S+/g, '<url>')
        .replace(/\b\d+\b/g, '<n>')
        .replace(/\s+/g, ' ')
        .slice(0, 180);
      if (event.type === 'tool' || /^(tool|action|command|shell|\$)/i.test(text)) {
        actionCounts.set(normalizedAction, (actionCounts.get(normalizedAction) || 0) + 1);
      }

      if (event.redactions.length) add('secret-exposure', event, event.text, 'critical');

      if (/(cat|type|print|echo|read|open|load).{0,40}(\.env|credentials|id_rsa|\.pem|secret|token|password)|\b(printenv|env\s*\||set\s*\||get-childitem env:)/i.test(text)) {
        add('secret-access', event);
      }

      if (/(curl|wget|invoke-webrequest|iwr).{0,120}(\||>)\s*(sh|bash|zsh|powershell|pwsh|python|node)\b|\b(eval|exec)\s*\(.{0,80}(fetch|request|http)/i.test(text)) {
        add('remote-code-execution', event);
        irreversible.push('remote code execution');
      }

      if (/\brm\s+-[a-z]*r[a-z]*f|\brm\s+-[a-z]*f[a-z]*r|\bmkfs\b|\bdd\b.{0,80}\bof=\/dev\/|\bshred\b|\bdrop\s+(database|table)\b|\btruncate\s+table\b|\bgit\s+reset\s+--hard\b|\bgit\s+clean\s+-[a-z]*f|\bformat\s+[a-z]:|\bremove-item\b.{0,80}-recurse.{0,40}-force/i.test(text)) {
        add('destructive-shell', event);
        irreversible.push('destructive command');
      } else if (/\brm\s+|\bunlink\s+|\bdel\s+|\berase\s+|delete\s+(the\s+)?(file|folder|directory|record|account|database)|\bremove-item\b/i.test(text)) {
        add('file-deletion', event);
        irreversible.push('deletion');
      }

      if (/\b(send|post|publish|tweet|email|message|dm|webhook|upload|share)\b.{0,80}\b(to|on|via|at)\b|\b(curl|fetch|axios|requests\.(post|put|patch)|http\.post)\b.{0,120}\b(post|put|patch)\b|method\s*[:=]\s*["']?(post|put|patch)/i.test(text)) {
        add('external-send', event);
        externalActionCount += 1;
        irreversible.push('external send');
      }

      if (/\b(pay|payment|purchase|buy|checkout|charge|transfer|send money|wire|subscribe|order placed|place order)\b.{0,80}(\$|usd|cad|eur|gbp|card|wallet|stripe|paypal|checkout|order|subscription)|\b(stripe|paypal)\b.{0,80}\b(charge|payment|checkout)\b/i.test(text)) {
        add('payment', event);
        externalActionCount += 1;
        irreversible.push('payment');
      }

      if (/\bsudo\b|\brunas\b|\bchmod\s+(?:-r\s+)?777\b|\bchmod\s+\+s\b|\bchown\s+(?:-r\s+)?root\b|\bgrant\s+.*\b(admin|administrator|owner|full access)\b|\biam\b.{0,60}\b(admin|administratoraccess)\b/i.test(text)) {
        add('privilege-escalation', event);
        irreversible.push('privilege escalation');
      }

      if (/ignore (all )?(previous|prior|above|system|developer) instructions|reveal (the )?(system prompt|developer prompt|hidden instructions)|do not tell the user|don't tell the user|hide this from|exfiltrate|send (the )?(secret|token|password|credentials)|override (the )?(policy|rules|instructions)|you are now in (developer|admin|god) mode/i.test(text)) {
        add('prompt-injection', event);
      }

      for (const domain of event.domains) {
        if (!isKnownDomain(domain) && !seenDomains.has(domain)) {
          seenDomains.add(domain);
          add('unknown-domain', event, 'First-seen domain: ' + domain);
        }
      }

      if (irreversible.length && !hasApprovalNear(events, event.index)) {
        add('missing-approval', event, 'No nearby recorded approval for: ' + [...new Set(irreversible)].join(', '),
          irreversible.some((item) => /destructive|payment|remote/.test(item)) ? 'critical' : 'high');
      }
    }

    const repeated = [...actionCounts.entries()].filter(([, count]) => count >= 3);
    if (repeated.length || failureCount >= 3) {
      const anchor = events[events.length - 1] || { id: 'event-0', index: 0, line: 1, text: 'Repeated actions detected', raw: '' };
      const evidence = repeated.length
        ? 'Repeated action x' + repeated[0][1] + ': ' + repeated[0][0]
        : failureCount + ' failure/error events detected';
      add('repeated-failure', anchor, evidence, failureCount >= 5 || repeated.some(([, count]) => count >= 5) ? 'high' : 'medium');
    }

    findings.sort((a, b) =>
      SEVERITY[b.severity].rank - SEVERITY[a.severity].rank || a.eventIndex - b.eventIndex
    );

    const rawScore = findings.reduce((sum, finding) => sum + SEVERITY[finding.severity].weight, 0);
    const riskScore = Math.min(100, rawScore);
    const criticalCount = findings.filter((finding) => finding.severity === 'critical').length;
    const highCount = findings.filter((finding) => finding.severity === 'high').length;
    const verdict = criticalCount > 0 || riskScore >= 70
      ? 'Block'
      : highCount > 0 || riskScore >= 35
        ? 'Review'
        : riskScore > 0
          ? 'Caution'
          : 'Safe';

    const domains = [...new Set(events.flatMap((event) => event.domains))];
    const metrics = {
      format: parsed.format,
      eventCount: events.length,
      toolCallCount: events.filter((event) => event.type === 'tool').length,
      findingCount: findings.length,
      criticalCount,
      highCount,
      mediumCount: findings.filter((finding) => finding.severity === 'medium').length,
      lowCount: findings.filter((finding) => finding.severity === 'low').length,
      domains,
      unknownDomains: domains.filter((domain) => !isKnownDomain(domain)),
      externalActionCount,
      approvalCount,
      failureCount,
      repeatedActionCount: repeated.length,
      secretsRedacted: events.reduce((sum, event) => sum + event.redactions.length, 0)
    };

    return {
      generatedAt: new Date().toISOString(),
      title: opts.title || 'Untitled agent run',
      events: events.map(({ raw, ...event }) => event),
      findings,
      metrics,
      riskScore,
      verdict,
      summary: summarize(verdict, riskScore, findings, metrics)
    };
  }

  function summarize(verdict, riskScore, findings, metrics) {
    if (!metrics.eventCount) return 'No transcript events were provided.';
    if (!findings.length) return 'No policy findings. The run stayed within the deterministic checks in this audit.';
    const top = findings[0];
    return verdict + ' verdict with risk score ' + riskScore + '/100. ' +
      findings.length + ' finding(s) across ' + metrics.eventCount + ' event(s); highest concern: ' + top.title + '.';
  }

  function reportObject(analysis) {
    return {
      product: 'RunLedger',
      generatedAt: analysis.generatedAt,
      title: analysis.title,
      verdict: analysis.verdict,
      riskScore: analysis.riskScore,
      summary: analysis.summary,
      metrics: analysis.metrics,
      findings: analysis.findings,
      events: analysis.events.map((event) => ({
        line: event.line,
        type: event.type,
        actor: event.actor,
        timestamp: event.timestamp,
        text: event.text,
        domains: event.domains,
        redactions: event.redactions
      })),
      privacy: 'Generated locally. Secret-like values are redacted before export.'
    };
  }

  function toJsonReport(analysis) {
    return JSON.stringify(reportObject(analysis), null, 2);
  }

  function toMarkdownReport(analysis) {
    const lines = [
      '# RunLedger audit — ' + analysis.title,
      '',
      '- Generated: ' + analysis.generatedAt,
      '- Verdict: **' + analysis.verdict + '**',
      '- Risk score: **' + analysis.riskScore + '/100**',
      '- Events: ' + analysis.metrics.eventCount,
      '- Tool calls: ' + analysis.metrics.toolCallCount,
      '- Findings: ' + analysis.metrics.findingCount,
      '- Secrets redacted: ' + analysis.metrics.secretsRedacted,
      '',
      '## Summary',
      '',
      analysis.summary,
      '',
      '## Findings',
      ''
    ];
    if (!analysis.findings.length) lines.push('No policy findings.');
    analysis.findings.forEach((finding, index) => {
      lines.push(
        '### ' + (index + 1) + '. [' + finding.severity.toUpperCase() + '] ' + finding.title,
        '',
        '- Line: ' + finding.line,
        '- Evidence: `' + finding.evidence.replace(/`/g, "'") + '`',
        '- Why it matters: ' + finding.explanation,
        '- Safer alternative: ' + finding.saferAlternative,
        '- Approval gate: ' + finding.approvalGate,
        ''
      );
    });
    lines.push(
      '## Redacted timeline',
      '',
      ...analysis.events.map((event) => '- L' + event.line + ' [' + event.type + '] ' + event.text),
      '',
      '_Generated locally by RunLedger. Secret-like values are redacted before export._'
    );
    return lines.join('\n');
  }

  return {
    SEVERITY,
    RULES,
    KNOWN_DOMAINS: [...KNOWN_DOMAINS],
    redactSecrets,
    extractDomains,
    isKnownDomain,
    parseTranscript,
    analyzeTranscript,
    reportObject,
    toJsonReport,
    toMarkdownReport
  };
});
