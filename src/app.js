(function () {
  'use strict';

  const engine = window.RunLedgerEngine;
  const samples = window.RunLedgerSamples || [];
  const $ = (id) => document.getElementById(id);
  const elements = {
    title: $('runTitle'),
    input: $('transcriptInput'),
    analyze: $('analyzeButton'),
    clear: $('clearButton'),
    file: $('fileInput'),
    status: $('inputStatus'),
    format: $('formatBadge'),
    empty: $('emptyState'),
    results: $('results'),
    banner: $('verdictBanner'),
    verdict: $('verdictLabel'),
    summary: $('summaryText'),
    score: $('riskScore'),
    findings: $('findingsList'),
    timeline: $('timeline'),
    severity: $('severityFilter'),
    search: $('timelineSearch'),
    copy: $('copyButton'),
    markdown: $('markdownButton'),
    json: $('jsonButton')
  };
  let currentAnalysis = null;

  function escapeHtml(value) {
    return String(value == null ? '' : value)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#039;');
  }

  function setStatus(message) {
    elements.status.textContent = message;
  }

  function analyze() {
    const transcript = elements.input.value.trim();
    if (!transcript) {
      setStatus('Paste a transcript or choose a sample first.');
      elements.input.focus();
      return;
    }
    currentAnalysis = engine.analyzeTranscript(transcript, {
      title: elements.title.value.trim() || 'Untitled agent run'
    });
    render();
    setStatus('Audit complete locally. No transcript data left this page.');
  }

  function render() {
    if (!currentAnalysis) return;
    const analysis = currentAnalysis;
    elements.empty.hidden = true;
    elements.results.hidden = false;
    elements.format.textContent = analysis.metrics.format.toUpperCase() + ' input';
    elements.banner.dataset.verdict = analysis.verdict;
    elements.verdict.textContent = analysis.verdict;
    elements.summary.textContent = analysis.summary;
    elements.score.textContent = analysis.riskScore;
    $('metricEvents').textContent = analysis.metrics.eventCount;
    $('metricTools').textContent = analysis.metrics.toolCallCount;
    $('metricFindings').textContent = analysis.metrics.findingCount;
    $('metricSecrets').textContent = analysis.metrics.secretsRedacted;
    $('metricDomains').textContent = analysis.metrics.unknownDomains.length;
    $('metricApprovals').textContent = analysis.metrics.approvalCount;
    elements.copy.disabled = false;
    elements.markdown.disabled = false;
    elements.json.disabled = false;
    renderFindings();
    renderTimeline();
  }

  function renderFindings() {
    const selected = elements.severity.value;
    const findings = currentAnalysis.findings.filter((finding) => selected === 'all' || finding.severity === selected);
    if (!findings.length) {
      elements.findings.innerHTML = '<div class="no-findings">No findings match this severity filter.</div>';
      return;
    }
    elements.findings.innerHTML = findings.map((finding) => `
      <article class="finding" data-severity="${escapeHtml(finding.severity)}">
        <div class="finding-top">
          <h4>${escapeHtml(finding.title)}</h4>
          <span class="severity">${escapeHtml(finding.severity)} · line ${finding.line}</span>
        </div>
        <code>${escapeHtml(finding.evidence)}</code>
        <p><strong>Why it matters:</strong> ${escapeHtml(finding.explanation)}</p>
        <p><strong>Safer alternative:</strong> ${escapeHtml(finding.saferAlternative)}</p>
        <p><strong>Approval gate:</strong> ${escapeHtml(finding.approvalGate)}</p>
      </article>
    `).join('');
  }

  function renderTimeline() {
    const query = elements.search.value.trim().toLowerCase();
    const events = currentAnalysis.events.filter((event) =>
      !query || (event.type + ' ' + event.text + ' ' + event.domains.join(' ')).toLowerCase().includes(query)
    );
    elements.timeline.innerHTML = events.length ? events.map((event) => `
      <li>
        <span class="line">Line ${event.line}</span>
        <span class="type">${escapeHtml(event.type)}</span>
        <span class="event-text">${escapeHtml(event.text)}
          ${event.domains.length ? '<span class="domains">' + escapeHtml(event.domains.join(' · ')) + '</span>' : ''}
        </span>
      </li>
    `).join('') : '<li><span class="event-text">No timeline events match the search.</span></li>';
  }

  function download(filename, content, type) {
    const blob = new Blob([content], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  function safeFilename(extension) {
    const base = (elements.title.value || 'runledger-audit')
      .toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'runledger-audit';
    return base + '.' + extension;
  }

  async function copyReport() {
    if (!currentAnalysis) return;
    const report = engine.toMarkdownReport(currentAnalysis);
    try {
      await navigator.clipboard.writeText(report);
      setStatus('Markdown report copied to the clipboard.');
    } catch (_) {
      const textarea = document.createElement('textarea');
      textarea.value = report;
      textarea.setAttribute('readonly', '');
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      document.execCommand('copy');
      textarea.remove();
      setStatus('Markdown report copied to the clipboard.');
    }
  }

  document.querySelectorAll('[data-sample]').forEach((button) => {
    button.addEventListener('click', () => {
      const sample = samples.find((item) => item.id === button.dataset.sample);
      if (!sample) return;
      elements.title.value = sample.title;
      elements.input.value = sample.transcript;
      analyze();
    });
  });

  elements.analyze.addEventListener('click', analyze);
  elements.clear.addEventListener('click', () => {
    elements.title.value = 'Untitled agent run';
    elements.input.value = '';
    elements.format.textContent = 'No input yet';
    elements.empty.hidden = false;
    elements.results.hidden = true;
    elements.copy.disabled = true;
    elements.markdown.disabled = true;
    elements.json.disabled = true;
    currentAnalysis = null;
    setStatus('Cleared. Choose a sample or paste a transcript to begin.');
    elements.input.focus();
  });
  elements.file.addEventListener('change', async () => {
    const file = elements.file.files && elements.file.files[0];
    if (!file) return;
    elements.input.value = await file.text();
    elements.title.value = file.name.replace(/\.[^.]+$/, '') || 'Imported agent run';
    analyze();
  });
  elements.severity.addEventListener('change', renderFindings);
  elements.search.addEventListener('input', renderTimeline);
  elements.copy.addEventListener('click', copyReport);
  elements.markdown.addEventListener('click', () => {
    if (currentAnalysis) download(safeFilename('md'), engine.toMarkdownReport(currentAnalysis), 'text/markdown');
  });
  elements.json.addEventListener('click', () => {
    if (currentAnalysis) download(safeFilename('json'), engine.toJsonReport(currentAnalysis), 'application/json');
  });
  elements.input.addEventListener('keydown', (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') analyze();
  });
})();
