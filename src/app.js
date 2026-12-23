/* PiiScrub browser application. Local-only UI controller, no dependencies. */
(function piiscrubApplication() {
  'use strict';

  const engine = globalThis.PiiScrubEngine;
  if (!engine) {
    document.addEventListener('DOMContentLoaded', () => {
      document.body.textContent = 'PiiScrub engine failed to load.';
    });
    return;
  }

  const STORAGE_KEY = 'piiscrub.frontier26.state.v2';
  // Version 1 saved raw prompts by default, so its data is deleted instead of migrated.
  const RETIRED_STORAGE_KEYS = ['piiscrub.frontier26.state.v1'];
  const SVG_NS = 'http://www.w3.org/2000/svg';

  const DETECTOR_HELP = Object.freeze({
    EMAIL: 'RFC style mailboxes',
    PHONE: 'US and international formats',
    SSN: 'Area, group, and serial validation',
    CREDIT_CARD: 'Luhn checked card numbers',
    API_KEY: 'Keys, tokens, and labelled passwords',
    IPV4: 'Octet range checks, version strings excluded',
    DATE_OF_BIRTH: 'Birth-context dates only',
    IBAN: 'ISO 7064 mod-97 checked',
    STREET_ADDRESS: 'Street, unit, city, state, and ZIP',
    PERSON_NAME: 'Names near labels, greetings, or emails',
    CUSTOM_TERMS: 'Your literal or regex blocklist'
  });

  const CATEGORY_SHORT_LABELS = Object.freeze({
    EMAIL: 'Email',
    PHONE: 'Phone',
    SSN: 'SSN',
    CREDIT_CARD: 'Card',
    API_KEY: 'API key',
    IPV4: 'IPv4',
    DATE_OF_BIRTH: 'DOB',
    IBAN: 'IBAN',
    STREET_ADDRESS: 'Address',
    PERSON_NAME: 'Name',
    CUSTOM_TERMS: 'Custom'
  });

  const SECRET_CATEGORIES = new Set(['CREDIT_CARD', 'API_KEY', 'IBAN']);

  const ids = [
    'starterSelect', 'loadStarterBtn', 'rawInput', 'inputStats', 'rememberRawInput', 'scanBtn',
    'detectorGrid', 'customTermsInput', 'riskScore', 'riskBand', 'riskFill', 'residualScore',
    'entityCount', 'tokenDelta', 'categoryChart', 'categoryTotal', 'frameworkBadges', 'rawPane',
    'scrubbedPane', 'rawCode', 'scrubbedCode', 'copyScrubbedBtn', 'clearBtn', 'ledgerBody',
    'ledgerEmpty', 'ledgerCount', 'rehydrateInput', 'rehydrateBtn', 'rehydrateOutput',
    'unknownList', 'vaultStatus', 'resetVaultBtn', 'csvBtn', 'markdownBtn', 'policyBtn',
    'safeVaultBtn', 'rawVaultBtn', 'restoreVaultBtn', 'restoreVaultInput', 'exportStatus', 'themeBtn', 'themeLabel',
    'printBtn', 'storageStatusText', 'serviceWorkerStatus', 'policyWarnings', 'printLeftover',
    'scrubbedNoteDesktop', 'scrubbedNoteMobile', 'loadSampleReplyBtn', 'nameReminder'
  ];

  const els = {};
  for (const id of ids) els[id] = document.getElementById(id);
  const EXPORT_STATUS_DEFAULT = els.exportStatus.textContent;

  const state = {
    vault: engine.createVault(null, 'pseudonymize'),
    report: null,
    theme: null,
    scanTimer: 0,
    exportStatusTimer: 0,
    restoring: false,
    scrollSyncing: false
  };

  function escapeHtml(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, (char) => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#39;'
    }[char]));
  }

  function totalFindings(report) {
    if (!report || !Array.isArray(report.findings)) return 0;
    return report.findings.length;
  }

  function signedNumber(value) {
    return value > 0 ? `+${value}` : String(value);
  }

  function populateStarters() {
    els.starterSelect.textContent = '';
    for (const doc of engine.STARTER_DOCUMENTS) {
      const option = document.createElement('option');
      option.value = doc.id;
      option.textContent = doc.title;
      option.title = doc.label;
      els.starterSelect.appendChild(option);
    }
  }

  function renderDetectorToggles() {
    els.detectorGrid.textContent = '';
    for (const category of engine.CATEGORY_ORDER) {
      const meta = engine.CATEGORY_META[category];
      const label = document.createElement('label');
      label.className = 'detector-toggle';

      const input = document.createElement('input');
      input.type = 'checkbox';
      input.checked = true;
      input.dataset.category = category;
      input.setAttribute('aria-label', `Enable ${meta.label} detector`);

      const copy = document.createElement('span');
      const strong = document.createElement('strong');
      strong.textContent = meta.label;
      const small = document.createElement('small');
      small.textContent = DETECTOR_HELP[category] || category;
      copy.append(strong, small);
      label.append(input, copy);
      els.detectorGrid.appendChild(label);
    }
  }

  function collectPolicy() {
    const enabled = {};
    els.detectorGrid.querySelectorAll('input[data-category]').forEach((input) => {
      enabled[input.dataset.category] = input.checked;
    });
    const modeInput = document.querySelector('input[name="mode"]:checked');
    return {
      mode: modeInput ? modeInput.value : 'pseudonymize',
      enabled,
      customTerms: els.customTermsInput.value
    };
  }

  function currentStarter() {
    return engine.STARTER_DOCUMENTS.find((doc) => doc.id === els.starterSelect.value) || engine.STARTER_DOCUMENTS[0];
  }

  function loadStarter() {
    const doc = currentStarter();
    els.rawInput.value = doc.text;
    state.vault = engine.createVault(null, collectPolicy().mode);
    scanAndRender();
  }

  function purgeRetiredState() {
    try {
      for (const key of RETIRED_STORAGE_KEYS) localStorage.removeItem(key);
    } catch (error) {
      // Storage is unavailable, so there is nothing to remove.
    }
  }

  function getSavedState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (error) {
      return null;
    }
  }

  function applySavedState() {
    const saved = getSavedState();
    state.restoring = true;
    let rawTextRestored = false;

    if (saved && typeof saved === 'object') {
      if (saved.theme === 'light' || saved.theme === 'dark') state.theme = saved.theme;
      if (typeof saved.starterId === 'string' && engine.STARTER_DOCUMENTS.some((doc) => doc.id === saved.starterId)) {
        els.starterSelect.value = saved.starterId;
      }
      if (typeof saved.customTerms === 'string' && saved.rememberRaw === true) els.customTermsInput.value = saved.customTerms;
      els.rememberRawInput.checked = saved.rememberRaw === true;
      if (saved.enabled && typeof saved.enabled === 'object') {
        els.detectorGrid.querySelectorAll('input[data-category]').forEach((input) => {
          if (typeof saved.enabled[input.dataset.category] === 'boolean') {
            input.checked = saved.enabled[input.dataset.category];
          }
        });
      }
      if (typeof saved.mode === 'string' && engine.MODE_ORDER.includes(saved.mode)) {
        const modeInput = document.querySelector(`input[name="mode"][value="${saved.mode}"]`);
        if (modeInput) modeInput.checked = true;
      }
      if (typeof saved.rawText === 'string' && saved.rememberRaw === true) {
        els.rawInput.value = saved.rawText;
        rawTextRestored = true;
      }
      if (typeof saved.rehydrateInput === 'string' && saved.rememberRaw === true) {
        els.rehydrateInput.value = saved.rehydrateInput;
      }
    }

    if (!rawTextRestored && !els.rawInput.value) {
      els.rawInput.value = currentStarter().text;
    }

    if (!state.theme) {
      state.theme = globalThis.matchMedia && globalThis.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    }

    state.restoring = false;
  }

  function persistState() {
    if (state.restoring) return;
    const rememberRaw = els.rememberRawInput.checked;
    const payload = {
      version: 2,
      theme: state.theme,
      rememberRaw,
      rawText: rememberRaw ? els.rawInput.value : '',
      rehydrateInput: rememberRaw ? els.rehydrateInput.value : '',
      starterId: els.starterSelect.value,
      customTerms: rememberRaw ? els.customTermsInput.value : '',
      mode: collectPolicy().mode,
      enabled: collectPolicy().enabled
    };

    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
      els.storageStatusText.textContent = rememberRaw ? 'Autosaved locally' : 'Settings saved, prompt not stored';
    } catch (error) {
      els.storageStatusText.textContent = 'Local autosave unavailable';
    }
  }

  function applyTheme() {
    document.documentElement.dataset.theme = state.theme === 'light' ? 'light' : 'dark';
    const dark = document.documentElement.dataset.theme === 'dark';
    els.themeBtn.setAttribute('aria-pressed', String(dark));
    els.themeLabel.textContent = dark ? 'Light theme' : 'Dark theme';
  }

  function scheduleScan() {
    clearTimeout(state.scanTimer);
    state.scanTimer = setTimeout(scanAndRender, 160);
  }

  // Every scan starts from a fresh vault so partial values typed along the way never linger as orphaned entries
  // and the first value of each category in the current document always numbers from 1. The vault that results
  // becomes the session vault used for rehydration until the next scan replaces it.
  function scanAndRender(seedVault) {
    const policy = collectPolicy();
    const report = engine.scrub(els.rawInput.value, {
      mode: policy.mode,
      enabled: policy.enabled,
      customTerms: policy.customTerms,
      vault: seedVault || null
    });
    state.report = report;
    state.vault = report.vault;
    renderAll(report);
    persistState();
  }

  function renderAll(report) {
    renderRisk(report);
    renderChart(report);
    renderFrameworkBadges(report);
    renderPanes(report);
    renderLedger(report);
    renderVaultStatus();
    renderWarnings(report);
    renderScrubbedNote(report);
    renderNameReminder(report);
  }

  // The claim covers only the detectors that ran, so it changes when one is off or something is still found.
  function scrubbedNote(report) {
    const left = Object.values(report.compliance.residualCategoryCounts).reduce((sum, count) => sum + count, 0);
    if (left > 0) return `${left} known pattern${left === 1 ? '' : 's'} left`;
    if (Object.values(report.policy.enabled).includes(false)) return 'Some detectors are off';
    return 'No known patterns detected';
  }

  function renderScrubbedNote(report) {
    const note = scrubbedNote(report);
    els.scrubbedNoteDesktop.textContent = note;
    els.scrubbedNoteMobile.textContent = note;
  }

  // When the text is non-empty but no person name was found, remind the user that unlabelled or uncommon names
  // are easy for a heuristic to miss and can be added as custom terms.
  function renderNameReminder(report) {
    if (!els.nameReminder) return;
    const text = report.originalText.trim();
    const namesEnabled = report.policy.enabled.PERSON_NAME !== false;
    const nameCount = report.compliance.categoryCounts.PERSON_NAME || 0;
    const show = text.length > 0 && namesEnabled && nameCount === 0;
    els.nameReminder.hidden = !show;
    if (show) {
      els.nameReminder.textContent = 'No person names were detected. Uncommon or unlabelled names can be missed. Add them as custom sensitive terms below to make sure they are scrubbed.';
    }
  }

  function renderRisk(report) {
    const compliance = report.compliance;
    const band = compliance.riskBand.toLowerCase().replace(/[^a-z0-9]+/g, '-');
    els.riskScore.textContent = String(compliance.riskScore);
    els.riskBand.textContent = compliance.riskBand;
    els.riskBand.className = `risk-band ${band}`;
    els.riskFill.style.width = `${compliance.riskScore}%`;
    els.riskFill.className = `risk-fill ${band}`;
    els.residualScore.textContent = `${compliance.residualRiskScore} / 100`;
    els.entityCount.textContent = String(totalFindings(report));
    els.tokenDelta.textContent = signedNumber(compliance.tokenDelta);
  }

  function svgElement(name, attrs) {
    const node = document.createElementNS(SVG_NS, name);
    for (const [key, value] of Object.entries(attrs || {})) {
      node.setAttribute(key, String(value));
    }
    return node;
  }

  function renderChart(report) {
    const counts = report.compliance.categoryCounts;
    const maxCount = Math.max(1, ...engine.CATEGORY_ORDER.map((category) => counts[category] || 0));
    const rowHeight = 34;
    const width = 390;
    const labelWidth = 84;
    const countWidth = 30;
    const barWidth = width - labelWidth - countWidth - 24;
    const height = engine.CATEGORY_ORDER.length * rowHeight + 16;

    els.categoryChart.textContent = '';
    const svg = svgElement('svg', {
      class: 'category-chart',
      viewBox: `0 0 ${width} ${height}`,
      role: 'img',
      'aria-label': 'Entity counts by category'
    });

    engine.CATEGORY_ORDER.forEach((category, index) => {
      const count = counts[category] || 0;
      const y = 8 + index * rowHeight;
      const group = svgElement('g', {
        tabindex: '0',
        role: 'listitem',
        'aria-label': `${engine.CATEGORY_META[category].label}: ${count} findings`
      });
      const title = svgElement('title');
      title.textContent = `${engine.CATEGORY_META[category].label}: ${count} findings. Frameworks: ${engine.CATEGORY_META[category].frameworks.join(', ')}.`;
      group.appendChild(title);

      const label = svgElement('text', {
        x: 0,
        y: y + 17,
        class: 'chart-label'
      });
      label.textContent = CATEGORY_SHORT_LABELS[category];
      group.appendChild(label);

      const bg = svgElement('rect', {
        x: labelWidth,
        y: y + 5,
        width: barWidth,
        height: 14,
        rx: 7,
        class: 'chart-bar-bg'
      });
      group.appendChild(bg);

      const bar = svgElement('rect', {
        x: labelWidth,
        y: y + 5,
        width: count === 0 ? 0 : Math.max(8, (count / maxCount) * barWidth),
        height: 14,
        rx: 7,
        class: `chart-bar ${SECRET_CATEGORIES.has(category) ? 'secret' : 'identity'}`
      });
      group.appendChild(bar);

      const countText = svgElement('text', {
        x: width - 4,
        y: y + 17,
        'text-anchor': 'end',
        class: 'chart-count'
      });
      countText.textContent = String(count);
      group.appendChild(countText);
      svg.appendChild(group);
    });

    els.categoryChart.appendChild(svg);
    els.categoryTotal.textContent = String(totalFindings(report));
  }

  function renderFrameworkBadges(report) {
    els.frameworkBadges.textContent = '';
    for (const framework of engine.FRAMEWORK_ORDER) {
      const exposure = report.compliance.frameworkExposure[framework] || { count: 0, categories: {} };
      const badge = document.createElement('span');
      badge.className = 'framework-badge';
      const name = document.createElement('span');
      name.textContent = framework;
      const count = document.createElement('strong');
      count.textContent = String(exposure.count);
      badge.append(name, count);
      const categoryList = Object.entries(exposure.categories || {})
        .map(([category, amount]) => `${CATEGORY_SHORT_LABELS[category]} ${amount}`)
        .join(', ');
      badge.title = categoryList ? `${framework}: ${categoryList}` : `${framework}: no exposure`;
      els.frameworkBadges.appendChild(badge);
    }
  }

  function renderHighlightedRaw(text, findings) {
    const parts = [];
    let cursor = 0;
    for (const finding of findings) {
      parts.push(escapeHtml(text.slice(cursor, finding.start)));
      parts.push(`<mark class="ent ent-${finding.type}" data-finding-id="${escapeHtml(finding.id)}">${escapeHtml(finding.value)}</mark>`);
      cursor = finding.end;
    }
    parts.push(escapeHtml(text.slice(cursor)));
    return parts.join('');
  }

  function renderHighlightedScrubbed(text, findings) {
    const parts = [];
    let cursor = 0;
    for (const finding of findings) {
      parts.push(escapeHtml(text.slice(cursor, finding.start)));
      parts.push(`<mark class="replacement-token" data-finding-id="${escapeHtml(finding.id)}">${escapeHtml(finding.replacement)}</mark>`);
      cursor = finding.end;
    }
    parts.push(escapeHtml(text.slice(cursor)));
    return parts.join('');
  }

  function renderPanes(report) {
    els.rawCode.innerHTML = renderHighlightedRaw(report.originalText, report.findings);
    els.scrubbedCode.innerHTML = renderHighlightedScrubbed(report.originalText, report.findings);
    els.inputStats.textContent = `${report.originalText.length} character${report.originalText.length === 1 ? '' : 's'}`;
  }

  function renderLedger(report) {
    els.ledgerBody.textContent = '';
    for (const finding of report.findings) {
      const row = document.createElement('tr');
      const cells = [
        finding.id,
        finding.type,
        finding.replacement || '',
        (finding.frameworks || []).join('; '),
        engine.redactedSummary(finding)
      ];
      for (const value of cells) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.appendChild(cell);
      }
      els.ledgerBody.appendChild(row);
    }
    els.ledgerCount.textContent = String(report.findings.length);
    els.ledgerEmpty.hidden = report.findings.length > 0;
  }

  function renderWarnings(report) {
    const warnings = report.warnings || [];
    els.policyWarnings.textContent = '';
    for (const warning of warnings) {
      const item = document.createElement('p');
      item.textContent = warning;
      els.policyWarnings.appendChild(item);
    }
    els.policyWarnings.hidden = warnings.length === 0;
    // The warnings box is left out of the printout, so what is still found after scrubbing is named on paper here.
    const leftover = warnings.filter((warning) => warning.startsWith('Left after scrubbing')).join(' ');
    els.printLeftover.textContent = leftover;
    els.printLeftover.hidden = leftover.length === 0;
  }

  function renderVaultStatus(extra) {
    const count = state.vault && Array.isArray(state.vault.entries) ? state.vault.entries.length : 0;
    els.vaultStatus.textContent = `Vault entries: ${count}${extra ? ` | ${extra}` : ''}`;
  }

  function setExportStatus(message, kind) {
    clearTimeout(state.exportStatusTimer);
    els.exportStatus.textContent = message;
    els.exportStatus.className = `export-note ${kind ? `status-${kind}` : ''}`;
    state.exportStatusTimer = setTimeout(() => {
      els.exportStatus.textContent = EXPORT_STATUS_DEFAULT;
      els.exportStatus.className = 'export-note';
    }, 4200);
  }

  function copyText(text, button) {
    const finish = (ok) => {
      if (!button) return;
      const original = button.innerHTML;
      button.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(() => {
        button.innerHTML = original;
      }, 1200);
    };

    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(() => finish(true), () => fallbackCopy(text, finish));
    } else {
      fallbackCopy(text, finish);
    }
  }

  function fallbackCopy(text, finish) {
    const helper = document.createElement('textarea');
    helper.value = text;
    helper.setAttribute('readonly', '');
    helper.className = 'visually-hidden';
    document.body.appendChild(helper);
    helper.select();
    let ok = false;
    try {
      ok = document.execCommand('copy');
    } catch (error) {
      ok = false;
    }
    helper.remove();
    finish(ok);
  }

  function downloadText(filename, text, type) {
    const blob = new Blob([text], { type: type || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function requireReport() {
    if (!state.report) scanAndRender();
    return state.report;
  }

  function exportCsv() {
    const report = requireReport();
    downloadText('piiscrub-entity-ledger.csv', engine.exportCsv(report.findings, { includeRaw: false }), 'text/csv;charset=utf-8');
    setExportStatus('CSV ledger exported without raw values.', 'good');
  }

  function exportMarkdown() {
    const report = requireReport();
    downloadText('piiscrub-privacy-audit.md', engine.exportMarkdown(report, { includeRaw: false }), 'text/markdown;charset=utf-8');
    setExportStatus('Markdown privacy brief exported without raw values.', 'good');
  }

  function exportPolicy() {
    const policy = collectPolicy();
    downloadText('piiscrub-policy.json', engine.exportPolicy(policy), 'application/json;charset=utf-8');
    setExportStatus('Detector policy exported.', 'good');
  }

  function exportSafeVault() {
    downloadText('piiscrub-vault-audit.json', engine.exportVault(state.vault, { includeRaw: false }), 'application/json;charset=utf-8');
    setExportStatus('Safe vault audit exported without raw values.', 'good');
  }

  function exportRawVault() {
    const approved = window.confirm('This export contains raw secret and identity values. Store it only in a trusted local location and delete it when no longer needed. Continue?');
    if (!approved) {
      setExportStatus('Raw vault export cancelled.', 'warning');
      return;
    }
    downloadText('piiscrub-raw-vault.json', engine.exportVault(state.vault, { includeRaw: true }), 'application/json;charset=utf-8');
    setExportStatus('Raw vault exported. Protect that file carefully.', 'warning');
  }

  function restoreVaultFile(file) {
    if (!file) return;
    file.text().then((text) => {
      try {
        const restored = engine.restoreVault(text);
        scanAndRender(restored);
        renderVaultStatus('restored');
        setExportStatus('Raw vault restored and validated.', 'good');
      } catch (error) {
        setExportStatus(error.message || 'Vault restore failed validation.', 'error');
      }
    }).catch(() => {
      setExportStatus('The selected vault file could not be read.', 'error');
    });
  }

  function rehydrateNow() {
    const input = els.rehydrateInput.value;
    const result = engine.rehydrate(input, state.vault);
    els.rehydrateOutput.textContent = result.text;
    els.unknownList.textContent = '';

    if (result.unknownPlaceholders.length === 0) {
      const item = document.createElement('li');
      item.textContent = 'None';
      els.unknownList.appendChild(item);
    } else {
      for (const unknown of result.unknownPlaceholders) {
        const item = document.createElement('li');
        const shown = unknown.asWritten === unknown.token ? unknown.token : `${unknown.asWritten}, read as ${unknown.token}`;
        item.textContent = `${shown} at ${unknown.occurrences.join(', ')}`;
        els.unknownList.appendChild(item);
      }
    }

    // A model may change the spacing or letter case of a placeholder, so the user is told when a restored value came from one.
    const altered = result.alteredCount > 0 ? `, ${result.alteredCount} from a placeholder with altered spacing or case` : '';
    renderVaultStatus(`${result.restoredCount} restored${altered}`);
    persistState();
  }

  // Builds a realistic AI reply that references the exact tokens in the current vault, so one click shows the
  // full scrub-to-restore round trip without typing a fake response by hand.
  function loadSampleReply() {
    const report = requireReport();
    const tokens = state.vault && Array.isArray(state.vault.entries) ? state.vault.entries : [];
    if (tokens.length === 0) {
      setExportStatus('Scrub a prompt first so the vault has tokens to reference.', 'warning');
      return;
    }
    const byType = {};
    for (const entry of tokens) {
      if (!byType[entry.type]) byType[entry.type] = [];
      byType[entry.type].push(entry.token);
    }
    const parts = [];
    parts.push('Thanks for waiting. Here is a summary of the request:');
    parts.push('');
    if (byType.PERSON_NAME && byType.PERSON_NAME.length > 0) {
      parts.push(`The request was submitted by ${byType.PERSON_NAME[0]}.`);
    }
    if (byType.EMAIL && byType.EMAIL.length > 0) {
      parts.push(`A confirmation will be sent to ${byType.EMAIL[0]}.`);
    }
    if (byType.PHONE && byType.PHONE.length > 0) {
      parts.push(`If anything is unclear we will call ${byType.PHONE[0]}.`);
    }
    if (byType.CREDIT_CARD && byType.CREDIT_CARD.length > 0) {
      parts.push(`The charge on card ${byType.CREDIT_CARD[0]} has been refunded in full.`);
    }
    if (byType.SSN && byType.SSN.length > 0) {
      parts.push(`The record linked to ${byType.SSN[0]} has been updated.`);
    }
    if (byType.DATE_OF_BIRTH && byType.DATE_OF_BIRTH.length > 0) {
      parts.push(`The date of birth on file (${byType.DATE_OF_BIRTH[0]}) was verified.`);
    }
    if (byType.STREET_ADDRESS && byType.STREET_ADDRESS.length > 0) {
      parts.push(`Documents will be mailed to ${byType.STREET_ADDRESS[0]}.`);
    }
    if (byType.IBAN && byType.IBAN.length > 0) {
      parts.push(`The wire to ${byType.IBAN[0]} is scheduled.`);
    }
    if (byType.IPV4 && byType.IPV4.length > 0) {
      parts.push(`The session from ${byType.IPV4[0]} was reviewed.`);
    }
    if (byType.API_KEY && byType.API_KEY.length > 0) {
      parts.push(`The exposed credential ${byType.API_KEY[0]} has been revoked.`);
    }
    if (byType.CUSTOM_TERMS && byType.CUSTOM_TERMS.length > 0) {
      parts.push(`The internal reference ${byType.CUSTOM_TERMS[0]} was flagged.`);
    }
    parts.push('');
    parts.push('Let me know if you need anything else.');
    els.rehydrateInput.value = parts.join('\n');
    rehydrateNow();
  }

  function resetVault() {
    const approved = window.confirm('Reset the local session vault? The immediate rescan rebuilds mappings only from values detected in the loaded prompt and numbers each placeholder type again from 1. Values no longer present are not rebuilt. Tokens in earlier responses may restore a different value or none at all. Mask or redact modes create no vault mappings. Export a raw vault JSON first if you need to rehydrate earlier responses.');
    if (!approved) return;
    scanAndRender();
    els.rehydrateOutput.textContent = '';
    els.unknownList.textContent = '';
    renderVaultStatus('vault reset');
  }

  function clearWorkbench() {
    els.rawInput.value = '';
    els.rehydrateInput.value = '';
    els.rehydrateOutput.textContent = '';
    els.unknownList.textContent = '';
    state.vault = engine.createVault(null, collectPolicy().mode);
    scanAndRender();
    renderVaultStatus('vault cleared');
    setExportStatus('Workbench and session vault cleared. No sensitive values remain in memory.', 'good');
    els.rawInput.focus();
  }

  function syncScroll(source, target) {
    if (state.scrollSyncing) return;
    state.scrollSyncing = true;
    target.scrollTop = source.scrollTop;
    target.scrollLeft = source.scrollLeft;
    state.scrollSyncing = false;
  }

  function installManifestLink() {
    if (!/^https?:$/.test(window.location.protocol)) return;
    if (document.querySelector('link[rel="manifest"]')) return;
    const link = document.createElement('link');
    link.rel = 'manifest';
    link.href = 'manifest.webmanifest';
    document.head.appendChild(link);
  }

  function registerServiceWorker() {
    if (!('serviceWorker' in navigator)) {
      els.serviceWorkerStatus.textContent = 'Offline cache status: service workers are not supported in this browser.';
      return;
    }
    if (!/^https?:$/.test(window.location.protocol)) {
      els.serviceWorkerStatus.textContent = 'Offline cache status: skipped for direct file open.';
      return;
    }
    navigator.serviceWorker.register('./sw.js').then(() => {
      els.serviceWorkerStatus.textContent = 'Offline cache status: registered for this local origin.';
    }).catch(() => {
      els.serviceWorkerStatus.textContent = 'Offline cache status: registration failed, but the app still works online.';
    });
  }

  function bindEvents() {
    els.scanBtn.addEventListener('click', scanAndRender);
    els.loadStarterBtn.addEventListener('click', loadStarter);
    els.starterSelect.addEventListener('change', () => {
      persistState();
    });
    els.rawInput.addEventListener('input', scheduleScan);
    els.customTermsInput.addEventListener('input', scheduleScan);
    els.rememberRawInput.addEventListener('change', persistState);
    els.detectorGrid.addEventListener('change', scheduleScan);
    document.querySelectorAll('input[name="mode"]').forEach((input) => {
      input.addEventListener('change', scheduleScan);
    });

    els.copyScrubbedBtn.addEventListener('click', () => {
      copyText(state.report ? state.report.scrubbedText : '', els.copyScrubbedBtn);
    });
    els.clearBtn.addEventListener('click', clearWorkbench);
    els.rehydrateBtn.addEventListener('click', rehydrateNow);
    if (els.loadSampleReplyBtn) els.loadSampleReplyBtn.addEventListener('click', loadSampleReply);
    els.rehydrateInput.addEventListener('input', persistState);
    els.resetVaultBtn.addEventListener('click', resetVault);

    els.csvBtn.addEventListener('click', exportCsv);
    els.markdownBtn.addEventListener('click', exportMarkdown);
    els.policyBtn.addEventListener('click', exportPolicy);
    els.safeVaultBtn.addEventListener('click', exportSafeVault);
    els.rawVaultBtn.addEventListener('click', exportRawVault);
    els.restoreVaultBtn.addEventListener('click', () => els.restoreVaultInput.click());
    els.restoreVaultInput.addEventListener('change', (event) => {
      restoreVaultFile(event.target.files && event.target.files[0]);
      event.target.value = '';
    });

    els.themeBtn.addEventListener('click', () => {
      state.theme = state.theme === 'dark' ? 'light' : 'dark';
      applyTheme();
      persistState();
    });
    els.printBtn.addEventListener('click', () => window.print());

    els.rawPane.addEventListener('scroll', () => syncScroll(els.rawPane, els.scrubbedPane));
    els.scrubbedPane.addEventListener('scroll', () => syncScroll(els.scrubbedPane, els.rawPane));
    window.addEventListener('beforeunload', persistState);
  }

  function init() {
    populateStarters();
    renderDetectorToggles();
    purgeRetiredState();
    applySavedState();
    applyTheme();
    bindEvents();
    scanAndRender();
    installManifestLink();
    registerServiceWorker();
  }

  init();
})();
