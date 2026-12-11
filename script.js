/**
 * WinSec Triage — Browser UI Controller
 * Safely renders parsed events, correlated SOC findings, filters, and educational guides
 * using textContent/DOM APIs only (never inserting untrusted CSV text as raw HTML).
 */
(function () {
  'use strict';

  var Engine = window.TriageEngine;
  var DemoSamples = window.WINSEC_DEMO_SAMPLES || {};

  var state = {
    sourceName: '',
    isDemo: false,
    rawCsvText: '',
    parseResult: null,
    analysis: null,
    selectedRowNumber: null,
    activeDemoId: null,
    filters: {
      search: '',
      severity: 'all',
      eventId: 'all',
      account: 'all',
      ip: 'all',
      eventType: 'all'
    }
  };

  // DOM Elements
  var fileInput = document.getElementById('csv-file-input');
  var dropZone = document.getElementById('drop-zone');
  var headerUploadBtn = document.getElementById('header-upload-btn');
  var browseFileBtn = document.getElementById('browse-file-btn');
  var clearDataBtn = document.getElementById('clear-data-btn');
  var emptyLoadDemoBtn = document.getElementById('empty-load-demo-btn');
  var fileStatusLine = document.getElementById('file-status-line');
  var errorBanner = document.getElementById('parse-error-banner');
  var warningBanner = document.getElementById('parse-warning-banner');

  var settingsForm = document.getElementById('settings-form');
  var failedThresholdInput = document.getElementById('failed-threshold-input');
  var timeWindowInput = document.getElementById('time-window-input');
  var resetSettingsBtn = document.getElementById('reset-settings-btn');

  var emptyState = document.getElementById('empty-state');
  var resultsContainer = document.getElementById('results-container');
  var datasetMetaSummary = document.getElementById('dataset-meta-summary');

  var kpiTotal = document.getElementById('kpi-total');
  var kpi4624 = document.getElementById('kpi-4624');
  var kpi4625 = document.getElementById('kpi-4625');
  var kpi4720 = document.getElementById('kpi-4720');
  var kpiPriv = document.getElementById('kpi-priv');
  var kpi1102 = document.getElementById('kpi-1102');
  var kpi4688 = document.getElementById('kpi-4688');
  var kpiInvestigate = document.getElementById('kpi-investigate');

  var topAccountsList = document.getElementById('top-accounts-list');
  var topFailedList = document.getElementById('top-failed-list');
  var topEventsList = document.getElementById('top-events-list');

  var adminSummarySection = document.getElementById('admin-summary-section');
  var adminSummaryCount = document.getElementById('admin-summary-count');
  var adminSummaryList = document.getElementById('admin-summary-list');

  var searchInput = document.getElementById('search-input');
  var filterSeverity = document.getElementById('filter-severity');
  var filterEventId = document.getElementById('filter-event-id');
  var filterAccount = document.getElementById('filter-account');
  var filterIp = document.getElementById('filter-ip');
  var filterEventType = document.getElementById('filter-event-type');
  var clearFiltersBtn = document.getElementById('clear-filters-btn');

  var findingsCountLabel = document.getElementById('findings-count-label');
  var findingsList = document.getElementById('findings-list');

  var timelineCount = document.getElementById('timeline-count');
  var timelineNote = document.getElementById('timeline-note');
  var timelineList = document.getElementById('timeline-list');

  var tableCountLabel = document.getElementById('table-count-label');
  var eventsTableBody = document.getElementById('events-table-body');
  var detailDrawer = document.getElementById('event-detail-drawer');
  var detailDrawerTitle = document.getElementById('detail-drawer-title');
  var detailDrawerBody = document.getElementById('detail-drawer-body');
  var closeDetailBtn = document.getElementById('close-detail-btn');

  var eventReferenceGrid = document.getElementById('event-reference-grid');
  var demoButtons = Array.prototype.slice.call(document.querySelectorAll('.btn-demo'));

  // Safe DOM creation helpers (always uses textContent, never innerHTML for untrusted text)
  function createEl(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearChildren(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function createSeverityBadge(severity) {
    var glyphMap = {
      High: '▲',
      Medium: '◆',
      Low: '●',
      Informational: 'ℹ'
    };
    var label = severity || 'Informational';
    var badge = createEl('span', 'severity-tag severity-' + label);
    var glyph = createEl('span', '', glyphMap[label] || 'ℹ');
    glyph.setAttribute('aria-hidden', 'true');
    badge.appendChild(glyph);
    badge.appendChild(document.createTextNode(label));
    return badge;
  }

  function showError(message) {
    errorBanner.textContent = message;
    errorBanner.hidden = false;
  }

  function hideError() {
    errorBanner.textContent = '';
    errorBanner.hidden = true;
  }

  function showWarnings(warnings) {
    clearChildren(warningBanner);
    if (!warnings || warnings.length === 0) {
      warningBanner.hidden = true;
      return;
    }
    warnings.forEach(function (w, idx) {
      var p = createEl('p', '', (idx === 0 ? 'Note: ' : '') + w);
      p.style.margin = idx === 0 ? '0' : '6px 0 0';
      warningBanner.appendChild(p);
    });
    warningBanner.hidden = false;
  }

  function getConfigFromInputs() {
    var threshold = parseInt(failedThresholdInput.value, 10);
    if (Number.isNaN(threshold) || threshold < 2) {
      threshold = Engine.DEFAULT_CONFIG.failedLoginThreshold;
      failedThresholdInput.value = String(threshold);
    }
    var windowMin = parseInt(timeWindowInput.value, 10);
    if (Number.isNaN(windowMin) || windowMin < 0) {
      windowMin = Engine.DEFAULT_CONFIG.failedLoginWindowMinutes;
      timeWindowInput.value = String(windowMin);
    }
    return {
      failedLoginThreshold: threshold,
      failedLoginWindowMinutes: windowMin
    };
  }

  function updateDemoButtonStates() {
    demoButtons.forEach(function (btn) {
      var isActive = state.isDemo && btn.getAttribute('data-sample') === state.activeDemoId;
      btn.classList.toggle('is-active', isActive);
      btn.setAttribute('aria-pressed', isActive ? 'true' : 'false');
    });
  }

  function resetFilterSelections() {
    state.filters = {
      search: '',
      severity: 'all',
      eventId: 'all',
      account: 'all',
      ip: 'all',
      eventType: 'all'
    };
    searchInput.value = '';
    filterSeverity.value = 'all';
    filterEventId.value = 'all';
    filterAccount.value = 'all';
    filterIp.value = 'all';
    filterEventType.value = 'all';
  }

  function populateFilterDropdowns(events) {
    var eventIds = {};
    var accounts = {};
    var ips = {};

    events.forEach(function (ev) {
      if (ev.eventId) {
        eventIds[ev.eventId] = ev.eventName;
      }
      if (ev.context.account && ev.context.account !== 'Unknown') {
        accounts[ev.context.account] = true;
      }
      if (ev.context.sourceIp) {
        ips[ev.context.sourceIp] = true;
      }
    });

    function fillSelect(selectEl, defaultLabel, items) {
      clearChildren(selectEl);
      var allOpt = createEl('option', '', defaultLabel);
      allOpt.value = 'all';
      selectEl.appendChild(allOpt);
      items.forEach(function (item) {
        var opt = createEl('option', '', item.label);
        opt.value = item.value;
        selectEl.appendChild(opt);
      });
    }

    fillSelect(
      filterEventId,
      'All Event IDs',
      Object.keys(eventIds)
        .sort()
        .map(function (id) {
          return { value: id, label: id + ' — ' + eventIds[id] };
        })
    );

    fillSelect(
      filterAccount,
      'All Accounts',
      Object.keys(accounts)
        .sort()
        .map(function (acc) {
          return { value: acc, label: acc };
        })
    );

    fillSelect(
      filterIp,
      'All Source IPs',
      Object.keys(ips)
        .sort()
        .map(function (ip) {
          return { value: ip, label: ip };
        })
    );
  }

  function loadCsvSource(csvText, sourceName, isDemo, demoId) {
    hideError();
    var parseResult = Engine.parseAndNormalizeEvents(csvText);

    if (parseResult.error) {
      showWarnings([]);
      showError(parseResult.error);
      fileStatusLine.textContent =
        'Could not parse "' + sourceName + '". Check the error message below.';
      return;
    }

    state.rawCsvText = csvText;
    state.sourceName = sourceName;
    state.isDemo = Boolean(isDemo);
    state.activeDemoId = isDemo ? demoId : null;
    state.parseResult = parseResult;
    state.selectedRowNumber = null;
    detailDrawer.hidden = true;

    resetFilterSelections();
    populateFilterDropdowns(parseResult.events);
    showWarnings(parseResult.warnings);
    runAnalysisAndRender();
    updateDemoButtonStates();

    clearDataBtn.hidden = false;
    fileStatusLine.textContent =
      (isDemo ? 'Demo Data loaded: ' : 'Parsed file: ') +
      sourceName +
      ' — ' +
      parseResult.events.length +
      ' events parsed locally.';
  }

  function clearLoadedData() {
    state.rawCsvText = '';
    state.sourceName = '';
    state.isDemo = false;
    state.activeDemoId = null;
    state.parseResult = null;
    state.analysis = null;
    state.selectedRowNumber = null;

    fileInput.value = '';
    hideError();
    showWarnings([]);
    resetFilterSelections();
    updateDemoButtonStates();
    clearDataBtn.hidden = true;
    detailDrawer.hidden = true;
    resultsContainer.hidden = true;
    emptyState.hidden = false;
    datasetMetaSummary.textContent = '';
    fileStatusLine.textContent =
      'No file loaded yet. Upload a CSV or choose a demo dataset below.';
  }

  function runAnalysisAndRender() {
    if (!state.parseResult) {
      return;
    }
    var config = getConfigFromInputs();
    state.analysis = Engine.analyseEvents(state.parseResult, config);
    renderDashboard();
  }

  function renderStatList(container, items, emptyMsg) {
    clearChildren(container);
    if (!items || items.length === 0) {
      container.appendChild(createEl('p', 'muted-note', emptyMsg));
      return;
    }
    items.forEach(function (item) {
      var row = createEl('div', 'stat-row');
      row.appendChild(createEl('span', 'stat-name', item.key));
      row.appendChild(createEl('span', 'stat-count tabular-nums', item.count));
      container.appendChild(row);
    });
  }

  function matchesEventFilters(ev) {
    var f = state.filters;
    if (f.severity !== 'all' && ev.severity !== f.severity) {
      return false;
    }
    if (f.eventId !== 'all' && ev.eventId !== f.eventId) {
      return false;
    }
    if (f.account !== 'all' && ev.context.account !== f.account && ev.context.actorAccount !== f.account) {
      return false;
    }
    if (f.ip !== 'all' && ev.context.sourceIp !== f.ip) {
      return false;
    }
    if (f.eventType !== 'all' && ev.category !== f.eventType) {
      return false;
    }
    if (f.search) {
      var q = f.search.toLowerCase();
      var haystack = [
        ev.eventId,
        ev.eventName,
        ev.summary,
        ev.context.account,
        ev.context.actorAccount,
        ev.context.sourceIp,
        ev.context.workstation,
        ev.computer,
        ev.message
      ]
        .join(' ')
        .toLowerCase();
      if (haystack.indexOf(q) === -1) {
        return false;
      }
    }
    return true;
  }

  function matchesFindingFilters(finding) {
    var f = state.filters;
    if (f.severity !== 'all' && finding.severity !== f.severity) {
      return false;
    }
    if (f.eventId !== 'all' && finding.eventIds.indexOf(f.eventId) === -1) {
      return false;
    }
    if (f.account !== 'all') {
      var accMatch =
        finding.account === f.account ||
        finding.relatedEvents.some(function (e) {
          return e.context.account === f.account || e.context.actorAccount === f.account;
        });
      if (!accMatch) {
        return false;
      }
    }
    if (f.ip !== 'all' && finding.sourceIps.indexOf(f.ip) === -1) {
      return false;
    }
    if (f.eventType !== 'all' && finding.category !== f.eventType) {
      return false;
    }
    if (f.search) {
      var q = f.search.toLowerCase();
      var haystack = [
        finding.name,
        finding.account,
        finding.observedActivity,
        finding.whyThisMatters,
        finding.eventIds.join(' '),
        finding.sourceIps.join(' '),
        finding.workstations.join(' ')
      ]
        .join(' ')
        .toLowerCase();
      if (haystack.indexOf(q) === -1) {
        return false;
      }
    }
    return true;
  }

  function renderFindings(filteredFindings, totalFindings) {
    clearChildren(findingsList);
    findingsCountLabel.textContent =
      'Showing ' + filteredFindings.length + ' of ' + totalFindings + ' findings';

    if (filteredFindings.length === 0) {
      var emptyCard = createEl('div', 'empty-state');
      emptyCard.appendChild(createEl('h4', 'empty-title', 'No findings match the active filters'));
      emptyCard.appendChild(
        createEl(
          'p',
          'empty-copy',
          'Adjust your severity, account, Event ID, or search filters to view all findings.'
        )
      );
      var resetBtn = createEl('button', 'btn-secondary', 'Clear Filters');
      resetBtn.type = 'button';
      resetBtn.addEventListener('click', function () {
        resetFilterSelections();
        renderFilteredSections();
      });
      emptyCard.appendChild(resetBtn);
      findingsList.appendChild(emptyCard);
      return;
    }

    filteredFindings.forEach(function (finding, index) {
      var card = createEl('article', 'finding-card card-enter');
      card.style.animationDelay = Math.min(index * 55, 220) + 'ms';
      card.setAttribute('data-severity', finding.severity);

      var header = createEl('div', 'finding-header');
      header.appendChild(createEl('h4', 'finding-title', finding.name));
      header.appendChild(createSeverityBadge(finding.severity));
      card.appendChild(header);

      var metaLine = createEl('div', 'finding-meta-line');
      function addMeta(label, val, mono) {
        var item = createEl('span', 'finding-meta-item');
        item.appendChild(createEl('strong', '', label + ':'));
        item.appendChild(createEl('span', mono ? 'tabular-nums' : '', val));
        metaLine.appendChild(item);
      }

      addMeta('Event IDs', finding.eventIds.join(', '), true);
      addMeta('Account', finding.account || 'Unknown', false);
      addMeta('Time', finding.timestampRange || 'Unavailable', true);
      addMeta(
        'Source IP / Host',
        (finding.sourceIps.length ? finding.sourceIps.join(', ') : 'IP not recorded') +
          (finding.workstations.length ? ' · ' + finding.workstations.join(', ') : ''),
        true
      );
      card.appendChild(metaLine);

      if (finding.relatedEvents && finding.relatedEvents.length > 1) {
        var chainStrip = createEl('div', 'event-chain-strip');
        chainStrip.setAttribute('aria-label', 'Correlated event sequence');
        var maxVisibleChain = 10;
        var chainEvents = finding.relatedEvents;
        chainEvents.slice(0, maxVisibleChain).forEach(function (ev, idx) {
          if (idx > 0) {
            chainStrip.appendChild(createEl('span', 'chain-arrow', '→'));
          }
          chainStrip.appendChild(createEl('span', 'chain-node', ev.eventId));
        });
        if (chainEvents.length > maxVisibleChain) {
          chainStrip.appendChild(createEl('span', 'chain-arrow', '…'));
          chainStrip.appendChild(
            createEl('span', 'chain-node', chainEvents[chainEvents.length - 1].eventId)
          );
        }
        card.appendChild(chainStrip);
      }

      var bodyGrid = createEl('div', 'finding-body-grid');

      function addSectionParagraph(title, text) {
        var block = createEl('div', 'finding-field');
        block.appendChild(createEl('h4', '', title));
        block.appendChild(createEl('p', '', text));
        bodyGrid.appendChild(block);
      }

      addSectionParagraph('Observed Activity', finding.observedActivity);
      addSectionParagraph('Why This Matters', finding.whyThisMatters);
      addSectionParagraph('Possible Benign Explanation', finding.benignExplanation);

      var stepsBlock = createEl('div', 'finding-field');
      stepsBlock.appendChild(createEl('h4', '', 'Suggested Investigation'));
      var ol = createEl('ol', '');
      finding.suggestedInvestigation.forEach(function (step) {
        ol.appendChild(createEl('li', '', step));
      });
      stepsBlock.appendChild(ol);
      bodyGrid.appendChild(stepsBlock);

      card.appendChild(bodyGrid);

      var scoreBox = createEl('div', 'score-breakdown');
      var scoreTitle = createEl(
        'div',
        '',
        'Explainable Investigation Score: ' +
          finding.score +
          ' points (educational prioritisation mechanism, not a mathematical probability of compromise)'
      );
      scoreBox.appendChild(scoreTitle);

      var factorRow = createEl('div', 'score-factors');
      finding.scoreFactors.forEach(function (factor) {
        factorRow.appendChild(createEl('span', '', factor));
      });
      scoreBox.appendChild(factorRow);
      card.appendChild(scoreBox);

      findingsList.appendChild(card);
    });
  }

  function renderAdminSummary(adminEvents) {
    clearChildren(adminSummaryList);
    if (!adminEvents || adminEvents.length === 0) {
      adminSummarySection.hidden = true;
      return;
    }
    adminSummarySection.hidden = false;
    adminSummaryCount.textContent = adminEvents.length + ' administrative / privilege events';

    adminEvents.forEach(function (ev) {
      var row = createEl('div', 'admin-item');
      row.appendChild(createEl('span', 'tabular-nums meta-text', ev.timestampRaw || 'Row ' + ev.rowNumber));
      row.appendChild(createEl('span', 'tabular-nums', 'ID ' + ev.eventId));
      var detailText =
        ev.summary +
        (ev.computer ? ' · Host: ' + ev.computer : '') +
        (ev.context.actorAccount ? ' · Actor: ' + ev.context.actorAccount : '');
      row.appendChild(createEl('span', '', detailText));
      adminSummaryList.appendChild(row);
    });
  }

  function renderTimeline(timelineEvents, timestampsReliable) {
    clearChildren(timelineList);
    timelineCount.textContent = timelineEvents.length + ' noteworthy events';
    timelineNote.textContent = timestampsReliable
      ? 'Chronological view of authentication anomalies, account changes, privilege changes, and log-clearing activity.'
      : 'Ordered by CSV sequence (timestamps were missing or inconsistently formatted for strict chronological sorting).';

    if (timelineEvents.length === 0) {
      timelineList.appendChild(
        createEl('p', 'muted-note', 'No elevated or anomalous timeline events were detected in this dataset.')
      );
      return;
    }

    timelineEvents.forEach(function (ev) {
      var item = createEl('div', 'timeline-item');
      item.appendChild(createEl('span', 'tabular-nums meta-text', ev.timestampRaw || 'Row ' + ev.rowNumber));
      item.appendChild(createSeverityBadge(ev.severity));
      item.appendChild(
        createEl('span', '', 'Event ' + ev.eventId + ' (' + ev.eventName + '): ' + ev.summary)
      );
      timelineList.appendChild(item);
    });
  }

  function openEventDetail(ev) {
    state.selectedRowNumber = ev.rowNumber;
    detailDrawerTitle.textContent = 'Row ' + ev.rowNumber + ' — Event ID ' + ev.eventId + ' (' + ev.eventName + ')';
    clearChildren(detailDrawerBody);

    var kvGrid = createEl('div', 'detail-kv-grid');
    function addKv(label, value) {
      var box = createEl('div', '');
      var lbl = createEl('div', 'muted-note', label);
      var val = createEl('div', 'tabular-nums', value || 'Not recorded');
      box.appendChild(lbl);
      box.appendChild(val);
      kvGrid.appendChild(box);
    }

    addKv('Timestamp', ev.timestampRaw);
    addKv('Account', ev.context.account);
    addKv('Actor / Subject', ev.context.actorAccount);
    addKv('Source IP', ev.context.sourceIp);
    addKv('Workstation / Host', ev.context.workstation || ev.computer);
    addKv('Logon Type', ev.context.logonType);
    if (ev.context.groupName) {
      addKv('Target Group', ev.context.groupName);
    }
    if (ev.context.processName) {
      addKv('Process Name', ev.context.processName);
    }
    if (ev.context.parentProcess) {
      addKv('Parent Process', ev.context.parentProcess);
    }
    if (ev.context.commandLine) {
      addKv('Command Line', ev.context.commandLine);
    }
    if (ev.context.serviceName) {
      addKv('Service Name', ev.context.serviceName);
    }
    if (ev.context.servicePath) {
      addKv('Service Path', ev.context.servicePath);
    }

    detailDrawerBody.appendChild(kvGrid);
    detailDrawerBody.appendChild(createEl('div', 'field-label', 'Raw Event Message (Escaped Plain Text)'));
    detailDrawerBody.appendChild(createEl('pre', 'detail-message-box', ev.message || 'No message text provided.'));
    detailDrawer.hidden = false;
  }

  function renderEventsTable(filteredEvents, totalEvents) {
    clearChildren(eventsTableBody);
    tableCountLabel.textContent =
      'Showing ' + filteredEvents.length + ' of ' + totalEvents + ' events';

    if (filteredEvents.length === 0) {
      var emptyTr = createEl('tr', '');
      var emptyTd = createEl('td', '', 'No events match the current filter criteria.');
      emptyTd.colSpan = 8;
      emptyTr.appendChild(emptyTd);
      eventsTableBody.appendChild(emptyTr);
      return;
    }

    filteredEvents.forEach(function (ev) {
      var tr = createEl('tr', state.selectedRowNumber === ev.rowNumber ? 'is-selected' : '');
      tr.tabIndex = 0;
      tr.setAttribute('aria-label', 'Inspect row ' + ev.rowNumber + ', Event ID ' + ev.eventId);

      tr.appendChild(createEl('td', 'tabular-nums', ev.rowNumber));
      tr.appendChild(createEl('td', 'tabular-nums', ev.timestampRaw || '—'));
      tr.appendChild(createEl('td', 'tabular-nums', ev.eventId));
      tr.appendChild(createEl('td', '', ev.category));

      var sevTd = createEl('td', '');
      sevTd.appendChild(createSeverityBadge(ev.severity));
      tr.appendChild(sevTd);

      tr.appendChild(createEl('td', '', ev.context.account || '—'));
      var hostText = [ev.context.sourceIp, ev.context.workstation || ev.computer]
        .filter(Boolean)
        .join(' · ');
      tr.appendChild(createEl('td', 'tabular-nums', hostText || '—'));
      tr.appendChild(createEl('td', '', ev.summary));

      function handleRowActivate() {
        openEventDetail(ev);
        renderEventsTable(filteredEvents, totalEvents);
      }

      tr.addEventListener('click', handleRowActivate);
      tr.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          handleRowActivate();
        }
      });

      eventsTableBody.appendChild(tr);
    });
  }

  function renderFilteredSections() {
    if (!state.analysis) {
      return;
    }
    var a = state.analysis;
    var filteredFindings = a.findings.filter(matchesFindingFilters);
    var filteredEvents = a.events.filter(matchesEventFilters);

    renderFindings(filteredFindings, a.findings.length);
    renderEventsTable(filteredEvents, a.events.length);
  }

  function renderDashboard() {
    var a = state.analysis;
    if (!a) {
      return;
    }

    emptyState.hidden = true;
    resultsContainer.hidden = false;

    datasetMetaSummary.textContent =
      (state.isDemo ? 'Demo Data · ' : 'Local CSV · ') +
      state.sourceName +
      ' · Threshold: ' +
      a.config.failedLoginThreshold +
      ' failed logons';

    var prefersReduced =
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    function animateKpiValue(el, targetVal) {
      if (prefersReduced || targetVal === 0 || typeof window.requestAnimationFrame !== 'function') {
        el.textContent = String(targetVal);
        return;
      }
      var duration = 260;
      var start = performance.now();
      function tick(now) {
        var progress = Math.min((now - start) / duration, 1);
        var eased = 1 - Math.pow(1 - progress, 3);
        el.textContent = String(Math.round(targetVal * eased));
        if (progress < 1) {
          window.requestAnimationFrame(tick);
        }
      }
      window.requestAnimationFrame(tick);
    }

    animateKpiValue(kpiTotal, a.metrics.totalEvents);
    animateKpiValue(kpi4624, a.metrics.successfulLogons);
    animateKpiValue(kpi4625, a.metrics.failedLogons);
    animateKpiValue(kpi4720, a.metrics.accountsCreated);
    animateKpiValue(kpiPriv, a.metrics.privilegeChanges);
    animateKpiValue(kpi1102, a.metrics.auditLogCleared);
    animateKpiValue(kpi4688, a.metrics.processCreated);
    animateKpiValue(kpiInvestigate, a.metrics.eventsRequiringInvestigation);

    renderStatList(topAccountsList, a.topAccounts, 'No named accounts extracted.');
    renderStatList(topFailedList, a.topFailedAccounts, 'No failed logons (4625) in this dataset.');
    renderStatList(topEventsList, a.topEventIds, 'No Event IDs found.');

    renderAdminSummary(a.adminActivity);
    renderTimeline(a.timeline, a.timestampsReliable);
    renderFilteredSections();
  }

  function renderEventReference() {
    clearChildren(eventReferenceGrid);
    var catalog = Engine.EVENT_CATALOG;
    var displayOrder = ['4624', '4625', '4688', '4720', '4726', '4728', '4732', '1102', '4104', '7045'];

    displayOrder.forEach(function (id) {
      var item = catalog[id];
      if (!item) {
        return;
      }
      var card = createEl('article', 'ref-card');
      var header = createEl('div', 'ref-card-header');
      header.appendChild(createEl('h3', 'ref-id-title', item.id + ' — ' + item.name));
      header.appendChild(createSeverityBadge(item.defaultSeverity));
      card.appendChild(header);

      card.appendChild(createEl('p', 'ref-desc', item.shortDesc + ' ' + item.whyItMatters));
      card.appendChild(createEl('p', 'ref-context', 'Category: ' + item.category + ' · First check: ' + item.nextSteps[0]));
      eventReferenceGrid.appendChild(card);
    });
  }

  function handleUploadedFile(file) {
    if (!file) {
      return;
    }
    var reader = new FileReader();
    reader.onload = function (evt) {
      var content = evt && evt.target ? String(evt.target.result || '') : '';
      loadCsvSource(content, file.name, false, null);
    };
    reader.onerror = function () {
      showError('Unable to read "' + file.name + '" in the browser.');
    };
    reader.readAsText(file);
  }

  // Event Listeners
  headerUploadBtn.addEventListener('click', function () {
    fileInput.click();
  });

  browseFileBtn.addEventListener('click', function () {
    fileInput.click();
  });

  fileInput.addEventListener('change', function () {
    if (fileInput.files && fileInput.files[0]) {
      handleUploadedFile(fileInput.files[0]);
    }
  });

  dropZone.addEventListener('dragover', function (e) {
    e.preventDefault();
    dropZone.classList.add('is-dragover');
  });

  dropZone.addEventListener('dragleave', function () {
    dropZone.classList.remove('is-dragover');
  });

  dropZone.addEventListener('drop', function (e) {
    e.preventDefault();
    dropZone.classList.remove('is-dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
      handleUploadedFile(e.dataTransfer.files[0]);
    }
  });

  dropZone.addEventListener('keydown', function (e) {
    if (e.target === dropZone && (e.key === 'Enter' || e.key === ' ')) {
      e.preventDefault();
      fileInput.click();
    }
  });

  clearDataBtn.addEventListener('click', clearLoadedData);

  demoButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var sampleKey = btn.getAttribute('data-sample');
      var sample = DemoSamples[sampleKey];
      if (!sample) {
        showError('Demo sample could not be found.');
        return;
      }
      loadCsvSource(sample.csvText, sample.label, true, sampleKey);
    });
  });

  emptyLoadDemoBtn.addEventListener('click', function () {
    var sample = DemoSamples['mixed-soc'];
    if (sample) {
      loadCsvSource(sample.csvText, sample.label, true, 'mixed-soc');
    }
  });

  settingsForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (state.parseResult) {
      runAnalysisAndRender();
    }
  });

  failedThresholdInput.addEventListener('change', function () {
    if (state.parseResult) {
      runAnalysisAndRender();
    }
  });

  timeWindowInput.addEventListener('change', function () {
    if (state.parseResult) {
      runAnalysisAndRender();
    }
  });

  resetSettingsBtn.addEventListener('click', function () {
    failedThresholdInput.value = String(Engine.DEFAULT_CONFIG.failedLoginThreshold);
    timeWindowInput.value = String(Engine.DEFAULT_CONFIG.failedLoginWindowMinutes);
    if (state.parseResult) {
      runAnalysisAndRender();
    }
  });

  function bindFilterControl(el, key) {
    var eventName = el.tagName === 'INPUT' ? 'input' : 'change';
    el.addEventListener(eventName, function () {
      state.filters[key] = el.value;
      renderFilteredSections();
    });
  }

  bindFilterControl(searchInput, 'search');
  bindFilterControl(filterSeverity, 'severity');
  bindFilterControl(filterEventId, 'eventId');
  bindFilterControl(filterAccount, 'account');
  bindFilterControl(filterIp, 'ip');
  bindFilterControl(filterEventType, 'eventType');

  clearFiltersBtn.addEventListener('click', function () {
    resetFilterSelections();
    renderFilteredSections();
  });

  closeDetailBtn.addEventListener('click', function () {
    detailDrawer.hidden = true;
    state.selectedRowNumber = null;
    renderFilteredSections();
  });

  // Scroll-Craft: Scroll Progress Bar, Parallax Grid, Chapter Tracking & Split-Stage SOC Scrubber
  function initScrollCraftMotion() {
    var progressBar = document.getElementById('scroll-progress-bar');
    var heroGridBackdrop = document.querySelector('.hero-backdrop-grid');
    var navLinks = Array.prototype.slice.call(document.querySelectorAll('.nav-link'));
    var chapters = Array.prototype.slice.call(document.querySelectorAll('.chapter-section'));
    var prefersReduced =
      window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    var scrollTicking = false;
    function updateScrollEffects() {
      scrollTicking = false;
      var scrollTop = window.scrollY || document.documentElement.scrollTop || 0;
      var docHeight =
        document.documentElement.scrollHeight - document.documentElement.clientHeight;
      var ratio = docHeight > 0 ? Math.min(Math.max(scrollTop / docHeight, 0), 1) : 0;

      if (progressBar) {
        progressBar.style.transform = 'scaleX(' + ratio.toFixed(4) + ')';
      }
      if (heroGridBackdrop && !prefersReduced) {
        var offset = Math.min(scrollTop * 0.12, 48);
        heroGridBackdrop.style.transform = 'translate3d(0, ' + offset.toFixed(1) + 'px, 0)';
      }
    }

    window.addEventListener(
      'scroll',
      function () {
        if (!scrollTicking) {
          scrollTicking = true;
          window.requestAnimationFrame(updateScrollEffects);
        }
      },
      { passive: true }
    );
    updateScrollEffects();

    if ('IntersectionObserver' in window && chapters.length > 0 && navLinks.length > 0) {
      var chapterObserver = new IntersectionObserver(
        function (entries) {
          entries.forEach(function (entry) {
            if (!entry.isIntersecting) {
              return;
            }
            var activeId = entry.target.getAttribute('data-chapter');
            navLinks.forEach(function (link) {
              var href = link.getAttribute('href') || '';
              link.classList.toggle('is-active', href === '#' + activeId);
            });
          });
        },
        { rootMargin: '-25% 0px -60% 0px', threshold: 0 }
      );
      chapters.forEach(function (sec) {
        chapterObserver.observe(sec);
      });
    }

    // Split-Stage Interactive SOC Scrubber
    var stageStepLabel = document.getElementById('stage-step-label');
    var stagePhaseLabel = document.getElementById('stage-phase-label');
    var stageTitle = document.getElementById('stage-title');
    var stageSummary = document.getElementById('stage-summary');
    var stagePrevBtn = document.getElementById('stage-prev-btn');
    var stageNextBtn = document.getElementById('stage-next-btn');
    var workflowSteps = Array.prototype.slice.call(document.querySelectorAll('.workflow-step'));
    var diagNodes = [
      document.getElementById('diag-node-1'),
      document.getElementById('diag-node-2'),
      document.getElementById('diag-node-3'),
      document.getElementById('diag-node-4')
    ];
    var diagLinks = [
      document.getElementById('diag-link-1'),
      document.getElementById('diag-link-2'),
      document.getElementById('diag-link-3')
    ];

    var STAGE_CONTENT = {
      1: {
        phase: 'Signal Triage',
        title: 'Start with the single event',
        summary:
          'An isolated Event ID 4625 shows one failed logon—useful, but not enough to judge intent.',
        activeNode: 0
      },
      2: {
        phase: 'Signal Triage',
        title: 'Inspect the event mechanics',
        summary:
          'Read Logon Type (e.g., Type 3 Network or Type 10 RDP), failure reason, or command line.',
        activeNode: 0
      },
      3: {
        phase: 'Context Gathering',
        title: 'Bind the actor, target, and source',
        summary:
          'Link account jsmith, source IP 192.168.50.77, and workstation EXT-LAB-09 to see who is involved.',
        activeNode: 1
      },
      4: {
        phase: 'Baseline Check',
        title: 'Test benign explanations first',
        summary:
          'Could this be Caps Lock, a recent password change, or a stale mapped network drive?',
        activeNode: 1
      },
      5: {
        phase: 'Correlation',
        title: 'Scan before and after in the timeline',
        summary:
          'A burst of eight 4625 events within two minutes changes the picture from typo to pattern.',
        activeNode: 2
      },
      6: {
        phase: 'Correlation',
        title: 'Connect auth failures to success or privilege',
        summary:
          'When 4625 bursts end in a 4624 logon—or 4720 leads to 4732—investigative priority jumps.',
        activeNode: 2
      },
      7: {
        phase: 'Verification',
        title: 'Corroborate outside the CSV export',
        summary:
          'Check MFA prompts, VPN logs, IT change tickets, or endpoint telemetry to confirm legitimacy.',
        activeNode: 3
      },
      8: {
        phase: 'Decision',
        title: 'Document facts and decide on escalation',
        summary:
          'Escalate clearly when unexplained; close cleanly with context if verified as normal work.',
        activeNode: 3
      }
    };

    var currentStep = 1;
    var manualLockUntil = 0;

    function setActiveStage(stepNum, isManual) {
      var clamped = Math.max(1, Math.min(8, Number(stepNum) || 1));
      if (isManual) {
        manualLockUntil = Date.now() + 900;
      }
      currentStep = clamped;
      var info = STAGE_CONTENT[clamped];
      if (!info || !stageStepLabel) {
        return;
      }

      stageStepLabel.textContent = 'Step 0' + clamped + ' of 08';
      stagePhaseLabel.textContent = info.phase;
      stageTitle.textContent = info.title;
      stageSummary.textContent = info.summary;

      workflowSteps.forEach(function (stepEl) {
        var num = Number(stepEl.getAttribute('data-step'));
        stepEl.classList.toggle('is-active', num === clamped);
      });

      diagNodes.forEach(function (node, idx) {
        if (!node) {
          return;
        }
        node.classList.toggle('is-active', idx === info.activeNode);
        node.classList.toggle('is-complete', idx < info.activeNode);
      });

      diagLinks.forEach(function (link, idx) {
        if (!link) {
          return;
        }
        link.classList.toggle('is-lit', idx < info.activeNode);
      });

      if (stagePrevBtn) {
        stagePrevBtn.disabled = clamped === 1;
      }
      if (stageNextBtn) {
        stageNextBtn.disabled = clamped === 8;
      }
    }

    workflowSteps.forEach(function (stepEl) {
      var stepNum = Number(stepEl.getAttribute('data-step'));
      stepEl.addEventListener('click', function () {
        setActiveStage(stepNum, true);
      });
      stepEl.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          setActiveStage(stepNum, true);
        }
      });
    });

    if (stagePrevBtn) {
      stagePrevBtn.addEventListener('click', function () {
        setActiveStage(currentStep - 1, true);
      });
    }
    if (stageNextBtn) {
      stageNextBtn.addEventListener('click', function () {
        setActiveStage(currentStep + 1, true);
      });
    }

    var stageScrollTicking = false;
    function syncStageToScrollFocalLine() {
      stageScrollTicking = false;
      if (Date.now() < manualLockUntil || workflowSteps.length === 0) {
        return;
      }
      var rail = document.getElementById('workflow-rail');
      if (!rail) {
        return;
      }
      var railRect = rail.getBoundingClientRect();
      if (railRect.bottom < 120 || railRect.top > window.innerHeight - 120) {
        return;
      }
      var focalY = window.innerHeight * 0.38;
      var bestStep = currentStep;
      var bestDist = Infinity;
      workflowSteps.forEach(function (el) {
        var r = el.getBoundingClientRect();
        var center = r.top + r.height / 2;
        var dist = Math.abs(center - focalY);
        if (dist < bestDist) {
          bestDist = dist;
          bestStep = Number(el.getAttribute('data-step')) || bestStep;
        }
      });
      if (bestStep !== currentStep) {
        setActiveStage(bestStep, false);
      }
    }

    window.addEventListener(
      'scroll',
      function () {
        if (!stageScrollTicking) {
          stageScrollTicking = true;
          window.requestAnimationFrame(syncStageToScrollFocalLine);
        }
      },
      { passive: true }
    );

    setActiveStage(1, false);
  }

  // Initialize educational Event ID reference cards and Scroll-Craft motion on page load
  renderEventReference();
  initScrollCraftMotion();
})();
