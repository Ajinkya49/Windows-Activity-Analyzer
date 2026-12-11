/**
 * WinSec Triage — Local Browser Event Log Parser & SOC Triage Engine
 * Pure vanilla JavaScript. Runs 100% locally with zero external dependencies or network calls.
 */
(function (globalScope) {
  'use strict';

  var DEFAULT_CONFIG = {
    failedLoginThreshold: 5,
    failedLoginWindowMinutes: 10
  };

  var PRIVILEGED_GROUPS = [
    'administrators',
    'domain admins',
    'enterprise admins',
    'schema admins',
    'account operators',
    'backup operators',
    'server operators',
    'print operators',
    'remote desktop users',
    'hyper-v administrators',
    'dnsadmins'
  ];

  var LOGON_TYPES = {
    '2': 'Interactive (Local Console)',
    '3': 'Network (SMB / Share / Auth)',
    '4': 'Batch (Scheduled Task)',
    '5': 'Service',
    '7': 'Unlock',
    '8': 'NetworkCleartext',
    '9': 'NewCredentials',
    '10': 'RemoteInteractive (RDP)',
    '11': 'CachedInteractive'
  };

  var EVENT_CATALOG = {
    '4624': {
      id: '4624',
      name: 'Successful Logon',
      category: 'Authentication',
      defaultSeverity: 'Informational',
      shortDesc: 'A Windows account successfully logged on.',
      whyItMatters:
        'Successful logons are normal daily activity, but they provide essential context when correlated with preceding failed logons, off-hours access, or administrative changes.',
      benignExplanations: [
        'Normal user sign-in at the start of a work shift or screen unlock.',
        'Legitimate scheduled task, service account, or network share connection.'
      ],
      nextSteps: [
        'Check the account name, logon type (e.g., Type 2 local vs. Type 10 RDP), and source IP.',
        'Verify whether the timestamp and workstation match the user’s normal pattern.'
      ]
    },
    '4625': {
      id: '4625',
      name: 'Failed Logon',
      category: 'Authentication',
      defaultSeverity: 'Low',
      shortDesc: 'A Windows account failed to log on.',
      whyItMatters:
        'A single failed logon is usually routine, but repeated failures—especially followed by a success or spanning multiple accounts—can indicate password guessing or brute-force attempts.',
      benignExplanations: [
        'User mistyped their password or had Caps Lock enabled.',
        'Forgotten password after a recent credential reset.',
        'Mapped network drive or service using stale cached credentials.'
      ],
      nextSteps: [
        'Identify the source IP and workstation name.',
        'Check whether repeated failures were followed by a successful logon (4624).',
        'Check if other accounts failed from the same source.'
      ]
    },
    '4688': {
      id: '4688',
      name: 'Process Created',
      category: 'Process Execution',
      defaultSeverity: 'Informational',
      shortDesc: 'A new program or process started on the Windows host.',
      whyItMatters:
        'Process creation auditing helps analysts see what ran after a logon, including parent processes and command-line arguments.',
      benignExplanations: [
        'Normal user launching applications such as Outlook, browsers, or Notepad.',
        'Routine administrative scripts or Windows Update tools.'
      ],
      nextSteps: [
        'Review the process name, parent process, account, and command line.',
        'Look for unusual parent-child combinations or encoded command-line arguments.'
      ]
    },
    '4720': {
      id: '4720',
      name: 'User Account Created',
      category: 'Account Management',
      defaultSeverity: 'Medium',
      shortDesc: 'A new Windows user account was created.',
      whyItMatters:
        'Creating a new account may be standard onboarding or IT administration, but attackers also create backdoor accounts to maintain persistent access.',
      benignExplanations: [
        'IT helpdesk onboarding a new employee or creating a documented service account.',
        'Automated provisioning tool running an approved change request.'
      ],
      nextSteps: [
        'Confirm whether the account creation matches an approved ticket or change request.',
        'Identify which administrator account created it.',
        'Check whether the new account was immediately added to privileged groups (4728/4732).'
      ]
    },
    '4726': {
      id: '4726',
      name: 'User Account Deleted',
      category: 'Account Management',
      defaultSeverity: 'Low',
      shortDesc: 'A Windows user account was deleted.',
      whyItMatters:
        'Account deletion is normally routine offboarding, though attackers sometimes delete temporary accounts they created or disrupt administrative access.',
      benignExplanations: [
        'Scheduled employee offboarding or cleanup of an expired lab/test account.'
      ],
      nextSteps: [
        'Verify the deletion against HR offboarding or IT maintenance records.',
        'Review prior activity associated with both the actor and deleted account.'
      ]
    },
    '4728': {
      id: '4728',
      name: 'Member Added to Global Security Group',
      category: 'Privilege / Group',
      defaultSeverity: 'Medium',
      shortDesc: 'A user was added to a global security group (such as Domain Admins).',
      whyItMatters:
        'Adding an account to a global security group changes what resources and privileges that account can access across the domain.',
      benignExplanations: [
        'Approved role change, project access grant, or IT team onboarding.'
      ],
      nextSteps: [
        'Inspect the target group name—treat privileged groups like Domain Admins as higher priority.',
        'Verify who performed the change and confirm business authorisation.'
      ]
    },
    '4732': {
      id: '4732',
      name: 'Member Added to Local Security Group',
      category: 'Privilege / Group',
      defaultSeverity: 'Medium',
      shortDesc: 'A user was added to a local security group on a Windows computer.',
      whyItMatters:
        'Adding an account to local Administrators or Remote Desktop Users grants significant control over that machine and should always be verified.',
      benignExplanations: [
        'Approved temporary local admin elevation or standard workstation setup.'
      ],
      nextSteps: [
        'Verify whether the target group is Administrators or another privileged group.',
        'Confirm the change with the system owner and check subsequent logons or processes.'
      ]
    },
    '1102': {
      id: '1102',
      name: 'Audit Log Cleared',
      category: 'Audit Policy / Log',
      defaultSeverity: 'High',
      shortDesc: 'The Windows Security audit log was cleared.',
      whyItMatters:
        'This event means the Windows Security audit log was cleared. This can happen during legitimate maintenance, but because attackers may clear logs to remove evidence, it should normally be investigated.',
      benignExplanations: [
        'Deliberate log rotation or lab reset by an authorised administrator.',
        'Scheduled archiving workflow that exports and clears logs (verify policy).'
      ],
      nextSteps: [
        'Identify the subject account that cleared the log.',
        'Check prior events on the same host (logons, account changes, services) before the clear.',
        'Review external/central SIEM copies if logs were forwarded prior to clearing.'
      ]
    },
    '4104': {
      id: '4104',
      name: 'PowerShell Script Block Logging',
      category: 'PowerShell',
      defaultSeverity: 'Informational',
      shortDesc: 'A PowerShell script block was recorded by operational logging.',
      whyItMatters:
        'PowerShell script block logging can provide valuable visibility into commands and scripts executed on the endpoint. PowerShell itself is a standard administrative tool, though encoded or heavily obfuscated strings warrant closer review.',
      benignExplanations: [
        'Legitimate IT automation, software inventory, or troubleshooting scripts.'
      ],
      nextSteps: [
        'Read the recorded command or script text in context of the user and host.',
        'Decode any Base64 or encoded command strings safely offline before drawing conclusions.'
      ]
    },
    '7045': {
      id: '7045',
      name: 'Service Installed',
      category: 'Service Installation',
      defaultSeverity: 'Medium',
      shortDesc: 'A new Windows service was installed on the system.',
      whyItMatters:
        'Creation of a new Windows service can be legitimate software installation or potentially persistence-related activity running with elevated privileges.',
      benignExplanations: [
        'Installing legitimate software, endpoint agents, printer drivers, or Windows updates.'
      ],
      nextSteps: [
        'Verify the service name and executable file path.',
        'Check whether the binary path resides in an unusual user-writable folder (such as AppData or ProgramData).'
      ]
    }
  };

  function normalizeHeader(header) {
    return String(header || '')
      .replace(/^\uFEFF/, '')
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9]/g, '');
  }

  /**
   * RFC-4180 compliant CSV parser supporting quoted commas, escaped quotes (""),
   * UTF-8 BOM, and multi-line quoted fields common in Windows Event Viewer CSV exports.
   */
  function parseCsvRows(rawText) {
    if (typeof rawText !== 'string') {
      return { rows: [], error: 'Invalid input: CSV content must be text.' };
    }

    var text = rawText.replace(/^\uFEFF/, '');
    if (!text.trim()) {
      return { rows: [], error: 'The uploaded file is empty.' };
    }

    var rows = [];
    var currentRow = [];
    var currentField = '';
    var inQuotes = false;

    for (var i = 0; i < text.length; i += 1) {
      var ch = text.charAt(i);
      var next = text.charAt(i + 1);

      if (inQuotes) {
        if (ch === '"') {
          if (next === '"') {
            currentField += '"';
            i += 1;
          } else {
            inQuotes = false;
          }
        } else {
          currentField += ch;
        }
      } else {
        if (ch === '"') {
          inQuotes = true;
        } else if (ch === ',') {
          currentRow.push(currentField);
          currentField = '';
        } else if (ch === '\r') {
          if (next === '\n') {
            i += 1;
          }
          currentRow.push(currentField);
          if (currentRow.some(function (cell) { return cell.trim() !== ''; })) {
            rows.push(currentRow);
          }
          currentRow = [];
          currentField = '';
        } else if (ch === '\n') {
          currentRow.push(currentField);
          if (currentRow.some(function (cell) { return cell.trim() !== ''; })) {
            rows.push(currentRow);
          }
          currentRow = [];
          currentField = '';
        } else {
          currentField += ch;
        }
      }
    }

    if (inQuotes) {
      return {
        rows: [],
        error:
          'Malformed CSV: an unclosed quotation mark was found before the end of the file. Please verify the CSV export is complete.'
      };
    }

    currentRow.push(currentField);
    if (currentRow.some(function (cell) { return cell.trim() !== ''; })) {
      rows.push(currentRow);
    }

    return { rows: rows, error: null };
  }

  function mapColumns(headers) {
    var aliases = {
      eventId: ['eventid', 'id', 'eventcode', 'winlogeventid'],
      timestamp: ['dateandtime', 'datetime', 'timecreated', 'timestamp', 'time', 'date', 'timegenerated'],
      source: ['source', 'providername', 'provider', 'logsource'],
      level: ['level', 'leveldisplayname', 'severity', 'type'],
      taskCategory: ['taskcategory', 'category', 'task'],
      user: ['user', 'username', 'account', 'accountname', 'subjectusername', 'targetusername'],
      computer: ['computer', 'machinename', 'host', 'hostname', 'workstation'],
      keywords: ['keywords', 'audit', 'outcome'],
      message: ['message', 'description', 'details', 'eventmessage'],
      sourceIp: ['sourceip', 'sourceaddress', 'sourcenetworkaddress', 'ipaddress', 'clientaddress'],
      workstation: ['workstationname', 'sourceworkstation'],
      logonType: ['logontype'],
      groupName: ['groupname', 'targetgroup'],
      processName: ['processname', 'newprocessname'],
      parentProcess: ['parentprocess', 'creatorprocessname'],
      commandLine: ['commandline', 'processcommandline']
    };

    var indexMap = {};
    var normalizedHeaders = headers.map(normalizeHeader);

    Object.keys(aliases).forEach(function (fieldKey) {
      var candidateNames = aliases[fieldKey];
      for (var c = 0; c < candidateNames.length; c += 1) {
        var idx = normalizedHeaders.indexOf(candidateNames[c]);
        if (idx !== -1) {
          indexMap[fieldKey] = idx;
          break;
        }
      }
    });

    return {
      indexMap: indexMap,
      headers: headers
    };
  }

  function parseTimestampValue(rawTs) {
    if (!rawTs || !String(rawTs).trim()) {
      return null;
    }
    var trimmed = String(rawTs).trim();
    // Support YYYY-MM-DD HH:MM:SS cleanly across browsers
    var isoLike = trimmed.replace(/^(\d{4}-\d{2}-\d{2})\s+(\d{2}:\d{2}:\d{2})/, '$1T$2');
    var parsed = Date.parse(isoLike);
    if (!Number.isNaN(parsed)) {
      return parsed;
    }
    var fallback = Date.parse(trimmed);
    if (!Number.isNaN(fallback)) {
      return fallback;
    }
    return null;
  }

  function isMeaningfulValue(val) {
    if (!val) {
      return false;
    }
    var cleaned = String(val).trim();
    if (!cleaned || cleaned === '-' || cleaned === 'N/A' || cleaned === 'None' || cleaned === 'null') {
      return false;
    }
    return true;
  }

  function extractFieldFromMessage(message, patterns) {
    if (!message) {
      return '';
    }
    for (var i = 0; i < patterns.length; i += 1) {
      var match = message.match(patterns[i]);
      if (match && match[1]) {
        var value = match[1].trim().replace(/[.\s]+$/, '');
        if (isMeaningfulValue(value)) {
          return value;
        }
      }
    }
    return '';
  }

  function extractContext(rawRecord) {
    var msg = rawRecord.message || '';
    var eventId = String(rawRecord.eventId || '').trim();

    // Source IP extraction
    var sourceIp = rawRecord.sourceIp || '';
    if (!isMeaningfulValue(sourceIp)) {
      sourceIp = extractFieldFromMessage(msg, [
        /Source Network Address:\s*([0-9a-fA-F.:]+)/i,
        /Client Address:\s*([0-9a-fA-F.:]+)/i,
        /Source Address:\s*([0-9a-fA-F.:]+)/i
      ]);
    }

    // Workstation extraction
    var workstation = rawRecord.workstation || '';
    if (!isMeaningfulValue(workstation)) {
      workstation = extractFieldFromMessage(msg, [
        /Workstation Name:\s*([^\s;,\r\n]+)/i
      ]);
    }
    if (!isMeaningfulValue(workstation) && isMeaningfulValue(rawRecord.computer)) {
      workstation = rawRecord.computer;
    }

    // Logon type
    var logonTypeCode = rawRecord.logonType || '';
    if (!isMeaningfulValue(logonTypeCode)) {
      logonTypeCode = extractFieldFromMessage(msg, [/Logon Type:\s*(\d+)/i]);
    }
    var logonTypeLabel = logonTypeCode
      ? logonTypeCode + (LOGON_TYPES[logonTypeCode] ? ' — ' + LOGON_TYPES[logonTypeCode] : '')
      : '';

    // Accounts (Actor vs Target)
    var subjectAccount = extractFieldFromMessage(msg, [
      /Subject:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i,
      /Creator Subject:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i
    ]);
    var newLogonAccount = extractFieldFromMessage(msg, [
      /New Logon:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i,
      /Account For Which Logon Failed:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i
    ]);
    var targetAccount = extractFieldFromMessage(msg, [
      /New Account:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i,
      /Target Account:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i,
      /Member:[\s\S]*?Account Name:\s*([^\s;,\r\n]+)/i
    ]);

    var primaryAccount = '';
    if (eventId === '4720' || eventId === '4726' || eventId === '4728' || eventId === '4732') {
      primaryAccount = targetAccount || rawRecord.user || subjectAccount || 'Unknown';
    } else {
      primaryAccount = newLogonAccount || rawRecord.user || subjectAccount || 'Unknown';
    }

    if (primaryAccount && primaryAccount.endsWith('$') && isMeaningfulValue(rawRecord.user)) {
      primaryAccount = rawRecord.user;
    }

    var actorAccount = subjectAccount || rawRecord.user || '';

    // Group name (4728 / 4732)
    var groupName = rawRecord.groupName || '';
    if (!isMeaningfulValue(groupName)) {
      groupName = extractFieldFromMessage(msg, [
        /Group Name:\s*([^\r\n.]+?)(?=\s+Group Domain:|\s*$)/i
      ]);
    }
    var isPrivilegedGroup = Boolean(
      groupName &&
        PRIVILEGED_GROUPS.some(function (pg) {
          return groupName.toLowerCase().indexOf(pg) !== -1;
        })
    );

    // Process info (4688)
    var processName = rawRecord.processName || extractFieldFromMessage(msg, [/New Process Name:\s*([^\r\n]+?)(?=\s+Creator Process Name:|\s+Process Command Line:|\s*$)/i]);
    var parentProcess = rawRecord.parentProcess || extractFieldFromMessage(msg, [/Creator Process Name:\s*([^\r\n]+?)(?=\s+Process Command Line:|\s*$)/i]);
    var commandLine = rawRecord.commandLine || extractFieldFromMessage(msg, [/Process Command Line:\s*(.+)$/i]);

    // Service info (7045)
    var serviceName = extractFieldFromMessage(msg, [/Service Name:\s*([^\s;,\r\n]+)/i]);
    var servicePath = extractFieldFromMessage(msg, [/Service File Name:\s*([^\r\n]+?)(?=\s+Service Type:|\s*$)/i]);
    var serviceAccount = extractFieldFromMessage(msg, [/Service Account:\s*([^\s;,\r\n]+)/i]);

    // PowerShell obfuscation heuristic (4104)
    var isEncodedPs = false;
    if (eventId === '4104' || eventId === '4688') {
      var textToCheck = msg + ' ' + commandLine;
      if (
        /-(?:encodedcommand|enc)\b/i.test(textToCheck) ||
        /FromBase64String/i.test(textToCheck) ||
        /\bIEX\b|Invoke-Expression/i.test(textToCheck) ||
        /[A-Za-z0-9+/]{48,}={0,2}/.test(textToCheck)
      ) {
        isEncodedPs = true;
      }
    }

    return {
      account: primaryAccount,
      actorAccount: actorAccount,
      targetAccount: targetAccount,
      sourceIp: isMeaningfulValue(sourceIp) ? sourceIp : '',
      workstation: isMeaningfulValue(workstation) ? workstation : '',
      logonType: logonTypeLabel,
      groupName: groupName,
      isPrivilegedGroup: isPrivilegedGroup,
      processName: processName,
      parentProcess: parentProcess,
      commandLine: commandLine,
      serviceName: serviceName,
      servicePath: servicePath,
      serviceAccount: serviceAccount,
      isEncodedPs: isEncodedPs
    };
  }

  function buildEventSummary(event) {
    var c = event.context;
    switch (event.eventId) {
      case '4624':
        return (
          'Successful logon for ' +
          c.account +
          (c.sourceIp ? ' from ' + c.sourceIp : '') +
          (c.logonType ? ' (Logon Type ' + c.logonType + ')' : '')
        );
      case '4625':
        return (
          'Failed logon for ' +
          c.account +
          (c.sourceIp ? ' from ' + c.sourceIp : '') +
          (c.workstation ? ' on ' + c.workstation : '')
        );
      case '4720':
        return (
          'User account created: ' +
          (c.targetAccount || c.account) +
          (c.actorAccount ? ' (by ' + c.actorAccount + ')' : '')
        );
      case '4726':
        return (
          'User account deleted: ' +
          (c.targetAccount || c.account) +
          (c.actorAccount ? ' (by ' + c.actorAccount + ')' : '')
        );
      case '4728':
        return (
          'Member ' +
          (c.targetAccount || c.account) +
          ' added to global group ' +
          (c.groupName || 'Unknown Group')
        );
      case '4732':
        return (
          'Member ' +
          (c.targetAccount || c.account) +
          ' added to local group ' +
          (c.groupName || 'Unknown Group')
        );
      case '1102':
        return (
          'Security audit log cleared' +
          (c.actorAccount || c.account ? ' by ' + (c.actorAccount || c.account) : '')
        );
      case '4688':
        return (
          'Process started: ' +
          (c.processName || 'Unknown process') +
          (c.account ? ' (' + c.account + ')' : '')
        );
      case '4104':
        return (
          'PowerShell script block executed' +
          (c.isEncodedPs ? ' (contains encoded/obfuscated command syntax)' : '') +
          (c.account ? ' by ' + c.account : '')
        );
      case '7045':
        return (
          'Windows service installed: ' +
          (c.serviceName || 'Unknown service') +
          (c.servicePath ? ' (' + c.servicePath + ')' : '')
        );
      default:
        return event.taskCategory
          ? event.taskCategory + ' — Event ID ' + event.eventId
          : 'Windows Event ID ' + event.eventId;
    }
  }

  function parseAndNormalizeEvents(csvText) {
    var parsed = parseCsvRows(csvText);
    if (parsed.error) {
      return { events: [], warnings: [], error: parsed.error };
    }

    var rows = parsed.rows;
    if (rows.length < 2) {
      return {
        events: [],
        warnings: [],
        error:
          'The CSV file must contain a header row and at least one event row. Please check your export.'
      };
    }

    var headers = rows[0];
    var mapping = mapColumns(headers);
    var idx = mapping.indexMap;
    var warnings = [];

    if (idx.eventId === undefined) {
      return {
        events: [],
        warnings: [],
        error:
          'Missing required "Event ID" column. Found columns: ' +
          headers.join(', ') +
          '. Expected a column named Event ID, EventID, event_id, or Id.'
      };
    }

    if (idx.timestamp === undefined) {
      warnings.push(
        'No timestamp column (such as "Date and Time" or "TimeCreated") was detected. Correlation will use CSV row order instead of time windows.'
      );
    }
    if (idx.message === undefined) {
      warnings.push(
        'No "Message" column was detected. Detailed fields such as Source IP, Logon Type, and Group Name may be unavailable.'
      );
    }

    var events = [];
    var nonEmptyTimestampCount = 0;
    var parsedTimestampCount = 0;

    for (var r = 1; r < rows.length; r += 1) {
      var row = rows[r];
      var rawEventId = String(row[idx.eventId] || '').trim();
      var numericEventIdMatch = rawEventId.match(/\d+/);
      var eventId = numericEventIdMatch ? numericEventIdMatch[0] : rawEventId;
      if (!eventId) {
        continue;
      }

      var rawMessage =
        idx.message !== undefined
          ? String(row[idx.message] || '')
          : row.length > headers.length
            ? String(row[row.length - 1] || '')
            : '';

      var rawTs = idx.timestamp !== undefined ? String(row[idx.timestamp] || '').trim() : '';
      if (rawTs) {
        nonEmptyTimestampCount += 1;
      }
      var tsMs = parseTimestampValue(rawTs);
      if (tsMs !== null) {
        parsedTimestampCount += 1;
      }

      var rawRecord = {
        rowNumber: r,
        eventId: eventId,
        timestampRaw: rawTs,
        timestampMs: tsMs,
        source: idx.source !== undefined ? String(row[idx.source] || '').trim() : '',
        level: idx.level !== undefined ? String(row[idx.level] || '').trim() : '',
        taskCategory: idx.taskCategory !== undefined ? String(row[idx.taskCategory] || '').trim() : '',
        user: idx.user !== undefined ? String(row[idx.user] || '').trim() : '',
        computer: idx.computer !== undefined ? String(row[idx.computer] || '').trim() : '',
        keywords: idx.keywords !== undefined ? String(row[idx.keywords] || '').trim() : '',
        message: rawMessage,
        sourceIp: idx.sourceIp !== undefined ? String(row[idx.sourceIp] || '').trim() : '',
        workstation: idx.workstation !== undefined ? String(row[idx.workstation] || '').trim() : '',
        logonType: idx.logonType !== undefined ? String(row[idx.logonType] || '').trim() : '',
        groupName: idx.groupName !== undefined ? String(row[idx.groupName] || '').trim() : '',
        processName: idx.processName !== undefined ? String(row[idx.processName] || '').trim() : '',
        parentProcess: idx.parentProcess !== undefined ? String(row[idx.parentProcess] || '').trim() : '',
        commandLine: idx.commandLine !== undefined ? String(row[idx.commandLine] || '').trim() : ''
      };

      var catalog = EVENT_CATALOG[eventId] || null;
      var context = extractContext(rawRecord);

      var severity = catalog ? catalog.defaultSeverity : 'Informational';
      if ((eventId === '4728' || eventId === '4732') && context.isPrivilegedGroup) {
        severity = 'Medium';
      } else if (eventId === '4104' && context.isEncodedPs) {
        severity = 'Medium';
      }

      var normalized = {
        rowNumber: rawRecord.rowNumber,
        eventId: eventId,
        eventName: catalog ? catalog.name : 'Windows Event ' + eventId,
        category: catalog ? catalog.category : 'Other',
        severity: severity,
        timestampRaw: rawRecord.timestampRaw,
        timestampMs: rawRecord.timestampMs,
        source: rawRecord.source,
        level: rawRecord.level,
        taskCategory: rawRecord.taskCategory,
        computer: rawRecord.computer,
        keywords: rawRecord.keywords,
        message: rawRecord.message,
        context: context,
        summary: ''
      };
      normalized.summary = buildEventSummary(normalized);
      events.push(normalized);
    }

    if (events.length === 0) {
      return {
        events: [],
        warnings: warnings,
        error: 'No valid event rows with Event IDs were found in this CSV.'
      };
    }

    var timestampsReliable =
      nonEmptyTimestampCount > 0 && parsedTimestampCount / nonEmptyTimestampCount >= 0.8;

    if (nonEmptyTimestampCount > 0 && !timestampsReliable) {
      warnings.push(
        'Some timestamps could not be parsed reliably across your regional date format. Time-window filtering is bypassed and sequence checks will use available order.'
      );
    }

    // Sort chronologically when timestamps are reliable, preserving row order on ties
    var orderedEvents = events.slice().sort(function (a, b) {
      if (timestampsReliable && a.timestampMs !== null && b.timestampMs !== null) {
        if (a.timestampMs !== b.timestampMs) {
          return a.timestampMs - b.timestampMs;
        }
      }
      return a.rowNumber - b.rowNumber;
    });

    return {
      events: orderedEvents,
      timestampsReliable: timestampsReliable,
      warnings: warnings,
      error: null
    };
  }

  function formatTimeRange(events) {
    if (!events || events.length === 0) {
      return 'Timestamp unavailable';
    }
    var first = events[0].timestampRaw;
    var last = events[events.length - 1].timestampRaw;
    if (!first && !last) {
      return 'Timestamp unavailable';
    }
    if (first === last || !last) {
      return first || last;
    }
    return first + ' to ' + last;
  }

  function uniqueNonEmpty(values) {
    var seen = {};
    var out = [];
    values.forEach(function (v) {
      if (v && !seen[v]) {
        seen[v] = true;
        out.push(v);
      }
    });
    return out;
  }

  function getTopCounts(items, keyFn, limit) {
    var counts = {};
    items.forEach(function (item) {
      var k = keyFn(item);
      if (!k) {
        return;
      }
      counts[k] = (counts[k] || 0) + 1;
    });
    return Object.keys(counts)
      .map(function (k) {
        return { key: k, count: counts[k] };
      })
      .sort(function (a, b) {
        if (b.count !== a.count) {
          return b.count - a.count;
        }
        return a.key.localeCompare(b.key);
      })
      .slice(0, limit || 5);
  }

  function analyseEvents(parseResult, userConfig) {
    var config = {
      failedLoginThreshold:
        userConfig && Number(userConfig.failedLoginThreshold) >= 2
          ? Math.floor(Number(userConfig.failedLoginThreshold))
          : DEFAULT_CONFIG.failedLoginThreshold,
      failedLoginWindowMinutes:
        userConfig && Number(userConfig.failedLoginWindowMinutes) >= 0
          ? Math.floor(Number(userConfig.failedLoginWindowMinutes))
          : DEFAULT_CONFIG.failedLoginWindowMinutes
    };

    var events = parseResult.events || [];
    var timestampsReliable = Boolean(parseResult.timestampsReliable);
    var findings = [];
    var flaggedRows = {};

    function markFlagged(evList) {
      evList.forEach(function (ev) {
        flaggedRows[ev.rowNumber] = true;
      });
    }

    // Group events by primary account (for auth correlation)
    var eventsByAccount = {};
    events.forEach(function (ev) {
      var acc = ev.context.account || 'Unknown';
      if (!eventsByAccount[acc]) {
        eventsByAccount[acc] = [];
      }
      eventsByAccount[acc].push(ev);
    });

    // RULE 1 & RULE 2: Repeated Failed Logons & Failed Logons Followed By Success
    Object.keys(eventsByAccount).forEach(function (account) {
      var accEvents = eventsByAccount[account];
      var failedEvents = accEvents.filter(function (ev) {
        return ev.eventId === '4625';
      });
      if (failedEvents.length < config.failedLoginThreshold) {
        return;
      }

      // Check optional time window
      var qualifyingFailures = failedEvents;
      var windowLabel = 'Across full dataset';
      if (
        timestampsReliable &&
        config.failedLoginWindowMinutes > 0 &&
        failedEvents.every(function (ev) { return ev.timestampMs !== null; })
      ) {
        var windowMs = config.failedLoginWindowMinutes * 60 * 1000;
        var bestBurst = [];
        for (var startIdx = 0; startIdx < failedEvents.length; startIdx += 1) {
          var burst = [failedEvents[startIdx]];
          for (var j = startIdx + 1; j < failedEvents.length; j += 1) {
            if (failedEvents[j].timestampMs - failedEvents[startIdx].timestampMs <= windowMs) {
              burst.push(failedEvents[j]);
            } else {
              break;
            }
          }
          if (burst.length >= config.failedLoginThreshold && burst.length >= bestBurst.length) {
            bestBurst = burst;
          }
        }
        if (bestBurst.length < config.failedLoginThreshold) {
          return;
        }
        qualifyingFailures = bestBurst;
        windowLabel = 'Within ' + config.failedLoginWindowMinutes + '-minute window';
      }

      var lastFailure = qualifyingFailures[qualifyingFailures.length - 1];
      var subsequentSuccesses = accEvents.filter(function (ev) {
        if (ev.eventId !== '4624') {
          return false;
        }
        if (timestampsReliable && ev.timestampMs !== null && lastFailure.timestampMs !== null) {
          return ev.timestampMs >= lastFailure.timestampMs;
        }
        return ev.rowNumber > lastFailure.rowNumber;
      });

      var allIps = uniqueNonEmpty(
        qualifyingFailures
          .concat(subsequentSuccesses)
          .map(function (e) { return e.context.sourceIp; })
      );
      var allHosts = uniqueNonEmpty(
        qualifyingFailures
          .concat(subsequentSuccesses)
          .map(function (e) { return e.context.workstation || e.computer; })
      );

      if (subsequentSuccesses.length > 0) {
        var firstSuccess = subsequentSuccesses[0];
        var combined = qualifyingFailures.concat([firstSuccess]);
        markFlagged(combined);

        var sequenceIds = qualifyingFailures
          .map(function () { return '4625'; })
          .concat(['4624'])
          .join(' → ');

        findings.push({
          id: 'rule2-' + account,
          ruleId: 'RULE_2',
          name: 'POSSIBLE PASSWORD GUESSING FOLLOWED BY SUCCESS',
          severity: 'High',
          eventIds: ['4625', '4624'],
          category: 'Authentication',
          account: account,
          timestampRange: formatTimeRange(combined),
          sourceIps: allIps,
          workstations: allHosts,
          observedActivity:
            qualifyingFailures.length +
            ' failed logon attempts (4625) followed by a successful logon (4624) for account "' +
            account +
            '". Sequence: ' +
            sequenceIds +
            ' (' +
            windowLabel +
            ').',
          whyThisMatters:
            'Multiple failed login attempts followed by a successful login can indicate that a password was eventually guessed. However, it could also represent a legitimate user eventually entering the correct password.',
          benignExplanation:
            'The legitimate user may have mistyped their password several times (for example, Caps Lock on or after a password change) before finally typing it correctly.',
          suggestedInvestigation: [
            'Verify the source IP address (' + (allIps.join(', ') || 'not present in log') + ') and check if it is expected for this user.',
            'Check whether the workstation (' + (allHosts.join(', ') || 'not specified') + ') belongs to the user.',
            'Review what happened immediately after the successful login (4624), such as process creation or account changes.',
            'Look for authentication failures against other accounts from the same source.',
            'Review MFA prompts or endpoint telemetry if available.'
          ],
          score: 30,
          scoreFactors: [
            '+10 repeated failed logins (' + qualifyingFailures.length + ' >= threshold ' + config.failedLoginThreshold + ')',
            '+20 successful logon (4624) following repeated failures'
          ],
          relatedEvents: combined
        });
      } else {
        markFlagged(qualifyingFailures);
        findings.push({
          id: 'rule1-' + account,
          ruleId: 'RULE_1',
          name: 'REPEATED FAILED LOGONS',
          severity: 'Medium',
          eventIds: ['4625'],
          category: 'Authentication',
          account: account,
          timestampRange: formatTimeRange(qualifyingFailures),
          sourceIps: allIps,
          workstations: allHosts,
          observedActivity:
            qualifyingFailures.length +
            ' failed logon attempts (Event ID 4625) detected for account "' +
            account +
            '" (' +
            windowLabel +
            '). No subsequent successful logon was observed in this dataset.',
          whyThisMatters:
            'Repeated authentication failures may indicate password guessing or brute-force attempts, but could also be caused by a legitimate user entering the wrong password or an application using outdated credentials.',
          benignExplanation:
            'A user may have forgotten their password, or a mapped drive, scheduled script, or mobile email client may be retrying an expired password.',
          suggestedInvestigation: [
            'Identify the source system or IP address (' + (allIps.join(', ') || 'not recorded') + ').',
            'Review the affected account with the user or helpdesk.',
            'Check a broader time range to confirm whether a successful login occurred later.',
            'Determine whether other accounts were targeted from the same source.',
            'Review MFA or endpoint telemetry if available.'
          ],
          score: 10,
          scoreFactors: [
            '+10 repeated failed logins (' + qualifyingFailures.length + ' >= threshold ' + config.failedLoginThreshold + ')'
          ],
          relatedEvents: qualifyingFailures
        });
      }
    });

    // RULE 3: Account Created (4720) Followed By Privilege Addition (4728 / 4732)
    var createdEvents = events.filter(function (ev) { return ev.eventId === '4720'; });
    var groupAddEvents = events.filter(function (ev) {
      return ev.eventId === '4728' || ev.eventId === '4732';
    });

    var correlatedGroupRows = {};
    var correlatedCreateRows = {};

    createdEvents.forEach(function (createEv) {
      var target = (createEv.context.targetAccount || createEv.context.account || '').toLowerCase();
      if (!target || target === 'unknown') {
        return;
      }

      var matchingAdds = groupAddEvents.filter(function (addEv) {
        var addTarget = (addEv.context.targetAccount || addEv.context.account || '').toLowerCase();
        if (addTarget !== target) {
          return false;
        }
        if (timestampsReliable && addEv.timestampMs !== null && createEv.timestampMs !== null) {
          return addEv.timestampMs >= createEv.timestampMs;
        }
        return addEv.rowNumber >= createEv.rowNumber;
      });

      if (matchingAdds.length > 0) {
        correlatedCreateRows[createEv.rowNumber] = true;
        matchingAdds.forEach(function (a) { correlatedGroupRows[a.rowNumber] = true; });

        var chain = [createEv].concat(matchingAdds);
        markFlagged(chain);

        var hasPrivGroup = matchingAdds.some(function (a) { return a.context.isPrivilegedGroup; });
        var groups = uniqueNonEmpty(matchingAdds.map(function (a) { return a.context.groupName; }));
        var actors = uniqueNonEmpty(chain.map(function (e) { return e.context.actorAccount; }));
        var hosts = uniqueNonEmpty(chain.map(function (e) { return e.context.workstation || e.computer; }));

        var scoreFactors = ['+15 new account created (4720)'];
        var score = 15;
        if (hasPrivGroup) {
          score += 25;
          scoreFactors.push('+25 privileged group membership change (' + (groups.join(', ') || 'privileged group') + ')');
        } else {
          score += 15;
          scoreFactors.push('+15 security group membership change');
        }
        score += 15;
        scoreFactors.push('+15 account creation correlated with group addition');

        findings.push({
          id: 'rule3-' + target + '-' + createEv.rowNumber,
          ruleId: 'RULE_3',
          name: 'NEW ACCOUNT GRANTED PRIVILEGES',
          severity: hasPrivGroup ? 'High' : 'Medium',
          eventIds: uniqueNonEmpty(chain.map(function (e) { return e.eventId; })),
          category: 'Privilege / Group',
          account: createEv.context.targetAccount || createEv.context.account,
          timestampRange: formatTimeRange(chain),
          sourceIps: uniqueNonEmpty(chain.map(function (e) { return e.context.sourceIp; })),
          workstations: hosts,
          observedActivity:
            'Account "' +
            (createEv.context.targetAccount || createEv.context.account) +
            '" was created (4720) and then added to security group(s): ' +
            (groups.join(', ') || 'Unknown Group') +
            ' (' +
            uniqueNonEmpty(matchingAdds.map(function (a) { return a.eventId; })).join(', ') +
            ')' +
            (actors.length ? ' by ' + actors.join(', ') : '') +
            '.',
          whyThisMatters:
            'Creating an account and quickly granting it elevated privileges can be legitimate administration, but it may also indicate persistence or privilege escalation.',
          benignExplanation:
            'An IT administrator or automated deployment workflow may have provisioned a new admin or service account according to an approved ticket.',
          suggestedInvestigation: [
            'Confirm whether the account creation and group membership change were authorised.',
            'Identify the administrator account responsible (' + (actors.join(', ') || 'check Subject Account') + ').',
            'Review subsequent activity performed by "' + (createEv.context.targetAccount || createEv.context.account) + '".',
            'Check whether the account is still required or should be disabled.'
          ],
          score: score,
          scoreFactors: scoreFactors,
          relatedEvents: chain
        });
      }
    });

    // Standalone 4720 (when not already correlated in Rule 3)
    createdEvents.forEach(function (ev) {
      if (correlatedCreateRows[ev.rowNumber]) {
        return;
      }
      markFlagged([ev]);
      findings.push({
        id: 'ev4720-' + ev.rowNumber,
        ruleId: 'EVENT_4720',
        name: 'USER ACCOUNT CREATED',
        severity: 'Medium',
        eventIds: ['4720'],
        category: 'Account Management',
        account: ev.context.targetAccount || ev.context.account,
        timestampRange: ev.timestampRaw || 'Timestamp unavailable',
        sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
        workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
        observedActivity: ev.summary,
        whyThisMatters: EVENT_CATALOG['4720'].whyItMatters,
        benignExplanation: EVENT_CATALOG['4720'].benignExplanations[0],
        suggestedInvestigation: EVENT_CATALOG['4720'].nextSteps,
        score: 15,
        scoreFactors: ['+15 user account created (4720)'],
        relatedEvents: [ev]
      });
    });

    // Standalone 4728 / 4732 (when not already correlated in Rule 3)
    groupAddEvents.forEach(function (ev) {
      if (correlatedGroupRows[ev.rowNumber]) {
        return;
      }
      markFlagged([ev]);
      var isPriv = ev.context.isPrivilegedGroup;
      findings.push({
        id: 'ev' + ev.eventId + '-' + ev.rowNumber,
        ruleId: 'EVENT_' + ev.eventId,
        name: isPriv ? 'MEMBER ADDED TO PRIVILEGED SECURITY GROUP' : 'MEMBER ADDED TO SECURITY GROUP',
        severity: isPriv ? 'High' : 'Medium',
        eventIds: [ev.eventId],
        category: 'Privilege / Group',
        account: ev.context.targetAccount || ev.context.account,
        timestampRange: ev.timestampRaw || 'Timestamp unavailable',
        sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
        workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
        observedActivity:
          ev.summary +
          (ev.context.actorAccount ? ' (initiated by ' + ev.context.actorAccount + ')' : ''),
        whyThisMatters: EVENT_CATALOG[ev.eventId].whyItMatters,
        benignExplanation: EVENT_CATALOG[ev.eventId].benignExplanations[0],
        suggestedInvestigation: EVENT_CATALOG[ev.eventId].nextSteps,
        score: isPriv ? 25 : 15,
        scoreFactors: [
          isPriv
            ? '+25 privileged group membership change (' + (ev.context.groupName || 'privileged group') + ')'
            : '+15 security group membership change'
        ],
        relatedEvents: [ev]
      });
    });

    // RULE 4: Security Audit Log Cleared (1102)
    events
      .filter(function (ev) { return ev.eventId === '1102'; })
      .forEach(function (ev) {
        markFlagged([ev]);
        var actor = ev.context.actorAccount || ev.context.account || 'Unknown';
        findings.push({
          id: 'rule4-' + ev.rowNumber,
          ruleId: 'RULE_4',
          name: 'SECURITY AUDIT LOG CLEARED',
          severity: 'High',
          eventIds: ['1102'],
          category: 'Audit Policy / Log',
          account: actor,
          timestampRange: ev.timestampRaw || 'Timestamp unavailable',
          sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
          workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
          observedActivity:
            'The Windows Security audit log was cleared (Event ID 1102) by "' +
            actor +
            '" on ' +
            (ev.computer || ev.context.workstation || 'unknown host') +
            '.',
          whyThisMatters:
            'This event means the Windows Security audit log was cleared. This can happen during legitimate maintenance, but because attackers may clear logs to remove evidence, it should normally be investigated.',
          benignExplanation: EVENT_CATALOG['1102'].benignExplanations[0],
          suggestedInvestigation: EVENT_CATALOG['1102'].nextSteps,
          score: 30,
          scoreFactors: ['+30 security audit log cleared (1102)'],
          relatedEvents: [ev]
        });
      });

    // Standalone 4726 (User Account Deleted)
    events
      .filter(function (ev) { return ev.eventId === '4726'; })
      .forEach(function (ev) {
        markFlagged([ev]);
        findings.push({
          id: 'ev4726-' + ev.rowNumber,
          ruleId: 'EVENT_4726',
          name: 'USER ACCOUNT DELETED',
          severity: 'Low',
          eventIds: ['4726'],
          category: 'Account Management',
          account: ev.context.targetAccount || ev.context.account,
          timestampRange: ev.timestampRaw || 'Timestamp unavailable',
          sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
          workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
          observedActivity: ev.summary,
          whyThisMatters: EVENT_CATALOG['4726'].whyItMatters,
          benignExplanation: EVENT_CATALOG['4726'].benignExplanations[0],
          suggestedInvestigation: EVENT_CATALOG['4726'].nextSteps,
          score: 5,
          scoreFactors: ['+5 user account deleted (4726)'],
          relatedEvents: [ev]
        });
      });

    // Optional 7045 (Service Installed)
    events
      .filter(function (ev) { return ev.eventId === '7045'; })
      .forEach(function (ev) {
        markFlagged([ev]);
        findings.push({
          id: 'ev7045-' + ev.rowNumber,
          ruleId: 'EVENT_7045',
          name: 'WINDOWS SERVICE INSTALLED',
          severity: 'Medium',
          eventIds: ['7045'],
          category: 'Service Installation',
          account: ev.context.account || ev.context.serviceAccount || 'Unknown',
          timestampRange: ev.timestampRaw || 'Timestamp unavailable',
          sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
          workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
          observedActivity: ev.summary,
          whyThisMatters: EVENT_CATALOG['7045'].whyItMatters,
          benignExplanation: EVENT_CATALOG['7045'].benignExplanations[0],
          suggestedInvestigation: EVENT_CATALOG['7045'].nextSteps,
          score: 15,
          scoreFactors: ['+15 new Windows service installed (7045)'],
          relatedEvents: [ev]
        });
      });

    // Optional 4104 (PowerShell Script Block — highlight encoded/obfuscated strings)
    events
      .filter(function (ev) { return ev.eventId === '4104' && ev.context.isEncodedPs; })
      .forEach(function (ev) {
        markFlagged([ev]);
        findings.push({
          id: 'ev4104-' + ev.rowNumber,
          ruleId: 'EVENT_4104_ENCODED',
          name: 'POWERSHELL ENCODED OR OBFUSCATED SCRIPT BLOCK',
          severity: 'Medium',
          eventIds: ['4104'],
          category: 'PowerShell',
          account: ev.context.account || 'Unknown',
          timestampRange: ev.timestampRaw || 'Timestamp unavailable',
          sourceIps: ev.context.sourceIp ? [ev.context.sourceIp] : [],
          workstations: uniqueNonEmpty([ev.context.workstation || ev.computer]),
          observedActivity:
            'PowerShell script block (4104) contains encoded or obfuscated command syntax (e.g., -EncodedCommand / Base64). PowerShell itself is not inherently malicious, but encoded commands deserve inspection.',
          whyThisMatters: EVENT_CATALOG['4104'].whyItMatters,
          benignExplanation:
            'Some legitimate remote administration frameworks and software installers wrap complex commands in Base64 to avoid quoting issues.',
          suggestedInvestigation: EVENT_CATALOG['4104'].nextSteps,
          score: 15,
          scoreFactors: ['+15 encoded or obfuscated PowerShell command string (4104)'],
          relatedEvents: [ev]
        });
      });

    // If no elevated findings exist (e.g., normal activity), provide a clear Informational baseline finding
    if (findings.length === 0) {
      var infoAccounts = uniqueNonEmpty(events.map(function (e) { return e.context.account; })).slice(0, 5);
      findings.push({
        id: 'baseline-normal',
        ruleId: 'BASELINE_INFO',
        name: 'ROUTINE AUTHENTICATION AND SYSTEM ACTIVITY',
        severity: 'Informational',
        eventIds: uniqueNonEmpty(events.map(function (e) { return e.eventId; })),
        category: 'Authentication',
        account: infoAccounts.join(', ') || 'Multiple accounts',
        timestampRange: formatTimeRange(events),
        sourceIps: uniqueNonEmpty(events.map(function (e) { return e.context.sourceIp; })),
        workstations: uniqueNonEmpty(events.map(function (e) { return e.context.workstation || e.computer; })),
        observedActivity:
          'Analysed ' +
          events.length +
          ' events. No repeated failed-logon bursts, privilege-escalation chains, or log-clearing events met investigation thresholds.',
        whyThisMatters:
          'Understanding normal baseline activity helps SOC analysts distinguish routine work from anomalies that truly merit escalation.',
        benignExplanation:
          'Routine user sign-ins, isolated password typos, and normal process launches are expected in healthy Windows environments.',
        suggestedInvestigation: [
          'Spot-check any isolated failed logons (4625) if they occur on privileged accounts.',
          'Remember that absence of alerts in a single CSV export does not guarantee no activity occurred outside the exported log scope.'
        ],
        score: 0,
        scoreFactors: ['+0 no correlated risk thresholds triggered (baseline informational review)'],
        relatedEvents: events.slice(0, 5)
      });
    }

    // Sort findings by severity rank then score descending
    var severityRank = { High: 4, Medium: 3, Low: 2, Informational: 1 };
    findings.sort(function (a, b) {
      var rankDiff = (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0);
      if (rankDiff !== 0) {
        return rankDiff;
      }
      return b.score - a.score;
    });

    // RULE 5: Administrative / Privilege Activity summary
    var adminEvents = events.filter(function (ev) {
      return (
        ev.eventId === '4720' ||
        ev.eventId === '4726' ||
        ev.eventId === '4728' ||
        ev.eventId === '4732' ||
        ev.eventId === '7045' ||
        ev.eventId === '1102'
      );
    });

    // Noteworthy timeline events (all flagged events + admin/auth failures/successes of interest)
    var timelineEvents = events.filter(function (ev) {
      return (
        Boolean(flaggedRows[ev.rowNumber]) ||
        ev.eventId === '4625' ||
        ev.eventId === '4720' ||
        ev.eventId === '4726' ||
        ev.eventId === '4728' ||
        ev.eventId === '4732' ||
        ev.eventId === '1102' ||
        ev.eventId === '7045' ||
        (ev.eventId === '4104' && ev.context.isEncodedPs)
      );
    });

    var metrics = {
      totalEvents: events.length,
      successfulLogons: events.filter(function (e) { return e.eventId === '4624'; }).length,
      failedLogons: events.filter(function (e) { return e.eventId === '4625'; }).length,
      accountsCreated: events.filter(function (e) { return e.eventId === '4720'; }).length,
      privilegeChanges: events.filter(function (e) {
        return e.eventId === '4728' || e.eventId === '4732';
      }).length,
      auditLogCleared: events.filter(function (e) { return e.eventId === '1102'; }).length,
      processCreated: events.filter(function (e) { return e.eventId === '4688'; }).length,
      eventsRequiringInvestigation: Object.keys(flaggedRows).length
    };

    var topAccounts = getTopCounts(
      events,
      function (e) {
        return e.context.account && e.context.account !== 'Unknown' ? e.context.account : '';
      },
      5
    );
    var topFailedAccounts = getTopCounts(
      events.filter(function (e) { return e.eventId === '4625'; }),
      function (e) { return e.context.account; },
      5
    );
    var topEventIds = getTopCounts(
      events,
      function (e) { return e.eventId + ' — ' + e.eventName; },
      6
    );

    return {
      config: config,
      timestampsReliable: timestampsReliable,
      metrics: metrics,
      findings: findings,
      adminActivity: adminEvents,
      timeline: timelineEvents,
      topAccounts: topAccounts,
      topFailedAccounts: topFailedAccounts,
      topEventIds: topEventIds,
      events: events
    };
  }

  var TriageEngine = {
    DEFAULT_CONFIG: DEFAULT_CONFIG,
    EVENT_CATALOG: EVENT_CATALOG,
    parseCsvRows: parseCsvRows,
    parseAndNormalizeEvents: parseAndNormalizeEvents,
    analyseEvents: analyseEvents
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = TriageEngine;
  } else {
    globalScope.TriageEngine = TriageEngine;
  }
})(typeof window !== 'undefined' ? window : globalThis);
