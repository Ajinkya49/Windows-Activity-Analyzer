import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import './triage-engine.js';

const Engine = globalThis.TriageEngine;

function loadSample(relPath) {
  return fs.readFileSync(path.resolve(process.cwd(), relPath), 'utf8');
}

test('Normal sample produces baseline informational activity and zero High alerts', () => {
  const csv = loadSample('samples/normal-windows-events.csv');
  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);
  assert.equal(parsed.events.length, 8);
  assert.equal(parsed.events[0].context.account, 'alice.bennett');

  const analysis = Engine.analyseEvents(parsed);
  const highFindings = analysis.findings.filter((f) => f.severity === 'High');
  assert.equal(highFindings.length, 0);
  assert.equal(analysis.findings[0].severity, 'Informational');
});

test('Repeated 4625 events without 4624 trigger REPEATED FAILED LOGONS', () => {
  const csv = [
    'Date and Time,EventID,User,Computer,Message',
    '2026-11-10 10:00:01,4625,t.nguyen,WS-01,"Source Network Address: 10.0.0.5"',
    '2026-11-10 10:00:10,4625,t.nguyen,WS-01,"Source Network Address: 10.0.0.5"',
    '2026-11-10 10:00:20,4625,t.nguyen,WS-01,"Source Network Address: 10.0.0.5"',
    '2026-11-10 10:00:30,4625,t.nguyen,WS-01,"Source Network Address: 10.0.0.5"',
    '2026-11-10 10:00:40,4625,t.nguyen,WS-01,"Source Network Address: 10.0.0.5"'
  ].join('\n');

  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);
  const analysis = Engine.analyseEvents(parsed);
  assert.ok(analysis.findings.some((f) => f.name === 'REPEATED FAILED LOGONS'));
});

test('Password guessing sample correlates 4625s followed by 4624 into High finding', () => {
  const csv = loadSample('samples/password-guessing.csv');
  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);

  const analysis = Engine.analyseEvents(parsed);
  const guessFinding = analysis.findings.find(
    (f) => f.name === 'POSSIBLE PASSWORD GUESSING FOLLOWED BY SUCCESS'
  );
  assert.ok(guessFinding);
  assert.equal(guessFinding.severity, 'High');
  assert.equal(guessFinding.account, 'jsmith');
  assert.equal(guessFinding.score, 30);

  // Increasing threshold above 8 suppresses the threshold finding
  const higherThreshold = Engine.analyseEvents(parsed, { failedLoginThreshold: 10 });
  assert.equal(
    higherThreshold.findings.some((f) => f.name === 'POSSIBLE PASSWORD GUESSING FOLLOWED BY SUCCESS'),
    false
  );
});

test('Privilege escalation sample correlates 4720 followed by 4732 into High finding', () => {
  const csv = loadSample('samples/account-persistence.csv');
  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);

  const analysis = Engine.analyseEvents(parsed);
  const privFinding = analysis.findings.find((f) => f.name === 'NEW ACCOUNT GRANTED PRIVILEGES');
  assert.ok(privFinding);
  assert.equal(privFinding.severity, 'High');
  assert.equal(privFinding.account, 'temp-admin');
  assert.ok(analysis.adminActivity.length >= 2);
});

test('Mixed SOC sample triggers 1102 log cleared, 4720+4728, 7045, 4104, and 4625->4624', () => {
  const csv = loadSample('samples/suspicious-admin-activity.csv');
  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);

  const analysis = Engine.analyseEvents(parsed);
  const names = analysis.findings.map((f) => f.name);
  assert.ok(names.includes('SECURITY AUDIT LOG CLEARED'));
  assert.ok(names.includes('POSSIBLE PASSWORD GUESSING FOLLOWED BY SUCCESS'));
  assert.ok(names.includes('NEW ACCOUNT GRANTED PRIVILEGES'));
  assert.ok(names.includes('WINDOWS SERVICE INSTALLED'));
  assert.ok(names.includes('POWERSHELL ENCODED OR OBFUSCATED SCRIPT BLOCK'));
  const logCleared = analysis.findings.find((f) => f.name === 'SECURITY AUDIT LOG CLEARED');
  assert.equal(logCleared.account, 'd.morales');
});

test('Tolerates header variations (event_id, TimeCreated) and multi-line quoted messages', () => {
  const csv = [
    'TimeCreated,event_id,User,Message',
    '"2026-11-10 12:00:00",1102,sec.admin,"The audit log was cleared.\nSubject:\n\tAccount Name: sec.admin"'
  ].join('\n');

  const parsed = Engine.parseAndNormalizeEvents(csv);
  assert.equal(parsed.error, null);
  assert.equal(parsed.events.length, 1);
  assert.equal(parsed.events[0].eventId, '1102');
});

test('Fails safely on missing Event ID column and malformed CSV quotes', () => {
  const missingCol = Engine.parseAndNormalizeEvents('Level,Date and Time,User\nInfo,2026-11-10,alice');
  assert.ok(missingCol.error && missingCol.error.includes('Missing required "Event ID" column'));

  const malformed = Engine.parseAndNormalizeEvents('Event ID,Message\n4624,"unclosed quote');
  assert.ok(malformed.error && malformed.error.includes('unclosed quotation mark'));
});
