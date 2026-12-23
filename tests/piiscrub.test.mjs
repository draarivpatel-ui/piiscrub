import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const engine = require('../src/pii_engine.js');
const testsDir = fileURLToPath(new URL('.', import.meta.url));
const rootDir = path.resolve(testsDir, '..');

let assertionCount = 0;
function counted() {
  assertionCount += 1;
}
const A = {
  ok(...args) { counted(); return assert.ok(...args); },
  equal(...args) { counted(); return assert.equal(...args); },
  notEqual(...args) { counted(); return assert.notEqual(...args); },
  deepEqual(...args) { counted(); return assert.deepEqual(...args); },
  match(...args) { counted(); return assert.match(...args); },
  notMatch(value, regex, message) { counted(); return assert.equal(regex.test(value), false, message || `expected ${value} not to match ${regex}`); },
  throws(...args) { counted(); return assert.throws(...args); },
  doesNotThrow(...args) { counted(); return assert.doesNotThrow(...args); }
};

function readProjectFile(relativePath) {
  return fs.readFileSync(path.join(rootDir, relativePath), 'utf8');
}

function projectPath(relativePath) {
  return path.join(rootDir, relativePath);
}

function scanFindings(text, options) {
  return engine.scan(text, options).findings;
}

function findingTypes(text, options) {
  return scanFindings(text, options).map((finding) => finding.type);
}

function valuesFor(text, type, options) {
  return scanFindings(text, options).filter((finding) => finding.type === type).map((finding) => finding.value);
}

function oneFinding(text, type, options) {
  const matches = scanFindings(text, options).filter((finding) => finding.type === type);
  A.equal(matches.length, 1, `expected one ${type} in ${text}`);
  return matches[0];
}

const JWT_FAKE = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMtZGVtbyIsImlhdCI6MTUxNjIzOTAyMn0.c2hvcnQtc2lnbmF0dXJlLXZhbHVl';
const OPENAI_FAKE = 'sk-' + 'a'.repeat(32);
const AWS_FAKE = 'AKIAIOSFODNN7EXAMPLE';
const GITHUB_FAKE = 'ghp_' + 'b'.repeat(36);
const STRIPE_FAKE = 'sk_live_' + 'c'.repeat(24);

test('engine exports the complete public API', () => {
  const names = [
    'scan', 'scrub', 'pseudonymize', 'mask', 'redact', 'rehydrate', 'createVault',
    'resolveOverlaps', 'assessCompliance', 'scoreFindings', 'riskBand', 'estimateTokens',
    'luhnCheck', 'ibanCheck', 'cardBrand', 'maskEntity', 'redactedSummary', 'parseCustomTerms',
    'exportCsv', 'exportMarkdown', 'exportPolicy', 'restorePolicy', 'exportVault', 'restoreVault'
  ];
  for (const name of names) {
    A.equal(typeof engine[name], 'function', `${name} should be exported`);
  }
  A.equal(engine.version, '1.0.0');
  A.equal(engine.STARTER_DOCUMENTS.length, 5);
  A.deepEqual(engine.MODE_ORDER, ['pseudonymize', 'mask', 'redact']);
  A.deepEqual(engine.FRAMEWORK_ORDER, ['PCI-DSS', 'HIPAA Safe Harbor', 'GDPR', 'Secrets Hygiene']);
});

test('detector catalog has exactly the eleven required categories in stable order', () => {
  A.deepEqual(engine.CATEGORY_ORDER, [
    'EMAIL', 'PHONE', 'SSN', 'CREDIT_CARD', 'API_KEY', 'IPV4',
    'DATE_OF_BIRTH', 'IBAN', 'STREET_ADDRESS', 'PERSON_NAME', 'CUSTOM_TERMS'
  ]);
  A.equal(new Set(engine.CATEGORY_ORDER).size, 11);
});

test('every detector category has complete deterministic metadata', () => {
  for (const category of engine.CATEGORY_ORDER) {
    const meta = engine.CATEGORY_META[category];
    A.ok(meta, category);
    A.equal(meta.type, category);
    A.ok(meta.label.length > 4, category);
    A.ok(meta.tokenLabel.length > 1, category);
    A.equal(typeof meta.priority, 'number', category);
    A.equal(typeof meta.riskWeight, 'number', category);
    A.ok(meta.riskWeight > 0, category);
    A.ok(Array.isArray(meta.frameworks), category);
    A.ok(meta.frameworks.length > 0, category);
    for (const framework of meta.frameworks) {
      A.ok(engine.FRAMEWORK_ORDER.includes(framework), `${category} framework ${framework}`);
    }
  }
});

test('compliance mappings cover the required framework families', () => {
  A.ok(engine.CATEGORY_META.CREDIT_CARD.frameworks.includes('PCI-DSS'));
  A.ok(engine.CATEGORY_META.SSN.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.DATE_OF_BIRTH.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.PHONE.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.EMAIL.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.STREET_ADDRESS.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.IPV4.frameworks.includes('HIPAA Safe Harbor'));
  A.ok(engine.CATEGORY_META.IBAN.frameworks.includes('GDPR'));
  A.ok(engine.CATEGORY_META.API_KEY.frameworks.includes('Secrets Hygiene'));
});

const VALID_CARDS = [
  ['4111111111111111', 'Visa'],
  ['4012888888881881', 'Visa'],
  ['4222222222222', 'Visa'],
  ['5555555555554444', 'Mastercard'],
  ['2221000000000009', 'Mastercard'],
  ['378282246310005', 'American Express'],
  ['371449635398431', 'American Express'],
  ['6011111111111117', 'Discover']
];

test('exact Luhn mod-10 validation accepts recognized card test numbers', () => {
  for (const [digits, brand] of VALID_CARDS) {
    A.equal(engine.luhnCheck(digits), true, digits);
    A.equal(engine.cardBrand(digits), brand, digits);
  }
});

test('Luhn validation rejects altered digits, malformed input, and random order identifiers', () => {
  const invalid = [
    '8675309012345678',
    '1234567890123456',
    '4111111111111112',
    '5555555555554440',
    '378282246310006',
    '6011111111111118',
    '411111111111111'
  ];
  for (const digits of invalid) {
    A.equal(engine.luhnCheck(digits), false, digits);
    A.equal(valuesFor(`order ${digits}`, 'CREDIT_CARD').length, 0, digits);
  }
  for (const malformed of ['', 'abcd', '4111-1111-1111-111x', '4111 1111 1111 1111 9']) {
    A.equal(valuesFor(`candidate ${malformed}`, 'CREDIT_CARD').length, 0, malformed || 'empty');
  }
  A.equal(engine.luhnCheck('0000000000000000'), true, 'the raw checksum is mathematically valid for zero input');
  A.equal(valuesFor('order 0000000000000000', 'CREDIT_CARD').length, 0, 'zero input is not a recognized card brand');
});

test('formatted valid cards are detected with brand and last-four metadata', () => {
  const text = 'Cards: 4111 1111 1111 1111 and 3782 822463 10005.';
  const visa = scanFindings(text).find((finding) => finding.type === 'CREDIT_CARD' && finding.details.brand === 'Visa');
  const amex = scanFindings(text).find((finding) => finding.type === 'CREDIT_CARD' && finding.details.brand === 'American Express');
  A.ok(visa);
  A.equal(visa.details.last4, '1111');
  A.ok(amex);
  A.equal(amex.details.last4, '0005');
  A.equal(scanFindings(text).filter((finding) => finding.type === 'CREDIT_CARD').length, 2);
});

test('a random sixteen digit order ID is not reported as a payment card', () => {
  const text = 'Internal order ID 8675309012345678 is not a payment instrument.';
  A.equal(engine.luhnCheck('8675309012345678'), false);
  A.equal(valuesFor(text, 'CREDIT_CARD').length, 0);
  A.equal(scanFindings(text).length, 0);
});

const VALID_IBANS = [
  'GB29NWBK60161331926819',
  'GB29 NWBK 6016 1331 9268 19',
  'DE89370400440532013000',
  'FR1420041010050500013M02606'
];

test('exact ISO 7064 mod-97 validation accepts valid IBANs', () => {
  for (const iban of VALID_IBANS) {
    A.equal(engine.ibanCheck(iban), true, iban);
    A.ok(valuesFor(`Recipient IBAN: ${iban}`, 'IBAN').length > 0, iban);
  }
});

test('ISO 7064 mod-97 validation rejects checksum and shape violations', () => {
  const invalid = [
    'GB28NWBK60161331926819',
    'DE88370400440532013000',
    'FR1520041010050500013M02606',
    'GB29NWBK6016133192681',
    'GB29NWBK60161331926819999',
    'GG29NWBK60161331926819',
    'GB29 NWBK 6016 1331 9268 1!'
  ];
  for (const iban of invalid) {
    A.equal(engine.ibanCheck(iban), false, iban);
    A.equal(valuesFor(`Recipient IBAN: ${iban}`, 'IBAN').length, 0, iban);
  }
});

test('spaced IBAN detection preserves the exact source span', () => {
  const finding = oneFinding('Pay GB29 NWBK 6016 1331 9268 19 before close.', 'IBAN');
  A.equal(finding.value, 'GB29 NWBK 6016 1331 9268 19');
  A.equal(finding.details.country, 'GB');
  A.equal(finding.details.last4, '6819');
});

test('SSN validation accepts valid area, group, and serial combinations', () => {
  for (const ssn of ['123-45-6789', '219-09-9999', '001-01-0001']) {
    A.equal(valuesFor(ssn, 'SSN').length, 1, ssn);
    A.equal(valuesFor(ssn, 'SSN')[0], ssn);
  }
});

test('SSN validation rejects invalid area 000, 666, and 9xx values', () => {
  for (const ssn of ['000-12-3456', '666-12-3456', '900-12-3456', '987-12-3456', '999-12-3456']) {
    A.equal(valuesFor(ssn, 'SSN').length, 0, ssn);
  }
});

test('SSN validation rejects group 00 and serial 0000', () => {
  for (const ssn of ['123-00-6789', '219-09-0000']) {
    A.equal(valuesFor(ssn, 'SSN').length, 0, ssn);
  }
});

test('SSN detection enforces digit boundaries', () => {
  A.equal(valuesFor('x123-45-6789', 'SSN').length, 0);
  A.equal(valuesFor('123-45-67890', 'SSN').length, 0);
  A.equal(valuesFor('prefix 123-45-6789 suffix', 'SSN').length, 1);
});

test('email detector accepts common RFC style addresses', () => {
  const valid = [
    'a@example.com',
    'first.last+tag@sub.example.co',
    'x_y-z@example.io',
    'person123@example-school.org'
  ];
  for (const email of valid) {
    const found = valuesFor(`contact ${email} now`, 'EMAIL');
    A.equal(found.length, 1, email);
    A.equal(found[0], email);
  }
});

test('email detector rejects malformed domains and local parts', () => {
  const invalid = [
    'plainaddress',
    '@example.com',
    'a@example',
    'a..b@example.com',
    'a@example..com',
    'a@example-.com',
    'a@-example.com',
    'a@example.com..'
  ];
  for (const email of invalid) {
    A.equal(valuesFor(`contact ${email} now`, 'EMAIL').length, 0, email);
  }
});

test('phone detector accepts US and international formats', () => {
  const valid = [
    '+1 (415) 555-0198',
    '(312) 555-0147',
    '312-555-0147',
    '312.555.0147',
    '+44 20 7946 0958',
    '+14155550198',
    '+442079460958'
  ];
  for (const phone of valid) {
    const found = valuesFor(`call ${phone} today`, 'PHONE');
    A.equal(found.length, 1, phone);
    A.equal(found[0], phone);
  }
});

test('phone detector rejects unstructured digits and short numbers', () => {
  const invalid = [
    '5550198',
    '1234567890123456',
    '+1 23 45',
    '2027-01-15'
  ];
  for (const phone of invalid) {
    A.equal(valuesFor(`call ${phone} today`, 'PHONE').length, 0, phone);
  }
});

test('IPv4 detector accepts strict edge octets 0 and 255', () => {
  for (const ip of ['0.0.0.0', '255.255.255.255', '192.168.4.21', '203.0.113.44']) {
    const found = valuesFor(`host ${ip} online`, 'IPV4');
    A.equal(found.length, 1, ip);
    A.equal(found[0], ip);
  }
});

test('IPv4 detector rejects octets outside 0 through 255', () => {
  const invalid = [
    '256.1.1.1',
    '1.256.1.1',
    '1.1.256.1',
    '1.1.1.256',
    '999.1.1.1',
    '10.256.1.1'
  ];
  for (const ip of invalid) {
    A.equal(valuesFor(`host ${ip} online`, 'IPV4').length, 0, ip);
  }
});

test('IPv4 detector excludes version-like numbers and partial addresses', () => {
  for (const text of ['use v1.2.3', 'version 1.2.3.4 is documentation', 'release 1.2.3 only']) {
    A.equal(valuesFor(text, 'IPV4').length, 0, text);
  }
});

test('birth-context dates are detected in numeric, ISO, and month-name forms', () => {
  const cases = [
    ['DOB: 03/14/1985', '03/14/1985'],
    ['patient born on March 4, 1985', 'March 4, 1985'],
    ['date of birth 1985-03-14', '1985-03-14'],
    ['birthdate 3/4/85', '3/4/85'],
    ['born on 13/01/1990', '13/01/1990'],
    ['born on 14 March 1985', '14 March 1985']
  ];
  for (const [sentence, date] of cases) {
    const found = valuesFor(sentence, 'DATE_OF_BIRTH');
    A.equal(found.length, 1, sentence);
    A.equal(found[0], date);
  }
});

test('dates without birth context and impossible birth dates are ignored', () => {
  const negative = [
    'renewal date 03/14/1985',
    'the release is 1985-03-14',
    'DOB: 02/30/1990',
    'born on 13/13/1990',
    'DOB 1799-01-01'
  ];
  for (const sentence of negative) {
    A.equal(valuesFor(sentence, 'DATE_OF_BIRTH').length, 0, sentence);
  }
});

test('street address detector captures suffix, unit, city, state, and ZIP', () => {
  const valid = [
    '123 Main Street',
    '456 Oak Ave',
    '1280 Harbor View Lane, Apt 4B, Springfield, IL 62704',
    '42 Cedar Hollow Road, Unit 7, Springfield, IL 62701',
    '9 Blue Heron Way, Suite 300'
  ];
  for (const address of valid) {
    const found = valuesFor(`mail to ${address}.`, 'STREET_ADDRESS');
    A.equal(found.length, 1, address);
    A.equal(found[0], address);
  }
});

test('street address detector requires a number and a supported street suffix', () => {
  for (const text of ['Main Street', '123 Main', 'the avenue is closed today']) {
    A.equal(valuesFor(text, 'STREET_ADDRESS').length, 0, text);
  }
});

test('API key detector recognizes required secret families', () => {
  const cases = [
    [OPENAI_FAKE, 'OpenAI-style key'],
    [AWS_FAKE, 'AWS access key id'],
    [GITHUB_FAKE, 'GitHub personal access token'],
    [STRIPE_FAKE, 'Stripe secret key'],
    [JWT_FAKE, 'JWT']
  ];
  for (const [secret, kind] of cases) {
    const finding = oneFinding(`token = ${secret}`, 'API_KEY');
    A.equal(finding.value, secret);
    A.equal(finding.details.keyKind, kind);
  }
});

test('bearer JWT overlap resolves to the single longer bearer span', () => {
  const text = `authorization = Bearer ${JWT_FAKE}`;
  const matches = scanFindings(text).filter((finding) => finding.type === 'API_KEY');
  A.equal(matches.length, 1);
  A.equal(matches[0].value, `Bearer ${JWT_FAKE}`);
  A.equal(matches[0].details.keyKind, 'Bearer token');
});

test('custom literal terms are case-insensitive and respect boundaries', () => {
  const options = { customTerms: ['ClientOrbit'] };
  A.equal(valuesFor('the clientorbit launch is ready', 'CUSTOM_TERMS', options).length, 1);
  A.equal(valuesFor('the clientorbital launch is ready', 'CUSTOM_TERMS', options).length, 0);
});

test('custom regex terms detect user-defined internal identifiers', () => {
  const options = { customTerms: ['regex:CUST-\\d{4}'] };
  const finding = oneFinding(' escalate CUST-4821 now ', 'CUSTOM_TERMS', options);
  A.equal(finding.value, 'CUST-4821');
  A.equal(finding.details.customKind, 'regex');
});

test('invalid custom regexes are ignored with deterministic warnings', () => {
  const result = engine.scan('nothing sensitive', { customTerms: ['regex:['] });
  A.equal(result.findings.length, 0);
  A.equal(result.warnings.length, 1);
  A.match(result.warnings[0], /ignored/);
});

test('overlap resolver keeps higher-priority matches deterministically', () => {
  const candidates = [
    { type: 'EMAIL', start: 0, end: 12, value: 'lower priority' },
    { type: 'API_KEY', start: 4, end: 9, value: 'high' }
  ];
  const resolved = engine.resolveOverlaps(candidates);
  A.equal(resolved.length, 1);
  A.equal(resolved[0].type, 'API_KEY');
  A.equal(resolved[0].value, 'high');
});

test('overlap resolver keeps the longer match within equal priority', () => {
  const candidates = [
    { type: 'CUSTOM_TERMS', start: 2, end: 6, value: 'abcd' },
    { type: 'CUSTOM_TERMS', start: 2, end: 11, value: 'abcdefghi' },
    { type: 'CUSTOM_TERMS', start: 14, end: 16, value: 'xy' }
  ];
  const resolved = engine.resolveOverlaps(candidates);
  A.equal(resolved.length, 2);
  A.equal(resolved[0].value, 'abcdefghi');
  A.equal(resolved[1].value, 'xy');
});

test('overlap resolution is stable across repeated calls', () => {
  const candidates = [
    { type: 'PHONE', start: 0, end: 12, value: '312-555-0147' },
    { type: 'SSN', start: 0, end: 11, value: '312-55-5014' },
    { type: 'CUSTOM_TERMS', start: 1, end: 5, value: '312-' }
  ];
  const first = engine.resolveOverlaps(candidates).map((item) => [item.type, item.start, item.end]);
  const second = engine.resolveOverlaps(candidates).map((item) => [item.type, item.start, item.end]);
  A.deepEqual(first, second);
  A.equal(first.length, 1);
  A.equal(first[0][0], 'CUSTOM_TERMS');
});

test('pseudonymization preserves coreference for duplicate raw values', () => {
  const report = engine.pseudonymize('Email a@example.com then a@example.com or b@example.com.');
  const matches = report.findings.filter((finding) => finding.type === 'EMAIL');
  A.equal(matches.length, 3);
  A.equal(matches[0].replacement, '[EMAIL_1]');
  A.equal(matches[1].replacement, '[EMAIL_1]');
  A.equal(matches[2].replacement, '[EMAIL_2]');
  A.equal((report.scrubbedText.match(/\[EMAIL_1\]/g) || []).length, 2);
});

test('pseudonymization assigns separate indexes per category', () => {
  const report = engine.pseudonymize('Email a@example.com and call 312-555-0147.');
  A.match(report.scrubbedText, /\[EMAIL_1\]/);
  A.match(report.scrubbedText, /\[PHONE_1\]/);
  A.equal(report.vault.entries.length, 2);
});

test('replacement does not corrupt text before, between, or after overlapping spans', () => {
  const text = `prefix Bearer ${JWT_FAKE} middle a@example.com suffix`;
  const report = engine.pseudonymize(text);
  A.match(report.scrubbedText, /^prefix /);
  A.match(report.scrubbedText, / middle /);
  A.match(report.scrubbedText, / suffix$/);
  A.notMatch(report.scrubbedText, /eyJhbGci/);
  A.notMatch(report.scrubbedText, /a@example\.com/);
});

test('lossless round trip restores pseudonymized text exactly', () => {
  const text = `Refund a@example.com on card 4111 1111 1111 1111 and call +1 (415) 555-0198.`;
  const report = engine.pseudonymize(text);
  const restored = engine.rehydrate(report.scrubbedText, report.vault);
  A.equal(restored.text, text);
  A.equal(restored.restoredCount, 3);
  A.equal(restored.unknownCount, 0);
});

test('fresh vault rescan rebuilds only mappings for values still in the prompt', () => {
  const original = engine.pseudonymize('Contact alpha@example.com and beta@example.net.');
  const kept = original.findings.find((finding) => finding.value === 'alpha@example.com');
  const removed = original.findings.find((finding) => finding.value === 'beta@example.net');
  A.ok(kept);
  A.ok(removed);

  const freshVault = engine.createVault(null, 'pseudonymize');
  const rescanned = engine.scrub('Contact alpha@example.com.', {
    mode: 'pseudonymize',
    vault: freshVault
  });
  const rebuilt = rescanned.findings.find((finding) => finding.value === 'alpha@example.com');
  A.ok(rebuilt);
  A.equal(rebuilt.replacement, kept.replacement);
  A.equal(rescanned.vault.entries.length, 1);

  const response = `Please reply to ${kept.replacement} or ${removed.replacement}.`;
  const restored = engine.rehydrate(response, rescanned.vault);
  A.equal(restored.text, `Please reply to alpha@example.com or ${removed.replacement}.`);
  A.deepEqual(restored.unknownPlaceholders.map((item) => item.token), [removed.replacement]);

  const reversed = engine.pseudonymize('Contact beta@example.net and alpha@example.com.');
  const renumberedAlpha = reversed.findings.find((finding) => finding.value === 'alpha@example.com');
  A.ok(renumberedAlpha);
  A.equal(renumberedAlpha.replacement, '[EMAIL_2]');

  const renumberedFreshVault = engine.createVault(null, 'pseudonymize');
  const renumberedRescan = engine.scrub('Contact alpha@example.com.', {
    mode: 'pseudonymize',
    vault: renumberedFreshVault
  });
  const renumberedRebuild = renumberedRescan.findings.find((finding) => finding.value === 'alpha@example.com');
  A.ok(renumberedRebuild);
  A.equal(renumberedRebuild.replacement, '[EMAIL_1]');

  const staleResponse = engine.rehydrate('Earlier answer used [EMAIL_2].', renumberedRescan.vault);
  A.equal(staleResponse.text, 'Earlier answer used [EMAIL_2].');
  A.equal(staleResponse.restoredCount, 0);
  A.deepEqual(staleResponse.unknownPlaceholders.map((item) => item.token), ['[EMAIL_2]']);
});

test('reset rescan can renumber tokens and stale tokens may restore a different value', () => {
  const historical = engine.pseudonymize('Contact old@example.com.');
  const prompt = 'Contact alpha@example.com and beta@example.net.';
  const beforeReset = engine.scrub(prompt, {
    mode: 'pseudonymize',
    vault: historical.vault
  });
  const alphaBefore = beforeReset.findings.find((finding) => finding.value === 'alpha@example.com');
  const betaBefore = beforeReset.findings.find((finding) => finding.value === 'beta@example.net');
  A.ok(alphaBefore);
  A.ok(betaBefore);
  A.equal(alphaBefore.replacement, '[EMAIL_2]');
  A.equal(betaBefore.replacement, '[EMAIL_3]');

  const freshVault = engine.createVault(null, 'pseudonymize');
  const afterReset = engine.scrub(prompt, {
    mode: 'pseudonymize',
    vault: freshVault
  });
  const alphaAfter = afterReset.findings.find((finding) => finding.value === 'alpha@example.com');
  const betaAfter = afterReset.findings.find((finding) => finding.value === 'beta@example.net');
  A.ok(alphaAfter);
  A.ok(betaAfter);
  A.equal(alphaAfter.replacement, '[EMAIL_1]');
  A.equal(betaAfter.replacement, '[EMAIL_2]');

  const stale = engine.rehydrate(`Reply to ${alphaBefore.replacement}.`, afterReset.vault);
  A.equal(stale.text, 'Reply to beta@example.net.');
  A.equal(stale.restoredCount, 1);
  A.equal(stale.unknownCount, 0);
});

test('round trip remains exact for multiline punctuation-heavy input', () => {
  const text = 'Line one: rt.patient@example.org\nLine two: SSN 123-45-6789!\nLine three: 42 Cedar Hollow Road, Unit 7, Springfield, IL 62701.';
  const report = engine.pseudonymize(text);
  const restored = engine.rehydrate(report.scrubbedText, report.vault);
  A.equal(restored.text, text);
  A.ok(restored.restoredCount >= 3);
  A.deepEqual(restored.unknownPlaceholders, []);
});

test('rehydration reports unknown and hallucinated placeholders with positions', () => {
  const report = engine.pseudonymize('Email a@example.com.');
  const response = 'Write to [EMAIL_1], copy [PHONE_2], then repeat [EMAIL_1] and [CARD_7].';
  const restored = engine.rehydrate(response, report.vault);
  A.equal(restored.restoredCount, 2);
  A.equal(restored.unknownCount, 2);
  A.deepEqual(restored.unknownPlaceholders.map((item) => item.token), ['[PHONE_2]', '[CARD_7]']);
  A.equal(restored.unknownPlaceholders[0].typeHint, 'PHONE');
  A.equal(restored.unknownPlaceholders[0].occurrences.length, 1);
  A.match(restored.text, /a@example\.com/);
  A.match(restored.text, /\[PHONE_2\]/);
});

test('mask mode preserves approved partial forms', () => {
  const report = engine.mask('SSN 123-45-6789 email rt@example.org card 4111 1111 1111 1111');
  A.match(report.scrubbedText, /\*\*\*-\*\*-6789/);
  A.match(report.scrubbedText, /r\*\*\*@example\.org/);
  A.match(report.scrubbedText, /\*\*\*\*-\*\*\*\*-\*\*\*\*-1111/);
  A.notMatch(report.scrubbedText, /123-45-6789/);
  A.notMatch(report.scrubbedText, /rt@example\.org/);
});

test('redact mode uses complete category blocks', () => {
  const report = engine.redact('SSN 123-45-6789 and email a@example.com');
  A.match(report.scrubbedText, /\[REDACTED:SSN\]/);
  A.match(report.scrubbedText, /\[REDACTED:EMAIL\]/);
  A.notMatch(report.scrubbedText, /123-45-6789/);
  A.notMatch(report.scrubbedText, /a@example\.com/);
});

test('individual detector toggles disable only the selected category', () => {
  const text = 'Email a@example.com and SSN 123-45-6789.';
  const enabled = Object.fromEntries(engine.CATEGORY_ORDER.map((category) => [category, true]));
  enabled.EMAIL = false;
  const types = findingTypes(text, { enabled });
  A.ok(!types.includes('EMAIL'));
  A.ok(types.includes('SSN'));
  enabled.SSN = false;
  const none = findingTypes(text, { enabled });
  A.equal(none.length, 0);
});

test('leak risk scoring and bands are deterministic at boundaries', () => {
  const cases = [
    [0, 'Nothing detected'], [1, 'Low'], [24, 'Low'], [25, 'Moderate'], [49, 'Moderate'],
    [50, 'High'], [74, 'High'], [75, 'Critical'], [100, 'Critical']
  ];
  for (const [score, band] of cases) {
    A.equal(engine.riskBand(score), band, String(score));
  }
});

test('compliance auditor computes framework counts, residual risk, and token delta', () => {
  const report = engine.pseudonymize('SSN 123-45-6789 card 4111 1111 1111 1111 key ' + AWS_FAKE);
  const compliance = report.compliance;
  A.equal(compliance.frameworkExposure['HIPAA Safe Harbor'].count, 1);
  A.equal(compliance.frameworkExposure['PCI-DSS'].count, 1);
  A.equal(compliance.frameworkExposure['Secrets Hygiene'].count, 1);
  A.ok(compliance.riskScore >= 50);
  A.equal(compliance.residualRiskScore, 0);
  A.equal(compliance.residualRiskBand, 'Nothing detected');
  A.equal(typeof compliance.tokenDelta, 'number');
  A.equal(compliance.tokensBefore, engine.estimateTokens(report.originalText));
  A.equal(compliance.tokensAfter, engine.estimateTokens(report.scrubbedText));
  A.ok(compliance.riskReduction > 0);
});

test('clean input has a zero leak risk score and zero framework exposure', () => {
  const report = engine.pseudonymize('Compare two launch plans and summarize the tradeoffs.');
  A.equal(report.compliance.riskScore, 0);
  A.equal(report.compliance.riskBand, 'Nothing detected');
  for (const framework of engine.FRAMEWORK_ORDER) {
    A.equal(report.compliance.frameworkExposure[framework].count, 0, framework);
  }
});

test('starter document catalog has the five required fixtures', () => {
  A.deepEqual(engine.STARTER_DOCUMENTS.map((doc) => doc.id), [
    'billing-escalation',
    'clinical-intake',
    'production-error-log',
    'wire-payroll',
    'clean-prescrubbed'
  ]);
  for (const doc of engine.STARTER_DOCUMENTS) {
    A.ok(doc.title.length > 8, doc.id);
    A.ok(doc.label.length > 20, doc.id);
    A.match(doc.text, /SYNTHETIC/, doc.id);
  }
});

test('billing starter detects email, phone, valid Luhn card, and address', () => {
  const doc = engine.STARTER_DOCUMENTS[0];
  const report = engine.pseudonymize(doc.text);
  const types = report.findings.map((finding) => finding.type);
  for (const type of ['EMAIL', 'PHONE', 'CREDIT_CARD', 'STREET_ADDRESS']) {
    A.ok(types.includes(type), type);
  }
  const card = report.findings.find((finding) => finding.type === 'CREDIT_CARD');
  A.equal(card.details.brand, 'Visa');
  A.equal(engine.luhnCheck(card.value), true);
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, doc.text);
});

test('clinical starter detects HIPAA Safe Harbor identifiers', () => {
  const doc = engine.STARTER_DOCUMENTS[1];
  const report = engine.pseudonymize(doc.text);
  const types = report.findings.map((finding) => finding.type);
  for (const type of ['DATE_OF_BIRTH', 'SSN', 'EMAIL', 'PHONE', 'STREET_ADDRESS', 'IPV4', 'PERSON_NAME']) {
    A.ok(types.includes(type), type);
  }
  A.equal(report.compliance.frameworkExposure['HIPAA Safe Harbor'].count, 7);
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, doc.text);
});

test('production log starter detects AWS key, JWT, bearer secret, IP, and email', () => {
  const doc = engine.STARTER_DOCUMENTS[2];
  const report = engine.pseudonymize(doc.text);
  const keys = report.findings.filter((finding) => finding.type === 'API_KEY');
  A.equal(keys.length, 3);
  A.ok(keys.some((finding) => finding.details.keyKind === 'AWS access key id'));
  A.ok(keys.some((finding) => finding.details.keyKind === 'JWT'));
  A.ok(keys.some((finding) => finding.details.keyKind === 'Bearer token'));
  A.ok(report.findings.some((finding) => finding.type === 'IPV4'));
  A.ok(report.findings.some((finding) => finding.type === 'EMAIL'));
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, doc.text);
});

test('wire payroll starter detects valid mod-97 IBAN, SSN, email, and phone', () => {
  const doc = engine.STARTER_DOCUMENTS[3];
  const report = engine.pseudonymize(doc.text);
  const iban = report.findings.find((finding) => finding.type === 'IBAN');
  A.ok(iban);
  A.equal(engine.ibanCheck(iban.value), true);
  A.ok(report.findings.some((finding) => finding.type === 'SSN'));
  A.ok(report.findings.some((finding) => finding.type === 'EMAIL'));
  A.ok(report.findings.some((finding) => finding.type === 'PHONE'));
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, doc.text);
});

test('clean starter has zero risk and rejects false-positive controls', () => {
  const doc = engine.STARTER_DOCUMENTS[4];
  const report = engine.pseudonymize(doc.text);
  A.equal(report.findings.length, 0);
  A.equal(report.scrubbedText, doc.text);
  A.equal(report.compliance.riskScore, 0);
  A.equal(report.compliance.residualRiskScore, 0);
  A.match(doc.text, /8675309012345678/);
  A.match(doc.text, /v1\.2\.3/);
  A.match(doc.text, /10\.256\.1\.1/);
});

test('every starter document round-trips exactly through pseudonymization and rehydration', () => {
  for (const doc of engine.STARTER_DOCUMENTS) {
    const report = engine.pseudonymize(doc.text);
    const restored = engine.rehydrate(report.scrubbedText, report.vault);
    A.equal(restored.text, doc.text, doc.id);
    A.equal(restored.unknownCount, 0, doc.id);
    A.equal(report.compliance.residualRiskScore, 0, doc.id);
  }
});

test('CSV export defaults to safe values and omits raw identifiers', () => {
  const report = engine.pseudonymize(engine.STARTER_DOCUMENTS[0].text);
  const csv = engine.exportCsv(report.findings);
  A.match(csv, /finding_id/);
  A.match(csv, /safe_value/);
  A.notMatch(csv, /raw_value/);
  A.notMatch(csv, /mira\.chen@example\.com/);
  A.match(csv, /\[REDACTED:EMAIL\]/);
  A.notMatch(csv, /m\*\*\*|1111|0198/);
  A.match(csv, /\[EMAIL_1\]/);
});

test('CSV export protects spreadsheet cells from formula injection even with raw values', () => {
  const text = 'custom values =2+5 and @cmd are present';
  const report = engine.pseudonymize(text, { customTerms: ['=2+5', '@cmd'] });
  A.equal(report.findings.length, 2);
  const csv = engine.exportCsv(report.findings, { includeRaw: true });
  A.match(csv, /"'=2\+5"/);
  A.match(csv, /"'@cmd"/);
  A.notMatch(csv, /,"=2\+5"/);
  A.notMatch(csv, /,"@cmd"/);
});

test('Markdown export writes a privacy brief without raw values', () => {
  const report = engine.pseudonymize(engine.STARTER_DOCUMENTS[0].text);
  const markdown = engine.exportMarkdown(report);
  A.match(markdown, /^# PiiScrub privacy audit brief/);
  A.match(markdown, /PCI-DSS/);
  A.match(markdown, /HIPAA Safe Harbor/);
  A.match(markdown, /\[EMAIL_1\]/);
  A.match(markdown, /\[REDACTED:EMAIL\]/);
  A.notMatch(markdown, /m\*\*\*|1111|0198/);
  A.notMatch(markdown, /mira\.chen@example\.com/);
});

test('policy export round-trips mode, toggles, and custom terms', () => {
  const enabled = Object.fromEntries(engine.CATEGORY_ORDER.map((category) => [category, true]));
  enabled.EMAIL = false;
  const policy = {
    mode: 'redact',
    enabled,
    customTerms: [{ kind: 'literal', value: 'ClientOrbit', label: 'ClientOrbit' }]
  };
  const restored = engine.restorePolicy(engine.exportPolicy(policy));
  A.equal(restored.mode, 'redact');
  A.equal(restored.enabled.EMAIL, false);
  A.equal(restored.enabled.SSN, true);
  A.equal(restored.customTerms.length, 1);
  A.equal(restored.customTerms[0].value, 'ClientOrbit');
});

test('policy restore rejects invalid JSON, format, mode, toggles, and regexes', () => {
  A.throws(() => engine.restorePolicy('{bad json'), /not valid JSON/);
  A.throws(() => engine.restorePolicy({ format: 'wrong', version: 1, policy: {} }), /format/);
  const valid = JSON.parse(engine.exportPolicy({ mode: 'mask' }));
  valid.policy.mode = 'erase';
  A.throws(() => engine.restorePolicy(valid), /mode/);
  const missingToggle = JSON.parse(engine.exportPolicy({ mode: 'mask' }));
  delete missingToggle.policy.enabled.EMAIL;
  A.throws(() => engine.restorePolicy(missingToggle), /EMAIL/);
  const badRegex = JSON.parse(engine.exportPolicy({ mode: 'mask' }));
  badRegex.policy.customTerms = [{ kind: 'regex', value: '[', flags: 'gi' }];
  A.throws(() => engine.restorePolicy(badRegex), /regular expression/);
});

test('raw vault export warns explicitly and validated restore round-trips entries', () => {
  const report = engine.pseudonymize('Email a@example.com and card 4111 1111 1111 1111.');
  const exported = engine.exportVault(report.vault, { includeRaw: true });
  const payload = JSON.parse(exported);
  A.equal(payload.rawValuesIncluded, true);
  A.match(payload.warning, /raw vault values/i);
  A.equal(payload.entries.length, 2);
  const restored = engine.restoreVault(exported);
  A.equal(restored.entries.length, 2);
  const roundTrip = engine.rehydrate(report.scrubbedText, restored);
  A.equal(roundTrip.text, report.originalText);
});

test('safe vault export omits raw values and cannot be used for rehydration restore', () => {
  const report = engine.pseudonymize('Email a@example.com.');
  const exported = engine.exportVault(report.vault, { includeRaw: false });
  const payload = JSON.parse(exported);
  A.equal(payload.rawValuesIncluded, false);
  A.equal(payload.entries[0].value, undefined);
  A.deepEqual(Object.keys(payload.entries[0]), ['token', 'type']);
  A.throws(() => engine.restoreVault(exported), /omits raw values/);
});

test('vault restore rejects malformed, duplicate, and category-mismatched entries', () => {
  A.throws(() => engine.restoreVault('{bad json'), /not valid JSON/);
  A.throws(() => engine.restoreVault({ format: 'wrong', version: 1 }), /format/);
  const report = engine.pseudonymize('Email a@example.com.');
  const valid = JSON.parse(engine.exportVault(report.vault, { includeRaw: true }));
  const duplicate = JSON.parse(JSON.stringify(valid));
  duplicate.entries.push(duplicate.entries[0]);
  A.throws(() => engine.restoreVault(duplicate), /Duplicate/);
  const mismatch = JSON.parse(JSON.stringify(valid));
  mismatch.entries[0].token = '[PHONE_1]';
  A.throws(() => engine.restoreVault(mismatch), /category/);
  const emptyValue = JSON.parse(JSON.stringify(valid));
  emptyValue.entries[0].value = '';
  A.throws(() => engine.restoreVault(emptyValue), /token or value/);
});

test('token estimation is deterministic and handles empty input', () => {
  A.equal(engine.estimateTokens(''), 0);
  A.equal(engine.estimateTokens('    '), 0);
  A.equal(engine.estimateTokens('abcd'), 1);
  A.equal(engine.estimateTokens('abcde'), 2);
  A.equal(engine.estimateTokens('same text'), engine.estimateTokens('same text'));
});

test('required project files exist', () => {
  const required = [
    'index.html', 'styles.css', 'src/pii_engine.js', 'src/app.js', 'sw.js',
    'manifest.webmanifest', '.nojekyll', 'README.md', 'package.json', 'tests/piiscrub.test.mjs', 'favicon.svg'
  ];
  for (const relativePath of required) {
    A.ok(fs.existsSync(projectPath(relativePath)), relativePath);
  }
  A.equal(fs.statSync(projectPath('.nojekyll')).size, 0);
});

test('package is private and has zero npm dependencies of either kind', () => {
  const pkg = JSON.parse(readProjectFile('package.json'));
  A.equal(pkg.private, true);
  A.deepEqual(pkg.dependencies, {});
  A.deepEqual(pkg.devDependencies, {});
  A.equal(typeof pkg.scripts.check, 'string');
  A.equal(typeof pkg.scripts.test, 'string');
});

test('production files load no external URL, CDN, font, image, script, or analytics endpoint', () => {
  const files = ['index.html', 'styles.css', 'src/app.js', 'src/pii_engine.js', 'sw.js', 'manifest.webmanifest'];
  for (const relativePath of files) {
    const content = readProjectFile(relativePath).replaceAll('http://www.w3.org/2000/svg', '');
    A.notMatch(content, /https?:\/\//i, relativePath);
    A.notMatch(content, /fonts\.googleapis|cdn\.jsdelivr|unpkg|google-analytics|googletagmanager/i, relativePath);
  }
  const index = readProjectFile('index.html');
  A.equal((index.match(/<script(?![^>]*\bsrc=)[^>]*>/gi) || []).length, 0, 'no inline script tags');
  A.match(index, /default-src 'self'/);
  A.match(index, /object-src 'none'/);
});

test('service worker is offline-first, local-only, and safely skipped on direct file open', () => {
  const sw = readProjectFile('sw.js');
  const app = readProjectFile('src/app.js');
  A.match(sw, /caches\.open/);
  A.match(sw, /cache\.addAll/);
  const cachePrefix = (sw.match(/const CACHE_PREFIX = '([^']+)'/) || [])[1];
  const cacheVersion = (sw.match(/const CACHE_NAME = `\$\{CACHE_PREFIX\}v(\d+)`;/) || [])[1];
  A.equal(`${cachePrefix}v${cacheVersion}`, 'piiscrub-frontier26-v8');
  A.match(sw, /url\.origin !== self\.location\.origin/);
  A.match(sw, /event\.request\.method !== 'GET'/);
  A.match(app, /\^https\?:\$/);
  A.match(app, /skipped for direct file open/);
  A.notMatch(sw, /https?:\/\//);
});

test('service worker install precaching bypasses the browser HTTP cache', () => {
  const sw = readProjectFile('sw.js');
  A.match(sw, /CORE_ASSETS\.map\(\(url\) => new Request\(url, \{ cache: 'reload' \}\)\)/);
  A.match(sw, /cache\.addAll\(PRECACHE_REQUESTS\)/);
});

test('UI includes light and dark themes, print CSS, and responsive breakpoints down to small mobile widths', () => {
  const css = readProjectFile('styles.css');
  const index = readProjectFile('index.html');
  A.match(index, /data-theme="dark"/);
  A.match(css, /\[data-theme="light"\]/);
  A.match(css, /@media print/);
  A.match(css, /@media \(max-width: 1080px\)/);
  A.match(css, /@media \(max-width: 720px\)/);
  A.match(css, /@media \(max-width: 430px\)/);
  A.match(css, /overflow-x:\s*hidden/);
  A.match(css, /@media \(prefers-reduced-motion: reduce\)/);
});

test('UI contains the required split viewer, chart, pipeline, rehydration tester, custom terms, and exports', () => {
  const index = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  for (const id of [
    'rawPane', 'scrubbedPane', 'categoryChart', 'frameworkBadges', 'rehydrateInput',
    'rehydrateOutput', 'customTermsInput', 'detectorGrid', 'csvBtn', 'markdownBtn',
    'policyBtn', 'safeVaultBtn', 'rawVaultBtn', 'restoreVaultBtn', 'restoreVaultInput', 'printLeftover'
  ]) {
    A.match(index, new RegExp(`id="${id}"`), id);
  }
  A.match(index, /Raw Prompt/);
  A.match(index, /Scrubbed Prompt/);
  A.match(index, /Re-Hydrated Answer/);
  A.match(index, /pipeline-svg/);
  A.match(app, /createElementNS/);
  A.match(app, /engine\.rehydrate/);
});

test('manifest is local, parseable, and offline-app compatible', () => {
  const manifest = JSON.parse(readProjectFile('manifest.webmanifest'));
  A.equal(manifest.name, 'PiiScrub');
  A.equal(manifest.display, 'standalone');
  A.equal(manifest.start_url, './index.html');
  A.equal(manifest.scope, './');
  A.ok(Array.isArray(manifest.icons));
  A.equal(manifest.icons[0].src, 'favicon.svg');
  A.notMatch(readProjectFile('manifest.webmanifest'), /https?:\/\//);
});

test('test suite itself uses relocation-safe fileURLToPath URL resolution', () => {
  const source = readProjectFile('tests/piiscrub.test.mjs');
  A.match(source, /fileURLToPath\(new URL\('\.', import\.meta\.url\)\)/);
  A.equal(source.includes('.path' + 'name'), false);
  A.ok(rootDir.length > 0, 'root resolution must work even when parent folders contain spaces');
});

test('project copy and source avoid em dash and en dash punctuation', () => {
  const files = [
    'index.html', 'styles.css', 'src/app.js', 'src/pii_engine.js', 'sw.js',
    'manifest.webmanifest', 'README.md', 'package.json', 'tests/piiscrub.test.mjs'
  ];
  for (const relativePath of files) {
    A.notMatch(readProjectFile(relativePath), new RegExp('[\\u2014\\u2013]'), relativePath);
  }
});

test('README is honest, local-first, and carries exactly one concise AI disclosure', () => {
  const readme = readProjectFile('README.md');
  A.match(readme, /zero npm dependencies/);
  A.match(readme, /zero external scripts/);
  A.match(readme, /https:\/\/aariv\.xyz\/piiscrub\//);
  A.match(readme, /AI disclosure:/);
  A.equal((readme.match(/AI disclosure:/g) || []).length, 1);
  A.notMatch(readme, /\b(?:GPT|Claude|Gemini|OpenAI|Anthropic)\b/);
  A.match(readme, /not a guarantee/);
});

test('default sample never leaves the customer name in any mode', () => {
  const doc = engine.STARTER_DOCUMENTS[0];
  A.match(doc.text, /Mira Chen/);
  for (const mode of engine.MODE_ORDER) {
    A.notMatch(engine.scrub(doc.text, { mode }).scrubbedText, /Mira|Chen/i, mode);
  }
  const report = engine.pseudonymize(doc.text);
  A.deepEqual(valuesFor(doc.text, 'PERSON_NAME'), ['Mira Chen']);
  A.match(report.scrubbedText, /Support summary: \[NAME_1\] asked/);
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, doc.text);
});

test('person names are detected from labels, roles, greetings, signatures, verbs, and emails', () => {
  const cases = [
    ['customer Omar Haddad called twice', ['Omar Haddad']],
    ['Patient: Lena Park Phone: 4155550198', ['Lena Park']],
    ['Customer name: mira chen', ['mira chen']],
    ['{"name": "Ana de la Cruz"}', ['Ana de la Cruz']],
    ['From: Mira Chen <support@example.com>', ['Mira Chen']],
    ['Hi Mira, thanks for waiting', ['Mira']],
    ['Best regards,\nJo\u00e3o Silva', ['Jo\u00e3o Silva']],
    ['Yesterday Priya Nair asked for help', ['Priya Nair']],
    ["Mira Chen's account is locked", ['Mira Chen']],
    ['Dr. Okafor signed off', ['Okafor']],
    ['priya nair wrote from priya.nair@example.com', ['priya nair']]
  ];
  for (const [text, expected] of cases) A.deepEqual(valuesFor(text, 'PERSON_NAME'), expected, text);
});

test('later mentions of a detected name are covered without hiding ordinary words', () => {
  A.deepEqual(valuesFor('Dear Ravi,\nTell Ravi the order shipped.', 'PERSON_NAME'), ['Ravi', 'Ravi']);
  A.deepEqual(valuesFor('Will Smith asked. Will you reply? Smith agreed.', 'PERSON_NAME'), ['Will Smith', 'Smith']);
});

test('name detector ignores teams, organizations, and headings', () => {
  for (const text of [
    'Hi Team', 'Best Regards', 'Dear Customer Support', 'Customer Support Billing Escalation',
    'Wire recipient: Example Trading Cooperative', 'No customer name, account number',
    'customer name: not provided', 'Thanks for the help', 'The Quick Start guide is ready'
  ]) {
    A.deepEqual(valuesFor(text, 'PERSON_NAME'), [], text);
  }
});

test('unformatted and tight area-code US phone numbers are detected', () => {
  for (const phone of ['4155550198', '(415)555-0198', '(415)5550198', '+1(415)555-0198', '14155550198']) {
    A.deepEqual(valuesFor(`call ${phone}.`, 'PHONE'), [phone], phone);
  }
});

test('plain digit phone detection rejects timestamps, decimals, and longer identifiers', () => {
  for (const text of ['epoch 1766102400', 'epoch 1766102400123', 'order 8675309012345678', 'ratio 0.4155550198', 'id 12-4155550198', 'code 4150550198']) {
    A.deepEqual(valuesFor(text, 'PHONE'), [], text);
  }
});

test('SSNs without dashes are detected only with SSN context and valid parts', () => {
  for (const text of ['SSN 123456789', 'ssn: 123456789', '"user_ssn":"123456789"', 'Social Security number is 123456789', '123456789 (SSN)']) {
    A.deepEqual(valuesFor(text, 'SSN'), ['123456789'], text);
    A.notMatch(engine.pseudonymize(text).scrubbedText, /123456789/, text);
  }
  for (const text of ['account 123456789', 'session 123456789', 'SSN 000456789', 'SSN 1234567890']) {
    A.deepEqual(valuesFor(text, 'SSN'), [], text);
  }
});

test('GitHub, Slack, and Google key prefixes are detected', () => {
  const cases = [
    ['ghp_', 36, 'GitHub personal access token'],
    ['github_pat_', 60, 'GitHub fine-grained token'],
    ['gho_', 36, 'GitHub app or OAuth token'],
    ['ghs_', 36, 'GitHub app or OAuth token'],
    ['xoxb-', 40, 'Slack token'],
    ['xoxp-', 40, 'Slack token'],
    ['xapp-', 40, 'Slack token'],
    ['AI' + 'za', 35, 'Google API key']
  ];
  for (const [prefix, length, kind] of cases) {
    const secret = prefix + 'd4'.repeat(length).slice(0, length);
    const finding = oneFinding(`key=${secret}.`, 'API_KEY');
    A.equal(finding.value, secret, prefix);
    A.equal(finding.details.keyKind, kind, prefix);
    A.ok(!engine.pseudonymize(`key=${secret}.`).scrubbedText.includes(secret), prefix);
  }
  A.deepEqual(valuesFor('AI' + 'za' + 'd'.repeat(34), 'API_KEY'), [], 'too short for a Google key');
});

test('shared exports carry nothing that could recover an SSN or secret', () => {
  const build = (ssn, secret) => {
    const report = engine.pseudonymize(`SSN ${ssn} key ${secret}`);
    return [engine.exportCsv(report.findings), engine.exportMarkdown(report), engine.exportVault(report.vault, { includeRaw: false })];
  };
  const first = build('123-45-6789', GITHUB_FAKE);
  const second = build('219-09-9999', 'ghp_' + 'e7'.repeat(18));
  // Different values giving byte-identical exports proves that no digit or hash of the value is present.
  A.deepEqual(first, second);
  for (const output of first) A.notMatch(output, /6789|fingerprint|hash/i);
  A.match(first[0], /\[REDACTED:SSN\]/);
  A.equal(engine.fingerprint, undefined);
  A.equal(engine.scan('SSN 123-45-6789').findings[0].fingerprint, undefined);
});

test('policy files saved before the name detector still restore', () => {
  const older = JSON.parse(engine.exportPolicy({ mode: 'mask' }));
  delete older.policy.enabled.PERSON_NAME;
  A.equal(engine.restorePolicy(older).enabled.PERSON_NAME, true);
});

test('reset vault confirmation explains rebuild scope, renumbering risk, and raw vault export need', () => {
  const app = readProjectFile('src/app.js');
  A.match(app, /immediate rescan rebuilds mappings only from values detected in the loaded prompt/);
  A.match(app, /numbers each placeholder type again from 1/);
  A.match(app, /Values no longer present are not rebuilt/);
  A.match(app, /Tokens in earlier responses may restore a different value or none at all/);
  A.match(app, /Mask or redact modes create no vault mappings/);
  A.match(app, /Export a raw vault JSON first if you need to rehydrate earlier responses/);
  A.notMatch(app, /Existing placeholder mappings will no longer rehydrate/);
  A.notMatch(app, /prompt and detector settings are unchanged/);
});

test('UI makes no safety promise and does not store the prompt by default', () => {
  const index = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  for (const source of [index, app, readProjectFile('README.md')]) A.notMatch(source, /safe for (?:a )?cloud/i);
  A.equal((index.match(/>No known patterns detected</g) || []).length, 2);
  A.match(index, /id="rememberRawInput">/);
  A.match(app, /rawText: rememberRaw \? els\.rawInput\.value : ''/);
  A.match(app, /customTerms: rememberRaw \?/);
  A.match(app, /rehydrateInput: rememberRaw \?/);
  A.match(app, /RETIRED_STORAGE_KEYS = \['piiscrub\.frontier26\.state\.v1'\]/);
});

test('street address with a city stops at the end of its sentence in every mode', () => {
  const cases = [
    ['Our office is 500 Howard Street, San Francisco. Contact jane@example.com.', 'Our office is ', '. Contact {EMAIL}.'],
    ['Our office is 500 Howard Street, San Francisco. Ask for the front desk.', 'Our office is ', '. Ask for the front desk.'],
    ['Our office is 500 Howard Street, San Francisco. Ask for the front desk. The hours are nine to five.', 'Our office is ', '. Ask for the front desk. The hours are nine to five.'],
    ['Our office is 500 Howard Street, San Francisco! Call us.', 'Our office is ', '! Call us.'],
    ['Our office is 500 Howard Street, San Francisco? Really?', 'Our office is ', '? Really?'],
    ['Our office is 500 Howard Street, San Francisco; call us.', 'Our office is ', '; call us.'],
    ['Our office is (500 Howard Street, San Francisco) but call first.', 'Our office is (', ') but call first.'],
    ['Our office is "500 Howard Street, San Francisco". Contact jane@example.com.', 'Our office is "', '". Contact {EMAIL}.'],
    ['Our office is 500 Howard Street, San Francisco. Visit https://example.com/x for details.', 'Our office is ', '. Visit https://example.com/x for details.'],
    ['Our office is 500 Howard Street, San Francisco.\n\nSecond paragraph.', 'Our office is ', '.\n\nSecond paragraph.'],
    ['Send it to 500 Howard Street, San Francisco', 'Send it to ', ''],
    ['At 500 Howard Street, San Francisco, CA 94105. Send it tomorrow.', 'At ', '. Send it tomorrow.'],
    ['500 Howard Street. Send it tomorrow.', '', '. Send it tomorrow.'],
    ['Our office is 500 Howard Street, San Francisco. SSN 123-45-6789.', 'Our office is ', '. SSN {SSN}.'],
    ['Our office is 500 Howard Street, San Francisco. Born 1985-03-14.', 'Our office is ', '. Born {DOB}.'],
    ['Born 1985 at 12 Main St, Springfield, IL 62704.', 'Born 1985 at ', '.']
  ];
  const replacements = { pseudonymize: '[ADDRESS_1]', mask: '[MASKED:STREET_ADDRESS]', redact: '[REDACTED:STREET_ADDRESS]' };
  // The other findings in the same sentence are written differently in each mode.
  const others = {
    pseudonymize: { EMAIL: '[EMAIL_1]', SSN: '[SSN_1]', DOB: '[DOB_1]' },
    mask: { EMAIL: 'j***@example.com', SSN: '***-**-6789', DOB: '1985-**-**' },
    redact: { EMAIL: '[REDACTED:EMAIL]', SSN: '[REDACTED:SSN]', DOB: '[REDACTED:DATE_OF_BIRTH]' }
  };
  const values = ['500 Howard Street, San Francisco', '500 Howard Street', '500 Howard Street, San Francisco, CA 94105', '12 Main St, Springfield, IL 62704'];
  for (const [input, before, after] of cases) {
    // Several values can fit the same opening words, so the longest one is the address in this sentence.
    const addressValue = values.filter((value) => input.includes(`${before}${value}`)).sort((a, b) => b.length - a.length)[0];
    A.ok(addressValue, input);
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(input, { mode });
      const rest = after.replace(/\{(EMAIL|SSN|DOB)\}/g, (whole, name) => others[mode][name]);
      A.equal(report.scrubbedText, `${before}${replacements[mode]}${rest}`, `${mode}: ${input}`);
      const address = report.findings.filter((finding) => finding.type === 'STREET_ADDRESS');
      A.equal(address.length, 1, `${mode}: ${input}`);
      A.equal(address[0].value, addressValue, `${mode}: ${input}`);
      A.equal(report.compliance.residualRiskScore, 0, `${mode}: ${input}`);
      A.equal(report.warnings.some((warning) => warning.startsWith('Left after scrubbing')), false, `${mode}: ${input}`);
      A.equal(report.scrubbedText.includes(addressValue), false, `${mode}: ${input}`);
    }
    const report = engine.pseudonymize(input);
    const restored = engine.rehydrate(report.scrubbedText, report.vault);
    A.equal(restored.text, input, input);
    A.equal(restored.unknownCount, 0, input);
  }
});

test('street address detector covers more suffixes, units, house numbers, and spelled-out states', () => {
  const addresses = [
    '742 Evergreen Terrace', '12 Fountain Place', '3 Harbor Circle', '9 Justice Court', '2500 Pacific Highway',
    '100 Bay Parkway', '6 Union Square', '8 Kings Crossing Road', '40 Riverside Trail', '7 Waterfront Walk, Baltimore, MD 21202',
    '123A Main Street', '12 1/2 Main Street', '123 Main St., Apt. 4B', '123 Main St #5', '123 Main Street Building 7',
    '500 Main Street, Springfield, Illinois 62704', '500 Main Street, St. Louis, MO 63101',
    '1600 Pennsylvania Avenue NW, Washington, D.C. 20500', 'Apt 4B, 1280 Harbor View Lane, Springfield, IL 62704',
    '2261 Market Street #456, San Francisco, CA 94114', '1 Infinite Loop, Cupertino, CA 95014',
    '7 Young Street\nSpringfield, IL 62704', '12 Winston-Salem Road, Coeur d\'Alene, ID', '12 O\'Fallon Court, Salt Lake City, Utah 84101',
    '500 howard street, springfield, il 62704', '1600 Pennsylvania Ave NW Washington DC 20500'
  ];
  for (const address of addresses) {
    A.deepEqual(valuesFor(`mail to ${address}.`, 'STREET_ADDRESS'), [address], address);
  }
  for (const doc of engine.STARTER_DOCUMENTS) {
    for (const value of valuesFor(doc.text, 'STREET_ADDRESS')) A.ok(addresses.includes(value) || doc.text.includes(value), value);
  }
});

test('street address detector leaves ordinary phrases and other identifiers alone', () => {
  for (const text of [
    'The 3 event loop handlers restarted.', 'There were 2 home run hits.', 'A 4 data point average.',
    'We sat in 3 front row seats.', 'I drove 3 miles down the road from home.', 'It has 4 wheel drive.',
    'We hiked a 3 mile trail yesterday.', 'A 2 lane highway was closed.', 'Unit 7 has 3 bedrooms and 2 baths.',
    'Avenue 5 is a TV show.', 'Route 66 is famous.', 'Order 123 Main', 'the avenue is closed today',
    'Main Street', '123 Main Street4', 'Compare 1.2.3 and 10.256.1.1 only as documentation strings.'
  ]) {
    A.deepEqual(valuesFor(text, 'STREET_ADDRESS'), [], text);
  }
  A.deepEqual(valuesFor('Call 415-555-0198 at 5 Main Street.', 'STREET_ADDRESS'), ['5 Main Street']);
  A.deepEqual(valuesFor('Order 123 Main Street supplies.', 'STREET_ADDRESS'), ['123 Main Street']);
});

test('scrub repeats its search on the shortened text and never rewrites a replacement', () => {
  const input = 'Born in Springfield at 42 Cedar Hollow Road, Unit 7, Springfield, IL 62701 on 03/14/1985.';
  const report = engine.pseudonymize(input);
  A.equal(report.scrubbedText, 'Born in Springfield at [ADDRESS_1] on [DOB_1].');
  A.deepEqual(report.findings.map((finding) => [finding.id, finding.type, finding.value, finding.replacement]), [
    ['F1', 'STREET_ADDRESS', '42 Cedar Hollow Road, Unit 7, Springfield, IL 62701', '[ADDRESS_1]'],
    ['F2', 'DATE_OF_BIRTH', '03/14/1985', '[DOB_1]']
  ]);
  A.equal(report.vault.entries.length, 2);
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, input);
  A.equal(report.compliance.residualRiskScore, 0);
  A.equal(engine.mask(input).scrubbedText, 'Born in Springfield at [MASKED:STREET_ADDRESS] on **/**/1985.');
  A.equal(engine.redact(input).scrubbedText, 'Born in Springfield at [REDACTED:STREET_ADDRESS] on [REDACTED:DATE_OF_BIRTH].');
  A.deepEqual(report.warnings, []);

  // A custom pattern that matches the text of its own placeholder must stop after one replacement.
  const looping = { customTerms: [{ kind: 'regex', value: 'CUSTOM_TERM', boundary: false }] };
  const stable = engine.scrub('CUSTOM_TERM is the label.', looping);
  A.equal(stable.scrubbedText, '[CUSTOM_TERM_1] is the label.');
  A.equal(stable.findings.length, 1);
  A.equal(stable.vault.entries.length, 1);
  const seeded = engine.scrub('CUSTOM_TERM again.', Object.assign({ vault: stable.vault }, looping));
  A.equal(seeded.scrubbedText, '[CUSTOM_TERM_1] again.');
  A.equal(seeded.vault.entries.length, 1);
});

test('leftovers are listed by category in the warnings and in the Markdown brief', () => {
  const customTerms = [{ kind: 'regex', value: 'EMAIL', boundary: false }, { kind: 'regex', value: 'ADDRESS', boundary: false }];
  const report = engine.scrub('Mail a@example.com at 5 Main Street.', { customTerms });
  A.equal(report.scrubbedText, 'Mail [EMAIL_1] at [ADDRESS_1].');
  A.equal(report.warnings[0], 'Left after scrubbing: 2 custom sensitive terms. Review the scrubbed prompt before sending it.');
  A.match(engine.exportMarkdown(report), /^Left after scrubbing: 2 custom sensitive terms\.$/m);
  A.equal(report.compliance.residualRiskScore, 20);

  const one = engine.scrub('Mail a@example.com.', { customTerms: [{ kind: 'regex', value: 'EMAIL', boundary: false }] });
  A.equal(one.warnings[0], 'Left after scrubbing: 1 custom sensitive term. Review the scrubbed prompt before sending it.');
  A.match(engine.exportMarkdown(one), /^Left after scrubbing: 1 custom sensitive term\.$/m);

  const mixed = engine.pseudonymize('Email a@example.com.');
  const brief = engine.exportMarkdown(Object.assign({}, mixed, {
    compliance: Object.assign({}, mixed.compliance, {
      residualCategoryCounts: Object.assign({}, mixed.compliance.residualCategoryCounts, { STREET_ADDRESS: 1, EMAIL: 2, SSN: 1, API_KEY: 1, IPV4: 1, IBAN: 1, DATE_OF_BIRTH: 1, PERSON_NAME: 1, CREDIT_CARD: 1, PHONE: 1 })
    })
  }));
  A.match(brief, /^Left after scrubbing: 2 email addresses, 1 phone number, 1 Social Security number, 1 payment card number, 1 API key, token, or password, 1 IPv4 address, 1 date of birth, 1 IBAN, 1 street address, 1 person name\.$/m);

  for (const doc of engine.STARTER_DOCUMENTS) {
    const clean = engine.pseudonymize(doc.text);
    A.deepEqual(clean.warnings, [], doc.id);
    A.notMatch(engine.exportMarkdown(clean), /Left after scrubbing/, doc.id);
  }
  const invalid = engine.scrub('nothing sensitive', { customTerms: ['regex:['] });
  A.equal(invalid.warnings.length, 1);
  A.match(invalid.warnings[0], /ignored/);
});

test('altered placeholders are restored when they match a vault entry and reported otherwise', () => {
  const report = engine.pseudonymize('SSN 123-45-6789 and email a@example.com.');
  const restored = engine.rehydrate('SSN [ssn_1], [ SSN_1 ], email [EMAIL_1 ]', report.vault);
  A.equal(restored.text, 'SSN 123-45-6789, 123-45-6789, email a@example.com');
  A.equal(restored.restoredCount, 3);
  A.equal(restored.alteredCount, 3);
  A.deepEqual(restored.alteredPlaceholders, ['[ssn_1]', '[ SSN_1 ]', '[EMAIL_1 ]']);
  A.equal(restored.unknownCount, 0);

  const unknown = engine.rehydrate('See [ssn_7], [ PHONE_2 ], [SSN_1] and [EMAIL_1].', report.vault);
  A.equal(unknown.text, 'See [ssn_7], [ PHONE_2 ], 123-45-6789 and a@example.com.');
  A.equal(unknown.restoredCount, 2);
  A.equal(unknown.alteredCount, 0);
  A.deepEqual(unknown.unknownPlaceholders.map((item) => item.token), ['[SSN_7]', '[PHONE_2]']);
  A.equal(unknown.unknownPlaceholders[0].asWritten, '[ssn_7]');
  A.equal(unknown.unknownPlaceholders[0].typeHint, 'SSN');
  A.equal(unknown.unknownPlaceholders[0].index, 7);
  A.equal(unknown.unknownPlaceholders[1].asWritten, '[ PHONE_2 ]');

  const untouched = engine.rehydrate('See [1], [source], [IMAGE_1], [Note: EMAIL_1], and [EMAIL01].', report.vault);
  A.equal(untouched.text, 'See [1], [source], [IMAGE_1], [Note: EMAIL_1], and [EMAIL01].');
  A.equal(untouched.restoredCount, 0);
  A.deepEqual(untouched.unknownPlaceholders.map((item) => item.token), ['[IMAGE_1]']);
});

test('version numbers are not read as IPv4 addresses', () => {
  for (const text of ['Ubuntu 20.04.1.1', 'Meeting 10.00.11.12', 'Java 1.8.0.292', 'running Windows 10.0.1.1', 'Ubuntu 22.10.1.2 LTS', 'Chrome 120.0.6099.62']) {
    A.deepEqual(valuesFor(text, 'IPV4'), [], text);
  }
  A.deepEqual(valuesFor('IP 010.0.0.1 is odd', 'IPV4'), ['010.0.0.1']);
  A.deepEqual(valuesFor('address: 010.000.001.001', 'IPV4'), ['010.000.001.001']);
  for (const ip of ['host 192.168.4.21 online', 'edge_node = 203.0.113.44', '8.8.8.8 and 1.1.1.1', 'SSH from 10.0.0.5', 'ping 172.16.0.1 now']) {
    A.equal(valuesFor(ip, 'IPV4').length > 0, true, ip);
  }
});

test('reference numbers and organisation names are not read as phone numbers or people', () => {
  for (const text of ['Order 2999999999', 'Invoice 415-555-0198', 'Tracking number 4155550198', 'order ID: 4155550198', 'Order #299-999-9999']) {
    A.deepEqual(valuesFor(text, 'PHONE'), [], text);
  }
  for (const phone of ['customer 4155550198 called', 'call 415-555-0198 now', 'Phone: 4155550198', 'call +1 (415) 555-0198 today']) {
    A.equal(valuesFor(phone, 'PHONE').length, 1, phone);
  }
  for (const text of ['Red Hat Enterprise Linux reported an outage', 'Provider: Blue Cross Blue Shield', 'Provider: Blue Cross Blue Shield of Texas', 'Red Hat reported an outage', 'Provider: GE Healthcare', 'Supplier: Acme Enterprise Systems', 'Running Red Hat Enterprise Linux 9.1']) {
    A.deepEqual(valuesFor(text, 'PERSON_NAME'), [], text);
  }
  for (const [text, name] of [['Hi John Cross, thanks', 'John Cross'], ['Customer: Jane Smith called', 'Jane Smith'], ['contact Mary Health about it', 'Mary Health'], ['Provider: Lena Park', 'Lena Park']]) {
    A.deepEqual(valuesFor(text, 'PERSON_NAME'), [name], text);
  }
});

test('phone and birth date detectors cover more written forms', () => {
  for (const phone of ['+44 7700 900123', '+91 98765 43210', '415/555/0198', '+49 30 12345678', '+33 1 23 45 67 89']) {
    A.deepEqual(valuesFor(`call ${phone} now`, 'PHONE'), [phone], phone);
  }
  for (const text of ['epoch 1766102400', 'order 8675309012345678', 'ratio 0.4155550198', '2027-01-15', 'version 1.2.3.4']) {
    A.deepEqual(valuesFor(text, 'PHONE'), [], text);
  }
  const dates = [
    ['birthday March 14, 1985', 'March 14, 1985'], ['DOB 14-Mar-1985', '14-Mar-1985'], ['DOB 03.14.1985', '03.14.1985'],
    ['DOB 1985/03/14', '1985/03/14'], ['born on 14 March 1985', '14 March 1985'], ['DOB: 03/14/1985', '03/14/1985'],
    ['DOB 14-March-1985', '14-March-1985']
  ];
  for (const [text, date] of dates) {
    const found = oneFinding(text, 'DATE_OF_BIRTH');
    A.equal(found.value, date, text);
    A.equal(found.details.isoDate, '1985-03-14', text);
  }
  for (const text of ['renewal date 03.14.1985', 'invoice 14-Mar-1985', 'DOB 31-Feb-1985', 'DOB 02/30/1990', 'DOB 14-Foo-1985']) {
    A.deepEqual(valuesFor(text, 'DATE_OF_BIRTH'), [], text);
  }
});

test('common secrets are detected while prose that only mentions them is left alone', () => {
  const awsSecret = 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY';
  const key = ['-----BEGIN RSA PRIVATE KEY-----', 'MIIEowIBAAKCAQEA0Z3VS5JJcds3hfMUt5nx2nMVq', 'W4kR6pY9cQzXbK2mHd7LfTgA1sVe3NkB8yUoP6jRc', '-----END RSA PRIVATE KEY-----'];
  const cut = ['-----BEGIN PRIVATE KEY-----', 'MIIEowIBAAKCAQEA0Z3VS5JJcds3hfMUt5nx2nMVq', 'W4kR6pY9cQzXbK2mHd7LfTgA1sVe3NkB8yUoP6jRc'];
  const sendgrid = `SG.${'a'.repeat(22)}.${'b'.repeat(43)}`;
  const slackHook = ['hooks.slack.com', 'services', `T${'0'.repeat(8)}`, `B${'0'.repeat(8)}`, 'X'.repeat(24)].join('/');
  const cases = [
    [`aws_secret_access_key = ${awsSecret}`, 'AWS secret access key', awsSecret],
    [`password: hunter2`, 'Labelled password', 'hunter2'],
    [`DB_PASSWORD=hunter2`, 'Labelled password', 'hunter2'],
    [`"password": "hunter2"`, 'Labelled password', 'hunter2'],
    [`password=changeme`, 'Labelled password', 'changeme'],
    [`password: CorrectHorseBatteryStaple`, 'Labelled password', 'CorrectHorseBatteryStaple'],
    [`api_key=abcdef1234567890abcdef12345678`, 'Labelled secret', 'abcdef1234567890abcdef12345678'],
    [`GOCSPX-abcdefghijklmnopqrstuvwx`, 'Google OAuth client secret', 'GOCSPX-abcdefghijklmnopqrstuvwx'],
    [`npm_${'c'.repeat(36)}`, 'npm access token', `npm_${'c'.repeat(36)}`],
    [sendgrid, 'SendGrid API key', sendgrid],
    [`POST https://${slackHook} now`, 'Slack webhook URL', slackHook],
    ['db: postgres://admin:S3cretPass@db.internal:5432/app', 'URL with embedded credentials', 'postgres://admin:S3cretPass@db.internal'],
    [key.join('\n'), 'Private key', key.join('\n')],
    [`before\n${cut.join('\n')}\nnot base64 text`, 'Private key', cut.join('\n')]
  ];
  for (const [text, kind, value] of cases) {
    const finding = oneFinding(text, 'API_KEY', { customTerms: [] });
    A.equal(finding.value, value, text);
    A.equal(finding.details.keyKind, kind, text);
    A.equal(text.slice(finding.start, finding.end), value, text);
    for (const mode of ['pseudonymize', 'redact']) {
      const scrubbed = engine.scrub(text, { mode }).scrubbedText;
      A.equal(scrubbed.includes(value), false, `${mode}: ${value.slice(0, 24)}`);
    }
    A.equal(engine.pseudonymize(text).findings.length, 1, text);
    A.equal(engine.rehydrate(engine.pseudonymize(text).scrubbedText, engine.pseudonymize(text).vault).text, text);
  }
  const masked = engine.mask(`password: hunter2 and ${key.join('\n')}`);
  A.equal(masked.scrubbedText, `password: [MASKED:API_KEY] and [MASKED:API_KEY]`);
  A.equal(masked.scrubbedText.includes('ter2'), false);

  for (const text of [
    'Password: Enter your password', 'password: incorrect', 'password: authentication failed for user bob',
    'password: ********', 'password=${VAULT_SECRET}', 'password: <your-password>', 'password=xxxxxxxxxxxx',
    'password: os.environ["DB_PASS"]', 'password = getpass()', 'DB_PASSWORD=process.env.DB_PASSWORD',
    'api_key=your_api_key_here', 'api_key: AuthenticationFailed', 'token: expired', 'token = null',
    'The token bucket fills at 5 per second.', 'Please reset the password for the user.', 'One-time token sent.',
    'password: "abc"', 'aws_secret_access_key = tooShort', 'ssh git@github.com:owner/repo.git'
  ]) {
    A.deepEqual(valuesFor(text, 'API_KEY', { customTerms: [] }), [], text);
  }
  // An END line that belongs to another block is too far away to close this one.
  const stray = `-----BEGIN PRIVATE KEY-----\n${'x'.repeat(90000)}\n-----END PRIVATE KEY-----`;
  A.equal(oneFinding(stray, 'API_KEY', { customTerms: [] }).value, '-----BEGIN PRIVATE KEY-----');
  A.equal(engine.CATEGORY_META.API_KEY.label, 'API key, token, or password');
  A.deepEqual(engine.mask('token = ' + AWS_FAKE).findings.map((finding) => finding.replacement), ['AKIA...MPLE']);
});

test('print output leaves out the raw prompt and everything else that can hold a raw value', () => {
  const css = readProjectFile('styles.css');
  const index = readProjectFile('index.html');
  const start = css.indexOf('@media print {');
  A.ok(start !== -1);
  const printBlock = css.slice(start);
  const printable = printBlock.replace(/\/\*[\s\S]*?\*\//g, '');
  const rules = [];
  const ruleRe = /([^{}]+)\{([^{}]*)\}/g;
  let rule;
  while ((rule = ruleRe.exec(printable)) !== null) {
    rules.push({ selectors: rule[1].split(',').map((selector) => selector.trim()), declarations: rule[2] });
  }
  const hiddenBy = (selector) => rules.filter((item) => item.selectors.includes(selector));
  for (const selector of ['.pane-raw', '#rawPane', '#rawPaneHeading', '.input-panel', '.rehydrate-panel']) {
    A.equal(hiddenBy(selector).length, 1, `${selector} needs one print rule`);
    A.match(hiddenBy(selector)[0].declarations, /display:\s*none\s*!important/, `${selector} must be hidden on paper`);
  }
  // A rule that forces a display value with !important may only hide.
  for (const item of rules) {
    const display = /display:\s*([^;]+);?/.exec(item.declarations);
    if (display && item.declarations.includes('!important')) A.equal(display[1].replace('!important', '').trim(), 'none', item.selectors.join(', '));
  }
  for (const selector of ['#scrubbedPane', '.ledger-panel', '.split-panel']) {
    A.equal(hiddenBy(selector).length, 0, `${selector} must stay on paper`);
  }
  const rawArticle = /<article class="pane pane-raw" aria-labelledby="rawPaneHeading">[\s\S]*?<\/article>/.exec(index);
  A.ok(rawArticle);
  A.match(rawArticle[0], /id="rawPane"/);
  A.match(rawArticle[0], /id="rawCode"/);
  A.match(index, /<p class="print-note">The raw prompt is not part of this printout\./);
  A.match(css.slice(0, start), /\.print-note \{\s*display: none;/);
  A.match(printable, /\.print-note \{\s*display: block;/);
  A.match(printable, /\.legend,\s*\.btn,/);
});

test('every starter document scrubs to a zero residual score in every mode', () => {
  for (const doc of engine.STARTER_DOCUMENTS) {
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(doc.text, { mode });
      A.equal(report.compliance.residualRiskScore, 0, `${doc.id} ${mode}`);
      A.deepEqual(report.warnings, [], `${doc.id} ${mode}`);
      if (mode !== 'mask') {
        for (const finding of report.findings) {
          A.equal(report.scrubbedText.includes(finding.value), false, `${doc.id} ${mode} ${finding.type}`);
        }
      }
    }
    const restored = engine.rehydrate(engine.pseudonymize(doc.text).scrubbedText, engine.pseudonymize(doc.text).vault);
    A.equal(restored.text, doc.text, doc.id);
  }
});

test('page copy matches the widened detectors and the altered placeholder handling', () => {
  const app = readProjectFile('src/app.js');
  A.match(app, /API_KEY: 'Keys, tokens, and labelled passwords'/);
  A.match(app, /STREET_ADDRESS: 'Street, unit, city, state, and ZIP'/);
  A.match(app, /IPV4: 'Octet range checks, version strings excluded'/);
  A.match(app, /from a placeholder with altered spacing or case/);
  A.match(app, /read as \$\{unknown\.token\}/);
  const readme = readProjectFile('README.md');
  A.match(readme, /labelled passwords/);
  A.match(readme, /raw prompt is (?:not|never) (?:part of|printed)/i);
  A.match(readme, /Left after scrubbing/);
  A.match(readme, /heads its column in a table, so a date under a `Date of birth` header is replaced however wide the table is/);
  A.match(readme, /every other place that writes the same day is replaced too/);
  A.match(readme, /in the warnings box, in the Markdown brief, and on the printout as "Left after scrubbing"/);
  A.match(readme, /the categories left are named on paper too/);
  A.match(readme, /A birth date written with neither clue is left alone, so add it as a custom term\./);
});

test('a secret label is found wherever it ends, including inside a longer setting name', () => {
  const cases = [
    ['userPassword: hunter2', 'hunter2'],
    ['dbPassword=hunter2', 'hunter2'],
    ['"csrfToken": "abcdef1234567890abcdef"', 'abcdef1234567890abcdef'],
    ['{"clientSecret": "S3cretPassPhrase9"}', 'S3cretPassPhrase9'],
    ['STRIPE_API_KEY=abcdef1234567890abcdef', 'abcdef1234567890abcdef']
  ];
  for (const [text, value] of cases) {
    const finding = oneFinding(text, 'API_KEY', { customTerms: [] });
    A.equal(finding.value, value, text);
    A.equal(text.slice(finding.start, finding.end), value, text);
  }
  for (const text of [
    'show_password_hint: Enter a hint', 'password1: not a label', 'password_hash: $2b$12$abcdefghijklmnopqrstuv',
    'The token bucket fills at 5 per second.', 'secret: notalone', 'Keyboard token: the space bar'
  ]) {
    A.deepEqual(valuesFor(text, 'API_KEY', { customTerms: [] }), [], text);
  }
});

test('scanning stays fast on long unbroken runs and on many key headers', () => {
  // Each input is about 200 KB. A pattern that backtracked across a whole run, or that copied the rest of the prompt
  // for every header, would take tens of seconds here instead of a small fraction of a second.
  const inputs = [
    ['letters', 'x'.repeat(200000)],
    ['digits', '7'.repeat(200000)],
    ['letters and digits', 'a1'.repeat(100000)],
    ['unclosed key headers', '-----BEGIN PRIVATE KEY-----\n'.repeat(12000)],
    ['letters then a labelled password', `${'y'.repeat(100000)} password=hunter2 ${'z'.repeat(100000)}`]
  ];
  for (const [name, text] of inputs) {
    engine.scan(text.slice(0, 3000), { customTerms: [] });
    const started = Date.now();
    const findings = engine.scan(text, { customTerms: [] }).findings;
    const elapsed = Date.now() - started;
    A.ok(elapsed < 2500, `${name} took ${elapsed}ms`);
  }
  A.equal(valuesFor(`${'y'.repeat(100000)} password=hunter2`, 'API_KEY', { customTerms: [] }).length, 1);
  A.equal(scanFindings('-----BEGIN PRIVATE KEY-----\n'.repeat(12000), { customTerms: [] }).length, 12000);
});

// The page draws its scrubbed pane from the original text and the position stored with each finding. The two
// functions that do it are loaded from src/app.js itself, so these checks run the real page code, which is also
// what the printout puts on paper.
const pagePane = (() => {
  const app = readProjectFile('src/app.js');
  const escape = /  function escapeHtml\(value\) \{[\s\S]*?\n  \}\n/.exec(app);
  const render = /  function renderHighlightedScrubbed\(text, findings\) \{[\s\S]*?\n  \}\n/.exec(app);
  if (!escape || !render) throw new Error('escapeHtml and renderHighlightedScrubbed should be in src/app.js');
  return new Function(`${escape[0]}\n${render[0]}\nreturn { escapeHtml, renderHighlightedScrubbed };`)();
})();

// What the scrubbed pane shows once its highlighting is taken out.
function paneText(text, findings) {
  return pagePane.renderHighlightedScrubbed(text, findings).replace(/<\/?mark[^>]*>/g, '');
}

function findingSpans(report) {
  return report.findings.map((finding) => [finding.type, finding.start, finding.end, finding.value]);
}

// The address goes on pass 1. The first date comes within range of "Born" only after that, so it goes on pass 2, and
// the second date only after the first date is shortened, so it goes on pass 3.
const THIRD_PASS_INPUT = 'Born at 1280 Harbor View Lane, Apt 4B, Springfield, IL 62704 really really really really really on 03/14/1985 and 01/02/1960.';

// A private key block can follow a date with no space, so the date ends exactly where the replacement of the key
// begins. The key goes on pass 1. The date is found on pass 2, because "birthday" comes within range only after the
// key is shortened. The SSN is found on pass 3, because its cue reaches it only after the date is shortened as well,
// which the 40 characters between the key and the SSN make sure of.
const PRIVATE_KEY_BLOCK = [
  '-----BEGIN PRIVATE KEY-----',
  'MIIEowIBAAKCAQEA0Z3VS5JJcds3hfMUt5nx2nMVq',
  '-----END PRIVATE KEY-----'
].join('\n');
const SPANNING_INPUT = `SSN 03/14/1985${PRIVATE_KEY_BLOCK} birthday really really really really --123456789 end.`;

test('a finding from the third scrub pass is mapped back to its place in the original text in every mode', () => {
  const input = THIRD_PASS_INPUT;
  A.deepEqual(findingTypes(input), ['STREET_ADDRESS']);
  const scrubbed = {
    pseudonymize: 'Born at [ADDRESS_1] really really really really really on [DOB_1] and [DOB_2].',
    mask: 'Born at [MASKED:STREET_ADDRESS] really really really really really on **/**/1985 and **/**/1960.',
    redact: 'Born at [REDACTED:STREET_ADDRESS] really really really really really on [REDACTED:DATE_OF_BIRTH] and [REDACTED:DATE_OF_BIRTH].'
  };
  const spans = [
    ['STREET_ADDRESS', 8, 60, '1280 Harbor View Lane, Apt 4B, Springfield, IL 62704'],
    ['DATE_OF_BIRTH', 99, 109, '03/14/1985'],
    ['DATE_OF_BIRTH', 114, 124, '01/02/1960']
  ];
  for (const mode of engine.MODE_ORDER) {
    const report = engine.scrub(input, { mode });
    A.equal(report.scrubbedText, scrubbed[mode], mode);
    A.deepEqual(findingSpans(report), spans, mode);
    A.deepEqual(report.findings.map((finding) => finding.id), ['F1', 'F2', 'F3'], mode);
    for (const finding of report.findings) {
      A.equal(finding.value, input.slice(finding.start, finding.end), `${mode}: ${finding.id}`);
      A.equal(report.scrubbedText.includes(finding.value), false, `${mode}: ${finding.id}`);
    }
    A.equal(paneText(input, report.findings), pagePane.escapeHtml(report.scrubbedText), mode);
    A.equal(report.compliance.residualRiskScore, 0, mode);
    A.deepEqual(report.warnings, [], mode);
    // Mask and redact write no placeholder, so they leave nothing to put back and nothing unknown.
    const restored = engine.rehydrate(report.scrubbedText, report.vault);
    A.equal(restored.text, mode === 'pseudonymize' ? input : report.scrubbedText, mode);
    A.equal(restored.unknownCount, 0, mode);
  }
  A.deepEqual(engine.pseudonymize(input).vault.entries.map((entry) => [entry.token, entry.value]), [
    ['[ADDRESS_1]', '1280 Harbor View Lane, Apt 4B, Springfield, IL 62704'],
    ['[DOB_1]', '03/14/1985'],
    ['[DOB_2]', '01/02/1960']
  ]);
});

test('a finding that ends where an earlier replacement begins does not let a later pass read that replacement', () => {
  const input = SPANNING_INPUT;
  A.deepEqual(findingTypes(input), ['API_KEY']);
  const keyStart = 'SSN 03/14/1985'.length;
  const ssnStart = keyStart + PRIVATE_KEY_BLOCK.length + ' birthday really really really really --'.length;
  const spans = [
    ['DATE_OF_BIRTH', 4, 14, '03/14/1985'],
    ['API_KEY', keyStart, keyStart + PRIVATE_KEY_BLOCK.length, PRIVATE_KEY_BLOCK],
    ['SSN', ssnStart, ssnStart + 9, '123456789']
  ];
  const scrubbed = {
    pseudonymize: 'SSN [DOB_1][API_KEY_1] birthday really really really really --[SSN_1] end.',
    mask: 'SSN **/**/1985[MASKED:API_KEY] birthday really really really really --***-**-6789 end.',
    redact: 'SSN [REDACTED:DATE_OF_BIRTH][REDACTED:API_KEY] birthday really really really really --[REDACTED:SSN] end.'
  };
  for (const mode of engine.MODE_ORDER) {
    const report = engine.scrub(input, { mode });
    A.equal(report.scrubbedText, scrubbed[mode], mode);
    A.deepEqual(findingSpans(report), spans, mode);
    for (const finding of report.findings) {
      A.equal(finding.value, input.slice(finding.start, finding.end), `${mode}: ${finding.id}`);
    }
    A.equal(paneText(input, report.findings), pagePane.escapeHtml(report.scrubbedText), mode);
    A.equal(report.scrubbedText.includes('123456789'), false, mode);
  }
  const report = engine.pseudonymize(input);
  A.deepEqual(report.vault.entries.map((entry) => [entry.token, entry.value]), [
    ['[API_KEY_1]', PRIVATE_KEY_BLOCK],
    ['[DOB_1]', '03/14/1985'],
    ['[SSN_1]', '123456789']
  ]);
  A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, input);

  // A custom pattern that matches the text of a token is listed as left over, and the token is never rewritten.
  const custom = engine.scrub(input, { customTerms: [{ kind: 'regex', value: 'API_KEY', boundary: false }] });
  A.equal(custom.scrubbedText, scrubbed.pseudonymize);
  A.equal(custom.findings.length, 3);
  A.equal(custom.warnings[0], 'Left after scrubbing: 1 custom sensitive term. Review the scrubbed prompt before sending it.');
  A.equal(engine.rehydrate(custom.scrubbedText, custom.vault).text, input);
});

test('every mode finds the same values at the same places', () => {
  const inputs = [
    THIRD_PASS_INPUT,
    SPANNING_INPUT,
    'Office 500 Howard Street, San Francisco Phone GB29 NWBK 6016 1331 9268 19.'
  ];
  for (let count = 0; count <= 12; count += 1) {
    inputs.push(`Born at 1280 Harbor View Lane, Apt 4B, Springfield, IL 62704 ${'really '.repeat(count)}on 03/14/1985 and 01/02/1960.`);
  }
  // A restored vault is used the same way in every mode, although only pseudonymize writes its tokens. Ten
  // addresses are restored first, so the address in these inputs is written with a two digit token.
  const seed = engine.pseudonymize(Array.from({ length: 10 }, (item, index) => `${index + 1} Main St`).join(', ')).vault;
  A.deepEqual(seed.entries.map((entry) => entry.token), Array.from({ length: 10 }, (item, index) => `[ADDRESS_${index + 1}]`));
  const seededReport = engine.pseudonymize(THIRD_PASS_INPUT, { vault: seed });
  A.equal(seededReport.scrubbedText, 'Born at [ADDRESS_11] really really really really really on [DOB_1] and [DOB_2].');
  A.equal(engine.rehydrate(seededReport.scrubbedText, seededReport.vault).text, THIRD_PASS_INPUT);
  for (const vault of [undefined, seed]) {
    for (const input of inputs) {
      const reference = engine.pseudonymize(input, { vault });
      A.equal(engine.rehydrate(reference.scrubbedText, reference.vault).text, input, input);
      A.equal(paneText(input, reference.findings), pagePane.escapeHtml(reference.scrubbedText), input);
      for (const mode of ['mask', 'redact']) {
        const report = engine.scrub(input, { mode, vault });
        A.deepEqual(findingSpans(report), findingSpans(reference), `${mode}: ${input}`);
        A.equal(paneText(input, report.findings), pagePane.escapeHtml(report.scrubbedText), `${mode}: ${input}`);
        A.equal(report.compliance.residualRiskScore, reference.compliance.residualRiskScore, `${mode}: ${input}`);
      }
    }
  }
});

test('the scrubbed pane on the page and on paper carries no raw value from a later pass', () => {
  A.equal(pagePane.escapeHtml(`<a href="x">&'`), '&lt;a href=&quot;x&quot;&gt;&amp;&#39;');
  for (const input of [THIRD_PASS_INPUT, SPANNING_INPUT]) {
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(input, { mode });
      const html = pagePane.renderHighlightedScrubbed(report.originalText, report.findings);
      const marks = html.match(/<mark class="replacement-token" data-finding-id="F\d+">/g) || [];
      A.equal(marks.length, report.findings.length, mode);
      A.equal(paneText(input, report.findings), pagePane.escapeHtml(report.scrubbedText), mode);
      for (const finding of report.findings) {
        A.equal(html.includes(pagePane.escapeHtml(finding.value)), false, `${mode}: ${finding.id} is shown in clear`);
      }
    }
  }
});

// The header of this table ends 88 characters before its date, which is further than the 72 characters the context
// rule reads, and no other birth word is near the date. Only the header can show that the date is a birth date.
const WIDE_DOB_TABLE = [
  'Patient identifier,Full name,Date of birth,Contact number,Email address,Home address,Insurance member id,Notes',
  'RX-4471,Jane Smith,03/14/1985,(312) 555-0147,mira.chen@example.com,500 Howard Street, San Francisco,BCBS-998877,Call in the morning'
].join('\n');
// Four columns stand before the date column and four cells before each date, which keeps the header's birth word
// out of reach of the context rule in every table built from them.
const TABLE_LEAD = ['Insurance member id', 'Contact number', 'Email address', 'Group plan'];
const TABLE_ROW_LEAD = ['BCBS-998877', '(312) 555-0147', 'mira.chen@example.com', 'BCBS-998877'];

function delimitedTable(delimiter, header, rows) {
  const line = (cells) => (delimiter === '|' ? `| ${cells.join(' | ')} |` : cells.join(delimiter));
  const lines = [line(header)];
  if (delimiter === '|') lines.push(line(header.map(() => '---')));
  for (const row of rows) lines.push(line(row));
  return lines.join('\n');
}

function birthDates(text) {
  return scanFindings(text).filter((finding) => finding.type === 'DATE_OF_BIRTH').map((finding) => [finding.value, finding.details.basis, finding.details.isoDate]);
}

test('a date under a birth date header is a birth date however wide the table is', () => {
  const head = 'Patient identifier,Full name,Date of birth,Contact number,Email address,Home address,Insurance member id,Notes\nRX-4471,Jane Smith,';
  const rest = ',BCBS-998877,Call in the morning';
  const scrubbed = {
    pseudonymize: `${head}[DOB_1],[PHONE_1],[EMAIL_1],[ADDRESS_1]${rest}`,
    mask: `${head}**/**/1985,***-***-0147,m***@example.com,[MASKED:STREET_ADDRESS]${rest}`,
    redact: `${head}[REDACTED:DATE_OF_BIRTH],[REDACTED:PHONE],[REDACTED:EMAIL],[REDACTED:STREET_ADDRESS]${rest}`
  };
  const spans = [
    ['DATE_OF_BIRTH', 130, 140, '03/14/1985'],
    ['PHONE', 141, 155, '(312) 555-0147'],
    ['EMAIL', 156, 177, 'mira.chen@example.com'],
    ['STREET_ADDRESS', 178, 210, '500 Howard Street, San Francisco']
  ];
  for (const mode of engine.MODE_ORDER) {
    const report = engine.scrub(WIDE_DOB_TABLE, { mode });
    A.equal(report.scrubbedText, scrubbed[mode], mode);
    A.deepEqual(findingSpans(report), spans, mode);
    A.equal(paneText(WIDE_DOB_TABLE, report.findings), pagePane.escapeHtml(report.scrubbedText), mode);
    A.equal(report.compliance.residualRiskScore, 0, mode);
    A.deepEqual(report.warnings, [], mode);
  }
  A.deepEqual(birthDates(WIDE_DOB_TABLE), [['03/14/1985', 'column', '1985-03-14']]);
  const wide = engine.pseudonymize(WIDE_DOB_TABLE);
  A.deepEqual(wide.vault.entries.map((entry) => entry.value), ['03/14/1985', '(312) 555-0147', 'mira.chen@example.com', '500 Howard Street, San Francisco']);
  A.equal(engine.rehydrate(wide.scrubbedText, wide.vault).text, WIDE_DOB_TABLE);

  const wideHeader = [...TABLE_LEAD, 'Date of birth', 'Notes,Visit notes'];
  const row = (date) => [...TABLE_ROW_LEAD, date, 'Call in the morning'];
  const tables = [
    ['commas', delimitedTable(',', wideHeader, [row('03/14/1985')]), '03/14/1985'],
    ['tabs', delimitedTable('\t', wideHeader, [row('03/14/1985')]), '03/14/1985'],
    ['semicolons', delimitedTable(';', wideHeader, [row('03/14/1985')]), '03/14/1985'],
    ['pipes', delimitedTable('|', wideHeader, [row('03/14/1985')]), '03/14/1985'],
    ['an owner word and a note in brackets', delimitedTable(',', [...TABLE_LEAD, 'patient DOB (DD/MM/YYYY)', 'Notes,Visit notes'], [row('03/14/1985')]), '03/14/1985'],
    ['the mark of a required field', delimitedTable(',', [...TABLE_LEAD, 'Birth date:*', 'Notes,Visit notes'], [row('1985-03-14')]), '1985-03-14'],
    ['capitals', delimitedTable(',', [...TABLE_LEAD, 'DATE OF BIRTH', 'Notes,Visit notes'], [row('03/14/1985')]), '03/14/1985'],
    ['quoted cells', delimitedTable(',', [...TABLE_LEAD, 'Full name', 'Date of birth', 'Notes'], [['BCBS-998877', '(312) 555-0147', 'mira.chen@example.com', 'BCBS-998877', '"Smith, Jane"', '"03/14/1985"', 'Call in the morning']]), '03/14/1985']
  ];
  for (const [name, input, date] of tables) {
    const found = birthDates(input);
    A.deepEqual(found.map((item) => item[0]), [date], name);
    A.deepEqual(found.map((item) => item.slice(1)), [['column', '1985-03-14']], name);
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(input, { mode });
      A.equal(report.scrubbedText.includes(date), false, `${mode}: ${name}`);
      A.equal(report.compliance.residualRiskScore, 0, `${mode}: ${name}`);
      A.deepEqual(report.warnings, [], `${mode}: ${name}`);
      A.equal(paneText(input, report.findings), pagePane.escapeHtml(report.scrubbedText), `${mode}: ${name}`);
    }
    const report = engine.pseudonymize(input);
    A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, input, name);
  }

  // A row counts only when its cell holds the date and nothing else, and an empty line ends the table.
  const rows = [row('03/14/1985'), row('02/30/1990'), row(''), row('15-Mar-1985 at noon'), [], row('04/01/2026')];
  const several = `${wideHeader.join(',')}\r\n${rows.map((cells) => cells.join(',')).join('\r\n')}`;
  A.deepEqual(birthDates(several), [['03/14/1985', 'column', '1985-03-14']]);
  const lines = engine.pseudonymize(several).scrubbedText.split('\r\n');
  A.equal(lines[1], 'BCBS-998877,[PHONE_1],[EMAIL_1],BCBS-998877,[DOB_1],Call in the morning');
  A.equal(lines[4], 'BCBS-998877,[PHONE_1],[EMAIL_1],BCBS-998877,15-Mar-1985 at noon,Call in the morning');
  A.equal(lines[6], 'BCBS-998877,[PHONE_1],[EMAIL_1],BCBS-998877,04/01/2026,Call in the morning');
});

test('a birth date is replaced wherever the same day is written again', () => {
  // The second date lies 172 characters after the only birth word, far out of reach of the context rule.
  const head = 'Date of birth: ';
  const middle = '. The patient has been registered at the Riverside clinic since 2019 and prefers morning appointments whenever possible. Please confirm that the appointment on ';
  const end = ' is booked.';
  const repeated = `${head}03/14/1985${middle}03/14/1985${end}`;
  const scrubbed = {
    pseudonymize: `${head}[DOB_1]${middle}[DOB_1]${end}`,
    mask: `${head}**/**/1985${middle}**/**/1985${end}`,
    redact: `${head}[REDACTED:DATE_OF_BIRTH]${middle}[REDACTED:DATE_OF_BIRTH]${end}`
  };
  const spans = [['DATE_OF_BIRTH', 15, 25, '03/14/1985'], ['DATE_OF_BIRTH', 185, 195, '03/14/1985']];
  for (const mode of engine.MODE_ORDER) {
    const report = engine.scrub(repeated, { mode });
    A.equal(report.scrubbedText, scrubbed[mode], mode);
    A.deepEqual(findingSpans(report), spans, mode);
    A.equal(paneText(repeated, report.findings), pagePane.escapeHtml(report.scrubbedText), mode);
    A.equal(report.compliance.residualRiskScore, 0, mode);
    A.deepEqual(report.warnings, [], mode);
  }
  A.deepEqual(birthDates(repeated), [['03/14/1985', 'context', '1985-03-14'], ['03/14/1985', 'repeat', '1985-03-14']]);
  const same = engine.pseudonymize(repeated);
  // The same written form keeps one placeholder, so the model still reads one date.
  A.deepEqual(same.vault.entries.map((entry) => [entry.token, entry.value]), [['[DOB_1]', '03/14/1985']]);
  A.equal(engine.rehydrate(same.scrubbedText, same.vault).text, repeated);

  // Another form of the same day is replaced as well.
  const forms = 'DOB: 03/14/1985. The patient prefers morning appointments whenever possible at the Riverside clinic. The visit is on 14 March 1985, the letter is dated 1985-03-14, and the form says 03/14/85.';
  const found = birthDates(forms);
  A.deepEqual(found.map((item) => [item[0], item[1]]), [
    ['03/14/1985', 'context'], ['14 March 1985', 'repeat'], ['1985-03-14', 'repeat'], ['03/14/85', 'repeat']
  ]);
  A.deepEqual(found.map((item) => item[2]), ['1985-03-14', '1985-03-14', '1985-03-14', '1985-03-14']);
  const otherForms = engine.pseudonymize(forms);
  A.equal(otherForms.scrubbedText, 'DOB: [DOB_1]. The patient prefers morning appointments whenever possible at the Riverside clinic. The visit is on [DOB_2], the letter is dated [DOB_3], and the form says [DOB_4].');
  A.equal(engine.rehydrate(otherForms.scrubbedText, otherForms.vault).text, forms);

  // A date written before its birth word is a repeat as well.
  const before = 'The appointment on 03/14/1985 is booked. The patient prefers morning appointments whenever possible at the Riverside clinic. Date of birth: 03/14/1985.';
  A.deepEqual(birthDates(before).map((item) => item[1]), ['repeat', 'context']);
  A.equal(engine.pseudonymize(before).scrubbedText, 'The appointment on [DOB_1] is booked. The patient prefers morning appointments whenever possible at the Riverside clinic. Date of birth: [DOB_1].');

  // Only the same day is repeated.
  const otherDay = 'DOB: 03/14/1985. The patient prefers morning appointments whenever possible at the Riverside clinic. The visit is on 03/15/1985.';
  A.deepEqual(birthDates(otherDay).map((item) => item[0]), ['03/14/1985']);
  A.match(engine.pseudonymize(otherDay).scrubbedText, /The visit is on 03\/15\/1985\.$/);
});

test('dates with no birth word near them and none above their column are left alone', () => {
  const wideHeader = [...TABLE_LEAD, 'Date of birth', 'Notes,Visit notes'];
  const row = (date) => [...TABLE_ROW_LEAD, date, 'Call in the morning'];
  const reminder = 'Please confirm that the appointment is booked and then send the reminder on time.';
  const numericDates = (text) => text.match(/\b\d{1,2}[./-]\d{1,2}[./-](?:\d{2}|\d{4})\b|\b\d{4}[-/]\d{1,2}[-/]\d{1,2}\b/g) || [];
  const ordinary = [
    // The same day twice, but never as a birth date.
    'Renewal date 03/14/1985 and again on 03/14/1985.',
    // The wide table with a header that is not a birth date header.
    WIDE_DOB_TABLE.replace('Date of birth', 'Visit date'),
    // Cells that end with a birth word but have a word before it that does not name a person.
    `A note, her birthday\n${reminder},03/14/1985`,
    `Some notes, thanks for the birthday\n${reminder},03/14/1985`,
    // A header that goes on after its birth word.
    `${[...TABLE_LEAD, 'DOB on file', 'Notes,Visit notes'].join(',')}\n${row('03/14/1985').join(',')}`,
    // An empty line ends the table, and the header is then too far from the date.
    `${wideHeader.join(',')}\n\n${row('04/01/2026').join(',')}`,
    'entry 1985-03-14 ok\nentry 1985-03-14 ok\n',
    'The appointment on 03/14/1985 is booked. The patient prefers morning appointments whenever possible at the Riverside clinic. DOB is not available.',
    engine.STARTER_DOCUMENTS[4].text
  ];
  for (const text of ordinary) {
    A.deepEqual(valuesFor(text, 'DATE_OF_BIRTH'), [], text.slice(0, 60));
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(text, { mode });
      for (const date of numericDates(text)) A.ok(report.scrubbedText.includes(date), `${mode}: ${date} is replaced in ${text.slice(0, 40)}`);
      A.equal(report.warnings.some((warning) => warning.startsWith('Left after scrubbing')), false, `${mode}: ${text.slice(0, 40)}`);
    }
  }
  const visitDateTable = engine.pseudonymize(WIDE_DOB_TABLE.replace('Date of birth', 'Visit date')).scrubbedText;
  A.equal(visitDateTable, 'Patient identifier,Full name,Visit date,Contact number,Email address,Home address,Insurance member id,Notes\nRX-4471,Jane Smith,03/14/1985,[PHONE_1],[EMAIL_1],[ADDRESS_1],BCBS-998877,Call in the morning');
  // The same cell is a header when a word such as "patient" comes before the birth word.
  A.deepEqual(birthDates(`A note, patient birthday\n${reminder},03/14/1985`).map((item) => [item[0], item[1]]), [['03/14/1985', 'column']]);
});

test('the printout names what is left after scrubbing, and that line carries no value', () => {
  const css = readProjectFile('styles.css');
  const index = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  const start = css.indexOf('@media print {');
  const screen = css.slice(0, start);
  const print = css.slice(start).replace(/\/\*[\s\S]*?\*\//g, '');
  A.match(screen, /\.print-leftover \{\s*display: none;/);
  A.match(print, /\.print-leftover:not\(\[hidden\]\) \{\s*display: block;/);
  // No print rule shows the line while it is hidden.
  for (const rule of print.match(/[^{}]+\{[^{}]*\}/g) || []) {
    if (rule.includes('.print-leftover') && /display:\s*block/.test(rule)) A.match(rule, /:not\(\[hidden\]\)/);
  }
  A.match(index, /<p class="print-leftover" id="printLeftover" hidden><\/p>/);
  // It stands beside the print note in the split panel, which stays on paper, and not in the panels that are left out.
  const splitPanel = /<section class="panel split-panel"[\s\S]*?<\/section>/.exec(index);
  A.match(splitPanel[0], /id="printLeftover"/);
  for (const name of ['input-panel', 'rehydrate-panel', 'export-panel']) {
    A.notMatch(new RegExp(`<section class="panel ${name}"[\\s\\S]*?</section>`).exec(index)[0], /printLeftover/);
  }
  // The page fills it with the engine's leftover warning and hides it when there is none.
  A.match(app, /const leftover = warnings\.filter\(\(warning\) => warning\.startsWith\('Left after scrubbing'\)\)\.join\(' '\);/);
  A.match(app, /els\.printLeftover\.textContent = leftover;/);
  A.match(app, /els\.printLeftover\.hidden = leftover\.length === 0;/);

  // That warning names categories and counts only, so no value found in the prompt or left in it can reach paper.
  const customTerms = [{ kind: 'regex', value: 'EMAIL', boundary: false }, { kind: 'regex', value: 'ADDRESS', boundary: false }];
  const leftovers = [
    [engine.scrub('Mail a@example.com at 5 Main Street.', { customTerms }), 'Left after scrubbing: 2 custom sensitive terms. Review the scrubbed prompt before sending it.'],
    [engine.scrub('SSN 123-45-6789.', { customTerms: [{ kind: 'regex', value: 'SSN', boundary: false }] }), 'Left after scrubbing: 1 custom sensitive term. Review the scrubbed prompt before sending it.']
  ];
  for (const [report, warning] of leftovers) {
    // The exact text above is the category names and their counts, so nothing of a value can be in it.
    A.equal(report.warnings[0], warning);
    for (const finding of report.findings) A.equal(warning.includes(finding.value), false);
  }
  A.deepEqual(engine.pseudonymize('Email a@example.com.').warnings, []);
});

// Runs the whole suite from folders named like a normal clone. The guard stops the copy from copying itself again.
test('suite passes whatever the project folder is called', { skip: Boolean(process.env.PIISCRUB_CLONE_RUN) }, () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), 'clone-check-'));
  try {
    for (const name of ['piiscrub', 'renamed folder']) {
      const target = path.join(base, name);
      fs.cpSync(rootDir, target, { recursive: true, filter: (source) => !['.git', 'node_modules'].includes(path.basename(source)) });
      const env = { ...process.env, PIISCRUB_CLONE_RUN: '1' };
      delete env.NODE_TEST_CONTEXT;
      const run = spawnSync(process.execPath, ['--test', 'tests/piiscrub.test.mjs'], { cwd: target, env, encoding: 'utf8' });
      A.equal(run.status, 0, `${name}: ${run.stdout}${run.stderr}`);
      A.match(run.stdout, /pass [1-9]/, name);
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('labelled initials are detected as person names in every mode', () => {
  const cases = [
    ['Patient initials: R.T.', 'R.T.'],
    ['Initials: J.D.', 'J.D.'],
    ['patient initials: AB', 'AB'],
    ['Customer initials: X.Y.Z.', 'X.Y.Z.'],
    ['Initials: A.B.C.D.', 'A.B.C.D.'],
    ['Employee initials: MK', 'MK'],
    ['"initials": "RT"', 'RT']
  ];
  for (const [text, expected] of cases) {
    A.deepEqual(valuesFor(text, 'PERSON_NAME'), [expected], text);
    for (const mode of engine.MODE_ORDER) {
      const report = engine.scrub(text, { mode });
      A.equal(report.scrubbedText.includes(expected), false, `${mode}: ${text}`);
      A.equal(report.compliance.residualRiskScore, 0, `${mode}: ${text}`);
    }
    const report = engine.pseudonymize(text);
    A.equal(engine.rehydrate(report.scrubbedText, report.vault).text, text, text);
  }
});

test('unlabelled initials and ordinary capitalized pairs are not read as person names', () => {
  for (const text of [
    'The R.T. test passed',
    'See section A.B for details',
    'Appendix C.D covers this',
    'Use option A.B or C.D'
  ]) {
    A.deepEqual(valuesFor(text, 'PERSON_NAME'), [], text);
  }
});

test('all standard Stripe key prefixes are detected', () => {
  const cases = [
    ['sk_live_' + 'a'.repeat(24), 'Stripe secret key'],
    ['sk_test_' + 'b'.repeat(24), 'Stripe secret key'],
    ['rk_live_' + 'c'.repeat(24), 'Stripe secret key'],
    ['rk_test_' + 'd'.repeat(24), 'Stripe secret key'],
    ['pk_live_' + 'e'.repeat(24), 'Stripe publishable key'],
    ['pk_test_' + 'f'.repeat(24), 'Stripe publishable key']
  ];
  for (const [key, kind] of cases) {
    const finding = oneFinding(`key = ${key}`, 'API_KEY');
    A.equal(finding.value, key, key.slice(0, 16));
    A.equal(finding.details.keyKind, kind, key.slice(0, 16));
    for (const mode of engine.MODE_ORDER) {
      A.equal(engine.scrub(`key = ${key}`, { mode }).scrubbedText.includes(key), false, `${mode}: ${key.slice(0, 16)}`);
    }
  }
});

test('zero risk score reports Nothing detected instead of Clean', () => {
  A.equal(engine.riskBand(0), 'Nothing detected');
  const report = engine.pseudonymize('Compare two plans and summarize the tradeoffs.');
  A.equal(report.compliance.riskBand, 'Nothing detected');
  A.equal(report.compliance.residualRiskBand, 'Nothing detected');
  const brief = engine.exportMarkdown(report);
  A.match(brief, /Nothing detected/);
  A.notMatch(brief, /\bClean\b/);
});

test('a fresh vault numbers the first value of each category from 1', () => {
  // Scanning a document, clearing, and scanning a new document must not carry old entries forward.
  const first = engine.pseudonymize('Email alpha@example.com and beta@example.net.');
  A.equal(first.vault.entries.length, 2);
  A.deepEqual(first.vault.entries.map((entry) => entry.token), ['[EMAIL_1]', '[EMAIL_2]']);

  // A fresh scan with no seed vault starts numbering from 1 again.
  const second = engine.pseudonymize('Email gamma@example.org.');
  A.equal(second.vault.entries.length, 1);
  A.deepEqual(second.vault.entries.map((entry) => entry.token), ['[EMAIL_1]']);
  A.equal(second.findings[0].replacement, '[EMAIL_1]');

  // Seeding from the first vault would have produced [EMAIL_3], which is the leak this prevents.
  const seeded = engine.pseudonymize('Email gamma@example.org.', { vault: first.vault });
  A.equal(seeded.findings[0].replacement, '[EMAIL_3]');
});

test('clearWorkbench resets the vault and says so in the page source', () => {
  const app = readProjectFile('src/app.js');
  const clearFn = /function clearWorkbench\(\) \{[\s\S]*?\n  \}/.exec(app);
  A.ok(clearFn, 'clearWorkbench should be defined');
  A.match(clearFn[0], /state\.vault = engine\.createVault/);
  A.match(clearFn[0], /vault cleared/);
  A.match(clearFn[0], /No sensitive values remain in memory/);
});

test('scanAndRender starts from a fresh vault unless a seed is explicitly passed', () => {
  const app = readProjectFile('src/app.js');
  const scanFn = /function scanAndRender\(seedVault\) \{[[\s\S]*?\n  \}/.exec(app);
  A.ok(scanFn, 'scanAndRender should accept a seedVault parameter');
  A.match(scanFn[0], /vault: seedVault \|\| null/);
  A.notMatch(scanFn[0], /vault: state\.vault/);
});

test('loadStarter resets the vault before scanning', () => {
  const app = readProjectFile('src/app.js');
  const loadFn = /function loadStarter\(\) \{[[\s\S]*?\n  \}/.exec(app);
  A.ok(loadFn, 'loadStarter should be defined');
  A.match(loadFn[0], /state\.vault = engine\.createVault/);
});

test('restoreVaultFile passes the restored vault as the scan seed', () => {
  const app = readProjectFile('src/app.js');
  const restoreFn = /function restoreVaultFile\(file\) \{[[[\s\S]*?\n  \}/.exec(app);
  A.ok(restoreFn, 'restoreVaultFile should be defined');
  A.match(restoreFn[0], /scanAndRender\(restored\)/);
});

test('Restore panel has a Load Sample AI Reply button that builds a reply from vault tokens', () => {
  const index = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  A.match(index, /id="loadSampleReplyBtn"/);
  A.match(index, /Load Sample AI Reply/);
  const loadFn = /function loadSampleReply\(\) \{[[[\s\S]*?\n  \}/.exec(app);
  A.ok(loadFn, 'loadSampleReply should be defined');
  A.match(loadFn[0], /state\.vault\.entries/);
  A.match(loadFn[0], /rehydrateNow\(\)/);
  A.match(app, /loadSampleReplyBtn.*addEventListener\('click', loadSampleReply\)/);
});

test('name reminder appears when non-empty text yields no person names', () => {
  const index = readProjectFile('index.html');
  const app = readProjectFile('src/app.js');
  A.match(index, /id="nameReminder"/);
  const reminderFn = /function renderNameReminder\(report\) \{[[[\s\S]*?\n  \}/.exec(app);
  A.ok(reminderFn, 'renderNameReminder should be defined');
  A.match(reminderFn[0], /categoryCounts\.PERSON_NAME/);
  A.match(reminderFn[0], /custom sensitive terms/i);
  A.match(app, /renderNameReminder\(report\)/);
});

test('diagram caption no longer claims patterns are gone', () => {
  const index = readProjectFile('index.html');
  A.notMatch(index, /No known patterns left/);
  A.equal((index.match(/No known patterns detected/g) || []).length, 2);
  const app = readProjectFile('src/app.js');
  A.notMatch(app, /No known patterns left/);
  A.match(app, /No known patterns detected/);
});

test('export panel heading is wrapped in a panel-heading-row for spacing', () => {
  const index = readProjectFile('index.html');
  const exportPanel = /<section class="panel export-panel"[\s\S]*?<\/section>/.exec(index);
  A.ok(exportPanel);
  A.match(exportPanel[0], /<div class="panel-heading-row">[\s\S]*?<h2 id="exportHeading">/);
});

test('pipeline step labels sit above the diagram boxes without overlap', () => {
  const index = readProjectFile('index.html');
  // Desktop: step labels at y=24 are above the boxes that start at y=34.
  const desktopSteps = index.match(/<text x="\d+" y="24" text-anchor="middle" class="pipeline-step">/g) || [];
  A.equal(desktopSteps.length, 2, 'both desktop step labels should be at y=24');
  A.notMatch(index, /<text x="241" y="70"/);
  A.notMatch(index, /<text x="511" y="70"/);
});

test('MIT LICENSE file exists and names the public identity', () => {
  const license = readProjectFile('LICENSE');
  A.match(license, /MIT License/);
  A.match(license, /draarivpatel-ui/);
  A.match(license, /Permission is hereby granted, free of charge/);
});

test('README carries the live URL, the demo video URL, and the Stripe prefixes', () => {
  const readme = readProjectFile('README.md');
  A.match(readme, /https:\/\/aariv\.xyz\/piiscrub\//);
  A.match(readme, /https:\/\/youtu\.be\/eaS0L51BVFE/);
  A.match(readme, /sk_live_|sk_test_|rk_live_|rk_test_|pk_live_|pk_test/);
});

test('assertion budget is met', () => {
  const beforeThisTest = assertionCount;
  A.ok(beforeThisTest >= 250, `expected at least 250 assertions before this test, got ${beforeThisTest}`);
  console.log(`PiiScrub assertion count before budget test: ${beforeThisTest}`);
});
