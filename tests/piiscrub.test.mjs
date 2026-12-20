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
    [STRIPE_FAKE, 'Stripe live secret key'],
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
    [0, 'Clean'], [1, 'Low'], [24, 'Low'], [25, 'Moderate'], [49, 'Moderate'],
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
  A.equal(compliance.residualRiskBand, 'Clean');
  A.equal(typeof compliance.tokenDelta, 'number');
  A.equal(compliance.tokensBefore, engine.estimateTokens(report.originalText));
  A.equal(compliance.tokensAfter, engine.estimateTokens(report.scrubbedText));
  A.ok(compliance.riskReduction > 0);
});

test('clean input has a zero leak risk score and zero framework exposure', () => {
  const report = engine.pseudonymize('Compare two launch plans and summarize the tradeoffs.');
  A.equal(report.compliance.riskScore, 0);
  A.equal(report.compliance.riskBand, 'Clean');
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
  for (const type of ['DATE_OF_BIRTH', 'SSN', 'EMAIL', 'PHONE', 'STREET_ADDRESS', 'IPV4']) {
    A.ok(types.includes(type), type);
  }
  A.equal(report.compliance.frameworkExposure['HIPAA Safe Harbor'].count, 6);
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
  A.equal(`${cachePrefix}v${cacheVersion}`, 'piiscrub-frontier26-v6');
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
    'policyBtn', 'safeVaultBtn', 'rawVaultBtn', 'restoreVaultBtn', 'restoreVaultInput'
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
    'Wire recipient: Example Trading Cooperative', 'No customer name, account number', 'Patient initials: R.T.',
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
  A.equal((index.match(/>No known patterns left</g) || []).length, 2);
  A.match(index, /id="rememberRawInput">/);
  A.match(app, /rawText: rememberRaw \? els\.rawInput\.value : ''/);
  A.match(app, /customTerms: rememberRaw \?/);
  A.match(app, /rehydrateInput: rememberRaw \?/);
  A.match(app, /RETIRED_STORAGE_KEYS = \['piiscrub\.frontier26\.state\.v1'\]/);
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

test('assertion budget is met', () => {
  const beforeThisTest = assertionCount;
  A.ok(beforeThisTest >= 250, `expected at least 250 assertions before this test, got ${beforeThisTest}`);
  console.log(`PiiScrub assertion count before budget test: ${beforeThisTest}`);
});
