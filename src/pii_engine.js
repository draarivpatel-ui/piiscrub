/* PiiScrub deterministic local PII engine. Browser and Node compatible, no DOM, no network, no dependencies. */
(function attachPiiScrub(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  root.PiiScrubEngine = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function buildPiiScrubEngine() {
  'use strict';

  const ENGINE_VERSION = '1.0.0';
  const VAULT_FORMAT = 'piiscrub-vault';
  const VAULT_EXPORT_FORMAT = 'piiscrub-vault-export';
  const POLICY_EXPORT_FORMAT = 'piiscrub-policy-export';

  const FRAMEWORK_ORDER = Object.freeze([
    'PCI-DSS',
    'HIPAA Safe Harbor',
    'GDPR',
    'Secrets Hygiene'
  ]);

  const CATEGORY_ORDER = Object.freeze([
    'EMAIL',
    'PHONE',
    'SSN',
    'CREDIT_CARD',
    'API_KEY',
    'IPV4',
    'DATE_OF_BIRTH',
    'IBAN',
    'STREET_ADDRESS',
    'PERSON_NAME',
    'CUSTOM_TERMS'
  ]);

  // Detectors added after policy format 1 shipped. Older policy files lack these toggles, so they default to on.
  const LATER_CATEGORIES = Object.freeze(['PERSON_NAME']);

  const CATEGORY_META = Object.freeze({
    EMAIL: Object.freeze({
      type: 'EMAIL',
      label: 'Email address',
      tokenLabel: 'EMAIL',
      priority: 40,
      riskWeight: 14,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    PHONE: Object.freeze({
      type: 'PHONE',
      label: 'Phone number',
      tokenLabel: 'PHONE',
      priority: 50,
      riskWeight: 16,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    SSN: Object.freeze({
      type: 'SSN',
      label: 'US Social Security number',
      tokenLabel: 'SSN',
      priority: 30,
      riskWeight: 32,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    CREDIT_CARD: Object.freeze({
      type: 'CREDIT_CARD',
      label: 'Payment card number',
      tokenLabel: 'CARD',
      priority: 20,
      riskWeight: 35,
      frameworks: Object.freeze(['PCI-DSS', 'GDPR'])
    }),
    API_KEY: Object.freeze({
      type: 'API_KEY',
      label: 'API key or bearer secret',
      tokenLabel: 'API_KEY',
      priority: 10,
      riskWeight: 30,
      frameworks: Object.freeze(['Secrets Hygiene'])
    }),
    IPV4: Object.freeze({
      type: 'IPV4',
      label: 'IPv4 address',
      tokenLabel: 'IPV4',
      priority: 80,
      riskWeight: 10,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    DATE_OF_BIRTH: Object.freeze({
      type: 'DATE_OF_BIRTH',
      label: 'Date of birth',
      tokenLabel: 'DOB',
      priority: 70,
      riskWeight: 20,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    IBAN: Object.freeze({
      type: 'IBAN',
      label: 'International bank account number',
      tokenLabel: 'IBAN',
      priority: 15,
      riskWeight: 28,
      frameworks: Object.freeze(['GDPR'])
    }),
    STREET_ADDRESS: Object.freeze({
      type: 'STREET_ADDRESS',
      label: 'Street address',
      tokenLabel: 'ADDRESS',
      priority: 60,
      riskWeight: 22,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    PERSON_NAME: Object.freeze({
      type: 'PERSON_NAME',
      label: 'Person name',
      tokenLabel: 'NAME',
      priority: 65,
      riskWeight: 14,
      frameworks: Object.freeze(['HIPAA Safe Harbor', 'GDPR'])
    }),
    CUSTOM_TERMS: Object.freeze({
      type: 'CUSTOM_TERMS',
      label: 'Custom sensitive term',
      tokenLabel: 'CUSTOM_TERM',
      priority: 5,
      riskWeight: 15,
      frameworks: Object.freeze(['GDPR', 'Secrets Hygiene'])
    })
  });

  const MODE_ORDER = Object.freeze(['pseudonymize', 'mask', 'redact']);

  const EMAIL_RE = /[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
  const NANP_PHONE_RE = /(?:\+?1[\s.-]?)?(?:\(\d{3}\)[\s.-]?|\d{3}[\s.-])\d{3}[\s.-]\d{4}/g;
  const COMPACT_NANP_PHONE_RE = /(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .-]?[2-9]\d{2}[ .-]?\d{4}/g;
  const INTERNATIONAL_PHONE_RE = /\+\d{1,3}(?:[\s.-]\d{1,4}){2,5}/g;
  const E164_PHONE_RE = /\+\d{8,15}/g;
  const SSN_RE = /\d{3}-\d{2}-\d{4}/g;
  const LOOSE_SSN_RE = /\d{3}[ .-]?\d{2}[ .-]?\d{4}/g;
  const SSN_CONTEXT_RE = /(?:^|[^A-Za-z0-9])(?:ssns?|ss\s?#|social\s+security|soc(?:ial)?\.?\s+sec)(?![A-Za-z])/i;
  const CARD_CANDIDATE_RE = /(?:\d[ -]?){12,18}\d/g;
  const IPV4_RE = /\d{1,3}(?:\.\d{1,3}){3}/g;
  const IBAN_COMPACT_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi;
  const IBAN_SPACED_RE = /\b[A-Z]{2}\d{2}(?:\s[A-Z0-9]{4}){2,7}(?:\s[A-Z0-9]{1,4})?\b/gi;
  const DOB_DATE_RE = /\b(?:\d{1,2}[/-]\d{1,2}[/-](?:\d{2}|\d{4})|(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{1,2},\s*\d{4}|\d{1,2}\s+(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\s+\d{4}|\d{4}-\d{1,2}-\d{1,2})\b/gi;
  const STREET_ADDRESS_RE = /\b\d{1,6}\s+(?:[A-Za-z0-9][A-Za-z0-9.'-]*\s+){1,4}(?:Street|St|Avenue|Ave|Boulevard|Blvd|Road|Rd|Drive|Dr|Lane|Ln|Way)\b(?:\s*,?\s*(?:Apt|Apartment|Unit|Suite|Ste|#)\s*[A-Za-z0-9-]+)?(?:\s*,\s*[A-Za-z][A-Za-z .'-]{1,40})?(?:\s*,\s*[A-Z]{2})?(?:\s+\d{5}(?:-\d{4})?)?/gi;

  const API_KEY_PATTERNS = Object.freeze([
    Object.freeze({ kind: 'OpenAI-style key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g }),
    Object.freeze({ kind: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/g }),
    Object.freeze({ kind: 'GitHub personal access token', re: /\bghp_[A-Za-z0-9]{20,}\b/g }),
    Object.freeze({ kind: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{20,}/g }),
    Object.freeze({ kind: 'GitHub app or OAuth token', re: /\bgh[ousr]_[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{8,}){0,2}/g }),
    Object.freeze({ kind: 'Slack token', re: /\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,}/g }),
    Object.freeze({ kind: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35,}/g }),
    Object.freeze({ kind: 'Stripe live secret key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/g }),
    Object.freeze({ kind: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g }),
    Object.freeze({ kind: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}\b/g })
  ]);

  const IBAN_COUNTRY_LENGTHS = Object.freeze({
    AD: 24, AE: 23, AL: 28, AT: 20, AZ: 28, BA: 20, BE: 16, BG: 22, BH: 22,
    BR: 29, BY: 28, CH: 21, CR: 22, CY: 28, CZ: 24, DE: 22, DK: 18, DO: 28,
    EE: 20, EG: 29, ES: 24, FI: 18, FO: 18, FR: 27, GB: 22, GE: 22, GI: 23,
    GL: 18, GR: 27, GT: 28, HR: 21, HU: 28, IE: 22, IL: 23, IQ: 23, IS: 26,
    IT: 27, JO: 30, KW: 30, KZ: 20, LB: 28, LC: 32, LI: 21, LT: 20, LU: 20,
    LV: 21, LY: 25, MC: 27, MD: 24, ME: 22, MK: 19, MR: 27, MT: 31, MU: 30,
    NL: 18, NO: 15, PK: 24, PL: 28, PS: 29, PT: 25, QA: 29, RO: 24, RS: 22,
    SA: 24, SC: 31, SE: 24, SI: 19, SK: 24, SM: 27, ST: 25, SV: 28, TL: 23,
    TN: 24, TR: 26, UA: 29, VA: 22, VG: 24, XK: 20
  });

  const MONTH_NAMES = Object.freeze({
    jan: 1, january: 1,
    feb: 2, february: 2,
    mar: 3, march: 3,
    apr: 4, april: 4,
    may: 5,
    jun: 6, june: 6,
    jul: 7, july: 7,
    aug: 8, august: 8,
    sep: 9, september: 9,
    oct: 10, october: 10,
    nov: 11, november: 11,
    dec: 12, december: 12
  });

  function asText(value) {
    return typeof value === 'string' ? value : String(value == null ? '' : value);
  }

  function isAlphaNumeric(char) {
    return /[A-Za-z0-9_]/.test(char || '');
  }

  function hasAlphaNumericBoundary(text, start, end) {
    const before = start > 0 ? text.charAt(start - 1) : '';
    const after = end < text.length ? text.charAt(end) : '';
    return !isAlphaNumeric(before) && !isAlphaNumeric(after);
  }

  function hasEmailBoundary(text, start, end) {
    const before = start > 0 ? text.charAt(start - 1) : '';
    const after = end < text.length ? text.charAt(end) : '';
    if (/[A-Za-z0-9._%+-]/.test(before) || /[A-Za-z0-9-]/.test(after)) return false;
    if (after === '.') {
      const next = end + 1 < text.length ? text.charAt(end + 1) : '';
      if (next === '.' || /[A-Za-z0-9]/.test(next)) return false;
    }
    return true;
  }

  function hasIpBoundary(text, start, end) {
    const before = start > 0 ? text.charAt(start - 1) : '';
    const after = end < text.length ? text.charAt(end) : '';
    return !/[A-Za-z0-9.]/.test(before) && !/[A-Za-z0-9.]/.test(after);
  }

  function collectRegex(text, re, type, validate, detailsFor) {
    const out = [];
    re.lastIndex = 0;
    let match;
    while ((match = re.exec(text)) !== null) {
      const value = match[0];
      if (value.length === 0) {
        re.lastIndex += 1;
        continue;
      }
      const start = match.index;
      const end = start + value.length;
      if (!validate || validate(text, start, end, value, match)) {
        out.push({
          type,
          start,
          end,
          value,
          details: detailsFor ? detailsFor(value, match, text) : {}
        });
      }
    }
    return out;
  }

  function validEmail(value) {
    if (value.length > 254 || value.includes('..')) return false;
    const parts = value.split('@');
    if (parts.length !== 2) return false;
    const local = parts[0];
    const domain = parts[1];
    if (!local || local.length > 64 || !domain || domain.length > 253) return false;
    if (domain.startsWith('.') || domain.endsWith('.') || domain.includes('..')) return false;
    const labels = domain.split('.');
    if (labels.length < 2) return false;
    return labels.every((label) => label.length > 0 && label.length <= 63 && !label.startsWith('-') && !label.endsWith('-'));
  }

  function detectEmails(text) {
    return collectRegex(text, EMAIL_RE, 'EMAIL', (source, start, end, value) => {
      return hasEmailBoundary(source, start, end) && validEmail(value);
    });
  }

  function digitCount(value) {
    return (value.match(/\d/g) || []).length;
  }

  // Unformatted digits need a stricter edge check so decimals and dashed identifiers are not read as phone numbers.
  function hasPhoneBoundary(text, start, end) {
    const before = text.slice(Math.max(0, start - 2), start);
    const after = text.slice(end, end + 2);
    if (text.charAt(start) !== '(' && /(?:[A-Za-z0-9_]|\d[.-])$/.test(before)) return false;
    return !/^(?:[A-Za-z0-9_]|[.-]\d)/.test(after);
  }

  function detectPhones(text) {
    const found = [];
    found.push(...collectRegex(text, NANP_PHONE_RE, 'PHONE', (source, start, end, value) => {
      if (!hasAlphaNumericBoundary(source, start, end)) return false;
      const digits = digitCount(value);
      if (digits === 10) return true;
      return digits === 11 && value.replace(/\D/g, '').startsWith('1');
    }, () => ({ format: 'North American' })));

    found.push(...collectRegex(text, COMPACT_NANP_PHONE_RE, 'PHONE', (source, start, end) => {
      return hasPhoneBoundary(source, start, end);
    }, () => ({ format: 'North American' })));

    found.push(...collectRegex(text, INTERNATIONAL_PHONE_RE, 'PHONE', (source, start, end, value) => {
      if (!hasAlphaNumericBoundary(source, start, end)) return false;
      const digits = digitCount(value);
      return digits >= 8 && digits <= 15;
    }, () => ({ format: 'international' })));

    found.push(...collectRegex(text, E164_PHONE_RE, 'PHONE', (source, start, end, value) => {
      if (!hasAlphaNumericBoundary(source, start, end)) return false;
      const digits = digitCount(value);
      return digits >= 8 && digits <= 15;
    }, () => ({ format: 'E.164' })));
    return found;
  }

  function validSsn(value) {
    const match = /^(\d{3})[ .-]?(\d{2})[ .-]?(\d{4})$/.exec(value);
    if (!match) return false;
    const area = Number(match[1]);
    const group = match[2];
    const serial = match[3];
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === '00') return false;
    if (serial === '0000') return false;
    return true;
  }

  function contextSuggestsSsn(text, start, end) {
    const before = text.slice(Math.max(0, start - 64), start);
    const after = text.slice(end, Math.min(text.length, end + 24));
    return SSN_CONTEXT_RE.test(before) || SSN_CONTEXT_RE.test(after);
  }

  function detectSsns(text) {
    const found = collectRegex(text, SSN_RE, 'SSN', (source, start, end, value) => {
      return hasAlphaNumericBoundary(source, start, end) && validSsn(value);
    });
    // Nine digits without dashes are ambiguous, so they count only next to an SSN label.
    found.push(...collectRegex(text, LOOSE_SSN_RE, 'SSN', (source, start, end, value) => {
      return hasAlphaNumericBoundary(source, start, end) && validSsn(value) && contextSuggestsSsn(source, start, end);
    }));
    return found;
  }

  function luhnCheck(value) {
    const digits = asText(value).replace(/[\s-]/g, '');
    if (!/^\d+$/.test(digits) || digits.length === 0) return false;
    let sum = 0;
    let doubleDigit = false;
    for (let index = digits.length - 1; index >= 0; index -= 1) {
      let digit = digits.charCodeAt(index) - 48;
      if (doubleDigit) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      doubleDigit = !doubleDigit;
    }
    return sum % 10 === 0;
  }

  function cardBrand(digits) {
    const length = digits.length;
    const firstTwo = Number(digits.slice(0, 2));
    const firstFour = Number(digits.slice(0, 4));
    if ((length === 13 || length === 16 || length === 19) && digits.startsWith('4')) return 'Visa';
    if (length === 15 && (firstTwo === 34 || firstTwo === 37)) return 'American Express';
    if (length === 16 && ((firstTwo >= 51 && firstTwo <= 55) || (firstFour >= 2221 && firstFour <= 2720))) return 'Mastercard';
    if ((length === 16 || length === 19) && (digits.startsWith('6011') || digits.startsWith('65') || /^64[4-9]/.test(digits))) return 'Discover';
    return null;
  }

  function detectCreditCards(text) {
    return collectRegex(text, CARD_CANDIDATE_RE, 'CREDIT_CARD', (source, start, end, value) => {
      if (!hasAlphaNumericBoundary(source, start, end)) return false;
      const digits = value.replace(/\D/g, '');
      if (digits.length < 13 || digits.length > 19) return false;
      return cardBrand(digits) !== null && luhnCheck(digits);
    }, (value) => {
      const digits = value.replace(/\D/g, '');
      return { brand: cardBrand(digits), last4: digits.slice(-4) };
    });
  }

  function detectApiKeys(text) {
    const found = [];
    for (const item of API_KEY_PATTERNS) {
      found.push(...collectRegex(text, item.re, 'API_KEY', (source, start, end) => {
        return hasAlphaNumericBoundary(source, start, end);
      }, () => ({ keyKind: item.kind })));
    }
    return found;
  }

  function detectIpv4(text) {
    return collectRegex(text, IPV4_RE, 'IPV4', (source, start, end, value) => {
      if (!hasIpBoundary(source, start, end)) return false;
      const prefix = source.slice(Math.max(0, start - 12), start);
      if (/\b(?:version|v)\s*$/i.test(prefix)) return false;
      return value.split('.').every((part) => {
        if (!/^\d{1,3}$/.test(part)) return false;
        const number = Number(part);
        return number >= 0 && number <= 255;
      });
    });
  }

  function daysInMonth(year, month) {
    if (month === 2) {
      const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
      return leap ? 29 : 28;
    }
    return [4, 6, 9, 11].includes(month) ? 30 : 31;
  }

  function validDateParts(year, month, day) {
    if (!Number.isInteger(year) || !Number.isInteger(month) || !Number.isInteger(day)) return false;
    if (year < 1800 || year > 2099 || month < 1 || month > 12 || day < 1) return false;
    return day <= daysInMonth(year, month);
  }

  function parseDateCandidate(value) {
    let match = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(value);
    if (match) {
      return { year: Number(match[1]), month: Number(match[2]), day: Number(match[3]) };
    }
    match = /^(\d{1,2})[/-](\d{1,2})[/-](\d{2}|\d{4})$/.exec(value);
    if (match) {
      let year = Number(match[3]);
      if (match[3].length === 2) year += year <= 29 ? 2000 : 1900;
      const first = Number(match[1]);
      const second = Number(match[2]);
      const dayFirst = first > 12 && second <= 12;
      return { year, month: dayFirst ? second : first, day: dayFirst ? first : second };
    }
    match = /^([A-Za-z]+)\s+(\d{1,2}),\s*(\d{4})$/.exec(value);
    if (match) {
      return { year: Number(match[3]), month: MONTH_NAMES[match[1].toLowerCase()], day: Number(match[2]) };
    }
    match = /^(\d{1,2})\s+([A-Za-z]+)\s+(\d{4})$/.exec(value);
    if (match) {
      return { year: Number(match[3]), month: MONTH_NAMES[match[2].toLowerCase()], day: Number(match[1]) };
    }
    return null;
  }

  function validDateOfBirth(value) {
    const parsed = parseDateCandidate(value);
    return parsed !== null && validDateParts(parsed.year, parsed.month, parsed.day);
  }

  function contextSuggestsBirth(text, start, end) {
    const before = text.slice(Math.max(0, start - 72), start);
    const after = text.slice(end, Math.min(text.length, end + 56));
    const context = before + ' ' + after;
    return /\b(?:dob|date of birth|birthdate|birth date|born)\b/i.test(context);
  }

  function detectDatesOfBirth(text) {
    return collectRegex(text, DOB_DATE_RE, 'DATE_OF_BIRTH', (source, start, end, value) => {
      return hasAlphaNumericBoundary(source, start, end) && validDateOfBirth(value) && contextSuggestsBirth(source, start, end);
    }, (value) => {
      const parsed = parseDateCandidate(value);
      return { isoDate: parsed ? `${String(parsed.year).padStart(4, '0')}-${String(parsed.month).padStart(2, '0')}-${String(parsed.day).padStart(2, '0')}` : '' };
    });
  }

  function ibanCheck(value) {
    const compact = asText(value).replace(/\s+/g, '').toUpperCase();
    if (!/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(compact)) return false;
    if (compact.length < 15 || compact.length > 34) return false;
    const expectedLength = IBAN_COUNTRY_LENGTHS[compact.slice(0, 2)];
    if (expectedLength && compact.length !== expectedLength) return false;
    const rearranged = compact.slice(4) + compact.slice(0, 4);
    let remainder = 0;
    for (const char of rearranged) {
      if (char >= '0' && char <= '9') {
        remainder = (remainder * 10 + (char.charCodeAt(0) - 48)) % 97;
      } else if (char >= 'A' && char <= 'Z') {
        remainder = (remainder * 100 + (char.charCodeAt(0) - 55)) % 97;
      } else {
        return false;
      }
    }
    return remainder === 1;
  }

  function detectIbans(text) {
    const found = [];
    const validate = (source, start, end, value) => {
      return hasAlphaNumericBoundary(source, start, end) && ibanCheck(value);
    };
    const details = (value) => {
      const compact = value.replace(/\s+/g, '').toUpperCase();
      return { country: compact.slice(0, 2), last4: compact.slice(-4) };
    };
    found.push(...collectRegex(text, IBAN_COMPACT_RE, 'IBAN', validate, details));
    found.push(...collectRegex(text, IBAN_SPACED_RE, 'IBAN', validate, details));
    return found;
  }

  function detectStreetAddresses(text) {
    return collectRegex(text, STREET_ADDRESS_RE, 'STREET_ADDRESS', (source, start, end) => {
      return hasAlphaNumericBoundary(source, start, end);
    });
  }

  /*
   * Person names. This is a heuristic, not a name dictionary: a capitalized name is reported when a nearby cue
   * (label, role, greeting, sign-off, verb) or a matching first.last email address says it is a person. Every other
   * mention of a reported name is then reported too.
   */
  const NAME_WORD = "\\p{Lu}[\\p{L}\\p{M}]{1,40}(?:['\\u2019-]\\p{L}[\\p{L}\\p{M}]{0,40}){0,3}";
  const NAME_PARTICLE = '(?:(?:de|del|della|da|di|du|la|le|van|von|der|den|bin|ibn|al|el)[ \\t]+){0,2}';
  const NAME_GAP = '[ \\t]+';
  const NAME_LEFT = '^|[^\\p{L}\\p{N}_]';

  function nameSource(minWords) {
    return `(?:${NAME_WORD}|\\p{Lu}\\.)(?:${NAME_GAP}${NAME_PARTICLE}(?:${NAME_WORD}|\\p{Lu}\\.?(?![\\p{L}\\p{N}]))){${minWords - 1},3}`;
  }

  // Cues ignore case while the name itself stays case-sensitive, so the i flag cannot be used.
  function anyCase(words) {
    return '(?:' + words.map((word) => word.replace(/[a-z]/g, (char) => `[${char.toUpperCase()}${char}]`).replace(/ /g, '[ \\t_-]?')).join('|') + ')';
  }

  const NAME_FIELD_OWNERS = anyCase([
    'customer', 'patient', 'client', 'user', 'employee', 'member', 'guest', 'tenant', 'student', 'applicant',
    'contact', 'account holder', 'card holder', 'caller', 'sender', 'recipient', 'beneficiary', 'guardian',
    'parent', 'full', 'first', 'last', 'legal', 'preferred', 'given', 'family', 'middle', 'maiden'
  ]);
  const NAME_LABEL_END = '["\']?[ \\t]*[:=][ \\t]*["\']?';
  const NAME_ROLES = anyCase([
    'customer', 'patient', 'client', 'user', 'employee', 'member', 'guest', 'tenant', 'student', 'applicant',
    'caller', 'sender', 'recipient', 'beneficiary', 'guardian', 'nurse', 'doctor', 'colleague', 'coworker', 'manager'
  ]);
  const NAME_ROLE_LABELS = anyCase([
    'customer', 'patient', 'client', 'user', 'employee', 'member', 'guest', 'tenant', 'student', 'applicant',
    'caller', 'sender', 'recipient', 'beneficiary', 'guardian', 'from', 'to', 'cc', 'attn', 'attention', 'contact',
    'account holder', 'card holder', 'signed', 'signed by', 'signature', 'author', 'physician', 'doctor', 'provider',
    'nurse', 'assigned to', 'prepared by', 'submitted by', 'requested by', 'reported by',
    'manager', 'owner', 'reporter', 'responsible'
  ]);
  const NAME_VERBS = '(?:asked|asks|called|calls|said|says|wrote|writes|emailed|requested|requests|reported|reports|replied|complained|contacted|confirmed|told|signed|submitted|purchased|bought|ordered|paid|lives|lived|needs|wants|wanted|claims|claimed|stated|mentioned|presented|arrived|visited|received)';
  const NAME_POSSESSIONS = '(?:account|order|card|phone|number|email|address|refund|invoice|record|records|chart|file|profile|ticket|request|password|salary|appointment|prescription|diagnosis|claim|case|home|birthday)';

  const NAME_CUES = Object.freeze([
    { before: `${NAME_FIELD_OWNERS}[ \\t_-]?[Nn](?:ame|AME)${NAME_LABEL_END}`, min: 1, caps: true },
    { left: '^|[{,;(|]', before: `[ \\t]*["']?[Nn](?:ame|AME)${NAME_LABEL_END}`, min: 1, caps: true },
    { before: `${NAME_ROLE_LABELS}${NAME_LABEL_END}`, min: 2, caps: true },
    { before: `${NAME_ROLES}(?:[ \\t]+(?:named|called|is))?,?[ \\t]+`, min: 2 },
    { before: '(?:[Mm]rs?|[Mm]s|[Mm]x|[Mm]iss|[Dd]r|[Pp]rof|[Pp]rofessor)\\.?[ \\t]+', min: 1 },
    { before: `${anyCase(['hi', 'hello', 'hey', 'dear', 'good morning', 'good afternoon', 'good evening', 'thanks', 'thank you', 'cheers'])},?[ \\t]+`, min: 1 },
    { before: `${anyCase(['my name is', 'name is'])}[ \\t]+`, min: 1 },
    { before: `(?:[Ii][ \\t]+am|[Ii]['\\u2019]m|[Tt]his[ \\t]+is)[ \\t]+`, min: 2 },
    { before: `${anyCase(['contact', 'call', 'email', 'ask', 'tell', 'refund', 'notify', 'message', 'on behalf of', 'signed by', 'prepared by', 'submitted by', 'requested by', 'spoke with', 'spoke to', 'reply to'])}[ \\t]+`, min: 2 },
    {
      before: `${anyCase(['best', 'best regards', 'kind regards', 'warm regards', 'regards', 'sincerely', 'thanks', 'many thanks', 'thank you', 'cheers', 'yours truly', 'respectfully'])}(?:,[ \\t]+|[,.!]?[ \\t]*(?:\\r?\\n[ \\t]*){1,2}(?:[-~][ \\t]*)?)`,
      min: 1,
      caps: true,
      after: '(?=[ \\t]*(?:[\\r\\n,|]|(?![^])))'
    },
    { before: '', min: 2, after: `(?=[ \\t]+(?:(?:has|had|just|also|then|recently)[ \\t]+)?${NAME_VERBS}(?![\\p{L}\\p{N}_]))` },
    { before: '', min: 2, after: `(?=[ \\t]+${NAME_POSSESSIONS}(?![\\p{L}\\p{N}_]))`, possessive: true }
  ].map((cue) => Object.freeze({
    re: new RegExp(`((?:${cue.left || NAME_LEFT})${cue.before})(${nameSource(cue.min)})${cue.after || ''}`, 'gmu'),
    min: cue.min,
    caps: Boolean(cue.caps),
    possessive: Boolean(cue.possessive)
  })));

  // Forms such as "customer name: mira chen" are explicit enough to accept lowercase.
  const LOWERCASE_NAME_RE = new RegExp(
    `((?:${NAME_LEFT})${NAME_FIELD_OWNERS}[ \\t_-]?[Nn](?:ame|AME)${NAME_LABEL_END})(\\p{L}[\\p{L}\\p{M}'.-]{1,40}(?:[ \\t]+\\p{L}[\\p{L}\\p{M}'.-]{0,40}){1,2})(?=[ \\t]*(?:["',;|)\\r\\n]|(?![^])))`, 'gmu');

  function wordSet(words) {
    return new Set(words.split(' '));
  }

  const NOT_NAME_WORDS = wordSet('a the this that these those it its he she they we you your our their his her when while if after before because since then than and or but for from with without about yesterday today tomorrow tonight monday tuesday wednesday thursday friday saturday sunday january february march april june july august september october november december please also however can could would should what who whom why how where which there everyone everybody all folks world again advance sir madam friend friends colleagues hi hello hey dear thanks thank regards sincerely cheers mr mrs ms miss dr prof not none null unknown missing redacted provided same below above pending confidential phone email mail mobile cell fax address date dob ssn id number name initials card account order invoice ticket subject re fwd cc bcc status note notes summary reason message male female');
  const ORGANIZATION_WORDS = wordSet('inc llc ltd corp corporation company co gmbh plc group holdings trading cooperative bank credit union university college school hospital clinic institute foundation association agency department dept office team support service services success care sales billing finance payroll operations marketing engineering security admin administrator help desk customer customers client clients patient patients user users employee employees member members guest manager management cloud api server database system systems platform software app portal dashboard guide policy plan report review request experience journey relations resources street avenue road lane drive boulevard city county state states');
  // Parts of a name that are also ordinary words are hidden only inside the full name, never on their own.
  const ORDINARY_NAME_WORDS = wordSet('will may mark grace hope faith joy rose bill art rich grant chase drew frank pat sue bob rob jack gene june april august page long price best young king white black brown green gray grey rice wood woods stone field fields brook banks day days case cook baker carter first new north south east west major general power powers love good wise small little short strong sharp bright rush street park parks church hill lake rivers early holiday summer winter english french call church ford chance early bond cash penny sunny van den der');

  // Returns the person-name slice of a capitalized run, or null when what is left does not look like a person.
  function trimName(run, cue) {
    const words = [];
    const wordRe = /[^ \t]+/g;
    let match;
    while ((match = wordRe.exec(run)) !== null) words.push({ text: match[0], start: match.index });
    const key = (word) => word.text.toLowerCase().replace(/['\u2019]s$/, '').replace(/\.$/, '');

    while (words.length > 0 && NOT_NAME_WORDS.has(key(words[0]))) words.shift();
    let min = cue.min;
    for (let index = 0; index < words.length; index += 1) {
      const organization = ORGANIZATION_WORDS.has(key(words[index]));
      const acronym = !cue.caps && /^\p{Lu}{2,}$/u.test(words[index].text);
      if (organization || acronym || NOT_NAME_WORDS.has(key(words[index]))) {
        if (organization) min = Math.max(min, 2);
        words.length = index;
        break;
      }
    }
    if (words.length < min || !words.some((word) => /\p{L}{2}/u.test(word.text))) return null;
    const start = words[0].start;
    const last = words[words.length - 1];
    const value = run.slice(start, last.start + last.text.length).replace(/['\u2019][sS]$/, '');
    return { start, value };
  }

  function emailNames(text) {
    const pairs = [];
    for (const email of detectEmails(text)) {
      const local = email.value.slice(0, email.value.lastIndexOf('@')).split('+')[0];
      const parts = local.split(/[._-]+/).map((part) => part.replace(/\d+$/, '').toLowerCase()).filter(Boolean);
      if (parts.length < 2 || parts.length > 3) continue;
      const ends = [parts[0], parts[parts.length - 1]];
      if (ends.every((part) => /^[a-z]{2,40}$/.test(part) && !NOT_NAME_WORDS.has(part) && !ORGANIZATION_WORDS.has(part))) pairs.push(ends);
    }
    return pairs;
  }

  function detectPersonNames(text) {
    const found = [];
    const names = new Set();
    const add = (start, value, basis) => {
      found.push({ type: 'PERSON_NAME', start, end: start + value.length, value, details: { basis } });
      names.add(value);
    };

    for (const cue of NAME_CUES) {
      cue.re.lastIndex = 0;
      let match;
      while ((match = cue.re.exec(text)) !== null) {
        if (cue.possessive && !/['\u2019]s$/i.test(match[2])) continue;
        const name = trimName(match[2], cue);
        if (name) add(match.index + match[1].length + name.start, name.value, 'context');
      }
    }

    LOWERCASE_NAME_RE.lastIndex = 0;
    let labelled;
    while ((labelled = LOWERCASE_NAME_RE.exec(text)) !== null) {
      const words = labelled[2].toLowerCase().split(/[ \t]+/);
      if (words.some((word) => NOT_NAME_WORDS.has(word) || ORGANIZATION_WORDS.has(word))) continue;
      add(labelled.index + labelled[1].length, labelled[2], 'context');
    }

    const findAll = (source, flags, basis) => {
      const re = new RegExp(`(${NAME_LEFT})(${source})(?![\\p{L}\\p{N}_])`, flags);
      let match;
      while ((match = re.exec(text)) !== null) {
        add(match.index + match[1].length, match[2], basis);
      }
    };

    const pairs = emailNames(text).map(([first, last]) => {
      return `${first}${NAME_GAP}(?:\\p{L}\\.?${NAME_GAP})?${last}|${last},?${NAME_GAP}${first}`;
    });
    if (pairs.length > 0) findAll(Array.from(new Set(pairs)).join('|'), 'giu', 'email');

    if (names.size > 0) {
      const full = Array.from(names);
      const parts = new Set();
      for (const name of full) {
        for (const part of name.split(/[ \t,]+/)) {
          if (/^\p{Lu}[\p{L}\p{M}'\u2019-]{2,}$/u.test(part) && !ORDINARY_NAME_WORDS.has(part.toLowerCase())) parts.add(part);
        }
      }
      const longestFirst = (a, b) => b.length - a.length;
      const multiWord = full.filter((name) => /[ \t]/.test(name)).sort(longestFirst);
      if (multiWord.length > 0) findAll(multiWord.map((name) => name.split(/[ \t]+/).map(escapeRegExp).join('\\s+')).join('|'), 'giu', 'repeat');
      if (parts.size > 0) findAll(Array.from(parts).sort(longestFirst).map(escapeRegExp).join('|'), 'gu', 'repeat');
    }
    return found;
  }

  function escapeRegExp(value) {
    return asText(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function parseCustomTerms(input) {
    const rawItems = Array.isArray(input) ? input : asText(input).split(/\r?\n/);
    const terms = [];
    const warnings = [];
    const seen = new Set();

    rawItems.forEach((rawItem, index) => {
      let raw = '';
      let label = '';
      let kind = 'literal';
      let flags = 'gi';
      let boundary = true;

      if (rawItem && typeof rawItem === 'object') {
        raw = asText(rawItem.value || rawItem.pattern || rawItem.term || '');
        label = asText(rawItem.label || '');
        kind = asText(rawItem.kind || rawItem.type || 'literal').toLowerCase();
        flags = asText(rawItem.flags || 'gi');
        boundary = rawItem.boundary !== false;
      } else {
        raw = asText(rawItem).trim();
      }

      if (!raw) return;

      if (!label) label = raw.length > 42 ? raw.slice(0, 39) + '...' : raw;

      if (raw.startsWith('/') && raw.lastIndexOf('/') > 0) {
        const lastSlash = raw.lastIndexOf('/');
        const possibleFlags = raw.slice(lastSlash + 1);
        if (/^[dgimsuvy]*$/.test(possibleFlags)) {
          kind = 'regex';
          flags = possibleFlags || 'gi';
          raw = raw.slice(1, lastSlash);
        }
      } else if (/^(?:regex|re):/i.test(raw)) {
        kind = 'regex';
        raw = raw.replace(/^(?:regex|re):/i, '').trim();
      } else if (/^(?:literal|lit):/i.test(raw)) {
        kind = 'literal';
        raw = raw.replace(/^(?:literal|lit):/i, '').trim();
      }

      if (!raw) return;
      const dedupeKey = `${kind}\u0000${flags}\u0000${raw}`;
      if (seen.has(dedupeKey)) return;
      seen.add(dedupeKey);

      const term = {
        id: `custom-${index + 1}`,
        kind: kind === 'regex' ? 'regex' : 'literal',
        source: raw,
        label,
        flags,
        boundary
      };

      try {
        const baseFlags = term.kind === 'literal' ? 'gi' : term.flags;
        const flagsWithGlobal = baseFlags.includes('g') ? baseFlags : baseFlags + 'g';
        const source = term.kind === 'literal' ? escapeRegExp(term.source) : term.source;
        term.compiledFlags = flagsWithGlobal;
        term.regex = new RegExp(source, flagsWithGlobal);
        terms.push(term);
      } catch (error) {
        warnings.push(`Custom term ${index + 1} was ignored because its pattern is invalid.`);
      }
    });

    return { terms, warnings };
  }

  function detectCustomTerms(text, customTerms) {
    const parsed = typeof customTerms === 'object' && customTerms && Array.isArray(customTerms.terms)
      ? customTerms
      : parseCustomTerms(customTerms);
    const found = [];
    for (const term of parsed.terms) {
      const regex = new RegExp(term.regex.source, term.regex.flags);
      found.push(...collectRegex(text, regex, 'CUSTOM_TERMS', (source, start, end, value) => {
        if (term.boundary && !hasAlphaNumericBoundary(source, start, end)) return false;
        return value.length > 0;
      }, () => ({ customLabel: term.label, customKind: term.kind })));
    }
    return { findings: found, warnings: parsed.warnings };
  }

  function overlaps(a, b) {
    return a.start < b.end && b.start < a.end;
  }

  function resolveOverlaps(candidates) {
    const sorted = candidates.slice().sort((a, b) => {
      const priorityA = CATEGORY_META[a.type].priority;
      const priorityB = CATEGORY_META[b.type].priority;
      if (priorityA !== priorityB) return priorityA - priorityB;
      const lengthA = a.end - a.start;
      const lengthB = b.end - b.start;
      if (lengthA !== lengthB) return lengthB - lengthA;
      if (a.start !== b.start) return a.start - b.start;
      if (a.end !== b.end) return a.end - b.end;
      const typeOrder = a.type.localeCompare(b.type);
      if (typeOrder !== 0) return typeOrder;
      return a.value.localeCompare(b.value);
    });

    const selected = [];
    for (const candidate of sorted) {
      if (!selected.some((existing) => overlaps(existing, candidate))) {
        selected.push(candidate);
      }
    }

    return selected.sort((a, b) => {
      if (a.start !== b.start) return a.start - b.start;
      if (a.end !== b.end) return b.end - a.end;
      return a.type.localeCompare(b.type);
    });
  }

  function countCategories(findings) {
    const counts = {};
    for (const category of CATEGORY_ORDER) counts[category] = 0;
    for (const finding of findings) counts[finding.type] += 1;
    return counts;
  }

  function frameworkExposure(findings) {
    const exposure = {};
    for (const framework of FRAMEWORK_ORDER) {
      exposure[framework] = { count: 0, categories: {} };
    }
    for (const finding of findings) {
      for (const framework of finding.frameworks) {
        exposure[framework].count += 1;
        exposure[framework].categories[finding.type] = (exposure[framework].categories[finding.type] || 0) + 1;
      }
    }
    return exposure;
  }

  function contextFor(text, start, end) {
    const before = text.slice(Math.max(0, start - 28), start);
    const after = text.slice(end, Math.min(text.length, end + 28));
    return (before + ' [entity] ' + after).replace(/\s+/g, ' ').trim();
  }

  function enrichFinding(candidate, index, text) {
    const meta = CATEGORY_META[candidate.type];
    return Object.freeze({
      id: `F${index + 1}`,
      type: candidate.type,
      label: meta.label,
      start: candidate.start,
      end: candidate.end,
      length: candidate.end - candidate.start,
      value: candidate.value,
      frameworks: meta.frameworks.slice(),
      riskWeight: meta.riskWeight,
      details: Object.assign({}, candidate.details || {}),
      maskedValue: maskEntity(candidate.type, candidate.value),
      context: contextFor(text, candidate.start, candidate.end)
    });
  }

  function normalizePolicy(options) {
    const source = options && typeof options === 'object' ? options : {};
    const enabled = {};
    const inputEnabled = source.enabled && typeof source.enabled === 'object' ? source.enabled : {};
    for (const category of CATEGORY_ORDER) {
      enabled[category] = inputEnabled[category] !== false;
    }
    const mode = MODE_ORDER.includes(source.mode) ? source.mode : 'pseudonymize';
    return {
      mode,
      enabled,
      customTerms: source.customTerms == null ? [] : source.customTerms
    };
  }

  function scan(input, options) {
    const text = asText(input);
    const policy = normalizePolicy(options);
    const warnings = [];
    const candidates = [];

    if (policy.enabled.EMAIL) candidates.push(...detectEmails(text));
    if (policy.enabled.PHONE) candidates.push(...detectPhones(text));
    if (policy.enabled.SSN) candidates.push(...detectSsns(text));
    if (policy.enabled.CREDIT_CARD) candidates.push(...detectCreditCards(text));
    if (policy.enabled.API_KEY) candidates.push(...detectApiKeys(text));
    if (policy.enabled.IPV4) candidates.push(...detectIpv4(text));
    if (policy.enabled.DATE_OF_BIRTH) candidates.push(...detectDatesOfBirth(text));
    if (policy.enabled.IBAN) candidates.push(...detectIbans(text));
    if (policy.enabled.STREET_ADDRESS) candidates.push(...detectStreetAddresses(text));
    if (policy.enabled.PERSON_NAME) candidates.push(...detectPersonNames(text));
    if (policy.enabled.CUSTOM_TERMS) {
      const custom = detectCustomTerms(text, policy.customTerms);
      candidates.push(...custom.findings);
      warnings.push(...custom.warnings);
    }

    const unique = [];
    const seen = new Set();
    for (const candidate of candidates) {
      const key = `${candidate.type}:${candidate.start}:${candidate.end}:${candidate.value}`;
      if (!seen.has(key)) {
        seen.add(key);
        unique.push(candidate);
      }
    }

    const resolved = resolveOverlaps(unique);
    const findings = resolved.map((candidate, index) => enrichFinding(candidate, index, text));
    const enabledCategories = CATEGORY_ORDER.filter((category) => policy.enabled[category]);

    return {
      inputLength: text.length,
      findings,
      warnings,
      enabledCategories,
      categoryCounts: countCategories(findings),
      frameworkExposure: frameworkExposure(findings)
    };
  }

  function tokenLabelFor(type) {
    return CATEGORY_META[type].tokenLabel;
  }

  function tokenFor(type, index) {
    return `[${tokenLabelFor(type)}_${index}]`;
  }

  function createEmptyVault(mode) {
    return {
      format: VAULT_FORMAT,
      version: 1,
      mode: MODE_ORDER.includes(mode) ? mode : 'pseudonymize',
      entries: [],
      keyToToken: Object.create(null),
      nextIndex: Object.create(null)
    };
  }

  function tokenIndex(token) {
    const match = /_(\d+)\]$/.exec(asText(token));
    return match ? Number(match[1]) : 0;
  }

  function addVaultEntry(vault, entry) {
    if (!entry || !CATEGORY_META[entry.type] || typeof entry.value !== 'string' || typeof entry.token !== 'string') return false;
    const expectedPrefix = `[${tokenLabelFor(entry.type)}_`;
    if (!entry.token.startsWith(expectedPrefix) || !/\]$/.test(entry.token)) return false;
    if (vault.entries.some((existing) => existing.token === entry.token)) return false;
    const cleanEntry = Object.freeze({
      token: entry.token,
      type: entry.type,
      value: entry.value
    });
    vault.entries.push(cleanEntry);
    vault.keyToToken[`${entry.type}\u0000${entry.value}`] = entry.token;
    const next = Math.max(vault.nextIndex[entry.type] || 1, tokenIndex(entry.token) + 1);
    vault.nextIndex[entry.type] = next;
    return true;
  }

  function createVault(seed, mode) {
    const vault = createEmptyVault(mode || (seed && seed.mode) || 'pseudonymize');
    if (seed && Array.isArray(seed.entries)) {
      for (const entry of seed.entries) addVaultEntry(vault, entry);
    }
    return vault;
  }

  function maskEntity(type, value) {
    const text = asText(value);
    const digits = text.replace(/\D/g, '');
    const last4 = digits.length >= 4 ? digits.slice(-4) : text.slice(-4);

    if (type === 'EMAIL') {
      const at = text.lastIndexOf('@');
      if (at > 0) {
        const local = text.slice(0, at);
        const domain = text.slice(at + 1);
        return `${local.charAt(0) || '*'}***@${domain}`;
      }
      return '[MASKED:EMAIL]';
    }
    if (type === 'PHONE') return `***-***-${last4 || '0000'}`;
    if (type === 'SSN') return `***-**-${last4 || '0000'}`;
    if (type === 'CREDIT_CARD') return `****-****-****-${last4 || '0000'}`;
    if (type === 'API_KEY') {
      if (/^AKIA[0-9A-Z]{16}$/.test(text)) return `AKIA...${last4}`;
      if (/^sk_live_/.test(text)) return `sk_live_...${last4}`;
      if (/^sk-/.test(text)) return `sk-...${last4}`;
      if (/^ghp_/.test(text)) return `ghp_...${last4}`;
      if (/^eyJ/.test(text)) return `eyJ...${last4}`;
      return `[MASKED:API_KEY ${last4}]`;
    }
    if (type === 'IPV4') {
      const parts = text.split('.');
      return `***.***.***.${parts[3] || '0'}`;
    }
    if (type === 'DATE_OF_BIRTH') {
      const year = (text.match(/(\d{4})/) || [])[1] || '****';
      if (/^\d{4}-/.test(text)) return `${year}-**-**`;
      return `**/**/${year}`;
    }
    if (type === 'IBAN') {
      const compact = text.replace(/\s+/g, '').toUpperCase();
      return `${compact.slice(0, 4)} **** **** ${compact.slice(-4)}`;
    }
    if (type === 'STREET_ADDRESS') return '[MASKED:STREET_ADDRESS]';
    if (type === 'PERSON_NAME') return '[MASKED:PERSON_NAME]';
    if (type === 'CUSTOM_TERMS') return '[MASKED:CUSTOM_TERM]';
    return '[MASKED:ENTITY]';
  }

  function redactionLabel(type) {
    return type === 'CUSTOM_TERMS' ? 'CUSTOM_TERM' : type;
  }

  // Summary for shared reports. It names the kind of value found and never carries a character, digit, or hash of it.
  function redactedSummary(finding) {
    const details = finding.details || {};
    const kind = details.brand || details.keyKind || '';
    return `[REDACTED:${redactionLabel(finding.type)}${kind ? ` ${kind}` : ''}]`;
  }

  function replacementFor(finding, mode, vault) {
    if (mode === 'redact') return `[REDACTED:${redactionLabel(finding.type)}]`;
    if (mode === 'mask') return maskEntity(finding.type, finding.value);

    const key = `${finding.type}\u0000${finding.value}`;
    let token = vault.keyToToken[key];
    if (!token) {
      const next = vault.nextIndex[finding.type] || 1;
      token = tokenFor(finding.type, next);
      addVaultEntry(vault, { token, type: finding.type, value: finding.value });
    }
    return token;
  }

  function replaceFindings(text, findings, replacementById) {
    let output = '';
    let cursor = 0;
    for (const finding of findings) {
      output += text.slice(cursor, finding.start);
      output += replacementById.get(finding.id) || finding.value;
      cursor = finding.end;
    }
    output += text.slice(cursor);
    return output;
  }

  function estimateTokens(text) {
    const value = asText(text).trim();
    if (!value) return 0;
    return Math.max(1, Math.ceil(Array.from(value).length / 4));
  }

  function scoreFindings(findings) {
    const counts = countCategories(findings || []);
    let total = 0;
    for (const category of CATEGORY_ORDER) {
      const count = counts[category] || 0;
      if (count > 0) {
        total += CATEGORY_META[category].riskWeight * (1 + 0.35 * (count - 1));
      }
    }
    return Math.max(0, Math.min(100, Math.round(total)));
  }

  function riskBand(score) {
    if (score <= 0) return 'Clean';
    if (score < 25) return 'Low';
    if (score < 50) return 'Moderate';
    if (score < 75) return 'High';
    return 'Critical';
  }

  function assessCompliance(beforeText, afterText, beforeFindings, afterFindings) {
    const before = beforeFindings || [];
    const after = afterFindings || [];
    const scoreBefore = scoreFindings(before);
    const scoreAfter = scoreFindings(after);
    const tokensBefore = estimateTokens(beforeText);
    const tokensAfter = estimateTokens(afterText);
    const tokenDelta = tokensAfter - tokensBefore;
    return {
      riskScore: scoreBefore,
      riskBand: riskBand(scoreBefore),
      residualRiskScore: scoreAfter,
      residualRiskBand: riskBand(scoreAfter),
      riskReduction: Math.max(0, scoreBefore - scoreAfter),
      riskReductionPercent: scoreBefore === 0 ? 0 : Math.round(((scoreBefore - scoreAfter) / scoreBefore) * 100),
      categoryCounts: countCategories(before),
      residualCategoryCounts: countCategories(after),
      frameworkExposure: frameworkExposure(before),
      residualFrameworkExposure: frameworkExposure(after),
      tokensBefore,
      tokensAfter,
      tokenDelta,
      tokenDeltaPercent: tokensBefore === 0 ? 0 : Math.round((tokenDelta / tokensBefore) * 100)
    };
  }

  function scrub(input, options) {
    const text = asText(input);
    const policy = normalizePolicy(options);
    const scanResult = scan(text, policy);
    const vault = createVault(options && options.vault, policy.mode);
    vault.mode = policy.mode;
    const replacementById = new Map();

    for (const finding of scanResult.findings) {
      replacementById.set(finding.id, replacementFor(finding, policy.mode, vault));
    }

    const scrubbedText = replaceFindings(text, scanResult.findings, replacementById);
    const residualScan = scan(scrubbedText, policy);
    const compliance = assessCompliance(text, scrubbedText, scanResult.findings, residualScan.findings);

    const findings = scanResult.findings.map((finding) => Object.freeze(Object.assign({}, finding, {
      replacement: replacementById.get(finding.id),
      token: policy.mode === 'pseudonymize' ? replacementById.get(finding.id) : null
    })));

    return {
      mode: policy.mode,
      originalText: text,
      scrubbedText,
      findings,
      warnings: scanResult.warnings.slice(),
      vault,
      compliance,
      policy: exportablePolicy(policy)
    };
  }

  function pseudonymize(input, options) {
    return scrub(input, Object.assign({}, options || {}, { mode: 'pseudonymize' }));
  }

  function mask(input, options) {
    return scrub(input, Object.assign({}, options || {}, { mode: 'mask' }));
  }

  function redact(input, options) {
    return scrub(input, Object.assign({}, options || {}, { mode: 'redact' }));
  }

  function rehydrate(input, vaultInput) {
    const text = asText(input);
    const vault = createVault(vaultInput || null, vaultInput && vaultInput.mode);
    const tokenToValue = Object.create(null);
    for (const entry of vault.entries) tokenToValue[entry.token] = entry.value;

    const placeholderRe = /\[([A-Z][A-Z0-9_]*)_(\d{1,4})\]/g;
    const unknownMap = new Map();
    const restoredTokens = [];
    let restoredCount = 0;
    let output = '';
    let cursor = 0;
    let match;

    while ((match = placeholderRe.exec(text)) !== null) {
      const token = match[0];
      output += text.slice(cursor, match.index);
      if (Object.prototype.hasOwnProperty.call(tokenToValue, token)) {
        output += tokenToValue[token];
        restoredCount += 1;
        if (!restoredTokens.includes(token)) restoredTokens.push(token);
      } else {
        output += token;
        if (!unknownMap.has(token)) {
          unknownMap.set(token, { token, occurrences: [], typeHint: match[1], index: Number(match[2]) });
        }
        unknownMap.get(token).occurrences.push(match.index);
      }
      cursor = match.index + token.length;
    }
    output += text.slice(cursor);

    const unknownPlaceholders = Array.from(unknownMap.values()).map((item) => Object.freeze(item));
    return {
      text: output,
      restoredCount,
      restoredTokens,
      unknownPlaceholders,
      unknownCount: unknownPlaceholders.length,
      hasUnknownPlaceholders: unknownPlaceholders.length > 0
    };
  }

  function safeCell(value) {
    let text = asText(value);
    if (/^[\t\r ]*[=+\-@]/.test(text)) text = `'${text}`;
    return `"${text.replace(/"/g, '""')}"`;
  }

  function exportCsv(findingsInput, options) {
    const findings = Array.isArray(findingsInput) ? findingsInput : (findingsInput && findingsInput.findings) || [];
    const includeRaw = Boolean(options && options.includeRaw);
    const rows = [[
      'finding_id',
      'category',
      'frameworks',
      'start',
      'end',
      'token',
      includeRaw ? 'raw_value' : 'safe_value',
      'length'
    ]];

    for (const finding of findings) {
      rows.push([
        finding.id,
        finding.type,
        (finding.frameworks || []).join('; '),
        finding.start,
        finding.end,
        finding.token || '',
        includeRaw ? finding.value : redactedSummary(finding),
        finding.length
      ]);
    }

    return rows.map((row) => row.map(safeCell).join(',')).join('\n') + '\n';
  }

  function markdownEscape(value) {
    return asText(value).replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
  }

  function exportMarkdown(report, options) {
    const includeRaw = Boolean(options && options.includeRaw);
    const source = report && typeof report === 'object' ? report : {};
    const compliance = source.compliance || assessCompliance('', '', [], []);
    const findings = Array.isArray(source.findings) ? source.findings : [];
    const lines = [];
    lines.push('# PiiScrub privacy audit brief');
    lines.push('');
    lines.push(`Mode: ${source.mode || 'pseudonymize'}`);
    lines.push(`Leak risk score: ${compliance.riskScore} / 100 (${compliance.riskBand})`);
    lines.push(`Residual score after scrubbing: ${compliance.residualRiskScore} / 100 (${compliance.residualRiskBand})`);
    lines.push(`Estimated tokens before: ${compliance.tokensBefore}`);
    lines.push(`Estimated tokens after: ${compliance.tokensAfter}`);
    lines.push(`Estimated token delta: ${compliance.tokenDelta}`);
    lines.push('');
    lines.push('## Framework exposure');
    lines.push('');
    for (const framework of FRAMEWORK_ORDER) {
      const exposure = compliance.frameworkExposure[framework] || { count: 0 };
      lines.push(`- ${framework}: ${exposure.count} finding${exposure.count === 1 ? '' : 's'}`);
    }
    lines.push('');
    lines.push('## Entity ledger');
    lines.push('');
    lines.push('| ID | Category | Token | Frameworks | Safe value |');
    lines.push('| --- | --- | --- | --- | --- |');
    if (findings.length === 0) {
      lines.push('| None | No entities detected |  |  |  |');
    } else {
      for (const finding of findings) {
        const value = includeRaw ? finding.value : redactedSummary(finding);
        lines.push(`| ${markdownEscape(finding.id)} | ${markdownEscape(finding.type)} | ${markdownEscape(finding.token || '')} | ${markdownEscape((finding.frameworks || []).join('; '))} | ${markdownEscape(value)} |`);
      }
    }
    lines.push('');
    lines.push('Raw values stay in the local vault unless a raw vault export is explicitly created.');
    lines.push('');
    return lines.join('\n');
  }

  function exportablePolicy(policy) {
    const normalized = normalizePolicy(policy || {});
    const parsed = parseCustomTerms(normalized.customTerms);
    return {
      mode: normalized.mode,
      enabled: Object.assign({}, normalized.enabled),
      customTerms: parsed.terms.map((term) => ({
        kind: term.kind,
        value: term.source,
        label: term.label,
        flags: term.kind === 'regex' ? term.flags : undefined,
        boundary: term.boundary
      }))
    };
  }

  function exportPolicy(policy) {
    const payload = {
      format: POLICY_EXPORT_FORMAT,
      version: 1,
      policy: exportablePolicy(policy || {})
    };
    return JSON.stringify(payload, null, 2);
  }

  function restorePolicy(payloadInput) {
    let payload = payloadInput;
    if (typeof payloadInput === 'string') {
      try {
        payload = JSON.parse(payloadInput);
      } catch (error) {
        throw new Error('Invalid policy export: not valid JSON.');
      }
    }
    if (!payload || payload.format !== POLICY_EXPORT_FORMAT || payload.version !== 1 || !payload.policy) {
      throw new Error('Invalid policy export format.');
    }
    const policy = payload.policy;
    if (!MODE_ORDER.includes(policy.mode)) throw new Error('Invalid policy export mode.');
    if (!policy.enabled || typeof policy.enabled !== 'object') throw new Error('Invalid policy category toggles.');
    const enabled = {};
    for (const category of CATEGORY_ORDER) {
      if (policy.enabled[category] === undefined && LATER_CATEGORIES.includes(category)) {
        enabled[category] = true;
        continue;
      }
      if (typeof policy.enabled[category] !== 'boolean') throw new Error(`Missing policy toggle for ${category}.`);
      enabled[category] = policy.enabled[category];
    }
    if (!Array.isArray(policy.customTerms)) throw new Error('Invalid custom terms in policy export.');
    const customTerms = policy.customTerms.map((term) => {
      if (!term || typeof term !== 'object') throw new Error('Invalid custom term entry.');
      const kind = term.kind === 'regex' ? 'regex' : term.kind === 'literal' ? 'literal' : null;
      if (!kind || typeof term.value !== 'string' || term.value.length === 0) throw new Error('Invalid custom term value.');
      if (kind === 'regex') {
        try {
          new RegExp(term.value, term.flags || 'gi');
        } catch (error) {
          throw new Error('Invalid custom regular expression.');
        }
      }
      return {
        kind,
        value: term.value,
        label: typeof term.label === 'string' ? term.label : term.value,
        flags: typeof term.flags === 'string' ? term.flags : 'gi',
        boundary: term.boundary !== false
      };
    });
    return { mode: policy.mode, enabled, customTerms };
  }

  function exportVault(vaultInput, options) {
    const includeRaw = Boolean(options && options.includeRaw);
    const vault = createVault(vaultInput || null, vaultInput && vaultInput.mode);
    const payload = {
      format: VAULT_EXPORT_FORMAT,
      version: 1,
      mode: vault.mode,
      rawValuesIncluded: includeRaw,
      warning: includeRaw
        ? 'This file contains raw vault values. Store it only in a trusted local location and delete it when no longer needed.'
        : 'Raw vault values are omitted. This audit export cannot rehydrate placeholders.',
      entries: vault.entries.map((entry) => {
        const base = {
          token: entry.token,
          type: entry.type
        };
        if (includeRaw) base.value = entry.value;
        return base;
      })
    };
    return JSON.stringify(payload, null, 2);
  }

  function restoreVault(payloadInput) {
    let payload = payloadInput;
    if (typeof payloadInput === 'string') {
      try {
        payload = JSON.parse(payloadInput);
      } catch (error) {
        throw new Error('Invalid vault export: not valid JSON.');
      }
    }
    if (!payload || payload.format !== VAULT_EXPORT_FORMAT || payload.version !== 1) {
      throw new Error('Invalid vault export format.');
    }
    if (payload.rawValuesIncluded !== true) {
      throw new Error('This vault export omits raw values and cannot be restored for rehydration.');
    }
    if (!MODE_ORDER.includes(payload.mode)) throw new Error('Invalid vault mode.');
    if (!Array.isArray(payload.entries)) throw new Error('Invalid vault entries.');

    const vault = createEmptyVault(payload.mode);
    const seenTokens = new Set();
    const seenValues = new Set();
    for (const entry of payload.entries) {
      if (!entry || typeof entry !== 'object') throw new Error('Invalid vault entry.');
      if (!CATEGORY_META[entry.type]) throw new Error('Invalid vault entry category.');
      if (typeof entry.token !== 'string' || typeof entry.value !== 'string' || entry.value.length === 0) {
        throw new Error('Invalid vault token or value.');
      }
      const expected = new RegExp(`^\\[${tokenLabelFor(entry.type)}_\\d{1,4}\\]$`);
      if (!expected.test(entry.token)) throw new Error('Vault token does not match its category.');
      if (seenTokens.has(entry.token) || seenValues.has(`${entry.type}\u0000${entry.value}`)) {
        throw new Error('Duplicate vault token or value.');
      }
      seenTokens.add(entry.token);
      seenValues.add(`${entry.type}\u0000${entry.value}`);
      if (!addVaultEntry(vault, entry)) throw new Error('Vault entry could not be restored.');
    }
    return vault;
  }

  const STARTER_DOCUMENTS = Object.freeze([
    Object.freeze({
      id: 'billing-escalation',
      title: 'Customer Support Billing Escalation',
      label: 'Synthetic fixture. Name, email, phone, valid Luhn Visa test card, and address.',
      text: [
        'SYNTHETIC TRAINING FIXTURE. No real customer, card, or address is represented.',
        '',
        'Support summary: Mira Chen asked for a refund review after a duplicate annual plan charge.',
        'Customer email: mira.chen@example.com',
        'Callback phone: +1 (415) 555-0198',
        'Card on file: 4111 1111 1111 1111',
        'Billing address: 1280 Harbor View Lane, Apt 4B, Springfield, IL 62704',
        '',
        'Draft the response politely, cite the refund amount as 189.00 USD, and do not include internal agent notes.'
      ].join('\n')
    }),
    Object.freeze({
      id: 'clinical-intake',
      title: 'Clinical Intake Note',
      label: 'Synthetic fixture. HIPAA Safe Harbor identifiers.',
      text: [
        'SYNTHETIC CLINICAL TRAINING NOTE. All identifiers are fake and created for redaction testing.',
        '',
        'Patient initials: R.T.',
        'DOB: 03/14/1985',
        'SSN: 123-45-6789',
        'Email: rt.patient@example.org',
        'Phone: (312) 555-0147',
        'Home address: 42 Cedar Hollow Road, Unit 7, Springfield, IL 62701',
        'Clinic workstation IP noted in the intake audit: 192.168.4.21',
        '',
        'Summarize the intake concern in neutral language for a care coordinator.'
      ].join('\n')
    }),
    Object.freeze({
      id: 'production-error-log',
      title: 'Production Error Log with Leaked Keys',
      label: 'Synthetic fixture. AWS style key, JWT, bearer secret, and IPv4.',
      text: [
        'SYNTHETIC OPERATIONS LOG. These are nonfunctional training secrets for detector testing only.',
        '',
        '2026-11-18T04:12:07Z ERROR deploy-worker-3 credential leak in pasted config',
        'aws_access_key_id = AKIAIOSFODNN7EXAMPLE',
        'jwt = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aGV0aWMtZGVtbyIsImlhdCI6MTUxNjIzOTAyMn0.c2hvcnQtc2lnbmF0dXJlLXZhbHVl',
        'authorization = Bearer abcdef1234567890abcdef1234567890',
        'edge_node = 203.0.113.44',
        'operator = devops@example.net',
        '',
        'Explain the likely blast radius and give a safe incident response checklist.'
      ].join('\n')
    }),
    Object.freeze({
      id: 'wire-payroll',
      title: 'International Wire and HR Payroll Snippet',
      label: 'Synthetic fixture. Valid mod-97 IBAN and controlled SSN.',
      text: [
        'SYNTHETIC FINANCE AND HR FIXTURE. Account values are public format-test values, not real accounts.',
        '',
        'Wire recipient: Example Trading Cooperative',
        'Recipient IBAN: GB29 NWBK 6016 1331 9268 19',
        'Payroll employee SSN: 219-09-9999',
        'HR contact: payroll@example.com',
        'Phone for confirmation: +44 20 7946 0958',
        '',
        'Prepare a concise payment exception summary for finance operations.'
      ].join('\n')
    }),
    Object.freeze({
      id: 'clean-prescrubbed',
      title: 'Clean Pre-Scrubbed Prompt',
      label: 'Synthetic fixture. Zero expected risk plus false-positive controls.',
      text: [
        'SYNTHETIC CLEAN PROMPT FIXTURE.',
        '',
        'Please compare two fulfillment plans for order ID 8675309012345678. The identifier is an internal order number, not a payment card.',
        'The release note mentions v1.2.3 and the invalid network example 10.256.1.1 only as documentation strings.',
        'A routine renewal date of 2027-01-15 appears without any birth context.',
        'No customer name, account number, secret, street address, or direct identifier is intentionally included.',
        '',
        'Return a concise comparison table and one recommendation.'
      ].join('\n')
    })
  ]);

  return Object.freeze({
    version: ENGINE_VERSION,
    CATEGORY_ORDER,
    CATEGORY_META,
    FRAMEWORK_ORDER,
    MODE_ORDER,
    STARTER_DOCUMENTS,
    scan,
    scrub,
    pseudonymize,
    mask,
    redact,
    rehydrate,
    createVault,
    resolveOverlaps,
    assessCompliance,
    scoreFindings,
    riskBand,
    estimateTokens,
    luhnCheck,
    ibanCheck,
    cardBrand,
    maskEntity,
    redactedSummary,
    parseCustomTerms,
    exportCsv,
    exportMarkdown,
    exportPolicy,
    restorePolicy,
    exportVault,
    restoreVault
  });
});
