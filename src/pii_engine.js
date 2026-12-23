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
      label: 'API key, token, or password',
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

  // Singular and plural names for reporting how many findings of each category remain. They never describe a value.
  const CATEGORY_COUNT_LABELS = Object.freeze({
    EMAIL: Object.freeze(['email address', 'email addresses']),
    PHONE: Object.freeze(['phone number', 'phone numbers']),
    SSN: Object.freeze(['Social Security number', 'Social Security numbers']),
    CREDIT_CARD: Object.freeze(['payment card number', 'payment card numbers']),
    API_KEY: Object.freeze(['API key, token, or password', 'API keys, tokens, or passwords']),
    IPV4: Object.freeze(['IPv4 address', 'IPv4 addresses']),
    DATE_OF_BIRTH: Object.freeze(['date of birth', 'dates of birth']),
    IBAN: Object.freeze(['IBAN', 'IBANs']),
    STREET_ADDRESS: Object.freeze(['street address', 'street addresses']),
    PERSON_NAME: Object.freeze(['person name', 'person names']),
    CUSTOM_TERMS: Object.freeze(['custom sensitive term', 'custom sensitive terms'])
  });

  // A scrub that still leaves a known pattern searches its text again, up to this many passes in all.
  const MAX_SCRUB_PASSES = 3;

  const EMAIL_RE = /[A-Za-z0-9](?:[A-Za-z0-9._%+-]{0,62}[A-Za-z0-9])?@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
  const NANP_PHONE_RE = /(?:\+?1[\s/.-]?)?(?:\([2-9]\d{2}\)[\s/.-]?|[2-9]\d{2}[\s/.-])\d{3}[\s/.-]\d{4}/g;
  const COMPACT_NANP_PHONE_RE = /(?:\+?1[ .-]?)?(?:\([2-9]\d{2}\)|[2-9]\d{2})[ .-]?[2-9]\d{2}[ .-]?\d{4}/g;
  const INTERNATIONAL_PHONE_RE = /\+\d{1,3}(?:[\s.-]\d{1,8}){2,5}/g;
  const E164_PHONE_RE = /\+\d{8,15}/g;
  const SSN_RE = /\d{3}-\d{2}-\d{4}/g;
  const LOOSE_SSN_RE = /\d{3}[ .-]?\d{2}[ .-]?\d{4}/g;
  const SSN_CONTEXT_RE = /(?:^|[^A-Za-z0-9])(?:ssns?|ss\s?#|social\s+security|soc(?:ial)?\.?\s+sec)(?![A-Za-z])/i;
  const CARD_CANDIDATE_RE = /(?:\d[ -]?){12,18}\d/g;
  const IPV4_RE = /\d{1,3}(?:\.\d{1,3}){3}/g;
  const IBAN_COMPACT_RE = /\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/gi;
  const IBAN_SPACED_RE = /\b[A-Z]{2}\d{2}(?:\s[A-Z0-9]{4}){2,7}(?:\s[A-Z0-9]{1,4})?\b/gi;
  const MONTH_SOURCE = '(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|Aug(?:ust)?|Sep(?:tember)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)';
  const DOB_DATE_RE = new RegExp(
    '\\b(?:\\d{1,2}[./-]\\d{1,2}[./-](?:\\d{2}|\\d{4})|' +
    `${MONTH_SOURCE}\\s+\\d{1,2},\\s*\\d{4}|\\d{1,2}\\s+${MONTH_SOURCE}\\s+\\d{4}|` +
    `\\d{4}[-/]\\d{1,2}[-/]\\d{1,2}|\\d{1,2}-${MONTH_SOURCE}\\.?-(?:\\d{2}|\\d{4}))\\b`,
    'gi'
  );

  // A street address is a house number, up to four name words, and a suffix. The unit, city, state, and ZIP that
  // follow are added one piece at a time, and a piece is never allowed to run past the end of its sentence.
  const STREET_SUFFIXES = Object.freeze([
    'Street', 'St', 'Avenue', 'Ave', 'Boulevard', 'Blvd', 'Road', 'Rd', 'Drive', 'Dr', 'Lane', 'Ln', 'Way',
    'Terrace', 'Terr', 'Place', 'Pl', 'Circle', 'Cir', 'Court', 'Ct', 'Highway', 'Hwy', 'Parkway', 'Pkwy',
    'Plaza', 'Square', 'Sq', 'Park', 'Alley', 'Trail', 'Trl', 'Ridge', 'Grove', 'View', 'Hollow'
  ]);
  // These also end ordinary phrases such as "3 event loop", so they count only when a unit, city, state, or ZIP follows.
  const STREET_TAIL_SUFFIXES = Object.freeze(['loop', 'path', 'run', 'walk', 'point', 'row', 'crossing', 'landing']);
  const STREET_UNIT_WORDS = Object.freeze([
    'Apartment', 'Apt', 'Unit', 'Suite', 'Ste', 'Floor', 'Fl', 'Room', 'Rm', 'Building', 'Bldg', 'Flat', 'Lot'
  ]);
  // Words that join a number to a place-like word in ordinary speech, such as "3 miles down the road".
  const STREET_NAME_STOP_WORDS = Object.freeze((
    'a an the and or but nor so yet for of to in on at by from with without into onto upon over under after before since ' +
    'until than then as if when while where which that this these those is are was were be been being am has have had do ' +
    'does did can could will would shall should may might must not no it its they them we you he she his her ours theirs ' +
    'yours my mine me us him i near off out up down through across along around behind beyond between beside against ' +
    'toward towards via per about above below ' +
    'mile miles km kms kilometer kilometers kilometre kilometres meter meters metre metres foot feet inch inches yard ' +
    'yards wheel wheels lane lanes point points step steps star stars tier tiers man men woman women person people ' +
    'player players hour hours hr hrs day days week weeks month months year years minute minutes min sec byte bytes ' +
    'bit bits core cores thread threads user users node nodes port ports seat seats page pages chapter chapters ' +
    'section sections part parts item items entry entries record records field fields unit units package packages ' +
    'module modules class classes file files line lines row rows column columns figure figures table tables percent ' +
    'percentage degree degrees liter liters litre litres gallon gallons pound pounds lb lbs kg gram grams ounce ounces'
  ).split(' '));
  const US_STATE_CODES = Object.freeze([
    'AL', 'AK', 'AZ', 'AR', 'CA', 'CO', 'CT', 'DE', 'DC', 'FL', 'GA', 'HI', 'ID', 'IL', 'IN', 'IA', 'KS', 'KY', 'LA',
    'ME', 'MD', 'MA', 'MI', 'MN', 'MS', 'MO', 'MT', 'NE', 'NV', 'NH', 'NJ', 'NM', 'NY', 'NC', 'ND', 'OH', 'OK', 'OR',
    'PA', 'RI', 'SC', 'SD', 'TN', 'TX', 'UT', 'VT', 'VA', 'WA', 'WV', 'WI', 'WY', 'PR', 'GU', 'VI'
  ]);
  const US_STATE_NAMES = Object.freeze([
    'Alabama', 'Alaska', 'Arizona', 'Arkansas', 'California', 'Colorado', 'Connecticut', 'Delaware', 'Florida',
    'Georgia', 'Hawaii', 'Idaho', 'Illinois', 'Indiana', 'Iowa', 'Kansas', 'Kentucky', 'Louisiana', 'Maine',
    'Maryland', 'Massachusetts', 'Michigan', 'Minnesota', 'Mississippi', 'Missouri', 'Montana', 'Nebraska', 'Nevada',
    'New Hampshire', 'New Jersey', 'New Mexico', 'New York', 'North Carolina', 'North Dakota', 'Ohio', 'Oklahoma',
    'Oregon', 'Pennsylvania', 'Rhode Island', 'South Carolina', 'South Dakota', 'Tennessee', 'Texas', 'Utah',
    'Vermont', 'Virginia', 'Washington', 'West Virginia', 'Wisconsin', 'Wyoming', 'District of Columbia',
    'Puerto Rico', 'Guam', 'Virgin Islands'
  ]);
  const CITY_PARTICLES = new Set([
    'de', 'del', 'della', 'da', 'di', 'du', 'd', 'l', 'la', 'le', 'los', 'las', 'dos', 'das', 'do', 'van', 'von',
    'der', 'den', 'el', 'al', 'bin', 'ibn', 'mac', 'mc', 'ter'
  ]);
  const CITY_ABBREVIATION = '(?:st|mt|ft|ste)\\.[ \\t]+';

  function longestFirst(words) {
    return words.slice().sort((a, b) => b.length - a.length).join('|');
  }

  const STREET_NAME_WORD = `(?!(?:${longestFirst(STREET_NAME_STOP_WORDS)})(?![\\p{L}\\p{N}]))(?:[\\p{L}][\\p{L}\\p{N}'\\u2019-]*|(?:st|mt|ft|no|[nsew]|jr|sr|dr|mr|mrs|ms)\\.|\\d{1,3}(?:st|nd|rd|th))`;
  const STREET_UNIT = `(?:${longestFirst(STREET_UNIT_WORDS)}|#)`;
  const STREET_UNIT_VALUE = '[\\p{L}\\p{N}]+(?:-[\\p{L}\\p{N}]+)*';
  const STREET_CORE_RE = new RegExp(
    `(?:${STREET_UNIT}[ \\t]*\\.?[ \\t]*#?[ \\t]*${STREET_UNIT_VALUE}[ \\t]*,?[ \\t]*)?` +
    `\\b\\d{1,6}[\\p{L}]?(?:[ \\t]+\\d{1,3}/\\d{1,3})?[ \\t]+(?:${STREET_NAME_WORD}[ \\t]+){1,4}` +
    `((?:${longestFirst(STREET_SUFFIXES.concat(STREET_TAIL_SUFFIXES))}))(?![\\p{L}\\p{N}])`,
    'giu'
  );

  const CITY_WORD = `(?=[\\p{L}][\\p{L}'\\u2019-])[\\p{L}]+(?:[-'\\u2019][\\p{L}]+)*`;
  const CITY_RUN = `${CITY_WORD}(?:[ \\t]+${CITY_WORD}){0,3}`;
  const US_STATE = `(?:${longestFirst(US_STATE_CODES)}|${longestFirst(US_STATE_NAMES)}|D\\.C\\.|D\\.?C\\.?)(?![\\p{L}])`;
  const STREET_LEAD = '[ \\t]*,?[ \\t]*';
  // Each pattern is sticky: it is tried at the exact point where the previous piece ended.
  const STREET_TAIL = Object.freeze({
    directional: new RegExp('[ \\t]+(?:NE|NW|SE|SW|[NSEW]|North|South|East|West)(?![\\p{L}])', 'yu'),
    unit: new RegExp(`[ \\t]*(?:\\.,|,|\\.)?[ \\t]*${STREET_UNIT}[ \\t]*\\.?[ \\t]*#?[ \\t]*${STREET_UNIT_VALUE}(?![\\p{L}\\p{N}-])`, 'iyu'),
    commaCity: new RegExp(`(?:[ \\t]*\\.)?[ \\t]*,[ \\t]*(?:${CITY_ABBREVIATION})?${CITY_RUN}`, 'iyu'),
    spacedCity: new RegExp(`[ \\t]+${CITY_RUN}`, 'iyu'),
    lineCity: new RegExp(`[ \\t]*\\r?\\n[ \\t]*${CITY_RUN}`, 'iyu'),
    cityWord: new RegExp(`${CITY_WORD}(?![\\p{L}])`, 'iyu'),
    cityAbbreviation: new RegExp(CITY_ABBREVIATION, 'iyu'),
    cityGap: new RegExp('[ \\t]+', 'y'),
    stateUpper: new RegExp(`${STREET_LEAD}${US_STATE}`, 'yu'),
    stateLower: new RegExp(`[ \\t]*,?[ \\t]*(?:${longestFirst(US_STATE_CODES)})(?![\\p{L}])(?=[ \\t]+\\d{5}(?![\\p{N}]))`, 'iyu'),
    stateName: new RegExp(`[ \\t]*,?[ \\t]*(?:${longestFirst(US_STATE_NAMES)})(?![\\p{L}])`, 'iyu'),
    zip: new RegExp('(?:[ \\t]+|,[ \\t]*)\\d{5}(?:-\\d{4})?(?![\\p{L}\\p{N}])', 'yu'),
    country: new RegExp('[ \\t]*,?[ \\t]*(?:USA|U\\.S\\.A\\.|United States(?: of America)?)(?![\\p{L}])', 'yu')
  });

  function matchAt(pattern, text, index) {
    pattern.lastIndex = index;
    return pattern.exec(text);
  }

  function isTitleWord(word) {
    if (/^\p{Lu}/u.test(word)) return true;
    return /^\p{L}+[-'\u2019]/u.test(word) && CITY_PARTICLES.has(word.split(/[-'\u2019]/)[0].toLowerCase());
  }

  // Walks matched city text word by word, so every shorter candidate has an exact end offset.
  function cityWords(matched) {
    const rest = matched.replace(/^[\t\r\n .,]+/, '');
    let cursor = matched.length - rest.length;
    const words = [];
    const ends = [];
    const abbreviation = matchAt(STREET_TAIL.cityAbbreviation, matched, cursor);
    if (abbreviation) cursor += abbreviation[0].length;
    for (let guard = 0; guard < 5; guard += 1) {
      const word = matchAt(STREET_TAIL.cityWord, matched, cursor);
      if (!word) break;
      cursor += word[0].length;
      words.push(word[0]);
      ends.push(cursor);
      const gap = matchAt(STREET_TAIL.cityGap, matched, cursor);
      if (!gap) break;
      cursor += gap[0].length;
    }
    return { words, ends };
  }

  function stateOrZipFollows(text, index) {
    return ['stateUpper', 'stateLower', 'stateName', 'zip'].some((name) => matchAt(STREET_TAIL[name], text, index) !== null);
  }

  // Returns where the address ends and whether a unit, city, state, or ZIP was found after the street itself.
  function streetTail(text, coreEnd) {
    let end = coreEnd;
    let hasTail = false;
    const take = (step) => {
      if (!step) return;
      end += step[0].length;
      hasTail = true;
    };

    const directional = matchAt(STREET_TAIL.directional, text, end);
    if (directional) end += directional[0].length;
    take(matchAt(STREET_TAIL.unit, text, end));

    // A city after a comma is taken when its words are capitalised. Without a comma, or in lower case, a city is
    // taken only when a state or ZIP follows, which is what keeps ordinary words from being read as a city.
    const commaCity = matchAt(STREET_TAIL.commaCity, text, end);
    const otherCity = commaCity ? null : (matchAt(STREET_TAIL.spacedCity, text, end) || matchAt(STREET_TAIL.lineCity, text, end));
    const city = commaCity || otherCity;
    if (city) {
      const walk = cityWords(city[0]);
      for (let count = walk.words.length; count >= 1; count -= 1) {
        const candidateEnd = end + walk.ends[count - 1];
        if ((commaCity && walk.words.slice(0, count).every(isTitleWord)) || stateOrZipFollows(text, candidateEnd)) {
          end = candidateEnd;
          hasTail = true;
          break;
        }
      }
    }

    take(matchAt(STREET_TAIL.stateUpper, text, end) || matchAt(STREET_TAIL.stateLower, text, end) || matchAt(STREET_TAIL.stateName, text, end));
    take(matchAt(STREET_TAIL.zip, text, end));
    take(matchAt(STREET_TAIL.country, text, end));
    return { end, hasTail };
  }

  const API_KEY_PATTERNS = Object.freeze([
    Object.freeze({ kind: 'OpenAI-style key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g }),
    Object.freeze({ kind: 'AWS access key id', re: /\bAKIA[0-9A-Z]{16}\b/g }),
    Object.freeze({ kind: 'GitHub personal access token', re: /\bghp_[A-Za-z0-9]{20,}\b/g }),
    Object.freeze({ kind: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{20,}/g }),
    Object.freeze({ kind: 'GitHub app or OAuth token', re: /\bgh[ousr]_[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{8,}){0,2}/g }),
    Object.freeze({ kind: 'Slack token', re: /\b(?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{10,}/g }),
    Object.freeze({ kind: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35,}/g }),
    Object.freeze({ kind: 'Stripe secret key', re: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g }),
    Object.freeze({ kind: 'Stripe publishable key', re: /\bpk_(?:live|test)_[A-Za-z0-9]{16,}\b/g }),
    Object.freeze({ kind: 'JWT', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g }),
    Object.freeze({ kind: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._~+/-]{20,}={0,2}\b/g }),
    Object.freeze({ kind: 'Google OAuth client secret', re: /\bGOCSPX-[A-Za-z0-9_-]{18,}/g }),
    Object.freeze({ kind: 'npm access token', re: /\bnpm_[A-Za-z0-9]{36}\b/g }),
    Object.freeze({ kind: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g }),
    Object.freeze({ kind: 'Slack webhook URL', re: /\bhooks\.slack\.com\/services\/[A-Za-z0-9]+\/[A-Za-z0-9]+\/[A-Za-z0-9]{16,}/g }),
    Object.freeze({ kind: 'URL with embedded credentials', re: /[A-Za-z][A-Za-z0-9+.-]{1,31}:\/\/[^\s:/"'<>]+:[^\s@/"'<>]+@[A-Za-z0-9.-]+/g })
  ]);

  // Labels whose value is a secret. A label is matched wherever it ends, so "DB_PASSWORD" and "userPassword" both
  // count. Each pattern ends with its value, either quoted or bare, and only the value is reported, so the label
  // stays in the scrubbed prompt and the surrounding file or sentence still reads correctly.
  const LABELLED_PATTERNS = Object.freeze([
    Object.freeze({
      kind: 'AWS secret access key',
      minimum: 40,
      strict: false,
      re: /\baws_secret_access_key["']?[ \t]*([:=])[ \t]*(?:"([A-Za-z0-9/+=]{40})"|'([A-Za-z0-9/+=]{40})'|([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=]))/gi
    }),
    Object.freeze({
      kind: 'Labelled password',
      minimum: 6,
      strict: false,
      re: /(?:password|passwd|pwd)\b["']?[ \t]*([:=])[ \t]*(?:"([^"\r\n]{6,256})"|'([^'\r\n]{6,256})'|([^\s"',;:<>()[\]{}\\|`^]{6,256}))/gi
    }),
    Object.freeze({
      kind: 'Labelled secret',
      minimum: 16,
      strict: true,
      re: /(?:api[_-]?key|api[_-]?secret|(?:client|oauth|signing|shared|jwt|consumer|webhook)[_-]?secret|secret[_-]?key|(?:access|auth|session|refresh)[_-]?token|token|private[_-]?key|account[_-]?key|encryption[_-]?key|master[_-]?key)\b["']?[ \t]*([:=])[ \t]*(?:"([^"\r\n]{16,512})"|'([^'\r\n]{16,512})'|([^\s"',;:<>()[\]{}\\|`^]{16,512}))/gi
    })
  ]);
  // Values that name a placeholder, a status, or a line of code are not secrets.
  const SECRET_PLACEHOLDER_RE = /^(?:\*{3,}|[xX]{4,}|-{3,}|\.{3})|(?:^|[_-])(?:your|here|placeholder|replace|insert|sample|dummy|example)(?:$|[_-])/i;
  const SECRET_STATUS_RE = /^(?:your|password|passwd|pwd|incorrect|invalid|expired|required|missing|unknown|disabled|locked|wrong|failed|failure|mismatch|changed|reset|sent|accepted|rejected|blocked|attempt|attempts|null|none|nil|undefined|true|false|yes|no)$/i;
  const SECRET_REFERENCE_RE = /^(?:[A-Za-z_][\w$]*(?:\.[\w$]+)+(?:\(\))?|[A-Za-z_][\w$]*\(\)?|\$[\w({].*)$/;
  const PRIVATE_KEY_HEADER_RE = /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/g;
  const PRIVATE_KEY_END_RE = /-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----/g;
  const PRIVATE_KEY_LINE_RE = /^[ \t]*[A-Za-z0-9/+=]{16,80}[ \t]*$/;
  // A key block is never longer than this, so an END line further away belongs to some other block.
  const PRIVATE_KEY_BLOCK_LIMIT = 65536;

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

  // A number written as the value of an order, invoice, tracking number, or similar reference is an identifier.
  const PHONE_REFERENCE_LABEL_RE = /\b(?:order|invoice|tracking|reference|ref|ticket|case|claim|policy|prescription|reservation|booking|confirmation|transaction|purchase|shipment|waybill|serial|vin|imei|isbn|sku|upc|asin|batch|lot|model|version|build|hash|uuid|guid|account|member|loyalty|coupon|promo|voucher|application|petition|report|incident|asset|badge|agreement|contract|renewal|subscription)(?:[ \t]*(?:id|no|number|num|#))?[ \t]*[:=]?[ \t]*$/i;

  function followsReferenceLabel(text, start) {
    return PHONE_REFERENCE_LABEL_RE.test(text.slice(Math.max(0, start - 48), start));
  }

  function detectPhones(text) {
    const found = [];
    found.push(...collectRegex(text, NANP_PHONE_RE, 'PHONE', (source, start, end, value) => {
      if (!hasAlphaNumericBoundary(source, start, end)) return false;
      if (!value.startsWith('+') && followsReferenceLabel(source, start)) return false;
      const digits = digitCount(value);
      if (digits === 10) return true;
      return digits === 11 && value.replace(/\D/g, '').startsWith('1');
    }, () => ({ format: 'North American' })));

    found.push(...collectRegex(text, COMPACT_NANP_PHONE_RE, 'PHONE', (source, start, end, value) => {
      if (!value.startsWith('+') && followsReferenceLabel(source, start)) return false;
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
    found.push(...detectPrivateKeys(text));
    found.push(...detectLabelledSecrets(text));
    return found;
  }

  // A private key is reported as one block, from its BEGIN line to its END line. A block that was cut off before
  // its END line still covers the base64 lines that follow the BEGIN line.
  function detectPrivateKeys(text) {
    const found = [];
    // The END lines are collected once, so each BEGIN line is closed by the next END line after it.
    const closings = [];
    PRIVATE_KEY_END_RE.lastIndex = 0;
    let closing;
    while ((closing = PRIVATE_KEY_END_RE.exec(text)) !== null) closings.push({ index: closing.index, end: closing.index + closing[0].length });
    let nextClosing = 0;

    PRIVATE_KEY_HEADER_RE.lastIndex = 0;
    let header;
    while ((header = PRIVATE_KEY_HEADER_RE.exec(text)) !== null) {
      const start = header.index;
      let end = start + header[0].length;
      while (nextClosing < closings.length && closings[nextClosing].index < end) nextClosing += 1;
      const match = closings[nextClosing];
      if (match && match.index - end <= PRIVATE_KEY_BLOCK_LIMIT) {
        end = match.end;
        nextClosing += 1;
      } else {
        // Cover the short base64 lines that follow a BEGIN line whose END line is missing. Only the next line is
        // read at each step, so a long prompt costs no more than its length.
        let lineEnd = text.indexOf('\n', end);
        while (lineEnd !== -1) {
          const nextLineEnd = text.indexOf('\n', lineEnd + 1);
          const line = text.slice(lineEnd + 1, nextLineEnd === -1 ? text.length : nextLineEnd);
          if (!PRIVATE_KEY_LINE_RE.test(line.replace(/\r$/, ''))) break;
          end = nextLineEnd === -1 ? text.length : nextLineEnd;
          lineEnd = nextLineEnd;
        }
      }
      found.push({ type: 'API_KEY', start, end, value: text.slice(start, end), details: { keyKind: 'Private key' } });
      PRIVATE_KEY_HEADER_RE.lastIndex = end;
    }
    return found;
  }

  // Returns the value of a labelled match, or null when that value is a placeholder, a status, or a line of code.
  // A bare value that is written only in letters is accepted for a password after "=" or in mixed case, because a
  // passphrase can be plain words, and for any other secret only when it also has a digit or a symbol.
  function labelledValue(match, text, item) {
    const quoted = Boolean(match[2] || match[3]);
    const value = match[2] || match[3] || match[4];
    if (!value || value.length < item.minimum) return null;
    if (SECRET_PLACEHOLDER_RE.test(value) || SECRET_STATUS_RE.test(value) || SECRET_REFERENCE_RE.test(value)) return null;
    if (!quoted) {
      const after = text.charAt(match.index + match[0].length);
      if (after === '(' || after === '[') return null;
      const digitOrSymbol = /[\d_@#$%&+=?!,./-]/.test(value);
      const mixedCase = /[a-z]/.test(value) && /[A-Z]/.test(value);
      if (!digitOrSymbol && (item.strict || (match[1] === ':' && !mixedCase))) return null;
    }
    return { value, quoted };
  }

  function detectLabelledSecrets(text) {
    const found = [];
    for (const item of LABELLED_PATTERNS) {
      item.re.lastIndex = 0;
      let match;
      while ((match = item.re.exec(text)) !== null) {
        const labelled = labelledValue(match, text, item);
        if (!labelled) continue;
        const value = labelled.value;
        const start = match.index + match[0].length - value.length - (labelled.quoted ? 1 : 0);
        if (!hasAlphaNumericBoundary(text, start, start + value.length)) continue;
        found.push({
          type: 'API_KEY',
          start,
          end: start + value.length,
          value,
          details: { keyKind: item.kind, labelled: true }
        });
      }
    }
    return found;
  }

  // Zero-padded groups belong to version numbers such as 20.04, and so does a dotted number written right after a
  // product name. Neither is read as an address unless the text labels it as one.
  const IPV4_PRODUCT_PREFIX_RE = /\b(?:ubuntu|debian|fedora|centos|red hat|windows|macos|mac os|ios|android|chrome|chromium|firefox|edge|safari|node|python|java|kernel|openssl|nginx|apache|postgres|mysql|ruby|php|docker|kubernetes|git|npm)\s*[:=]?\s*$/i;
  const IPV4_ADDRESS_LABEL_RE = /\b(?:ip|ipv4|host|hostname|addr|address|gateway|node|server|src|dst|source|destination|remote|local|client|peer|origin)\s*[:=]?\s*$/i;

  function detectIpv4(text) {
    return collectRegex(text, IPV4_RE, 'IPV4', (source, start, end, value) => {
      if (!hasIpBoundary(source, start, end)) return false;
      const prefix = source.slice(Math.max(0, start - 12), start);
      const label = source.slice(Math.max(0, start - 32), start);
      if (/\b(?:version|v)\s*$/i.test(prefix)) return false;
      if (IPV4_PRODUCT_PREFIX_RE.test(prefix)) return false;
      const zeroPadded = value.split('.').some((part) => part.length > 1 && part.charAt(0) === '0');
      if (zeroPadded && !IPV4_ADDRESS_LABEL_RE.test(label)) return false;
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
    let match = /^(\d{4})[-/](\d{1,2})[-/](\d{1,2})$/.exec(value);
    if (match) {
      return { year: Number(match[1]), month: Number(match[2]), day: Number(match[3]) };
    }
    match = /^(\d{1,2})[./-](\d{1,2})[./-](\d{2}|\d{4})$/.exec(value);
    if (match) {
      let year = Number(match[3]);
      if (match[3].length === 2) year += year <= 29 ? 2000 : 1900;
      const first = Number(match[1]);
      const second = Number(match[2]);
      // When only one reading puts the day first, as in 13/01/1990, that reading is used.
      const dayFirst = first > 12 && second <= 12;
      return { year, month: dayFirst ? second : first, day: dayFirst ? first : second };
    }
    match = new RegExp(`^(\\d{1,2})-(${MONTH_SOURCE})\\.?-(\\d{2}|\\d{4})$`).exec(value);
    if (match) {
      let year = Number(match[3]);
      if (match[3].length === 2) year += year <= 29 ? 2000 : 1900;
      return { year, month: MONTH_NAMES[match[2].toLowerCase()], day: Number(match[1]) };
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

  // The words that mark a date as a birth date. The same words are the cue that may stand near a date in prose
  // and the header that may stand above a column of a table.
  const BIRTH_WORD_SOURCE = '(?:dob|date of birth|birthdate|birth date|birthday|born)';
  const BIRTH_CONTEXT_RE = new RegExp(`\\b${BIRTH_WORD_SOURCE}\\b`, 'i');

  function contextSuggestsBirth(text, start, end) {
    const before = text.slice(Math.max(0, start - 72), start);
    const after = text.slice(end, Math.min(text.length, end + 56));
    const context = before + ' ' + after;
    return BIRTH_CONTEXT_RE.test(context);
  }

  // A column of birth dates in a table is known by its header, so a date is found however wide the table is. A
  // header is a line of at least two cells in which one cell is a birth word, with up to two words such as
  // "patient" before it. A row is a line that follows the header before any empty line and whose cell in that
  // column holds a date and nothing else.
  const BIRTH_COLUMN_OWNER_SOURCE = "(?:(?:patient|student|employee|customer|client|user|member|person|child|dependent|applicant|insured|guardian|mother|father|spouse)(?:'s)?[ \\t]+){0,2}";
  const BIRTH_COLUMN_LABEL_RE = new RegExp(`^${BIRTH_COLUMN_OWNER_SOURCE}${BIRTH_WORD_SOURCE}$`, 'i');
  const WHOLE_DATE_RE = new RegExp(`^${DOB_DATE_RE.source}$`, 'i');
  const TABLE_DELIMITERS = Object.freeze([',', '\t', ';', '|']);

  // Returns the delimiter that splits a line into the most cells, or null when the line has none.
  function tableDelimiter(line) {
    let best = null;
    let bestCount = 0;
    for (const delimiter of TABLE_DELIMITERS) {
      let count = 0;
      for (let index = line.indexOf(delimiter); index !== -1; index = line.indexOf(delimiter, index + 1)) count += 1;
      if (count > bestCount) {
        best = delimiter;
        bestCount = count;
      }
    }
    return best;
  }

  // Splits a line into its cells, each with the place where it starts and ends in the whole text. A cell that
  // starts with a quote mark keeps the delimiters inside it, and a doubled quote mark inside it stands for one.
  function tableCells(line, delimiter, base) {
    const cells = [];
    let start = 0;
    let quoted = false;
    for (let index = 0; index < line.length; index += 1) {
      const char = line.charAt(index);
      if (char === delimiter && !quoted) {
        cells.push({ start: base + start, end: base + index });
        start = index + 1;
      } else if (char === '"') {
        if (quoted) {
          if (line.charAt(index + 1) === '"') index += 1;
          else quoted = false;
        } else if (line.slice(start, index).trim() === '') {
          quoted = true;
        }
      }
    }
    cells.push({ start: base + start, end: base + line.length });
    return cells;
  }

  // Reads one cell: the text between its quote marks, if it has any, with the spaces taken off.
  function cellText(text, cell) {
    let value = text.slice(cell.start, cell.end).trim();
    if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) value = value.slice(1, -1).replace(/""/g, '"').trim();
    return value;
  }

  // Returns where a cell holds its date, or null when the cell holds anything but one date.
  function cellDate(text, cell) {
    const value = cellText(text, cell);
    if (!WHOLE_DATE_RE.test(value) || !validDateOfBirth(value)) return null;
    const start = text.indexOf(value, cell.start);
    return { start, end: start + value.length };
  }

  // Tells whether a cell is the header of a column of birth dates. The asterisk of a required field and a note in
  // brackets or after a colon, such as "DOB (YYYY-MM-DD):", are not part of the header.
  function isBirthColumnLabel(text, cell) {
    const value = cellText(text, cell).replace(/\*+/g, '').replace(/(?:\([^()]*\)|:)+[ \t]*$/, '').trim();
    return BIRTH_COLUMN_LABEL_RE.test(value);
  }

  function birthColumnDates(text) {
    const dates = [];
    // The column of birth dates of the table the line is in. It lasts until the next empty line.
    let header = null;
    let offset = 0;
    for (const line of text.split('\n')) {
      const base = offset;
      offset += line.length + 1;
      const body = line.endsWith('\r') ? line.slice(0, -1) : line;
      if (/^\s*$/.test(body)) {
        header = null;
        continue;
      }
      const delimiter = tableDelimiter(body);
      let cells = null;
      if (header) {
        // A line without the delimiter is one cell, so it can hold a date of the first column only.
        if (delimiter === header.delimiter) cells = tableCells(body, delimiter, base);
        else if (!delimiter) cells = [{ start: base, end: base + body.length }];
        if (cells && cells.length > header.column) {
          const date = cellDate(text, cells[header.column]);
          if (date) dates.push(date);
        }
      }
      if (!cells) cells = delimiter ? tableCells(body, delimiter, base) : null;
      if (cells && cells.length > 1) {
        const column = cells.findIndex((cell) => isBirthColumnLabel(text, cell));
        if (column !== -1) header = { delimiter, column };
      }
    }
    return dates;
  }

  function detectDatesOfBirth(text) {
    const candidates = collectRegex(text, DOB_DATE_RE, 'DATE_OF_BIRTH', (source, start, end, value) => {
      return hasAlphaNumericBoundary(source, start, end) && validDateOfBirth(value);
    });
    if (candidates.length === 0) return candidates;

    // A date is a birth date when a birth word stands near it or when it lies in a column of birth dates.
    const column = new Set();
    if (BIRTH_CONTEXT_RE.test(text)) {
      for (const date of birthColumnDates(text)) column.add(`${date.start}:${date.end}`);
    }
    const bases = candidates.map((candidate) => {
      if (contextSuggestsBirth(text, candidate.start, candidate.end)) return 'context';
      return column.size > 0 && column.has(`${candidate.start}:${candidate.end}`) ? 'column' : '';
    });

    // A date that is a birth date in one place is a birth date wherever else it is written, in the same form or
    // in another form of the same day, as a name is reported in every place it is repeated. The day is read once
    // for each written form, and only once a birth date has been found.
    const days = new Map();
    const dayOf = (value) => {
      let day = days.get(value);
      if (day === undefined) {
        const parsed = parseDateCandidate(value);
        day = parsed ? `${String(parsed.year).padStart(4, '0')}-${String(parsed.month).padStart(2, '0')}-${String(parsed.day).padStart(2, '0')}` : '';
        days.set(value, day);
      }
      return day;
    };
    const known = new Set();
    candidates.forEach((candidate, index) => {
      if (bases[index]) known.add(dayOf(candidate.value));
    });
    const found = [];
    candidates.forEach((candidate, index) => {
      const basis = bases[index] || (known.has(dayOf(candidate.value)) ? 'repeat' : '');
      if (!basis) return;
      candidate.details = { isoDate: dayOf(candidate.value), basis };
      found.push(candidate);
    });
    return found;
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
    const found = [];
    STREET_CORE_RE.lastIndex = 0;
    let match;
    while ((match = STREET_CORE_RE.exec(text)) !== null) {
      const start = match.index;
      if (!hasAlphaNumericBoundary(text, start, start + match[0].length)) continue;
      const tail = streetTail(text, start + match[0].length);
      if (!tail.hasTail && STREET_TAIL_SUFFIXES.includes(match[1].toLowerCase())) continue;
      found.push({ type: 'STREET_ADDRESS', start, end: tail.end, value: text.slice(start, tail.end) });
    }
    return found;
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

  // Labelled initials such as "Patient initials: R.T." or "Initials: J.D." are always direct identifiers under
  // HIPAA Safe Harbor, so they are reported whenever a label introduces them, with or without dots between letters.
  const INITIALS_LABEL_SOURCE = anyCase([
    'initials', 'patient initials', 'customer initials', 'client initials', 'employee initials',
    'member initials', 'student initials', 'user initials', 'account initials', 'subscriber initials'
  ]);
  const LABELLED_INITIALS_RE = new RegExp(
    `((?:${NAME_LEFT})${INITIALS_LABEL_SOURCE}["']?[ \\t]*[:=][ \\t]*["']?)((?:\\p{Lu}\\.?){2,4})(?![\\p{L}\\p{N}])`,
    'gmu'
  );

  function wordSet(words) {
    return new Set(words.split(' '));
  }

  const NOT_NAME_WORDS = wordSet('a the this that these those it its he she they we you your our their his her when while if after before because since then than and or but for from with without about yesterday today tomorrow tonight monday tuesday wednesday thursday friday saturday sunday january february march april june july august september october november december please also however can could would should what who whom why how where which there everyone everybody all folks world again advance sir madam friend friends colleagues hi hello hey dear thanks thank regards sincerely cheers mr mrs ms miss dr prof not none null unknown missing redacted provided same below above pending confidential phone email mail mobile cell fax address date dob ssn id number name initials card account order invoice ticket subject re fwd cc bcc status note notes summary reason message male female');
  const ORGANIZATION_WORDS = wordSet('inc llc ltd corp corporation company co gmbh plc group holdings trading cooperative bank credit union university college school hospital clinic institute foundation association agency department dept office team support service services success care sales billing finance payroll operations marketing engineering security admin administrator help desk customer customers client clients patient patients user users employee employees member members guest manager management cloud api server database system systems platform software app portal dashboard guide policy plan report review request experience journey relations resources street avenue road lane drive boulevard city county state states linux windows macos android ios enterprise solutions technologies systems networks industries ventures partners labs healthcare insurance airlines motors stores markets hotels resorts foods azure medical dental pharmacy laboratory logistics aerospace robotics analytics consulting investments brewing');
  // Names of well known organisations whose words are also ordinary words or surnames.
  const KNOWN_ORGANIZATION_PHRASES = Object.freeze(['red hat', 'blue cross', 'blue shield']);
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
    const joined = words.map((word) => key(word)).join(' ');
    if (KNOWN_ORGANIZATION_PHRASES.some((phrase) => joined === phrase || joined.startsWith(`${phrase} `))) return null;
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

    LABELLED_INITIALS_RE.lastIndex = 0;
    let initialsMatch;
    while ((initialsMatch = LABELLED_INITIALS_RE.exec(text)) !== null) {
      add(initialsMatch.index + initialsMatch[1].length, initialsMatch[2], 'context');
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
      maskedValue: maskedReplacement(candidate),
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
      if (/^(?:sk|rk|pk)_(?:live|test)_/.test(text)) {
        const prefix = text.slice(0, text.indexOf('_', text.indexOf('_') + 1) + 1);
        return `${prefix}...${last4}`;
      }
      if (/^sk-/.test(text)) return `sk-...${last4}`;
      if (/^ghp_/.test(text)) return `ghp_...${last4}`;
      if (/^eyJ/.test(text)) return `eyJ...${last4}`;
      if (/^-----BEGIN /.test(text)) return '[MASKED:API_KEY]';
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

  // Mask mode keeps a partial value such as the last four digits, but no part of a labelled password or secret.
  function maskedReplacement(finding) {
    if (finding.type === 'API_KEY' && finding.details && finding.details.labelled) return '[MASKED:API_KEY]';
    return maskEntity(finding.type, finding.value);
  }

  function replacementFor(finding, mode, vault) {
    if (mode === 'redact') return `[REDACTED:${redactionLabel(finding.type)}]`;
    if (mode === 'mask') return maskedReplacement(finding);

    const key = `${finding.type}\u0000${finding.value}`;
    let token = vault.keyToToken[key];
    if (!token) {
      const next = vault.nextIndex[finding.type] || 1;
      token = tokenFor(finding.type, next);
      addVaultEntry(vault, { token, type: finding.type, value: finding.value });
    }
    return token;
  }

  // Replaces each finding and records the output ranges that were not replaced in this pass. A range carries the
  // position of its text in the text this pass read, which is the output of the pass before it, so mapRanges is
  // needed to learn where that text lies in the original.
  function applyReplacements(text, findings, replacementForItem) {
    const ranges = [];
    let output = '';
    let cursor = 0;
    const keepRange = (from, to) => {
      if (to > from) ranges.push({ outStart: output.length - (to - from), outEnd: output.length, inputStart: from });
    };
    for (const finding of findings) {
      output += text.slice(cursor, finding.start);
      keepRange(cursor, finding.start);
      output += replacementForItem(finding);
      cursor = finding.end;
    }
    output += text.slice(cursor);
    keepRange(cursor, text.length);
    return { text: output, ranges };
  }

  // Takes the ranges of one pass's output back to the original text, using the ranges of the pass before it, so
  // that a finding from any pass can be cut out of the original where it came from. A range can run across a
  // replacement made by an earlier pass, because a finding can end exactly where that replacement begins. It is
  // cut at each of those boundaries, and the replacement itself is left out.
  function mapRanges(ranges, previous) {
    const mapped = [];
    let index = 0;
    for (const range of ranges) {
      const from = range.inputStart;
      const to = from + (range.outEnd - range.outStart);
      while (index < previous.length && previous[index].outEnd <= from) index += 1;
      for (let cursor = index; cursor < previous.length && previous[cursor].outStart < to; cursor += 1) {
        const earlier = previous[cursor];
        const start = Math.max(from, earlier.outStart);
        const end = Math.min(to, earlier.outEnd);
        if (end > start) {
          mapped.push({
            outStart: range.outStart + (start - from),
            outEnd: range.outStart + (end - from),
            sourceStart: earlier.sourceStart + (start - earlier.outStart)
          });
        }
      }
    }
    return mapped;
  }

  function describeCounts(counts) {
    const parts = [];
    for (const category of CATEGORY_ORDER) {
      const count = counts[category] || 0;
      if (count === 0) continue;
      const labels = CATEGORY_COUNT_LABELS[category];
      parts.push(`${count} ${count === 1 ? labels[0] : labels[1]}`);
    }
    return parts.join(', ');
  }

  function leftoverSummary(findings) {
    const description = describeCounts(countCategories(findings));
    return description ? `Left after scrubbing: ${description}.` : '';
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
    if (score <= 0) return 'Nothing detected';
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
    const firstScan = scan(text, policy);
    const vault = createVault(options && options.vault, policy.mode);
    vault.mode = policy.mode;

    // Every accepted finding, in the coordinates of the original text, with the text put in its place.
    const accepted = [];

    // A span can be pending only while it lies in original text, so a replacement is never rescanned or rewritten.
    let pending = firstScan.findings.map((finding) => ({
      start: finding.start,
      end: finding.end,
      sourceStart: finding.start,
      sourceEnd: finding.end,
      type: finding.type,
      details: finding.details
    }));
    // Each pass searches the text of the pass before it, in which every value found so far is written as a short
    // token, whichever mode was chosen. The mode only decides how each value is written in the end, so all three
    // modes find the same values. A masked or redacted value is often as long as the value itself, and a date that
    // comes within range of its cue only once the text before it is shortened would otherwise be replaced in
    // pseudonymize mode and left in clear text in the others. The search starts from the same restored vault in
    // every mode, so a restored token is written the same way wherever it is used.
    const searchVault = policy.mode === 'pseudonymize' ? vault : createVault(options && options.vault, 'pseudonymize');
    let searched = text;
    // The parts of the searched text that still hold original text, each with the position of that text in the
    // original.
    let ranges = [{ outStart: 0, outEnd: text.length, sourceStart: 0 }];
    let pass = 0;

    while (pending.length > 0) {
      const result = applyReplacements(searched, pending, (item) => {
        const candidate = {
          type: item.type,
          start: item.sourceStart,
          end: item.sourceEnd,
          value: text.slice(item.sourceStart, item.sourceEnd),
          details: item.details
        };
        accepted.push(candidate);
        return replacementFor(candidate, 'pseudonymize', searchVault);
      });
      searched = result.text;
      pass += 1;
      if (pass >= MAX_SCRUB_PASSES) break;
      ranges = mapRanges(result.ranges, ranges);

      // The scan of the searched text looks for anything the previous pass left behind. Findings and ranges are
      // both in text order, so one pass over the ranges maps every finding that lies wholly inside original text
      // and skips any that starts inside a replacement.
      pending = [];
      let rangeIndex = 0;
      for (const finding of scan(searched, policy).findings) {
        while (rangeIndex < ranges.length && ranges[rangeIndex].outEnd < finding.end) rangeIndex += 1;
        const range = ranges[rangeIndex];
        if (!range || finding.start < range.outStart) continue;
        const sourceStart = range.sourceStart + (finding.start - range.outStart);
        pending.push({
          start: finding.start,
          end: finding.end,
          sourceStart,
          sourceEnd: sourceStart + (finding.end - finding.start),
          type: finding.type,
          details: finding.details
        });
      }
    }

    const ordered = accepted.slice().sort((a, b) => a.start - b.start || a.end - b.end);
    // Writes every value found in the form the chosen mode asks for. The spans do not overlap, so one pass over the
    // original text builds the whole scrubbed prompt.
    const replacements = new Map();
    const output = applyReplacements(text, ordered, (candidate) => {
      const replacement = replacementFor(candidate, policy.mode, vault);
      replacements.set(candidate, replacement);
      return replacement;
    }).text;
    // Whatever the chosen mode still leaves in the scrubbed prompt is reported, never rewritten.
    const residualScan = scan(output, policy);

    const findings = ordered.map((candidate, index) => Object.freeze(Object.assign(
      {},
      enrichFinding(candidate, index, text),
      {
        replacement: replacements.get(candidate),
        token: policy.mode === 'pseudonymize' ? replacements.get(candidate) : null
      }
    )));

    const compliance = assessCompliance(text, output, findings, residualScan.findings);
    const warnings = [];
    const leftover = leftoverSummary(residualScan.findings);
    if (leftover) warnings.push(`${leftover} Review the scrubbed prompt before sending it.`);
    warnings.push(...firstScan.warnings);

    return {
      mode: policy.mode,
      originalText: text,
      scrubbedText: output,
      findings,
      warnings,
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

    // A model may alter a placeholder, for example "[ssn_1]" or "[SSN_1 ]", so spacing inside the brackets and the
    // letter case of the type are ignored when matching. What matches no vault entry is reported as unknown.
    const placeholderRe = /\[[ \t]*([A-Za-z][A-Za-z0-9_]*)[ \t]*_[ \t]*(\d{1,4})[ \t]*\]/g;
    const unknownMap = new Map();
    const restoredTokens = [];
    const alteredPlaceholders = [];
    let restoredCount = 0;
    let alteredCount = 0;
    let output = '';
    let cursor = 0;
    let match;

    while ((match = placeholderRe.exec(text)) !== null) {
      const asWritten = match[0];
      const token = `[${match[1].toUpperCase()}_${Number(match[2])}]`;
      output += text.slice(cursor, match.index);
      if (Object.prototype.hasOwnProperty.call(tokenToValue, token)) {
        output += tokenToValue[token];
        restoredCount += 1;
        if (!restoredTokens.includes(token)) restoredTokens.push(token);
        if (asWritten !== token) {
          alteredCount += 1;
          if (!alteredPlaceholders.includes(asWritten)) alteredPlaceholders.push(asWritten);
        }
      } else {
        output += asWritten;
        if (!unknownMap.has(token)) {
          unknownMap.set(token, { token, asWritten, occurrences: [], typeHint: match[1].toUpperCase(), index: Number(match[2]) });
        }
        unknownMap.get(token).occurrences.push(match.index);
      }
      cursor = match.index + asWritten.length;
    }
    output += text.slice(cursor);

    const unknownPlaceholders = Array.from(unknownMap.values()).map((item) => Object.freeze(item));
    return {
      text: output,
      restoredCount,
      restoredTokens,
      alteredCount,
      alteredPlaceholders,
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
    const leftover = describeCounts(compliance.residualCategoryCounts);
    if (leftover) lines.push(`Left after scrubbing: ${leftover}.`);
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
