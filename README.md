# PiiScrub

People paste support tickets, patient notes, and server logs into AI chatbots, and the names, card numbers, and access keys inside go along with them. PiiScrub finds known patterns of sensitive data in a prompt, swaps them for placeholders such as `[EMAIL_1]`, and puts the real values back into the AI's answer. All of it runs in your browser. It was built for FRONTIER//26.

Live demo: https://aariv.xyz/piiscrub/

Demo video: https://youtu.be/eaS0L51BVFE

## Open it

Open `index.html` directly in a browser, or serve this folder with any static file server and open the local URL. There is no build step. The service worker is registered only on HTTP or HTTPS, while direct `file://` use remains fully functional without it.

## What it does

- Detects email addresses, US phone numbers in formatted, slash separated, and plain 10-digit forms, international phone numbers, validated US SSNs (with dashes anywhere, without dashes when labeled as an SSN), Luhn-validated Visa, Mastercard, American Express, and Discover card numbers, IPv4 addresses, ISO 7064 mod-97 validated IBANs, and user-defined custom terms.
- Detects secrets: AWS access key IDs and labelled AWS secret access keys, GitHub, Slack, Google, Stripe (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `pk_live_`, `pk_test_`), npm, and SendGrid keys, Slack webhook URLs, Google OAuth client secrets, `sk-` style keys, bearer tokens, JWTs, private key blocks from their BEGIN line to their END line, connection URLs that embed a password, and labelled passwords and secrets. A labelled password follows a word such as `password`, `passwd`, or `pwd` and a labelled secret follows a word such as `api_key`, `token`, or `client_secret`, each written with `=` or `:`. Only the value is replaced, so the label stays in the prompt. A value that looks like a placeholder, a status message, or a line of code is not reported.
- Detects birth-context dates in numeric, dotted, slashed, and month-name forms, and US street addresses made of a house number, a street suffix, and optionally a unit, city, state, and ZIP code.
- Takes a date as a birth date when a birth word such as `DOB` or `born` stands near it or heads its column in a table, so a date under a `Date of birth` header is replaced however wide the table is. Once a date is accepted, every other place that writes the same day is replaced too, in the same form or in another form of that day, as a name is reported in every place it is repeated.
- Leaves ordinary text alone where a simple rule can tell it apart: a dotted version number such as `20.04.1.1` is not an IPv4 address, a number written after a reference word such as `order`, `invoice`, or `tracking` is not a phone number, and an address stops at the end of its sentence.
- Detects person names with a heuristic. A capitalized name is caught near a label, role, greeting, sign-off, or verb, or when it matches an email address such as first.last@example.com, and then everywhere else the full name appears. A first or last name on its own is also caught, unless it is an ordinary word such as Will. Labelled initials such as `Patient initials: R.T.` are always caught. A name with none of those clues is missed, so add it as a custom term.
- Resolves overlapping spans deterministically, so each replacement covers exactly one detected span. It then scans the prompt again, with every value found so far standing in as a short token, and replaces any known pattern that the first pass left behind in text it had not yet touched. All three modes search this way, so they find the same values, and each pass maps what it finds back to its place in the original prompt. A replacement is never rescanned or rewritten, so this cannot loop. Anything still recognised in the scrubbed prompt after that is listed by category in the warnings box, in the Markdown brief, and on the printout as "Left after scrubbing".
- Offers pseudonymize, mask, and redact modes. Pseudonymization reuses the same token for repeated raw values, preserving entity coreference for the LLM. Mask mode shows no part of a labelled password, a labelled secret, or a private key.
- Keeps a local session vault and rehydrates placeholders in an LLM response while reporting unknown or hallucinated placeholders. A placeholder whose spacing or letter case was changed, such as `[ssn_1]` or `[EMAIL_1 ]`, is restored when it matches a vault entry and the count of those is shown. One that matches no entry is reported as unknown together with the text as written.
- Maps findings to PCI-DSS, HIPAA Safe Harbor, GDPR, and Secrets Hygiene exposure, then computes a 0 to 100 leak risk score, residual risk, and estimated token-count delta.
- Includes five synthetic starter documents, a split raw and scrubbed highlighter, an interactive SVG exposure chart, a three-stage pipeline diagram, custom detector toggles, a custom term blocklist, optional localStorage autosave (off by default), light and dark themes, print output that leaves the raw prompt out, and offline caching.
- Exports a formula-injection-safe CSV entity ledger, a Markdown privacy-audit brief, policy JSON, a safe vault audit, and an explicitly confirmed raw vault JSON file that can be restored after validation.

## Privacy boundary

All scanning, pseudonymization, vault storage, export generation, restore validation, and rehydration run locally in the browser or in the local Node test runtime. The app has zero npm dependencies, zero external scripts, zero external fonts, zero external images, zero analytics, and no network service dependency.

The raw vault export contains original sensitive values by design. Export it only when rehydration portability is required, store it in a trusted local location, and delete it when no longer needed. CSV, Markdown, and safe vault exports contain no raw values, partial digits, or hashes. Each row gives the category, token, and a summary such as `[REDACTED:SSN]`. Hashes were removed on purpose, because there are few enough possible SSNs that an unsalted hash can be reversed by trying them all. The CSV still lists each value's position and length. The policy JSON includes your custom terms, since it exists to restore them.

Your prompt, custom terms, and pasted LLM response are saved to localStorage only if you tick the save box. Otherwise only settings such as the theme and detector choices are saved. Mask mode keeps some partial values, such as the last four digits of a card number, in the scrubbed prompt, so use pseudonymize or redact when those matter. It shows no part of a labelled password, a labelled secret, or a private key.

The raw prompt is never printed. "Print brief" puts the scores, the exposure chart, the scrubbed prompt, and the entity ledger on paper, and replaces the raw prompt pane with a line saying that it was left out. The prompt input, the rehydration panel, and the export buttons are left out as well. When something is still found after scrubbing, the categories left are named on paper too, since the warnings box itself is not printed.

## Verify it

```sh
node --check src/pii_engine.js
node --check src/app.js
node --check sw.js
node --check tests/piiscrub.test.mjs
node --test tests/piiscrub.test.mjs
```

The test suite covers checksum validation, detector boundaries, overlap resolution, token coreference, lossless rehydration, unknown and altered placeholders, compliance scoring, starter documents, name detection, export safety, restore validation, static assets, and relocation-safe paths. It also covers the sentence boundaries of street addresses in every mode, the second and third scrub passes and the places they map back to in the original prompt, the leftover warning, birth dates under a table header or written again away from their birth word, with ordinary dates left alone, version numbers and reference numbers that must not be reported, labelled secrets, and the print rules that keep the raw prompt off paper and name what is left.

## Scope

PiiScrub is deterministic privacy-engineering assistance, not a guarantee of complete PII discovery or legal compliance. Review sensitive output before sending it anywhere.

Known limits: there are no detectors for IPv6 addresses, passport numbers, medical record numbers, or bank routing numbers. A street address needs a house number and a recognised street suffix. A city is added only when it follows a comma or when a state or ZIP code follows it, so an address written without either keeps only its street part. A password or secret written only in lowercase letters is reported after `=`, or after `:` when it mixes upper and lower case, because a single lowercase word after a colon is usually prose. A date is a birth date only when a birth word stands near it or heads its column in a table. A table ends at an empty line, and a row counts only when its cell holds the date and nothing else. A birth date written with neither clue is left alone, so add it as a custom term.

## License

MIT. See the `LICENSE` file for the full text.

AI disclosure: AI tools were used to write and review this project's code, tests, and documentation.
