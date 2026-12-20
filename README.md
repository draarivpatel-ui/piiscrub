# PiiScrub

People paste support tickets, patient notes, and server logs into AI chatbots, and the names, card numbers, and access keys inside go along with them. PiiScrub finds known patterns of sensitive data in a prompt, swaps them for placeholders such as `[EMAIL_1]`, and puts the real values back into the AI's answer. All of it runs in your browser. It was built for FRONTIER//26.

Live demo: https://aariv.xyz/piiscrub/

## Open it

Open `index.html` directly in a browser, or serve this folder with any static file server and open the local URL. There is no build step. The service worker is registered only on HTTP or HTTPS, while direct `file://` use remains fully functional without it.

## What it does

- Detects email addresses, formatted and plain 10-digit US phone numbers, international phone numbers, validated US SSNs (with dashes anywhere, without dashes when labeled as an SSN), Luhn-validated Visa, Mastercard, American Express, and Discover card numbers, API keys and tokens (AWS, GitHub, Slack, Google, Stripe, `sk-` style keys, bearer tokens, and JWTs), strict IPv4 addresses, birth-context dates, ISO 7064 mod-97 validated IBANs, street addresses, and user-defined custom terms.
- Detects person names with a heuristic. A capitalized name is caught near a label, role, greeting, sign-off, or verb, or when it matches an email address such as first.last@example.com, and then everywhere else the full name appears. A first or last name on its own is also caught, unless it is an ordinary word such as Will. A name with none of those clues is missed, so add it as a custom term.
- Resolves overlapping spans deterministically so replacements never corrupt surrounding text.
- Offers pseudonymize, mask, and redact modes. Pseudonymization reuses the same token for repeated raw values, preserving entity coreference for the LLM.
- Keeps a local session vault and rehydrates placeholders in an LLM response while reporting unknown or hallucinated placeholders.
- Maps findings to PCI-DSS, HIPAA Safe Harbor, GDPR, and Secrets Hygiene exposure, then computes a 0 to 100 leak risk score, residual risk, and estimated token-count delta.
- Includes five synthetic starter documents, a split raw and scrubbed highlighter, an interactive SVG exposure chart, a three-stage pipeline diagram, custom detector toggles, a custom term blocklist, optional localStorage autosave (off by default), light and dark themes, print output, and offline caching.
- Exports a formula-injection-safe CSV entity ledger, a Markdown privacy-audit brief, policy JSON, a safe vault audit, and an explicitly confirmed raw vault JSON file that can be restored after validation.

## Privacy boundary

All scanning, pseudonymization, vault storage, export generation, restore validation, and rehydration run locally in the browser or in the local Node test runtime. The app has zero npm dependencies, zero external scripts, zero external fonts, zero external images, zero analytics, and no network service dependency.

The raw vault export contains original sensitive values by design. Export it only when rehydration portability is required, store it in a trusted local location, and delete it when no longer needed. CSV, Markdown, and safe vault exports contain no raw values, partial digits, or hashes. Each row gives the category, token, and a summary such as `[REDACTED:SSN]`. Hashes were removed on purpose, because there are few enough possible SSNs that an unsalted hash can be reversed by trying them all. The CSV still lists each value's position and length. The policy JSON includes your custom terms, since it exists to restore them.

Your prompt, custom terms, and pasted LLM response are saved to localStorage only if you tick the save box. Otherwise only settings such as the theme and detector choices are saved. Mask mode keeps some partial values, such as the last four digits, in the scrubbed prompt, so use pseudonymize or redact when those matter.

## Verify it

```sh
node --check src/pii_engine.js
node --check src/app.js
node --check sw.js
node --check tests/piiscrub.test.mjs
node --test tests/piiscrub.test.mjs
```

The test suite covers checksum validation, detector boundaries, overlap resolution, token coreference, lossless rehydration, unknown placeholders, compliance scoring, starter documents, name detection, export safety, restore validation, static assets, and relocation-safe paths.

## Scope

PiiScrub is deterministic privacy-engineering assistance, not a guarantee of complete PII discovery or legal compliance. Review sensitive output before sending it anywhere.

AI disclosure: AI tools were used to write and review this project's code, tests, and documentation.
