# PiiScrub

PiiScrub is a standalone, offline-first LLM prompt PII redaction, checksum-validated pseudonymization, and local rehydration vault built for FRONTIER//26.

## Open it

Open `index.html` directly in a browser, or serve this folder with any static file server and open the local URL. There is no build step. The service worker is registered only on HTTP or HTTPS, while direct `file://` use remains fully functional without it.

## What it does

- Detects email addresses, phone numbers, strictly validated US SSNs, Luhn-validated Visa, Mastercard, American Express, and Discover card numbers, common API keys and JWTs, strict IPv4 addresses, birth-context dates, ISO 7064 mod-97 validated IBANs, street addresses, and user-defined custom terms.
- Resolves overlapping spans deterministically so replacements never corrupt surrounding text.
- Offers pseudonymize, mask, and redact modes. Pseudonymization reuses the same token for repeated raw values, preserving entity coreference for the LLM.
- Keeps a local session vault and rehydrates placeholders in an LLM response while reporting unknown or hallucinated placeholders.
- Maps findings to PCI-DSS, HIPAA Safe Harbor, GDPR, and Secrets Hygiene exposure, then computes a 0 to 100 leak risk score, residual risk, and estimated token-count delta.
- Includes five synthetic starter documents, a split raw and scrubbed highlighter, an interactive SVG exposure chart, a three-stage pipeline diagram, custom detector toggles, a custom term blocklist, localStorage autosave, light and dark themes, print output, and offline caching.
- Exports a formula-injection-safe CSV entity ledger, a Markdown privacy-audit brief, policy JSON, a safe vault audit, and an explicitly confirmed raw vault JSON file that can be restored after validation.

## Privacy boundary

All scanning, pseudonymization, vault storage, export generation, restore validation, and rehydration run locally in the browser or in the local Node test runtime. The app has zero npm dependencies, zero external scripts, zero external fonts, zero external images, zero analytics, and no network service dependency.

The raw vault export contains original sensitive values by design. Export it only when rehydration portability is required, store it in a trusted local location, and delete it when no longer needed. CSV, Markdown, and safe vault exports omit raw values by default.

## Verify it

```sh
node --check src/pii_engine.js
node --check src/app.js
node --check sw.js
node --check tests/piiscrub.test.mjs
node --test tests/piiscrub.test.mjs
```

The test suite covers checksum validation, detector boundaries, overlap resolution, token coreference, lossless rehydration, unknown placeholders, compliance scoring, starter documents, export safety, restore validation, static assets, and relocation-safe paths.

## Scope

PiiScrub is deterministic privacy-engineering assistance, not a guarantee of complete PII discovery or legal compliance. Review sensitive output before sending it anywhere.

AI disclosure: AI assistance was used to draft and review parts of this project, and the final behavior is verified by the deterministic local test suite.
