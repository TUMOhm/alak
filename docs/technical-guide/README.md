# Technical Guide (PDF, English and Thai)

One command builds both PDFs from this repository's public documentation:

```bash
cd Tum.Siem.Web
npm ci
npx playwright install chromium
npm run docs:guide
```

To use an installed Edge or Chrome instead of downloading Chromium, skip the `playwright install` line and run `npm run docs:guide -- --channel msedge` (or `chrome`).

The files are written to `artifacts/technical-guide/`, which Git ignores. Build them again for each release, from the release tag, attach them to the GitHub release and update the links in the root `README.md`.

## What to edit

| File | Holds |
| :--- | :--- |
| `en.html`, `th.html` | The text. Both files must have the same sections and placeholders. |
| `guide.css` | The print layout. |
| `scripts/build-technical-guide.mjs` | Reads the facts and prints the PDFs. |

Do not write counts or measured numbers in the text. The build reads the version, the Sigma, decoder and permission counts, the soak results and the whole capability matrix from `Tum.Siem.Web/package.json`, `README.md`, `docs/audits/` and `docs/FEATURES.md`. It stops if one of them can no longer be found. `tests/Tum.Siem.Web.Unit/technicalGuide.test.ts` checks this in CI without a browser.

The limits section is written by hand. Review it when `docs/FEATURES.md` changes.
