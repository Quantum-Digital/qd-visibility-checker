# Website Improvement Tracker – first release

Open /tracker directly on the Visibility Checker host (not inside the Duda iframe).

1. Create a project and enter the public website URL without query parameters.
2. Capture baseline before making any changes. Export a JSON backup to an approved team folder.
3. Migrate and improve the website. Capture a follow-up after publishing.
4. Select a saved follow-up to compare against the original baseline. Review actual changes, record completed work and manual QA, then print/save as PDF.
5. Export the updated backup after each assessment. Import restores a separate project.

The initial audit uses existing menu sampling (up to 10 menu destinations plus the submitted page if separate). Subsequent audits lock the baseline URLs. Failed or skipped pages are explicitly reported; matched page counts exclude incomplete pairs. Lighthouse metrics are entry-page single runs on mobile/desktop when PAGESPEED_API_KEY is configured, and missing values are never treated as zero. The existing hourly audit rate limit applies.

Projects are stored in browser localStorage, not on the server. They are not shared across devices or staff accounts. Clear-site-data, private browsing, storage limits, or a browser change can remove access; JSON export is the backup/transfer mechanism. No patient information or confidential URLs should be entered. Notes and QA are project-level, not historical per-snapshot records.

Not included yet: central PostgreSQL storage and staff access controls, per-page Lighthouse medians, automated screenshots, full-site crawl, GA/GSC historical comparison, automated follow-up and server-generated PDF. Google Search Console's existing advanced dashboard remains separate.

## Pre-production verification
Run `python -m unittest discover -s tests -v` and `node --check public/tracker.js`. Test in a browser on staging, including local project restore, print, mobile/desktop API responses, incomplete URLs and a real migration sample before publishing to clients. The existing public audit and Google OAuth must also be smoke-tested.
