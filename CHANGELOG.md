# Changelog

All notable changes are documented here. Stable releases use `vX.Y.Z`; beta
releases use `vX.Y.Z-beta.N` and are published as GitHub prereleases.

## Unreleased

## 1.0.45 - 2026-12-31

### Added

- Optional **kWh per unit** setting for radiator meters. When it is set, each
  radiator meter gets an estimated kWh sensor for the Energy dashboard. There is
  no default, and existing unit sensors are unchanged.

### Verification

- Added Home Assistant 2027.1.0b0 to the compatibility workflow alongside
  2026.12.2 and 2026.11.0b1. Existing features needed no changes for it.
- Added regression cases for the kWh estimate: changed factors, meter resets,
  missing readings, restored totals, and the options form.

## 1.0.44 - 2026-12-17

### Fixed

- Stop sending date-only meter requests in the integration and standalone client;
  the supplied diagnostics confirm that Brunata rejects them with HTTP 400.
- After HTTP 401, renew the access token and retry the request once even when
  normal transient retries are disabled. Repeated rejection remains an
  authentication failure, and concurrent rejected requests share one renewal.
- Require sufficient history for rolling period values and reject windows
  containing a counter reset. Apply the same coverage rule to panel consumption.
- Mark aggregate period totals and panel overview totals unknown when an active
  meter lacks history. Retired transmitters outside the period contribute zero.
- Display the panel's last-update time from the fetched payload; the integration's
  base coordinator does not expose a successful-update timestamp itself.

### Verification

- Added regression cases for authentication recovery and concurrency, timestamp
  candidates, short history, counter resets, incomplete aggregates, and retired
  transmitters. Replayed the supplied diagnostic history against the corrected
  period calculations; all seven meters retain valid 1/7/14/30-day calculations.

## 1.0.43 - 2026-12-16

### Fixed

- If every initial meter-date request fails with a timeout or transient network/
  server error, retry one failed date using the normal 45-second API budget.
  This recovery request runs only after discovery fails, and does not retry
  forbidden or rate-limited responses.
- Include HTTP status, timeout, exception-type, or unexpected-response counts in
  the setup failure message. Provider bodies, URLs, and exception messages are
  excluded from this summary.
- Cover startup recovery, successful discovery without extra requests, continued
  authentication failure handling, and safe failure summaries in regression tests.

### Verification limitations

- The reported live-account difference between v1.0.40 and v1.0.42 has not been
  reproduced. Their meter discovery and authentication methods are identical;
  this release adds bounded recovery and diagnostic detail for further testing.

## 1.0.42 - 2026-12-16

### Fixed

- Keep completed history responses when the fetch budget expires, prioritize
  recent days, and retry partial history on the next coordinator update.
- Preserve cached history and missing-reading fallbacks when fetching fails.
- Date historical points by the actual reading date and deduplicate repeated
  responses, preventing invented daily samples and false zero-consumption reports.
- Make the panel refresh button request a Brunata update before reloading data.

### Added

- Select m³ or litres in panel settings. Water totals, consumption, budget
  displays, and panel CSV exports convert consistently; prices and budget inputs
  remain per m³, and existing Home Assistant statistics keep their original units.
- Separate litre sensors for water meter readings, distributed estimates,
  aggregate totals, and rolling consumption. Original m³ entities retain their
  identities and history, while litre entities share the same coordinator.
- Regression checks for history timeouts, cache fallbacks, actual reading dates,
  panel refresh, and litre conversion without changing estimated costs.

## 1.0.41 - 2026-12-16

### Changed

- Updated the compatibility workflow to test Home Assistant 2026.12.2 on Python
  3.14 alongside the previously supported 2026.11.0b1.
- Renamed the beta-only workflow and tests to cover both stable and beta cores;
  release publication requires both versions to pass.
- Extended the real-core checks to verify cumulative kWh sensor metadata and
  weekly reports using meter readings and history.
- Included runtime and compatibility test directories in CI push triggers.

### Verification limitations

- Full config-entry smoke tests remain pinned to the minimum supported core.
  Current-core API tests mock the Brunata response; live account authentication
  and browser rendering require verification in a Home Assistant installation.

## 1.0.40 - 2026-10-31

### Changed

- Added explicit support for the probatio validation engine used by Home
  Assistant 2026.11.0b1, retaining voluptuous compatibility for older cores.
- Pass the config entry explicitly to modern data coordinators so polling and
  shutdown follow the entry lifecycle; retain the legacy constructor fallback.
- Removed the deprecated config-flow connection class; the manifest continues
  to declare the integration as cloud polling.
- Added pinned Python 3.14 / Home Assistant 2026.11.0b1 compatibility checks for
  forms, panel schemas and permissions, actions, polling, and HTTP asset routes.
  Release publication now requires these checks to pass.

### Verification limitations

- Beta API checks use the installed core directly because the current external
  pytest harness targets stable Home Assistant. Full config-entry smoke tests
  continue to run against the minimum supported core. Live Brunata login and
  beta browser rendering are not covered by these automated checks.

## 1.0.39 - 2026-10-31

### Fixed

- Restored the compatible `josepy<2` bound for the pinned Home Assistant test
  harness and made its runtime smoke test independent of the current date.
- Failed or malformed meter discovery now fails the coordinator update instead
  of publishing an empty, apparently healthy meter list.
- Cumulative aggregate totals remain unknown when a source reading and its
  historical fallback are both missing, preventing false counter resets.
- Reports reject stale period anchors and counter resets within a period.
  The panel no longer treats missing readings as zero or partial reports as
  complete totals, and hides budgets when monthly history is unavailable.
- Protected external text fields against spreadsheet formulas in action,
  panel, and standalone CSV exports, including whitespace/control prefixes.

## 1.0.38 - 2026-08-28

### Added

- Weekly, monthly, and yearly comparison reports with explicit insufficient-history states.
- Monthly water and heating budgets in the administrator panel.
- Chart date filters, 7/14/30-day zoom, and CSV download.
- `brunata_online.refresh`, `brunata_online.generate_report`, and
  `brunata_online.export_csv` Home Assistant actions.
- Aggregate cumulative heating-energy sensor for the Energy dashboard when
  physical kWh meters are available.
- Home Assistant runtime smoke-test job and expanded privacy-safe diagnostics.

### Changed

- GitHub prerelease tags no longer replace the latest stable release.
- Reduced startup latency by fetching bounded meter-date candidates concurrently.
- Initial coordinator failures now use Home Assistant's standard retry lifecycle.

### Fixed

- Prevented long sequential meter discovery from causing config-entry setup to be
  cancelled before Brunata Online responded.
- Pinned the Home Assistant test harness to a compatible `josepy` major version.
- Fixed Home Assistant action schemas and rolling energy sensor state classes.
- Removed accidentally committed Playwright runtime artifacts.

## 1.0.36 - 2026-08-28

- Hardened numeric readings and CLI selection against invalid/non-finite data.
- Improved panel reload behavior, focus visibility, and status semantics.
- Updated CI actions and dependency validation.
