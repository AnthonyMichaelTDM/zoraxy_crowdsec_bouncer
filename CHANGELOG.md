# Changelog

## v1.2.5

* rename makefile so that zoraxy doesn't try to use it for hot-rebuilding by @AnthonyMichaelTDM in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/60
* ci: publish plain vX.Y.Z tags as the latest release by @m4nifest0-tech in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/64
* Fix memory leak: decisions superseded by CAPI/lists re-pull are never removed (#61) by @Miisamm in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/62
* feat: update the zoraxy_plugin module to zoraxy 3.3.5's by @AnthonyMichaelTDM in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/66
* fix(security): use the client IP resolved by Zoraxy instead of forgable request headers by @AnthonyMichaelTDM and @giuseppe99barchetta in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/67

### Security Notice

v1.2.5 includes a fix for [GHSA-qqvm-p53g-mgxx](https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/security/advisories/GHSA-qqvm-p53g-mgxx), as such, you should upgrade immediately.

Some important changes to be aware of:
* The minimum Zoraxy version required is now 3.3.5
* Hosts behind Cloudflare or another proxy need `TrustProxyHeadersOnly` in their Zoraxy access rule **before** updating, see the README
* `is_proxied_behind_cloudflare` was removed, since Zoraxy now handles client IP resolution
* requests without a valid client IP are blocked

## v1.2.4

* chore(deps): bump github.com/sirupsen/logrus from 1.9.4 to 1.10.2 by @dependabot[bot] in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/46
* fix(realip): prefer CF-Connecting-IP over X-Real-IP when behind Cloudflare by @BillyOne971 in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/54
* fix: index CrowdSec decisions to avoid scanning the blocklist per request by @Joonas12334 in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/50
* perf: replace prefix map with an incrementally updated prefix trie by @AnthonyMichaelTDM in https://github.com/AnthonyMichaelTDM/zoraxy_crowdsec_bouncer/pull/55

## v1.2.3

- Add pre-commit hooks and .introspect validation by @AnthonyMichaelTDM in #39.
- Updated local test environment documentation by @AnthonyMichaelTDM in #38.
- Add requisite files for adding the plugin to the Zoraxy plugin store by @AnthonyMichaelTDM in #38.
- Compile the plugin for all supported platforms and architectures in the release workflow, and upload the binaries as release artifacts by @AnthonyMichaelTDM in #38.

## v1.2.2

- Updated dependencies to address security vulnerabilities by @AnthonyMichaelTDM in #37.
- Updated the bouncer's user agent to match the CrowdSec Local API's expected format by @paddy73-ch in #36.
- Replaced per-request CrowdSec Local API queries with the CrowdSec decision stream by @paddy73-ch in #35.
- Added a concurrent in-memory cache for active IP and CIDR ban decisions by @paddy73-ch in #35.
- Added configurable stream update frequency, defaulting to 10 seconds by @paddy73-ch in #35.
- Retained the last known decision cache during temporary Local API update failures by @paddy73-ch in #35.

## v1.2.1

- Reworked the embedded web UI into a dedicated web module with an API-backed server by @AnthonyMichaelTDM in #11.
- Added a standalone development web server tool for UI work by @AnthonyMichaelTDM in #11.
- Improved shutdown behavior and refactored plugin configuration, dynamic capture, and signal handling into separate modules by @AnthonyMichaelTDM in #11.
- Updated the UI styling and fixed the font mismatch between the plugin and the Zoraxy dashboard by @AnthonyMichaelTDM in #13.
- Added CI workflow improvements, including linting, concurrency controls, and explicit permissions by @AnthonyMichaelTDM in #16.
- Updated documentation and dependency versions by @dependabot[bot] in #14.

## v1.2.0

- Added a basic metrics dashboard and theme-aware web UI by @AnthonyMichaelTDM in #5.
- Added a version check with rate limiting by @AnthonyMichaelTDM in #10.
- Fixed origin label handling in the web UI by @AnthonyMichaelTDM in #6.
- Improved the web UI theme integration with the Zoraxy dashboard by @AnthonyMichaelTDM in #6.
- Expanded the README and Web UI documentation by @AnthonyMichaelTDM in #9.

## v1.1.1

- Improved the web UI and added update-check support by @AnthonyMichaelTDM in #4.
- Reduced log verbosity for unknown metrics by @AnthonyMichaelTDM in #3.

## v1.1.0

- Updated release documentation and README details for the 1.1 series by @AnthonyMichaelTDM.

## v1.0.5

- Added metrics handling and Prometheus integration by @AnthonyMichaelTDM in #1.
- Added structured logging and improved debug-mode behavior by @AnthonyMichaelTDM in #1.
- Integrated metrics support into dynamic capture endpoints by @AnthonyMichaelTDM in #1.
- Updated installation and configuration documentation by @AnthonyMichaelTDM in #1.

## v1.0.4

- Improved client IP extraction logic for forwarded request headers by @AnthonyMichaelTDM.
- Reduced logging noise in normal operation by @AnthonyMichaelTDM.

## v1.0.3

- Improved IP extraction fallback behavior for X-Forwarded-For headers by @AnthonyMichaelTDM.

## v1.0.2

- Further improved real IP detection and error handling for forwarded requests by @AnthonyMichaelTDM.

## v1.0.1

- Fixed startup ordering so the configuration is loaded before serving introspection endpoints by @AnthonyMichaelTDM.

## v1.0.0

- Initial public release of the CrowdSec bouncer plugin with installation guidance, configuration support, and core blocking functionality by @AnthonyMichaelTDM.
