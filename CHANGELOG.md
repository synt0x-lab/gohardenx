# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0.0, a new minor version may change the
API. Then this file says what to change. The ID of an attack never gets another meaning.

Each adapter has a version of its own. Its changes are listed here too, under its name.

## [Unreleased]

## [0.1.0] - 2026-12-23

The first version.

- `attack`: attacks an application from its own tests. 21 attacks in six groups: access,
  requests from other sites, headers, storing of personal data, session cookies, and routes
  without a rule. `attack.Prove` shows that a test notices when a defence is gone.
- `access`: the rules that say who may use a route.
- `route`: an `http.ServeMux` that knows its routes.
- Adapters for chi v5, Gin, Echo v4 and v5, gorilla/mux, go-restful v3 and Fiber v3, and a
  sample for each. For Huma v2, there is a sample.
- `attacks.json`: every attack for other programs, with CWE, OWASP Top 10 and ASVS numbers.
- A measurement with gobreakx 0.1.6: 3 of 5 cases at first, and 5 of 5 after changes that were
  made because of it.

It needs Go 1.26 or later.
