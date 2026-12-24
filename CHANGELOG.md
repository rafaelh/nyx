# Change Log

## Version 1.1 (unreleased)
- **Auto-Update** nyx now updates itself. When you open `nyx setup` or `nyx view`, it checks in the
  background for a newer release. If there is one, it downloads the build for your platform, checks
  it against the release's SHA256SUMS and replaces the nyx executable, then asks you to restart.
  This behaviour can be turned off in _Settings_.
- **HTTP misconfiguration checks** A default `nyx recon` run now reports HTTP misconfiguration. It
  deliberately only reports issues likely to be medium and high severity, as most low ones are
  noise. For a more complete scan, a tool like nuclei is more comprehensive.
  - 44 additional sensitive paths checked: Spring Boot actuators, debug tools (Symfony profiler,
    Laravel Telescope, Debugbar, Horizon, Clockwork, Django Silk, rack-mini-profiler), status pages,
    unfinished installers, open sign-up pages, OpenID Connect discovery that allows unsigned ID
    tokens, unauthenticated service APIs and leftover shell history files.
  - Framework debug error pages (`web-posture` / `debug-page`): Django, Laravel, Symfony, Rails,
    Werkzeug and ASP.NET.
  - CORS that lets any website read a signed-in user's responses (`web-posture` /
    `cors-credentials`), from two requests per web service. `--passive` or `--skip cors` leaves this
    out.
  - Firebase Realtime Databases that anyone can read (`exposure` / `firebase-readable`), asked at
    Google when a page or script names one.
  - The default port list gains 4444, 4646, 5984, 9090, 9093 and 9901, where Selenium Grid, Nomad,
    CouchDB, Prometheus, Alertmanager and Envoy's admin interface listen.

## Version 1.0
- **Initial Release** nyx provides reconnaisance of a target domain, asn, or organisation. By
  default it connects to the sites the same way a standard internet user would. Optionally it can be
  entirely passive and not contact the target systems at all. It can work through a SOCKS5 relay for
  setups where you want it to run inside a sandbox. Once recon is finished there is an inbuilt
  viewer to review the surface area and make notes. The discovered scope can then be used as a
  reference for an agent, providing it with a place to store it's own notes and guidance to keep it
  inside that scope.
