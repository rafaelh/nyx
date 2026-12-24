# Spec: Medium and high HTTP misconfiguration checks from nuclei

## Goal

A default `nyx recon` run reports the most common medium- and high-severity HTTP misconfigurations
that nyx misses today and analysts now run nuclei to find: exposed debug tools and management
endpoints, unfinished installers, open sign-up, framework debug pages, CORS that lets any website
read a signed-in user's responses, and Firebase databases anyone can read. It does not aim to match
nuclei's full template set, and checks that would mostly produce low findings are left out.

## Behaviours

- B1. The built-in sensitive-path list gains the entries below. Each is requested and reported as a
  `sensitive-paths` finding the way existing entries are: only when the response body matches a
  signature for that exposure, never on status alone. Entries marked "product" are asked only of
  services whose probe showed that product, by its Server header, page title or detected
  technology; the rest are asked of every eligible service (about 30 more requests per service).
  Existing entries and their stored hits are unchanged, and a user's own `sensitive_paths` file
  still replaces the built-in list. The design step confirms each entry's exact path and signature
  against the nuclei template for it.
  - Spring Boot actuators: `/actuator/gateway/routes` (high), `/actuator/jolokia` (high),
    `/actuator/configprops`, `/actuator/logfile`, `/actuator/httpexchanges`,
    `/actuator/scheduledtasks`, `/actuator/auditevents` (medium).
  - Debug tools: Symfony profiler (high), Laravel Telescope (high), Laravel Debugbar, Laravel
    Horizon, Clockwork, Django Silk, rack-mini-profiler (medium).
  - Status pages (medium): php-fpm status (`/status?full`, `/fpm-status`), `/apc.php`, the OPcache
    control panel, HAProxy stats, nginx vhost traffic status (`/status/format/json`).
  - Unfinished installers (high): WordPress (`/wp-admin/install.php`,
    `/wp-admin/setup-config.php`), Joomla (`/installation/index.php`), Drupal (`/core/install.php`),
    Magento 1 (`/index.php/install/`). The signature matches the page offered before installation,
    not the "already installed" page. phpMyAdmin's setup page (`/phpmyadmin/setup/`) is medium.
  - Open sign-up (medium, product): Grafana, Gitea, GitLab (`/users/sign_in`), WordPress
    (`/wp-login.php?action=register`). The signature matches only a response that shows
    registration is open (the form, or the product's own setting in the page), and not one from a
    server with registration disabled.
  - OpenID Connect discovery (`/.well-known/openid-configuration`) that lists `none` among its
    ID-token signing algorithms (medium).
  - Unauthenticated service APIs (product): Envoy admin `/config_dump`, Jupyter `/api/kernels`,
    CouchDB `/_all_dbs`, Nomad `/v1/jobs`, Selenium Grid status (high); Prometheus
    `/api/v1/targets`, Alertmanager `/api/v2/status`, Traefik `/api/rawdata` (medium).
  - Leftover files: `/_vti_pvt/service.pwd` (high); `/.bash_history`, `/.zsh_history`,
    `/.psql_history` (medium).

  (amended by D14, D21, D23)

- B2. The default port list gains 4444 (Selenium Grid), 4646 (Nomad), 5984 (CouchDB), 9090
  (Prometheus), 9093 (Alertmanager) and 9901 (Envoy admin). A default run checks them on every
  address the port check already covers, and a web service found on one is probed and asked for
  sensitive paths like any other. A run with `ports` or `--ports` set uses the user's list
  unchanged.

- B3. nyx reports a **medium** `web-posture` finding of type `debug-page` on a web service when an
  HTML response it received from that service is a framework's debug error page: Django with
  `DEBUG = True`, Laravel (Ignition, Whoops, or the built-in page of Laravel 11 and later),
  Symfony's exception page, Rails' development error page, the Werkzeug traceback page, or
  ASP.NET's detailed error page (ASP.NET and ASP.NET Core). A page matches on markup the
  framework's own error page generates, not on text that a page about the framework could quote.
  nyx reads the HTML responses, of any status, that the probe (its favicon request included), the
  crawl, archived-page requests and sensitive-path requests receive. It sends no request of its
  own. A `--passive` run receives no target responses, so it finds no new debug pages; earlier
  findings stand. One finding per service names each framework shown and the URL of one response
  per framework. Unlike the other `web-posture` types, it is reported for a service reached by IP
  address too; a SaaS-served host is still left out. nyx stores no response body. A bot-challenge
  page is never matched. A debug page seen only by an archived-page request stays reported until
  `--redo archived-pages` or `nyx recon verify` asks for the page again, because a plain re-run
  keeps archived-page results. (amended by D5, D8, D9, D11)

- B4. For each web service the sensitive-path check would ask (live, not SaaS-served, and not an
  HTTP service that only redirects to its HTTPS one), nyx sends two GETs of the service's root
  page: one with an `Origin` header naming a fixed site under a reserved domain that nobody can
  register (`https://origin-check.example`), one with `Origin: null`. It does not follow redirects;
  a redirect response is judged by its own headers. nyx reports a **medium** `web-posture` finding
  of type `cors-credentials` when a response repeats the sent origin in
  `Access-Control-Allow-Origin` and also sends `Access-Control-Allow-Credentials: true`. One
  finding per service says which origins were accepted (the made-up site, `null` or both) and keeps
  the two response headers as evidence. Unlike the other `web-posture` types, it is reported for a
  service reached by IP address too. An origin repeated without credentials allowed, and
  `Access-Control-Allow-Origin: *`, are not reported. A service that answers without those headers
  is recorded as checked, so `--resume` does not ask it again. A service that does not answer
  either request (a timeout, a refused connection, a failed TLS handshake or a response cut short)
  is not recorded as checked: the check is reported as failed, an earlier finding stands, and the
  next run asks again. A bot challenge is handled as in nyx's other web checks: it adds no finding,
  an earlier finding stands, nothing more is sent to that service this run, and the next plain
  re-run asks again. (amended by D2, D3, D5)

- B5. The CORS check runs by default and is skipped by `--passive`. Target requests are still GET
  or HEAD. The help describes the new checks:
  - `nyx help passive-boundary` lists the CORS check among what `--passive` skips and among what a
    target can receive. It says target requests carry no credentials, form submissions or injected
    payloads, apart from the CORS check's two `Origin` values, the made-up site and `null`, both of
    which it quotes. It lists the Firebase check under what third parties receive.
  - `nyx help findings` lists `debug-page`, `cors-credentials` and `firebase-readable` with their
    severities.
  - `nyx help files` names each of the three types under its file.
  - `nyx help procedures` describes the CORS check as target contact and the Firebase check as
    third-party contact.

- B6. When a page or script nyx fetched from an in-scope host references a Firebase Realtime
  Database (`https://<name>.firebaseio.com` or `https://<name>.<region>.firebasedatabase.app`),
  nyx sends that database one anonymous GET of `/.json?shallow=true`, which asks for top-level
  keys only. The database is asked once, however many pages reference it. Each in-scope hostname
  with a page or script that references a database answering 200 gets one **high** `exposure`
  finding of type `firebase-readable`. The finding lists every readable database the hostname
  references and, for each, one page or script on that host that references it; a database that
  is readable but empty is marked as holding no data. An answer that rules deny reading, that
  there is no such database, or that it is disabled gives no finding and is recorded as checked.
  Any other answer, or none, leaves the check unfinished, and the next run retries it. nyx never
  writes to the database and stores none of the response. The request goes to Google, not the
  target, so it is third-party contact like the cloud-storage check: it runs under `--passive`
  when a reference is already known from an earlier run. nyx reads at most 5 databases from one
  response and asks at most 200 databases in a run, warning when either limit cuts the list. A
  database whose own host is in scope or excluded is never asked, and nyx warns that it was
  skipped. (amended by D6, D17, D18)

## Out of scope

- Low-severity checks: weak HSTS, weak or report-only CSP, mixed content, missing security headers,
  internal address disclosure, missing SRI, WebDAV, IIS short names, public repositories and
  projects, bare stack traces (Tomcat, Express, PHP errors).
- Host header reflection, GraphQL introspection and the HTTPS-to-HTTP downgrade redirect (user
  decision: usually low).
- Checks that write to or can harm a target: PUT tests, the Firebase write test, cache poisoning.
- Open-proxy and cloud-metadata probing, malformed HTTP/1.0 requests, default logins.
- The rest of nuclei's product-specific templates (about 200 installers and several hundred
  unauthenticated dashboards) beyond the entries in B1.
- CORS checks of pages other than a service's root, and nuclei's other origin variations
  (look-alike subdomains, special characters).
- Firestore, Firebase Storage and takeover of a missing Firebase database.
- Changing the port list of `nyx ip --active`.
- Making the CORS check opt-in, or dropping it (user decision: it runs by default).
- Splitting this work into a series of specs (user decision: one spec).
- Adding the six new default ports to the risky-port list (user decision: an open one is not a
  `ports` finding by itself).

# Design

Two new procedures (`cors`, target contact; `firebase`, third-party contact), one new detector
package, four new evidence kinds, three new finding types, and data for B1 and B2. No new library
is needed.

## External facts

- **Confirmed live (24 Dec 2026).** Firebase Realtime Database, anonymous GET of
  `/.json?shallow=true`:
  - rules deny reading: 401, body `{"error" : "Permission denied"}`;
  - no such database: 404, on both `firebaseio.com` and a regional `firebasedatabase.app` host;
  - a database asked on the wrong region's host: 404, with a `correctUrl` field;
  - readable: 200, a JSON object of top-level keys, each `true`;
  - readable and empty: 200, body `null`;
  - an invalid region label does not resolve in DNS.
- **Confirmed live.** The Firebase SDK bundles (8.10.1, 10.12.0) contain only placeholder
  database URLs such as `<YOUR FIREBASE>.firebaseio.com`, which the pattern in D12 does not match.
- **From docs.** Firebase regions: `us-central1` (served on `firebaseio.com`), `europe-west1` and
  `asia-southeast1` (served on `<name>.<region>.firebasedatabase.app`). REST error codes: 400, 401,
  404, 412, 500, 503. `shallow` cannot be combined with other query parameters.
- **Assumed.** A disabled database answers 423, or a 4xx whose error text says it is disabled or
  deactivated. The answer for a database over its quota is not documented; D13 treats it as
  unfinished.
- **From source (Microsoft referencesource, `System.Web/ErrorFormatter.cs`, `HttpResponse.cs`,
  `System.Web.txt`).** ASP.NET's error page heading is `<H1>Server Error in '<path>' Application.`
  on every error page, including the default "Runtime Error" page and the 404 page. Only when
  detailed errors are shown to a remote user (`customErrors mode="Off"`) does the page also carry
  the footer `<b>Version Information:</b>&nbsp;Microsoft .NET Framework Version:` and trailing
  HTML comments: a stack dump starting `<!-- \r\n[<ExceptionType>` and a warning that names
  `customErrors mode="Off"`. The heading text is localised by the server's UI culture.
- **From source (framework repositories, read 24 Dec 2026).** The markers in D11 and the
  signatures in D14. Each B1 entry was compared with its template in
  `projectdiscovery/nuclei-templates` and, where nuclei's matcher was loose, with the product's
  own template or handler. Two sources could not be fetched: GitLab's older `_signup_box` template
  and Joomla 3's installer template; their signatures come from nuclei alone.
- **From source (Wappalyzer data v0.3.14, as embedded in nyx).** It names CouchDB, Envoy, Grafana,
  Gitea, GitLab, WordPress and TornadoServer. It lacks Prometheus, Alertmanager, Traefik, Jupyter,
  Nomad and Selenium.
- **Assumed.** Magento 2's `/setup/` page also shows after installation and was removed in 2.4,
  so it is no sign of an unfinished install (D14). Spring Boot's log line shape
  `<LEVEL> <pid> --- [` for `/actuator/logfile`. The exact marker pair for Laravel 11's and 12's
  built-in page (D11).

The copies of these sources used during design were in a scratch directory that will not exist in
the next session. Fetch a source again when a signature or marker needs checking.

## Decisions

- **D1. CORS is its own procedure, `cors`.** It lives in `internal/recon/procedures/risk`, has
  `run.Target` contact and is registered directly after `sensitive-paths` in `defaultProcedures`.
  It shares the service selection of `sensitive.go` (not SaaS-served, not in `upgradedServices`),
  moved into one helper both use. One job per service, keyed `<service>|<digest of the origins
  sent>`, with no budget, since it sends two requests per service. It implements
  `RetiresUnlistedJobs`, so evidence for a service that is no longer asked, or from an older set
  of origins, stops being current under `--resume`. Why not part of `httpprobe`: a failed CORS
  request would fail the probe job. Why not part of `sensitive-paths`: that procedure has a request
  budget and per-path keys. A separate procedure also gives `--skip cors`.
- **D2. The `Origin` header comes from a closed set inside `internal/egress`.** Add one `Request`
  constructor for a root GET that takes one of two origin constants, the made-up site
  `https://origin-check.example` or `null`, and export the two values so the evidence and the help
  text use the same strings. Callers still cannot supply a header. Update the `TargetHTTP` comment
  that says no caller-supplied headers exist. The made-up value does not mention nyx, because the
  User-Agent is replaceable and the origin should not identify the tool by itself.
- **D3. `cors` run flow and failures.** `run.ChallengeAt` first; then the two GETs. A challenge on
  either response is noted with `run.NoteChallenge` and returns `run.Challenged`. `egress.NoService`
  on either request, whatever its reason, returns an error (`egress.ErrHTTPTimeout` for a timeout,
  as `jsparse.go` does), so the job is unfinished and its earlier evidence stands. egress reports
  nearly every transport failure as `NoService`, so treating it as "checked" would delete a
  finding because of one slow answer. A policy refusal completes the job with nothing. Redirects
  are not followed.
- **D4. CORS match and evidence.** A response accepts an origin when it has exactly one
  `Access-Control-Allow-Origin` value, equal to the origin sent, and exactly one
  `Access-Control-Allow-Credentials` value, equal to `true`. New kind `cors_check`, keyed by
  service, with the service's host as its `HostAttr`. It holds, for each accepted origin, the
  origin, the response status and the two header values. An observation is made only when an
  origin is accepted; a service that accepts none completes with no observation.
- **D5. IP services are reported, SaaS-served hosts are not (user decision).** `debug-page` and
  `cors-credentials` skip the IP-literal test that `webPosture()` applies and keep the
  `SaaSServed` test. Both require the service to be in `d.services()` (current and visible), as
  `sensitivePaths()` does.
- **D6. One Firebase finding per hostname (user decision).** Exposure finding keys are
  `exposure|<type>|<hostname>`, so one finding per hostname and database pair would collide. The
  finding's target is the hostname of the referencing pages. A page host that is an IP literal
  gives no finding, since B6 is about hostnames.
- **D7. `origin` cannot be a request-ID header.** Add `origin` to `requestIDHeaderDenied` in
  `internal/config/requestidheader.go` and to the matching list in
  `internal/cli/passive_boundary_topic.go`, so a configured request-ID header cannot overwrite the
  CORS check's header.
- **D8. One detector package, called from three places.** New `internal/knowledge/debugpage`,
  shaped like `internal/knowledge/challenge`: given a response's headers and body it returns one
  framework name or `""`. It reads HTML responses only. Callers run it only after
  `challenge.Detect` found nothing. Call sites:
  - the probe: every hop of the redirect chain, and the favicon response, through a `seen`
    callback on `fetchFavicon` like the one `fetchScript` has;
  - the crawler's `fetchPage`, which also serves robots.txt, sitemaps and `archived-pages`;
  - `sensitive-paths` `Run`, for matching and non-matching responses alike.
- **D9. Debug evidence is one record per page, and the finding cites all of them.** New kind
  `debug_page`, keyed `<service>|<framework>|<url>`, with the service's host as `HostAttr`. The
  service is the origin of the response's own URL, and the record is used only when that origin is
  a listed service (a probe redirect can leave it). The finding is one per service; its text shows
  the first URL in key order for each framework; its `Evidence` is every current `debug_page`
  record of the service. `nyx recon verify` re-runs only the jobs behind cited records, so citing
  one record would let a fixed site read as "holds" when the next stale record took its place. The
  cost is that verify repeats every request that saw a debug page: about 330 for a Django service
  with `DEBUG` on, which answers every unknown path with its debug 404. `archived-pages` is in
  `DefaultNoRefresh`, so its debug-page evidence stays current through plain re-runs; B3 now says
  so.
- **D10. Job keys.** The keys of `httpprobe`, `crawl`, `archived-pages` and `sensitive-paths` do
  not change, so stored results stay valid. `jsparse`'s `parserVersion` goes from 2 to 3, because
  reading Firebase references is an extraction change of the kind that constant exists for; its
  old jobs retire through `RetiresUnlistedJobs`. Consequence: `--resume` of an engagement made by
  an older nyx re-reads scripts, but does not look for debug pages or Firebase references in probe,
  crawl, archived-page or sensitive-path jobs that already finished. A plain run does, except for
  `archived-pages`, which needs `--redo archived-pages`.
- **D11. Debug-page markers (strings amended by D22).** Each framework needs two markers that its
  own template generates, where it has two. `egress.MaxTargetBody` is 1 MiB, so at least one
  accepted pair must sit before any inlined bundle or long dump.
  - Django: `<div id="summary">` with `<div id="explanation">` and `<code>DEBUG = True</code>`;
    or, for a page cut before its end, `<div id="summary">` with `<th>Django Version:</th>` and
    `<div id="traceback">`.
  - Werkzeug: `// Werkzeug Debugger</title>` with `<div class="debugger">`.
  - Rails: `<title>Action Controller: Exception caught</title>`.
  - Symfony: `Symfony Exception</h1>` with `class="exception-summary`.
  - Ignition (spatie and facade): `<!-- Hide dumps asap -->` with `window.data = `. The closing
    `window.ignite(window.data)` follows an inlined script bundle and can be past the body cap.
  - Whoops: `<div class="Whoops container">` with `stack-container`.
  - Laravel 11 and later (user decision): two markers of its built-in renderer. Candidates from
    source are `const markdown =` with `window.copyToClipboard(markdown)` (12.x) and
    `<div class="renderer container mx-auto` with `includeVendorFrames` (11.x). `/spec-develop`
    pins the pair against a rendered page of each version before writing the test samples.
  - ASP.NET: `<H1>Server Error in '` with either the `Version Information:</b>&nbsp;Microsoft .NET
    Framework Version:` footer or a trailing comment (`<!-- ` followed by `[<Name>Exception`, or
    the warning that contains `customErrors mode="Off"`). The heading alone
    must not match: the default "Runtime Error" page has it. English pages only.
  - ASP.NET Core: `<div class="titleerror">` with `id="stackpage"`.
  The finding names frameworks as: Django, Werkzeug, Rails, Symfony, Laravel, ASP.NET.
- **D12. Reading Firebase references.** `httpprobe`, `crawl`, `archived-pages` and `jsparse` read
  them from the responses they already scan, into new kind `firebase_ref`, keyed
  `<page>|<database host>`, with the page's host as `HostAttr`. Sensitive-path answers are not
  pages or scripts and are not read. Pattern, case-insensitive, lower-cased when stored:
  `https://` (or with escaped slashes, `https:\/\/`) then a name of letters, digits and hyphens,
  then `.firebaseio.com`, or `.<region>.firebasedatabase.app` where the region is letters, digits
  and hyphens. The domain must be followed by a boundary (end, `/`, quote, or another character
  that cannot continue a host name), so `x.firebaseio.com.evil.com` does not match.
- **D13. The `firebase` procedure.** In the `risk` package, `run.ThirdParty`, registered directly
  after `storage`, with `Sources` `*.firebaseio.com` and `*.firebasedatabase.app`. One job per
  database host, keyed by it. GET `https://<host>/.json?shallow=true` with a small `MaxBody`
  (4 KiB). New kind `firebase_database`, keyed by host, stores the status and two flags, readable
  and empty, and never the body.
  - 200: readable. Empty when the whole body is `null`. A body cut at `MaxBody` is still readable.
  - 401, 403, 404, 423, and a 4xx whose error text says disabled or deactivated: not readable,
    completed.
  - Anything else, or a transport failure: an error, so the job is retried next run, as
    `storage.go` does for an unexpected status.
- **D14. B1 is data.** Append the entries below within their severity group in
  `internal/config/builtin/sensitive_paths.yaml`, update `builtinSensitivePathsEntries` in
  `internal/config/config.go` to the new count (285 today, 329 with these 44), and add one
  realistic sample per entry in `internal/config/testdata/sensitive/`. `sampleName` in
  `lists_test.go` gains a mapping for `?`, which a Windows file name cannot hold. Signatures are
  RE2 with no lookahead and see only status and body. "Product" entries use the existing `when`:
  `technology` where the Wappalyzer data has the product, otherwise `title` or `server`. Entries
  that share a path with an existing one must all have `when`. Magento uses nuclei's Magento 1
  path in place of `/setup/` (see External facts); Joomla's path is the installer's
  `/installation/index.php`.

  | Path | Severity | Signature basis | `when` |
  | --- | --- | --- | --- |
  | `/actuator/gateway/routes` | high | `"route_id"` with a predicate | |
  | `/actuator/jolokia` | high | `"agentId"` with `"config"` | |
  | `/actuator/configprops` | medium | `"contexts"` … `"prefix"` | |
  | `/actuator/logfile` | medium | Spring Boot log line `<LEVEL> <pid> --- [` | |
  | `/actuator/httpexchanges` | medium | `"exchanges"` | |
  | `/actuator/scheduledtasks` | medium | `"fixedDelay"` | |
  | `/actuator/auditevents` | medium | `{"events":` | |
  | `/_profiler/empty/search/results?limit=10` | high | `<title>(Symfony )?Profiler</title>` | |
  | `/telescope/requests` | high | `<title>Telescope` | |
  | `/_debugbar/open?op=find` (amended by D21) | medium | JSON list whose first entry starts with a string `"id"`, then `"datetime"` and `"utime"` | |
  | `/horizon/api/stats` | medium | `queueWithMaxRuntime` with `recentJobs` | |
  | `/__clockwork/latest` | medium | `id`, `version`, `type`, `time`, `method`, `url` in that order | |
  | `/silk/` | medium | `<title>Silky - Summary</title>` | |
  | `/?pp=env` | medium | `Rack Environment` | |
  | `/status?full`, `/fpm-status` | medium | `pool:` with `process manager:` | |
  | `/apc.php` | medium | `General Cache Information` or `APCu Version Information` | |
  | `/ocp.php` | medium | `Opcache Control Panel` | |
  | `/haproxy?stats`, `/haproxy-status` | medium | `Statistics Report for HAProxy` | |
  | `/status/format/json` | medium | `"nginxVersion"` with `"serverZones"` | |
  | `/wp-admin/install.php` | high | form `id="setup"` with `?step=1` or `name="weblog_title"`; the title alone also appears on the "Already Installed" page | |
  | `/wp-admin/setup-config.php` | high | title `WordPress &rsaquo; Setup Configuration File` with the step form | |
  | `/installation/index.php` | high | `id="container-installation"` (Joomla 5) or `Joomla! Web Installer` (Joomla 3) | |
  | `/core/install.php` | high | `<title>Choose language \| Drupal</title>` | |
  | `/index.php/install/` | high | `Magento Installation Wizard` | |
  | `/phpmyadmin/setup/` | medium | `<title>phpMyAdmin setup</title>` | |
  | `/signup` | medium | `"disableUserSignUp":\s*false` | technology Grafana |
  | `/user/sign_up` | medium | `name="retype"`; the form tag shows even when sign-up is disabled | technology Gitea |
  | `/users/sign_in` (amended by D23) | medium | the "Register now" link: `register_link` or `register-link` | technology GitLab |
  | `/wp-login.php?action=register` | medium | `id="registerform"` | technology WordPress |
  | `/.well-known/openid-configuration` | medium | `"id_token_signing_alg_values_supported"\s*:\s*\[[^\]]*"none"` | |
  | `/config_dump` | high | `"configs"` with an Envoy admin type | technology Envoy, or title `^Envoy Admin` |
  | `/api/kernels` | high | `"execution_state"`, or an empty JSON list | server TornadoServer, or title Jupyter / `Home Page - Select or create a notebook` |
  | `/_all_dbs` | high | a JSON list of strings | technology CouchDB, or server `^CouchDB` |
  | `/v1/jobs` | high | `"JobSummary"` | title `^Nomad` |
  | `/wd/hub/status` | high | `Selenium Grid ready` or `"ready"` | title Selenium |
  | `/api/v1/targets` | medium | `"activeTargets"` | title `^Prometheus` |
  | `/api/v2/status` | medium | `"versionInfo"` | title Alertmanager |
  | `/api/rawdata` | medium | `"routers"` with `"service"` | title `^Traefik` |
  | `/_vti_pvt/service.pwd` | high | `# -FrontPage-` | |
  | `/.bash_history`, `/.zsh_history` | medium | shell commands at line starts in a body with no `<` before them; zsh also `: <epoch>:<n>;` | |
  | `/.psql_history` | medium | `_HiStOrY_V2_`, or SQL at line starts | |

  An entry's `when` may set `server`, `title` and `technology` together, and any one that matches
  is enough (`ProductMatch.Applies`), so where the table gives two conditions the entry sets both.
- **D15. Ports (user decision on the risky list).** Add 4444, 4646, 5984, 9090, 9093 and 9901 to
  `top100` in `internal/config/ports.go`; none is there today. `defaultRisky` is unchanged.
  `nyx ip --active` has its own lists and is unaffected.
- **D16. Findings.**
  - Rows in `findings/table.go`: `web-posture`/`debug-page` medium, `web-posture`/
    `cors-credentials` medium, `exposure`/`firebase-readable` high.
  - Report classes in `findings/records.go`: `debug-page` INFODISC, CWE-489; `cors-credentials`
    CONFIG, CWE-942; `firebase-readable` INFODISC, CWE-306 (Exposure gains a `types` map).
  - `query/groups.go` takes a web-posture group's value from the detail text after the first
    `": "`. So each new detail has exactly one `": "`, followed by what was found:
    `<service> serves framework debug error pages (<url>, <url>): Django;Werkzeug`, with the URLs
    in the frameworks' order, and `<service> lets another site read responses with the user's
    credentials; origins accepted: https://origin-check.example;null`. The response headers stay
    in the evidence record and out of the detail.
  - The firebase finding sets `hostname`, `provider` (`gcp`, as `providers.yaml` names Firebase
    Hosting) and `service` (`Firebase Realtime Database`), and puts each database, its page and
    "no data present" in `detail`. No CSV column changes. Evidence: the `firebase_ref` records of
    that hostname for readable databases, and those databases' `firebase_database` records.
  - The Exposure category's console text prints `"public " + service + " database " + target` for
    every type, which reads "public  database <host>" for the existing `non-production` type. Make
    it depend on the type: keep the text for `public-database`, and word `non-production` and
    `firebase-readable` separately.
- **D17. Firebase limits.** At most 5 distinct databases are read from one response, and the
  `firebase` procedure yields at most 200 jobs a run, in sorted order. Each limit warns once when
  it cuts (`run.Warnf` / `View.Warn`). A page the target controls could otherwise make nyx send
  Google a request for every name it lists.
- **D18. In-scope and excluded Firebase hosts.** `firebase` yields no job for a database whose
  host the scope classifies as in scope or excluded, and warns that it was skipped. The
  third-party client refuses such hosts with a plain error (`policyRefusal` in
  `internal/egress/thirdparty.go`), so a job would fail on every run.
- **D19. `nyx recon scope` knows the Firebase hosts.** Today the third-party role of a host is
  named only for recorded storage references (`query/model.go` `storageRefs`, `query/recorded.go`,
  `contact.Model.thirdParty`). Extend those three so a recorded Firebase database host is a known
  name and its verdict says nyx contacts it only as a third-party service.
- **D20. The request log is unchanged.** `egress.RequestRecord` has no request-header field, so
  the two CORS GETs look the same there. The `cors_check` record holds the origins, which is where
  a reader of the finding looks.
- **D21. Laravel Debugbar is asked at `/_debugbar/open?op=find` (user decision).** A captured
  Debugbar 4.4.5 answers the bare `/_debugbar/open` with HTTP 500 when its storage is open and lists
  requests only with `op=find`, which 3.x and earlier also accept. The answer for closed storage is
  also 200 with the same keys (`"id":null`, `"method":"ERROR"`), so the signature needs the first
  entry to start with a string `id`.
- **D22. Debug-page markers come from the pages rendered during development (user decision).**
  D11's rule stands (two markers the framework's own template generates, at least one pair before
  any inlined bundle), but pages rendered on 24 Dec 2026 showed some of its strings are gone from
  current versions. The markers are:
  - Django (2.2 to main): ` id="summary">` with ` id="explanation">` and `<code>DEBUG = True</code>`;
    or, for a page cut before its end, ` id="summary">` with `Django Version:</th>` and
    `<div id="traceback">`. Django 5.1 changed the elements to `<header>`, `<footer>` and
    `<th scope="row">`.
  - Symfony: D11's pair (4.4 to 8.1), or `<span>Symfony Exception</span>` with
    `<div class="exceptions-header">` (8.2 and later).
  - Laravel's built-in page: `<div class="renderer container mx-auto lg:px-8">` with
    `includeVendorFrames` (v11.9.0 to v12.28.1), or `const markdown = '# ` with
    `<span class="text-neutral-400 dark:text-neutral-500">LARAVEL</span>` (v12.29.0 and later). The
    renderer changed inside 12.x, and 12.29.0 dropped `window.copyToClipboard(markdown)`.
  - Werkzeug, Rails, Ignition, Whoops, ASP.NET and ASP.NET Core: as D11 lists them.
  Laravel 11.0 to 11.8 without Ignition shows Symfony's page and is named Symfony.
- **D23. GitLab's open sign-up is read from `/users/sign_in` (user decision).** Before GitLab
  18.6.0, `/users/sign_up` serves the full form even when sign-up is disabled (the redirect was
  added in 18.6.0), so no signature on that page can tell. The sign-in page renders its "Register
  now" link only inside `if allow_signup?`, from 13.x to current, and it is the first path nuclei's
  template asks.

## Files

- `internal/egress/http.go`: the origin constants and constructor; send the header in `fetch`;
  the `TargetHTTP` comment (D2).
- `internal/config/requestidheader.go` (D7); `ports.go` (D15); `config.go` entry count,
  `builtin/sensitive_paths.yaml`, `testdata/sensitive/*`, `lists_test.go` `sampleName` (D14);
  `config_test.go`, which pins 105 default ports (111 after D15).
- `internal/knowledge/debugpage/` (new): detector and its tests (D8, D11).
- `internal/recon/kinds/`: `cors_check`, `debug_page`, `firebase_ref`, `firebase_database`, and
  the evidence table in `table.go` (`evidence_test.go` lists the kinds).
- `internal/recon/procedures/web/`: `probe.go` and `favicon.go` (detector on the chain and the
  favicon response; Firebase references), `crawl.go` (`fetchPage`; references), `jsparse.go`
  (references; `parserVersion = 3`). `archived.go` uses `fetchPage` and should need no change.
- `internal/recon/procedures/risk/`: `sensitive.go` (detector; shared service selection),
  `cors.go` and `firebase.go` (new).
- `internal/recon/analysis/findings/`: `table.go`, `records.go`, `posture.go` (two types),
  `exposure.go` (one type), `findings.go` (assembly).
- `internal/recon/query/model.go`, `recorded.go`, `internal/recon/contact/contact.go` (D19).
- `internal/recon/output/schema/docs.go`: the descriptions of `risk-web-posture.csv` and
  `risk-exposure.csv`. No column changes, so the `bindCells` rule does not apply.
- `internal/cli/cli.go` `defaultProcedures`; `internal/cli/passive_boundary_topic.go` (B5, D7).
- Goldens: `internal/cli/testdata/plain/help-{findings,files,passive-boundary,export}.txt` and
  possibly `help-recon.txt`, regenerated with
  `go test ./internal/cli -run TestHelp_PlainJoin -update-plain`, then read.
- `CHANGELOG.md`, under the unreleased "Version 1.1" section.

Existing tests expected to need changes: `internal/cli/integration/recon/procedures/`
`risk_misc_test.go` (registry order and contacts, near lines 277 to 280) and `world_test.go`
(add `cors` to `riskProcedures`, or every web world receives its two requests; add both Firebase
patterns to `sourcePatterns` with a default 404 answer); `findings/findings_test.go` (type and
severity map); `contact/contact_test.go`; `kinds/evidence_test.go`;
`query/groups_internal_test.go`; possibly `viewer/results/changes_crosscheck_test.go`.

## Tests

Command behaviour tests go in `internal/cli/integration` with `clitest.New(t)` and loopback fakes.
A target handler reads `r.Header.Get("Origin")` itself, as the harness's `webReq` does not record
headers. A Firebase database is a fake served per host through `SourceBaseURLs`.

- **B1.**
  - The existing per-entry checks in `lists_test.go` for all 44: the sample matches; the generic
    200 page and the soft-404 page do not.
  - Negative samples that must not match: WordPress "Already Installed"; an existing
    `wp-config.php` answer; Gitea, GitLab, Grafana and WordPress with registration disabled; an
    OIDC document without `none`; an HTML page fetched as `/.bash_history`.
  - Integration: a product entry is asked only of a service whose probe showed the product; an
    engagement's stored hits for existing entries are unchanged (the pinned hashes of the first 23
    entries still pass).
- **B2.** The default list has the six ports and 111 entries; `--ports` and the `ports` setting
  are used unchanged; the risky list is unchanged; `TestDefaultPortsCoverRiskyPorts` passes.
- **B3.**
  - Detector table: one real page per framework in D11, including a Django page cut before its
    end and an Ignition page cut before `window.ignite`; pages that quote each marker in prose or
    in escaped code; ASP.NET's "Runtime Error" page and its 404 page without detailed errors; a
    bot-challenge page; a non-HTML response containing a marker.
  - Integration, one per source: probe chain, favicon response, crawl, archived page,
    sensitive-path response with and without a matching signature. Also a 500 status, an IP
    service (reported), a SaaS-served host (not reported), a redirect to an origin that is not a
    listed service (not reported), and one finding naming two frameworks with a URL each.
  - `--passive` sends nothing and an earlier finding stands.
  - Re-run after the site is fixed: a plain run clears a finding seen by the probe, crawl or
    sensitive paths; one seen only by `archived-pages` stays until `--redo archived-pages`.
  - Verify: a service with many debug pages is fixed, and one `nyx recon verify` reports the
    finding gone.
  - No response body is in the store or the output.
- **B4.**
  - Match table: both origins accepted, only `null`, only the made-up site, `*`, origin repeated
    without credentials, two `Access-Control-Allow-Origin` values, two
    `Access-Control-Allow-Credentials` values, `True` in another case, a different origin
    returned.
  - Exactly two GETs of `/` reach the service, with the two `Origin` values and no other new
    header; a redirect is judged by its own headers and not followed.
  - Failure paths: a timeout, a refused connection and a body cut mid-read each fail the job, keep
    an earlier finding, and are retried next run; with several services, one failing does not stop
    the others and the failure is reported.
  - A challenge on the first request, and on the second: no finding added, an earlier one stands,
    no more requests to that service this run.
  - `--resume` does not ask a checked service again; a re-run after success gives the same
    finding; SaaS-served and upgraded services are not asked; an IP service is reported; a service
    that became SaaS-served loses its evidence.
  - A request-ID header named `origin` is refused by config.
- **B5.** The four help goldens; the registry test for order and contact; `--passive` runs no
  `cors` job; `--skip cors` works.
- **B6.**
  - Pattern table: both domains, escaped slashes, upper case, a trailing path, the SDK's
    placeholder strings, `x.firebaseio.com.evil.com`, and a `firebasedatabase.app` host without a
    region label.
  - Answers: readable, readable and empty, readable with a body cut at the cap, 401, 403, 404,
    423, a 4xx that says disabled, 500 and a transport failure (unfinished, retried next run).
  - A batch where one database fails while the others complete and the failure is reported.
  - One request per database however many pages reference it; two readable databases on one
    hostname give one finding listing both; the same database on two hostnames gives a finding
    each; an IP-literal page host gives none.
  - A reference known from an earlier run is checked under `--passive`; a reference found by
    `jsparse` in a script is checked.
  - A database host that is in scope or excluded is skipped with a warning and the run does not
    fail; the per-response and per-run limits cut and warn.
  - The response body is in neither the store nor any output file; the request is a GET with no
    body.
  - `nyx recon scope <database host>` names the third-party role.
  - Re-run after the rules are fixed (200 becomes 401): the finding goes.

**Mutation checks in `/spec-develop`** (a bug here does the most harm):

- B4: the origin set is closed and only those two values are sent; `--passive` sends no CORS
  request; the match requires both headers.
- B6: only a GET is sent to Firebase and no response body is stored; an in-scope host is never
  sent a third-party request.
- B3: no response body is stored; a challenge page is never matched.

## Conventions

- `CLAUDE.md`: all network I/O through `internal/egress`, with target contact kept apart from
  third-party requests; keep `run.Procedure` narrow and use optional capability interfaces;
  include every input that changes a job's work in its key; record a negative result as completed;
  preserve stored attribute JSON names, exit codes and error codes; Australian English;
  conventional commit prefixes; `t.Parallel()` for independent tests; `make lint` and `make test`
  for the full check.
- `docs/adr/0001-approved-libraries.md`: no new library is added.
- `CONTEXT.md` for domain terms; `nyx help passive-boundary` for the contact rules this change
  extends.
- Past specs in `docs/specs/done/` for the shape of the Implementation and Verification sections.

# Implementation

## Develop

Base commit: ca1284b4f8508024f7f699ac479f3c19dc44af44

B1 and B2 are data: 44 entries in `sensitive_paths.yaml`, each with a captured sample, and six
ports in `top100`. B4 is the `cors` procedure, with `egress.RootWithOrigin` as the only way to
send an `Origin`. B3 is the `debugpage` detector, called by the probe, the crawler and
`sensitive-paths`; `kinds.DebugPageObs` builds the record for all three. B6 is `firebaseHosts` in
the `web` procedures, the `firebase` procedure, and `firebaseReadable` in the findings.
The samples and debug pages were captured from the products, run in containers on 24 Dec 2026.

Deviations:
- `firebase` also has a `run.Budgeted` budget of 200, so D17's limit holds across the runner's
  passes and not only within one job listing. Databases put off this way count as deferred.
- The Firebase finding leaves out a database whose own host is now in scope or excluded. D18
  stops the request, and under `--resume` the earlier answer would otherwise still be listed.
- A response with no `Content-Type` is not read for a debug page; B3 says only "HTML responses".
- Grafana's entry sets a `title` condition as well as the technology, because nyx's Wappalyzer
  data does not detect Grafana on its root page.
- Samples of entries that share a path are named by product, not by matcher hash. That renamed
  three existing samples (two `/login`, Jenkins' `/signup`) without changing their contents.
- The Magento signature also accepts `OpenMage Installation Wizard`, the maintained fork's title.
- The console text of each exposure type is tested through the run's "found" events, so
  `findings/firebase_test.go` was not written.

External facts that differed (D21 to D23 record the first three):
- Debugbar 4.x answers the bare `/_debugbar/open` with 500 and lists requests only with `op=find`.
- Django 5.1, Symfony 8.2 and Laravel 12.29.0 changed their debug pages' markup.
- Before GitLab 18.6.0, `/users/sign_up` serves the form even when sign-up is disabled.
- Joomla 3's installer has `id="container-installation"` too. Its template, and GitLab's older
  sign-up template, could be fetched after all.
- Clockwork 3.0 to 4.0 answers have no `type`, so the signature makes it optional.
- `/?pp=env` output is matched from its start (`Rack Environment` and its rule of hyphens).
- nuclei's `/actuator/logfile` matcher misses real logs; a captured log confirms the assumed shape.

Frozen test files (none was changed after freezing; `firebase_test.go` gained
`TestFirebase_FindingGoesWhenTheDatabaseIsExcluded`):
`internal/cli/help_misconfig_test.go`;
`internal/cli/integration/recon/procedures/{cors,debug_page,firebase,misconfig_paths,risk_misc,world}_test.go`
and `testdata/debugpages/`; `internal/cli/integration/recon/query_scope_firebase_test.go`;
`internal/config/{config,lists,lists_misconfig,ports,requestidheader}_test.go` and
`internal/config/testdata/`; `internal/egress/origin_test.go`;
`internal/knowledge/debugpage/debugpage_test.go` and its `testdata/`;
`internal/recon/analysis/findings/{class,findings}_test.go`;
`internal/recon/kinds/evidence_test.go`; `internal/recon/procedures/risk/cors_internal_test.go`;
`internal/recon/procedures/web/firebase_test.go`; `internal/recon/query/groups_internal_test.go`.

Tests added after freezing, for code the frozen ones did not reach:
`internal/knowledge/debugpage/markers_test.go`, `internal/recon/kinds/webchecks_test.go`,
`internal/recon/procedures/risk/firebase_internal_test.go`,
`internal/recon/procedures/web/firebase_boundary_test.go`, and `TestVerdict_ThirdPartyFirebase` in
`internal/recon/contact/contact_test.go`.

Invented signatures: `egress.CORSOriginSite`, `egress.CORSOriginNull`,
`egress.RootWithOrigin(svc Service, origin string) Request`,
`originAccepted(r egress.Response, origin string) bool`,
`firebaseHosts(body []byte) (hosts []string, cut bool)`,
`debugpage.Detect(header map[string][]string, body []byte) string`,
`kinds.DebugPageObs(rawURL string, status int, framework string) (store.Obs, bool)`.

Goldens regenerated and read: `internal/cli/testdata/plain/help-{findings,files,passive-boundary,export,recon}.txt`.

Behaviours and their tests:
- B1 (44 entries, matched by signature, product entries asked only of their product):
  `TestMisconfigEntries`, `TestMisconfigVariants`, `TestMisconfigEntryProducts`,
  `TestMisconfigEntriesLeaveExistingOnes`, `TestBuiltinSensitivePathsSamples`,
  `TestSensitiveSamplesHaveEntries`, `TestMisconfigPaths_BuiltinEntries`.
- B2 (six default ports; a set list is used unchanged): `TestDefaultPortsIncludeManagementPorts`,
  `TestSetPortsAreUsedUnchanged`, `TestMisconfigPaths_DefaultRunChecksManagementPorts`.
- B3 (debug pages): the `TestDetect_*` tests for which pages match; the twelve `TestDebugPage_*`
  tests for the sources, one finding per service, IP and SaaS-served hosts, redirects, challenges,
  no request of its own, `--passive`, re-run, verify and no stored body; `TestDebugPageObs`.
- B4 (CORS check): the twelve `TestCORS_*` tests, `TestOriginAccepted`,
  `TestRootWithOrigin_SendsOnlyTheTwoOrigins`, and the `origin` cases in `requestidheader_test.go`.
- B5 (default, `--passive`, help): `TestCORS_PassiveAndSkip`, `TestRiskProcedureRegistry`,
  `TestHelpPassiveBoundary_DescribesTheCORSAndFirebaseChecks`, `TestHelpFindings_ListsTheNewTypes`,
  `TestHelpFiles_NamesTheNewTypesUnderTheirFiles`,
  `TestHelpProcedures_ListsTheNewChecksWithTheirContact`.
- B6 (Firebase): the fifteen `TestFirebase_*` tests, `TestExposure_ConsoleTextByType`,
  `TestFirebaseHosts`, `TestFirebaseHosts_FivePerResponse`, `TestFirebaseHosts_Boundaries`,
  `TestFirebaseBudget`, `TestFirebaseAnswerEdges`,
  `TestScopeQuery_FirebaseDatabaseHostIsARecordedCandidate`, `TestVerdict_ThirdPartyFirebase`.
- Findings table and classes (D16): `TestClassOf_MisconfigurationTypes`, the severity rows in
  `findings_test.go`, the kinds in `evidence_test.go`, the group values in
  `groups_internal_test.go`.

Mutation checks (each broke the code at the `verified` save point, then was restored):
- B4, `RootWithOrigin` builds a request for any `Origin` value: fails
  `TestRootWithOrigin_SendsOnlyTheTwoOrigins`.
- B4, the made-up site is sent as `Origin` on both requests: fails that test and
  `TestCORS_SendsTwoGETsOfTheRoot`, with ten other `TestCORS_*` tests.
- B4, `cors` is third-party contact, so `--passive` runs it: fails `TestCORS_PassiveAndSkip`,
  `TestRiskProcedureRegistry` and `TestHelpProcedures_ListsTheNewChecksWithTheirContact`.
- B4, the match ignores `Access-Control-Allow-Credentials`: fails `TestOriginAccepted` (five
  cases) and `TestCORS_FindingNamesTheAcceptedOrigins`.
- B4, the match ignores `Access-Control-Allow-Origin`: fails `TestOriginAccepted` (ten cases) and
  `TestCORS_FindingNamesTheAcceptedOrigins`.
- B6, a POST is sent to the database: fails `TestFirebase_ReadableDatabaseIsAHighFinding`.
- B6, the answer's body is stored in the record: fails that test and `TestFirebaseAnswerEdges`.
- B6, an in-scope or excluded database gets a job: fails
  `TestFirebase_InScopeAndExcludedDatabasesAreSkipped`.
- B6, the finding lists a database that has since been excluded (checked when the guard was
  written): fails `TestFirebase_FindingGoesWhenTheDatabaseIsExcluded`.
- B3, the page's body is stored in the record: fails `TestDebugPage_NoResponseBodyIsStored`.
- B3, a challenge page is read for a debug page: fails `TestDebugPage_BotChallengeIsNotMatched`.
No check needed a new test.

Tests that also fail on the base commit: `TestHostnamesIn_Linear` (`internal/knowledge/dnsname`),
under full `go test -race ./...` load only.

## Known limitations

- B1: an empty list `[]` from CouchDB's `/_all_dbs` or Nomad's `/v1/jobs` is not reported, so an
  idle open server is missed. The design does not say either way.
- B1: a Selenium Grid 3 hub is never asked for its status, because its root page has no title
  and the entry's only condition is a title.
- B1: Jupyter Notebook 7 is recognised only by its `Server` header (its title is just `Home`),
  so one behind a proxy that replaces the header is missed.
- B1: Spring Cloud Gateway's older route format, with `predicates` in the plural, has no
  captured sample. An HTML page with SQL at line starts served as `/.psql_history` is ruled out
  by the signature but has no sample either.
- B1: the FrontPage `service.pwd` sample is written by hand; the product could not be run.
- B3: a response with no `Content-Type` is not read, even if its body is a debug page.
- B3: only the first 1 MiB of a response is read, so a longer classic ASP.NET page is recognised
  only by its version footer, not its trailing comments. Its stack-dump comment is recognised
  only when the bracketed name ends in `Exception`.
- B3: the classic ASP.NET pages in the detector's testdata are built from Microsoft's reference
  source, because classic ASP.NET needs Windows and IIS. Nine other pages are shortened.
- B3: the command-level tests serve only Django and Werkzeug pages; the other frameworks rest on
  the detector's tests. The frameworks' order in the finding is pinned only for those two.
- B3: Laravel 11.0 to 11.8 without Ignition shows Symfony's page and is named Symfony (D22).
- B4: no test covers a CORS request that the contact policy refuses, or evidence from an older
  set of origins being retired; the origins are constants a test cannot change.
- B6: a reference written with `\u002F` or percent-encoded slashes, or assembled by a script
  from parts, is not read. Nor is a database URL followed directly by a full stop.
- B6: when more than 200 databases are named, a run asks the first 200 left in name order, and
  later runs ask the rest (changed by the review; before it, the rest were never asked).
- B6: the answers taken to mean a disabled database (423, and a 4xx whose error text says
  disabled or deactivated) are the design's assumption, not observed answers.
- B6: whether nyx asks a database that only a page served by IP address names is not pinned;
  only the absence of a finding is.
- B6: `nyx recon scope` labels a database host "Firebase Realtime Database"; the test requires
  only that it names a third-party service, since the design gives no label.
- D10: that `--resume` re-reads scripts an older nyx read is tested by the job key's parser
  digest, not by resuming an engagement an older nyx made.

# Verification

## Result

**Goal: met, with small gaps in B1.** A default run makes all the new checks.

- **B1: mostly met.** All 44 entries are there with D14's severities and conditions, and the 285
  existing entries are unchanged. Three gaps: an idle CouchDB or Nomad that answers `[]` is not
  reported, a Selenium Grid 3 hub is never asked, and Jupyter Notebook 7 is missed behind a proxy
  that replaces `Server`. In the other direction, the three history-file signatures can match
  ordinary text: `export default x;` matches `/.bash_history` and `/.zsh_history`, and a line
  starting `Select a version` matches `/.psql_history` (confirmed by running the patterns).
- **B2: met.** The six ports are in the default list, a set list is used unchanged, and the risky
  list is unchanged.
- **B3: met.** Every source B3 names is read, a challenge page is never matched, no body is stored,
  and one verify after a fix reports the finding gone. Classic ASP.NET rests on pages built from
  Microsoft's source, not on a captured page.
- **B4: met.** Two GETs with the two fixed origins; both headers are required, each with exactly one
  value. The failure, challenge, `--resume` and service-selection cases are all pinned by tests.
- **B5: met.** The four help topics say what B5 asks, and `--passive` and `--skip cors` send nothing.
- **B6: met as written.** One consequence to decide on: a database host that does not exist in DNS,
  such as `my-app.region.firebasedatabase.app` in sample code, counts as "no answer", so the check
  fails and the run is partial every time while a page names it.
- **Frozen tests:** the only change since freezing is the added test `## Develop` records. The review
  added one more to `firebase_test.go`. No existing test was edited, and they pin what `## Tests` asks.
- **`# Implementation` claims:** they match the code, apart from the two lines corrected above (the
  200-database limit, and tests that fail on the base).
- **External facts:**
  - A missing Firebase database answers 404 on both domains: confirmed again, live.
  - What a disabled database answers (423, or an error text): still *unconfirmed*. Firebase's docs,
    a public scanner's source and code search do not say. If wrong, such a database is retried each
    run, with no false finding.
  - Magento 2: 2.3.7 and 2.4.0 both ship a static `/setup/` landing page, so leaving it out is
    right, but "removed in 2.4" is wrong for that page. No behaviour rests on it.
  - The Spring Boot log line and Laravel markers are confirmed by the captured samples.
- **Checks on the final tree:** `make lint` passes. `make test` failed once, only on
  `TestHostnamesIn_Linear`; the rerun of `go test -race ./...` passed. That test has a one-second
  limit, failed the same way on the base under load, and its package is unchanged here. The first
  run, before the review, also failed `TestPlain_SummaryDeadline` and
  `TestProceduresTopic_SetupSkipTabListsProcedures`; both passed alone and in every later run.

## Code review

One batch, about 1,000 lines of source.

- Fixed (B6): `risk/firebase.go` cut its list to 200 itself, which hid the rest from the runner's
  budget, so later databases were never asked. The budget now holds the limit and the next run
  goes on. Tested by `TestFirebase_TheNextRunAsksTheDatabasesLeftOver`.
- Fixed (B3): a debug page's URL with `: ` in its query broke the grouping of its finding
  (`findings/posture.go`). Spaces are now shown as `%20`. Tested in `posture_test.go`.
- Faster (B6): `web/firebase.go` looks for `.firebase` before running its pattern, which took
  about 15 ms per MiB on every page and script.
- Simplified, same behaviour: `cors.go` uses `digest.Short`, `run.JobsOf` and the header map;
  `debug_page` and `firebase_ref` keys come from `defineJoined`; one path builds debug-page
  records; `debugPages`, `firebaseReadable` and the ASP.NET comment check are shorter.
- The Firebase finding now names the first page by URL, not by record key.
- Left, needing a decision: history-file signatures, unresolvable Firebase hosts, and the CORS
  check reading whole pages (see Follow-ups).
- Left, by design: the finding's own in-scope and excluded filter (it also works when `firebase` is
  skipped), the detail text that grouping parses (D16), and one field per third-party service in
  `contact.Model` (D19).
- No fix was undone, and every changed file is accounted for.

# Follow-ups

**Decisions:**

1. **History files that match ordinary text (B1).** Options: (a) leave the signatures; (b) tighten
   them, asking for two command lines in the shell files and a closing `;` in the SQL one.
   Recommendation: (b), before release. Changes the `/.bash_history`, `/.zsh_history` and
   `/.psql_history` signatures in `internal/config/builtin/sensitive_paths.yaml`, with no-match
   samples in `internal/config/testdata/sensitive-variants/`.
2. **Firebase hosts that do not exist in DNS (B6).** Options: (a) leave them failing, so each run
   that sees one is partial; (b) treat "no such host" as "no such database" and complete the check.
   Recommendation: (b), with B6 amended. Changes `(*Firebase).Run` in
   `internal/recon/procedures/risk/firebase.go`.
3. **How much of the page the CORS check reads (B4).** It uses only the headers and a challenge check
   that ignores bodies over 2 KiB, yet reads up to 1 MiB twice per service. Options: (a) leave it;
   (b) cap the read at 4 KiB, so a page cut after that counts as answered. Recommendation: (b), with
   B4 amended. Changes `RootWithOrigin` in `internal/egress/http.go`.
4. **An idle CouchDB or Nomad that answers `[]` (B1).** Options: (a) leave both unreported; (b) accept
   `[]` for CouchDB; (c) for both. Recommendation: (b). The entry is asked only of CouchDB, and an
   empty list still shows it answers without a login, as Jupyter's already does. Check first what
   Nomad answers with ACLs on. Changes the `/_all_dbs` and `/v1/jobs` signatures in
   `sensitive_paths.yaml`.
5. **Selenium Grid 3 hubs (B1).** Options: (a) leave them out, recorded under `## Out of scope`;
   (b) drop the title condition, one more request per service. Recommendation: (a), as Grid 4
   replaced it. (b) changes the `/wd/hub/status` entry in `sensitive_paths.yaml` and
   `misconfigEntries` in `internal/config/lists_misconfig_test.go`.
6. **`CLAUDE.md` names `docs/output.md`, which does not exist.** Options: (a) point it to
   `internal/recon/output/schema/docs.go`; (b) write the guide. Recommendation: (a). Changes the CSV
   bullet under `## Architecture` in `CLAUDE.md`.

**Deferred work:**

1. Three tests fail at times under full `make test` load and are not in `docs/todo.md`:
   `TestHostnamesIn_Linear` (`internal/knowledge/dnsname`, also on the base), and
   `TestPlain_SummaryDeadline` and `TestProceduresTopic_SetupSkipTabListsProcedures`
   (`internal/cli`). They belong under "Other flaky or failing tests" there.

**Manual steps:**

1. Confirm what a disabled Firebase database answers: in a throwaway project, disable the Realtime
   Database in the Firebase console, then run
   `curl -i 'https://<name>.firebaseio.com/.json?shallow=true'`. A 423, or a 4xx whose `error` says
   disabled or deactivated, matches `(*Firebase).Run`.
2. Run the change once against a domain you may test:
   `make build && ./nyx recon <domain> --output-dir <directory outside the checkout>`, then read
   `risk-web-posture.csv`, `risk-exposure.csv` and `risk-sensitive-paths.csv` for false positives.
3. If you have a Windows host with IIS, load an ASP.NET 4.8 page that throws with
   `customErrors mode="Off"` and check that nyx reports `debug-page` for it.
