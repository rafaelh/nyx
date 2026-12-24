# Samples for the HTTP misconfiguration entries

This directory holds extra answers for the built-in sensitive-path entries that cover HTTP
misconfigurations. There is one directory per entry, named as the entry's sample in `../sensitive/`
is. `TestMisconfigVariants` tries every file: a `match-*` file must match the entry and a
`no-match-*` file must not.

Unless a table says otherwise, each file is the unedited body a real product sent on 24 December
2026. The products ran in containers with made-up names (`*.example.com`), so tokens and addresses
in the files belong to throwaway instances. This file also covers the samples in `../sensitive/`,
which can hold only samples.

## Samples in `../sensitive/`

| Sample | Source |
| --- | --- |
| `actuator__gateway__routes`, `actuator__configprops`, `actuator__logfile`, `actuator__httpexchanges`, `actuator__scheduledtasks`, `actuator__auditevents` | Spring Boot 4.2.1 with Spring Cloud Gateway 5.1.1 |
| `actuator__jolokia` | Spring Boot 4.2.1 with jolokia-support-springboot 2.7.0 |
| `_profiler__empty__search__results_q_limit=10` | Symfony web-profiler-bundle 8.2.2 |
| `telescope__requests` | Laravel Telescope 5.29.0. The contents of the two inlined asset blocks are replaced by a comment |
| `_debugbar__open_q_op=find` | Laravel Debugbar 3.16.5. Captured at `/_debugbar/open`, where that version gives the `op=find` list by default |
| `horizon__api__stats` | Laravel Horizon 5.52.0 |
| `__clockwork__latest` | Clockwork 5.3.5 |
| `silk__` | django-silk 5.6.0 |
| `_q_pp=env` | rack-mini-profiler 6.0.0 with advanced debugging tools on |
| `status_q_full`, `fpm-status` | php-fpm 8.3.38, with and without `?full`. Fetched over FastCGI, headers removed |
| `apc.php` | `apc.php` from krakjoe/apcu, with APCu 5.2.0 |
| `ocp.php` | OPcache Control Panel 0.1.7 |
| `haproxy_q_stats`, `haproxy-status` | HAProxy 3.0. Both are the page captured at `/haproxy?stats` |
| `status__format__json` | nginx 1.28.3 with nginx-module-vts 0.2.7 |
| `wp-admin__install.php`, `wp-admin__setup-config.php`, `wp-login.php_q_action=register` | WordPress 7.2 |
| `installation__index.php` | Joomla 5.4.12 |
| `core__install.php` | Drupal 11.5.1 |
| `index.php__install__` | Magento CE 1.9.4.5 |
| `phpmyadmin__setup__` | phpMyAdmin 5.2.3 |
| `signup@grafana` | Grafana 11.6.16 with sign-up allowed |
| `user__sign_up` | Gitea 1.27.3. The host is renamed |
| `users__sign_in` | The sign-in page of a public GitLab instance with sign-up open. The host is renamed, and tokens are replaced by `FIXTURE_*` |
| `.well-known__openid-configuration` | IBM Security Verify's public discovery document. The host is renamed |
| `config_dump` | Envoy 1.39.6. The list of extensions is cut to its first three and the JSON is written again |
| `api__kernels` | Jupyter Notebook 7.7.0 with one kernel |
| `_all_dbs` | CouchDB 2.3.1 with no administrator |
| `v1__jobs` | Nomad 2.1.1 with two jobs |
| `wd__hub__status` | Selenium Grid 4.55.0 with one node. The node's host, system and driver path are replaced |
| `api__v1__targets` | Prometheus 3.17.0. One resolver address is replaced |
| `api__v2__status` | Alertmanager 0.35.1. The peer address is replaced |
| `api__rawdata` | Traefik 3.8.3 |
| `_vti_pvt__service.pwd` | **Written by hand**, since FrontPage Server Extensions could not be run. The header is the one nuclei and the Google Hacking Database look for. The hashes are DES crypt output of throwaway strings |
| `.bash_history` | Written by bash 5.3.20. The capture held its session twice with the capture's own commands between, and only the first copy is kept |
| `.zsh_history` | Written by zsh 5.9.2 with `EXTENDED_HISTORY` |
| `.psql_history` | Written by psql 17.12 with GNU readline |

## Files that must match

| File | Source |
| --- | --- |
| `actuator__*/match-docs-example*` | The example answers in the Spring Boot 4.2.0 documentation. The JSON is pretty-printed, and the log is in the format of Spring Boot 2 |
| `_debugbar__open_q_op=find/match-debugbar4.json` | Laravel Debugbar 4.4.5 with open storage |
| `_profiler__empty__search__results_q_limit=10/match-derived-title-before-2.8.html` | **Derived, not captured**: the start of the 8.2.2 page, cut after the title, with the title that Symfony's template has in 2.3 to 2.7 |
| `__clockwork__latest/match-derived-no-type.json` | **Derived, not captured**: the 5.3.5 answer without its `type` member, which Clockwork 3.0 to 4.0 do not send |
| `wp-admin__install.php/match-install-form.html` | WordPress 7.2, the form shown when no language can be chosen |
| `wp-admin__setup-config.php/match-no-language-chooser.html` | WordPress 7.2, the page shown when no language can be chosen. It has no form, only a link to step 1 |
| `wp-admin__setup-config.php/match-step1.html` | WordPress 7.2, the database form |
| `installation__index.php/match-joomla3.html` | Joomla 3.10.12 |
| `signup@grafana/match-v10.html` | Grafana 10.4.19 with sign-up allowed |
| `users__sign_in/match-derived-before-16.html` | **Derived, not captured**: the `users__sign_in` sample with its "Register now" link as GitLab's 13.x to 15.x templates write it |
| `api__kernels/match-notebook6.json`, `match-no-kernels.json` | Jupyter Notebook 6.5.7 with a kernel, and 7.7.0 with none |
| `wd__hub__status/match-hub-no-nodes.json` | Selenium Grid 4.55.0, a hub with no node |
| `wd__hub__status/match-grid3.json` | Selenium Grid 3.141.59, a hub with no node |
| `api__rawdata/match-v2.json` | Traefik 2.11 |
| `.bash_history/match-timestamps.txt` | bash 5.3.20 with `HISTTIMEFORMAT` set. Only the first copy of the session is kept |
| `.zsh_history/match-plain.txt` | zsh 5.9.2 without `EXTENDED_HISTORY` |
| `.psql_history/match-libedit.txt` | psql 19.0 with libedit |

## Files that must not match

| File | Source |
| --- | --- |
| `_debugbar__open_q_op=find/no-match-storage-closed.json` | Laravel Debugbar 4.4.5 with closed storage. It has the keys of an open one |
| `_q_pp=env/no-match-advanced-tools-disabled.txt` | rack-mini-profiler 6.0.0 with its default settings |
| `_q_pp=env/no-match-home-page.html` | **Written for the test**: a home page that mentions the phrase "Rack Environment" |
| `wp-admin__install.php/no-match-already-installed.html` | WordPress 7.2 once installed. Its title is the installer's |
| `wp-admin__setup-config.php/no-match-wp-config-exists.html` | WordPress 7.2 with a `wp-config.php`. Served with status 409 |
| `phpmyadmin__setup__/no-match-config-exists.html` | phpMyAdmin 5.2.3 once configured |
| `signup@grafana/no-match-signup-disabled*.html` | Grafana 11.6.16 and 10.4.19 with default settings |
| `user__sign_up/no-match-registration-disabled.html` | Gitea 1.27.3 with registration disabled. The form tag is still there, and the host is renamed |
| `users__sign_in/no-match-signup-disabled.html` | The sign-in page of a public GitLab instance with sign-up disabled. The host is renamed, tokens are replaced by `FIXTURE_*`, and the instance's own notices are removed |
| `wp-login.php_q_action=register/no-match-registration-disabled.html` | WordPress 7.2 with registration off: the login page it redirects to |
| `.well-known__openid-configuration/no-match-google.json` | Google's public discovery document |
| `.well-known__openid-configuration/no-match-none-in-other-arrays.json` | A public Keycloak document with the host and realm renamed. It lists `none` for other purposes only |
| `.well-known__openid-configuration/no-match-none-in-request-object.json` | The example in OpenID Connect Discovery 1.0, section 4.2 |
| `_all_dbs/no-match-auth-required.json` | CouchDB 3.5.4, which asks for a login. Served with status 401 |
| `.bash_history/no-match-html-page.html`, `.zsh_history/no-match-html-page.html` | **Written for the test**: an HTML page with shell commands at the start of lines |
