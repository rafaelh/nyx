# Debug error pages

The error pages the tests in `debugpage_test.go` read. Each file is a response body; the test
table holds the `Content-Type` it was served with. Except for the four classic ASP.NET pages, each
was rendered on 24 December 2026 by the framework itself, in a container, from a new project with
one route that raises an error.

`plain` and `runtime-error` files are the same frameworks' error pages without debugging detail,
which must not be recognised.

| File | Framework | Request | Shortened from (bytes) |
|---|---|---|---|
| `django-6.1.4-500`, `-404` | Django 6.1.4 | a view that raises; an unknown path | |
| `django-5.2.20-500`, `-404` | Django 5.2.20 | the same | |
| `django-4.2.30-500`, `-404` | Django 4.2.30 | the same | |
| `werkzeug-3.1.9-500` | Werkzeug 3.1.9 (Flask 3.1.3, `debug=True`) | a view that raises | the debugger's `SECRET` value is replaced by `X`s |
| `werkzeug-3.1.9-plain-404` | the same | an unknown path | |
| `rails-8.1.4.1-500` | Rails 8.1.4.1, development | an action that raises | |
| `rails-8.1.4.1-routing-error` | the same | an unknown path | |
| `symfony-8.2.2-500` | Symfony 8.2.2, `APP_ENV=dev` | a controller that throws | |
| `symfony-8.2.2-404` | the same | an unknown path | 202,368 |
| `symfony-7.4.27-500` | Symfony 7.4.27, `APP_ENV=dev` | a controller that throws | |
| `symfony-7.4.27-404` | the same | an unknown path | 190,642 |
| `laravel-11.57.2-500` | Laravel 11.57.2, built-in renderer | a route that throws | 303,829 |
| `laravel-12.28.1-500` | Laravel 12.28.1, built-in renderer | the same | 314,282 |
| `laravel-12.29.0-500` | Laravel 12.29.0, built-in renderer | the same | 1,259,339 |
| `laravel-12.78.0-500` | Laravel 12.78.0, built-in renderer | the same | 884,417 |
| `laravel-13.49.0-500` | Laravel 13.49.0, built-in renderer | the same | 884,152 |
| `laravel-11.57.2-plain-404`, `laravel-12.78.0-plain-404`, `laravel-13.49.0-plain-404` | the same three versions | an unknown path | |
| `ignition-spatie-2.9.1-500` | spatie/laravel-ignition 2.9.1, spatie/ignition 1.16.0, Laravel 10.50.5 | a route that throws | 1,107,508 |
| `ignition-spatie-2.9.1-plain-404` | the same | an unknown path | |
| `ignition-facade-2.17.7-500` | facade/ignition 2.17.7, Laravel 8.83.29 | a route that throws | 606,964 |
| `ignition-facade-2.17.7-plain-404` | the same | an unknown path | |
| `whoops-2.19.5-500` | filp/whoops 2.19.5 `PrettyPageHandler`, no framework | a script that throws | |
| `aspnetcore-10.0.16-500` | ASP.NET Core 10.0.16 developer exception page | an endpoint that throws | |
| `aspnet-4.8-detailed-500`, `aspnet-4.8-detailed-404` | ASP.NET 4.8, `customErrors mode="Off"` | built from source, see below | |
| `aspnet-4.8-runtime-error-500`, `aspnet-4.8-plain-404` | ASP.NET 4.8, custom errors on | built from source, see below | |

## Classic ASP.NET pages

Classic ASP.NET needs Windows and IIS, so these four pages were not rendered. They were built by
following the code that writes them in Microsoft's reference source
(github.com/microsoft/referencesource, commit `ec9fa9ae770d522a5b5f0607898044b7478574a3`,
`System.Web/ErrorFormatter.cs` and `HttpResponse.cs`), with the messages from `System.Web.txt`. The
application, exception and version numbers in them are examples.

Their `\r\n` line ends are part of the page. `.gitattributes` stops Git from changing them.

## Shortened pages

Pages over 150 KB had parts removed: the inside of inlined scripts and SVG images, and the middle of
long runs of stack frames and source lines. `nyx testdata: <n> bytes left out`, in a comment,
stands where each part was. No removed part held any of the strings listed in `debugpage_test.go`'s
`markup`. Nothing was removed before the first occurrence of any of those strings, except
Ignition's closing `window.ignite(window.data)`, which follows its script. The rest is unchanged.

The first MiB of `laravel-12.29.0-500` as served ends inside the second of its two 483,859-byte
parts.
