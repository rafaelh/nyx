# CONTEXT

The following terms are used in this repository:

- **Tactic** is a high-level goal, as in the [MITRE ATT&CK framework](https://attack.mitre.org/).
  The only tactic nyx currently implements is reconnaissance, the `recon` subcommand.

- **Technique** is a way of achieving a tactical goal, also corresponding to the MITRE ATT&CK
  framework. They are implemented by a **procedure**.

- **Procedure** this is an implementation of a **technique**, containing one or more **jobs**.

- **Job** this is a unit of work performed as part of a **procedure**.

- **Analysis** is a record nyx produces itself rather than one a procedure observes: findings,
  candidate ranks, third parties from CNAMEs, and addresses egress refused to dial. It isn't part
  of a procedure, and doesn't run any jobs.

- **Bot challenge** is a page a host or WAF serves in place of the one asked for until the client
  proves it is a browser. It says nothing about that page, so a **job** that encounters a challenge
  retains the record nyx had found before (`run.Challenged`), and the rest of the run doesn't send
  anything further to that origin.

- **Page** is a URL without its query, on its host whatever the scheme. A URL with a query, or
  another scheme, is a **variant** of its page. `archived-pages` requests each archived page once,
  and `nyx view` lists a page's variants in the detail of the page's row.
