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

- **Contact verdict** is the answer to which kinds of contact (DNS, HTTP requests, port checks) a
  run without `--passive` would make with a hostname, address or URL under the engagement's last
  recorded run settings, and the rule that refuses any other. It is the egress policy's own
  decision, named by a stable rule code, and leaves out per-procedure budgets. `nyx recon scope`
  reports it, and `nyx recon asset` and `nyx recon findings` label every asset with it.

- **Role** is one way an item is placed in scope. An item can hold several roles, and each has its
  own class: a name can be in scope as a hostname (it resolves into an in-scope netblock) but a
  candidate as a root (it is not under an input root). The roles are `hostname` and `root`, and
  `nyx recon scope` reports each role of a hostname.

- **Note** is text you write in `nyx view`, or with `nyx recon notes` from the command line, about one
  value: a hostname, IP, IP:port, URL, finding, technology, ASN or netblock. nyx keeps every note in
  `notes.md` beside the results, in plain Markdown you can edit by hand. A recon run never changes it,
  and it isn't a results file. A note shows wherever its value appears, in `nyx view` and in
  `nyx recon asset` and `findings`, and the viewer's Notes tab lists every note.

- **Acknowledged finding** is a finding whose note starts with a status line: `status: accepted`,
  `status: in-progress` or `status: false-positive`. `nyx recon findings` and the viewer's Findings tab
  leave it out unless asked (`--include-acknowledged`, or `a` in `nyx view`). `nyx recon notes ack` and
  `unack` write and remove the line. Like a note, it is about a category and an asset, so it covers every
  finding of that category on that asset, and it lasts through re-runs.

- **Baseline** is the output a run starts from: the rows the previous run last showed. A run reports
  each entry that is new, returned or gone since its baseline in `changes.csv`. A certificate counts
  as an entry of its own, so a renewed one shows as the old certificate gone and the new one new.

- **Change log** is the list of every run of an engagement, with the changes each one reported,
  kept in the state database. `nyx recon changes` reads it and can combine several runs with
  `--since`. Runs from before nyx kept the log are not in it.
