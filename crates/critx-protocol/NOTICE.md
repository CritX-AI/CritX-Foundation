# critx-protocol notice

Copyright © 2026 Jan Toennemann <jt@critx.ai>

The licensor and sole copyright owner of the first-party work is Jan Toennemann <jt@critx.ai>.

This first-party
[CritX Foundation](https://critx.ai/foundation) crate is offered
under the [Sustainable Use License 1.0](LICENSE).

The package contains lifecycle record codecs and binding validation, the
foundation format registry, and proof-receipt readers. It ships schema
snapshots, the installed `quick`, `change`, `mission` and `release` profiles,
and tests with the golden bytes they read. Validation concerns the supplied
artifacts; it does not establish authenticity, acceptance or release authority.

The optional `review` module, route tests and review fixtures adapt first-party
code and data from [CritX Workflow's `critx-review`](https://critx.ai/workflow)
under the same Sustainable Use License 1.0. Copyright © 2026 Jan Toennemann <jt@critx.ai>.

Dependencies retain their own licenses, including `critx-wire`, the optional
`petgraph` and `thiserror`, and the test-only `jsonschema`. `Cargo.lock` records selected versions; redistributors
must preserve the notices required by the dependencies they actually distribute.
