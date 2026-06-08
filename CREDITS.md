# Credits

**All credit for the underlying system goes to [Graphify](https://github.com/safishamsi/graphify).**

Graphify (by [@safishamsi](https://github.com/safishamsi), MIT-licensed) is the engine that does
the real work here — extraction, graph build, clustering, `explain` / `path` / `query`, and the
interactive `graph.html` viewer. It turns any folder of code, docs, papers, images, or videos into
a queryable knowledge graph. It's genuinely great software.

This project is **only an adaptation**: it adds a `graphify system` subcommand and a set of read-only
"collectors" that point Graphify's existing pipeline at the *machine itself* (host/specs, disks,
installed apps, services, settings, files, network) instead of a folder of code. Everything that makes
the result useful — the graph model, the queries, the visualization — is Graphify's.

If you find this useful, go star Graphify: https://github.com/safishamsi/graphify

## Third-party

- **vis-network** (BSD/Apache-2.0/MIT, https://github.com/visjs/vis-network) — the graph viewer library
  Graphify's `graph.html` loads. Fetched on demand by `sysmap serve`; not redistributed in this repo.
