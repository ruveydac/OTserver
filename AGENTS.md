# Agent Guide

This file applies to the entire repository. Keep it current when a change alters a durable project
rule, command, contract, or architectural boundary.

## Read First

- Payload work must follow `.agents/skills/payload/SKILL.md`; use its reference directory when the
  quick reference is insufficient.
- Product setup and operator basics are in `README.md`.
- OTserver Otter usage and its canonical wire contract live in the separate `otserver-otter`
  repository, pinned here as the `otserver-otter/` submodule.

## Project Summary

OTserver is an OT asset-management application built with Payload CMS 3.96.0, Next.js 16.4.6,
React 19.2.9, Node 22.23.5, pnpm 10, and MongoDB 8. It manages assets, hierarchical sites, scoped user roles, imports, observations, topology,
custom asset fields, and an immutable audit trail. Its product domain is `otserver.org`.

OTserver integrates with OTserver Otter, a separate AGPL Rust discovery tool that exports
`otserver-scan` schema-version-2 JSON.

Main locations:

- `src/collections/`: Payload collections and hooks.
- `src/access/authorization.ts`: site-scoped authorization shared by collections and hooks.
- `src/importers/`: PRONETA XML, Nmap XML, OTserver Otter JSON, source metadata, and quality merging.
- `src/identity/`: physical hardware keys, scoped endpoint reconciliation, installations, lifecycle
  actions, and explicit migration. Operator details are in `docs/device-identity.md`; deferred
  scanner work is in `docs/otter-identity-roadmap.md`.
- `src/search/`: Lucene syntax translation and graphical-filter integration.
- `src/vulnerabilities/`: CISA/NVD/CSAF/ICS-advisory feed synchronization, CPE parsing, and passive
  asset matching.
- `src/components/`: custom Payload admin views and fields.
- `src/domain/`, `src/application/`, `src/integrations/`: pure rules, use cases, and Payload/MongoDB boundaries.
- `src/jobs/`, `src/worker.ts`: fenced import and maintenance queues using Payload jobs.
- `src/otter/`: site-scoped Otter enrollment, machine authentication, encrypted profiles, schedules, and controller API.
- `otter_management.md`: management protocol and scanner-side Otter implementation checklist.
- `otserver-otter/contracts/otserver-scan-v2.schema.json`: pinned canonical Otter wire contract.
- `tests/int/`: application and importer integration tests.

## Non-Negotiable Domain Rules

### Asset identity

- Assets represent physical hardware and may have no MAC. MAC addresses identify current endpoint
  bindings within one exact site, not globally unique physical devices. Site hierarchy affects
  authorization only; parent and child sites remain separate endpoint identity namespaces.
- Automatic physical correlation requires an exact accepted, source-qualified manufacturer/scoped
  serial key from `src/identity/keys.ts`. Generic serial strings, IP/name, topology, and adjacent MACs
  cannot authorize automatic physical merges. Conflicts become identity cases.
- UUIDv5 hardware keys are portable aliases; preserve Payload IDs and stable asset UUIDs. Keep module
  identity independent from its current chassis/slot. Preserve unknown slot positions as unknown.
- Store MAC addresses as uppercase colon-separated values via `normalizeMAC` in
  `src/collections/Assets.ts`.
- Preserve unresolved observations instead of inventing physical identity or assigning gateway MACs
  to routed targets. Qualified existing v2 evidence can identify MAC-free components.
- Endpoint/service assignments and module installations retain historical records. Use lifecycle
  states for retirement/replacement/merging; Payload trash is a separate deletion policy.
- Trash retains hardware identity reservations. Permanent asset deletion releases its identifiers,
  network endpoints, and service bindings through audited, transactional deletes. Imports repair
  legacy orphaned bindings only after a global owner-existence check including Trash; inaccessible
  or trashed assets are never orphans. Preserve observations, topology, and audit history.
- Every asset and every import belongs to a mandatory site.
- Asset classes are first-class, admin-managed documents. Assets reference an asset class; do not
  replace the relationship with hard-coded class options.
- Automatic class assignment rules combine case-insensitive manufacturer and model regular
  expressions. Shipped defaults live in `src/data/default-asset-class-rules.json`; seed them once
  and preserve administrator changes. Human class assignments must outrank automatic matches.
- Manufacturer/device reference data is import-only; do not bundle or automatically seed
  catalog records. `src/data/device-metadata/` contains schemas, group definitions, and
  their separate CC BY-NC attribution, not a product/manufacturer snapshot.
  Administrators can import single/multiple manufacturer/device JSON files through
  Settings > Device catalog (`POST /api/device-catalog/import`). Upsert complete records
  by canonical UUID, preserve omitted IDs, and reject conflicting duplicates. Validate all
  selected files against the shipped schemas and combined catalog before writing. The
  bounded `device-catalog/active` database snapshot, audit event, and maintenance job commit
  atomically. Generic snapshot mutations are denied. `src/metadata/runtime.ts` loads the
  shared database revision for matching, references, startup, and workers. Without an import,
  recognition returns unmatched with revision `unloaded`; administrator regex rules still
  work. Never reset imported data on restart or code upgrades.
  Administrators can opt into daily OTserver Metadata updates in Settings > Application settings;
  updates are pinned to a Git commit, validated like manual imports, and never delete records
  missing from the upstream repository.
  `src/metadata/catalog.ts` is the shared manufacturer-scoped recognizer. Missing qualifiers
  do not match; never treat asset names as product names, combine firmware/software version
  contexts, or derive matching input from prior catalog output. Preserve all matching products
  and mark conflicting groups ambiguous. Catalog UUIDs never become physical asset identities.
- Class assignment preserves human choices (including legacy untracked choices). Enabled regex
  rules use `assignmentPriority`; one unambiguous connected catalog-group mapping is the fallback
  unless its class has a configured `catalogAssignmentPriority`, in which case lower priority
  numbers compete with regex rules and ties favor regex. Group UUID mappings are administrator-
  managed on `asset-classes`, not hard-coded asset options. `assignmentEnabled` disables all
  automatic classification for a class; `catalogRulesEnabled` disables its connected mappings;
  `assignmentRules[].enabled` toggles individual regex rules. Missing flags mean enabled for old
  records. Preserve edits and disabled flags on startup. Only clear built-in group mappings are
  seeded once. Catalog revisions and rule/mapping/toggle/priority changes enqueue the existing
  fenced maintenance reclassification job. The maintenance worker runs reapply jobs on a dedicated
  concurrent drain so an import's reclassification completes in seconds instead of waiting behind
  the weekly maintenance job's multi-minute vulnerability sync.
- Tags are independent of asset classes and allow multiple tags per asset. `manualTags` are human
  assignments; `automaticTags` are rule-derived. Refreshes must preserve manual assignments, tag
  groups only organize tag definitions, and all tag writes remain site-scoped and audited. Tag rules
  can inspect asset/custom fields, current connected catalog evidence, and confirmed vulnerability
  review snapshots, never unconfirmed matches. Version comparisons fail closed unless both values
  are numeric dotted versions and the connected firmware target is unambiguous. `Long offline` uses
  `lastSeen` older than 60 days, not record edits, and periodic maintenance reevaluates it. The
  `20261108_120000_asset_tags` migration transfers existing criticality into manual tags and removes
  the old field; back up and run `pnpm migrate` before serving an upgraded database. Restoring a
  backup is required to recover the old field.
- CISA inventory fields are available by default without replacing existing asset fields or custom
  data. Administrators may map an existing custom field to an inventory equivalent for quality
  reporting and CISA export; populated built-in fields take precedence, conflicting mapped values
  remain unresolved, and mappings never affect identity or vulnerability matching. The dashboard
  KPI counts recorded or justified-not-applicable high-priority fields on accessible active assets
  and virtual systems, not undiscovered assets or verification of the entered values. Inventory
  review dates and evidence are human-maintained and never inferred from discovery.
- `virtual-systems` are manually maintained, site-scoped logical inventory records. They are not
  physical assets, do not reserve physical identity or endpoint bindings, and are not automatically
  scanned or vulnerability-matched. Preserve their audit history and protect referenced sites, tags,
  and classes from deletion while in use, including records in Trash. Serialize new references with
  deletion under the current transaction so concurrent writes cannot leave dangling relationships.
- Nmap manufacturer data for MAC adapters and OS guesses belongs to separate vendor fields, not the
  physical device manufacturer. Only explicitly open, valid TCP/UDP services are bound to their
  reported address. Preserve each host's timestamped observations, including services that cannot
  be bound without overwriting human endpoint data, and process repeated hosts chronologically. Use
  the scan start when a host time is missing; retain evidence without mutating inventory when neither
  time is usable. Cap Nmap imports at 2,000 host records and 2,000 open-service records. Existing
  device-vendor fields are not rewritten on upgrade.
- `assets.metadataMatch` is server-owned, site-scoped derived evidence containing the catalog
  revision, matched manufacturer UUIDs, device UUIDs with their manufacturer/group UUID references,
  status, and matched conditions. Recompute it on asset writes and reclassification, even for
  human-classified assets. Show imported reference details on the separate Connected information
  asset tab. Reclassification must preserve a human choice made after a page was read. Reference
  capabilities, lifecycle dates, and published releases must not overwrite observed protocols,
  installed versions, physical identity, operational lifecycle, Purdue levels, or vulnerability
  decisions.

### Data quality and provenance

Field merging is centralized in `src/importers/assetQuality.ts`. Do not reproduce this logic in an
importer.

Quality order is `human > high > medium > low`:

- Empty fields may always be filled.
- Equal quality may replace a changed value.
- Higher quality may replace lower quality and upgrades field provenance even when the value agrees.
- Lower quality must not overwrite higher quality.
- Human edits are always recorded as human provenance and must survive imports.
- Protocol arrays combine evidence instead of discarding lower-quality observations.
- Identity resolution precedes descriptive field merging. Preserve conflicting identity evidence
  instead of overwriting a serial. Old uploads must not regress lastSeen or current endpoint state.

PRONETA is high quality, Nmap is medium quality, and scanner observations carry their own quality.
The scanner-source fallback is low quality. User-entered import overrides are human quality.

### Sites and authorization

- Site types and hierarchy depth are user-defined. Do not hard-code continent/country/plant levels.
- Site types are administrator-managed `site-types` documents used by every site in one hierarchy.
  Seed geographic and ISA-95 defaults by stable keys with canonical equipment-element mappings
  (Continent → Enterprise; Country, State / region, and City → Area; Site / plant and the
  To be changed fallback → Site; production types → their matching elements), preserve edits and
  retirement, and retire built-in types instead of deleting them. Every built-in type must carry a
  mapping. Retired types remain valid on existing
  assignments; new assignments require active types. Never accept free-text type values.
- The `20261018_120000_site_types` migration replaces every legacy free-text site type with the
  seeded **To be changed** relationship, without retaining a legacy text field. Original values
  remain only in immutable audit history. Back up and run `pnpm migrate` before serving an upgraded
  database; restoring a backup is required to reverse this migration.
- Use the same `sites` collection for geographic and production nodes, including areas, lines,
  and cells. Assets have one mandatory `site`; do not introduce a separate functional-location
  hierarchy or assignment. Types are descriptive, not different kinds of inventory scope.
  Role permissions include descendants; imports and scanners keep their exact-site scope.
  Catalogue reference locks protect type deletion/retirement races. Site deletion checks include
  assets in Trash.
- Change management is off by default and gated by the administrator-only Application settings
  switch. A change belongs to one fixed production line, work cell, or process cell using the
  site type's ISA-95 mapping, independent of import eligibility. Optional asset links must be in
  that site's subtree when planning work. Assignment never grants access. Approval requires
  site write access and the Approve changes role capability, separate from requester and assignee.
  Plan edits require fresh approval; protect transitions with revisions and immutable audit
  history. If a plan marks an inventory update as required, closing it requires a reconciliation
  reference; existing plans may leave inventory impact unset. Disabling the register retains its
  records.
- `site-types.blockImports` defaults to false; seed Continent, Country, City, Enterprise, and Site / plant with it enabled,
  preserving administrator changes on subsequent starts. It applies only to sites directly assigned
  that type, never to descendants with a different type. Enforce the current type policy through
  `src/application/importSites.ts` for upload creation/replacement, queued execution/retries,
  and Otter enrollment, run creation/claim/start. Blocking pauses Otter assignments and requests
  cancellation of active runs on polling/heartbeat. Keep inventory/history reads, cancellation,
  scanner revocation, and disabling schedules available. Internal status writes must still complete.
  Site/import selectors may retain a record's current blocked site for maintenance; that never
  authorizes a new import or scan. Do not copy the policy onto sites or run snapshots.
- `assets.purdueLevels` contains optional, manually assigned levels 0 through 5 using the documented
  Purdue cybersecurity convention. Empty means unclassified; level 0 is valid and multiple levels
  are allowed. These describe deployed functions, not ISA-95 equipment nesting, security zones,
  or IEC 62443 security levels. Never infer them from asset class, site type, IP, or topology.
  The site-scoped Purdue overview counts unique assets overall and per-level memberships separately.
  Keep its asset links and graphical filters on the shared Lucene/search manifest.
- A site cannot be its own parent or a descendant of itself. Preserve both the UI filter and the
  server-side cycle guard in `src/collections/Sites.ts`.
- Role permissions apply to a selected site and every descendant. A role can contain multiple site
  permissions with read-only or read/write access.
- The protected `Admin` role is created automatically, cannot be renamed or deleted, and always has
  unrestricted access.
- Non-admin users must not see or access access-control/configuration collections outside their
  permissions. UI hiding is not security; collection access functions are authoritative.
- Reuse `getAuthorization` and the shared access helpers. Do not add one-off permission checks.
- Avoid `overrideAccess: true` in user-facing operations. For necessary internal writes, pass the
  original `req`, keep the scope narrow, and add an authorization test.
- Cross-site identity matches remain opaque until explicit reconciliation. Transfers require write
  access to both sites; import site selection never silently moves an existing physical asset.
- Identity relationships must belong to the same site. Graph/identifier changes lock the affected
  assets (including ancestry) to prevent snapshot-isolation races. Preserve history site scope.
- Otter Config is an additional role capability, not a substitute for site permissions. Scanner,
  profile, schedule, run, and managed import data stay bound to one exact site. Scanner credentials
  are machine principals restricted to `/api/otter/v1` and their own `/api/asset-imports` records;
  never give them generic Payload or descendant-site access.
  Shared authorization recognizes their exact-site read/write scope only inside the server-owned
  `assetImport` context, including identity reconciliation of existing assets; never cache that scope.
- MCP is off by default and enabled through the administrator-only Application settings global.
  Enforce that switch on every MCP request, without caching. Only administrators issue and revoke
  audited MCP keys; keys may belong to site-scoped users, and tools must enforce the current owner's
  Payload access. New keys allow read tools by default; MCP write tools require separate opt-in
  per key and use the same audited, scoped actions as the application. Reviewers are the authenticated
  key owners, never client-supplied identities. Never expose scanner credentials or generic
  configuration/import writes. Generate a key only after its record is saved.
- Otter enrollment tokens are single-use, short-lived digests; machine credentials are hashed,
  expiring, and revocable. SNMP/OPC UA credentials are encrypted with
  `OTSERVER_OTTER_ENCRYPTION_KEY` and must never be returned to ordinary profile reads or logged.
- Otter enrollment and polling inventory reports include the computer name and at most 32 adapters,
  each with technical/friendly names, description, MAC, and at most 16 IPv4/IPv6 addresses. Validate
  reports and keep them bound to the exact scanner; never include credentials in adapter inventory.
- Otter enrollment and polling reports include the client-reported OS version. Update assignments
  select a signed release by version tag and resolve its executable target from each scanner's
  reported build target.
- Manage enrollment from the Otter Scanners collection popup. All scan options and human import
  overrides belong to Otter Configurations (`otter-profiles`); manual runs select a configuration
  explicitly and schedules reference one. Snapshot scan options, encrypted credentials, and import
  overrides together for every run. Never layer scanner-level network overrides onto configurations.
  Generic scanner writes may change only the name; controller-owned inventory and credentials remain
  protected. Internal controller updates use the `otterScannerUpdate` request context.
  `noIoLink` disables IO-Link reads in PROFINET and EtherNet/IP; omit its default `false` from run
  snapshots, and require scanner version 0.18.0 or newer when it is `true`.
  `noModbusTcp` disables Modbus TCP discovery; omit its default `false` from run snapshots, and
  require scanner version 0.20.0 or newer when it is `true`.
  `selfReport` enables host self-reporting as a high-quality `self-report` observation and protocol
  type; it defaults to `false`, is omitted from run snapshots when `false`, and requires the
  `self-report-v1` scanner capability when `true`. Keep SMBIOS/DMI serials descriptive only (never
  auto-mint `asset-identifiers` keys from them) and keep `networkAdapterVendor` separate from
  hardware `vendor`.
  Add a versioned migration when introducing a discovery protocol or probe. Backfill only unset
  options to disabled on existing configurations so an upgrade does not expand discovery scope.
  Preserve explicit choices and existing run snapshots. The `20261121_150000_otter_protocol_defaults`
  migration disables unset IO-Link and CDP options, `20261211_120000_otter_modbus_defaults` disables
  unset Modbus TCP options, and `20261211_150000_otter_self_report_defaults` sets unset `selfReport`
  options to `false`; back up and run `pnpm migrate` before resuming managed scans. Older scanners
  must meet the existing minimum version or capability for any gated option used.
  Manual configuration runs require a Yes/No authorization confirmation. Schedules derive their
  scanner and exact site from the selected configuration on save, ignoring supplied scope fields.
  New configurations store an encrypted SNMP v2c `public` community by default; later credential
  replacement or clearing must survive configuration edits.
- Passive discovery is separately capability-negotiated as `passive-v1`. New configurations enable
  it; `20261210_120000_otter_passive_defaults` sets only missing existing
  `configuration.passiveEnabled` values to false. A missing value never authorizes capture. Idle
  policy requires one eligible configuration, or exactly one designated configuration when several
  are eligible, and expires after five minutes. Bind it to the scanner's exact site, selected
  interface and adapter MAC, ranges, and enabled passive protocols. Apply bounded reports through
  audited passive evidence and endpoint updates, never through an import or invented asset. Queue
  and inline paths share validation; queued execution rechecks scanner credentials, policy, and site
  eligibility. Otter must acknowledge its final passive batch before starting scan probes. Coordinate
  protocol and scanner changes with `otter_management.md` and the canonical passive-status schema.
- Managed import display names include Otter, scanner name, site path/name, and a UTC timestamp.
  Scanner-supplied overrides are discarded in favor of the server-owned run snapshot.
- Otter Runs expose terminal failure reasons in `message`. Lease expiry records the missed-heartbeat
  reason, and older clients reporting failure without a message get an explicit missing-details
  fallback. Scanner-generated reasons must remain credential-safe and survive finish retries.
  Accepted run heartbeats refresh scanner `lastSeenAt` at most once per minute, as idle polls do.
- Otter controller URLs require HTTPS except for HTTP on `localhost`, `127.0.0.1`, or `[::1]`,
  regardless of `NODE_ENV`. Browser management accepts loopback aliases only on the same scheme and
  port as an allowed origin; retain origin checks for external requests.
- Create due Otter schedule occurrences and claim runs transactionally during scanner polling.
  Preserve the schedule-occurrence partial unique index, one active assignment per scanner, lease
  checks, and latest-only offline catch-up. Run assignment, start, and heartbeat grant a 30-minute
  lease; Otter renews it every 15 seconds during scans/uploads and stops five seconds before expiry.
  Keep the server lease duration and client maximum aligned. Scanner-side changes belong in
  `otserver-otter` and must coordinate with `otter_management.md`.
- Managed Otter uploads retry network/retryable HTTP failures after two minutes, at most five
  retries after the initial attempt. Persist attempt counts across restarts and retain the original
  export. Heartbeats continue through retry waits; exhausted uploads fail the run and retry only
  finishing, never restart the upload budget. Import processing failures are separate.
- Otter releases accept signed raw Linux/Windows executables and official single-executable Linux
  `.tar.gz` archives. Normalize archives before Payload generates upload data; include the detected
  Linux `application/x-elf` MIME type. Verify the pinned embedded Ed25519 signature and store only
  the executable with its verified version, target, digest, and size. Bound compressed and unpacked
  sizes to 512 MiB; reject archive links, paths, extra members, and corrupt signatures.
  Administrator-triggered and opt-in daily GitHub imports use `otter-release-sync-v1` on the fenced
  maintenance worker, independently of weekly vulnerability maintenance. Import the latest stable
  `OTserverOtter/OTserver-otter` release for all three supported targets, preserve existing immutable
  releases, and retry missing platforms after partial failure. The application settings document
  serializes enqueue requests and protects server-owned sync status. Recheck manual submitter
  permissions and the daily setting at execution. Importing releases never assigns scanner updates.

### Auditability

- Every collection registered in `src/payload.config.ts` is wrapped by `withAudit`.
- Admin-managed Globals enforce read/update access in their API config and audit writes with
  `writeAudit` using the original request.
- Audit logs are immutable and redact fields whose names resemble secrets, tokens, passwords, hashes,
  or sessions.
- Asset-related observations and topology changes must retain their asset relationship so they appear
  in the asset detail history.
- New audit entries snapshot their site; historical visibility must not migrate implicitly when the
  asset moves. Merged/split views may resolve aliases and endpoint evidence without rewriting logs.
- New collection mutations are covered by `withAudit`; custom actions outside collection hooks must
  call `writeAudit` explicitly with the original request and target context.
- Treat scanner operations as the explicit `otter` audit actor and redact credential/community fields
  when extending enrollment or controller configuration.
- Never bypass auditing merely to simplify bulk operations or imports.

### Vulnerability matching

- Assets store only the derived open and unreviewed vulnerability counts. CVE details
  remain in the local vulnerability catalog and are looked up when the asset vulnerability view
  opens. The open count includes unconfirmed matches and confirmed unresolved findings; dismissed
  and resolved findings are excluded. The potential column counts all unreviewed matches,
  including unconfirmed open findings and uncertain matches; unconfirmed open findings appear
  in both columns until reviewed. Both counts are for that physical asset; assembly detail may
  also display findings from its active installed modules. Run
  `20261207_120000_pending_vulnerability_review_counts` to recount existing assets before relying
  on the potential column.
- Persist human decisions by asset ID and canonical CVE in `asset-vulnerability-reviews`, not in
  feed records or derived asset fields. Confirmed findings remain open when matching evidence
  changes; flag a no-longer-matching finding for human review, and treat missing metadata/catalog
  evidence as unable to reassess. Never auto-dismiss, resolve, or reopen decisions on imports,
  metadata changes, or feed updates.
- Dismissed findings stay hidden. Resolved findings remain in history and reopen only through an
  explicit human action. Decision writes use the site-scoped asset action, optimistic revisions,
  transactions, and audit history. Move current reviews on site transfer and merge; reject merge
  collisions for the same CVE. Merged source assets have no open vulnerability findings.
- Match only recorded metadata. Never add an active vulnerability probe, exploit, or scanner check.
- Count only supported product/version applicability; show fuzzy, conditional, truncated, and
  pre-upgrade NVD entries as potential matches outside open counts. Confirmed reviews remain open
  when automatic applicability becomes uncertain. Back up and run `pnpm migrate` for
  `20261206_120000_vulnerability_applicability` before serving upgraded inventory counts; reimport
  NVD feeds to re-evaluate older entries that lack configuration evidence.
- CSAF `vers:all/` and CISA's `vers:all/*` mean all versions only for an exact product with a
  recorded comparable version. Bounded numeric `vers:semver/>=X|<Y` requires a three-part recorded
  version; other unsupported VERS expressions remain potential. Back up and
  run `pnpm migrate` for `20261206_200000_csaf_all_versions` to recount existing assets.
- CSAF explicitly affected first/last versions are matchable. Under-investigation products are
  potential, and a matching not-affected or fixed CSAF version makes a positive match potential
  rather than silently overriding the human review.
- CSAF sources are the CERT@VDE aggregator, the isidaten provider directory, and CISA OT/IT ROLIE
  feeds. Support both ROLIE feeds and provider-metadata directory distributions (`index.txt` and
  `changes.csv`). Refresh CSAF as one snapshot. Preserve NVD-owned fields while retaining separate
  CSAF affected-product evidence for the same CVE; reimport CSAF to populate that evidence and
  reimport NVD years for complete applicability after upgrading.
  A complete snapshot replaces CSAF evidence and removes delisted CVEs unless KEV or ICS still owns
  enrichment; retain those records without CSAF applicability. If any feed, provider file, or
  advisory is malformed or missing offline, skip it, merge the readable documents, and preserve the
  existing records that a skipped file may own; report the skipped files in the source status. Only a
  complete snapshot may delete CSAF records. Import each advisory batch as it downloads instead of
  waiting for the whole snapshot, and record a per-file line in the source import log when the file's
  records are written; log imports only, never downloads. Publishers sometimes index an advisory they
  never served (CISA's IT feed listed `va-26-274-03.json`); a 404 confirmed by a second request is
  skipped, logged, marks the snapshot partial so earlier records survive, and is bounded by
  `MAX_CSAF_UNAVAILABLE`. Directory distributions can be enormous
  (the isidaten aggregator lists hundreds of thousands of VEX documents). Stop adding directory
  entries at `MAX_CSAF_DOCUMENTS`, report the remaining directories as skipped, and import the
  bounded snapshot as partial; one oversized directory must never fail every CSAF source.
- An administrator can stop active feed work from the feed page. Cancellation aborts the current
  download, stops before the next file or batch, preserves already imported records, and marks the
  source `cancelled`; it is not a source failure and must not be retried as one.
- Count a CVE only when fuzzy vendor/product matching succeeds and a reported asset version satisfies
  an affected NVD CPE or CSAF product-tree exact version or range. Missing version evidence does not
  count.
- CISA KEV enriches NVD records with known-exploitation data but cannot create a count by itself
  because the CISA feed has no affected-version constraints.
- The ICS Advisory Project master CSV is an enrichment source only. It writes just the `ics*` fields,
  so its per-advisory `Cumulative_CVSS` and free-text `Products_Affected` never displace NVD or CSAF
  evidence and never yield matchable version constraints. Do not parse that column into `affected`.
- NVD JSON 2.0 affected CPE entries use `vulnerable: true`. Feed parsers must fail closed on malformed
  top-level data and retain the previous usable catalog when downloads fail.
- The `sha256` in an NVD `.meta` file covers the **uncompressed** JSON, not the `.gz` download (its
  `size` field is the uncompressed length too). Hash while gunzipping. Hashing the compressed bytes
  fails every year, which silently empties the NVD state, marks the catalog unloaded, and makes each
  restart re-download all annual feeds.
- NVD online and offline processing must stream decompression, hashes, and record parsing. Validate
  the entire annual file before catalog writes; stage it on disk under `TMPDIR`, clean up in `finally`,
  and keep write batches and matching query pages bounded. Never restore whole-year `JSON.parse`.
- Catalog bulk writes use the MongoDB collection for scale and are represented by one explicit
  `writeAudit` synchronization event. Asset count changes still use Payload and remain individually
  audited.
- Feed management belongs to the administrator-only Vulnerability Feeds page. Keep automatic weekly
  maintenance updates and the on-demand button on the fenced maintenance queue. An on-demand request
  bypasses freshness, not NVD checksum reuse. `OTSERVER_VULNERABILITY_FEEDS=off` disables server-side
  online updates in both web and worker processes but must leave original-file offline imports usable.
- Offline selections use immutable `vulnerability-feed-uploads` under the shared `import-files` volume.
  Jobs snapshot upload IDs and reload the initiating administrator; verify stored digests per file. A
  missing or invalid file never blocks the rest of the selection: import every valid file, skip the
  rest, and report them in the source status. Never fetch a missing offline file. NVD imports require
  matching `.meta` checksums of the uncompressed JSON, apply each valid year independently, and
  preserve unselected or unusable years. The check reports files already imported so they need not be
  transferred again: NVD `.meta` SHA-256 against the stored year hash, KEV/ICS upload digest against
  the stored import digest, and CSAF feed/directory state against the stored snapshot. CSAF replaces
  the catalog only when nothing was skipped; otherwise it merges and preserves existing records. The
  vulnerability feed page shows the per-source import log while the worker runs.
  Distinguish repeated filenames by mirrored hostname/path or explicit source URL. Preserve publisher
  filenames in upload metadata; multipart sanitization changes dots and extensions, so source lookup
  must never depend on Payload's physical storage filename. Usable CSAF-only catalogs must enable
  derived counts. Seven-day staging cleanup retains active job files; catalog failures must not make
  previously loaded data unusable.
- The asset detail view shows the five most severe open findings, known-exploited first and then
  highest CVSS, with a paginated view for all findings and their evidence. Confirmation records a
  human review, not an active device test; a confirmed finding remains until explicitly resolved.
  The Security tab shows catalog description previews and URL-backed severity filters. Filter before
  pagination, keep severity totals unfiltered, and load descriptions only for the visible page.

### Vulnerability-feed operator reference

Administrators use **Settings > Vulnerability feeds > Update feeds now** for an on-demand
refresh. Work continues in the maintenance queue after the browser closes. For isolated installations,
set `OTSERVER_VULNERABILITY_FEEDS=off` in the application and any external maintenance worker;
**Upload downloaded feeds** remains available without network access.

Automatic vulnerability feed updates are enabled by default and run every seven days. Administrators
can disable them or change the interval from 1 to 365 days under **Settings > Application settings**.
The same page accepts additional public HTTPS CSAF aggregators, provider metadata, and JSON ROLIE
feeds. Provider metadata can advertise either ROLIE feeds or directory distributions. Online and
offline CSAF snapshots include those sources alongside the built-in feeds. Manual updates remain
available when automatic updates are disabled; `OTSERVER_VULNERABILITY_FEEDS=off` disables all
online feed downloads regardless of the saved setting.

Offline transfer workflow:

1. Open **Upload downloaded feeds**, choose a source, and save its download instructions.
2. Download the original publisher files on an internet-connected computer, retaining their filenames.
3. Transfer them to the isolated computer and use **Choose files** or **Choose folder**. Retain the
   selection ID to resume staged uploads.
4. Use **Check uploaded files** to review coverage, publisher dates, missing-file links, invalid
   files, and files already imported from an earlier run.
5. Select **Import uploaded … files**. Missing and invalid files are skipped and reported; review the
   results on the feed page.

Required files:

- CISA KEV: `known_exploited_vulnerabilities.json`.
- NVD: each selected `nvdcve-2.0-YYYY.json.gz` (or `.json`) with its matching `.meta` file.
- ICS Advisory Project: `CISA_ICS_ADV_Master.csv`.
- CSAF: the CERT@VDE and isidaten aggregators, every referenced provider metadata, directory
  `index.txt`/`changes.csv`, and advisory file, both CISA OT/IT indexes with their referenced
  advisories, and all configured custom CSAF sources.

NVD years can be imported in batches; unselected years and other sources remain intact. Coverage
stays partial until all annual years from 2002 onward have been loaded. For CSAF, check the initial
aggregators and CISA indexes, transfer files from the resulting missing-file links, and repeat to
complete the snapshot. Missing or invalid files never block an import: they are skipped and listed
in the source status, and previously imported records are retained until a complete snapshot
replaces them. Preserve `hostname/path/to/file.json` directories for repeated filenames, or use
**Upload this file** beside the specific missing URL. The check marks files that match the last
import (NVD checksums, KEV/ICS digests, CSAF feed state) so they do not need to be downloaded again.

Each upload is limited to 500 MiB, each selection to 8 GiB, and decompressed feeds to 2 GiB. Prefer
compressed NVD files for large years. Staged files expire after seven days, except those needed by
active jobs. External maintenance workers need the shared `import-files` volume. Successful imports
recalculate asset counts and audit the initiating administrator.

NVD catalog writes are bounded to 100 records per batch and also flush at roughly 4 MiB of serialized
data. Asset matching pages candidates in groups of 100.

For a GUI smoke test, import `tests/otserver_otter_files/OTserver-Otter-known-vulnerability.json` as
Otter JSON. Its Siemens S7-1500 CPU with firmware `V2.8.0` matches `CVE-2020-15782` when the NVD
catalog is loaded.

## Importer Development

Importers parse untrusted files. Keep size limits, validate structure and data types, treat optional
vendor fields as optional, ignore unknown fields safely, and return useful warnings.

To add an importer:

1. Add its durable UI metadata, quality, acquisition steps, and command if applicable to
   `src/importers/sources.ts`. The import modal reads this metadata.
2. Implement a parser returning `ImportResult` from `src/importers/types.ts`.
3. Register it in the parser map in `src/collections/AssetImports.ts`.
4. Merge through `mergeAssetData`; do not update assets directly from parser-specific logic.
5. Add an anonymized fixture and integration test covering parsing, scoped identity resolution, quality, and
   malformed input.

PRONETA has no public stable schema: accept known paths and capitalization variants, tolerate missing
and unknown fields, and preserve useful raw data. Nmap input must be XML produced with `-oX`.
Otter producer conformance is checked against the canonical schema and shared fixtures; management
also rejects malformed required structure while keeping unknown optional evidence opaque. A contract
change requires coordinated updates to the canonical schema and Rust implementation in
`otserver-otter`, an updated submodule pointer here, plus this repository's TypeScript importer,
fixtures, and tests.

Human-supplied bulk import fields are declared once in `userSuppliedAssetFields` in
`src/collections/Assets.ts`; the asset and import UIs derive from it. Custom field definitions are
admin-managed in `asset-fields`, stored by definition ID, validated server-side, and cannot change
type after creation.

Imports execute synchronously in replica-set transactions, capped at 2000 device/component/link
records. Parser failures are recorded; persistence failures must escape the hook to roll back the
inventory. Exact file/site/source/override replays do not duplicate evidence. Introduce queued
chunking when larger scans justify it. v2 lacks adequate negative coverage for automatic offline
inference; do not interpret a missing/partial observation as proof that a device is offline.

Deleting an import does not release asset identity bindings. To retry a previously applied upload
after asset cleanup, delete its import record and upload it again; otherwise exact-file replay
protection skips processing. The Assets CSV is a schema-dependent diagnostic export, whose columns
may change with the stored asset schema.

Queued imports retain the same 2000-record atomic limit and call the shared `processImport` service.
Workers must reload the executing user, recheck current site permissions, verify upload digests, and
run under the database fence. Never put credentials or serialized requests in job inputs. The web
process owns both queues by default. Set `OTSERVER_WORKER_MODE=external` only when dedicated workers
started with `pnpm worker:imports` and `pnpm worker:maintenance` are healthy. Administrators enable
queued submissions and retries under Settings > Application settings; `OTSERVER_QUEUED_IMPORTS` is
the deployment fallback. Disabling submissions does not stop already accepted jobs.

## Search

Asset search accepts the supported Lucene subset in `src/search/assetLucene.ts`. The graphical filter
builder is a query-language assistant, not an independent filter path. Keep both representations in
sync. Unsupported regex, fuzzy, boost, unary NOT, invalid range, unknown-field, oversized, and deeply
nested queries must continue to fail with a clear HTTP 400 error.

The signed-in admin header previews at most three assets through the normal site-scoped Assets
read, suggests fields from `assetSearchFields`, and submits the same `search` to the Assets list.

## Reports

- Asset and vulnerability CSVs share `src/reports/assets.ts` for all recorded asset fields,
  readable site/class/custom-field labels, current endpoints, services, module installations,
  and current-revision connected catalog details with attribution. Keep reads site-scoped and paged.
- Vulnerability reports retain all catalog fields and review snapshots, distinguish open findings
  from dismissed/resolved history, and reuse the detail view's confirmed-finding reassessment.
  Include advisory URLs and CISA required actions/due dates. Never infer a fixed version from an
  affected-version boundary or a published release. Missing remediation data stays empty.
- Management CSV counts current decisions per asset/CVE and groups by CVE, matched vendor/product,
  and affected-version criteria without promising one shared fix. Audit CSV exports the immutable
  site-scoped review decision timeline and linked Change IDs, including legacy transitions whose
  custom audit entries omitted their unchanged CVE. A confirmed finding may create one draft Change
  only while change management is enabled and its production line/cell is writable. Keep that link
  across review transitions, preserve Change approval and closeout as a separate workflow, and do
  not invent remediation guidance beyond imported vulnerability feeds.
- Reports use Payload controls and theme tokens. The CISA report includes accessible active physical
  assets and virtual systems through the existing inventory export.

## Generated Files

- Do not hand-edit `src/payload-types.ts`; run `pnpm generate:types` after collection schema changes.
- Regenerate the Payload admin import map with `pnpm generate:importmap` when component registrations
  change.
- Commit `pnpm-lock.yaml` when `package.json` changes.
- Keep `brace-expansion` at 5.0.12 or newer; `patches/minimatch@3.1.5.patch` adapts the legacy
  CommonJS import to its named export. Include dependency patches in container installs.
- Never commit `.env`, `otter.json`, legacy `otscanner.json`, discovery output, uploads, build output,
  or caches. The root `.gitignore` contains the expected patterns.

## Local Setup and Checks

Requirements: Node.js 22.23.5 or newer in the 22.x series, pnpm 10, and a MongoDB 8 replica set. Copy `.env.example` to `.env` and use
a long random `OTSERVER_SECRET`. `docker compose up` provides the standalone OTserver and MongoDB;
the optional `workers` profile is only for separate high-throughput workers.

Use `docker compose up -d mongo` for only the local development database, or
`docker compose up -d --build` for the complete application. Open `http://localhost:3000/admin`;
the first account receives the protected Admin role.

### Deployment and worker configuration

- Prebuilt images are published as `ghcr.io/otserverotter/otserver:latest`, `X.Y.Z`, and `X.Y`. Use an exact
  version tag for pinned deployments. The repository Compose file builds `otserver:local`.
- Standalone mode runs the web application and both fenced queues. To use separate workers, set
  `OTSERVER_WORKER_MODE=external`, run `docker compose --profile workers up -d`, and enable queued
  submissions under Settings > Application settings. Confirm both worker heartbeats in the
  administrator operations endpoint before relying on external mode.
- For a custom Compose deployment, pass the optional settings from `.env` into container
  `environment` explicitly: `OTSERVER_PUBLIC_URL` and `OTSERVER_QUEUED_IMPORTS` as fallbacks,
  `OTSERVER_OTTER_ENCRYPTION_KEY`, `OTSERVER_VULNERABILITY_FEEDS`, `OTSERVER_WORKER_MODE`, and
  `NODE_OPTIONS`. The minimal README deployment passes only the database URL and application secret.
- External workers use the same database and `OTSERVER_SECRET` as the web application. Import workers
  need read access to `import-files`; maintenance workers need read/write access and the same online
  feed setting as the web process. The existing Compose `workers` profile defines these services.
- Managed Otter requires a public controller URL configured under Settings > Application settings
  and a stable, backed-up encryption key generated with `openssl rand -hex 32`. For same-host
  development, use `http://localhost:3000`; remote controllers require HTTPS. See
  `otter_management.md` for enrollment, configuration, and protocol details.
- Standalone Otter uploads use a user's Payload API key and current site permissions. Managed
  uploads use scanner credentials instead. Standalone SNMP/OPC UA credentials remain in
  executable-adjacent `otter.json`; never include them in logs or scan exports.

### Container memory and temporary storage

Runtime commands must preserve operator-supplied `NODE_OPTIONS`. The production image defaults to
`--max-old-space-size=2048`; container memory must also cover native allocations and upload buffers.
NVD maintenance needs writable, disk-backed temporary storage for one decompressed annual file
(up to 2 GiB).

For a Kubernetes container with a 4 GiB memory limit, a starting point is:

```yaml
env:
  - name: NODE_OPTIONS
    value: '--max-old-space-size=2048'
resources:
  requests:
    memory: 1Gi
  limits:
    memory: 4Gi
```

Set `NODE_OPTIONS` before Node starts; loading it from the application's `.env` cannot resize a
running heap. Do not equate the V8 heap with the container memory limit. A JavaScript heap exhaustion
and Kubernetes `OOMKilled` are different failures. Roll out new pods after changing either limit,
and remove conflicting `--max-old-space-size` application arguments.

NVD staging uses `TMPDIR` (default `/tmp`). Give maintenance writable disk-backed storage even with
a read-only root filesystem; avoid memory-backed `emptyDir`. Allow at least 3 GiB of free temporary
disk space plus ephemeral-storage capacity for the image and logs. Handled failures clean up staging;
after a forced kill, remove abandoned `otserver-nvd-*` directories only while maintenance is stopped.

Inspect the environment and heap limit for a fresh Node process with:

```bash
kubectl exec <pod> -c <container> -- node -e 'console.log({NODE_OPTIONS:process.env.NODE_OPTIONS,heapLimitMiB:require("node:v8").getHeapStatistics().heap_size_limit/1024/1024,constrainedMemoryMiB:process.constrainedMemory()/1024/1024})'
```

Explicit arguments on the application command can still give that process a different limit.

### Test checks

Before completing a change in OpenCode, run the `repo-review` subagent after the final edits.
Use `release` scope for tag or publishing changes or when checking the full CI/CD pipeline.
Do not report the change as passing if the reviewer finds an unmet requirement or cannot verify
an applicable check. Return its remaining tasks instead. Local results do not prove that hosted
CI or publishing passed.

Test commands own a disposable MongoDB 8 replica set and a unique upload directory. Use Docker or
Podman; direct Vitest invocations stop before loading Payload unless an owning test harness supplies
`OTSERVER_TEST_DATABASE_OWNER`, `TEST_DATABASE_URL`, and `OTSERVER_TEST_UPLOAD_DIR`.

```bash
pnpm test
```

MongoDB operations sharing a request transaction must run serially. `withAudit` establishes the
transaction before Payload 3.87's parallel relationship validation can race its first command.

Require **Application** and **Controller and production image** on `main` (see
`.github/rulesets/required-ci.json`). PRs, main, and release tags run the full covered management
suite once with `OTTER_MANAGEMENT_COVERAGE=1 ./otserver-otter/lab/test-controller.sh`, including
the real client and the no-skips assertion. In parallel, smoke-test the exact production OCI image.
Only stable `vX.Y.Z` tags on main's history can promote that verified digest to GHCR. Release
inputs, compatibility baselines, and ruleset rollout are described in `docs/ci-release.md`.

Run `pnpm test:container` after changing the Dockerfile or startup/bootstrap behavior. It detects
Docker or Podman, builds the production image, starts an isolated MongoDB replica set, verifies the
fresh-database seeds, external workers without `.env`, queue processing, first-user registration,
and a database/upload/secret restore, then removes its containers and network.
Set `CONTAINER_RUNTIME=docker` or `CONTAINER_RUNTIME=podman` to select the runtime explicitly.

`vitest.config.mts` sets 60s per-test and hook timeouts because these tests boot Payload against a real
MongoDB. A cold container makes the first run slower than later ones.

Run the smallest relevant checks while developing, then the full set before committing:

```bash
pnpm test
pnpm test:coverage
pnpm lint
pnpm build
git diff --check
```

Run `pnpm check:generated` for generated-file drift. Production upgrades drain workers, back up the
database and uploads, and apply versioned migrations before workers restart; see `docs/operations.md`.

`pnpm test:coverage` enforces at least 90% statements, branches, functions, and lines for the
application. `src/migrations/**` is excluded from the percentage; exercise migration behavior with
the real database migration runner in focused integration tests.

Vitest runs integration files serially because they share database state. New behavior affecting
authorization, imports, quality precedence, audit logs, parsing, or bulk operations needs a focused
integration test. Otter implementation and protocol tests belong in the `otserver-otter`
repository. Run `pnpm test:otter-client` to build the headless executable and verify real-client REST
enrollment, import, and credential reuse after restart. To test a specific
build, use `OTTER_CLIENT_BIN=otserver-otter/target/debug/otserver-otter pnpm test:int
tests/int/otter-client.int.spec.ts`. Local-file CLI/GUI operation must
remain independent of the managed `controller` command and its private state directory.

The development server permits HMR only from `192.168.50.*` in `next.config.ts`. Keep production
origin policy separate from this home-network development exception.

## Change Discipline

- Use the antislop skill in during mode for every task. Do not ask the user to choose a mode; apply
  the core filter and any relevant specialized skill.
- Preserve existing user work in a dirty tree and avoid unrelated cleanup.
- Never push commits or branches to a remote; the user performs all pushes.
- Prefer existing helpers and standard-library behavior over new abstractions or dependencies.
- Fix invariants at their shared boundary rather than patching individual callers.
- Keep admin UI components free of server functions and other non-serializable Payload/Next objects.
- Use `initPageResult.req.user` for custom-view authorization and server-side queries; top-level
  `user` props are read-filtered and may omit roles. List/dashboard slots without a request use
  `authenticatedAdminUser` from `src/integrations/payload/adminUser.ts`. Keep principals server-only.
- Admin copy uses sentence case and “Otter configuration” (the API retains `otter-profiles`).
  Passive catalog results are “Potential vulnerability matches”; use “Create” for documents,
  “Enroll” for scanners, and “Select” for choices. Reuse Payload controls and theme tokens.
- Admin UI uses native Payload components and supported extension points. Do not recreate Payload
  controls or add standalone controls where a Payload list, field, or action slot fits.
- Do not weaken validation, access control, auditing, or Otter safety to make a test pass.
- Update this file only for durable guidance, not temporary status or implementation notes.

## graphify

This project has a knowledge graph at graphify-out/ with god nodes, community structure, and cross-file relationships.

When the user types `/graphify`, use the installed graphify skill or instructions before doing anything else.

Rules:

- When graphify-out/graph.json exists, run `graphify query "<question>"` before your first grep, search or source-file read for a codebase question, and put this rule in every subagent prompt that explores code. Read raw files only for lines the graph or an earlier read already located. Use `graphify path "<A>" "<B>"` for relationships and `graphify explain "<concept>"` for focused concepts. These return a scoped subgraph, usually much smaller than GRAPH_REPORT.md or raw grep output.
- Dirty graphify-out/ files are expected after hooks or incremental updates; dirty graph files are not a reason to skip graphify. Only skip graphify if the task is about stale or incorrect graph output, or the user explicitly says not to use it.
- If graphify-out/wiki/index.md exists, use it for broad navigation instead of raw source browsing.
- Read graphify-out/GRAPH_REPORT.md only for broad architecture review or when query/path/explain do not surface enough context.
- After modifying code, run `graphify update .` to keep the graph current (AST-only, no API cost).
- A committed graphify-out/graph.json is rewritten whole on every build, so a large diff to it in a pull request is expected. Do not flag it as churn or suggest skipping the graph rebuild or its hooks.
