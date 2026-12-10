# 2.0.2

## Bug Fixes
- fix(discovery): Discovery jobs no longer return 0 stores when `Directories to search` is set (e.g. `all`). `DiscoveryBase` previously re-parsed `JobProperties.ToString()` as JSON (it is a plain dictionary, so this always failed with `Unexpected character encountered while parsing value: S`) and looked up the wrong keys (`Directories`/`Extensions` instead of the framework's `dirs`/`extensions`/`patterns`). Job properties are now read directly and case-insensitively; namespace entries are trimmed, `all` is case-insensitive, a blank value falls back to the `default` namespace with a warning, `patterns` (and `extensions` for JKS/PKCS12) are added to the default allowed keys as in 1.x, and a warning is logged when discovery finds 0 stores or no requested namespace exists.
- fix(discovery): `Directories to ignore` (`ignoreddirs`) is now honoured. Discovered locations whose namespace is listed are removed from the results (case-insensitive, whitespace-tolerant), including when `Directories to search` is `all`. Fixes #100. Ignored namespaces are excluded before any secrets are listed (every discovery handler receives the ignore list), so a service account that cannot `list secrets` in an ignored namespace (e.g. `kube-system`) no longer fails the whole job.
- fix(discovery): **Behaviour change.** Discovery of `Opaque` secrets (`K8SSecret`, `K8SJKS`, `K8SPKCS12`) now only returns secrets that contain at least one allowed data key (the store type's default keys plus `File name patterns to match`, and `File name extensions to match` for JKS/PKCS12). Previously every `Opaque` secret in the searched namespaces was returned and the allowed keys were only logged. `K8SSecret` discovery matches exactly what `K8SSecret` inventory reads: a data key named exactly (case-sensitive) `tls.crt`, `certificate`, `cert`, `crt`, `cert.pem` or `certificate.pem`, or exactly matching a `File name patterns to match` entry. Secrets holding only a private key (`tls.key`, `key`, `api.key`), only CA data (`ca`, `ca.crt`) or keys such as `server.crt` are not reported. `K8SJKS`/`K8SPKCS12` discovery matches a data key that equals an allowed key or ends with `.<allowed key>` (case-insensitive), so `keystore.jks`/`my.p12` still match the default `jks`/`p12`; keystore data keys with no extension must be added via `File name patterns to match`. `kubernetes.io/tls` discovery is unchanged. Fixes #101.
- fix(inventory): `K8SCluster`/`K8SNS` **inventory** is not affected by the `Opaque` allowed-key filter above. The filter applies to discovery only; inventory still enumerates every `Opaque` secret in the cluster/namespace, so a secret that only holds e.g. `cert.pem` is still inventoried. Inventory requests every `Opaque` secret explicitly; an empty allowed-key list never disables the filter. Refs #101.
- fix(discovery): Namespace names in `Directories to search` are matched case-insensitively, consistent with `all` and `Directories to ignore`.
- fix(inventory): `K8SJKS`/`K8SPKCS12` inventory selects keystore data fields case-insensitively, matching discovery. A field such as `KEYSTORE.JKS` was previously discovered but inventoried as empty.
- fix(inventory): Inventory of an `Opaque` secret that holds only a private key (e.g. `tls.key` or `key`) no longer fails with `The input is not a valid Base-64 string...` (`K8SSecret`; `K8SNS`/`K8SCluster` dropped such secrets with an error warning). Data that is not a certificate is now skipped, and an empty inventory returns `Success` with `No certificates found in store '<path>'`, matching 1.3.0. Regression introduced in 2.0.0. A value under an inventory key that is not a certificate is logged at `Debug` (with the source and the reason) instead of `Warning`, so cluster/namespace inventory no longer floods the job log with warnings for ordinary non-certificate secret data; only "not Base-64" and "not an X.509 certificate" are treated this way and any other fault now propagates instead of being swallowed. The `Error parsing certificate from DER` message is now `Debug` as well (the exception is still thrown to the caller). Likewise `Secret '<name>' has no data` (`OpaqueSecretHandler`) and `Secret data is null for <name> in <namespace>` (`CertificateChainExtractor`) are `Debug`, since a secret with no data is ordinary when every `Opaque` secret is visited; a single `K8SSecret` store whose secret has no data still returns `Success` with `No certificates found in store '<path>'`.
- fix(discovery): `kubernetes.io/tls` secrets that contain `tls.crt` but no `tls.key` are now discovered as `K8STLSSecr` stores and inventoried by `K8STLSSecr`, `K8SNS` and `K8SCluster` with their certificate(s) (plus `ca.crt` when present) and no private key. Previously they were dropped with an Error-level log.
- fix(inventory): `K8SJKS` and `K8SPKCS12` inventory now report the private-key flag per alias. Trusted-certificate-only aliases (e.g. CA trust anchors) are no longer flagged as having a private key. This was also wrong in 1.x, which hard-coded the flag to true.
- fix(inventory): `K8SJKS` inventory now includes trusted-certificate-only entries as single-certificate aliases without a private key, matching `K8SPKCS12`. Previously a JKS truststore with only trusted certificates inventoried as empty (also the case in 1.x). After upgrading, existing JKS stores may show additional inventory rows for these entries, and the private-key flag may change for existing JKS/PKCS12 entries.
- perf(inventory): `K8SCluster` and `K8SNS` inventory now list namespaces once and each namespace's secrets once (previously two passes: `kubernetes.io/tls`, then `Opaque`), and reuse the listed secret data instead of reading every secret twice by name. Inventory output is unchanged. Secrets are processed one namespace at a time and converted to their inventory entries (public certificates only) before the next namespace is listed, so a cluster-wide inventory no longer keeps every secret's raw data, including private keys, in memory at once. The same behaviour existed in 1.3.0; this is an improvement, not a regression fix. ([#104](https://github.com/Keyfactor/k8s-orchestrator/issues/104))
- fix(discovery): **Behaviour change.** `K8SNS` discovery returns one store per namespace again, as in 1.x: `<cluster>/namespace/<namespace>` for every namespace matched by `Directories to search` (a comma separated list, or `all`, case-insensitive), minus `Directories to ignore`. 2.0.x returned one `<cluster>/<namespace>/secrets/<name>` location per secret, which the extension itself rejected when the discovered store was added in Command (`Four-part path not valid for K8SNS`) and which produced one store per secret instead of one per namespace. Every matched namespace is returned whether or not it currently holds certificate secrets (the 1.x behaviour); allowed-key patterns no longer apply to `K8SNS` discovery. `K8SCluster` has no Discovery capability in Command and is unchanged. Fixes #102.
- fix(inventory): A `K8SNS` store whose namespace is literally named `all` no longer inventories every secret in the cluster. The `all` keyword is now a wildcard only for discovery job input (`Directories to search`) and for the explicit whole-cluster request that `K8SCluster` inventory makes; `K8SNS` inventory matches its namespace by name only. Behaviour is unchanged for every other namespace name.
- perf(discovery): Discovery (and the `K8SCluster`/`K8SNS` inventory pass that enumerates secrets) no longer issues a separate `GET` for every secret after listing a namespace. The list response already contains each secret's data, so it is used directly: one API call per namespace instead of one plus one per secret. Results are unchanged.
- fix(inventory): A `CERTIFICATE` PEM block whose body is valid Base-64 but not an X.509 certificate (for example the placeholder `-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----`, or an empty body) is now skipped, as if it were not a certificate, instead of producing an empty entry that failed later with a `NullReferenceException`. Previously a single `K8SSecret` store holding such a value ended its inventory with an unhandled `Object reference not set to an instance of an object` error, and a `K8SCluster`/`K8SNS` inventory logged one `Errors processing N secrets` warning for that secret. The secret now inventories as having no certificates (`No certificates found in store '<path>'` for a single `K8SSecret` store), a real certificate in the same PEM is still inventoried, and a body that is not Base-64 at all is handled as before. The skipped block is logged at `Debug`.
- fix(management): A Management Add whose PKCS12/PFX payload cannot be decrypted (missing, empty or incorrect `PrivateKeyPassword` from Command, or a corrupted file) now fails with an actionable message ("Certificate data is a PKCS12/PFX file but could not be decrypted: the private key password supplied by Keyfactor Command was not supplied (NULL)/empty/incorrect, or the file is corrupted"; when the PFX decodes but fails to load for a non-cryptographic reason, "could not be loaded … may be incorrect, or the file is corrupted or uses an unsupported algorithm"; when the file's MAC already verified the password, the message says so instead of blaming it). The failure message sent to Command carries only the exception type; the library error text stays in the orchestrator log instead of the misleading "does not appear to be a valid PKCS12, DER, or PEM certificate". Any payload that decodes as a PKCS#12 PFX structure but cannot be loaded is classified this way, which covers a failed MAC check and, for a PFX without a MAC, a failed key-bag decryption. A PFX with no private key entry is also reported explicitly. ([#113](https://github.com/Keyfactor/k8s-orchestrator/issues/113))
- fix(management): A PKCS12/PFX whose private key has no matching certificate no longer "succeeds" with an empty certificate (previously logged "Unable to retrieve certificate from PKCS12 store" and continued); the job now fails with "it is a PKCS12/PFX file whose private key entry has no matching certificate". A key bag with no attributes linking it to a certificate is reported as "contains a private key but no certificate linked to it" instead of the misleading "contains no private key entry".
- fix(logging): Deploying a certificate without its private key (DER/PEM payload) no longer logs `Error loading PKCS12 store` with a stack trace. The parser's PKCS12 format probe now logs a failed attempt at Debug; real keystore loads still log at Error.
- fix(logging): Values from Command or the cluster in the structured `AUDIT store_access` / `secret_read` / `secret_write` / `secret_delete` records (Capability, StorePath, Namespace, SecretName) are escaped with the same rules as the `Job inputs` line. Ordinary values are logged unchanged. The `Job inputs` line's `Contents` value is now braced (`Contents={base64Len=N, bytes=N, looksLike=X}`).
- fix(audit): `K8SCluster`/`K8SNS` inventory again leaves one `AUDIT secret_read` record per secret it reads (now `Source=LIST`). Since inventory reuses the secrets returned by the per-namespace list call, the per-secret read records were no longer written. Every secret list call (inventory and discovery) now also writes `AUDIT secret_list: Namespace= Count= JobHistoryId= Outcome=`, including on failure.
- fix(audit): The closing `AUDIT store_access` record of Management and Inventory jobs reports `Outcome=FAILED` (or `WARNING`) when the job result is a failure (or warning), for example a Management Add the handler rejects or an inventory whose submission fails. It previously always said `COMPLETED`.
- fix(audit): Discovery jobs write an `AUDIT discovery_scope` record with the namespaces to search and to ignore, before any secret is listed, so it is present even when discovery fails. The discovery `store_access` record carries the default namespace, not the namespaces searched.
- fix(inventory): `K8SJKS`/`K8SPKCS12` never treat the store's configured `PasswordFieldName` field as a keystore, even when its name contains `jks`, `p12`, `pfx` or `pkcs12` (e.g. `PfxPassword`). Such a field was parsed as a keystore and failed the inventory or management job. The field is only skipped when the password is kept in the keystore secret itself (no `StorePasswordPath`, or a `StorePasswordPath` that names the keystore secret); with `StorePasswordPath` naming a different secret, `PasswordFieldName` refers to that password secret and a same-named keystore field is still read.
- fix(inventory): `K8SJKS`/`K8SPKCS12` choose the keystore password so that a keystore that opened on 1.3.0 or on 2.0.x keeps opening after the upgrade. They try, in order:
  - the configured Kubernetes source: the `PasswordFieldName` field (default `password`) of the `StorePasswordPath` secret, or of the keystore's own secret when `PasswordIsK8SSecret` is `true` and no `StorePasswordPath` is set;
  - the store password supplied by Command;
  - when Command supplied no store password and no `StorePasswordPath` is set, the keystore secret's own `PasswordFieldName` field even without `PasswordIsK8SSecret`.

  An existing keystore is opened with the first password that works and is saved again with that same password.
  - When that was not the first candidate, a warning names it, and an `AUDIT store_password_fallback` record (labels only, never a password) is written, as it is for a configured source that could not be used.
  - Only a password failure moves on to the next candidate. JKS/PKCS12 cannot tell a wrong password from a damaged keystore, so a damaged keystore is tried with every candidate and then fails.
  - An empty value in the `StorePasswordPath` secret is tried last, so a new keystore is never written without a password when Command supplied one.
  - A new keystore field added to a secret that already holds a keystore gets that keystore's password. When no store password opens that keystore, a Warning and an `AUDIT store_password_fallback ... Reason=EXISTING_KEYSTORE_NOT_OPENED` record say so, because the secret then holds keystores with different passwords.
  - `CertificateDataFieldName` entries are trimmed (`a.jks, b-jks` is `a.jks` and `b-jks`).

  Before this change, 2.0.x always used the `StorePasswordPath` secret when it existed, and otherwise the Command password. It ignored `PasswordIsK8SSecret`, and with no Command password it used an empty one. 1.3.0 used the Command password whenever one was supplied, and the Kubernetes secret only when it was not; it also ignored `PasswordIsK8SSecret`. No released version, and no job of this one, writes a password into a secret.

  A missing or empty `PasswordFieldName` field is skipped with a warning that says which of the two it was. The `PasswordIsK8SSecret` and `PasswordFieldName` descriptions in the store type definitions and README now describe both supported modes (password in the keystore's own secret, or in the separate secret named by `StorePasswordPath`); they previously said `PasswordIsK8SSecret` meant a separate secret only.
- fix(inventory): When the password secret named by `StorePasswordPath` exists but has no `PasswordFieldName` field, `K8SJKS`/`K8SPKCS12` log a warning naming the secret and field before using the store password supplied by Command. This fallback was silent. An empty `PasswordFieldName` now means `password` here too, as it already did for a password kept in the keystore's own secret; previously an empty name never matched a field, so the Command password was used.
- fix(discovery): `Directories to search` accepts `;` as well as `,` as a separator, like `Directories to ignore`. A blank `dirs` value no longer hides a populated alias key (`Directories`).
- fix(inventory): **Behaviour change.** `K8SCluster` inventory skips a namespace where the service account may not list secrets (HTTP 403) instead of failing the whole job, inventories the other namespaces, and completes with a **Warning** naming up to 10 of the skipped namespaces (each one is logged as `AUDIT secret_list ... Outcome=FAILED:403`). When more namespaces were skipped than listed, the Warning leads with a message that the service account appears to be namespace-scoped and that most of the cluster was not inventoried. Certificates in a skipped namespace are not in that inventory, so Command no longer lists them for the store. The job still fails without submitting when no namespace can be listed, and also when at least one namespace was skipped and the namespaces it could list hold no certificates: an empty inventory would make Command remove every certificate of the store, so Command's inventory is left unchanged. A namespace that is denied by design (for example `kube-system`) is skipped on every run, so once the other namespaces hold no certificates every inventory fails; grant `list secrets` there or use `K8SNS` stores instead (see the `K8SCluster` documentation). `K8SNS` inventory of a forbidden namespace still fails.
- fix(audit): `K8SJKS`/`K8SPKCS12` secret reads, and `K8STLSSecr`/`K8SSecret` (and `K8SNS`/`K8SCluster`) certificate writes, go through the same secret operations as the other store types, so they now leave `AUDIT secret_read` / `AUDIT secret_write` records. Previously these calls went to the Kubernetes API directly and wrote no audit record.
- fix(audit): Every `AUDIT secret_read` / `secret_write` / `secret_delete` / `secret_list` record now carries the Command `JobHistoryId` and an `Outcome` (`SUCCESS`, `NOT_FOUND`, or `FAILED:<HTTP status>` / `FAILED:<error type>`), and is written after the API call. Previously `secret_write` and `secret_delete` were written before the call, so a create or update that failed (for example a 403, or a 409 create race) was still recorded as a write, and a read that failed with anything other than 404 left no record. A create, update or delete now also writes an `Outcome=STARTED` record immediately before the call, so a change that reached the cluster is on record even if the orchestrator stops before the outcome record is written.
- fix(audit): All `AUDIT` records are written to one dedicated logger, `Keyfactor.Extensions.Orchestrator.K8S.Audit`, instead of the logger of whichever class emitted them (the job class or the Kubernetes client). One logging rule can now keep the whole trail at `Info` and route it to a retained target independently of the diagnostic log level; a rule that matched the previous logger names by class no longer matches these records. The README documents the logger name and a sample NLog rule.
- fix(inventory): `K8STLSSecr`/`K8SSecret` inventory reads the store secret once and takes both the certificates and the private-key flag from that read. It read the secret a second time for the flag and treated any failure of that read as "no private key", which was reported to Command under a Success.
- fix(inventory): `K8SPKCS12` inventory of a secret with no data fails with "secret is empty" instead of a `NullReferenceException`, and a read denied with 403 is no longer logged as "not found".
- fix(management): Updating a TLS/Opaque secret that was deleted after it was found now says so, instead of suggesting the credentials lack access.
- fix(inventory): A missing store password secret (`StorePasswordPath`) is no longer reported as "store not found". That report made the job submit an empty inventory as Success, and Command removed every alias of the keystore. Now, when Command supplied a store password, that password is used with a warning, as 1.3.0 did. When it did not, the `K8SJKS`/`K8SPKCS12` job fails with a message naming the secret, and nothing is submitted.
- fix(inventory): **Behaviour change.** `K8SCluster`/`K8SNS` inventory completes with a **Warning** naming up to 10 secrets that could not be read (the error details stay in the orchestrator log). Previously these secrets were left out and the job reported Success. If the secrets that could be read hold no certificates, the job instead fails without submitting (`Inventory was not submitted: N secret(s) could not be read ...`): the empty inventory would make Command remove every certificate of the store, and the unreadable secrets may be the ones holding them. A store whose only certificate secret can never be read now fails on every run instead of reporting an empty inventory.
- fix(inventory): An inventory submission that Command does not accept fails the job (and its `AUDIT store_access` record) instead of reporting Success.
- fix(inventory): **Behaviour change.** `K8STLSSecr`/`K8SSecret` inventory fails when reading the store secret fails with anything other than 404 (for example 403 after an RBAC change). It was reported as "not found", so the job submitted an empty inventory as Success and Command removed the certificate.
- fix(inventory): When a store is not found, the empty inventory submission is checked like any other: a submission Command does not accept fails the job, and the `AUDIT store_access` record is written after the submission.
- fix(discovery): A discovery submission that Command does not accept fails the job (`AUDIT store_access ... Outcome=FAILED`) instead of reporting Success.
- fix(inventory): A `K8SNS` store whose namespace does not exist reports `Store not found: Kubernetes namespace ... does not exist` instead of "No certificates found".
- fix(management): A `K8SJKS`/`K8SPKCS12` Add into an existing secret that has no data creates a new keystore in it instead of failing (PKCS12 previously failed with a `NullReferenceException`).
- fix(logging): `K8SJKS` keystore reads that fail with a status other than 404 keep the original stack trace and log the real status.
- fix(logging): The namespace values from `Directories to search` and the `K8SNS` store namespace are escaped in the discovery and inventory warnings and debug lines, like other values from Command.
- fix(management): A `K8SJKS`/`K8SPKCS12` store created by Management (CreateIfMissing, or an Add to a secret that does not exist yet) is written to the first `CertificateDataFieldName` entry that names a field. It was always written to `keystore.jks`/`keystore.pfx`, so the store then inventoried under that name instead of the configured one. An entry that is only an extension (`jks`; `pfx`, `p12`, `pkcs12`; or anything starting with `.`, such as the K8SPKCS12 store type default `.p12`) does not name a field, nor does a name that is not a valid Kubernetes data key, so stores with the default value, or none, still get `keystore.jks`/`keystore.pfx`. An Add whose alias has no `<field>/` prefix goes to the configured field when the secret has it, and otherwise to the secret's first keystore field as before. Fixes [#105](https://github.com/Keyfactor/k8s-orchestrator/issues/105).
- fix(inventory): `K8SJKS`/`K8SPKCS12` read a field whose name equals a `CertificateDataFieldName` entry even when the name contains a dot, for example `app.keystore`. Only the part after the last dot was compared, so such a field was never read and the store inventoried as empty. Fields are now read when they match the discovery rule (the name equals an allowed key or ends with `.<allowed key>`) or the older substring rule; no field that was read before is dropped. Fixes [#126](https://github.com/Keyfactor/k8s-orchestrator/issues/126).
- fix(management): A Management Create (CreateIfMissing) job on a `K8SNS` or `K8SCluster` store no longer fails with `Invalid namespace alias format: ''` / `Invalid cluster alias format: ''`, which Command retried every few minutes. These stores are the namespace or the cluster itself, so nothing is created: a `K8SNS` Create succeeds when the namespace exists and fails with `Store not found: Kubernetes namespace '<name>' does not exist in the cluster` otherwise; a `K8SCluster` Create succeeds when the cluster answers. The orchestrator never creates a namespace. Fixes [#107](https://github.com/Keyfactor/k8s-orchestrator/issues/107).
- fix(logging): A `K8SJKS`/`K8SPKCS12` Add that replaces an alias already in the keystore while the job's Overwrite flag is false now logs a Warning and writes `AUDIT keystore_alias_replaced: StorePath= Namespace= SecretName= Field= Alias= ReplacedThumbprint= NewThumbprint= Overwrite=false JobHistoryId= Outcome=REPLACED`. The alias is still replaced, as in every release since 1.x (1.3.0 deleted the existing alias without reading the flag); `K8SSecret`, `K8STLSSecr` and `K8SNS` refuse such an Add. Select Overwrite in Command to make the replacement explicit. Refs [#106](https://github.com/Keyfactor/k8s-orchestrator/issues/106).
- fix(logging): Successful jobs no longer log these expected conditions as Error or Warning; they are now Debug (GitHub issue [#108](https://github.com/Keyfactor/k8s-orchestrator/issues/108)):
  - `kubeconfig is null or empty` (Error) and `Failed to parse kubeconfig, using empty configuration` (Warning), logged on every job of a store that uses the orchestrator's in-cluster service account. The existing Information line naming the in-cluster identity is kept.
  - `PAM field is empty, skipping PAM resolution`, logged several times per job when no PAM provider is used. A PAM resolution failure is still a Warning.
  - The JKS serializer's `Error loading JKS store` / `Unable to load JKS store ...` lines for a password that does not open the keystore. The handler tries the next store password candidate and reports the outcome itself: a Warning when another candidate opened the keystore, the job failure when none did.
  - `JKS load failed` / `PKCS12 load failed ... falling back to raw X.509 parsing` for a certificate added without a private key, which is the normal path for such a certificate.
  - `Job certificate contents are null or empty` for a Create job, which carries no certificate.

## Features
- feat(logging): Every job (Inventory, Management, Discovery, Reenrollment) now logs a single `Job inputs received from Command:` line at Information level before any processing. It includes all non-secret inputs (job/history IDs, capability, operation type, overwrite, alias, thumbprint, contents format, payload size and detected format (`PKCS12`/`DER_X509`/`PEM`/`PEM_NON_CERT`), store path, client machine, allowlisted store/job properties). Secret-typed fields (`ServerUsername`, `ServerPassword`, `StorePassword`, `PrivateKeyPassword`) and any non-allowlisted property are reduced to `NULL`/`EMPTY`/`PRESENT` (no lengths). Reenrollment `subjectText`/SAN values are not logged (SANs as counts per type). Clear-text values and property/SAN keys are escaped (including control, bidi and zero-width characters, and Unicode spaces in keys) so crafted input cannot forge log fields or reorder the line, and building the line can never fail a job. Failed jobs can now be traced to their target alias even when they fail before store logic runs. See the new Troubleshooting section in the README. ([#114](https://github.com/Keyfactor/k8s-orchestrator/issues/114))
- feat(logging): `K8SJKS`/`K8SPKCS12` inventory and management log a Warning for each secret data field that is read as a keystore only because its name contains an allowed key (for example `keystore-jks` or `jks-checksum`), and not because it equals an allowed key or ends with `.<allowed key>` as discovery requires. Which fields are read is unchanged in this release. **Planned behaviour change:** a future release will read only fields that match the discovery rule. A store that keeps its keystore under a name without such an extension should add that exact field name to `CertificateDataFieldName` now, so it stays in the store's inventory after the change. See `docs/ARCHITECTURE.md`, "Planned: keystore field selection".

## Chores
- chore(deps): Bump `System.Security.Cryptography.Pkcs` 10.0.15 to 10.0.16 (with it, `Microsoft.Bcl.Cryptography` 10.0.16 on net8.0).
- ci: Bump GitHub Actions: `actions/checkout` v6 to v7, `actions/setup-dotnet` v5 to v6, `softprops/action-gh-release` v2 to v3, `actions/labeler` v5 to v7, `actions/github-script` v8 to v9, `codecov/codecov-action` v4 to v7, `actions/dependency-review-action` v4 to v5, `trufflesecurity/trufflehog` v3.93.7 to v3.100.1.
- docs: On Keyfactor Command 26.x, the certificate chain sent with an Add (`IncludeCertChain`) needs a trusted root: the root in a trust bundle, or issuers reachable through AIA URLs. Having the CA certificates in the Command database is no longer enough, as it was on 25.x. Without a trusted root, Command sends the leaf only and the job still succeeds. The README's Requirements section describes the setup.
- docs: Discovery's `Directories to ignore` should stay within 500 characters. Command 26.x passes only the first 500 characters to the orchestrator, without an error, so namespaces past the cut are searched. Command 25.x rejects a value over 512 characters when the job is scheduled.
- test(e2e): Add a documented, parameterised end-to-end lab suite (`docs/e2e-lab-test-plan.md`, `scripts/e2e/`) that drives discovery, approve + inventory, management and scoped-service-account discovery through Command and a Universal Orchestrator, with known issues tracked as expected-fail. Test tooling only; not part of the shipped extension.
- refactor: Remove `KubeCertificateManagerClient.CreateOrUpdateBuddyPass` and the `PasswordResolver` service. Neither was called by any job (password writes were reachable only in the 1.1.1 release candidates). Fixes [#127](https://github.com/Keyfactor/k8s-orchestrator/issues/127).
- chore(build): Add an optional `TEST_FILTER` Makefile variable to run a single test or class, e.g. `make test-unit TEST_FILTER=DiscoveryRegressionTests` or `TEST_FILTER='FullyQualifiedName~Namespace&FullyQualifiedName!~Opaque'`. A bare name means `FullyQualifiedName~<name>`; a value containing `~ = ! & |` is used as a full `dotnet test --filter` expression. It is ANDed with each target's own filter (unit targets still exclude integration tests) and defaults to empty, which leaves every target unchanged. Listed in `make help`.
- ci: Move the Keyfactor bootstrap workflow to `keyfactor/actions` `starter.yml@v5` (triggers aligned with the v5 template). v5 adds codesigning dispatch for release-branch PRs and regenerates the README on PR pushes.

# 2.0.1

## Bug Fixes
- fix(management): `K8SSecret`/`K8STLSSecr` Add jobs no longer report `Success` when the Kubernetes write silently fails ([#91](https://github.com/Keyfactor/k8s-orchestrator/issues/91)). `ManagementBase.HandleAdd` now checks the handler's returned `V1Secret` and fails the job with an actionable message when the write produced no result.
- fix(client): `CreateOrUpdateCertificateStoreSecret` now uses a read-then-branch strategy (matching the JKS/PKCS12 path) instead of a blind create with a free-text `"Conflict"` exception-message match. Existence is checked via a typed 404; a typed `HttpStatusCode.Conflict` on a create race falls back to update; all other `HttpOperationException`s propagate and fail the job instead of being swallowed into a silent `null` return.

# 2.0.0

## Breaking Changes
- refactor(jobs): Monolithic job classes replaced with store-type-specific classes. Each store type (`K8SCert`, `K8SCluster`, `K8SJKS`, `K8SNS`, `K8SPKCS12`, `K8SSecret`, `K8STLSSecr`) now has dedicated `Inventory`, `Management`, and `Discovery` job classes under `Jobs/StoreTypes/<StoreType>/`. The `manifest.json` has been updated accordingly. Any external references to job class namespaces must be updated.
- refactor(jobs): Dead properties removed from `JobBase`: `KubeHost`, `KubeCluster`, `SkipTlsValidation`, `OperationType`, `Overwrite`, `KeyEntry`, `ManagementConfig`, `DiscoveryConfig`, `InventoryConfig`. Any code referencing these properties must be updated.
- refactor(client): Monolithic `KubeClient` split into focused components (`KubeClient`, `SecretOperations`, `CertificateOperations`, `KubeconfigParser`). Direct instantiation of the old client is no longer supported.
- refactor(handlers): Secret operation logic extracted into a handler strategy pattern (`ISecretHandler`, `SecretHandlerFactory`). Store-type-specific logic no longer lives in job base classes.
- refactor(services): Business logic extracted from `JobBase` into dedicated service classes (`StoreConfigurationParser`, `PasswordResolver`, `CertificateChainExtractor`, `JobCertificateParser`, `StorePathResolver`).
- refactor(keystores): `KeystoreManager` class removed. JKS and PKCS12 operations are now handled by `JksSecretHandler` and `Pkcs12SecretHandler` respectively.
- chore(crypto): Remove all usage of `System.Security.Cryptography.X509Certificate2` for certificate store operations. All cryptographic operations now use BouncyCastle exclusively.
- **breaking(inventory): Inventory aliases changed for `K8STLSSecr`, `K8SSecret` and `K8SNS`.** Keyfactor Command keys inventory entries by alias. After upgrading from 1.x, the first 2.0 inventory of an affected store re-keys its entries: the 1.x entries can appear removed and the 2.0 entries added as new. Re-key mapping:
  - `K8STLSSecr` and `K8SSecret`: 1.x alias was the thumbprint of the first (leaf) certificate in the secret, so every certificate of the chain shared that alias. 2.0 alias is the secret name (e.g. `tls-chain`, `opq-pem`), with one entry per secret holding the full chain.
  - `K8SNS`: 1.x alias was `secrets/tls/<secret_name>` / `secrets/opaque/<secret_name>`. 2.0 alias is `tls/<secret_name>` / `opaque/<secret_name>`.
  - Unchanged: `K8SCluster` (`<namespace>/secrets/<tls|opaque>/<secret_name>`), `K8SJKS` and `K8SPKCS12` (`<secret_field_name>/<keystore_alias>`), and `K8SCert` (CSR name).
  - Management (Add/Remove): `K8SNS` still accepts the 1.x `secrets/<type>/<name>` form (the last two alias segments are used). `K8STLSSecr`/`K8SSecret` Management ignores the alias value when selecting the secret (as in 1.x), so a leftover thumbprint alias still works.
  - See `docsource/k8sns.md`, `k8stlssecr.md` and `k8ssecret.md` (Alias Patterns) for the current formats.
- **breaking(validation): Stricter store path handling.** 1.x did not validate namespace or secret names and logged a warning for store paths with more than 4 segments, continuing with the values already configured. 2.0 rejects namespace/secret name components that do not match Kubernetes DNS subdomain rules (`ArgumentException`) and fails resolution for paths with 5 or more segments. Stores that relied on the lenient 1.x behaviour must be corrected.

## Features
- feat(compat): Add `.NET 10` target — extension now ships builds for both `net8.0` and `net10.0`, supporting Keyfactor Command 24.x (net8.0) and 25.x+ (net10.0).
- feat(terraform): Add reusable Terraform modules for all 7 store types to support dev/test cluster provisioning.
- feat(security): Kubernetes secret replace operations now propagate `resourceVersion` to prevent lost-update races under concurrent writes.
- feat(validation): `StorePathResolver` now throws `ArgumentException` on namespace or secret name components that do not conform to Kubernetes DNS subdomain rules, and throws `ConfigurationException` for store paths with 5+ segments, preventing silent misrouting.
- feat(logging): Add `LoggingUtilities` with safe redaction helpers for passwords, private keys, certificates, kubeconfigs, and tokens — sensitive values are never written to logs.
- feat(auth): Add client certificate authentication support (Option 2) — new `generate_client_cert_creds.sh` script, `kubernetes_svc_account_cert_auth.yaml`, and `example_kubeconfig_cert.json`. No plugin code changes required; the underlying Kubernetes C# client already supports `client-certificate-data`/`client-key-data` kubeconfig fields.
- feat(auth): Add in-cluster / pod identity authentication (Option 3) — when the Universal Orchestrator runs as a Kubernetes pod, the extension detects `KUBERNETES_SERVICE_HOST` and calls `KubernetesClientConfiguration.InClusterConfig()` automatically. No kubeconfig is required for that cluster; leave Server Password blank (select "No value" in Command UI). New `keyfactor-orchestrator-deployment.yaml` deployment manifest included.
- feat(audit): Add structured `AUDIT` log entries for `store_access` (STARTED/COMPLETED/FAILED) in Inventory, Management, and Discovery base classes, and `secret_read`, `secret_write`, `secret_delete` in `SecretOperations` — satisfies SOX/SOC2 audit trail requirements.

## Bug Fixes
- fix(inventory): Null reference when secret not found now throws `StoreNotFoundException` instead of propagating as an unhandled null dereference.
- fix(client): `ReadBuddyPass` throws `StoreNotFoundException` on missing password secret rather than returning null.
- fix(chain): `SeparateChain=true` is silently overridden to `false` when `IncludeCertChain=false` — there is no chain to separate.
- fix(client): `config.UseSSL` was read from the Keyfactor framework job configuration but never forwarded to `KubeCertificateManagerClient`. The value is now threaded through all three `InitializeStore` overloads and passed to the client constructor.
- fix(management): `HandleRemove` now returns `OrchestratorJobStatusJobResult.Warning` (not `Success`) when the target secret does not exist, so Command job history correctly distinguishes "no-op" from a successful removal.
- fix(handlers): `JksSecretHandler`, `Pkcs12SecretHandler`, and `CertificateSecretHandler` now catch typed `HttpOperationException` with `HttpStatusCode.NotFound` instead of string-matching `ex.Message.Contains("NotFound")`, closing a detection gap for non-English error messages.
- fix(security): `LoggingUtilities.RedactKubeconfig` validates JSON structure before applying the label; non-JSON input returns `***POSSIBLY_MALFORMED_CREDENTIAL*** (length: N)` instead of silently leaking content.
- fix(security): `KubeconfigParser.CheckTlsVerifyOverride` promotes TLS-skip notification from `LogWarning` to `LogError` with a `SECURITY_CONFIG_OVERRIDE` structured field, ensuring the override is visible in SOC2 audit log streams.
- fix(security): Remove `GetPasswordCorrelationId` — SHA-256 hashing of low-entropy passwords is reversible via dictionary attack and provides no audit value. All call sites already have `RedactPassword` in place.
- fix(scripts): `get_service_account_creds.sh` and `create_service_account.sh` now use direct `kubectl … -o jsonpath='{.data.token}'` queries instead of fragile `grep`/`awk` pipelines, fixing silent failures on Kubernetes v1.22+ clusters where service accounts no longer receive auto-created token Secrets.

## Chores
- chore(tests): Add `CachedCertificateProvider` for thread-safe certificate reuse across tests, reducing test suite runtime significantly.
- chore(docs): Add `docs/ARCHITECTURE.md` documenting layer architecture, data flow, design patterns, and authentication model.
- chore(docs): Update compatibility section to include Command 24.x and 25.x and net8.0/net10.0 build matrix.
- chore(docs): Rewrite `scripts/kubernetes/README.md` to document all three authentication options (SA token, client certificate, in-cluster) with a comparison table, setup scripts, example kubeconfigs, and Command UI instructions.
- chore(security): Credential fields (`ServerPassword`, `KubeSvcCreds`) are zeroed out in `JobBase` immediately after the Kubernetes client is constructed — credentials are not held in memory longer than necessary.
- chore(security): PAM credential resolution outcome promoted from `LogTrace` to `LogInformation` with SUCCESS/EMPTY_OR_FAILED outcome tags for SOC2 visibility.

# 1.3.0

## Features
- feat(storetypes): `K8SCert` supports inventory of all signed K8S cluster CSRs.
- feat(crypto): Replace `X509Certificate2` with BouncyCastle for all cryptographic operations, improving cross-platform compatibility.
- feat(crypto): Add `CertificateUtilities` class with comprehensive certificate parsing, key extraction, and format detection.
- feat(crypto): Support for all key types: `RSA (1024-8192 bit), ECDSA (P-256, P-384, P-521), DSA (1024, 2048 bit), Ed25519, Ed448`.

## Bug Fixes
- fix(client): Fix null reference issues in kubeconfig parsing when optional fields are missing.
- fix(inventory): Initialize logger before all other operations to ensure proper error reporting.
- fix(management): Fix alias parsing for `K8SNS` and `K8SCluster` store-types when alias contains multiple path segments.
- fix(management): Add `IncludeCertChain` at base job level, and include in management jobs.
- fix(management): `K8SPKCS12` and `K8SJKS` respect `IncludeCertChain` flag.
- fix(management): "Create if missing" jobs (`CertStoreOperationType.Create`) no longer fail with "Unknown operation type: Create". `Create` is now routed identically to `Add`.
- fix(management): `K8SJKS` and `K8SPKCS12` `CreateEmptyStore` now uses the buddy-secret password when one is configured, instead of always using an empty password.
- fix(management): `K8SJKS` and `K8SPKCS12` alias routing now correctly interprets the `<fieldName>/<certAlias>` format. Previously, `HandleAdd` and `HandleRemove` always wrote to the first existing field in the secret and passed the full alias string (e.g. `mystore.jks/default`) to the keystore serializer; now the field name selects the target K8S secret field and only the short cert alias is used inside the JKS/PKCS12 file.

## Chores:
- chore(tests): Add comprehensive unit test suite covering all store types and cryptographic operations.
- chore(tests): Add integration test suite validating end-to-end operations against live Kubernetes clusters.
- chore(tests): Add alias routing regression tests (`AliasRoutingRegressionTests`) with 8 unit tests covering JKS and PKCS12 field-selection and certAlias correctness.
- chore(tests): Add 4 integration tests each to `K8SJKSStoreIntegrationTests` and `K8SPKCS12StoreIntegrationTests` validating end-to-end `<fieldName>/<certAlias>` alias routing (field written to, cert alias inside keystore, inventory alias format, and remove from named field).
- chore(tests): Add unit tests for all three constructors of `JkSisPkcs12Exception`, `InvalidK8SSecretException`, and `StoreNotFoundException` (previously at 0% line coverage).
- chore(tests): Add 10 unit tests for `CertificateChainExtractor` covering null/empty inputs, DER fallback, invalid data, and `ca.crt` chain handling (coverage: 75% → 98.9%).
- chore(tests): Add 26 no-network unit tests for `CertificateSecretHandler`, `ClusterSecretHandler`, and `NamespaceSecretHandler` covering property assertions, `NotSupportedException` throws, and alias-parsing `ArgumentException` paths (coverage: ~69–78% → ~82–89%).
- chore(ci): Add GitHub Actions workflows for unit tests, integration tests, code quality, and security scanning.
- chore(ci): Add CodeQL, dependency review, SBOM generation, and license compliance workflows.
- chore(ci): Add PR quality gate with semantic versioning validation and auto-labeling.
- chore(docs): Document supported key types for all store types.
- chore(util): Add verbose logging to PAM credential resolver.
- chore(refactor): Remove dead code from `JobBase` — unused static arrays, dead properties, unused `WarningJob()`, `HasPrivateKey()`, and `CertChainSeparator`.
- chore(refactor): Remove unreachable branches from `KubeClient.GetKubeClient()` — the `else if (k8SConfiguration == null)` and file-path fallback branches were provably dead because `KubeconfigParser.Parse()` always throws on failure rather than returning null. Cyclomatic complexity reduced from 14 to 6, CRAP score from 137 to 26.8.
- chore(refactor): Simplify JKS serializer `CreateOrUpdateJks` — extract `LoadExistingJksStore()`, `LoadNewCertificate()`, `SaveJksStore()`, `PasswordToChars()` helpers. CRAP score reduced from 60 to 16.
- chore(refactor): Simplify PKCS12 serializer `CreateOrUpdatePkcs12` — same helper extraction pattern. CRAP score reduced from 36 to 16.
- chore(refactor): Simplify `GetStorePath()` in `JobBase` — extract `DeriveSecretType()` and `NormalizeSecretTypeForPath()` helpers, make method private.

# 1.2.2

## Bug Fixes
- fix(storetypes): `K8SJKS` and `K8SPKCS12` storetypes using a separate `k8s` secret for store password does not crash
on missing or invalid secret field name. 
- fix(storetypes): `K8SJKS` where JKS files created using Keytool v20+ will be recognized as JKS files.
- fix(storetypes): `K8SJKS` and `K8SPKCS12` store/buddy passwords ending with a `\n` character will be trimmed to not include the newline.
- fix(storetypes): All store-types now support `IncludeCertChain` parameter. This defaults to `true`.
- fix(storetypes): `K8STLSSECR` and `K8SSecret` support `SeparateChain` property. This defaults to `false`.

## Chores:
- chore(docs): Update documentation format
- chore(deps): Bump `BouncyCastle.Cryptography` to `v2.6.2`. 

# 1.2.1

## Bug Fixes
- fix(management): `K8SNS` management jobs handle `storepath` parsed length is less than expected.

# 1.2.0

## Features
- feat(client): Retry interrupted connections to k8s cluster. 

# 1.1.3

## Bug Fixes
- fix(client): Provide useful error message when credentials are empty and/or invalid format.
- fix(base): Prevent uninitialized client reference in `JobBase`.

## Chores:
- chore(deps): Bump `Keyfactor.Logging` to `v1.1.2`.
- chore(deps): Bump `Keyfactor.PKI` to `v5.5.0`.

# 1.1.2

## Bug Fixes
- fix(management): Management jobs for `K8STLSSecret` and `K8SSecret` types handle ECC keys.
- fix(manifest): Update store-type definitions to include params `IncludeCertChain` and `SeparateChain`
- fix(docs): Update screenshots for `K8SCluster` and `K8SNS` store types custom fields.
- fix(client): Handle skip TLS flag when passed to a job.

# 1.1.1

## Features
- feat(storetypes): `K8SPKCS12` store type added to support PKCS12, .P12, PFX, files in K8S `opaque` secrets.
- feat(storetypes): `K8SJKS` store type added to support JKS files in K8S `opaque` secrets.
- feat(storetypes): `K8SCLUSTER` store type added to support PEM files in K8S `opaque` and `tls` secrets for an entire cluster as a single store.
- feat(storetypes): `K8SNS` store type added to support PEM files in K8S `opaque` and `tls` secrets for a single namespace as a single store.
- feat(discovery): Support added for: `K8SNS`, `K8SPKCS12`, `K8SJKS` store types.
- feat(management): Support added for:,`K8SCLUSTER`, `K8SNS`, `K8SPKCS12`, `K8SJKS` store types.
- feat(inventory): Support added for: `K8SCLUSTER`, `K8SNS`, `K8SPKCS12`, `K8SJKS` store types.

# 1.0.6

## Bug Fixes
- fix(base): If unable to convert to x509Certificate2 object then just use raw bytes from job.
- fix(client): Replace remaining "private_keys" refs to "tls.key"
- fix(management): Private keys coming from Keyfactor command are not stored unencrypted in secrets.
- fix(management): Remove check for cert bytes in HandleTlsSecret
- fix(management): Condition for handling "create_store" includes check of PEM and alias.

## Other Changes
- chore(scripts): Add script to stand up Hashicorp Vault CA and create some certs then push them into K8S secrets.

# 1.0.4

## Bug Fixes
- fix(management): Opaque secrets now manage tls.crt and tls.key rather than `certificates` and `private_keys`. 
Only a single cert and key are supported.

# 1.0.3

## Bug Fixes
- fix(base): Add additional logic extracting private keys
- fix(base): Verbose logging.
- fix(client): Discovery locations now include cluster name.
- fix(discovery): StorePath now includes cluster name from kubeconfig credentials.
- fix(management): When creating `X509Certificate2` include flag to allow export.
- fix(scripts): Fixed k8s service account scripts to default to index 0 and added notes about assumption.

## Other Changes
- chore(docs): Added docs about `StorePath`

# 1.0.2

## Bug Fixes
- fix(base): Add support for empty or null `ServerUsername` and default to `kubeconfig`
- fix(base): Throw configuration exception if `ServerPassword` is null or empty.
- fix(client): Init kf logger properly.
- fix(client): Remove will search all secret keys to check for cert rather than just managed keys.
- fix(discovery): Remove duplicate locations from results and print out discovered locations in the message.
- fix(discovery): Lists all namespaces and then checks if namespace is in the "Directories to search" parameter rather than filter by API call.
- fix(discovery): Now checks the storetype passed to determine what K8S secret type to import when checking secret keys.
- fix(inventory): Added more logging
- fix(inventory): When secret is not found on K8S inventory is assumed empty.
- fix(management): Add support for `createStore`
- fix(management): Enable use of "create store" tick box, which triggers an empty management job.
- fix(manifest): Capability names match docs
- fix(store-types): Update store types to require server and remove `KubeSvcCreds` field.


## Other Changes
- chore(docs): Removed KubeSvcCreds reference from PAM stub.

# 1.0.1

## Bug Fixes
- fix(base): Parse `KubeNamespace` and `KubeSecretName` from storepath if contains `/`
- fix(inventory): Allowing for secret key tls.crt and tls.key for `Opaque` secret types.
- fix(inventory): Returned certs list now returns list of certs.

## Other Changes
- chore(docs): Remove references to `KubeSvcCreds` field, and instead force `Needs Server` which implicitly adds fields 
for `ServerUsername` and `ServerPassword`

# 1.0.0
- Initial release


