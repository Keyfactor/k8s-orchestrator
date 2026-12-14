# 2.1.0

Before upgrading, see [Upgrading from 2.0.x](README.md#upgrading-from-20x) in the README.

## Behaviour Changes
- fix(discovery): `Opaque` secrets (`K8SSecret`, `K8SJKS`, `K8SPKCS12`) are discovered only when they hold an allowed data key (the store type defaults plus `File name patterns to match`). Add keystore field names that have no extension to `File name patterns to match`. Fixes [#101](https://github.com/Keyfactor/k8s-orchestrator/issues/101).
- fix(discovery): `K8SNS` discovery returns one `<cluster>/namespace/<namespace>` store per namespace again, as in 1.x, instead of one location per secret that could not be added as a store. Fixes [#102](https://github.com/Keyfactor/k8s-orchestrator/issues/102).
- fix(inventory): `K8SCluster` skips namespaces where the service account cannot list secrets (HTTP 403) and completes with a Warning naming them, instead of failing the job. If the remaining namespaces hold no certificates, the job fails without submitting, so Command keeps the store's existing inventory.
- fix(inventory): `K8SCluster`/`K8SNS` complete with a Warning naming secrets that could not be read, instead of leaving them out silently. If nothing else was found, the job fails without submitting, so Command does not remove certificates it could not see.
- fix(inventory): `K8STLSSecr`/`K8SSecret` fail when the store secret cannot be read for any reason other than "not found" (for example 403), instead of submitting an empty inventory as Success.
- fix(inventory): A missing `StorePasswordPath` secret no longer reports "store not found", which emptied the keystore in Command. The store password from Command is used with a Warning; without one, the job fails.
- fix(inventory): `K8SJKS`/`K8SPKCS12` report the private-key flag per alias, and `K8SJKS` now inventories trusted-certificate-only entries. Existing stores can show changed flags or extra rows.
- fix(audit): All `AUDIT` records use one logger, `Keyfactor.Extensions.Orchestrator.K8S.Audit`. Update logging rules that matched the previous class-based logger names. See the README.

## Bug Fixes
- fix(discovery): Discovery no longer returns 0 stores when `Directories to search` is set (for example `all`). Entries are trimmed, case-insensitive, and may be separated by `,` or `;`.
- fix(discovery): `Directories to ignore` is honoured, and ignored namespaces are never listed, so a service account without access to `kube-system` no longer fails discovery. Fixes [#100](https://github.com/Keyfactor/k8s-orchestrator/issues/100).
- fix(discovery): `kubernetes.io/tls` secrets with `tls.crt` but no `tls.key` are discovered and inventoried as `K8STLSSecr` stores, without a private key.
- fix(inventory): Secrets that hold only a private key or other non-certificate data no longer fail inventory with a Base-64 error or flood the log with warnings. An empty store reports `No certificates found in store '<path>'`, as in 1.3.0. This was a regression in 2.0.0.
- fix(inventory): A `CERTIFICATE` PEM block that is not a real certificate, such as a placeholder, is skipped instead of failing with a `NullReferenceException`.
- fix(inventory): `K8SJKS`/`K8SPKCS12` pick the keystore password so that a keystore that opened on 1.3.0 or 2.0.x keeps opening. The configured Kubernetes password source is tried first, then the store password from Command. A Warning and an `AUDIT store_password_fallback` record are written when a later candidate is used. See the README.
- fix(inventory): `K8SJKS`/`K8SPKCS12` no longer try to read the configured password field (for example `PfxPassword`) as a keystore. Keystore fields are matched case-insensitively and may contain dots (`app.keystore`). Fixes [#126](https://github.com/Keyfactor/k8s-orchestrator/issues/126).
- fix(inventory): A `K8SNS` store for a namespace literally named `all` no longer inventories the whole cluster, and a `K8SNS` store whose namespace does not exist reports `Store not found`.
- fix(inventory): An inventory or discovery submission that Command does not accept fails the job instead of reporting Success.
- fix(inventory): `K8SPKCS12` inventory of an empty secret fails with a clear message, and a 403 is no longer logged as "not found".
- perf(inventory): `K8SCluster`/`K8SNS` inventory and discovery make one API call per namespace instead of one per secret, and process one namespace at a time to limit memory use. Refs [#104](https://github.com/Keyfactor/k8s-orchestrator/issues/104).
- fix(management): A Create job on a `K8SNS` or `K8SCluster` store no longer fails with `Invalid namespace alias format`. It succeeds when the namespace or cluster exists; the orchestrator never creates one. Fixes [#107](https://github.com/Keyfactor/k8s-orchestrator/issues/107).
- fix(management): An Add of a PKCS12/PFX that cannot be decrypted or loaded fails with an actionable message (missing or wrong password, corrupted file, or private key with no matching certificate) instead of "does not appear to be a valid PKCS12, DER, or PEM certificate". Fixes [#113](https://github.com/Keyfactor/k8s-orchestrator/issues/113).
- fix(management): New `K8SJKS`/`K8SPKCS12` stores are written to the first configured `CertificateDataFieldName` entry instead of always `keystore.jks`/`keystore.pfx`. Fixes [#105](https://github.com/Keyfactor/k8s-orchestrator/issues/105).
- fix(management): A `K8SJKS`/`K8SPKCS12` Add into an existing secret with no data creates a new keystore instead of failing.
- fix(management): A `K8SJKS`/`K8SPKCS12` Add that replaces an existing alias while Overwrite is off logs a Warning and an `AUDIT keystore_alias_replaced` record. The alias is still replaced, as in earlier releases. Refs [#106](https://github.com/Keyfactor/k8s-orchestrator/issues/106).
- fix(audit): `AUDIT` records for secret reads, writes, deletes and lists now carry the Command `JobHistoryId` and an `Outcome`, are written after the call, and cover `K8SJKS`/`K8SPKCS12` reads and certificate writes that previously left no record. The closing `store_access` record reports `FAILED`/`WARNING` when the job does, and discovery writes a `discovery_scope` record.
- fix(logging): Expected conditions on successful jobs are logged at Debug instead of Error or Warning, such as the in-cluster kubeconfig message, an empty PAM field, a keystore password that does not open a keystore, and a certificate added without a private key. Fixes [#108](https://github.com/Keyfactor/k8s-orchestrator/issues/108).
- fix(logging): Values from Command or the cluster are escaped in audit and diagnostic log lines.

## Features
- feat(logging): Every job logs one `Job inputs received from Command:` line at Information level with its non-secret inputs. Secret fields are reduced to `NULL`, `EMPTY` or `PRESENT`. See Troubleshooting in the README. ([#114](https://github.com/Keyfactor/k8s-orchestrator/issues/114))
- feat(logging): `K8SJKS`/`K8SPKCS12` log a Warning for each field read as a keystore only because its name contains an allowed key (for example `keystore-jks`). **Planned behaviour change:** a future release will read only fields that equal an allowed key or end with `.<allowed key>`. Add exact field names to `CertificateDataFieldName` now to keep them in inventory. See `docs/ARCHITECTURE.md`, "Planned: keystore field selection".

## Chores
- docs: Add an "Upgrading from 2.0.x" section to the README.
- docs: On Keyfactor Command 26.x, `IncludeCertChain` needs a trusted root (a trust bundle, or issuers reachable through AIA URLs). Without one, Command sends the leaf only and the job still succeeds. See Requirements in the README.
- docs: Keep `Directories to ignore` under 500 characters. Command 26.x truncates longer values without an error, so namespaces past the cut are searched.
- refactor: Remove the unused `CreateOrUpdateBuddyPass` and `PasswordResolver`. Fixes [#127](https://github.com/Keyfactor/k8s-orchestrator/issues/127).
- chore(deps): Bump `System.Security.Cryptography.Pkcs` to 10.0.16.
- chore(build): Add an optional `TEST_FILTER` Makefile variable to run a single test or class, for example `make test-unit TEST_FILTER=DiscoveryRegressionTests`.
- ci: Update GitHub Actions and move the Keyfactor bootstrap workflow to `starter.yml@v5`.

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
- **breaking(inventory): Inventory aliases changed for `K8STLSSecr`, `K8SSecret` and `K8SNS`.** Command keys inventory entries by alias, so after upgrading from 1.x the first 2.0 inventory of these stores shows the old entries removed and new ones added.
  - `K8STLSSecr`/`K8SSecret`: the alias was the leaf certificate's thumbprint; it is now the secret name, with one entry per secret holding the full chain.
  - `K8SNS`: `secrets/tls/<name>` and `secrets/opaque/<name>` became `tls/<name>` and `opaque/<name>`. Management still accepts the 1.x form.
  - `K8SCluster`, `K8SJKS`, `K8SPKCS12` and `K8SCert` aliases are unchanged. See the Alias Patterns section of each store type's documentation.
- **breaking(validation): Stricter store path handling.** 1.x accepted any namespace or secret name and only warned about store paths with more than 4 segments. 2.0 rejects names that are not valid Kubernetes DNS subdomains and paths with 5 or more segments. Correct any store that relied on the lenient 1.x behaviour.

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


