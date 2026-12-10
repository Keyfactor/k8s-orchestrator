## Overview

The Kubernetes Orchestrator allows for the remote management of certificate stores defined in a Kubernetes cluster.
The following types of Kubernetes resources are supported: Kubernetes secrets of type `kubernetes.io/tls` or `Opaque`, and
Kubernetes certificates of type `certificates.k8s.io/v1`.

The certificate store types that can be managed in the current version are:
- `K8SCert` - Kubernetes certificates of type `certificates.k8s.io/v1`
- `K8SSecret` - Kubernetes secrets of type `Opaque`
- `K8STLSSecr` - Kubernetes secrets of type `kubernetes.io/tls`
- `K8SCluster` - This allows for a single store to manage a Kubernetes cluster's secrets of type `Opaque` and `kubernetes.io/tls`.
  This can be thought of as a container of `K8SSecret` and `K8STLSSecr` stores across all Kubernetes namespaces.
- `K8SNS` - This allows for a single store to manage a Kubernetes namespace's secrets of type `Opaque` and `kubernetes.io/tls`.
  This can be thought of as a container of `K8SSecret` and `K8STLSSecr` stores for a single Kubernetes namespace.
- `K8SJKS` - Kubernetes secrets of type `Opaque` that contain one or more Java Keystore(s). These cannot be managed at the
  cluster or namespace level as they should all require unique credentials.
- `K8SPKCS12` - Kubernetes secrets of type `Opaque` that contain one or more PKCS12(s). These cannot be managed at the
  cluster or namespace level as they should all require unique credentials.

This orchestrator extension makes use of the Kubernetes API by using a service account
to communicate remotely with certificate stores. The service account must have the correct permissions
in order to perform the desired operations.  For more information on the required permissions, see the
[service account setup guide](#service-account-setup).

## Supported Key Types

The Kubernetes Orchestrator Extension supports certificates with the following key algorithms across all store types:

| Key Type | Sizes/Curves | Supported |
|----------|--------------|-----------|
| RSA | 1024, 2048, 4096, 8192 bit | Yes |
| ECDSA | P-256 (secp256r1), P-384 (secp384r1), P-521 (secp521r1) | Yes |
| DSA | 1024, 2048 bit | Yes |
| Ed25519 | - | Yes |
| Ed448 | - | Yes |

**Note:** DSA 2048-bit keys use FIPS 186-3/4 compliant generation with SHA-256. Edwards curve keys (Ed25519/Ed448) are fully supported for all store types including JKS and PKCS12.

## Requirements

### Kubernetes API Access

This orchestrator extension communicates with the Kubernetes API using credentials supplied as a `kubeconfig` JSON
object. Two authentication methods are supported — choose either based on your environment and security requirements.

The kubeconfig can be provided to the extension in one of two ways:
- As a raw JSON file that contains the credentials
- As a base64 encoded string that contains the credentials

In both cases set **Server Username** to `kubeconfig` and **Server Password** to the kubeconfig content.

#### Option 1: Service Account Token

A long-lived bearer token stored in a `kubernetes.io/service-account-token` Kubernetes Secret.
Simple to set up; the token does not expire unless manually rotated.

> **Note:** Since Kubernetes v1.22, service accounts no longer receive a token Secret automatically.
> The setup script and YAML provided below create the Secret explicitly — do not skip this step.

#### Option 2: Client Certificate

An X.509 client certificate and private key signed by the cluster CA. The certificate CN is used as the
Kubernetes user identity for RBAC — no ServiceAccount object is required. Certificates carry a defined
expiry (typically 1 year, set by cluster CA policy) and can be renewed through Keyfactor.

#### Option 3: In-Cluster / Pod Identity

When the Universal Orchestrator runs as a pod inside the cluster it is managing, it can authenticate using
the **projected service account token** that kubelet mounts automatically. The token is rotated every hour
with no intervention required, and no credentials are stored in Keyfactor Command for that cluster.
Leave **Server Password blank** (select "No value" in the Command UI) for stores in the UO's own cluster.

> **Scope:** This option only covers the cluster the UO pod runs in. Additional clusters are still
> configured via a kubeconfig (Options 1 or 2) in the Server Password field.

#### Setup

For full setup instructions, scripts, example kubeconfig files, and the UO deployment manifest for all
three authentication methods, see the [service account setup guide](./scripts/kubernetes/README.md).

### Certificate chains on Keyfactor Command 26.x: trust bundle required

The extension does not build certificate chains itself. A store with `IncludeCertChain` set writes the chain that
Keyfactor Command sends with the certificate:
- for `K8SSecret`, `K8STLSSecr`, `K8SNS` and `K8SCluster`, the intermediate and root certificates go into `tls.crt`
  (or into `ca.crt` with `SeparateChain`);
- for `K8SJKS` and `K8SPKCS12`, they go into the chain of the keystore entry.

Keyfactor Command 26.x sends that chain only when it can build it up to a **trusted** root. The root counts as trusted
when it is in a **trust bundle**, or when Command can fetch the issuer certificates from the certificates' AIA
(Authority Information Access) URLs. Having the intermediate and root certificates in the Command database is not
enough on 26.x, although it was on 25.x.

When Command cannot build the chain:
- it sends the leaf certificate only, and the job still succeeds, so the secret or keystore holds just the leaf;
- Command logs `Unable to build certificate chain. Processing will continue as though there is not one`.

**On Keyfactor Command 26.x, add the root certificate of every CA whose certificates you deploy with their chain to a
trust bundle.** On Command 26.2.2 the trust bundle did not need to be assigned to the certificate store.

To check a certificate before you deploy it, download it from Command with its chain included. If the download fails
with "Chain could not be built", an Add of that certificate carries the leaf only.

## Terraform Modules

Reusable Terraform modules are available for all store types using the [Keyfactor Terraform Provider](https://registry.terraform.io/providers/keyfactor-pub/keyfactor/latest). See the [terraform/](./terraform/) directory for modules, examples, and documentation.

## Discovery

**NOTE:** To use discovery jobs, you must have the store type created in Keyfactor Command and the `needs_server` 
checkbox *MUST* be checked, if you do not select `needs_server` you will not be able to provide credentials to the 
discovery job and it will fail.

The Kubernetes Orchestrator Extension supports certificate discovery jobs.  This allows you to populate the certificate stores with existing certificates.  To run a discovery job, follow these steps:
1. Click on the "Locations > Certificate Stores" menu item.
2. Click the "Discover" tab.
3. Click the "Schedule" button.
4. Configure the job based on storetype. **Note** the "Server Username" field must be set to `kubeconfig` and the "Server Password" field is the `kubeconfig` formatted JSON file containing the service account credentials.  See the "Service Account Setup" section earlier in this README for more information on setting up a service account.
   ![discover_schedule_start.png](./docs/screenshots/discovery/discover_schedule_start.png)
   ![discover_schedule_config.png](./docs/screenshots/discovery/discover_schedule_config.png)
   ![discover_server_username.png](./docs/screenshots/discovery/discover_server_username.png)
   ![discover_server_password.png](./docs/screenshots/discovery/discover_server_password.png)
5. Click the "Save" button and wait for the Orchestrator to run the job. This may take some time depending on the number of certificates in the store and the Orchestrator's check-in schedule.

**Keep `Directories to ignore` at 500 characters or fewer** (commas included):
- **Keyfactor Command 26.x** accepts a longer value but passes only the first 500 characters to the orchestrator, and
  drops the rest without an error. The namespaces after the cut are searched. If the service account may not list
  secrets in one of them, the discovery job fails with `Forbidden`.
- **Keyfactor Command 25.x** stores at most 512 characters. Scheduling a job with a longer value fails with "Keyfactor
  encountered an error processing the request".

To exclude many namespaces, name the namespaces to search in `Directories to search` instead of using `all` with a long
ignore list, or split the discovery into several jobs. On 25.x, `Directories to search` is also stored in at most 512
characters; its limit on 26.x has not been measured.

## Upgrading from 2.0.x

The store type definitions are unchanged, so nothing needs to change in Keyfactor Command. Some job results,
discovery results and log output differ after the upgrade:

- **Inventory can end in Warning or Failure where 2.0.x reported Success.** 2.0.x submitted an empty or partial
  inventory in these cases, and Command could remove certificates from the store. Review alerting on job status.
  - `K8SCluster` skips namespaces where the service account may not list secrets, and completes with a Warning that
    names them.
  - `K8SCluster`/`K8SNS` complete with a Warning that names secrets that could not be read.
  - `K8STLSSecr`/`K8SSecret` fail when reading the store secret fails with anything other than 404, such as a 403.
  - `K8SJKS`/`K8SPKCS12` fail when the `StorePasswordPath` secret is missing and Command supplied no store password.
- **Discovery returns different stores.** `Opaque` discovery (`K8SSecret`, `K8SJKS`, `K8SPKCS12`) returns only
  secrets that hold an allowed data key; add keystore field names without an extension to `File name patterns to
  match`. `K8SNS` discovery returns one `<cluster>/namespace/<namespace>` store per namespace, as in 1.x. The
  per-secret `K8SNS` locations 2.0.x discovered cannot be added as stores.
- **`K8SJKS`/`K8SPKCS12` inventory rows can change.** The private-key flag is set per alias, and JKS
  trusted-certificate entries are now inventoried, so existing stores may show changed flags or extra rows.
- **Keystore passwords are chosen in a fixed order** (see the `K8SJKS` and `K8SPKCS12` store type sections). A
  keystore that opened on 2.0.x still opens. When it opens with a password other than the first candidate, the job
  logs a Warning and writes an `AUDIT store_password_fallback` record; correct the store configuration so the
  configured password is the one that works.
- **All `AUDIT` records use the `Keyfactor.Extensions.Orchestrator.K8S.Audit` logger.** Logging rules that matched
  them by class name no longer do. See [Audit log records](#audit-log-records).
- **Log levels change.** Expected conditions on successful jobs, such as the in-cluster kubeconfig message and empty
  PAM fields, are now Debug. A new Warning names each keystore field that is read only because its name contains an
  allowed key; a future release will stop reading such fields, so add their exact names to
  `CertificateDataFieldName`.

## Troubleshooting

### Job inputs log line

At the start of every job (Inventory, Management, Discovery, Reenrollment) the extension logs one `Information` line describing everything Keyfactor Command sent, so a failed job can be diagnosed from the orchestrator log alone:

```
Job inputs received from Command: JobId=... JobHistoryId=... Capability='CertStores.K8SNS.Management' ... OperationType=Add Overwrite=False ... Alias='tls/my-secret' Thumbprint=NULL ContentsFormat='0' Contents={base64Len=7512, bytes=5633, looksLike=PKCS12} PrivateKeyPassword=PRESENT ...
```

- `Contents` gives the payload size and a structural guess (`PKCS12`, `DER_X509`, `PEM` for a certificate PEM, `PEM_NON_CERT` for other PEM such as a bare key). Certificate contents are never logged.
- Secret fields (`ServerUsername`, `ServerPassword`, `StorePassword`, `PrivateKeyPassword`) are only logged as `NULL`, `EMPTY` or `PRESENT`; their values and lengths are never logged. Store and job properties are printed in clear only if they're known non-secret fields; any other property (including reenrollment `subjectText`/`SANs`, which can contain personal data) is presence-only, and reenrollment SANs are reduced to a count per SAN type.
- Values printed in clear are single-quoted, with `\`, `'`, control, bidi and zero-width characters escaped (as `\uXXXX`); property keys also escape spaces, `=`, `,`, `{` and `}`.
- A certificate deployed **with** its private key normally arrives as `looksLike=PKCS12` with `PrivateKeyPassword=PRESENT`. A deployment **without** a private key arrives as `looksLike=DER_X509` with `PrivateKeyPassword=NULL` (or `EMPTY`); either is expected for a key-less deployment.

### Audit log records

Secret access is logged at `Information` level as single-line `AUDIT` records, all written to one logger named `Keyfactor.Extensions.Orchestrator.K8S.Audit`. Every record carries the Keyfactor Command `JobHistoryId` of the job that made the call, so records from jobs that run at the same time can be told apart and correlated with Command:

- `AUDIT store_access: JobType=... Capability=... StorePath=... Namespace=... SecretName=... JobHistoryId=... Outcome=...` at the start and end of every Inventory, Management and Discovery job. `Outcome` is `STARTED`, then `COMPLETED`, `WARNING` or `FAILED`, matching the result reported to Command. A job that fails while it is being initialized (for example an unusable kubeconfig), before any secret is accessed, writes only the `FAILED` record.
- `AUDIT secret_read: SecretName=... Namespace=... Found=... JobHistoryId=... Outcome=...`, `AUDIT secret_write: Operation=CREATE|UPDATE SecretName=... Namespace=... JobHistoryId=... Outcome=...` and `AUDIT secret_delete: SecretName=... Namespace=... JobHistoryId=... Outcome=...` for each secret read, written or deleted, for every store type (including the `K8SJKS`/`K8SPKCS12` keystore secret and a buddy password secret).
- `AUDIT secret_list: Namespace=... Count=... JobHistoryId=... Outcome=...` for each list call on a namespace's secrets (`K8SCluster`/`K8SNS` inventory and discovery). A list returns the data of every secret in the namespace, so it is recorded like a read.
- `K8SCluster`/`K8SNS` inventory also writes one `AUDIT secret_read: ... Source=LIST ...` record for each secret it inventories from a list response.
- `AUDIT store_password_fallback: StorePath=... Namespace=... SecretName=... Configured=... Used=... Reason=... JobHistoryId=... Outcome=FALLBACK` is written when a `K8SJKS`/`K8SPKCS12` keystore is opened, or written, with a password other than the configured one.
  - `Reason` is one of: `WRONG_PASSWORD` (the configured password did not open the keystore), `PASSWORD_SECRET_NOT_FOUND`, `PASSWORD_FIELD_MISSING`, `PASSWORD_FIELD_EMPTY`, or `EXISTING_KEYSTORE_NOT_OPENED` (an Add created a new keystore field, and no store password opens the keystore already in the secret, so the new field gets the first one and the secret holds keystores with different passwords; a Warning is logged too).
  - `Configured` and `Used` are source labels, never a password: `StorePasswordPath(<namespace>/<name>).<field>`, `KeystoreSecret.<field>` or `CommandStorePassword`.
  - The job still reports success to Command, so this record is the trace that, for example, a rotated password source did not take effect.
- `AUDIT keystore_alias_replaced: StorePath=... Namespace=... SecretName=... Field=... Alias=... ReplacedThumbprint=... NewThumbprint=... Overwrite=false JobHistoryId=... Outcome=REPLACED` is written when a `K8SJKS`/`K8SPKCS12` Add replaced an alias that was already in the keystore although the job's Overwrite flag was false. The job reports success; the record shows that a certificate was replaced without Overwrite being selected.
- `AUDIT discovery_scope: JobHistoryId=... Namespaces=... Ignored=...` once a discovery job has resolved which namespaces to search, before any secret is listed (a job that fails before that, e.g. on invalid settings, has only its `store_access` records), because the `store_access` record of a discovery job carries the default namespace rather than the namespaces searched.

Records are written after the Kubernetes API call returns. `Outcome` is `SUCCESS`, `NOT_FOUND` (a read of a secret that does not exist), or `FAILED:<HTTP status>` / `FAILED:<error type>` for a call that failed, so a denied or failed attempt is recorded and never looks like a completed change. A create, update or delete (`secret_write`, `secret_delete`) also writes a record with `Outcome=STARTED` immediately before the call, so a change that reached the cluster is on record even if the orchestrator stops before the outcome record is written. A `STARTED` record with no outcome record after it for the same job means the result of that change is unknown. A call that is retried after a connection error leaves one record per attempt. Field values are escaped as described for the `Job inputs` line, so a value cannot inject another field or record.

The extension writes these records; whether they are kept is decided by the Universal Orchestrator's logging configuration:

- The `Keyfactor.Extensions.Orchestrator.K8S.Audit` logger must stay enabled at `Info`. A logging rule that raises the level of this logger, or of all loggers, to `Warn` or above drops every audit record, with no other sign that it happened.
- All audit records share that one logger name, so they can be kept at `Info` and sent to a separately retained target whatever level the rest of the extension logs at. For example, in the orchestrator's NLog configuration:

  ```xml
  <targets>
    <target name="k8sAudit" xsi:type="File"
            fileName="${basedir}/logs/k8s-audit.log"
            archiveEvery="Day" maxArchiveFiles="400" />
  </targets>
  <rules>
    <!-- Independent of the level set for other loggers. Add final="true" to keep these records out of the main log. -->
    <logger name="Keyfactor.Extensions.Orchestrator.K8S.Audit" minlevel="Info" writeTo="k8sAudit" />
  </rules>
  ```

  Adapt the target, path and retention to your environment. Protecting the records against modification is a property of where they are sent (for example a forwarder to a SIEM or write-once storage), not of the extension.

### "Certificate data is a PKCS12/PFX file but could not be decrypted" (or "could not be loaded")

The job received a PKCS12/PFX payload that could not be opened. The message says which password state was received (`not supplied (NULL)`, `empty`, or present):

- **could not be decrypted**: the MAC check or key decryption failed, so the password Keyfactor Command supplied is missing, empty or wrong, or the file is corrupted. If the message says the password *passed the file's integrity (MAC) check*, the file uses a separate privacy password for the key, or it is corrupted.
- **could not be loaded**: the file is a PFX but failed to load for another reason. If the message says the password *was verified by the file's integrity (MAC) check*, the password is correct and the file is malformed or uses an algorithm the extension cannot process. Otherwise the password may still be wrong.

The job failure message shown in Keyfactor Command includes only the exception type. The underlying library error is in the orchestrator log, on the `Certificate data is PKCS12 but ...` line for the same job.

Check the `Job inputs` line for the same job (`looksLike=PKCS12` with `PrivateKeyPassword=NULL`/`EMPTY`), then check in Keyfactor Command how the job was created and whether Command holds the certificate's private key.
