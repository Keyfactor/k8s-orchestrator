# Kubernetes Orchestrator Extension - Architecture

This document describes the architecture of the Keyfactor Kubernetes Universal Orchestrator Extension.

## Overview

The extension enables remote management of certificate stores in Kubernetes clusters. It integrates with Keyfactor Command to provide discovery, inventory, and management operations for certificates stored in various Kubernetes resources.

## High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Keyfactor Command                               │
│  (Certificate Authority & Management Platform)                      │
└─────────────────────────────────┬───────────────────────────────────┘
                                  │
                                  │ Orchestrator Protocol
                                  │
┌─────────────────────────────────▼───────────────────────────────────┐
│                 Universal Orchestrator                              │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐  │
│  │           Kubernetes Orchestrator Extension                   │  │
│  │                                                               │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐   │  │
│  │  │    Jobs     │  │  Handlers   │  │      Services       │   │  │
│  │  │  (per type) │─▶│  (per type) │─▶│  (shared business)  │   │  │
│  │  └─────────────┘  └─────────────┘  └─────────────────────┘   │  │
│  │         │                                     │               │  │
│  │         │              ┌──────────────────────┘               │  │
│  │         ▼              ▼                                      │  │
│  │  ┌─────────────────────────────┐                              │  │
│  │  │   KubeCertificateManager    │                              │  │
│  │  │        Client               │                              │  │
│  │  └──────────────┬──────────────┘                              │  │
│  │                 │                                             │  │
│  └─────────────────┼─────────────────────────────────────────────┘  │
│                    │                                                │
└────────────────────┼────────────────────────────────────────────────┘
                     │
                     │ Kubernetes API (REST)
                     │
┌────────────────────▼────────────────────────────────────────────────┐
│                    Kubernetes Cluster                               │
│                                                                     │
│  ┌──────────────┐  ┌──────────────┐  ┌────────────────────────┐    │
│  │   Secrets    │  │   Secrets    │  │  CertificateSigningReqs │    │
│  │   (Opaque)   │  │   (TLS)      │  │     (certificates.k8s)  │    │
│  └──────────────┘  └──────────────┘  └────────────────────────┘    │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

## Supported Store Types

The extension supports 7 certificate store types:

| Store Type | Kubernetes Resource | Certificate Format | Operations |
|------------|--------------------|--------------------|------------|
| **K8SCert** | CertificateSigningRequest | PEM | Inventory, Discovery |
| **K8SSecret** | Secret (Opaque) | PEM | Inventory, Management, Discovery |
| **K8STLSSecr** | Secret (kubernetes.io/tls) | PEM | Inventory, Management, Discovery |
| **K8SJKS** | Secret (Opaque) | JKS (Java Keystore) | Inventory, Management, Discovery |
| **K8SPKCS12** | Secret (Opaque) | PKCS12/PFX | Inventory, Management, Discovery |
| **K8SCluster** | Multiple Secrets | PEM | Inventory, Management |
| **K8SNS** | Multiple Secrets | PEM | Inventory, Management, Discovery |

`K8SCluster` has no Discovery capability in Command (`integration-manifest.json` sets `Discovery: false`): a cluster store
is, by definition, all secrets in all namespaces, so there is nothing to discover. `manifest.json` still maps
`CertStores.K8SCluster.Discovery` to a class, but Command cannot schedule it.

Discovery returns different location shapes depending on the store type:

| Store Type | Location returned by Discovery | Resolves via `StorePathResolver` as |
|------------|--------------------------------|-------------------------------------|
| **K8SSecret**, **K8STLSSecr**, **K8SJKS**, **K8SPKCS12** | `<cluster>/<namespace>/secrets/<secret-name>` (one per matching secret) | namespace + secret name |
| **K8SNS** | `<cluster>/namespace/<namespace>` (one per namespace matched by `Directories to search`) | namespace |
| **K8SCert** | CSR names | n/a (path is ignored) |

## Layer Architecture

### 1. Jobs Layer (`Jobs/`)

Entry points for orchestrator operations. Each job type inherits from a base class.

```
Jobs/
├── Base/
│   ├── K8SJobBase.cs       # Shared infrastructure (client, credentials, results)
│   ├── InventoryBase.cs    # Common inventory logic
│   ├── ManagementBase.cs   # Common management logic
│   └── DiscoveryBase.cs    # Common discovery logic
└── StoreTypes/
    ├── K8SCert/            # CSR operations
    ├── K8SCluster/         # Cluster-wide operations
    ├── K8SNS/              # Namespace operations
    ├── K8SJKS/             # JKS keystore operations
    ├── K8SPKCS12/          # PKCS12 keystore operations
    ├── K8SSecret/          # Opaque secret operations
    └── K8STLSSecr/         # TLS secret operations
```

**Base Classes:**

- **K8SJobBase**: Initializes Kubernetes client, parses credentials, provides common result builders
- **InventoryBase**: Coordinates inventory collection, delegates to handlers
- **ManagementBase**: Handles add/remove operations, delegates to handlers
- **DiscoveryBase**: Discovers certificate stores across namespaces

### 2. Handlers Layer (`Handlers/`)

Implements secret-type-specific operations using the Strategy pattern.

```
Handlers/
├── ISecretHandler.cs           # Interface
├── SecretHandlerFactory.cs     # Factory for creating handlers
├── TlsSecretHandler.cs         # kubernetes.io/tls secrets
├── OpaqueSecretHandler.cs      # Opaque secrets with PEM data
├── JksSecretHandler.cs         # JKS keystores in Opaque secrets
├── Pkcs12SecretHandler.cs      # PKCS12 files in Opaque secrets
├── ClusterSecretHandler.cs     # Cluster-wide multi-secret operations
├── NamespaceSecretHandler.cs   # Namespace-level multi-secret operations
└── CertificateSecretHandler.cs # CSR operations (read-only)
```

**Key Interface:**

```csharp
public interface ISecretHandler
{
    string[] AllowedKeys { get; }
    string SecretTypeName { get; }
    bool SupportsManagement { get; }
    List<InventoryEntry> GetInventoryEntries(long jobId);
    V1Secret HandleAdd(K8SJobCertificate certObj, string alias, bool overwrite);
    V1Secret HandleRemove(string alias);
    V1Secret CreateEmptyStore();
    List<string> DiscoverStores(string[] allowedKeys, string namespacesCsv);
}
```

**Base Class (`SecretHandlerBase`):**

Provides shared logic used by multiple handlers:
- `IsSecretEmpty(V1Secret)` — Detects empty-store secrets (created via "create if missing")
- `ValidateCertOnlyUpdate(V1Secret)` — Prevents cert/key mismatch on cert-only overwrites (virtual `PrivateKeyFieldNames` property allows TLS vs Opaque customization)
- `ParseKeystoreAliasCore(alias, inventory, defaultFieldName)` — Shared alias parsing for JKS/PKCS12 handlers (`<fieldName>/<certAlias>` format)
- `ResolvePassword(V1Secret)` — Buddy-secret password resolution
- `HandleCreateIfMissing()` — Create-if-not-exists logic

**Inventory aliases:**

Command keys inventory entries by alias, so handlers (`GetInventoryEntries`) emit stable, store-type-specific aliases:

| Store type | Inventory alias | Source |
|------------|-----------------|--------|
| `K8STLSSecr`, `K8SSecret` | `<secret_name>` (one entry per secret, full chain) | `TlsSecretHandler` / `OpaqueSecretHandler` |
| `K8SJKS`, `K8SPKCS12` | `<secret_field_name>/<keystore_alias>` | `JksSecretHandler` / `Pkcs12SecretHandler` |
| `K8SNS` | `<tls\|opaque>/<secret_name>` | `NamespaceSecretHandler.ProcessSecretEntry` |
| `K8SCluster` | `<namespace>/secrets/<tls\|opaque>/<secret_name>` | `ClusterSecretHandler.ProcessSecretEntry` |
| `K8SCert` | `<csr_name>` | `CertificateSecretHandler` |

The `K8STLSSecr`, `K8SSecret` and `K8SNS` formats changed in 2.0.0 (1.x used the leaf certificate thumbprint for the
single-secret types and `secrets/<tls|opaque>/<secret_name>` for `K8SNS`); see the 2.0.0 Breaking Changes in
`CHANGELOG.md`. For Management, `NamespaceSecretHandler` uses the last two alias segments, so both the 2.0 and 1.x
`K8SNS` forms are accepted; `ClusterSecretHandler` requires `<namespace>/secrets/<type>/<name>`.

### 3. Services Layer (`Services/`)

Reusable business logic services.

```
Services/
├── CertificateChainExtractor.cs   # Extracts certs from secret data fields
├── JobCertificateParser.cs        # Certificate format detection and extraction from job configs
├── KeystoreOperations.cs          # JKS/PKCS12 keystore manipulation
├── StoreConfigurationParser.cs    # Parses store property JSON
└── StorePathResolver.cs           # Parses store paths (namespace/secret)
```

### 4. Clients Layer (`Clients/`)

Kubernetes API client wrappers and certificate operations.

```
Clients/
├── KubeClient.cs                  # Main client wrapper (alias: KubeCertificateManagerClient)
├── KubeconfigParser.cs            # Kubeconfig JSON parsing and validation
├── SecretOperations.cs            # Secret CRUD operations
└── CertificateOperations.cs       # Certificate parsing/conversion (thin wrapper over CertificateUtilities)
```

**KubeClient Responsibilities:**

- Kubeconfig parsing and validation (via `KubeconfigParser`) — `GetKubeClient` delegates exclusively to `KubeconfigParser.Parse()`, which throws on any error; there is no file-path or default-config fallback
- Connection retry logic
- TLS verification (optional skip)
- Secret CRUD operations (via `SecretOperations`)

**CertificateOperations** is a thin logging wrapper that delegates all certificate parsing, conversion, and private key export to `CertificateUtilities` and `PrivateKeyFormatUtilities`.

### 5. Serializers Layer (`Serializers/`)

Format-specific serialization for non-PEM stores. Only JKS and PKCS12 need serializers — PEM-based store types (K8SSecret, K8STLSSecr, K8SCert, K8SCluster, K8SNS) work with raw PEM strings directly in their handlers and don't require a separate serialization layer.

```
Serializers/
├── ICertificateStoreSerializer.cs  # Interface (Deserialize, Serialize, GetPrivateKeyPath)
├── K8SJKS/
│   └── Store.cs                    # JKS keystore handling (BouncyCastle)
└── K8SPKCS12/
    └── Store.cs                    # PKCS12 handling (BouncyCastle)
```

## Data Flow

### Inventory Operation

```
InventoryJobConfiguration
         │
         ▼
┌─────────────────────┐
│  Inventory Job      │ (e.g., K8SJKS/Inventory.cs)
│  (Store Type)       │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  InventoryBase      │
│  - Initialize       │
│  - Route to handler │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  ISecretHandler     │ (e.g., JksSecretHandler)
│  - GetInventory()   │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐      ┌─────────────────────┐      ┌─────────────────────┐
│  KubeClient         │ ────▶│  Kubernetes API     │
│  - GetSecret()      │      │  - GET /secrets     │
└─────────────────────┘      └─────────────────────┘
          │
          ▼
┌─────────────────────┐
│  KeystoreOperations │ (for JKS/PKCS12 only)
│  - Parse keystore   │
│  - Extract certs    │
└─────────────────────┘
          │
          ▼
    InventoryItems
          │
          ▼
┌─────────────────────┐
│  InventorySubmitter │
│  - Build items      │
│  - Submit to Command│
└─────────────────────┘
```

### Management Operation (Add)

```
ManagementJobConfiguration
         │
         ▼
┌─────────────────────┐
│  Management Job     │
│  (Store Type)       │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  ManagementBase     │
│  - Initialize       │
│  - Route to handler │
└─────────┬───────────┘
          │
          ▼
┌─────────────────────┐
│  ISecretHandler     │
│  - AddCertificate() │
└─────────┬───────────┘
          │
          ├─────────────────────────┐
          │                         │
          ▼                         ▼
┌─────────────────────┐   ┌─────────────────────┐
│  SecretOperations   │   │  KeystoreOperations │
│  - BuildNewSecret() │   │  - UpdateKeystore() │
│  - UpdateSecret()   │   └─────────────────────┘
└─────────────────────┘
          │
          ▼
    Kubernetes API
    - PUT /secrets
```

## Key Design Patterns

### Strategy Pattern (Handlers)

Each secret type implements `ISecretHandler`, allowing the base classes to work with any secret type through a common interface.

```csharp
// SecretHandlerFactory creates the appropriate handler
var handler = SecretHandlerFactory.Create(context.SecretType, kubeClient, logger);
handler.AddCertificate(context);
```

### Template Method Pattern (Base Classes)

Base classes define the algorithm skeleton; subclasses override specific steps.

```csharp
// InventoryBase defines the template
public JobResult ProcessJob(InventoryJobConfiguration config, ...)
{
    InitializeStore(config);          // Base implementation
    var handler = GetHandler();       // Subclass overrides
    var items = handler.GetInventory();
    SubmitInventory(items);           // Base implementation
}
```

### Lazy Initialization

Services are lazily initialized to avoid unnecessary object creation.

```csharp
private StorePathResolver _pathResolver;
protected StorePathResolver PathResolver =>
    _pathResolver ??= new StorePathResolver(Logger);
```

## Authentication

The extension authenticates to Kubernetes using a **kubeconfig** JSON object provided as the server password. The kubeconfig contains:

```json
{
  "apiVersion": "v1",
  "kind": "Config",
  "clusters": [{
    "name": "cluster",
    "cluster": {
      "server": "https://kubernetes.default.svc",
      "certificate-authority-data": "<base64-ca>"
    }
  }],
  "users": [{
    "name": "service-account",
    "user": {
      "token": "<service-account-token>"
    }
  }],
  "contexts": [{
    "name": "context",
    "context": {
      "cluster": "cluster",
      "user": "service-account",
      "namespace": "default"
    }
  }],
  "current-context": "context"
}
```

## Error Handling

The extension uses custom exceptions:

- **StoreNotFoundException**: Secret/CSR not found in Kubernetes
- **InvalidK8SSecretException**: Secret data is malformed or contains unexpected fields
- **JkSisPkcs12Exception**: A secret stored as JKS contains PKCS12 data (wrong format declared)
- **InvalidOperationException**: Invalid operation for store state (e.g., management on a read-only store)
- **HttpOperationException**: Kubernetes API errors

All three custom exception classes live in `Exceptions/` (file layout) but use the `Keyfactor.Extensions.Orchestrator.K8S.Jobs` namespace for backwards compatibility.

Jobs return `JobResult` with appropriate status:

```csharp
public JobResult SuccessJob(long jobId) => new JobResult
{
    Result = OrchestratorJobStatusJobResult.Success,
    JobHistoryId = jobId
};

public JobResult FailJob(string message, long jobId) => new JobResult
{
    Result = OrchestratorJobStatusJobResult.Failure,
    JobHistoryId = jobId,
    FailureMessage = message
};
```

## Certificate Libraries

The extension uses multiple certificate libraries:

| Library | Purpose |
|---------|---------|
| **BouncyCastle** (v2.6.2) | X.509 parsing, JKS/PKCS12 handling, PEM encoding, private key operations |
| **Keyfactor.PKI** (v8.2.2) | Thumbprints, CommonName, SerialNumber, PEM/DER conversion, `PrivateKeyConverter` |
| **System.Security.Cryptography** | K8s client TLS only (not used for certificate store operations) |

**Note:** `CertificateUtilities` and `PrivateKeyFormatUtilities` in `Utilities/` wrap these libraries with consistent logging. Some operations (unencrypted private key PEM export, certificate chain parsing from mixed PEM) use raw BouncyCastle due to gaps in the PKI library — see `docs/KEYFACTOR_PKI_ENHANCEMENTS.md` for details.

## Configuration

### Store Configuration

Store-specific configuration is passed as JSON in `StoreProperties`:

```json
{
  "KubeNamespace": "production",
  "KubeSecretName": "my-tls-secret",
  "KubeSecretType": "tls_secret",
  "PasswordSecretPath": "production/my-password-secret",
  "PasswordFieldName": "password"
}
```

### PAM Integration

The extension supports Privileged Access Management (PAM) for credential retrieval:

```csharp
// PAMUtilities resolves fields with PAM fallback
var password = PAMUtilities.ResolveFieldWithPam(
    resolver,
    config.StorePassword,
    "StorePassword",
    defaultValue);
```

## Manifest

The `manifest.json` file registers the extension with the Universal Orchestrator:

```json
{
  "extensions": {
    "Keyfactor.Extensions.Orchestrator.K8S": {
      "assemblyPath": "Keyfactor.Orchestrators.K8S.dll",
      "TypeFullName": "Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8SJKS.Inventory"
    }
  }
}
```

Each store type + operation combination has a corresponding entry mapping to its job class.

## Directory Structure

```
kubernetes-orchestrator-extension/
├── Clients/                    # Kubernetes API clients
├── Enums/                      # SecretType, StoreType enums
├── Exceptions/                 # Custom exceptions
├── Handlers/                   # Secret operation handlers
├── Jobs/
│   ├── Base/                   # Base job classes
│   └── StoreTypes/             # Store-specific jobs
├── Models/                     # Data models
├── Serializers/                # Store-specific serializers (JKS, PKCS12)
├── Services/                   # Business logic services
├── Utilities/                  # Helper utilities
└── manifest.json               # Extension registration
```

## Future Considerations

1. **Keyfactor.PKI Library Enhancements**: Several local utility methods could be replaced once PKI gaps are addressed — see `docs/KEYFACTOR_PKI_ENHANCEMENTS.md`
2. **Handler Registry**: The current factory pattern could evolve into a registry for easier extension
3. **Async Operations**: Consider async/await for Kubernetes API calls
4. **Connection Pooling**: Reuse Kubernetes client connections across operations
5. **Metrics**: Add telemetry for operation timing and success rates

### Planned: keystore field selection (K8SJKS / K8SPKCS12)

**Current state (2.1.0).** Inventory and management read a data field as a keystore when either rule matches
(`IsSelectedKeystoreField` in `Clients/KubeClient.cs`), with the allowed keys being the store's
`CertificateDataFieldName` values plus the defaults (`jks`; `p12`, `pfx`, `pkcs12`, ...):

- the rule discovery uses (`OpaqueKeyMatch.Suffix`): the field name equals an allowed key or ends with
  `.<allowed key>`. 2.1.0 added it, so a configured name that contains a dot, such as `app.keystore`, is read
  (GitHub issue #126). Before, only the part after the last dot was compared, and such a field was never read;
- the older substring rule: the part of the field name after the last dot *contains* an allowed key.

The substring rule is what disagrees with discovery, for names such as `keystore-jks` (inventoried, not discovered)
and `jks-checksum` (parsed as a keystore, which fails the job). 2.1.0 adds only matches and drops none. It logs a
Warning for every field selected by the substring rule alone (`WarnIfSelectedBySubstringOnly`), and never treats
the store's own password field as a keystore.

**Why selection was not narrowed in a patch release.** The risk is asymmetric:

- A secret with an extra field like `jks-checksum` fails loudly today. Nothing is lost in Keyfactor Command.
- A store whose keystore field has no dot extension (`keystore-jks`, `pfxdata`) works today. If selection were
  narrowed, that field would stop matching, inventory would submit an empty result as Success, and Command would
  remove the store's aliases. Such stores can exist: discovery only started filtering Opaque secrets by data key in
  2.1.0, so stores approved from earlier discoveries may use any field name.

**Planned change (next minor release, as a labelled behaviour change).**

1. Use the 2.1.0 warning to find out who depends on the substring rule: search orchestrator logs and support cases
   for `is read as a JKS keystore only because` / `is read as a PKCS12 keystore only because`.
2. Switch `GetJksSecret` / `GetPkcs12Secret` to `IsKeystoreFieldByExtension` (the discovery rule), so discovery,
   inventory and management agree.
3. Migration path, which needs no new store property: a store that keeps its keystore under a name without a dot
   extension adds that exact field name to `CertificateDataFieldName`. The handlers already add those values to the
   allowed keys (`SecretHandlerBase.BuildAllowedKeys`), and an exact name satisfies the extension rule. The 2.1.0
   warning text and the K8SJKS / K8SPKCS12 docs already tell users to do this.
4. In the same release, a store that had fields selected by substring and now has no keystore field at all should
   fail (or at least warn) rather than submit an empty inventory, consistent with the other "never submit an empty
   inventory on a doubtful read" rules.

**Rejected alternative: skip substring-only fields that fail to parse.** Keeping the substring rule but skipping a
substring-only field when it does not load as a keystore (instead of failing the job) would fix the `jks-checksum`
case with no rule change. It was rejected because it cannot tell "not a keystore" from "a keystore that is corrupt or
whose password is wrong": in the second case the field would be skipped, its aliases would drop out of the submitted
inventory, and Command would remove them. A loud failure is the safer behaviour for that case. Do not adopt this as a
shortcut when implementing the planned change.
