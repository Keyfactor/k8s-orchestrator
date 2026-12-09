## Overview

The `K8SPKCS12` store type is used to manage Kubernetes secrets of type `Opaque`.  These secrets
must have a field that ends in `.pkcs12`. The orchestrator will inventory and manage using a *custom alias* of the following
pattern: `<k8s_secret_field_name>/<keystore_alias>`.  For example, if the secret has a field named `mykeystore.pkcs12` and
the keystore contains a certificate with an alias of `mycert`, the orchestrator will manage the certificate using the
alias `mykeystore.pkcs12/mycert`. *NOTE* *This store type cannot be managed at the `cluster` or `namespace` level as they
should all require unique credentials.*

## Supported Key Types

The K8SPKCS12 store type supports certificates with the following key algorithms:

| Key Type | Supported |
|----------|-----------|
| RSA (1024, 2048, 4096, 8192 bit) | Yes |
| ECDSA (P-256, P-384, P-521) | Yes |
| DSA (1024, 2048 bit) | Yes |
| Ed25519 | Yes |
| Ed448 | Yes |

## Discovery Job Configuration

For discovery of `K8SPKCS12` stores you can use the following params to filter the certificates that will be discovered:
- `Directories to search` - comma separated list of namespaces to search for certificates OR `all` to search all
  namespaces. Namespace names are trimmed and `all` is case-insensitive. If left blank, only the `default` namespace is searched.
- `File name patterns to match` - comma separated list of additional K8S secret data keys (or extensions) to look for
  PKCS12 data in. Added to the default keys: `pkcs12`, `p12`, `pfx`, `keystore.p12`, `keystore.pfx`.
- `File name extensions to match` - comma separated list of additional secret data key names/extensions to look for. Treated
  the same as `File name patterns to match` and added to the default keys.
- `Directories to ignore` - comma separated list of namespaces to exclude from the discovery results. Applies to every
  namespace in `Directories to search`, including when it is `all`. Namespace names are trimmed and compared case-insensitively.
  Ignored namespaces are skipped before anything is listed in them, so the service account does not need permission to
  list secrets there (for example `kube-system`). Keep the value at 500 characters or fewer: Keyfactor Command 26.x
  passes only the first 500 characters to the orchestrator (see the Discovery section).

Only `Opaque` secrets that contain at least one matching data key are discovered; other `Opaque` secrets are skipped. A data
key matches when it equals an allowed key or ends with `.<allowed key>`, case-insensitively, so the default `pfx` matches
`keystore.pfx` and `server.pfx`, and `p12` matches `keystore.p12`. A keystore stored under a data key with no extension (for
example `keystore`) is not discovered unless that exact name is added via `File name patterns to match`.

## Certificate Store Configuration

In order for certificates of type `Opaque` to be inventoried as `K8SPKCS12` store types, they must have specific keys in
the Kubernetes secret.
- Valid Keys: `*.pfx`, `*.pkcs12`, `*.p12`
- A data field whose name contains an allowed key (for example `jks-password` or `PfxPassword`) is still not read
  as a keystore when it is the field named by `PasswordFieldName` and the password is kept in this secret (no
  `StorePasswordPath`, or a `StorePasswordPath` that names this secret).
- How the keystore password is chosen. The rule is that a keystore that opened before the upgrade, on 1.3.0 or on
  2.0.x, keeps opening. These passwords are tried in order:
  1. The configured Kubernetes source. With `StorePasswordPath` set, that is the `PasswordFieldName` field of that
     password secret. With `PasswordIsK8SSecret` set to `true` and no `StorePasswordPath`, it is the `PasswordFieldName`
     field of this secret. A missing or empty field is skipped with a warning. An empty value in the `StorePasswordPath`
     secret is still tried last, so an existing keystore with an empty password keeps opening; a new keystore is
     never written without a password when Command supplied one.
  2. The store password supplied by Keyfactor Command.
  3. Only when Command supplied no store password and no `StorePasswordPath` is set: the `PasswordFieldName` field of
     this secret, even when `PasswordIsK8SSecret` is not set (as 1.3.0 did).

  An existing keystore is opened with the first of these that works, and is saved again with that same password. When
  it opens only with a later one, a warning names the one that worked; make the two sources agree to remove it. Each
  such fallback is also recorded as `AUDIT store_password_fallback` (see "Audit log records"). Only a password failure
  moves on to the next one. JKS and PKCS12 cannot tell a wrong password from a damaged or tampered keystore, so such a
  keystore is tried with every candidate and then fails. A new keystore field added to a secret that already holds a
  keystore gets that keystore's password. An empty `PasswordFieldName` means `password`. No job writes a password into
  any secret.
- A data field is read as a keystore when its name equals an allowed key or ends with `.<allowed key>`, ignoring
  case (the rule discovery uses), or when the part of its name after the last `.` contains an allowed key. The
  allowed keys are the `CertificateDataFieldName` entries plus the defaults, so a configured name that contains a
  dot, such as `app.keystore`, is read. Before 2.0.2 such a field was never read.
- **Planned change.** A future release will drop the second, looser rule and read only fields that match the
  discovery rule. Until then nothing changes, but a field that is read only because of the looser rule is logged
  with a Warning (`is read as a ... keystore only because its name contains an allowed key`). If that field is a
  keystore, add its exact name to `CertificateDataFieldName` so it stays in the store's inventory after the change.
- When `StorePasswordPath` is set and that password secret does not exist, the store password supplied by Command is
  used and a warning is logged. If Command supplied no store password either, inventory and management jobs fail with
  a message naming the password secret. Nothing is submitted, so Command keeps the store's existing inventory.
- A Management Add into an existing secret that has no data creates a new keystore in it. Inventory of such a secret
  fails with `secret is empty`.
- A keystore created by Management (CreateIfMissing, or an Add to a secret that does not exist yet) is written to the
  first `CertificateDataFieldName` entry that names a field, or to `keystore.pfx` when there is none. An entry that is only
  an extension (`pfx`, `p12`, `pkcs12`, or anything that starts with `.`, such as the store type default `.p12`) does not name a field, nor does a name that is not a valid Kubernetes data key (only letters, digits, `-`, `_`
  and `.`), so a store with the default value keeps `keystore.pfx`.
  Before 2.0.2 it was always `keystore.pfx`. An alias without a `<field>/` prefix goes to that field when the secret has
  it, and otherwise to the secret's first keystore field.
- An Add for an alias that is already in the keystore replaces it, even when the job's Overwrite flag is false, as
  every release since 1.x did. The job then logs a Warning and writes `AUDIT keystore_alias_replaced` (see "Audit log
  records"). Select Overwrite in Command to make the replacement explicit. `K8SSecret`, `K8STLSSecr` and `K8SNS`
  refuse such an Add instead.

### Storepath Patterns

- `<namespace_name>/<secret_name>`
- `<namespace_name>/secrets/<secret_name>`
- `<cluster_name>/<namespace_name>/secrets/<secret_name>`

### Alias Patterns

- `<k8s_secret_field_name>/<keystore_alias>`

This alias format is unchanged from 1.x. One entry is reported per keystore alias in every keystore field of the secret.
The private-key flag is set only for aliases that contain a private key. Certificate-only aliases (for example CA trust
anchors) are reported as a single certificate without the flag. Before 2.0.2, every alias was flagged as having a key.

Example: `test.pkcs12/load_balancer` where `test.pkcs12` is the field name on the `Opaque` secret and `load_balancer` is
the certificate alias in the `pkcs12` data store.

## Terraform

A reusable Terraform module is available for this store type. See [terraform/modules/k8s-pkcs12](../terraform/modules/k8s-pkcs12/) for full documentation.

```hcl
module "pkcs12_store" {
  source = "./terraform/modules/k8s-pkcs12"

  client_machine              = "my-orchestrator"
  agent_identifier            = "my-orchestrator"
  store_path                  = "my-cluster/my-namespace/my-pkcs12-secret"
  kubeconfig_path             = "./kubeconfig.json"
  store_password              = var.pkcs12_password
  certificate_data_field_name = "keystore.pfx"

  certificate_ids = ["12345"]
}
```

