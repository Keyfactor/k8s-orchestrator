<h1 align="center" style="border-bottom: none">
    Kubernetes Universal Orchestrator Extension
</h1>

<p align="center">
  <!-- Badges -->
<img src="https://img.shields.io/badge/integration_status-production-3D1973?style=flat-square" alt="Integration Status: production" />
<a href="https://github.com/Keyfactor/k8s-orchestrator/releases"><img src="https://img.shields.io/github/v/release/Keyfactor/k8s-orchestrator?style=flat-square" alt="Release" /></a>
<img src="https://img.shields.io/github/issues/Keyfactor/k8s-orchestrator?style=flat-square" alt="Issues" />
<img src="https://img.shields.io/github/downloads/Keyfactor/k8s-orchestrator/total?style=flat-square&label=downloads&color=28B905" alt="GitHub Downloads (all assets, all releases)" />
</p>

<p align="center">
  <!-- TOC -->
  <a href="#support">
    <b>Support</b>
  </a>
  ·
  <a href="#installation">
    <b>Installation</b>
  </a>
  ·
  <a href="#license">
    <b>License</b>
  </a>
  ·
  <a href="https://github.com/orgs/Keyfactor/repositories?q=orchestrator">
    <b>Related Integrations</b>
  </a>
</p>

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

The Kubernetes Universal Orchestrator extension implements 7 Certificate Store Types. Depending on your use case, you may elect to use one, or all of these Certificate Store Types. Descriptions of each are provided below.
- [K8SCert](#K8SCert)
- [K8SCluster](#K8SCluster)
- [K8SJKS](#K8SJKS)
- [K8SNS](#K8SNS)
- [K8SPKCS12](#K8SPKCS12)
- [K8SSecret](#K8SSecret)
- [K8STLSSecr](#K8STLSSecr)

## Compatibility

This integration is compatible with Keyfactor Universal Orchestrator version 12.4 and later.

## Support

The Kubernetes Universal Orchestrator extension is supported by Keyfactor. If you require support for any issues or have feature request, please open a support ticket by either contacting your Keyfactor representative or via the Keyfactor Support Portal at https://support.keyfactor.com.

> If you want to contribute bug fixes or additional enhancements, use the **[Pull requests](../../pulls)** tab.

## Requirements & Prerequisites

Before installing the Kubernetes Universal Orchestrator extension, we recommend that you install [kfutil](https://github.com/Keyfactor/kfutil). Kfutil is a command-line tool that simplifies the process of creating store types, installing extensions, and instantiating certificate stores in Keyfactor Command.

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

## Certificate Store Types

To use the Kubernetes Universal Orchestrator extension, you **must** create the Certificate Store Types required for your use-case. This only needs to happen _once_ per Keyfactor Command instance.

The Kubernetes Universal Orchestrator extension implements 7 Certificate Store Types. Depending on your use case, you may elect to use one, or all of these Certificate Store Types.

### K8SCert

<details><summary>Click to expand details</summary>

The `K8SCert` store type is used to manage Kubernetes Certificate Signing Requests (CSRs) of type `certificates.k8s.io/v1`.

**NOTE**: Only `inventory` and `discovery` of these resources is supported with this extension. CSRs are read-only - to provision certificates through CSRs, use the [k8s-csr-signer](https://github.com/Keyfactor/k8s-csr-signer).

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | 🔲 Unchecked |
| Remove       | 🔲 Unchecked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | 🔲 Unchecked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SCert kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SCert
   kfutil store-types create K8SCert
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SCert store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SCert details</summary>

   Create a store type called `K8SCert` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SCert | Display name for the store type (may be customized) |
   | Short Name | K8SCert | Short display name for the store type |
   | Capability | K8SCert | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | 🔲 Unchecked | Indicates that the Store Type supports Management Add |
   | Supports Remove | 🔲 Unchecked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | 🔲 Unchecked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | 🔲 Unchecked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SCert Basic Tab](docsource/images/K8SCert-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Forbidden | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Forbidden | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SCert Advanced Tab](docsource/images/K8SCert-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | ✅ Checked |
   | KubeSecretName | KubeSecretName | The name of a specific CSR to inventory. Leave empty or set to '*' to inventory ALL issued CSRs in the cluster. | String |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SCert Custom Fields Tab](docsource/images/K8SCert-custom-fields-store-type-dialog.svg)

   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### KubeSecretName
   The name of a specific CSR to inventory. Leave empty or set to '*' to inventory ALL issued CSRs in the cluster.

   ![K8SCert Custom Field - KubeSecretName](docsource/images/K8SCert-custom-field-KubeSecretName-dialog.svg)
   ![K8SCert Custom Field - KubeSecretName](docsource/images/K8SCert-custom-field-KubeSecretName-validation-options-dialog.svg)


   </details>
</details>

### K8SCluster

<details><summary>Click to expand details</summary>

The `K8SCluster` store type allows for a single store to manage a Kubernetes cluster's secrets of type `Opaque` and `kubernetes.io/tls`.

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | 🔲 Unchecked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SCluster kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SCluster
   kfutil store-types create K8SCluster
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SCluster store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SCluster details</summary>

   Create a store type called `K8SCluster` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SCluster | Display name for the store type (may be customized) |
   | Short Name | K8SCluster | Short display name for the store type |
   | Capability | K8SCluster | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | 🔲 Unchecked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | 🔲 Unchecked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SCluster Basic Tab](docsource/images/K8SCluster-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Required | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SCluster Advanced Tab](docsource/images/K8SCluster-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | SeparateChain | Separate Chain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. | Bool | false | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SCluster Custom Fields Tab](docsource/images/K8SCluster-custom-fields-store-type-dialog.svg)

   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8SCluster Custom Field - IncludeCertChain](docsource/images/K8SCluster-custom-field-IncludeCertChain-dialog.svg)
   ![K8SCluster Custom Field - IncludeCertChain](docsource/images/K8SCluster-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### Separate Chain
   Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets.

   ![K8SCluster Custom Field - SeparateChain](docsource/images/K8SCluster-custom-field-SeparateChain-dialog.svg)
   ![K8SCluster Custom Field - SeparateChain](docsource/images/K8SCluster-custom-field-SeparateChain-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   </details>
</details>

### K8SJKS

<details><summary>Click to expand details</summary>

The `K8SJKS` store type is used to manage Kubernetes secrets of type `Opaque`.  These secrets
must have a field that ends in `.jks`. The orchestrator will inventory and manage using a *custom alias* of the following
pattern: `<k8s_secret_field_name>/<keystore_alias>`.  For example, if the secret has a field named `mykeystore.jks` and
the keystore contains a certificate with an alias of `mycert`, the orchestrator will manage the certificate using the
alias `mykeystore.jks/mycert`. *NOTE* *This store type cannot be managed at the `cluster` or `namespace` level as they
should all require unique credentials.*

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SJKS kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SJKS
   kfutil store-types create K8SJKS
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SJKS store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SJKS details</summary>

   Create a store type called `K8SJKS` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SJKS | Display name for the store type (may be customized) |
   | Short Name | K8SJKS | Short display name for the store type |
   | Capability | K8SJKS | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | ✅ Checked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SJKS Basic Tab](docsource/images/K8SJKS-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Required | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SJKS Advanced Tab](docsource/images/K8SJKS-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | KubeNamespace | KubeNamespace | The K8S namespace to use to manage the K8S secret object. | String | default | 🔲 Unchecked |
   | KubeSecretName | KubeSecretName | The name of the K8S secret object. | String |  | 🔲 Unchecked |
   | KubeSecretType | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `jks`. | String | jks | 🔲 Unchecked |
   | CertificateDataFieldName | CertificateDataFieldName | The field name to use when looking for certificate data in the K8S secret. | String |  | 🔲 Unchecked |
   | PasswordFieldName | PasswordFieldName | The field name that holds the JKS keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. | String | password | 🔲 Unchecked |
   | PasswordIsK8SSecret | PasswordIsK8SSecret | Indicates whether the password to the JKS keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. | Bool | false | 🔲 Unchecked |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | StorePasswordPath | StorePasswordPath | The path to the K8S secret object to use as the password to the JKS keystore. Example: `<namespace>/<secret_name>` | String |  | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SJKS Custom Fields Tab](docsource/images/K8SJKS-custom-fields-store-type-dialog.svg)

   ###### KubeNamespace
   The K8S namespace to use to manage the K8S secret object.

   ![K8SJKS Custom Field - KubeNamespace](docsource/images/K8SJKS-custom-field-KubeNamespace-dialog.svg)
   ![K8SJKS Custom Field - KubeNamespace](docsource/images/K8SJKS-custom-field-KubeNamespace-validation-options-dialog.svg)


   ###### KubeSecretName
   The name of the K8S secret object.

   ![K8SJKS Custom Field - KubeSecretName](docsource/images/K8SJKS-custom-field-KubeSecretName-dialog.svg)
   ![K8SJKS Custom Field - KubeSecretName](docsource/images/K8SJKS-custom-field-KubeSecretName-validation-options-dialog.svg)


   ###### KubeSecretType
   DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `jks`.

   ![K8SJKS Custom Field - KubeSecretType](docsource/images/K8SJKS-custom-field-KubeSecretType-dialog.svg)
   ![K8SJKS Custom Field - KubeSecretType](docsource/images/K8SJKS-custom-field-KubeSecretType-validation-options-dialog.svg)


   ###### CertificateDataFieldName
   The field name to use when looking for certificate data in the K8S secret.

   ![K8SJKS Custom Field - CertificateDataFieldName](docsource/images/K8SJKS-custom-field-CertificateDataFieldName-dialog.svg)
   ![K8SJKS Custom Field - CertificateDataFieldName](docsource/images/K8SJKS-custom-field-CertificateDataFieldName-validation-options-dialog.svg)


   ###### PasswordFieldName
   The field name that holds the JKS keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret.

   ![K8SJKS Custom Field - PasswordFieldName](docsource/images/K8SJKS-custom-field-PasswordFieldName-dialog.svg)
   ![K8SJKS Custom Field - PasswordFieldName](docsource/images/K8SJKS-custom-field-PasswordFieldName-validation-options-dialog.svg)


   ###### PasswordIsK8SSecret
   Indicates whether the password to the JKS keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret.

   ![K8SJKS Custom Field - PasswordIsK8SSecret](docsource/images/K8SJKS-custom-field-PasswordIsK8SSecret-dialog.svg)
   ![K8SJKS Custom Field - PasswordIsK8SSecret](docsource/images/K8SJKS-custom-field-PasswordIsK8SSecret-validation-options-dialog.svg)


   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8SJKS Custom Field - IncludeCertChain](docsource/images/K8SJKS-custom-field-IncludeCertChain-dialog.svg)
   ![K8SJKS Custom Field - IncludeCertChain](docsource/images/K8SJKS-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### StorePasswordPath
   The path to the K8S secret object to use as the password to the JKS keystore. Example: `<namespace>/<secret_name>`

   ![K8SJKS Custom Field - StorePasswordPath](docsource/images/K8SJKS-custom-field-StorePasswordPath-dialog.svg)
   ![K8SJKS Custom Field - StorePasswordPath](docsource/images/K8SJKS-custom-field-StorePasswordPath-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   </details>
</details>

### K8SNS

<details><summary>Click to expand details</summary>

The `K8SNS` store type is used to manage Kubernetes secrets of type `kubernetes.io/tls` and/or type `Opaque` in a single
Keyfactor Command certificate store. This store type manages all secrets within a specific Kubernetes namespace.

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SNS kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SNS
   kfutil store-types create K8SNS
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SNS store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SNS details</summary>

   Create a store type called `K8SNS` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SNS | Display name for the store type (may be customized) |
   | Short Name | K8SNS | Short display name for the store type |
   | Capability | K8SNS | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | 🔲 Unchecked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SNS Basic Tab](docsource/images/K8SNS-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Required | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SNS Advanced Tab](docsource/images/K8SNS-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | KubeNamespace | Kube Namespace | The K8S namespace to use to manage the K8S secret object. | String | default | 🔲 Unchecked |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | SeparateChain | Separate Chain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. | Bool | false | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SNS Custom Fields Tab](docsource/images/K8SNS-custom-fields-store-type-dialog.svg)

   ###### Kube Namespace
   The K8S namespace to use to manage the K8S secret object.

   ![K8SNS Custom Field - KubeNamespace](docsource/images/K8SNS-custom-field-KubeNamespace-dialog.svg)
   ![K8SNS Custom Field - KubeNamespace](docsource/images/K8SNS-custom-field-KubeNamespace-validation-options-dialog.svg)


   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8SNS Custom Field - IncludeCertChain](docsource/images/K8SNS-custom-field-IncludeCertChain-dialog.svg)
   ![K8SNS Custom Field - IncludeCertChain](docsource/images/K8SNS-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### Separate Chain
   Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets.

   ![K8SNS Custom Field - SeparateChain](docsource/images/K8SNS-custom-field-SeparateChain-dialog.svg)
   ![K8SNS Custom Field - SeparateChain](docsource/images/K8SNS-custom-field-SeparateChain-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   </details>
</details>

### K8SPKCS12

<details><summary>Click to expand details</summary>

The `K8SPKCS12` store type is used to manage Kubernetes secrets of type `Opaque`.  These secrets
must have a field that ends in `.pkcs12`. The orchestrator will inventory and manage using a *custom alias* of the following
pattern: `<k8s_secret_field_name>/<keystore_alias>`.  For example, if the secret has a field named `mykeystore.pkcs12` and
the keystore contains a certificate with an alias of `mycert`, the orchestrator will manage the certificate using the
alias `mykeystore.pkcs12/mycert`. *NOTE* *This store type cannot be managed at the `cluster` or `namespace` level as they
should all require unique credentials.*

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SPKCS12 kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SPKCS12
   kfutil store-types create K8SPKCS12
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SPKCS12 store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SPKCS12 details</summary>

   Create a store type called `K8SPKCS12` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SPKCS12 | Display name for the store type (may be customized) |
   | Short Name | K8SPKCS12 | Short display name for the store type |
   | Capability | K8SPKCS12 | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | ✅ Checked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SPKCS12 Basic Tab](docsource/images/K8SPKCS12-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Required | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SPKCS12 Advanced Tab](docsource/images/K8SPKCS12-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | CertificateDataFieldName | CertificateDataFieldName |  | String | .p12 | ✅ Checked |
   | PasswordFieldName | Password Field Name | The field name that holds the PKCS12 keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. | String | password | 🔲 Unchecked |
   | PasswordIsK8SSecret | Password Is K8S Secret | Indicates whether the password to the PKCS12 keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. | Bool | false | 🔲 Unchecked |
   | KubeNamespace | Kube Namespace | The K8S namespace to use to manage the K8S secret object. | String | default | 🔲 Unchecked |
   | KubeSecretName | Kube Secret Name | The name of the K8S secret object. | String |  | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |
   | KubeSecretType | Kube Secret Type | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `pkcs12`. | String | pkcs12 | 🔲 Unchecked |
   | StorePasswordPath | StorePasswordPath | The path to the K8S secret object to use as the password to the PFX/PKCS12 data. Example: `<namespace>/<secret_name>` | String |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SPKCS12 Custom Fields Tab](docsource/images/K8SPKCS12-custom-fields-store-type-dialog.svg)

   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8SPKCS12 Custom Field - IncludeCertChain](docsource/images/K8SPKCS12-custom-field-IncludeCertChain-dialog.svg)
   ![K8SPKCS12 Custom Field - IncludeCertChain](docsource/images/K8SPKCS12-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### CertificateDataFieldName
   

   ![K8SPKCS12 Custom Field - CertificateDataFieldName](docsource/images/K8SPKCS12-custom-field-CertificateDataFieldName-dialog.svg)
   ![K8SPKCS12 Custom Field - CertificateDataFieldName](docsource/images/K8SPKCS12-custom-field-CertificateDataFieldName-validation-options-dialog.svg)


   ###### Password Field Name
   The field name that holds the PKCS12 keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret.

   ![K8SPKCS12 Custom Field - PasswordFieldName](docsource/images/K8SPKCS12-custom-field-PasswordFieldName-dialog.svg)
   ![K8SPKCS12 Custom Field - PasswordFieldName](docsource/images/K8SPKCS12-custom-field-PasswordFieldName-validation-options-dialog.svg)


   ###### Password Is K8S Secret
   Indicates whether the password to the PKCS12 keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret.

   ![K8SPKCS12 Custom Field - PasswordIsK8SSecret](docsource/images/K8SPKCS12-custom-field-PasswordIsK8SSecret-dialog.svg)
   ![K8SPKCS12 Custom Field - PasswordIsK8SSecret](docsource/images/K8SPKCS12-custom-field-PasswordIsK8SSecret-validation-options-dialog.svg)


   ###### Kube Namespace
   The K8S namespace to use to manage the K8S secret object.

   ![K8SPKCS12 Custom Field - KubeNamespace](docsource/images/K8SPKCS12-custom-field-KubeNamespace-dialog.svg)
   ![K8SPKCS12 Custom Field - KubeNamespace](docsource/images/K8SPKCS12-custom-field-KubeNamespace-validation-options-dialog.svg)


   ###### Kube Secret Name
   The name of the K8S secret object.

   ![K8SPKCS12 Custom Field - KubeSecretName](docsource/images/K8SPKCS12-custom-field-KubeSecretName-dialog.svg)
   ![K8SPKCS12 Custom Field - KubeSecretName](docsource/images/K8SPKCS12-custom-field-KubeSecretName-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Kube Secret Type
   DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `pkcs12`.

   ![K8SPKCS12 Custom Field - KubeSecretType](docsource/images/K8SPKCS12-custom-field-KubeSecretType-dialog.svg)
   ![K8SPKCS12 Custom Field - KubeSecretType](docsource/images/K8SPKCS12-custom-field-KubeSecretType-validation-options-dialog.svg)


   ###### StorePasswordPath
   The path to the K8S secret object to use as the password to the PFX/PKCS12 data. Example: `<namespace>/<secret_name>`

   ![K8SPKCS12 Custom Field - StorePasswordPath](docsource/images/K8SPKCS12-custom-field-StorePasswordPath-dialog.svg)
   ![K8SPKCS12 Custom Field - StorePasswordPath](docsource/images/K8SPKCS12-custom-field-StorePasswordPath-validation-options-dialog.svg)


   </details>
</details>

### K8SSecret

<details><summary>Click to expand details</summary>

The `K8SSecret` store type is used to manage Kubernetes secrets of type `Opaque`.

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8SSecret kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8SSecret
   kfutil store-types create K8SSecret
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8SSecret store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8SSecret details</summary>

   Create a store type called `K8SSecret` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8SSecret | Display name for the store type (may be customized) |
   | Short Name | K8SSecret | Short display name for the store type |
   | Capability | K8SSecret | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | 🔲 Unchecked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8SSecret Basic Tab](docsource/images/K8SSecret-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Forbidden | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8SSecret Advanced Tab](docsource/images/K8SSecret-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | KubeNamespace | KubeNamespace | The K8S namespace to use to manage the K8S secret object. | String |  | 🔲 Unchecked |
   | KubeSecretName | KubeSecretName | The name of the K8S secret object. | String |  | 🔲 Unchecked |
   | KubeSecretType | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `secret`. | String | secret | 🔲 Unchecked |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | SeparateChain | Separate Chain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. | Bool | false | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8SSecret Custom Fields Tab](docsource/images/K8SSecret-custom-fields-store-type-dialog.svg)

   ###### KubeNamespace
   The K8S namespace to use to manage the K8S secret object.

   ![K8SSecret Custom Field - KubeNamespace](docsource/images/K8SSecret-custom-field-KubeNamespace-dialog.svg)
   ![K8SSecret Custom Field - KubeNamespace](docsource/images/K8SSecret-custom-field-KubeNamespace-validation-options-dialog.svg)


   ###### KubeSecretName
   The name of the K8S secret object.

   ![K8SSecret Custom Field - KubeSecretName](docsource/images/K8SSecret-custom-field-KubeSecretName-dialog.svg)
   ![K8SSecret Custom Field - KubeSecretName](docsource/images/K8SSecret-custom-field-KubeSecretName-validation-options-dialog.svg)


   ###### KubeSecretType
   DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `secret`.

   ![K8SSecret Custom Field - KubeSecretType](docsource/images/K8SSecret-custom-field-KubeSecretType-dialog.svg)
   ![K8SSecret Custom Field - KubeSecretType](docsource/images/K8SSecret-custom-field-KubeSecretType-validation-options-dialog.svg)


   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8SSecret Custom Field - IncludeCertChain](docsource/images/K8SSecret-custom-field-IncludeCertChain-dialog.svg)
   ![K8SSecret Custom Field - IncludeCertChain](docsource/images/K8SSecret-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### Separate Chain
   Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets.

   ![K8SSecret Custom Field - SeparateChain](docsource/images/K8SSecret-custom-field-SeparateChain-dialog.svg)
   ![K8SSecret Custom Field - SeparateChain](docsource/images/K8SSecret-custom-field-SeparateChain-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   </details>
</details>

### K8STLSSecr

<details><summary>Click to expand details</summary>

The `K8STLSSecr` store type is used to manage Kubernetes secrets of type `kubernetes.io/tls`.

#### Supported Operations

| Operation    | Is Supported |
|--------------|--------------|
| Add          | ✅ Checked |
| Remove       | ✅ Checked |
| Discovery    | ✅ Checked |
| Reenrollment | 🔲 Unchecked |
| Create       | ✅ Checked |

#### Store Type Creation

##### Using kfutil:
`kfutil` is a custom CLI for the Keyfactor Command API and can be used to create certificate store types.
For more information on [kfutil](https://github.com/Keyfactor/kfutil) check out the [docs](https://github.com/Keyfactor/kfutil?tab=readme-ov-file#quickstart)

   <details><summary>Click to expand K8STLSSecr kfutil details</summary>

   ##### Using online definition from GitHub:
   This will reach out to GitHub and pull the latest store-type definition
   ```shell
   # K8STLSSecr
   kfutil store-types create K8STLSSecr
   ```

   ##### Offline creation using integration-manifest file:
   If required, it is possible to create store types from the [integration-manifest.json](./integration-manifest.json) included in this repo.
   You would first download the [integration-manifest.json](./integration-manifest.json) and then run the following command
   in your offline environment.
   ```shell
   kfutil store-types create --from-file integration-manifest.json
   ```
   </details>

#### Manual Creation
Below are instructions on how to create the K8STLSSecr store type manually in
the Keyfactor Command Portal

   <details><summary>Click to expand manual K8STLSSecr details</summary>

   Create a store type called `K8STLSSecr` with the attributes in the tables below:

   ##### Basic Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Name | K8STLSSecr | Display name for the store type (may be customized) |
   | Short Name | K8STLSSecr | Short display name for the store type |
   | Capability | K8STLSSecr | Store type name orchestrator will register with. Check the box to allow entry of value |
   | Supports Add | ✅ Checked | Indicates that the Store Type supports Management Add |
   | Supports Remove | ✅ Checked | Indicates that the Store Type supports Management Remove |
   | Supports Discovery | ✅ Checked | Indicates that the Store Type supports Discovery |
   | Supports Reenrollment | 🔲 Unchecked | Indicates that the Store Type supports Reenrollment |
   | Supports Create | ✅ Checked | Indicates that the Store Type supports store creation |
   | Needs Server | ✅ Checked | Determines if a target server name is required when creating store |
   | Blueprint Allowed | 🔲 Unchecked | Determines if store type may be included in an Orchestrator blueprint |
   | Uses PowerShell | 🔲 Unchecked | Determines if underlying implementation is PowerShell |
   | Requires Store Password | 🔲 Unchecked | Enables users to optionally specify a store password when defining a Certificate Store. |
   | Supports Entry Password | 🔲 Unchecked | Determines if an individual entry within a store can have a password. |

   The Basic tab should look like this:

   ![K8STLSSecr Basic Tab](docsource/images/K8STLSSecr-basic-store-type-dialog.svg)

   ##### Advanced Tab
   | Attribute | Value | Description |
   | --------- | ----- | ----- |
   | Supports Custom Alias | Forbidden | Determines if an individual entry within a store can have a custom Alias. |
   | Private Key Handling | Optional | This determines if Keyfactor can send the private key associated with a certificate to the store. |
   | PFX Password Style | Default | 'Default' - PFX password is randomly generated, 'Custom' - PFX password may be specified when the enrollment job is created (Requires the Allow Custom Password application setting to be enabled.) |

   The Advanced tab should look like this:

   ![K8STLSSecr Advanced Tab](docsource/images/K8STLSSecr-advanced-store-type-dialog.svg)

   > For Keyfactor **Command versions 24.4 and later**, a Certificate Format dropdown is available with PFX and PEM options. Ensure that **PFX** is selected, as this determines the format of new and renewed certificates sent to the Orchestrator during a Management job. Currently, all Keyfactor-supported Orchestrator extensions support only PFX.

   ##### Custom Fields Tab
   Custom fields operate at the certificate store level and are used to control how the orchestrator connects to the remote target server containing the certificate store to be managed. The following custom fields should be added to the store type:

   | Name | Display Name | Description | Type | Default Value/Options | Required |
   | ---- | ------------ | ---- | --------------------- | -------- | ----------- |
   | KubeNamespace | KubeNamespace | The K8S namespace to use to manage the K8S secret object. | String |  | 🔲 Unchecked |
   | KubeSecretName | KubeSecretName | The name of the K8S secret object. | String |  | 🔲 Unchecked |
   | KubeSecretType | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `tls_secret`. | String | tls_secret | 🔲 Unchecked |
   | IncludeCertChain | Include Certificate Chain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. | Bool | true | 🔲 Unchecked |
   | SeparateChain | Separate Chain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. | Bool | false | 🔲 Unchecked |
   | ServerUsername | Server Username | This should be no value or `kubeconfig` | Secret |  | 🔲 Unchecked |
   | ServerPassword | Server Password | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json | Secret |  | 🔲 Unchecked |

   The Custom Fields tab should look like this:

   ![K8STLSSecr Custom Fields Tab](docsource/images/K8STLSSecr-custom-fields-store-type-dialog.svg)

   ###### KubeNamespace
   The K8S namespace to use to manage the K8S secret object.

   ![K8STLSSecr Custom Field - KubeNamespace](docsource/images/K8STLSSecr-custom-field-KubeNamespace-dialog.svg)
   ![K8STLSSecr Custom Field - KubeNamespace](docsource/images/K8STLSSecr-custom-field-KubeNamespace-validation-options-dialog.svg)


   ###### KubeSecretName
   The name of the K8S secret object.

   ![K8STLSSecr Custom Field - KubeSecretName](docsource/images/K8STLSSecr-custom-field-KubeSecretName-dialog.svg)
   ![K8STLSSecr Custom Field - KubeSecretName](docsource/images/K8STLSSecr-custom-field-KubeSecretName-validation-options-dialog.svg)


   ###### KubeSecretType
   DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `tls_secret`.

   ![K8STLSSecr Custom Field - KubeSecretType](docsource/images/K8STLSSecr-custom-field-KubeSecretType-dialog.svg)
   ![K8STLSSecr Custom Field - KubeSecretType](docsource/images/K8STLSSecr-custom-field-KubeSecretType-validation-options-dialog.svg)


   ###### Include Certificate Chain
   Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting.

   ![K8STLSSecr Custom Field - IncludeCertChain](docsource/images/K8STLSSecr-custom-field-IncludeCertChain-dialog.svg)
   ![K8STLSSecr Custom Field - IncludeCertChain](docsource/images/K8STLSSecr-custom-field-IncludeCertChain-validation-options-dialog.svg)


   ###### Separate Chain
   Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets.

   ![K8STLSSecr Custom Field - SeparateChain](docsource/images/K8STLSSecr-custom-field-SeparateChain-dialog.svg)
   ![K8STLSSecr Custom Field - SeparateChain](docsource/images/K8STLSSecr-custom-field-SeparateChain-validation-options-dialog.svg)


   ###### Server Username
   This should be no value or `kubeconfig`


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   ###### Server Password
   The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json


   > [!IMPORTANT]
   > This field is created by the `Needs Server` on the Basic tab, do not create this field manually.


   </details>
</details>


## Installation

1. **Download the latest Kubernetes Universal Orchestrator extension from GitHub.**

    Navigate to the [Kubernetes Universal Orchestrator extension GitHub version page](https://github.com/Keyfactor/k8s-orchestrator/releases/latest). Refer to the compatibility matrix below to determine which asset should be downloaded. Then, click the corresponding asset to download the zip archive.

   | Universal Orchestrator Version | Latest .NET version installed on the Universal Orchestrator server | `rollForward` condition in `Orchestrator.runtimeconfig.json` | `k8s-orchestrator` .NET version to download |
   | --------- | ----------- | ----------- | ----------- |
   | Between `11.0.0` and `11.5.1` (inclusive) | `net8.0` | `LatestMajor` | `net8.0` |
   | `11.6` _and_ newer | `net8.0` | | `net8.0` |
   | `25.5` _and_ newer | `net10.0` | | `net10.0` |

    Unzip the archive containing extension assemblies to a known location.

    > **Note** If you don't see an asset with a corresponding .NET version, you should always assume that it was compiled for `net10.0`.

2. **Locate the Universal Orchestrator extensions directory.**

    * **Default on Windows** - `C:\Program Files\Keyfactor\Keyfactor Orchestrator\extensions`
    * **Default on Linux** - `/opt/keyfactor/orchestrator/extensions`

3. **Create a new directory for the Kubernetes Universal Orchestrator extension inside the extensions directory.**

    Create a new directory called `k8s-orchestrator`.
    > The directory name does not need to match any names used elsewhere; it just has to be unique within the extensions directory.

4. **Copy the contents of the downloaded and unzipped assemblies from __step 2__ to the `k8s-orchestrator` directory.**

5. **Restart the Universal Orchestrator service.**

    Refer to [Starting/Restarting the Universal Orchestrator service](https://software.keyfactor.com/Core-OnPrem/Current/Content/InstallingAgents/NetCoreOrchestrator/StarttheService.htm).

6. **(optional) PAM Integration**

    The Kubernetes Universal Orchestrator extension is compatible with all supported Keyfactor PAM extensions to resolve PAM-eligible secrets. PAM extensions running on Universal Orchestrators enable secure retrieval of secrets from a connected PAM provider.

    To configure a PAM provider, [reference the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam) to select an extension and follow the associated instructions to install it on the Universal Orchestrator (remote).

> The above installation steps can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/InstallingAgents/NetCoreOrchestrator/CustomExtensions.htm?Highlight=extensions).

## Defining Certificate Stores

The Kubernetes Universal Orchestrator extension implements 7 Certificate Store Types, each of which implements different functionality. Refer to the individual instructions below for each Certificate Store Type that you deemed necessary for your use case from the installation section.

<details><summary>K8SCert (K8SCert)</summary>

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SCert" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | The Kubernetes cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SCert` certificates. Specifically, one with the `K8SCert` capability. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | KubeSecretName | The name of a specific CSR to inventory. Leave empty or set to '*' to inventory ALL issued CSRs in the cluster. |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SCert certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SCert --outpath K8SCert.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SCert" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | The Kubernetes cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SCert` certificates. Specifically, one with the `K8SCert` capability. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | Properties.KubeSecretName | The name of a specific CSR to inventory. Leave empty or set to '*' to inventory ALL issued CSRs in the cluster. |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SCert --file K8SCert.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

### Inventory Modes

K8SCert supports two inventory modes:

#### Single CSR Mode (Legacy)

When `KubeSecretName` is set to a specific CSR name, the store inventories only that single CSR. This is useful when you want to track a specific certificate issued through a CSR.

**Configuration:**
- `KubeSecretName`: The name of the specific CSR to inventory (e.g., `my-app-csr`)

#### Cluster-Wide Mode

When `KubeSecretName` is left empty or set to `*`, the store inventories ALL issued CSRs in the cluster. This provides a single-pane view of all certificates issued through Kubernetes CSRs.

**Configuration:**
- `KubeSecretName`: Leave empty or set to `*`

**Note:** Only CSRs that have been approved AND have an issued certificate are included in the inventory. Pending or denied CSRs are skipped.

### Alias Patterns

- `<csr_name>` - the name of the CertificateSigningRequest (both single CSR and cluster-wide modes). This is unchanged from 1.x.

### Store Configuration

| Property | Description | Required |
|----------|-------------|----------|
| **Client Machine** | A descriptive name for the Kubernetes cluster | Yes |
| **Store Path** | Can be any value (not used for CSR inventory) | Yes |
| **Server Username** | Leave empty or set to `kubeconfig` | No |
| **Server Password** | The kubeconfig JSON for connecting to the cluster | Yes |
| **KubeSecretName** | CSR name for single mode, or empty/`*` for cluster-wide mode | No |

### Discovery

Discovery will find all CSRs in the cluster that have issued certificates and return them as potential store locations. Each discovered CSR can be added as a separate K8SCert store (single CSR mode).

### Example Use Cases

#### Track All Cluster Certificates

Create a single K8SCert store with `KubeSecretName` empty to get visibility into all certificates issued through Kubernetes CSRs:

1. Create a K8SCert store
2. Set `Client Machine` to your cluster name
3. Leave `KubeSecretName` empty
4. Run inventory to see all issued CSR certificates

#### Track a Specific Application Certificate

Create a K8SCert store for a specific CSR:

1. Create a K8SCert store
2. Set `Client Machine` to your cluster name
3. Set `KubeSecretName` to the CSR name (e.g., `my-app-client-cert`)
4. Run inventory to track that specific certificate

### Limitations

- **Read-Only**: K8SCert does not support Add or Remove operations. CSRs must be created and approved through Kubernetes APIs or kubectl.
- **No Private Keys**: CSR certificates do not include private keys in Kubernetes (the private key stays with the requestor).
- **Cluster-Scoped**: CSRs are cluster-scoped resources (not namespaced).

</details>

<details><summary>K8SCluster (K8SCluster)</summary>

In order for certificates of type `Opaque` and/or `kubernetes.io/tls` to be inventoried in `K8SCluster` store types, they must
have specific keys in the Kubernetes secret.
- `kubernetes.io/tls` secrets: required key `tls.crt`; optional keys `tls.key` and `ca.crt`. A secret with `tls.crt` but
  no `tls.key` is inventoried with its certificate(s) and no private key. A TLS secret without a non-empty `tls.crt` is
  not inventoried.
- `Opaque` secrets: every `Opaque` secret in the cluster is visited. A certificate is read from the first of `tls.crt`,
  `certificate`, `cert`, `crt`, `cert.pem`, `certificate.pem` (then `ca`, `ca-bundle`, `ca-bundle.crt`) that holds one,
  and certificates in `ca.crt` are added to it. A secret with no certificate (for example one that only holds a private
  key) contributes no inventory entry and is logged at Debug level only.
- Private key: a secret is reported as having a private key when `tls.key` (TLS) or one of `tls.key`, `key`,
  `private-key`, `key.pem`, `private-key.pem` (Opaque) is present.
- Namespaces the service account may not list secrets in: a namespace where listing secrets is denied (HTTP 403) is
  skipped and the other namespaces are inventoried. The job then completes with a **Warning** that names up to 10 of
  the skipped namespaces; every skipped namespace is logged as `AUDIT secret_list ... Outcome=FAILED:403`.
  Certificates in a skipped namespace are not part of that inventory, so Keyfactor Command no longer lists them for
  this store.
  The job **fails and nothing is submitted** when no namespace can be listed at all, and also when at least one
  namespace was skipped and the namespaces that could be listed hold no certificates. An empty inventory would make
  Keyfactor Command remove every certificate of the store, so Command's inventory is left unchanged instead.
  When more namespaces were skipped than listed, the Warning starts with a message saying so. In both cases the
  service account appears to be namespace-scoped: grant it `list secrets` in every namespace (a ClusterRole), or
  use `K8SNS` stores for the namespaces it can access.
  A namespace that is denied by design (for example `kube-system`) is skipped on every run. Once the namespaces that
  can be listed hold no certificates, every inventory therefore fails, and Command keeps listing the certificates of
  the last successful inventory. To clear them, grant the service account `list secrets` in that namespace, or replace
  the `K8SCluster` store with `K8SNS` stores for the namespaces it can access.
- A secret that cannot be read during inventory is left out and the job completes with a **Warning** naming up to 10
  such secrets (the error details are in the orchestrator log). If the secrets that could be read hold no
  certificates, the job **fails and nothing is submitted** instead, because the secrets that could not be read may be
  the ones holding the store's certificates. The same applies to `K8SNS` inventory.
- A Management Create job (Command's "create the store if missing") creates nothing, because the store is the cluster
  itself. It succeeds when the cluster answers (its namespaces can be listed). Before 2.1.0 the job failed with
  `Invalid cluster alias format: ''`, and Command retried it every few minutes.

### Storepath Patterns
- `<cluster_name>`

### Alias Patterns
- `<namespace_name>/secrets/<tls|opaque>/<secret_name>`

Inventory reports one entry per secret, holding the full certificate chain found in that secret. This alias format is
the same as in 1.x. Management Add/Remove requires exactly this form (at least four `/`-separated segments; the
namespace, type and secret name are taken from segments 1, 3 and 4).

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SCluster" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SCluster` certificates. Specifically, one with the `K8SCluster` capability. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SCluster certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SCluster --outpath K8SCluster.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SCluster" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SCluster` certificates. Specifically, one with the `K8SCluster` capability. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SCluster --file K8SCluster.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

### Terraform

A reusable Terraform module is available for this store type. See [terraform/modules/k8s-cluster](../terraform/modules/k8s-cluster/) for full documentation.

```hcl
module "cluster_store" {
  source = "./terraform/modules/k8s-cluster"

  client_machine   = "my-orchestrator"
  agent_identifier = "my-orchestrator"
  store_path       = "my-k8s-cluster"
  kubeconfig_path  = "./kubeconfig.json"
}
```

</details>

<details><summary>K8SJKS (K8SJKS)</summary>

In order for certificates of type `Opaque` to be inventoried as `K8SJKS` store types, they must have specific keys in
the Kubernetes secret.
- Valid Keys: `*.jks`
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
  dot, such as `app.keystore`, is read. Before 2.1.0 such a field was never read.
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
  first `CertificateDataFieldName` entry that names a field, or to `keystore.jks` when there is none. An entry that is only
  an extension (`jks`, or anything that starts with `.`) does not name a field, nor does a name that is not a valid Kubernetes data key (only letters, digits, `-`, `_`
  and `.`), so a store with the default value keeps `keystore.jks`.
  Before 2.1.0 it was always `keystore.jks`. An alias without a `<field>/` prefix goes to that field when the secret has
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
Private-key entries are reported with their certificate chain and the private-key flag set. Trusted-certificate entries
(for example CA trust anchors) are reported as a single certificate with the private-key flag cleared, and can be added
and removed through Management like any other alias. Before 2.1.0, trusted-certificate entries were not inventoried.

Example: `test.jks/load_balancer` where `test.jks` is the field name on the `Opaque` secret and `load_balancer` is
the certificate alias in the `jks` data store.

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SJKS" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SJKS` certificates. Specifically, one with the `K8SJKS` capability. |
   | KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | KubeSecretName | The name of the K8S secret object. |
   | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `jks`. |
   | CertificateDataFieldName | The field name to use when looking for certificate data in the K8S secret. |
   | PasswordFieldName | The field name that holds the JKS keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. |
   | PasswordIsK8SSecret | Indicates whether the password to the JKS keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | StorePasswordPath | The path to the K8S secret object to use as the password to the JKS keystore. Example: `<namespace>/<secret_name>` |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SJKS certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SJKS --outpath K8SJKS.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SJKS" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SJKS` certificates. Specifically, one with the `K8SJKS` capability. |
   | Properties.KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | Properties.KubeSecretName | The name of the K8S secret object. |
   | Properties.KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `jks`. |
   | Properties.CertificateDataFieldName | The field name to use when looking for certificate data in the K8S secret. |
   | Properties.PasswordFieldName | The field name that holds the JKS keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. |
   | Properties.PasswordIsK8SSecret | Indicates whether the password to the JKS keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.StorePasswordPath | The path to the K8S secret object to use as the password to the JKS keystore. Example: `<namespace>/<secret_name>` |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SJKS --file K8SJKS.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | StorePassword | Password to use when reading/writing to store |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

### Supported Key Types

The K8SJKS store type supports certificates with the following key algorithms:

| Key Type | Supported |
|----------|-----------|
| RSA (1024, 2048, 4096, 8192 bit) | Yes |
| ECDSA (P-256, P-384, P-521) | Yes |
| DSA (1024, 2048 bit) | Yes |
| Ed25519 | Yes |
| Ed448 | Yes |

### Terraform

A reusable Terraform module is available for this store type. See [terraform/modules/k8s-jks](../terraform/modules/k8s-jks/) for full documentation.

```hcl
module "jks_store" {
  source = "./terraform/modules/k8s-jks"

  client_machine              = "my-orchestrator"
  agent_identifier            = "my-orchestrator"
  store_path                  = "my-cluster/my-namespace/my-jks-secret"
  kubeconfig_path             = "./kubeconfig.json"
  store_password              = var.jks_password
  certificate_data_field_name = "keystore.jks"

  certificate_ids = ["12345"]
}
```

</details>

<details><summary>K8SNS (K8SNS)</summary>

In order for certificates of type `Opaque` and/or `kubernetes.io/tls` to be inventoried in `K8SNS` store types, they must 
have specific keys in the Kubernetes secret.
- `kubernetes.io/tls` secrets: required key `tls.crt`; optional keys `tls.key` and `ca.crt`. A secret with `tls.crt` but
  no `tls.key` is inventoried with its certificate(s) and no private key. A TLS secret without a non-empty `tls.crt` is
  not inventoried.
- `Opaque` secrets: every `Opaque` secret in the namespace is visited. A certificate is read from the first of `tls.crt`,
  `certificate`, `cert`, `crt`, `cert.pem`, `certificate.pem` (then `ca`, `ca-bundle`, `ca-bundle.crt`) that holds one,
  and certificates in `ca.crt` are added to it. A secret with no certificate (for example one that only holds a private
  key) contributes no inventory entry and is logged at Debug level only.
- Private key: a secret is reported as having a private key when `tls.key` (TLS) or one of `tls.key`, `key`,
  `private-key`, `key.pem`, `private-key.pem` (Opaque) is present.
- A secret that cannot be read during inventory is left out, and the job completes with a **Warning** naming up to 10
  such secrets (the error details are in the orchestrator log). If the secrets that could be read hold no
  certificates, the job **fails and nothing is submitted** instead: an empty inventory would make Keyfactor Command
  remove every certificate of the store, and the secrets that could not be read may be the ones holding them.
- If the store's namespace does not exist in the cluster, the job reports `Store not found` and submits an empty
  inventory. If the service account may not list secrets in the namespace (HTTP 403), the job fails.
- A Management Create job (Command's "create the store if missing") creates nothing, because the store is the
  namespace itself. It succeeds when the namespace exists, and fails with `Store not found: Kubernetes namespace
  '<name>' does not exist in the cluster` when it does not. The orchestrator never creates a namespace. Before 2.1.0
  the job failed with `Invalid namespace alias format: ''`, and Command retried it every few minutes.

### Storepath Patterns

- `<namespace_name>`
- `<cluster_name>/<namespace_name>`
- `<cluster_name>/namespace/<namespace_name>` (the form returned by discovery)

The namespace in the store path is always matched literally (case-insensitive), with no wildcard meaning. In particular, a
namespace that is really named `all` is inventoried like any other namespace and returns only its own secrets. The word
`all` is a keyword only in the discovery `Directories to search` field, where it selects every namespace, so such a
namespace cannot be selected by name there; add its store manually using the store path above.

### Alias Patterns

Inventory reports one entry per secret, keyed by the alias `<tls|opaque>/<secret_name>`
(for example `tls/my-tls-secret` or `opaque/my-opaque-secret`). Each entry holds the full certificate chain found in
that secret.

- `<tls|opaque>/<secret_name>` (the alias returned by inventory in 2.0 and later)
- `secrets/<tls|opaque>/<secret_name>` (the 1.x alias form; still accepted by Management Add/Remove, which uses the
  last two segments of the alias)

> **Upgrade note (1.x to 2.0):** 1.x inventory reported these entries as `secrets/<tls|opaque>/<secret_name>`. Existing
> inventory entries in Command are re-keyed on the first 2.0 inventory. See the 2.0.0 Breaking Changes in `CHANGELOG.md`.

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SNS" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SNS` certificates. Specifically, one with the `K8SNS` capability. |
   | KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SNS certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SNS --outpath K8SNS.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SNS" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SNS` certificates. Specifically, one with the `K8SNS` capability. |
   | Properties.KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SNS --file K8SNS.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

### Terraform

A reusable Terraform module is available for this store type. See [terraform/modules/k8s-ns](../terraform/modules/k8s-ns/) for full documentation.

```hcl
module "ns_store" {
  source = "./terraform/modules/k8s-ns"

  client_machine   = "my-orchestrator"
  agent_identifier = "my-orchestrator"
  store_path       = "my-cluster/namespace/my-namespace"
  kubeconfig_path  = "./kubeconfig.json"
  kube_namespace   = "my-namespace"
}
```

</details>

<details><summary>K8SPKCS12 (K8SPKCS12)</summary>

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
  dot, such as `app.keystore`, is read. Before 2.1.0 such a field was never read.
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
  Before 2.1.0 it was always `keystore.pfx`. An alias without a `<field>/` prefix goes to that field when the secret has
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
anchors) are reported as a single certificate without the flag. Before 2.1.0, every alias was flagged as having a key.

Example: `test.pkcs12/load_balancer` where `test.pkcs12` is the field name on the `Opaque` secret and `load_balancer` is
the certificate alias in the `pkcs12` data store.

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SPKCS12" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SPKCS12` certificates. Specifically, one with the `K8SPKCS12` capability. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | CertificateDataFieldName |  |
   | PasswordFieldName | The field name that holds the PKCS12 keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. |
   | PasswordIsK8SSecret | Indicates whether the password to the PKCS12 keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. |
   | KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | KubeSecretName | The name of the K8S secret object. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `pkcs12`. |
   | StorePasswordPath | The path to the K8S secret object to use as the password to the PFX/PKCS12 data. Example: `<namespace>/<secret_name>` |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SPKCS12 certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SPKCS12 --outpath K8SPKCS12.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SPKCS12" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SPKCS12` certificates. Specifically, one with the `K8SPKCS12` capability. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.CertificateDataFieldName |  |
   | Properties.PasswordFieldName | The field name that holds the PKCS12 keystore password. When `StorePasswordPath` is set, the field is read from that secret; otherwise, when `PasswordIsK8SSecret` is `true`, it is read from the keystore's own secret. |
   | Properties.PasswordIsK8SSecret | Indicates whether the password to the PKCS12 keystore is stored in a K8S secret instead of being supplied by Keyfactor Command: in the `PasswordFieldName` field of the keystore's own secret or, when `StorePasswordPath` is set, of that separate secret. |
   | Properties.KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | Properties.KubeSecretName | The name of the K8S secret object. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | Properties.KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `pkcs12`. |
   | Properties.StorePasswordPath | The path to the K8S secret object to use as the password to the PFX/PKCS12 data. Example: `<namespace>/<secret_name>` |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SPKCS12 --file K8SPKCS12.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |
   | StorePassword | Password to use when reading/writing to store |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

### Supported Key Types

The K8SPKCS12 store type supports certificates with the following key algorithms:

| Key Type | Supported |
|----------|-----------|
| RSA (1024, 2048, 4096, 8192 bit) | Yes |
| ECDSA (P-256, P-384, P-521) | Yes |
| DSA (1024, 2048 bit) | Yes |
| Ed25519 | Yes |
| Ed448 | Yes |

### Terraform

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

</details>

<details><summary>K8SSecret (K8SSecret)</summary>

In order for certificates of type `Opaque` to be inventoried as `K8SSecret` store types, they must have specific keys in
the Kubernetes secret.
- Required keys: `tls.crt` or `ca.crt`
- Additional keys: `tls.key`

### Storepath Patterns

- `<secret_name>`
- `<namespace_name>/<secret_name>`

### Alias Patterns

- `<secret_name>` (the Opaque secret name)

Inventory reports a single entry for the secret, keyed by the secret name and holding the full certificate chain
(leaf first). Management Add/Remove operates on the whole secret and does not use the alias value to select content.

> **Upgrade note (1.x to 2.0):** 1.x keyed the inventory entry by the thumbprint of the first (leaf) certificate in the
> secret. 2.0 keys it by the secret name. Existing inventory entries in Command are re-keyed on the first 2.0 inventory.
> See the 2.0.0 Breaking Changes in `CHANGELOG.md`.

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SSecret" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SSecret` certificates. Specifically, one with the `K8SSecret` capability. |
   | KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | KubeSecretName | The name of the K8S secret object. |
   | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `secret`. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8SSecret certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8SSecret --outpath K8SSecret.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8SSecret" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8SSecret` certificates. Specifically, one with the `K8SSecret` capability. |
   | Properties.KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | Properties.KubeSecretName | The name of the K8S secret object. |
   | Properties.KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `secret`. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8SSecret --file K8SSecret.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

</details>

<details><summary>K8STLSSecr (K8STLSSecr)</summary>

In order for certificates of type `kubernetes.io/tls` to be inventoried, they must have specific keys in
the Kubernetes secret.
- Required keys: `tls.crt`
- Optional keys: `tls.key`, `ca.crt`

A secret without `tls.key` is inventoried with its certificate(s) and reported as having no private key. A secret
without a non-empty `tls.crt` is not a certificate store: discovery skips it, and inventory of a configured store
returns no certificates (a warning is logged).

### Storepath Patterns

- `<secret_name>`
- `<namespace_name>/<secret_name>`

### Alias Patterns

- `<secret_name>` (the TLS secret name)

Inventory reports a single entry for the secret, keyed by the secret name and holding the full certificate chain
(leaf first). Management Add/Remove operates on the whole secret and does not use the alias value to select content.

> **Upgrade note (1.x to 2.0):** 1.x keyed the inventory entry by the thumbprint of the first (leaf) certificate in the
> secret. 2.0 keys it by the secret name. Existing inventory entries in Command are re-keyed on the first 2.0 inventory.
> See the 2.0.0 Breaking Changes in `CHANGELOG.md`.

### Store Creation

#### Manually with the Command UI

<details><summary>Click to expand details</summary>

1. **Navigate to the _Certificate Stores_ page in Keyfactor Command.**

    Log into Keyfactor Command, toggle the _Locations_ dropdown, and click _Certificate Stores_.

2. **Add a Certificate Store.**

    Click the Add button to add a new Certificate Store. Use the table below to populate the **Attributes** in the **Add** form.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8STLSSecr" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8STLSSecr` certificates. Specifically, one with the `K8STLSSecr` capability. |
   | KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | KubeSecretName | The name of the K8S secret object. |
   | KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `tls_secret`. |
   | IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

</details>

#### Using kfutil CLI

<details><summary>Click to expand details</summary>

1. **Generate a CSV template for the K8STLSSecr certificate store**

    ```shell
    kfutil stores import generate-template --store-type-name K8STLSSecr --outpath K8STLSSecr.csv
    ```
2. **Populate the generated CSV file**

    Open the CSV file, and reference the table below to populate parameters for each **Attribute**.

   | Attribute | Description |
   | --------- | ----------- |
   | Category | Select "K8STLSSecr" or the customized certificate store name from the previous step. |
   | Container | Optional container to associate certificate store with. |
   | Client Machine | This can be anything useful, recommend using the k8s cluster name or identifier. |
   | Store Path |  |
   | Orchestrator | Select an approved orchestrator capable of managing `K8STLSSecr` certificates. Specifically, one with the `K8STLSSecr` capability. |
   | Properties.KubeNamespace | The K8S namespace to use to manage the K8S secret object. |
   | Properties.KubeSecretName | The name of the K8S secret object. |
   | Properties.KubeSecretType | DEPRECATED: This property is deprecated and will be removed in a future release. The secret type is now automatically derived from the store type. This defaults to and must be `tls_secret`. |
   | Properties.IncludeCertChain | Will default to `true` if not set. If set to `false` only the leaf cert will be deployed. Note: If the certificate in Keyfactor Command does not have a private key, it will be sent in DER format (leaf certificate only), and the chain cannot be included regardless of this setting. |
   | Properties.SeparateChain | Will default to `false` if not set. Set this to `true` if you want to deploy certificate chain to the `ca.crt` field for Opaque and tls secrets. |
   | Properties.ServerUsername | This should be no value or `kubeconfig` |
   | Properties.ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

3. **Import the CSV file to create the certificate stores**

    ```shell
    kfutil stores import csv --store-type-name K8STLSSecr --file K8STLSSecr.csv
    ```

</details>

#### PAM Provider Eligible Fields
<details><summary>Attributes eligible for retrieval by a PAM Provider on the Universal Orchestrator</summary>

If a PAM provider was installed _on the Universal Orchestrator_ in the [Installation](#Installation) section, the following parameters can be configured for retrieval _on the Universal Orchestrator_.

   | Attribute | Description |
   | --------- | ----------- |
   | ServerUsername | This should be no value or `kubeconfig` |
   | ServerPassword | The credentials to use to connect to the K8S cluster API. This needs to be in `kubeconfig` format. Example: https://github.com/Keyfactor/k8s-orchestrator/tree/main/scripts/kubernetes#example-service-account-json |

Please refer to the **Universal Orchestrator (remote)** usage section ([PAM providers on the Keyfactor Integration Catalog](https://keyfactor.github.io/integrations-catalog/content/pam)) for your selected PAM provider for instructions on how to load attributes orchestrator-side.
> Any secret can be rendered by a PAM provider _installed on the Keyfactor Command server_. The above parameters are specific to attributes that can be fetched by an installed PAM provider running on the Universal Orchestrator server itself.

</details>

> The content in this section can be supplemented by the [official Command documentation](https://software.keyfactor.com/Core-OnPrem/Current/Content/ReferenceGuide/Certificate%20Stores.htm?Highlight=certificate%20store).

</details>

## Discovering Certificate Stores with the Discovery Job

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

<details><summary>K8SJKS</summary>
### K8SJKS Discovery Job

For discovery of `K8SJKS` stores you can use the following params to filter the certificates that will be discovered:
- `Directories to search` - comma separated list of namespaces to search for certificates OR `all` to search all 
namespaces. Namespace names are trimmed and `all` is case-insensitive. If left blank, only the `default` namespace is searched.
- `File name patterns to match` - comma separated list of additional K8S secret data keys (or extensions) to look for
  JKS data in. Added to the default keys: `jks`, `keystore.jks`, `truststore.jks`.
- `File name extensions to match` - comma separated list of additional secret data key names/extensions to look for. Treated
  the same as `File name patterns to match` and added to the default keys.
- `Directories to ignore` - comma separated list of namespaces to exclude from the discovery results. Applies to every
  namespace in `Directories to search`, including when it is `all`. Namespace names are trimmed and compared case-insensitively.
  Ignored namespaces are skipped before anything is listed in them, so the service account does not need permission to
  list secrets there (for example `kube-system`). Keep the value at 500 characters or fewer: Keyfactor Command 26.x
  passes only the first 500 characters to the orchestrator (see the Discovery section).

Only `Opaque` secrets that contain at least one matching data key are discovered; other `Opaque` secrets are skipped. A data
key matches when it equals an allowed key or ends with `.<allowed key>`, case-insensitively, so the default `jks` matches
`keystore.jks`, `truststore.jks` and `my-app.jks`. A keystore stored under a data key with no extension (for example
`keystore`) is not discovered unless that exact name is added via `File name patterns to match`.

</details>
<details><summary>K8SNS</summary>
### K8SNS Discovery Job

A `K8SNS` store is an entire namespace, so discovery returns **one store per namespace** (not one per secret). Each
discovered store location has the form `<cluster-name>/namespace/<namespace>` (for example `my-cluster/namespace/prod`) and
can be approved in Command as a `K8SNS` store as-is.

For discovery of `K8SNS` stores you can use the following params to select which namespaces are returned:
- `Directories to search` - comma separated list of namespaces to return OR `all` to return every namespace in the
  cluster. Namespace names are trimmed and `all` is case-insensitive. If left blank, only the `default` namespace is returned.
  A namespace that does not exist in the cluster is not returned (a warning is logged).
- `Directories to ignore` - comma separated list of namespaces to exclude from the discovery results. Applies to every
  namespace in `Directories to search`, including when it is `all`. Namespace names are trimmed and compared case-insensitively.
  Ignored namespaces are skipped before anything is listed in them, so the service account does not need permission to
  list secrets there (for example `kube-system`). Keep the value at 500 characters or fewer: Keyfactor Command 26.x
  passes only the first 500 characters to the orchestrator (see the Discovery section).

Every namespace matched by `Directories to search` (and not ignored) is returned, whether or not it currently contains
any certificate secrets. Secret-level filters such as `File name patterns to match` do not apply to `K8SNS` discovery.

</details>
<details><summary>K8SPKCS12</summary>
### K8SPKCS12 Discovery Job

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

</details>
<details><summary>K8SSecret</summary>
### K8SSecret Discovery Job

For discovery of `K8SSecret` stores you can use the following params to filter the certificates that will be discovered:
- `Directories to search` - comma separated list of namespaces to search for certificates OR `all` to search all
  namespaces. Namespace names are trimmed and `all` is case-insensitive. If left blank, only the `default` namespace is searched.
- `Directories to ignore` - comma separated list of namespaces to exclude from the discovery results. Applies to every
  namespace in `Directories to search`, including when it is `all`. Namespace names are trimmed and compared case-insensitively.
  Ignored namespaces are skipped before anything is listed in them, so the service account does not need permission to
  list secrets there (for example `kube-system`). Keep the value at 500 characters or fewer: Keyfactor Command 26.x
  passes only the first 500 characters to the orchestrator (see the Discovery section).

An `Opaque` secret is discovered only when it contains a data key that `K8SSecret` inventory reads as a certificate.
Keys are matched exactly and case-sensitively: `tls.crt`, `certificate`, `cert`, `crt`, `cert.pem`, `certificate.pem`.
Secrets that hold only a private key (`tls.key`, `key`, `private-key`, ...), only CA data (`ca`, `ca.crt`, `ca-bundle`),
or a key that merely ends in one of these names (for example `server.crt`) are not discovered.

Entries in `File name patterns to match` are added to this list and are also matched exactly (`my-bundle` matches a data
key named `my-bundle`, not `prod.my-bundle`).

> **Known limitation:** `K8SSecret` has no `CertificateDataFieldName` store property, so a secret discovered only through
> a custom pattern is listed by discovery but inventory will not read certificates from that key. Rename the key to one of
> the supported names above.

</details>
<details><summary>K8STLSSecr</summary>
### K8STLSSecr Discovery Job

For discovery of `K8STLSSecr` stores you can use the following params to filter the certificates that will be discovered:
- `Directories to search` - comma separated list of namespaces to search for certificates OR `all` to search all
  namespaces. Namespace names are trimmed and `all` is case-insensitive. If left blank, only the `default` namespace is searched.
- `Directories to ignore` - comma separated list of namespaces to exclude from the discovery results. Applies to every
  namespace in `Directories to search`, including when it is `all`. Namespace names are trimmed and compared case-insensitively.
  Ignored namespaces are skipped before anything is listed in them, so the service account does not need permission to
  list secrets there (for example `kube-system`). Keep the value at 500 characters or fewer: Keyfactor Command 26.x
  passes only the first 500 characters to the orchestrator (see the Discovery section).

Only secrets of type `kubernetes.io/tls` that contain a non-empty `tls.crt` are discovered. `tls.key` is not required: a
secret with `tls.crt` but no `tls.key` (a certificate-only TLS secret) is discovered and inventoried with its
certificate(s) and no private key.

</details>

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

## Terraform Modules

Reusable Terraform modules are available for all store types using the [Keyfactor Terraform Provider](https://registry.terraform.io/providers/keyfactor-pub/keyfactor/latest). See the [terraform/](./terraform/) directory for modules, examples, and documentation.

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

## License

Apache License 2.0, see [LICENSE](LICENSE).

## Related Integrations

See all [Keyfactor Universal Orchestrator extensions](https://github.com/orgs/Keyfactor/repositories?q=orchestrator).
