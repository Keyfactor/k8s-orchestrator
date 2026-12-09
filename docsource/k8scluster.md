## Overview

The `K8SCluster` store type allows for a single store to manage a Kubernetes cluster's secrets of type `Opaque` and `kubernetes.io/tls`.

## Certificate Store Configuration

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
  itself. It succeeds when the cluster answers (its namespaces can be listed). Before 2.0.2 the job failed with
  `Invalid cluster alias format: ''`, and Command retried it every few minutes.

### Storepath Patterns
- `<cluster_name>`

### Alias Patterns
- `<namespace_name>/secrets/<tls|opaque>/<secret_name>`

Inventory reports one entry per secret, holding the full certificate chain found in that secret. This alias format is
the same as in 1.x. Management Add/Remove requires exactly this form (at least four `/`-separated segments; the
namespace, type and secret name are taken from segments 1, 3 and 4).

## Terraform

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
