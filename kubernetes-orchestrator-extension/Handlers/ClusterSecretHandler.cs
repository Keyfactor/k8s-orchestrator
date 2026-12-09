// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Linq;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Extensions.Orchestrator.K8S.Enums;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Orchestrators.Extensions;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.Orchestrator.K8S.Handlers;

/// <summary>
/// Handler for cluster-wide certificate management.
/// Discovers and manages all TLS and Opaque secrets across all namespaces.
/// </summary>
public class ClusterSecretHandler : SecretHandlerBase
{
    /// <summary>
    /// Allowed keys for both TLS and Opaque secrets.
    /// </summary>
    private static readonly string[] DefaultAllowedKeys =
    {
        "tls.crt", "tls.key", "ca.crt",
        "certificate", "cert", "crt", "cert.pem"
    };

    /// <inheritdoc />
    public override string[] AllowedKeys => DefaultAllowedKeys;

    /// <inheritdoc />
    public override string SecretTypeName => "cluster";

    /// <inheritdoc />
    public override bool SupportsManagement => true;

    /// <summary>
    /// Initializes a new instance of the ClusterSecretHandler.
    /// </summary>
    public ClusterSecretHandler(
        KubeCertificateManagerClient kubeClient,
        ILogger logger,
        ISecretOperationContext context)
        : base(kubeClient, logger, context)
    {
    }

    #region Inventory Operations

    /// <inheritdoc />
    public override List<string> GetCertificates(long jobId)
    {
        var entries = GetInventoryEntries(jobId);
        return entries.SelectMany(e => e.Certificates).ToList();
    }

    /// <inheritdoc />
    public override Dictionary<string, List<string>> GetCertificatesWithAliases(long jobId)
    {
        var entries = GetInventoryEntries(jobId);
        return entries.ToDictionary(e => e.Alias, e => e.Certificates);
    }

    /// <inheritdoc />
    public override List<InventoryEntry> GetInventoryEntries(long jobId)
    {
        LogMethodEntry(nameof(GetInventoryEntries));

        try
        {
            var tlsEntries = new List<InventoryEntry>();
            var opaqueEntries = new List<InventoryEntry>();
            var errors = new List<string>();
            var skippedNamespaces = new List<string>();
            var failedSecrets = new List<string>();
            ResetInventoryWarnings();

            // One namespace list and one secret list per namespace; the listed secrets (with data) are handed to
            // the inner handlers so no secret is read again (GitHub issue #104). The client streams one namespace
            // at a time and each secret is converted to its (public-certificate-only) inventory entry right away, so
            // the raw secret data of the whole cluster is never resident at once; only the derived entries are kept.
            // TLS entries come first, then every Opaque entry (#101), exactly as the two separate discovery passes
            // used to order them.
            // A namespace the service account may not list secrets in (403) is skipped rather than failing the whole
            // cluster inventory; the job then reports a Warning naming it.
            var listedNamespaces = new List<string>();
            foreach (var found in KubeClient.EnumerateClusterInventorySecrets(skippedNamespaces, listedNamespaces))
            {
                ProcessSecretEntry(found, found.Kind == "tls" ? tlsEntries : opaqueEntries, errors, failedSecrets,
                    jobId);
            }

            var entries = tlsEntries.Concat(opaqueEntries).ToList();

            if (skippedNamespaces.Count > 0)
            {
                var totalNamespaces = listedNamespaces.Count + skippedNamespaces.Count;

                // Part of the cluster could not be read and what could be read holds no certificates. Submitting
                // that would be an empty inventory, and Command would remove every certificate of the store, so the
                // job fails without submitting, exactly as when no namespace can be listed at all. The test is on
                // certificates, not entries: a secret without a certificate still yields an entry, which the
                // submission drops.
                if (!AnyCertificates(entries))
                {
                    var unreadable = failedSecrets.Count > 0
                        ? $" {failedSecrets.Count} secret(s) could also not be read ({BoundedNameList(failedSecrets)})."
                        : "";
                    var message =
                        "Inventory was not submitted: the service account is not allowed to list secrets in " +
                        $"{skippedNamespaces.Count} of {totalNamespaces} namespace(s) " +
                        $"({BoundedNameList(skippedNamespaces)}), and no certificates were found in the " +
                        $"{listedNamespaces.Count} it could list ({BoundedNameList(listedNamespaces)}).{unreadable} " +
                        "Submitting an empty inventory would remove every certificate of this store from Command, " +
                        "so Command's inventory is left unchanged. The service account appears to be " +
                        "namespace-scoped: grant it 'list secrets' in every namespace (a ClusterRole) or use K8SNS " +
                        "stores for the namespaces it can access";
                    Logger.LogError("{Message}", message);
                    throw new IncompleteInventoryException(message);
                }

                // The job still completes (Warning) so the namespaces it could read are inventoried, but call out the
                // case where the result is likely not what the store owner expects. It goes first so it leads the
                // job's message in Command.
                if (skippedNamespaces.Count > listedNamespaces.Count)
                {
                    AddInventoryWarning(
                        $"The service account could list secrets in only {listedNamespaces.Count} of " +
                        $"{totalNamespaces} namespace(s), so most of the cluster was not inventoried. It appears to be " +
                        "namespace-scoped: grant it 'list secrets' in every namespace (a ClusterRole) or use K8SNS " +
                        "stores for the namespaces it can access");
                }

                // Bounded: on a namespace-scoped service account this can be most of the cluster. Each skipped
                // namespace is also logged individually at Warning by the client and has its own secret_list record.
                AddInventoryWarning(
                    $"Inventory is incomplete: the service account is not allowed to list secrets in " +
                    $"{skippedNamespaces.Count} namespace(s) ({BoundedNameList(skippedNamespaces)}); " +
                    "certificates in those namespaces were not inventoried");
            }

            if (errors.Count > 0)
            {
                Logger.LogWarning("Errors processing {Count} secrets: {Errors}",
                    errors.Count, string.Join("; ", errors));
                // Every namespace was listed, but the secrets that failed may be the ones holding certificates.
                ThrowIfUnreadableSecretsLeaveNoCertificates(entries, failedSecrets);
                // Only the secret locations go to Command; the error details stay in the log.
                AddInventoryWarning(
                    $"Inventory is incomplete: {failedSecrets.Count} secret(s) could not be read " +
                    $"({BoundedNameList(failedSecrets)}); see the orchestrator log");
            }

            return entries;
        }
        finally
        {
            LogMethodExit(nameof(GetInventoryEntries));
        }
    }

    /// <inheritdoc />
    public override bool HasPrivateKey()
    {
        // Cluster-level handler - depends on individual secrets
        return true;
    }

    #endregion

    #region Management Operations

    /// <inheritdoc />
    public override V1Secret HandleAdd(K8SJobCertificate certObj, string alias, bool overwrite)
    {
        LogMethodEntry(nameof(HandleAdd));

        try
        {
            // Create (CreateIfMissing) sends no alias and no certificate. A cluster store is the cluster itself, so
            // nothing is created: the job succeeds when the cluster answers. It used to fail with an alias-format
            // error that Command retried indefinitely (GitHub issue #107).
            if (string.IsNullOrEmpty(alias) && string.IsNullOrEmpty(certObj?.CertPem))
            {
                var count = KubeClient.VerifyClusterReachable();
                Logger.LogInformation(
                    "The cluster answered ({Count} namespaces); a cluster store needs nothing created", count);
                return VerifiedStoreResult(null);
            }

            // Parse alias to determine target secret: namespace/secrets/type/name
            var (ns, secretType, secretName) = ParseClusterAlias(alias);

            // Create context for inner handler
            var innerContext = CreateInnerContext(ns, secretName);
            var handler = CreateInnerHandler(secretType, innerContext);

            return handler.HandleAdd(certObj, alias, overwrite);
        }
        finally
        {
            LogMethodExit(nameof(HandleAdd));
        }
    }

    /// <inheritdoc />
    public override V1Secret HandleRemove(string alias)
    {
        LogMethodEntry(nameof(HandleRemove));

        try
        {
            var (ns, secretType, secretName) = ParseClusterAlias(alias);

            var innerContext = CreateInnerContext(ns, secretName);
            var handler = CreateInnerHandler(secretType, innerContext);

            return handler.HandleRemove(alias);
        }
        finally
        {
            LogMethodExit(nameof(HandleRemove));
        }
    }

    /// <inheritdoc />
    public override V1Secret CreateEmptyStore()
    {
        throw new NotSupportedException(
            "Cluster-wide stores cannot be created as empty stores. " +
            "Create individual secrets in specific namespaces instead.");
    }

    #endregion

    #region Discovery Operations

    /// <inheritdoc />
    public override List<string> DiscoverStores(string[] allowedKeys, string namespacesCsv,
        IEnumerable<string> ignoredNamespaces = null)
    {
        LogMethodEntry(nameof(DiscoverStores));

        try
        {
            var stores = new List<string>();

            // Discover TLS secrets
            stores.AddRange(KubeClient.DiscoverSecrets(
                new[] { "tls.crt" },
                "kubernetes.io/tls",
                "all",
                ignoredNamespaces: ignoredNamespaces));

            // Discover Opaque secrets with cert data. Opaque discovery only reports secrets that contain at
            // least one of these keys, so use the full handler key list (plus any job-supplied patterns).
            stores.AddRange(KubeClient.DiscoverSecrets(
                allowedKeys?.Length > 0 ? allowedKeys : AllowedKeys,
                "Opaque",
                "all",
                ignoredNamespaces: ignoredNamespaces));

            return stores.Distinct().ToList();
        }
        finally
        {
            LogMethodExit(nameof(DiscoverStores));
        }
    }

    #endregion

    #region Private Helpers

    private void ProcessSecretEntry(
        KubeCertificateManagerClient.DiscoveredSecret found,
        List<InventoryEntry> entries,
        List<string> errors,
        List<string> failedSecrets,
        long jobId)
    {
        try
        {
            var ns = found.Namespace;
            var name = found.Name;

            var innerContext = CreateInnerContext(ns, name);
            var handler = CreateInnerHandler(found.Kind, innerContext);
            handler.UseSecret(found.Secret);

            var innerEntries = handler.GetInventoryEntries(jobId);

            // Modify aliases to include full path for cluster view
            foreach (var entry in innerEntries)
            {
                entry.Alias = $"{ns}/secrets/{found.Kind}/{name}";
                entries.Add(entry);
            }
        }
        catch (Exception ex)
        {
            errors.Add($"{found.Location}: {ex.Message}");
            failedSecrets.Add($"{found.Namespace}/{found.Name}");
        }
    }

    private (string Namespace, string SecretType, string SecretName) ParseClusterAlias(string alias)
    {
        // Expected format: namespace/secrets/type/name
        var parts = alias.Split('/');
        if (parts.Length < 4)
        {
            throw new ArgumentException(
                $"Invalid cluster alias format: '{alias}'. Expected: namespace/secrets/type/name");
        }

        return (parts[0], parts[2], parts[3]);
    }

    private ISecretOperationContext CreateInnerContext(string ns, string name)
    {
        return new SimpleSecretOperationContext
        {
            KubeNamespace = ns,
            KubeSecretName = name,
            StorePath = $"{ns}/{name}",
            StorePassword = Context.StorePassword,
            PasswordSecretPath = Context.PasswordSecretPath,
            PasswordFieldName = Context.PasswordFieldName,
            PasswordIsK8SSecret = Context.PasswordIsK8SSecret,
            SeparateChain = Context.SeparateChain,
            IncludeCertChain = Context.IncludeCertChain,
            CertificateDataFieldName = Context.CertificateDataFieldName
        };
    }

    private SecretHandlerBase CreateInnerHandler(string secretType, ISecretOperationContext innerContext)
    {
        var normalizedType = SecretTypes.Normalize(secretType);

        return normalizedType switch
        {
            SecretTypes.Tls => new TlsSecretHandler(KubeClient, Logger, innerContext),
            SecretTypes.Opaque => new OpaqueSecretHandler(KubeClient, Logger, innerContext),
            _ => throw new NotSupportedException($"Inner secret type '{secretType}' not supported")
        };
    }

    #endregion
}

/// <summary>
/// Simple implementation of ISecretOperationContext for inner handlers.
/// </summary>
internal class SimpleSecretOperationContext : ISecretOperationContext
{
    public string KubeNamespace { get; init; } = string.Empty;
    public string KubeSecretName { get; init; } = string.Empty;
    public string StorePath { get; init; } = string.Empty;
    public string StorePassword { get; init; } = string.Empty;
    public string PasswordSecretPath { get; init; } = string.Empty;
    public string PasswordFieldName { get; init; } = string.Empty;
    public bool PasswordIsK8SSecret { get; init; }
    public bool SeparateChain { get; init; }
    public bool IncludeCertChain { get; init; }
    public string CertificateDataFieldName { get; init; } = string.Empty;
}
