// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Text;
using k8s.Autorest;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Extensions.Orchestrator.K8S.Enums;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Orchestrators.Extensions;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.Orchestrator.K8S.Handlers;

/// <summary>
/// Handler for Opaque secrets containing PEM-encoded certificates.
/// Opaque secrets can have various field names for certificate and key data.
/// </summary>
public class OpaqueSecretHandler : SecretHandlerBase
{
    /// <summary>
    /// Default allowed data keys for Opaque secrets containing certificates.
    /// </summary>
    private static readonly string[] DefaultAllowedKeys =
    {
        "tls.crt", "certificate", "cert", "crt", "cert.pem", "certificate.pem",
        "tls.key", "key", "private-key", "key.pem", "private-key.pem",
        "ca.crt", "ca", "ca-bundle", "ca-bundle.crt"
    };

    /// <summary>
    /// Data keys that mark an Opaque secret as a K8SSecret store during discovery: the exact keys inventory reads as
    /// the store's certificate (<see cref="DefaultAllowedKeys"/> minus the private-key and CA fields, which alone do
    /// not make a secret a certificate store).
    /// </summary>
    private static readonly string[] DiscoveryKeys =
    {
        "tls.crt", "certificate", "cert", "crt", "cert.pem", "certificate.pem"
    };

    /// <summary>
    /// Keys DiscoveryBase merges job patterns into for discovery. Intentionally narrower than the keys inventory
    /// scans (<see cref="DefaultAllowedKeys"/>): see <see cref="DiscoveryKeys"/>.
    /// </summary>
    public override string[] AllowedKeys => DiscoveryKeys;

    /// <inheritdoc />
    public override string SecretTypeName => "opaque";

    /// <inheritdoc />
    public override bool SupportsManagement => true;

    /// <inheritdoc />
    protected override string[] PrivateKeyFieldNames =>
        new[] { "tls.key", "key", "private-key", "key.pem", "private-key.pem" };

    /// <summary>
    /// Initializes a new instance of the OpaqueSecretHandler.
    /// </summary>
    public OpaqueSecretHandler(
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
        LogMethodEntry(nameof(GetCertificates));

        try
        {
            return ExtractCertificatesFromSecret(ReadStoreSecret());
        }
        finally
        {
            LogMethodExit(nameof(GetCertificates));
        }
    }

    /// <summary>
    /// Reads the store secret. Only a 404 means the store does not exist. Any other API error (403, 5xx, ...) must
    /// fail the job: reported as "not found", inventory would submit an empty inventory as Success and Command would
    /// remove the certificates.
    /// </summary>
    private V1Secret ReadStoreSecret()
    {
        try
        {
            return GetSecret();
        }
        catch (HttpOperationException ex) when (ex.Response?.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            Logger.LogError("Kubernetes Opaque secret '{Name}' was not found in namespace '{Namespace}'",
                Context.KubeSecretName, Context.KubeNamespace);
            throw new StoreNotFoundException(
                $"Kubernetes Opaque secret '{Context.KubeSecretName}' was not found in namespace '{Context.KubeNamespace}'.");
        }
    }

    private bool SecretHasPrivateKey(V1Secret secret)
    {
        if (secret?.Data == null) return false;

        foreach (var field in PrivateKeyFieldNames)
        {
            if (secret.Data.TryGetValue(field, out var keyBytes) &&
                keyBytes != null &&
                keyBytes.Length > 0)
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc />
    public override Dictionary<string, List<string>> GetCertificatesWithAliases(long jobId)
    {
        // Opaque secrets don't use aliases - return single entry with secret name as alias
        var certs = GetCertificates(jobId);
        return new Dictionary<string, List<string>>
        {
            { Context.KubeSecretName, certs }
        };
    }

    /// <inheritdoc />
    public override List<InventoryEntry> GetInventoryEntries(long jobId)
    {
        LogMethodEntry(nameof(GetInventoryEntries));

        try
        {
            // One read serves both the certificates and the private-key flag. A second read that failed used to be
            // swallowed and reported to Command as "no private key" under a Success.
            var secret = ReadStoreSecret();

            return new List<InventoryEntry>
            {
                new InventoryEntry
                {
                    Alias = Context.KubeSecretName,
                    Certificates = ExtractCertificatesFromSecret(secret),
                    HasPrivateKey = SecretHasPrivateKey(secret)
                }
            };
        }
        finally
        {
            LogMethodExit(nameof(GetInventoryEntries));
        }
    }

    /// <inheritdoc />
    public override bool HasPrivateKey()
    {
        try
        {
            return SecretHasPrivateKey(GetSecret());
        }
        // A store that does not exist has no key. Any other read failure (403, 5xx, timeout) propagates rather than
        // being reported as "no private key".
        catch (StoreNotFoundException)
        {
            return false;
        }
        catch (HttpOperationException ex) when (ex.Response?.StatusCode == System.Net.HttpStatusCode.NotFound)
        {
            return false;
        }
    }

    #endregion

    #region Management Operations

    /// <inheritdoc />
    public override V1Secret HandleAdd(K8SJobCertificate certObj, string alias, bool overwrite)
    {
        LogMethodEntry(nameof(HandleAdd));

        try
        {
            // Handle "create store if missing" - when no certificate data is provided
            if (string.IsNullOrEmpty(alias) && string.IsNullOrEmpty(certObj?.CertPem))
            {
                return HandleCreateIfMissing();
            }

            // Check if secret exists
            V1Secret existingSecret = null;
            try
            {
                existingSecret = GetSecret();
            }
            catch (StoreNotFoundException)
            {
                // Secret doesn't exist, will create new one
            }

            if (existingSecret != null && !overwrite)
            {
                if (IsSecretEmpty(existingSecret))
                {
                    Logger.LogDebug("Secret '{Name}' exists but is empty; overwriting implicitly", Context.KubeSecretName);
                }
                else
                {
                    Logger.LogWarning("Secret already exists and overwrite is false");
                    throw new InvalidOperationException(
                        $"Secret '{Context.KubeSecretName}' already exists. Set overwrite=true to replace.");
                }
            }

            // Validate cert-only updates: prevent deploying certificate without private key
            // to an existing secret that has a key (would cause key/cert mismatch)
            var incomingHasNoPrivateKey = string.IsNullOrEmpty(certObj?.PrivateKeyPem);
            if (existingSecret != null && overwrite && incomingHasNoPrivateKey)
            {
                ValidateCertOnlyUpdate(existingSecret);
            }

            // Create or update secret using the PEM helper
            return CreateOrUpdatePemSecret(
                certObj.PrivateKeyPem,
                certObj.CertPem,
                certObj.ChainPem ?? new List<string>(),
                "opaque",
                Context.SeparateChain,
                Context.IncludeCertChain);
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
            // Opaque secrets are single-entry, so remove means delete the whole secret
            DeleteSecret(alias);
            return null;
        }
        finally
        {
            LogMethodExit(nameof(HandleRemove));
        }
    }

    /// <inheritdoc />
    public override V1Secret CreateEmptyStore()
    {
        LogMethodEntry(nameof(CreateEmptyStore));

        try
        {
            // Create empty Opaque secret
            return CreateOrUpdatePemSecret(
                "",
                "",
                new List<string>(),
                "opaque",
                separateChain: false,
                includeChain: false);
        }
        finally
        {
            LogMethodExit(nameof(CreateEmptyStore));
        }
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
            // Exact (not suffix) matching: K8SSecret inventory looks the cert keys up by exact name, so discovery
            // must only report secrets inventory can actually read (e.g. not "server.crt", "api.key" or a lone "ca").
            var keys = allowedKeys?.Length > 0 ? allowedKeys : AllowedKeys;
            Logger.LogDebug("Opaque discovery using exact match on keys: [{Keys}]", string.Join(", ", keys));
            return KubeClient.DiscoverSecrets(keys, "Opaque", namespacesCsv, opaqueKeyMatch: OpaqueKeyMatch.Exact,
                ignoredNamespaces: ignoredNamespaces);
        }
        finally
        {
            LogMethodExit(nameof(DiscoverStores));
        }
    }

    #endregion

    #region Private Helpers

    // ValidateCertOnlyUpdate is inherited from SecretHandlerBase.
    // OpaqueSecretHandler overrides PrivateKeyFieldNames to include all common key field names.

    private List<string> ExtractCertificatesFromSecret(V1Secret secret)
    {
        if (secret.Data == null)
        {
            // Debug, not Warning: K8SCluster/K8SNS inventory visits every Opaque secret in scope, and a secret with no
            // data is ordinary there. For a single K8SSecret store the job result already reports it ("No
            // certificates found in store '<path>'").
            Logger.LogDebug("Secret '{Name}' has no data", Context.KubeSecretName);
            return new List<string>();
        }

        var keys = BuildAllowedKeys(DefaultAllowedKeys);
        return CertExtractor.ExtractFromSecretData(
            secret.Data,
            keys,
            Context.KubeSecretName,
            Context.KubeNamespace);
    }

    #endregion
}
