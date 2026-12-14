// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Linq;
using System.Runtime.ExceptionServices;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using k8s;
using k8s.Autorest;
using k8s.Exceptions;
using k8s.KubeConfigModels;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Enums;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Extensions.Orchestrator.K8S.Services;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Logging;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.PKI.Extensions;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace Keyfactor.Extensions.Orchestrator.K8S.Clients;

/// <summary>
/// Provides Kubernetes API client operations for certificate management.
/// Handles authentication, secret CRUD operations, certificate signing requests,
/// and discovery of certificate stores across namespaces and clusters.
/// </summary>
public class KubeCertificateManagerClient
{
    private readonly ILogger _logger;
    private readonly KubeconfigParser _kubeconfigParser;
    private readonly CertificateOperations _certificateOperations;
    private SecretOperations _secretOperations;

    /// <summary>
    /// Command JobHistoryId of the job using this client; written into every secret AUDIT record so concurrent
    /// jobs' records can be told apart. Set by the job after the client is created.
    /// </summary>
    public long? AuditJobHistoryId
    {
        get => _secretOperations?.JobHistoryId;
        set
        {
            if (_secretOperations != null) _secretOperations.JobHistoryId = value;
        }
    }

    /// <summary>
    /// Logger the AUDIT records of this client's secret calls are written to (<see cref="AuditLog.Category"/>).
    /// Handlers use it for the audit records they write themselves, so the whole trail shares one logger.
    /// </summary>
    internal ILogger AuditLogger => _secretOperations?.AuditLogger ?? AuditLog.CreateLogger();

    /// <summary>
    /// Initializes a new instance of the <see cref="KubeCertificateManagerClient"/> class.
    /// </summary>
    /// <param name="kubeconfig">JSON-formatted kubeconfig containing cluster, user, and context information.</param>
    /// <param name="useSSL">When true, validates TLS certificates; when false, skips TLS verification.</param>
    public KubeCertificateManagerClient(string kubeconfig, bool useSSL = true)
    {
        _logger = LogHandler.GetClassLogger(MethodBase.GetCurrentMethod()?.DeclaringType);
        _kubeconfigParser = new KubeconfigParser(_logger);
        _certificateOperations = new CertificateOperations(_logger);
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("Kubeconfig: {Kubeconfig}", LoggingUtilities.RedactKubeconfig(kubeconfig));
        _logger.LogTrace("UseSSL: {UseSSL}", useSSL);

        Client = GetKubeClient(kubeconfig);
        _secretOperations = new SecretOperations(Client, _logger);
        ConfigJson = kubeconfig;
        if (string.IsNullOrWhiteSpace(kubeconfig))
        {
            // No kubeconfig is the supported in-cluster mode (GetKubeClient above logs which identity it uses), not a
            // parse failure, so it is not logged as an Error/Warning on every job (GitHub issue #108).
            _logger.LogDebug("No kubeconfig supplied; no kubeconfig details to parse");
            ConfigObj = new K8SConfiguration();
        }
        else
        {
            try
            {
                ConfigObj = _kubeconfigParser.Parse(kubeconfig, !useSSL); // invert useSSL to skip TLS verification
                _logger.LogDebug("Successfully parsed kubeconfig for cluster: {ClusterName}", ConfigObj.CurrentContext ?? "unknown");
            }
            catch (Exception ex)
            {
                _logger.LogWarning("Failed to parse kubeconfig, using empty configuration: {Message}", ex.Message);
                ConfigObj = new K8SConfiguration();
            }
        }
        _logger.MethodExit(LogLevel.Debug);
    }

    /// <summary>
    /// Gets or sets the raw JSON kubeconfig string.
    /// </summary>
    private string ConfigJson { get; set; }

    /// <summary>
    /// Gets the parsed Kubernetes configuration object.
    /// </summary>
    private K8SConfiguration ConfigObj { get; }

    /// <summary>
    /// Gets or sets the Kubernetes API client instance.
    /// </summary>
    private IKubernetes Client { get; set; }

    /// <summary>
    /// Sanitizes a cluster name that may be a raw API server URL (e.g. "https://10.43.0.1/")
    /// so that it is safe to embed as a path segment in discovery location strings.
    /// When the value is an absolute URI (username/password auth — no kubeconfig), only the
    /// <see cref="Uri.Host"/> component is kept (e.g. "https://10.43.0.1/" → "10.43.0.1").
    /// Non-URI values (normal kubeconfig cluster names) are returned unchanged.
    /// </summary>
    /// <param name="clusterName">Raw value from <see cref="GetClusterName"/> or <see cref="GetHost"/>.</param>
    /// <returns>A slash-free identifier suitable for use as the first segment of a location string.</returns>
    public static string SanitizeClusterName(string clusterName)
    {
        if (string.IsNullOrEmpty(clusterName))
            return clusterName;

        if (Uri.TryCreate(clusterName, UriKind.Absolute, out var uri))
            return uri.Host;

        return clusterName;
    }

    /// <summary>
    /// Gets the name of the Kubernetes cluster from the configuration.
    /// Falls back to the host URL if the cluster name cannot be determined.
    /// </summary>
    /// <returns>The cluster name or host URL.</returns>
    public string GetClusterName()
    {
        _logger.MethodEntry(LogLevel.Debug);
        try
        {
            if (ConfigObj == null)
            {
                _logger.LogWarning("ConfigObj is null, falling back to GetHost()");
                var host = GetHost();
                _logger.MethodExit(LogLevel.Debug);
                return host;
            }
            if (ConfigObj.Clusters == null)
            {
                _logger.LogWarning("ConfigObj.Clusters is null, falling back to GetHost()");
                var host = GetHost();
                _logger.MethodExit(LogLevel.Debug);
                return host;
            }
            var clusterName = ConfigObj.Clusters.FirstOrDefault()?.Name;
            _logger.LogDebug("Returning cluster name: {ClusterName}", clusterName);
            _logger.MethodExit(LogLevel.Debug);
            return clusterName;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Error getting cluster name from ConfigObj, attempting to return client base uri");
            var host = GetHost();
            _logger.MethodExit(LogLevel.Debug);
            return host;
        }
    }

    /// <summary>
    /// Gets the base URL of the Kubernetes API server.
    /// </summary>
    /// <returns>The API server base URL as a string.</returns>
    /// <exception cref="InvalidOperationException">Thrown when the client or its BaseUri is null.</exception>
    public string GetHost()
    {
        _logger.MethodEntry(LogLevel.Debug);
        if (Client == null)
        {
            _logger.LogError("Client is null in GetHost()");
            throw new InvalidOperationException("Kubernetes client is not initialized. Check kubeconfig configuration.");
        }
        if (Client.BaseUri == null)
        {
            _logger.LogError("Client.BaseUri is null in GetHost()");
            throw new InvalidOperationException("Kubernetes client BaseUri is null. Check kubeconfig configuration.");
        }
        var host = Client.BaseUri.ToString();
        _logger.LogDebug("Returning host: {Host}", host);
        _logger.MethodExit(LogLevel.Debug);
        return host;
    }

    /// <summary>
    /// Creates and configures a Kubernetes API client from the provided kubeconfig.
    /// Implements retry logic for transient connection failures.
    /// </summary>
    /// <param name="kubeconfig">JSON-formatted kubeconfig string.</param>
    /// <returns>Configured IKubernetes client instance.</returns>
    private IKubernetes GetKubeClient(string kubeconfig)
    {
        _logger.MethodEntry(LogLevel.Debug);

        // In-cluster: if no kubeconfig is provided and KUBERNETES_SERVICE_HOST is set, the plugin is
        // running inside a pod. Use the projected service account token mounted by kubelet — it is
        // auto-rotated every hour and never needs to be stored in Keyfactor Command.
        if (string.IsNullOrWhiteSpace(kubeconfig) &&
            !string.IsNullOrEmpty(Environment.GetEnvironmentVariable("KUBERNETES_SERVICE_HOST")))
        {
            _logger.LogInformation("No kubeconfig provided and KUBERNETES_SERVICE_HOST detected — using projected service account token (in-cluster)");
            try
            {
                var inClusterConfig = KubernetesClientConfiguration.InClusterConfig();
                var inClusterClient = new Kubernetes(inClusterConfig);
                Client = inClusterClient;
                _logger.MethodExit(LogLevel.Debug);
                return inClusterClient;
            }
            catch (KubeConfigException ex)
            {
                _logger.LogError("In-cluster config failed despite KUBERNETES_SERVICE_HOST being set: {Message}", ex.Message);
                throw new InvalidOperationException(
                    $"Failed to initialize in-cluster Kubernetes client. Ensure the pod's ServiceAccount has the required RBAC permissions. Error: {ex.Message}", ex);
            }
        }

        // Use the parser; handle initialization order (parser may not be set yet in constructor)
        var parser = _kubeconfigParser ?? new KubeconfigParser(_logger);
        _logger.LogDebug("Calling KubeconfigParser.Parse()");
        var k8SConfiguration = parser.Parse(kubeconfig);
        _logger.LogDebug("Finished calling KubeconfigParser.Parse()");

        KubernetesClientConfiguration config;
        try
        {
            _logger.LogDebug("Calling BuildConfigFromConfigObject()");
            config = KubernetesClientConfiguration.BuildConfigFromConfigObject(k8SConfiguration);
            _logger.LogDebug("Finished calling BuildConfigFromConfigObject()");
        }
        catch (Exception e)
        {
            _logger.LogError("Error building config from config object: {Error}", e.Message);
            config = KubernetesClientConfiguration.BuildDefaultConfig();
        }

        _logger.LogDebug("Creating Kubernetes client");
        try
        {
            IKubernetes client = new Kubernetes(config);
            _logger.LogDebug("Finished creating Kubernetes client");

            Client = client;
            _logger.MethodExit(LogLevel.Debug);
            return client;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to create Kubernetes client: {Message}", ex.Message);
            _logger.LogError("Config Host: {Host}", config?.Host ?? "null");
            throw new InvalidOperationException($"Failed to create Kubernetes client. Check kubeconfig configuration. Error: {ex.Message}", ex);
        }
    }

    public V1Secret CreateOrUpdateCertificateStoreSecret(string keyPem, string certPem, List<string> chainPem,
        string secretName,
        string namespaceName, string secretType, bool append = false, bool overwrite = false, bool remove = false, bool separateChain = true, bool includeChain = true)
    {
        _logger.LogTrace("Entered CreateOrUpdateCertificateStoreSecret()");

        var k8SSecretData = _secretOperations.BuildNewSecret(secretName, namespaceName, secretType, keyPem, certPem, chainPem, separateChain, includeChain);

        // Read-then-branch, matching SecretOperations.CreateOrUpdateSecret (used by the JKS/PKCS12 handlers).
        // GetSecret returns null only on a typed 404 NotFound; any other API error (403, 422, 5xx, ...) throws
        // and propagates to the job so it is reported as a Failure instead of a silent no-op (GitHub issue #91).
        var existingSecret = _secretOperations.GetSecret(secretName, namespaceName);
        if (existingSecret != null)
        {
            _logger.LogDebug("Secret {SecretName} already exists in namespace {Namespace}, attempting to update secret...",
                secretName, namespaceName);
            _logger.LogTrace("Calling UpdateSecretStore()");
            return UpdateSecretStore(secretName, namespaceName, secretType, certPem, keyPem, k8SSecretData, append,
                overwrite);
        }

        _logger.LogDebug("Attempting to create new secret {SecretName} in namespace {Namespace}", secretName, namespaceName);
        try
        {
            _logger.LogDebug("Calling CreateNamespacedSecret()");
            // Through SecretOperations so the write leaves an AUDIT secret_write record.
            var secretResponse = _secretOperations.CreateSecret(k8SSecretData, namespaceName);
            _logger.LogDebug("Finished calling CreateNamespacedSecret()");
            _logger.LogTrace("Exiting CreateOrUpdateCertificateStoreSecret()");
            return secretResponse;
        }
        catch (HttpOperationException e) when (e.Response?.StatusCode == HttpStatusCode.Conflict)
        {
            // The secret was created between our read and the create call (write race) — fall back to update.
            // Typed status check instead of the previous e.Message.Contains("Conflict") free-text match;
            // any other HttpOperationException propagates and fails the job rather than being swallowed.
            _logger.LogWarning(
                "Secret {SecretName} was created concurrently in namespace {Namespace}, attempting to update secret...",
                secretName, namespaceName);
            _logger.LogTrace("Calling UpdateSecretStore()");
            return UpdateSecretStore(secretName, namespaceName, secretType, certPem, keyPem, k8SSecretData, append,
                overwrite);
        }
    }


    /// <summary>
    /// Parses a password secret path into namespace and secret name components.
    /// </summary>
    /// <param name="passwordSecretPath">Path in format "namespace/secretName".</param>
    /// <returns>Tuple of (namespace, secretName).</returns>
    private (string Namespace, string SecretName) ParsePasswordSecretPath(string passwordSecretPath)
    {
        var parts = passwordSecretPath.Split("/");
        var secretNamespace = parts[0];
        var secretName = parts[^1];
        _logger.LogTrace("Parsed password path: {Namespace}/{SecretName}", secretNamespace, secretName);
        return (secretNamespace, secretName);
    }

    public V1Secret ReadBuddyPass(string secretName, string passwordSecretPath)
    {
        _logger.MethodEntry();
        // Only the namespace is extracted from the path; the caller-supplied secretName is authoritative.
        var (passwordNamespace, _) = ParsePasswordSecretPath(passwordSecretPath);
        _logger.LogDebug("Looking up buddy secret {SecretName} in namespace {Namespace}",
            secretName, passwordNamespace);

        var passwordSecretResponse = _secretOperations.GetSecret(secretName, passwordNamespace);
        if (passwordSecretResponse == null)
        {
            throw new StoreNotFoundException($"K8S password secret NotFound: {passwordNamespace}/secrets/{secretName}");
        }

        _logger.LogDebug("Successfully found buddy secret {SecretName} in namespace {Namespace}",
            secretName, passwordNamespace);
        _logger.MethodExit();
        return passwordSecretResponse;
    }

    private V1Secret UpdateOpaqueSecret(string secretName, string namespaceName, V1Secret existingSecret,
        V1Secret newSecret)
    {
        _logger.LogTrace("Entered UpdateOpaqueSecret()");

        // Update tls.key only if provided in the new secret (certificate-only updates don't have tls.key)
        if (newSecret.Data.TryGetValue("tls.key", out var newKeyData))
        {
            existingSecret.Data["tls.key"] = newKeyData;
        }
        else
        {
            _logger.LogDebug("No private key provided in update - keeping existing tls.key if present");
        }

        // Always update tls.crt
        existingSecret.Data["tls.crt"] = newSecret.Data["tls.crt"];

        // Use the new secret's ca.crt field as the source of truth for whether the chain should be separate.
        // Do NOT gate on whether the existing secret already has ca.crt — on first write to an empty store
        // the existing secret will never have ca.crt, which caused the chain to be concatenated into tls.crt
        // even when SeparateChain=true.
        if (newSecret.Data.TryGetValue("ca.crt", out var chainBytes))
        {
            _logger.LogDebug("New secret has ca.crt, storing chain separately in '{Namespace}/{Name}'",
                namespaceName, secretName);
            existingSecret.Data["ca.crt"] = chainBytes;
            _logger.LogTrace("ca.crt: {CaCrt}", LoggingUtilities.RedactCertificatePem(System.Text.Encoding.UTF8.GetString(chainBytes)));
        }
        else
        {
            _logger.LogDebug("No separate chain in new secret, only updating tls.crt for '{Namespace}/{Name}'",
                namespaceName, secretName);
            _logger.LogTrace("updated tls.crt: {TlsCrt}", LoggingUtilities.RedactCertificatePem(System.Text.Encoding.UTF8.GetString(existingSecret.Data["tls.crt"])));
        }

        _logger.LogDebug("Attempting to update secret {SecretName} in namespace {Namespace}", secretName, namespaceName);
        _logger.LogTrace("Calling ReplaceNamespacedSecret()");
        // existingSecret was read by name, so its Metadata.Name is secretName.
        var secretResponse = _secretOperations.UpdateSecret(existingSecret, namespaceName);
        _logger.LogTrace("Finished calling ReplaceNamespacedSecret()");
        _logger.LogTrace("Exiting UpdateOpaqueSecret()");
        return secretResponse;
    }

    private V1Secret UpdateSecretStore(string secretName, string namespaceName, string secretType, string certPem,
        string keyPem, V1Secret newData, bool append,
        bool overwrite = false)
    {
        _logger.LogTrace("Entered UpdateSecretStore()");
        _logger.LogTrace("Calling ReadNamespacedSecret()");
        // Returns null if the secret was deleted since it was found; handled below.
        var existingSecret = _secretOperations.GetSecret(secretName, namespaceName);
        _logger.LogTrace("Finished calling ReadNamespacedSecret()");
        if (existingSecret == null)
        {
            var errMsg =
                $"Update {secretType} secret {secretName} in Kubernetes namespace {namespaceName} on {GetHost()} failed: the secret no longer exists (it was deleted after it was found). Retry the job.";
            _logger.LogError(errMsg);
            throw new Exception(errMsg);
        }

        // Normalize the secret type to handle variants (e.g., "opaque" -> "secret", "tls" stays "tls")
        var normalizedType = SecretTypes.Normalize(secretType);
        _logger.LogTrace("Entering switch statement for secret type {OriginalType} (normalized: {NormalizedType})",
            secretType, normalizedType);

        // Route based on normalized type using SecretTypes helpers
        if (SecretTypes.IsOpaqueType(normalizedType))
        {
            _logger.LogInformation("Attempting to update opaque secret {SecretName} in namespace {Namespace}",
                secretName, namespaceName);
            _logger.LogTrace("Calling UpdateOpaqueSecret()");
            return UpdateOpaqueSecret(secretName, namespaceName, existingSecret, newData);
        }

        if (SecretTypes.IsTlsType(normalizedType))
        {
            _logger.LogInformation("Attempting to update tls secret {SecretName} in namespace {Namespace}",
                secretName, namespaceName);
            newData.Metadata.ResourceVersion = existingSecret.Metadata.ResourceVersion;
            _logger.LogTrace("Calling ReplaceNamespacedSecret()");
            // newData comes from BuildNewSecret, so its Metadata.Name is secretName.
            var secretResponse = _secretOperations.UpdateSecret(newData, namespaceName);
            _logger.LogTrace("Finished calling ReplaceNamespacedSecret()");
            _logger.LogTrace("Exiting UpdateSecretStore()");
            return secretResponse;
        }

        var dErrMsg =
            $"Secret type '{secretType}' not implemented. Unable to create or update certificate store {secretName} in {namespaceName} on {GetHost()}.";
        _logger.LogError(dErrMsg);
        _logger.LogTrace("Exiting UpdateSecretStore()");
        throw new NotImplementedException(dErrMsg);
    }

    public V1Secret GetCertificateStoreSecret(string secretName, string namespaceName)
    {
        _logger.LogDebug("Reading secret {SecretName} in namespace {Namespace} from {Host}",
            secretName, namespaceName, GetHost());
        var secret = _secretOperations.GetSecret(secretName, namespaceName);
        if (secret == null)
        {
            throw new StoreNotFoundException($"K8S secret NotFound: {namespaceName}/secrets/{secretName}");
        }
        return secret;
    }

    public V1Status DeleteCertificateStoreSecret(string secretName, string namespaceName, string storeType,
        string alias)
    {
        _logger.LogTrace("Entered DeleteCertificateStoreSecret()");
        _logger.LogDebug("Deleting secret {SecretName} in namespace {Namespace}, type: {StoreType}",
            secretName, namespaceName, storeType);

        switch (storeType)
        {
            case "secret":
            case "opaque":
            case "tls_secret":
            case "tls":
                _logger.LogDebug("Deleting secret via SecretOperations");
                return _secretOperations.DeleteSecret(secretName, namespaceName);

            case "certificate":
                _logger.LogDebug("Deleting Certificate Signing Request {SecretName} on {Host}", secretName, GetHost());
                _ = Client.CertificatesV1.DeleteCertificateSigningRequest(secretName, new V1DeleteOptions());
                var errMsg = "DeleteCertificateStoreSecret not implemented for 'certificate' type.";
                _logger.LogError(errMsg);
                throw new NotImplementedException(errMsg);

            default:
                var dErrMsg = $"DeleteCertificateStoreSecret not implemented for type '{storeType}'.";
                _logger.LogError(dErrMsg);
                throw new NotImplementedException(dErrMsg);
        }
    }

    public List<string> DiscoverCertificates()
    {
        _logger.LogTrace("Entered DiscoverCertificates()");
        var locations = new List<string>();
        _logger.LogDebug("Discovering certificates from k8s certificate resources.");
        _logger.LogTrace("Calling CertificatesV1.ListCertificateSigningRequest()");
        var csr = Client.CertificatesV1.ListCertificateSigningRequest();
        _logger.LogTrace("Finished calling CertificatesV1.ListCertificateSigningRequest()");
        _logger.LogTrace("csr.Items.Count: {Count}", csr.Items.Count);

        _logger.LogTrace("Entering foreach loop to add certificate locations to list.");
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        foreach (var cr in csr)
        {
            _logger.LogTrace("cr.Metadata.Name: {Name}", cr.Metadata.Name);
            _logger.LogDebug("Parsing certificate from certificate resource.");
            var utfCert = cr.Status.Certificate != null ? Encoding.UTF8.GetString(cr.Status.Certificate) : "";
            _logger.LogDebug("Parsing certificate signing request from certificate resource.");
            var utfCsr = cr.Spec.Request != null
                ? Encoding.UTF8.GetString(cr.Spec.Request, 0, cr.Spec.Request.Length)
                : "";

            if (utfCsr != "") _logger.LogTrace("utfCsr length: {Length}", utfCsr.Length);
            if (utfCert == "")
            {
                _logger.LogWarning("CSR has not been signed yet. Skipping.");
                continue;
            }

            _logger.LogDebug("Parsing certificate using BouncyCastle.");
            var cert = Keyfactor.Extensions.Orchestrator.K8S.Utilities.CertificateUtilities.ParseCertificateFromPem(utfCert);
            _logger.LogTrace("cert subject: {Subject}", cert?.SubjectDN?.ToString());

            _logger.LogDebug("Getting certificate Common Name.");
            var certName = cert.CommonName();
            _logger.LogTrace("certName: {CertName}", certName);

            _logger.LogDebug("Adding certificate {CertName} discovered location to list", certName);
            locations.Add($"{clusterName}/certificate/{certName}");
        }

        _logger.LogDebug("Completed discovering certificates from k8s certificate resources.");
        _logger.LogTrace("locations.Count: {Count}", locations.Count);
        _logger.MethodExit(LogLevel.Debug);
        return locations;
    }

    /// <summary>
    /// Gets the status of a Kubernetes Certificate Signing Request.
    /// Returns the signed certificate PEM if the CSR has been approved and signed.
    /// </summary>
    /// <param name="name">Name of the CSR resource.</param>
    /// <returns>Array containing the certificate PEM, or empty if not yet signed.</returns>
    public string[] GetCertificateSigningRequestStatus(string name)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("CSR Name: {Name}", name);
        _logger.LogDebug("Attempting to read {Name} certificate signing request from {Host}...", name, GetHost());
        var cr = Client.CertificatesV1.ReadCertificateSigningRequest(name);
        _logger.LogDebug("Successfully read {Name} certificate signing request from {Host}", name, GetHost());
        _logger.LogTrace("cr status: {Status}", cr?.Status?.Conditions?.FirstOrDefault()?.Type);
        _logger.LogTrace("Attempting to parse certificate from certificate resource.");

        // Check if CSR has been signed yet
        if (cr.Status?.Certificate == null || cr.Status.Certificate.Length == 0)
        {
            _logger.LogInformation($"CSR {name} has no certificate yet (pending or denied). Returning empty inventory.");
            _logger.LogTrace("Exiting GetCertificateSigningRequestStatus() - no certificate");
            return Array.Empty<string>();
        }

        var utfCert = Encoding.UTF8.GetString(cr.Status.Certificate);
        _logger.LogTrace("utfCert length: {Length}", utfCert.Length);

        _logger.LogDebug("Attempting to parse certificate from certificate resource {Name}", name);
        var cert = Keyfactor.Extensions.Orchestrator.K8S.Utilities.CertificateUtilities.ParseCertificateFromPem(utfCert);
        _logger.LogTrace("cert subject: {Subject}", cert?.SubjectDN?.ToString());
        _logger.MethodExit(LogLevel.Debug);
        return new[] { utfCert };
    }

    /// <summary>
    /// Lists all Certificate Signing Requests in the cluster and returns their issued certificates.
    /// Only returns CSRs that have been approved and have a signed certificate.
    /// </summary>
    /// <returns>Dictionary mapping CSR name to certificate PEM string.</returns>
    public Dictionary<string, string> ListAllCertificateSigningRequests()
    {
        _logger.MethodEntry(LogLevel.Debug);
        var results = new Dictionary<string, string>();

        _logger.LogDebug("Listing all Certificate Signing Requests from cluster {Host}", GetHost());
        var csrList = Client.CertificatesV1.ListCertificateSigningRequest();
        _logger.LogDebug("Found {Count} CSRs in cluster", csrList.Items.Count);

        foreach (var csr in csrList.Items)
        {
            var csrName = csr.Metadata.Name;
            _logger.LogTrace("Processing CSR: {Name}", csrName);

            // Skip CSRs that haven't been signed yet
            if (csr.Status?.Certificate == null || csr.Status.Certificate.Length == 0)
            {
                _logger.LogDebug("CSR {Name} has no certificate (pending or denied), skipping", csrName);
                continue;
            }

            var utfCert = Encoding.UTF8.GetString(csr.Status.Certificate);
            _logger.LogTrace("CSR {Name} has certificate (length: {Length})", csrName, utfCert.Length);

            results[csrName] = utfCert;
        }

        _logger.LogDebug("Returning {Count} issued certificates from CSRs", results.Count);
        _logger.MethodExit(LogLevel.Debug);
        return results;
    }

    /// <summary>
    /// Reads a DER-encoded certificate from a base64 string.
    /// </summary>
    /// <param name="derString">Base64-encoded DER certificate data.</param>
    /// <returns>Parsed X509Certificate object.</returns>
    public X509Certificate ReadDerCertificate(string derString) => _certificateOperations.ReadDerCertificate(derString);

    /// <summary>
    /// Reads a PEM-encoded certificate from a string.
    /// </summary>
    /// <param name="pemString">PEM-encoded certificate string.</param>
    /// <returns>Parsed X509Certificate object, or null if not a valid certificate.</returns>
    public X509Certificate ReadPemCertificate(string pemString) => _certificateOperations.ReadPemCertificate(pemString);

    /// <summary>
    /// Extracts a private key from a PKCS12 store and converts it to PEM format.
    /// Supports RSA, EC, Ed25519, and Ed448 private keys.
    /// </summary>
    /// <param name="store">The PKCS12 store containing the private key.</param>
    /// <param name="password">Password for the store (currently unused, key is already decrypted).</param>
    /// <param name="format">The desired PEM format (PKCS1 or PKCS8). Defaults to PKCS8.</param>
    /// <returns>PEM-formatted private key string.</returns>
    /// <exception cref="Exception">Thrown when no private key is found or key type is unsupported.</exception>
    public string ExtractPrivateKeyAsPem(Pkcs12Store store, string password, PrivateKeyFormat format = PrivateKeyFormat.Pkcs8)
        => _certificateOperations.ExtractPrivateKeyAsPem(store, password, format);

    /// <summary>
    /// Loads a certificate chain from PEM data containing multiple certificates.
    /// </summary>
    /// <param name="pemData">PEM string potentially containing multiple certificates.</param>
    /// <returns>List of parsed X509Certificate objects.</returns>
    public List<X509Certificate> LoadCertificateChain(string pemData) => _certificateOperations.LoadCertificateChain(pemData);

    /// <summary>
    /// Converts a BouncyCastle X509Certificate to PEM format.
    /// </summary>
    /// <param name="certificate">The certificate to convert.</param>
    /// <returns>PEM-formatted certificate string.</returns>
    public string ConvertToPem(X509Certificate certificate) => _certificateOperations.ConvertToPem(certificate);

    /// <summary>
    /// Discovers secrets across namespaces in the Kubernetes cluster.
    /// Filters by secret type and allowed keys.
    /// </summary>
    /// <param name="allowedKeys">Array of allowed secret data field names.</param>
    /// <param name="secType">Secret type filter (e.g., "Opaque", "kubernetes.io/tls").</param>
    /// <param name="ns">Namespace to search, or "default".</param>
    /// <param name="namespaceIsStore">When true, treats entire namespace as a single store.</param>
    /// <param name="clusterIsStore">When true, treats entire cluster as a single store.</param>
    /// <param name="opaqueKeyMatch">
    /// How Opaque secrets are matched against <paramref name="allowedKeys"/>. Enumerating every Opaque secret
    /// requires <see cref="OpaqueKeyMatch.AllSecrets"/> explicitly; a null/empty <paramref name="allowedKeys"/> never
    /// means "everything".
    /// </param>
    /// <param name="ignoredNamespaces">
    /// Namespaces to exclude (case-insensitive, whitespace-tolerant). They are dropped from the namespace list
    /// BEFORE any secrets are listed, so no API call is made against them (a service account without
    /// <c>list secrets</c> in an ignored namespace must not fail discovery).
    /// </param>
    /// <returns>List of discovered secret locations.</returns>
    public List<string> DiscoverSecrets(
        string[] allowedKeys, string secType, string ns = "default",
        bool namespaceIsStore = false, bool clusterIsStore = false,
        OpaqueKeyMatch opaqueKeyMatch = OpaqueKeyMatch.Suffix,
        IEnumerable<string> ignoredNamespaces = null)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace(
            "Parameters - AllowedKeys: [{Keys}], SecType: {SecType}, Namespace: {Ns}, OpaqueKeyMatch: {Match}",
            string.Join(", ", allowedKeys ?? Array.Empty<string>()), secType, ns, opaqueKeyMatch);
        var locations = new List<string>();
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        _logger.LogTrace("ClusterName: {ClusterName}", clusterName);

        // Cluster-level discovery shortcut
        if (secType == "cluster")
        {
            _logger.LogTrace("Discovering cluster-level secrets");
            locations.Add(clusterName);
            return locations;
        }

        // Fetch namespaces and selected namespaces based on the ns parameter
        var namespaces = FetchNamespaces(clusterName).ToList();
        var nsList = (ns ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        _logger.LogDebug("Requested namespaces: [{Requested}]; cluster has {Count} namespaces",
            string.Join(", ", nsList), namespaces.Count);

        // Discovery jobs: "all" in the namespace list is the documented wildcard keyword.
        var matched = FilterNamespaces(namespaces, nsList, allKeywordIsWildcard: true).ToList();
        if (matched.Count == 0)
            _logger.LogWarning(
                "None of the requested namespaces [{Requested}] matched any of the {Count} namespaces in the cluster. " +
                "Use 'all' to search every namespace",
                string.Join(", ", nsList.Select(LogEscaping.Escape)), namespaces.Count);

        matched = ExcludeIgnoredNamespaces(matched, ignoredNamespaces);

        foreach (var nsObj in matched)
        {
            if (secType == "namespace")
            {
                AddNamespaceLocation(locations, clusterName, nsObj.Metadata.Name);
                continue;
            }

            DiscoverSecretsInNamespace(
                nsObj.Metadata.Name, allowedKeys, secType, locations, clusterName, opaqueKeyMatch);
        }

        _logger.LogDebug("Discovered {Count} locations", locations.Count);
        _logger.MethodExit(LogLevel.Debug);
        return locations;
    }

    /// <summary>
    /// A secret found by <see cref="DiscoverInventorySecrets"/>, carrying the secret object returned by the list call
    /// so callers do not need to read it again.
    /// </summary>
    /// <param name="Namespace">Namespace the secret lives in.</param>
    /// <param name="Name">Secret name.</param>
    /// <param name="Kind">"tls" for kubernetes.io/tls secrets, "opaque" for Opaque secrets.</param>
    /// <param name="Secret">The listed secret, including its data.</param>
    /// <param name="Location">Location string <see cref="DiscoverSecrets"/> reports: cluster/namespace/secrets/name.</param>
    public sealed record DiscoveredSecret(string Namespace, string Name, string Kind, V1Secret Secret, string Location);

    /// <summary>
    /// Single-pass variant of the two <see cref="DiscoverSecrets"/> calls K8SCluster inventory used to make
    /// (kubernetes.io/tls with key "tls.crt", then every Opaque secret via <see cref="OpaqueKeyMatch.AllSecrets"/>):
    /// namespaces are listed once and each namespace's secrets are listed once. The same predicates apply, and the
    /// secret objects are returned so inventory does not have to GET each one again.
    /// Covers EVERY namespace in the cluster; this is an explicit "whole cluster" request, not a name match, so a
    /// namespace that happens to be called "all" is simply one of the namespaces.
    /// <para>
    /// The returned sequence is lazy and works one namespace at a time: a namespace's secrets are listed only when the
    /// caller asks for the first secret after the previous namespace was exhausted, and the previous namespace's list
    /// (including secret data such as private keys) is dropped at that point. A consumer that converts each secret to
    /// its result immediately therefore never holds more than one namespace's secret material, instead of the whole
    /// cluster's. Within a namespace the secrets keep list order; a secret is reported as exactly one of "tls" or
    /// "opaque". Callers that need the legacy ordering (all TLS, then all Opaque) must keep the two kinds apart
    /// themselves, retaining only what they derive from each secret and not the secret.
    /// </para>
    /// </summary>
    /// <returns>Discovered TLS and Opaque secrets, namespace by namespace.</returns>
    /// <param name="skippedNamespaces">
    /// When not null, a namespace whose secrets the service account is not allowed to list (HTTP 403) is skipped and
    /// added to this collection instead of failing the whole enumeration. When null, the 403 propagates.
    /// </param>
    /// <param name="listedNamespaces">When not null, receives every namespace whose secrets were listed.</param>
    public IEnumerable<DiscoveredSecret> EnumerateClusterInventorySecrets(ICollection<string> skippedNamespaces = null,
        ICollection<string> listedNamespaces = null)
    {
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        var namespaces = FetchNamespaces(clusterName).ToList();
        _logger.LogDebug("Inventorying all {Count} namespaces in the cluster", namespaces.Count);

        return EnumerateInventorySecretsIn(namespaces, clusterName, skippedNamespaces, listedNamespaces);
    }

    /// <summary>
    /// Same single-pass, namespace-at-a-time listing as <see cref="EnumerateClusterInventorySecrets"/>, restricted to
    /// ONE namespace (K8SNS inventory). <paramref name="namespaceName"/> is matched literally against namespace names
    /// (case-insensitive, surrounding whitespace ignored): it is never a list and the discovery keyword "all" has no
    /// special meaning, so a namespace that is really named "all" only returns its own secrets.
    /// </summary>
    /// <param name="namespaceName">Exact namespace name.</param>
    /// <returns>Discovered TLS and Opaque secrets of that namespace.</returns>
    public IEnumerable<DiscoveredSecret> EnumerateNamespaceInventorySecrets(string namespaceName)
    {
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        var namespaces = FetchNamespaces(clusterName).ToList();
        _logger.LogDebug("Requested namespace (literal match): '{Requested}'; cluster has {Count} namespaces",
            namespaceName, namespaces.Count);

        return EnumerateInventorySecretsIn(MatchNamespaceOrThrow(namespaces, namespaceName), clusterName);
    }

    /// <summary>
    /// Checks that a K8SNS store's namespace exists, with the same literal match K8SNS inventory uses. Used by a
    /// Management Create (CreateIfMissing) job, which creates nothing for a namespace store (GitHub issue #107).
    /// </summary>
    /// <exception cref="StoreNotFoundException">The namespace does not exist.</exception>
    public void VerifyNamespaceExists(string namespaceName)
    {
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        MatchNamespaceOrThrow(FetchNamespaces(clusterName).ToList(), namespaceName);
    }

    /// <summary>
    /// Checks that the cluster answers by listing its namespaces, as K8SCluster inventory does first. Used by a
    /// Management Create (CreateIfMissing) job, which creates nothing for a cluster store (GitHub issue #107).
    /// </summary>
    /// <returns>The number of namespaces listed.</returns>
    public int VerifyClusterReachable()
    {
        var clusterName = SanitizeClusterName(GetClusterName() ?? GetHost());
        return FetchNamespaces(clusterName).Count();
    }

    private List<V1Namespace> MatchNamespaceOrThrow(List<V1Namespace> namespaces, string namespaceName)
    {
        var matched = FilterNamespaces(namespaces, new[] { namespaceName }, allKeywordIsWildcard: false).ToList();
        if (matched.Count == 0)
        {
            _logger.LogWarning(
                "Namespace '{Requested}' does not exist among the {Count} namespaces in the cluster",
                LogEscaping.Escape(namespaceName), namespaces.Count);
            // Reported as "Store not found" (like a missing store secret) rather than "No certificates found".
            throw new StoreNotFoundException(
                $"Kubernetes namespace '{LogEscaping.Escape(namespaceName)}' does not exist in the cluster.");
        }

        return matched;
    }

    private IEnumerable<DiscoveredSecret> EnumerateInventorySecretsIn(
        IReadOnlyList<V1Namespace> matched, string clusterName, ICollection<string> skippedNamespaces = null,
        ICollection<string> listedNamespaceNames = null)
    {
        _logger.MethodEntry(LogLevel.Debug);
        var tlsKeys = new[] { "tls.crt" };
        var tlsCount = 0;
        var opaqueCount = 0;
        var listedNamespaces = 0;
        ExceptionDispatchInfo lastForbidden = null;

        try
        {
            foreach (var nsObj in matched)
            {
                var namespaceName = nsObj.Metadata.Name;
                _logger.LogDebug("Listing secrets in namespace: {Namespace}", namespaceName);
                IList<V1Secret> secrets;
                try
                {
                    secrets = RetryPolicy(() => _secretOperations.ListSecrets(namespaceName).Items);
                }
                catch (HttpOperationException ex)
                    when (skippedNamespaces != null && ex.Response?.StatusCode == HttpStatusCode.Forbidden)
                {
                    _logger.LogWarning(
                        "Skipping namespace '{Namespace}': the service account is not allowed to list secrets there " +
                        "(403 Forbidden). Its certificates are not included in this inventory",
                        LogEscaping.Escape(namespaceName));
                    skippedNamespaces.Add(namespaceName);
                    lastForbidden = ExceptionDispatchInfo.Capture(ex);
                    continue;
                }

                listedNamespaces++;
                listedNamespaceNames?.Add(namespaceName);

                foreach (var secret in secrets)
                {
                    // Reuse the discovery predicates verbatim; a one-element location list records "matched".
                    var hit = new List<string>();
                    ProcessSecretIfSupported(secret, "kubernetes.io/tls", tlsKeys, clusterName, namespaceName, hit,
                        OpaqueKeyMatch.Suffix);
                    if (hit.Count > 0)
                    {
                        tlsCount++;
                        yield return new DiscoveredSecret(namespaceName, secret.Metadata.Name, "tls", secret,
                            $"{clusterName}/{namespaceName}/secrets/{secret.Metadata.Name}");
                    }

                    hit.Clear();
                    ProcessSecretIfSupported(secret, "Opaque", null, clusterName, namespaceName, hit,
                        OpaqueKeyMatch.AllSecrets);
                    if (hit.Count > 0)
                    {
                        opaqueCount++;
                        yield return new DiscoveredSecret(namespaceName, secret.Metadata.Name, "opaque", secret,
                            $"{clusterName}/{namespaceName}/secrets/{secret.Metadata.Name}");
                    }
                }

                _logger.LogDebug("Finished namespace {Namespace}; its secret list is released", namespaceName);
            }

            // If no namespace could be listed at all, this is a permission failure, not an empty cluster: fail as
            // before rather than submit an empty inventory, which would mark every certificate as removed.
            if (lastForbidden != null && listedNamespaces == 0)
            {
                _logger.LogError("The service account is not allowed to list secrets in any namespace");
                lastForbidden.Throw();
            }
        }
        finally
        {
            _logger.LogDebug("Discovered {Tls} TLS and {Opaque} Opaque secrets", tlsCount, opaqueCount);
            _logger.MethodExit(LogLevel.Debug);
        }
    }

    /// <summary>
    /// Fetches all namespaces from the Kubernetes cluster.
    /// </summary>
    /// <param name="clusterName">Name of the cluster for logging.</param>
    /// <returns>Enumerable of V1Namespace objects.</returns>
    private IEnumerable<V1Namespace> FetchNamespaces(string clusterName)
    {
        _logger.MethodEntry(LogLevel.Debug);
        var result = RetryPolicy(() =>
        {
            _logger.LogDebug("Attempting to list Kubernetes namespaces from {ClusterName}", clusterName);
            return Client.CoreV1.ListNamespace().Items;
        });
        _logger.MethodExit(LogLevel.Debug);
        return result;
    }

    /// <summary>
    /// Filters namespaces based on the provided list.
    /// </summary>
    /// <param name="namespaces">All available namespaces.</param>
    /// <param name="nsList">List of namespace names to include.</param>
    /// <param name="allKeywordIsWildcard">
    /// True only for discovery-job input, where the entry "all" (case-insensitive) means "every namespace". False
    /// matches every entry as a literal namespace name, so a namespace actually called "all" is just a namespace.
    /// </param>
    /// <returns>Filtered enumerable of namespaces.</returns>
    private IEnumerable<V1Namespace> FilterNamespaces(
        IEnumerable<V1Namespace> namespaces, string[] nsList, bool allKeywordIsWildcard)
    {
        var searchAll = allKeywordIsWildcard &&
                        nsList.Any(n => string.Equals(n?.Trim(), "all", StringComparison.OrdinalIgnoreCase));
        foreach (var nsObj in namespaces)
            if (searchAll || nsList.Any(n => string.Equals(n?.Trim(), nsObj.Metadata.Name, StringComparison.OrdinalIgnoreCase)))
            {
                _logger.LogDebug("Processing namespace: {Namespace}", nsObj.Metadata.Name);
                yield return nsObj;
            }
            else
            {
                _logger.LogTrace("Skipping namespace '{Namespace}' as it does not match filter", nsObj.Metadata.Name);
            }
    }

    /// <summary>
    /// Removes namespaces named in <paramref name="ignoredNamespaces"/> (case-insensitive, whitespace-tolerant) so
    /// that nothing is listed in them. Matching is on the whole name; the discovery keyword "all" has no meaning here.
    /// </summary>
    /// <param name="matched">Namespaces selected by the search filter.</param>
    /// <param name="ignoredNamespaces">Namespace names to exclude; null or empty keeps everything.</param>
    /// <returns>The namespaces that remain, in their original order.</returns>
    private List<V1Namespace> ExcludeIgnoredNamespaces(List<V1Namespace> matched, IEnumerable<string> ignoredNamespaces)
    {
        var ignored = new HashSet<string>(
            (ignoredNamespaces ?? Enumerable.Empty<string>()).Select(n => n?.Trim()).Where(n => !string.IsNullOrEmpty(n)),
            StringComparer.OrdinalIgnoreCase);
        if (ignored.Count == 0) return matched;

        var kept = new List<V1Namespace>();
        foreach (var nsObj in matched)
            if (ignored.Contains(nsObj.Metadata.Name?.Trim() ?? string.Empty))
                _logger.LogDebug("Skipping namespace '{Namespace}': listed in the ignored namespaces", nsObj.Metadata.Name);
            else
                kept.Add(nsObj);

        _logger.LogDebug("Ignored namespaces [{Ignored}] excluded {Excluded} of {Matched} matched namespace(s) before listing secrets",
            string.Join(", ", ignored), matched.Count - kept.Count, matched.Count);
        return kept;
    }

    /// <summary>
    /// Adds a namespace-level location to the discovery results.
    /// </summary>
    /// <param name="locations">List to add the location to.</param>
    /// <param name="clusterName">Name of the cluster.</param>
    /// <param name="namespaceName">Name of the namespace.</param>
    private void AddNamespaceLocation(List<string> locations, string clusterName, string namespaceName)
    {
        var nsLocation = $"{clusterName}/namespace/{namespaceName}";
        locations.Add(nsLocation);
        _logger.LogDebug("Added namespace-level location: {NamespaceLocation}", nsLocation);
    }

    /// <summary>
    /// Discovers secrets within a specific namespace.
    /// </summary>
    /// <param name="namespaceName">Namespace to search.</param>
    /// <param name="allowedKeys">Allowed secret data field names.</param>
    /// <param name="secType">Secret type filter.</param>
    /// <param name="locations">List to add discovered locations to.</param>
    /// <param name="clusterName">Name of the cluster.</param>
    /// <param name="opaqueKeyMatch">How Opaque secrets are matched against the allowed keys.</param>
    private void DiscoverSecretsInNamespace(
        string namespaceName, string[] allowedKeys, string secType, List<string> locations, string clusterName,
        OpaqueKeyMatch opaqueKeyMatch)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogDebug("Discovering secrets in namespace: {Namespace}", namespaceName);

        var secrets = RetryPolicy(() =>
            _secretOperations.ListSecrets(namespaceName).Items);

        foreach (var secret in secrets)
            ProcessSecretIfSupported(secret, secType, allowedKeys, clusterName, namespaceName, locations,
                opaqueKeyMatch);
    }

    private void ProcessSecretIfSupported(
        V1Secret secret, string secType, string[] allowedKeys, string clusterName, string namespaceName,
        List<string> locations, OpaqueKeyMatch opaqueKeyMatch)
    {
        if (!IsSupportedSecretType(secret.Type, secType))
        {
            _logger.LogDebug(
                "Skipping secret '{SecretName}' as its type ({SecretType}) does not match {SecType}.",
                secret.Metadata.Name, secret.Type, secType);
            return;
        }

        // A listed secret already includes its Data, so it is processed directly (no per-secret GET). A secret
        // deleted after the list simply is not re-fetched, so there is no NotFound race to handle here.
        ProcessSecret(secret, allowedKeys, clusterName, namespaceName, locations, opaqueKeyMatch);
    }

    private T RetryPolicy<T>(Func<T> action)
    {
        const int maxRetries = 5;
        const double baseDelaySeconds = 2.0; // Base delay for exponential backoff
        const double maxDelaySeconds = 30.0;

        for (var attempt = 1; attempt <= maxRetries; attempt++)
            try
            {
                return action();
            }
            catch (HttpRequestException ex)
            {
                if (attempt == maxRetries)
                {
                    _logger.LogError("Reached max retry attempts for operation: {Message}", ex.Message);
                    throw;
                }

                var delay = TimeSpan.FromSeconds(Math.Min(baseDelaySeconds * Math.Pow(2, attempt - 1),
                    maxDelaySeconds));
                _logger.LogWarning(
                    "Retry attempt {Attempt}/{MaxRetries} caused by {Message}. Retrying after {Delay} seconds.",
                    attempt, maxRetries, ex.Message, delay.TotalSeconds);
                Thread.Sleep(delay);
            }

        throw new InvalidOperationException("Unexpected error in retry logic."); // This will never be reached
    }

    private static bool IsSupportedSecretType(string secretType, string secType)
    {
        return secretType.ToLower() switch
        {
            "kubernetes.io/tls" => secType.Equals("tls", StringComparison.OrdinalIgnoreCase)
                                   || secType.Equals("kubernetes.io/tls", StringComparison.OrdinalIgnoreCase),
            "opaque" => secType.Equals("opaque", StringComparison.OrdinalIgnoreCase)
                        || new[] { "pkcs12", "p12", "pfx", "jks" }.Contains(secType.ToLowerInvariant()),
            _ => false
        };
    }

    private void ProcessSecret(V1Secret secret, string[] allowedKeys,
        string clusterName, string namespaceName, List<string> locations, OpaqueKeyMatch opaqueKeyMatch)
    {
        var secretLocation = $"{clusterName}/{namespaceName}/secrets/{secret.Metadata.Name}";
        _logger.LogTrace("Processing secret: {SecretName}. Secret location: {SecretLocation}",
            secret.Metadata.Name, secretLocation);

        try
        {
            switch (secret.Type.ToLower())
            {
                case "kubernetes.io/tls":
                    var cert = ParseTlsSecret(secret, secret.Metadata.Name);
                    if (cert != null)
                    {
                        _logger.LogDebug("Discovered TLS certificate at: {Location}", secretLocation);
                        locations.Add(secretLocation);
                    }

                    break;

                case "opaque":
                    if (ParseOpaqueSecret(secret, allowedKeys, opaqueKeyMatch))
                    {
                        _logger.LogDebug("Discovered opaque secret at: {Location}", secretLocation);
                        locations.Add(secretLocation);
                    }
                    else
                    {
                        _logger.LogDebug(
                            "Skipping opaque secret '{SecretName}' in namespace '{Namespace}': it has no data key matching the allowed keys [{AllowedKeys}] ({Match} match)",
                            secret.Metadata.Name, namespaceName, string.Join(", ", allowedKeys ?? Array.Empty<string>()),
                            opaqueKeyMatch);
                    }

                    break;

                default:
                    _logger.LogWarning("Unsupported secret type: {SecretType}", secret.Type);
                    break;
            }
        }
        catch (Exception ex)
        {
            _logger.LogError("Failed to process secret: {SecretName}. Error: {Message}", secret.Metadata.Name,
                ex.Message);
        }
    }

#nullable enable
    private string? ParseTlsSecret(V1Secret secretData, string secretName)
    {
        try
        {
            // A TLS secret qualifies when tls.crt is present and non-empty; tls.key is optional (a cert-only
            // kubernetes.io/tls secret is supported and simply has no private key).
            if (secretData.Data == null ||
                !secretData.Data.TryGetValue("tls.crt", out var certBytes) ||
                certBytes == null || certBytes.Length == 0)
            {
                _logger.LogDebug("TLS secret {SecretName} has no tls.crt data; not a TLS certificate store.",
                    secretName);
                return null;
            }

            var certData = Encoding.UTF8.GetString(certBytes);
            _logger.LogTrace("Successfully parsed TLS secret: {SecretName}.", secretName);
            return certData; // Simply returning certificate data
        }
        catch (Exception ex)
        {
            _logger.LogError("Error parsing TLS secret: {SecretName}. Message: {Message}", secretName, ex.Message);
            return null;
        }
    }
#nullable restore

    /// <summary>
    /// Determines whether an Opaque secret holds at least one data key that discovery is looking for.
    /// </summary>
    /// <param name="secretData">The secret (with data) to inspect.</param>
    /// <param name="allowedKeys">
    /// Allowed data keys / extensions. A null or empty list matches nothing (unless <paramref name="match"/> is
    /// <see cref="OpaqueKeyMatch.AllSecrets"/>): a missing filter is never treated as "everything".
    /// </param>
    /// <param name="match">How data keys are matched, or <see cref="OpaqueKeyMatch.AllSecrets"/> to skip filtering.</param>
    /// <returns>True if the secret should be reported as a discovered store.</returns>
    private bool ParseOpaqueSecret(V1Secret secretData, string[] allowedKeys, OpaqueKeyMatch match)
    {
        if (match == OpaqueKeyMatch.AllSecrets)
        {
            _logger.LogDebug("All Opaque secrets requested explicitly; not filtering opaque secret by data key.");
            return true;
        }

        if (allowedKeys == null || allowedKeys.Length == 0)
        {
            _logger.LogWarning(
                "No allowed keys supplied for Opaque discovery ({Match} match); no secret can match. " +
                "Request OpaqueKeyMatch.AllSecrets to enumerate every Opaque secret.", match);
            return false;
        }

        if (secretData.Data == null || secretData.Data.Count == 0)
        {
            _logger.LogDebug("Secret data is null or empty. Skipping this secret.");
            return false;
        }

        foreach (var dataKey in secretData.Data.Keys)
        {
            if (!IsAllowedDataKey(dataKey, allowedKeys, match))
            {
                _logger.LogDebug("Skipping key {Key} as it is not in the list of allowed keys.", dataKey);
                continue;
            }

            _logger.LogDebug("Allowed key {Key} found in secret.", dataKey);
            return true;
        }

        return false;
    }

    /// <summary>
    /// Returns true if any of the given secret data keys matches one of the allowed keys.
    /// See <see cref="IsAllowedDataKey"/> for the matching rules.
    /// </summary>
    /// <param name="dataKeys">Secret data field names.</param>
    /// <param name="allowedKeys">Allowed keys / extensions.</param>
    /// <param name="match">
    /// <see cref="OpaqueKeyMatch.Suffix"/> (default) or <see cref="OpaqueKeyMatch.Exact"/>.
    /// </param>
    public static bool HasAllowedDataKey(IEnumerable<string> dataKeys, IEnumerable<string> allowedKeys,
        OpaqueKeyMatch match = OpaqueKeyMatch.Suffix)
    {
        if (dataKeys == null || allowedKeys == null) return false;
        var allowed = allowedKeys.ToArray();
        return dataKeys.Any(k => IsAllowedDataKey(k, allowed, match));
    }

    private StoreNotFoundException KeystoreSecretNotFound(string secretName, string namespaceName)
    {
        _logger.LogError("K8S secret {SecretName} not found in namespace {NamespaceName}",
            LogEscaping.Escape(secretName), LogEscaping.Escape(namespaceName));
        return new StoreNotFoundException(
            $"K8S secret not found {LogEscaping.Escape(namespaceName)}/secrets/{LogEscaping.Escape(secretName)}");
    }

    /// <summary>
    /// True when <paramref name="secretFieldName"/> is the configured password field (exact, case-sensitive, as
    /// Kubernetes data keys are). Keystore field selection is a substring match, so a password field named e.g.
    /// <c>JksPassword</c> or <c>PfxPassword</c> would otherwise be parsed as a keystore and fail the job.
    /// </summary>
    private static bool IsPasswordField(string secretFieldName, string passwordFieldName) =>
        !string.IsNullOrEmpty(passwordFieldName) && string.Equals(secretFieldName, passwordFieldName, StringComparison.Ordinal);

    /// <summary>
    /// True when the store password is kept in the keystore's own secret: there is no <c>StorePasswordPath</c>, or it
    /// names this very secret. The path is read as <c>namespace/secret</c>, or as a secret name in the store's
    /// namespace when it has no <c>/</c>, the same way the password is later resolved from it.
    /// </summary>
    private static bool PasswordIsInThisSecret(string storePasswordPath, string secretName, string namespaceName)
    {
        if (string.IsNullOrEmpty(storePasswordPath)) return true;

        var parts = storePasswordPath.Split('/');
        var pathNamespace = parts.Length > 1 ? parts[0] : namespaceName;
        return string.Equals(pathNamespace, namespaceName, StringComparison.Ordinal) &&
               string.Equals(parts[^1], secretName, StringComparison.Ordinal);
    }

    /// <summary>
    /// <see cref="OpaqueKeyMatch.Suffix"/>: a secret data key matches an allowed key when it equals it, or ends with
    /// <c>.&lt;allowed&gt;</c> (so the default <c>jks</c> matches <c>keystore.jks</c>, <c>p12</c> matches
    /// <c>my.p12</c>), ignoring case and surrounding whitespace.
    /// <see cref="OpaqueKeyMatch.Exact"/>: the data key must equal an allowed key exactly (case-sensitive, like the
    /// dictionary lookup K8SSecret inventory performs). Leading dots and whitespace on the allowed key are ignored.
    /// </summary>
    private static bool IsAllowedDataKey(string dataKey, string[] allowedKeys, OpaqueKeyMatch match)
    {
        if (string.IsNullOrWhiteSpace(dataKey)) return false;
        var key = dataKey.Trim();
        var exact = match == OpaqueKeyMatch.Exact;

        foreach (var allowedRaw in allowedKeys)
        {
            var allowed = allowedRaw?.Trim().TrimStart('.');
            if (string.IsNullOrEmpty(allowed)) continue;

            if (exact)
            {
                if (key.Equals(allowed, StringComparison.Ordinal)) return true;
                continue;
            }

            if (key.Equals(allowed, StringComparison.OrdinalIgnoreCase)
                || key.EndsWith("." + allowed, StringComparison.OrdinalIgnoreCase))
                return true;
        }

        return false;
    }

    /// <summary>
    /// True when <paramref name="fieldName"/> is a keystore field under the rule discovery uses: it equals an allowed
    /// key or ends with <c>.&lt;allowed key&gt;</c>, ignoring case. Inventory and management also accept the older,
    /// looser rule (see <see cref="IsSelectedKeystoreField"/>), so a field such as <c>keystore-jks</c> or
    /// <c>jks-checksum</c> is selected although this returns false for it.
    /// </summary>
    internal static bool IsKeystoreFieldByExtension(string fieldName, IEnumerable<string> allowedKeys) =>
        allowedKeys != null && IsAllowedDataKey(fieldName, allowedKeys.ToArray(), OpaqueKeyMatch.Suffix);

    /// <summary>
    /// True when inventory and management read <paramref name="fieldName"/> as a keystore field. Two rules, either
    /// one is enough:
    /// <list type="bullet">
    ///   <item>the discovery rule (<see cref="IsKeystoreFieldByExtension"/>): the name equals an allowed key or ends
    ///   with <c>.&lt;allowed key&gt;</c>. This is what selects a configured <c>CertificateDataFieldName</c> that
    ///   contains a dot, such as <c>app.keystore</c> (GitHub issue #126);</item>
    ///   <item>the older rule, kept unchanged: the part of the name after the last dot contains an allowed key.</item>
    /// </list>
    /// </summary>
    internal static bool IsSelectedKeystoreField(string fieldName, IEnumerable<string> allowedKeys)
    {
        if (string.IsNullOrEmpty(fieldName) || allowedKeys == null) return false;
        var keys = allowedKeys.ToArray();
        if (IsKeystoreFieldByExtension(fieldName, keys)) return true;

        var lastPart = fieldName.Contains('.') ? fieldName.Split('.')[^1] : fieldName;
        return keys.Any(k => !string.IsNullOrEmpty(k) && lastPart.Contains(k, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Warns when a field was selected as a keystore only by the looser substring rule. Selection itself is
    /// unchanged. The warning exists to find out, from logs and support cases, which stores depend on the substring
    /// rule before a future release narrows it to the extension rule (see docs/ARCHITECTURE.md, "Planned: keystore
    /// field selection").
    /// </summary>
    private void WarnIfSelectedBySubstringOnly(string fieldName, IEnumerable<string> allowedKeys, string storeKind,
        string secretName, string namespaceName)
    {
        if (IsKeystoreFieldByExtension(fieldName, allowedKeys)) return;

        _logger.LogWarning(
            "Field '{Field}' of secret '{Namespace}/{SecretName}' is read as a {StoreKind} keystore only because its " +
            "name contains an allowed key. A future release will read a field as a keystore only when its name " +
            "equals an allowed key or ends with '.<allowed key>' (for example 'keystore.{Extension}'), as discovery " +
            "already does. If this field is a keystore, add its exact name to the store's CertificateDataFieldName " +
            "so it stays in the store's inventory. If it is not a keystore, no action is needed",
            LogEscaping.Escape(fieldName), LogEscaping.Escape(namespaceName), LogEscaping.Escape(secretName),
            storeKind, storeKind == "JKS" ? "jks" : "pfx");
    }

    /// <summary>
    /// Retrieves a JKS (Java KeyStore) secret from Kubernetes.
    /// Filters secret data by allowed key extensions.
    /// </summary>
    /// <param name="secretName">Name of the Kubernetes secret.</param>
    /// <param name="namespaceName">Namespace containing the secret.</param>
    /// <param name="password">The store's <c>StorePasswordPath</c> (callers pass the separate password secret path here, empty when the password is not in a separate secret). Not used to open the keystore.</param>
    /// <param name="passwordPath">
    /// The store's <c>PasswordFieldName</c> (callers pass the field name here). A data field with exactly this name
    /// holds a password, not a keystore, and is never selected even if its name contains an allowed key, unless
    /// <paramref name="password"/> names a different password secret (the field name then refers to that secret).
    /// A <c>StorePasswordPath</c> that names this same secret is treated like no path.
    /// </param>
    /// <param name="allowedKeys">List of allowed file extensions/keys (defaults to jks).</param>
    /// <returns>JksSecret object containing the secret data.</returns>
    /// <exception cref="InvalidK8SSecretException">Thrown when the secret exists but has no data.</exception>
    /// <exception cref="StoreNotFoundException">Thrown when the secret does not exist.</exception>
    public JksSecret GetJksSecret(string secretName, string namespaceName, string password = null,
        string passwordPath = null, List<string> allowedKeys = null)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("SecretName: {SecretName}, Namespace: {Namespace}", secretName, namespaceName);
        _logger.LogTrace("Password: {Password}", LoggingUtilities.RedactPassword(password));
        // Read k8s secret
        _logger.LogTrace("Calling CoreV1.ReadNamespacedSecret()");
        try
        {
            // Through SecretOperations so the read leaves an AUDIT secret_read record (null = 404).
            var secret = _secretOperations.GetSecret(secretName, namespaceName)
                         ?? throw KeystoreSecretNotFound(secretName, namespaceName);
            _logger.LogTrace("Finished calling CoreV1.ReadNamespacedSecret()");
            // Logger.LogTrace("secret: " + secret);
            // Logger.LogTrace("secret.Data: " + secret.Data);
            if (secret.Data != null)
            {
                _logger.LogTrace("secret.Data.Keys.Count: {Count}", secret.Data.Keys.Count);

                allowedKeys ??= new List<string> { "jks", "JKS", "Jks" };

                var secretData = new Dictionary<string, byte[]>();

                foreach (var secretFieldName in secret?.Data.Keys)
                {
                    _logger.LogTrace("secretFieldName: {Name}", secretFieldName);
                    if (!IsSelectedKeystoreField(secretFieldName, allowedKeys)) continue;
                    if (IsPasswordField(secretFieldName, passwordPath) &&
                        PasswordIsInThisSecret(password, secretName, namespaceName)) continue;

                    WarnIfSelectedBySubstringOnly(secretFieldName, allowedKeys, "JKS", secretName, namespaceName);
                    _logger.LogTrace("Key {FieldName} is in list of allowed keys", secretFieldName);
                    var data = secret.Data[secretFieldName];
                    _logger.LogTrace("data length: {Length}", data?.Length);
                    secretData.Add(secretFieldName, data);
                }

                var output = new JksSecret
                {
                    Secret = secret,
                    SecretPath = $"{namespaceName}/secrets/{secretName}",
                    SecretFieldName = secret.Data.Keys.FirstOrDefault(),
                    Password = password,
                    PasswordPath = passwordPath,
                    AllowedKeys = allowedKeys,
                    Inventory = secretData
                };
                _logger.MethodExit(LogLevel.Debug);
                return output;
            }

            _logger.LogError("K8S secret {SecretName} in namespace {Namespace} has no data", secretName, namespaceName);
            throw new InvalidK8SSecretException($"K8S secret {namespaceName}/secrets/{secretName} is empty.");
        }
        catch (HttpOperationException e) when (e.Response?.StatusCode != HttpStatusCode.NotFound)
        {
            // Not a 404 (e.g. 403 Forbidden): report the real status and keep the original stack trace.
            _logger.LogError("Reading K8S secret {NamespaceName}/secrets/{SecretName} failed with HTTP {Status}",
                LogEscaping.Escape(namespaceName), LogEscaping.Escape(secretName), (int?)e.Response?.StatusCode);
            throw;
        }
        catch (HttpOperationException)
        {
            // var output = new JksSecret()
            // {
            //     Secret = new V1Secret(),
            //     SecretPath = $"{namespaceName}/secrets/{secretName}",
            //     SecretFieldName = "jks",
            //     Password = password,
            //     PasswordPath = passwordPath,
            //     AllowedKeys = allowedKeys,
            //     Inventory = new Dictionary<string, byte[]>()
            // };
            // _logger.LogTrace("Exiting GetJKSSecret()");
            // return output;
            _logger.LogError("K8S secret {SecretName} not found in namespace {NamespaceName}", secretName,
                namespaceName);
            throw new StoreNotFoundException($"K8S secret not found {namespaceName}/secrets/{secretName}");
        }
    }

    /// <summary>
    /// Retrieves a PKCS12/PFX secret from Kubernetes.
    /// Filters secret data by allowed key extensions.
    /// </summary>
    /// <param name="secretName">Name of the Kubernetes secret.</param>
    /// <param name="namespaceName">Namespace containing the secret.</param>
    /// <param name="password">The store's <c>StorePasswordPath</c> (callers pass the separate password secret path here, empty when the password is not in a separate secret). Not used to open the keystore.</param>
    /// <param name="passwordPath">
    /// The store's <c>PasswordFieldName</c> (callers pass the field name here). A data field with exactly this name
    /// holds a password, not a keystore, and is never selected even if its name contains an allowed key, unless
    /// <paramref name="password"/> names a different password secret (the field name then refers to that secret).
    /// A <c>StorePasswordPath</c> that names this same secret is treated like no path.
    /// </param>
    /// <param name="allowedKeys">List of allowed file extensions/keys (defaults to p12, pfx, pkcs12).</param>
    /// <returns>Pkcs12Secret object containing the secret data.</returns>
    /// <exception cref="StoreNotFoundException">Thrown when the secret does not exist.</exception>
    public Pkcs12Secret GetPkcs12Secret(string secretName, string namespaceName, string password = null,
        string passwordPath = null, List<string> allowedKeys = null)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("SecretName: {SecretName}, Namespace: {Namespace}", secretName, namespaceName);
        _logger.LogTrace("Password: {Password}", LoggingUtilities.RedactPassword(password));
        // Read k8s secret
        _logger.LogTrace("Calling CoreV1.ReadNamespacedSecret()");
        try
        {
            // Through SecretOperations so the read leaves an AUDIT secret_read record (null = 404).
            var secret = _secretOperations.GetSecret(secretName, namespaceName)
                         ?? throw KeystoreSecretNotFound(secretName, namespaceName);
            _logger.LogTrace("Finished calling CoreV1.ReadNamespacedSecret()");
            if (secret.Data == null)
            {
                // Same as GetJksSecret: a clear error instead of a NullReferenceException.
                _logger.LogError("K8S secret {SecretName} in namespace {Namespace} has no data", secretName, namespaceName);
                throw new InvalidK8SSecretException($"K8S secret {namespaceName}/secrets/{secretName} is empty.");
            }
            _logger.LogTrace("secret.Data.Keys.Count: {Count}", secret.Data.Keys.Count);

            allowedKeys ??= new List<string> { "pkcs12", "p12", "P12", "PKCS12", "pfx", "PFX" };

            var secretData = new Dictionary<string, byte[]>();

            foreach (var secretFieldName in secret?.Data.Keys)
            {
                _logger.LogTrace("secretFieldName: {FieldName}", secretFieldName);
                if (!IsSelectedKeystoreField(secretFieldName, allowedKeys)) continue;
                if (IsPasswordField(secretFieldName, passwordPath) &&
                    PasswordIsInThisSecret(password, secretName, namespaceName)) continue;

                WarnIfSelectedBySubstringOnly(secretFieldName, allowedKeys, "PKCS12", secretName, namespaceName);
                _logger.LogTrace("Key {FieldName} is in list of allowed keys", secretFieldName);
                var data = secret.Data[secretFieldName];
                _logger.LogTrace("data length: {Length}", data?.Length);
                secretData.Add(secretFieldName, data);
            }

            var output = new Pkcs12Secret
            {
                Secret = secret,
                SecretPath = $"{namespaceName}/secrets/{secretName}",
                SecretFieldName = secret.Data.Keys.FirstOrDefault(),
                Password = password,
                PasswordPath = passwordPath,
                AllowedKeys = allowedKeys,
                Inventory = secretData
            };
            _logger.LogTrace("Exiting GetPkcs12Secret()");
            return output;
        }
        catch (HttpOperationException e) when (e.Response?.StatusCode == HttpStatusCode.NotFound)
        {
            throw KeystoreSecretNotFound(secretName, namespaceName);
        }
        catch (HttpOperationException e)
        {
            // Not a 404 (e.g. 403 Forbidden): report the real status instead of "not found".
            _logger.LogError("Reading K8S secret {NamespaceName}/secrets/{SecretName} failed with HTTP {Status}",
                LogEscaping.Escape(namespaceName), LogEscaping.Escape(secretName), (int?)e.Response?.StatusCode);
            throw;
        }
    }

    /// <summary>
    /// Creates a Kubernetes Certificate Signing Request (CSR).
    /// </summary>
    /// <param name="name">Name of the CSR resource.</param>
    /// <param name="namespaceName">Namespace for the CSR metadata.</param>
    /// <param name="csr">PEM-encoded certificate signing request.</param>
    /// <returns>The created V1CertificateSigningRequest object.</returns>
    public V1CertificateSigningRequest CreateCertificateSigningRequest(string name, string namespaceName, string csr)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("CSR Name: {Name}, Namespace: {Namespace}", name, namespaceName);
        var request = new V1CertificateSigningRequest
        {
            ApiVersion = "certificates.k8s.io/v1",
            Kind = "CertificateSigningRequest",
            Metadata = new V1ObjectMeta
            {
                Name = name,
                NamespaceProperty = namespaceName
            },
            Spec = new V1CertificateSigningRequestSpec
            {
                Request = Encoding.UTF8.GetBytes(csr),
                Groups = new List<string> { "system:authenticated" },
                Usages = new List<string> { "digital signature", "key encipherment", "server auth", "client auth" },
                SignerName = "kubernetes.io/kube-apiserver-client"
            }
        };
        _logger.LogTrace("Request: {Request}", request);
        _logger.LogTrace("Calling CertificatesV1.CreateCertificateSigningRequest()");
        var result = Client.CertificatesV1.CreateCertificateSigningRequest(request);
        _logger.MethodExit(LogLevel.Debug);
        return result;
    }

    /// <summary>
    /// Generates a new certificate signing request (CSR) with private key.
    /// Creates an RSA key pair and builds a CSR with the specified SANs and IPs.
    /// </summary>
    /// <param name="name">Common Name for the certificate.</param>
    /// <param name="sans">Subject Alternative Names (DNS names).</param>
    /// <param name="ips">IP addresses to include in SAN.</param>
    /// <param name="keyType">Key algorithm type (default: RSA).</param>
    /// <param name="keyBits">Key size in bits (default: 4096).</param>
    /// <returns>CsrObject containing CSR, private key, and public key in PEM format.</returns>
    public CsrObject GenerateCertificateRequest(string name, string[] sans, IPAddress[] ips,
        string keyType = "RSA", int keyBits = 4096)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("Name: {Name}, KeyType: {KeyType}, KeyBits: {KeyBits}", name, keyType, keyBits);
        var sanBuilder = new SubjectAlternativeNameBuilder();
        _logger.LogDebug("Building IP and SAN lists for CSR {Name}", name);

        foreach (var ip in ips) sanBuilder.AddIpAddress(ip);
        foreach (var san in sans) sanBuilder.AddDnsName(san);

        _logger.LogTrace("SanBuilder: {SanBuilder}", sanBuilder);

        _logger.LogTrace("Setting DN to CN={Name}", name);
        var distinguishedName = new X500DistinguishedName(name);

        _logger.LogDebug("Generating private key and CSR");
        using var rsa = RSA.Create(4096);

        _logger.LogDebug("Exporting private key and public key");
        var pkey = rsa.ExportPkcs8PrivateKey();
        var pubkey = rsa.ExportRSAPublicKey();

        _logger.LogDebug("Building CSR object");
        var request =
            new CertificateRequest(distinguishedName, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        _logger.LogDebug("Adding extensions to CSR");
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DataEncipherment | X509KeyUsageFlags.KeyEncipherment | X509KeyUsageFlags.DigitalSignature,
            false));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));
        request.CertificateExtensions.Add(sanBuilder.Build());
        var csr = request.CreateSigningRequest();
        var csrPem = "-----BEGIN CERTIFICATE REQUEST-----\r\n" +
                     Convert.ToBase64String(csr) +
                     "\r\n-----END CERTIFICATE REQUEST-----";
        var keyPem = "-----BEGIN PRIVATE KEY-----\r\n" +
                     Convert.ToBase64String(pkey) +
                     "\r\n-----END PRIVATE KEY-----";
        var pubKeyPem = "-----BEGIN PUBLIC KEY-----\r\n" +
                        Convert.ToBase64String(pubkey) +
                        "\r\n-----END PUBLIC KEY-----";
        var result = new CsrObject
        {
            Csr = csrPem,
            PrivateKey = keyPem,
            PublicKey = pubKeyPem
        };
        _logger.LogTrace("Generated CSR: {CSR}", LoggingUtilities.RedactCertificatePem(csrPem));
        _logger.MethodExit(LogLevel.Debug);
        return result;
    }


    /// <summary>
    /// Creates or updates a JKS secret in Kubernetes.
    /// Preserves existing data fields while updating the inventory items.
    /// </summary>
    /// <param name="k8SData">JksSecret containing the data to store.</param>
    /// <param name="kubeSecretName">Name of the Kubernetes secret.</param>
    /// <param name="kubeNamespace">Namespace for the secret.</param>
    /// <returns>The created or updated V1Secret.</returns>
    public V1Secret CreateOrUpdateJksSecret(JksSecret k8SData, string kubeSecretName, string kubeNamespace)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("kubeSecretName: {Name}", kubeSecretName);
        _logger.LogTrace("kubeNamespace: {Namespace}", kubeNamespace);
        var secret = new V1Secret
        {
            ApiVersion = "v1",
            Kind = "Secret",
            Type = "Opaque",
            Metadata = new V1ObjectMeta
            {
                Name = kubeSecretName,
                NamespaceProperty = kubeNamespace
            },
            Data = k8SData.Secret?.Data // Preserves any existing data/fields we didn't modify
        };

        // Update the fields/data we did modify
        secret.Data ??= new Dictionary<string, byte[]>();
        foreach (var inventoryItem in k8SData.Inventory)
        {
            _logger.LogTrace("Adding inventory item {Key} to secret", inventoryItem.Key);
            secret.Data[inventoryItem.Key] = inventoryItem.Value;
        }

        // Use SecretOperations for upsert
        var result = _secretOperations.CreateOrUpdateSecret(secret, kubeNamespace);
        _logger.MethodExit(LogLevel.Debug);
        return result;
    }

    /// <summary>
    /// Creates or updates a PKCS12 secret in Kubernetes.
    /// Preserves existing data fields while updating the inventory items.
    /// </summary>
    /// <param name="k8SData">Pkcs12Secret containing the data to store.</param>
    /// <param name="kubeSecretName">Name of the Kubernetes secret.</param>
    /// <param name="kubeNamespace">Namespace for the secret.</param>
    /// <returns>The created or updated V1Secret.</returns>
    public V1Secret CreateOrUpdatePkcs12Secret(Pkcs12Secret k8SData, string kubeSecretName, string kubeNamespace)
    {
        _logger.MethodEntry(LogLevel.Debug);
        _logger.LogTrace("SecretName: {Name}, Namespace: {Namespace}", kubeSecretName, kubeNamespace);
        var secret = new V1Secret
        {
            ApiVersion = "v1",
            Kind = "Secret",
            Type = "Opaque",
            Metadata = new V1ObjectMeta
            {
                Name = kubeSecretName,
                NamespaceProperty = kubeNamespace
            },
            Data = k8SData.Secret?.Data
        };

        secret.Data ??= new Dictionary<string, byte[]>();
        foreach (var inventoryItem in k8SData.Inventory)
            secret.Data[inventoryItem.Key] = inventoryItem.Value;

        // Use SecretOperations for upsert
        var result = _secretOperations.CreateOrUpdateSecret(secret, kubeNamespace);
        _logger.MethodExit(LogLevel.Debug);
        return result;
    }

    /// <summary>
    /// Represents a JKS (Java KeyStore) secret in Kubernetes.
    /// </summary>
    public struct JksSecret
    {
        /// <summary>Path to the secret in format namespace/secrets/name.</summary>
        public string SecretPath;
        /// <summary>Field name within the secret containing the JKS data.</summary>
        public string SecretFieldName;
        /// <summary>The underlying Kubernetes V1Secret object.</summary>
        public V1Secret Secret;
        /// <summary>Password for the JKS store.</summary>
        public string Password;
        /// <summary>Path to a separate secret containing the password.</summary>
        public string PasswordPath;
        /// <summary>List of allowed file extensions/keys.</summary>
        public List<string> AllowedKeys;
        /// <summary>Dictionary of field names to JKS data bytes.</summary>
        public Dictionary<string, byte[]> Inventory;
    }

    /// <summary>
    /// Represents a PKCS12/PFX secret in Kubernetes.
    /// </summary>
    public struct Pkcs12Secret
    {
        /// <summary>Path to the secret in format namespace/secrets/name.</summary>
        public string SecretPath;
        /// <summary>Field name within the secret containing the PKCS12 data.</summary>
        public string SecretFieldName;
        /// <summary>The underlying Kubernetes V1Secret object.</summary>
        public V1Secret Secret;
        /// <summary>Password for the PKCS12 store.</summary>
        public string Password;
        /// <summary>Path to a separate secret containing the password.</summary>
        public string PasswordPath;
        /// <summary>List of allowed file extensions/keys.</summary>
        public List<string> AllowedKeys;
        /// <summary>Dictionary of field names to PKCS12 data bytes.</summary>
        public Dictionary<string, byte[]> Inventory;
    }

    /// <summary>
    /// Represents a Certificate Signing Request with associated key pair.
    /// </summary>
    public struct CsrObject
    {
        /// <summary>PEM-encoded certificate signing request.</summary>
        public string Csr;
        /// <summary>PEM-encoded private key.</summary>
        public string PrivateKey;
        /// <summary>PEM-encoded public key.</summary>
        public string PublicKey;
    }
}