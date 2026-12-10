// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Extensions.Orchestrator.K8S.Services;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Logging;
using Keyfactor.Orchestrators.Extensions;
using Microsoft.Extensions.Logging;

namespace Keyfactor.Extensions.Orchestrator.K8S.Handlers;

/// <summary>
/// Base class for secret handlers providing common functionality.
/// Subclasses implement store-type-specific logic.
/// </summary>
public abstract class SecretHandlerBase : ISecretHandler
{
    /// <summary>
    /// Kubernetes client for API operations.
    /// </summary>
    protected readonly KubeCertificateManagerClient KubeClient;

    /// <summary>
    /// Logger for diagnostic output.
    /// </summary>
    protected readonly ILogger Logger;

    /// <summary>
    /// Operation context with configuration and job parameters.
    /// </summary>
    protected readonly ISecretOperationContext Context;

    /// <summary>
    /// Certificate chain extractor service.
    /// </summary>
    protected readonly CertificateChainExtractor CertExtractor;

    /// <summary>
    /// Initializes a new instance of the handler.
    /// </summary>
    /// <param name="kubeClient">Kubernetes client.</param>
    /// <param name="logger">Logger instance.</param>
    /// <param name="context">Operation context.</param>
    protected SecretHandlerBase(
        KubeCertificateManagerClient kubeClient,
        ILogger logger,
        ISecretOperationContext context)
    {
        KubeClient = kubeClient ?? throw new ArgumentNullException(nameof(kubeClient));
        Logger = logger ?? throw new ArgumentNullException(nameof(logger));
        Context = context ?? throw new ArgumentNullException(nameof(context));
        CertExtractor = new CertificateChainExtractor(kubeClient, logger);
    }

    #region Abstract Members

    /// <inheritdoc />
    public abstract string[] AllowedKeys { get; }

    /// <inheritdoc />
    public abstract string SecretTypeName { get; }

    /// <inheritdoc />
    public abstract bool SupportsManagement { get; }

    /// <inheritdoc />
    public virtual List<string> GetCertificates(long jobId)
    {
        var aliasedCerts = GetCertificatesWithAliases(jobId);
        var allCerts = new List<string>();
        foreach (var kvp in aliasedCerts)
            allCerts.AddRange(kvp.Value);
        return allCerts;
    }

    /// <inheritdoc />
    public abstract Dictionary<string, List<string>> GetCertificatesWithAliases(long jobId);

    /// <inheritdoc />
    public abstract List<InventoryEntry> GetInventoryEntries(long jobId);

    private readonly List<string> _inventoryWarnings = new();

    /// <inheritdoc />
    public IReadOnlyList<string> InventoryWarnings => _inventoryWarnings;

    /// <summary>Clears the warnings of a previous <see cref="GetInventoryEntries"/> call.</summary>
    protected void ResetInventoryWarnings() => _inventoryWarnings.Clear();

    /// <summary>Records why the current inventory is incomplete; the job then reports a Warning.</summary>
    protected void AddInventoryWarning(string warning) => _inventoryWarnings.Add(warning);

    /// <summary>
    /// "a, b, c and N more": at most <paramref name="max"/> names, so a job result stays readable when many
    /// namespaces or secrets are affected. The full list is in the log.
    /// </summary>
    protected static string BoundedNameList(IReadOnlyCollection<string> names, int max = 10)
    {
        var named = string.Join(", ", names.Take(max));
        return names.Count > max ? $"{named} and {names.Count - max} more" : named;
    }

    /// <summary>
    /// True when at least one entry holds a certificate. A secret without a certificate still yields an entry, which
    /// the submission drops, so an inventory of only such entries is submitted as empty.
    /// </summary>
    protected static bool AnyCertificates(IEnumerable<InventoryEntry> entries) =>
        entries.Any(e => e.Certificates is { Count: > 0 });

    /// <summary>
    /// Fails a multi-secret (K8SCluster / K8SNS) inventory in which some secrets could not be read and the others hold
    /// no certificates. Submitting it would be an empty inventory, and Command would remove every certificate of the
    /// store even though the certificates may be in the secrets that could not be read.
    /// </summary>
    /// <exception cref="IncompleteInventoryException">Some secrets failed and no certificates were found.</exception>
    protected void ThrowIfUnreadableSecretsLeaveNoCertificates(IEnumerable<InventoryEntry> entries,
        IReadOnlyCollection<string> failedSecrets)
    {
        if (failedSecrets.Count == 0 || AnyCertificates(entries)) return;

        var message =
            $"Inventory was not submitted: {failedSecrets.Count} secret(s) could not be read " +
            $"({BoundedNameList(failedSecrets)}) and no certificates were found in the other secrets. Submitting an " +
            "empty inventory would remove every certificate of this store from Command, so Command's inventory is " +
            "left unchanged. See the orchestrator log for why each secret could not be read";
        Logger.LogError("{Message}", message);
        throw new IncompleteInventoryException(message);
    }

    /// <inheritdoc />
    public abstract bool HasPrivateKey();

    /// <inheritdoc />
    public abstract V1Secret HandleAdd(K8SJobCertificate certObj, string alias, bool overwrite);

    /// <inheritdoc />
    public abstract V1Secret HandleRemove(string alias);

    /// <inheritdoc />
    public abstract V1Secret CreateEmptyStore();

    /// <inheritdoc />
    public abstract List<string> DiscoverStores(string[] allowedKeys, string namespacesCsv,
        IEnumerable<string> ignoredNamespaces = null);

    #endregion

    #region Protected Helpers

    /// <summary>
    /// A store password to try, and where it came from: <paramref name="Source"/> for log messages and
    /// <paramref name="Label"/> (compact, e.g. <c>CommandStorePassword</c>) for the AUDIT trail. Never the password itself.
    /// </summary>
    protected sealed record StorePasswordCandidate(string Password, string Source, string Label);

    /// <summary>
    /// AUDIT record: the store password that was used is not the configured one. Command still reports the job as a
    /// success, so this record is what shows an operator or auditor that, for example, a rotated password source never
    /// took effect. Carries source labels only, never a password.
    /// </summary>
    private void AuditPasswordFallback(string configured, string used, string reason) =>
        KubeClient.AuditLogger.LogInformation(
            "AUDIT store_password_fallback: StorePath={StorePath} Namespace={Namespace} SecretName={SecretName} " +
            "Configured={Configured} Used={Used} Reason={Reason} JobHistoryId={JobHistoryId} Outcome=FALLBACK",
            LogEscaping.EscapeUnquoted(Context.StorePath), LogEscaping.EscapeUnquoted(Context.KubeNamespace),
            LogEscaping.EscapeUnquoted(Context.KubeSecretName), configured, used, reason,
            KubeClient.AuditJobHistoryId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "NONE");

    /// <summary>
    /// Reports that a Management Add replaced an alias that already existed in a JKS/PKCS12 keystore although Command
    /// sent <c>Overwrite=false</c>. Every release since 1.x replaces the alias in that case, and 2.1.0 keeps doing so
    /// (GitHub issue #106); this Warning and the AUDIT record make the replacement visible. Call only after the secret
    /// was written.
    /// </summary>
    /// <param name="storeKind">JKS or PKCS12.</param>
    /// <param name="field">The keystore field.</param>
    /// <param name="alias">The alias inside the keystore.</param>
    /// <param name="replacedThumbprint">SHA-1 thumbprint of the certificate the alias held, or <c>UNKNOWN</c>.</param>
    /// <param name="newThumbprint">Thumbprint of the certificate it holds now.</param>
    protected void ReportAliasReplacedWithoutOverwrite(string storeKind, string field, string alias,
        string replacedThumbprint, string newThumbprint)
    {
        Logger.LogWarning(
            "Alias '{Alias}' already existed in {StoreKind} keystore field '{Field}' of '{Namespace}/{SecretName}' and " +
            "was replaced, although the job's Overwrite flag is false. Keystore stores have always replaced an " +
            "existing alias; select Overwrite in Command to make that explicit",
            LogEscaping.Escape(alias), storeKind, LogEscaping.Escape(field), LogEscaping.Escape(Context.KubeNamespace),
            LogEscaping.Escape(Context.KubeSecretName));
        KubeClient.AuditLogger.LogInformation(
            "AUDIT keystore_alias_replaced: StorePath={StorePath} Namespace={Namespace} SecretName={SecretName} " +
            "Field={Field} Alias={Alias} ReplacedThumbprint={ReplacedThumbprint} NewThumbprint={NewThumbprint} " +
            "Overwrite=false JobHistoryId={JobHistoryId} Outcome=REPLACED",
            LogEscaping.EscapeUnquoted(Context.StorePath), LogEscaping.EscapeUnquoted(Context.KubeNamespace),
            LogEscaping.EscapeUnquoted(Context.KubeSecretName), LogEscaping.EscapeUnquoted(field),
            LogEscaping.EscapeUnquoted(alias), LogEscaping.EscapeUnquoted(replacedThumbprint ?? "UNKNOWN"),
            LogEscaping.EscapeUnquoted(string.IsNullOrEmpty(newThumbprint) ? "UNKNOWN" : newThumbprint),
            KubeClient.AuditJobHistoryId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "NONE");
    }

    /// <summary>
    /// The store passwords to try, in order. The rule is that a keystore that opened on 1.3.0 or on 2.0.x keeps opening:
    /// <list type="number">
    /// <item>The configured Kubernetes source: the <c>PasswordFieldName</c> field of the secret named by
    /// <c>StorePasswordPath</c>, or, when <c>PasswordIsK8SSecret</c> is set without a <c>StorePasswordPath</c>, of the
    /// keystore's own secret (2.0.x read the <c>StorePasswordPath</c> secret first).</item>
    /// <item>The store password supplied by Command (1.3.0 always tried this first).</item>
    /// <item>Without a Command password and without <c>StorePasswordPath</c>: the <c>PasswordFieldName</c> field of the
    /// keystore's own secret even when <c>PasswordIsK8SSecret</c> is not set, as 1.3.0 did.</item>
    /// </list>
    /// A <c>StorePasswordPath</c> secret that does not exist is skipped with a warning when Command supplied a password (as
    /// 1.3.0 did), and fails the job when it did not: there is then no password at all, and reporting the store as
    /// missing would submit an empty inventory.
    /// </summary>
    /// <param name="secret">The keystore secret, or null when it does not exist yet.</param>
    protected IReadOnlyList<StorePasswordCandidate> ResolvePasswordCandidates(V1Secret secret)
    {
        var candidates = new List<StorePasswordCandidate>();
        // configured sources that could not be used, for the AUDIT trail: (configured label, reason)
        var skipped = new List<(string Configured, string Reason)>();
        string tryEmptyLast = null;   // label of an empty StorePasswordPath value, tried after every other candidate
        var fieldName = string.IsNullOrEmpty(Context.PasswordFieldName) ? "password" : Context.PasswordFieldName;
        var fieldLabel = LogEscaping.EscapeUnquoted(fieldName);
        var commandPassword = Context.StorePassword;

        if (!string.IsNullOrEmpty(Context.PasswordSecretPath))
        {
            var pathParts = Context.PasswordSecretPath.Split('/');
            var passwordNamespace = pathParts.Length > 1 ? pathParts[0] : Context.KubeNamespace;
            var passwordSecretName = pathParts.Length > 1 ? pathParts[^1] : pathParts[0];
            var where = $"{LogEscaping.Escape(passwordNamespace)}/{LogEscaping.Escape(passwordSecretName)}";
            var pathLabel = $"StorePasswordPath({LogEscaping.EscapeUnquoted(passwordNamespace)}/" +
                            $"{LogEscaping.EscapeUnquoted(passwordSecretName)}).{fieldLabel}";

            V1Secret buddySecret = null;
            try
            {
                buddySecret = KubeClient.ReadBuddyPass(passwordSecretName, passwordNamespace);
            }
            catch (StoreNotFoundException)
            {
                // A missing PASSWORD secret is not a missing store: reported as StoreNotFoundException, inventory would
                // submit an empty inventory as Success and Command would remove every alias of the keystore.
                if (string.IsNullOrEmpty(commandPassword))
                    throw new InvalidK8SSecretException(
                        $"The store password secret '{where}' (StorePasswordPath) was not found and Keyfactor Command " +
                        "supplied no store password; the keystore cannot be opened. Create the secret or correct " +
                        "StorePasswordPath.");
                Logger.LogWarning(
                    "The store password secret '{Where}' (StorePasswordPath) was not found; using the store password " +
                    "supplied by Command", where);
                skipped.Add((pathLabel, "PASSWORD_SECRET_NOT_FOUND"));
            }

            string buddyPassword = null;
            var buddyHasField = buddySecret?.Data != null &&
                                buddySecret.Data.TryGetValue(fieldName, out var passwordBytes) && passwordBytes != null &&
                                (buddyPassword = Encoding.UTF8.GetString(passwordBytes).TrimEnd('\n', '\r')) != null;
            if (buddyHasField && buddyPassword.Length > 0)
                candidates.Add(new StorePasswordCandidate(buddyPassword,
                    $"'{LogEscaping.Escape(fieldName)}' field of the store password secret '{where}' (StorePasswordPath)",
                    pathLabel));
            else if (buddySecret != null)
            {
                // The fallback is kept so a store that works today keeps working, but it must not go unnoticed: the
                // keystore is opened (or a new one is written) with a password other than the configured one. An EMPTY
                // value is never the first candidate, so a new keystore is not written without a password when Command
                // has one; it is still tried last, so an existing keystore with an empty password keeps opening.
                Logger.LogWarning(
                    "The store password secret '{Where}' (StorePasswordPath) has {State} '{Field}' field " +
                    "(PasswordFieldName); {Fallback}",
                    where, buddyHasField ? "an empty" : "no", LogEscaping.Escape(fieldName), FallbackText(commandPassword));
                skipped.Add((pathLabel, buddyHasField ? "PASSWORD_FIELD_EMPTY" : "PASSWORD_FIELD_MISSING"));
                if (buddyHasField) tryEmptyLast = $"{pathLabel}(empty)";
            }
        }
        else if (Context.PasswordIsK8SSecret)
        {
            // The password is kept in the keystore's own secret, in the field named by PasswordFieldName.
            if (TryReadOwnSecretField(secret, fieldName, out var ownPassword))
                candidates.Add(new StorePasswordCandidate(ownPassword,
                    $"'{LogEscaping.Escape(fieldName)}' field (PasswordFieldName) of the keystore secret",
                    $"KeystoreSecret.{fieldLabel}"));
            // A secret that does not exist yet (new store) has nothing to read, so that case is not worth a warning.
            // An EMPTY field is treated like a missing one; the warning says which of the two it was.
            else if (secret != null)
            {
                var empty = secret.Data != null && secret.Data.ContainsKey(fieldName);
                Logger.LogWarning(
                    "PasswordIsK8SSecret is set without a StorePasswordPath, but the '{Field}' field (PasswordFieldName) " +
                    "of secret '{Namespace}/{Name}' is {State}; {Fallback}",
                    LogEscaping.Escape(fieldName), LogEscaping.Escape(Context.KubeNamespace),
                    LogEscaping.Escape(Context.KubeSecretName), empty ? "empty" : "missing", FallbackText(commandPassword));
                skipped.Add(($"KeystoreSecret.{fieldLabel}", empty ? "PASSWORD_FIELD_EMPTY" : "PASSWORD_FIELD_MISSING"));
            }
        }

        if (!string.IsNullOrEmpty(commandPassword))
            candidates.Add(new StorePasswordCandidate(commandPassword, "store password supplied by Command",
                "CommandStorePassword"));
        else if (string.IsNullOrEmpty(Context.PasswordSecretPath) && !Context.PasswordIsK8SSecret &&
                 TryReadOwnSecretField(secret, fieldName, out var implicitPassword))
            // 1.3.0: with no Command password, the keystore secret's own password field was used without the flag.
            candidates.Add(new StorePasswordCandidate(implicitPassword,
                $"'{LogEscaping.Escape(fieldName)}' field (PasswordFieldName) of the keystore secret, as Command " +
                "supplied no store password", $"KeystoreSecret.{fieldLabel}(no Command password)"));

        // An empty value in the StorePasswordPath secret is tried last (see above).
        if (tryEmptyLast != null)
            candidates.Add(new StorePasswordCandidate("", "empty value of the store password secret (StorePasswordPath)",
                tryEmptyLast));

        // The same value from two sources is tried once; nothing at all means an empty password (2.0.x behaviour).
        var distinct = candidates.GroupBy(c => c.Password, StringComparer.Ordinal).Select(g => g.First()).ToList();
        if (distinct.Count == 0) distinct.Add(new StorePasswordCandidate("", "empty store password", "EmptyPassword"));

        // A configured source that could not be used at all goes to the AUDIT trail with the password that is used now.
        foreach (var (configured, reason) in skipped)
            AuditPasswordFallback(configured, distinct[0].Label, reason);
        return distinct;
    }

    /// <summary>The end of a "configured source not usable" warning: what is used instead.</summary>
    private static string FallbackText(string commandPassword) => string.IsNullOrEmpty(commandPassword)
        ? "Keyfactor Command supplied no store password either, so an empty password is tried"
        : "using the store password supplied by Command";

    private static bool TryReadOwnSecretField(V1Secret secret, string fieldName, out string password)
    {
        password = null;
        if (secret?.Data == null || !secret.Data.TryGetValue(fieldName, out var bytes) || bytes is not { Length: > 0 })
            return false;
        password = Encoding.UTF8.GetString(bytes).TrimEnd('\n', '\r');
        return true;
    }

    /// <summary>
    /// The password a NEW keystore is written with: the first candidate of <see cref="ResolvePasswordCandidates"/>.
    /// An existing keystore is opened (and saved again) with <see cref="WithStorePassword{T}"/> instead.
    /// </summary>
    /// <param name="secret">The keystore secret, or null when it does not exist yet.</param>
    protected string ResolvePassword(V1Secret secret) => ResolvePasswordCandidates(secret)[0].Password;

    /// <summary>
    /// Runs <paramref name="open"/> with each candidate password in turn until one opens the keystore, so a store whose
    /// configured password source and Command disagree keeps working. Only a wrong-password failure moves on to the next
    /// candidate; any other failure, or a wrong password on the last candidate, is thrown. When a later candidate is the
    /// one that worked, a warning names it, so the disagreement gets fixed.
    /// </summary>
    /// <param name="candidates">From <see cref="ResolvePasswordCandidates"/>.</param>
    /// <param name="what">What is being opened, for the warning (e.g. "keystore field 'keystore.jks'").</param>
    /// <param name="open">Opens (or opens and updates) the keystore with the given password.</param>
    protected T WithStorePassword<T>(IReadOnlyList<StorePasswordCandidate> candidates, string what, Func<string, T> open)
    {
        for (var i = 0; ; i++)
        {
            try
            {
                var result = open(candidates[i].Password);
                if (i > 0)
                {
                    Logger.LogWarning(
                        "{What} of '{Namespace}/{Name}' does not open with the {First}; it opened with the {Used}. " +
                        "Make the two agree to remove this warning",
                        what, LogEscaping.Escape(Context.KubeNamespace), LogEscaping.Escape(Context.KubeSecretName),
                        candidates[0].Source, candidates[i].Source);
                    AuditPasswordFallback(candidates[0].Label, candidates[i].Label, "WRONG_PASSWORD");
                }
                return result;
            }
            catch (Exception ex) when (i < candidates.Count - 1 && IsWrongStorePassword(ex))
            {
                Logger.LogDebug("{What} does not open with the {Source}; trying the {Next}",
                    what, candidates[i].Source, candidates[i + 1].Source);
            }
        }
    }

    /// <summary>
    /// For an Add that creates a NEW keystore field in a secret that already holds a keystore: puts first the candidate
    /// that opens the existing keystore, so every keystore in one secret keeps one password. Without another keystore
    /// field, or when none of the candidates opens it, the candidates are returned unchanged.
    /// </summary>
    /// <param name="candidates">From <see cref="ResolvePasswordCandidates"/>.</param>
    /// <param name="inventory">The secret's keystore fields.</param>
    /// <param name="newField">The field the Add creates.</param>
    /// <param name="open">Opens a keystore field (bytes, field name, password); throws on a wrong password.</param>
    protected IReadOnlyList<StorePasswordCandidate> PreferPasswordOfExistingKeystore(
        IReadOnlyList<StorePasswordCandidate> candidates, IDictionary<string, byte[]> inventory, string newField,
        Action<byte[], string, string> open)
    {
        // Also with a single candidate: the check is what reports a new field whose password differs from the
        // existing keystore's.
        if (candidates.Count == 0 || inventory == null) return candidates;
        var other = inventory.FirstOrDefault(kv => kv.Key != newField && kv.Value is { Length: > 0 });
        if (other.Value == null) return candidates;
        try
        {
            var used = WithStorePassword(candidates, $"keystore field '{LogEscaping.Escape(other.Key)}'",
                pw => { open(other.Value, other.Key, pw); return pw; });
            return candidates.Where(c => c.Password == used).Concat(candidates.Where(c => c.Password != used)).ToList();
        }
        catch (Exception ex) when (IsWrongStorePassword(ex))
        {
            // No candidate opens the keystore already in the secret, so the new field gets the first candidate and the
            // secret will hold keystores with different passwords. Not silent: the serializer logs password failures
            // at Debug only (#108), so this Warning and AUDIT record are the trace (round-9 compliance finding).
            Logger.LogWarning(
                "None of the store passwords ({Tried}) opens keystore field '{Existing}' of '{Namespace}/{SecretName}'; " +
                "the new keystore field '{NewField}' is written with {Used}. The secret will then hold keystores " +
                "with different passwords; check the store password configuration",
                string.Join(", ", candidates.Select(c => c.Label)), LogEscaping.Escape(other.Key),
                LogEscaping.Escape(Context.KubeNamespace), LogEscaping.Escape(Context.KubeSecretName),
                LogEscaping.Escape(newField), candidates[0].Label);
            AuditPasswordFallback(candidates[0].Label, candidates[0].Label, "EXISTING_KEYSTORE_NOT_OPENED");
            return candidates;
        }
    }

    /// <summary>
    /// True when a keystore failed to open because of its password: JKS "password incorrect or store tampered with",
    /// PKCS12 MAC or decryption failure, or the JKS serializer's refusal of an empty password.
    /// </summary>
    internal static bool IsWrongStorePassword(Exception ex)
    {
        if (JobCertificateParser.IsPkcs12PasswordFailure(ex)) return true;
        for (var e = ex; e != null; e = e.InnerException)
        {
            if (e.Message == null) continue;
            if (e.Message.Contains("password incorrect or store tampered with", StringComparison.OrdinalIgnoreCase) ||
                e.Message.Contains("store password is null or empty", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Returns true if the secret has no meaningful certificate data (e.g. created via "create if missing").
    /// An empty secret can be implicitly overwritten without the overwrite flag.
    /// </summary>
    public static bool IsSecretEmpty(V1Secret secret)
    {
        if (secret?.Data == null || secret.Data.Count == 0)
            return true;

        return secret.Data.Values.All(v => v == null || v.Length == 0);
    }

    /// <summary>
    /// Handles the "create store if missing" case: returns existing secret if present, otherwise creates an empty store.
    /// </summary>
    /// <returns>The existing or newly created secret.</returns>
    protected V1Secret HandleCreateIfMissing()
    {
        try
        {
            var existingSecret = GetSecret();
            Logger.LogInformation("Secret already exists, nothing to do for empty certificate data");
            return existingSecret;
        }
        catch (StoreNotFoundException)
        {
            Logger.LogDebug("Secret not found, creating empty {Type} store", SecretTypeName);
            return CreateEmptyStore();
        }
    }

    /// <summary>
    /// What a K8SNS or K8SCluster Create (CreateIfMissing) job returns once the namespace or cluster has been checked.
    /// No secret is written for these stores, but <c>ManagementBase</c> treats a null result as a failed Kubernetes
    /// write, so the check returns this placeholder instead. It is never sent to the cluster.
    /// </summary>
    protected static V1Secret VerifiedStoreResult(string namespaceName) =>
        new() { Metadata = new V1ObjectMeta { NamespaceProperty = namespaceName } };

    private V1Secret _prefetchedSecret;

    /// <summary>
    /// Supplies a secret that was already fetched (e.g. by a list call) so <see cref="GetSecret"/> returns it instead
    /// of reading it again. Used only by the cluster / namespace inventory fan-out; do not use for management paths,
    /// which must read the live secret.
    /// </summary>
    internal void UseSecret(V1Secret secret)
    {
        _prefetchedSecret = secret;
        // One secret_read record per secret, as a direct read through SecretOperations.GetSecret writes, so the
        // audit trail shows which secrets an inventory read even though they came from a list call.
        // Same shape as the SecretOperations records, plus Source=LIST, and written to the same audit logger.
        KubeClient.AuditLogger.LogInformation(
            "AUDIT secret_read: SecretName={SecretName} Namespace={Namespace} Found={Found} Source={Source} " +
            "JobHistoryId={JobHistoryId} Outcome={Outcome}",
            LogEscaping.EscapeUnquoted(Context.KubeSecretName), LogEscaping.EscapeUnquoted(Context.KubeNamespace),
            secret != null, "LIST",
            KubeClient.AuditJobHistoryId?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "NONE",
            secret != null ? "SUCCESS" : "NOT_FOUND");
    }

    /// <summary>
    /// Gets the secret from Kubernetes.
    /// </summary>
    /// <returns>The V1Secret object.</returns>
    /// <exception cref="StoreNotFoundException">Thrown if secret doesn't exist.</exception>
    protected V1Secret GetSecret()
    {
        if (_prefetchedSecret != null)
        {
            Logger.LogDebug("Using already-listed secret {Name} from namespace {Namespace}",
                Context.KubeSecretName, Context.KubeNamespace);
            return _prefetchedSecret;
        }

        Logger.LogDebug("Getting secret {Name} from namespace {Namespace}",
            Context.KubeSecretName, Context.KubeNamespace);

        return KubeClient.GetCertificateStoreSecret(Context.KubeSecretName, Context.KubeNamespace);
    }

    /// <summary>
    /// Creates or updates a TLS or Opaque secret in Kubernetes.
    /// For JKS/PKCS12, use specialized KubeClient methods instead.
    /// </summary>
    /// <param name="keyPem">Private key in PEM format.</param>
    /// <param name="certPem">Certificate in PEM format.</param>
    /// <param name="chainPem">Certificate chain as list of PEM strings.</param>
    /// <param name="secretType">Secret type (tls or opaque).</param>
    /// <param name="separateChain">Whether to store chain separately.</param>
    /// <param name="includeChain">Whether to include chain.</param>
    /// <returns>The created/updated secret.</returns>
    protected V1Secret CreateOrUpdatePemSecret(
        string keyPem,
        string certPem,
        List<string> chainPem,
        string secretType,
        bool separateChain = true,
        bool includeChain = true)
    {
        Logger.LogDebug("Creating/updating {Type} secret {Name} in namespace {Namespace}",
            secretType, Context.KubeSecretName, Context.KubeNamespace);

        return KubeClient.CreateOrUpdateCertificateStoreSecret(
            keyPem,
            certPem,
            chainPem,
            Context.KubeSecretName,
            Context.KubeNamespace,
            secretType,
            append: false,
            overwrite: true,
            remove: false,
            separateChain: separateChain,
            includeChain: includeChain);
    }

    /// <summary>
    /// Deletes a secret from Kubernetes.
    /// </summary>
    /// <param name="alias">Optional alias for keystore entries.</param>
    protected void DeleteSecret(string alias = "")
    {
        Logger.LogDebug("Deleting secret {Name} from namespace {Namespace}",
            Context.KubeSecretName, Context.KubeNamespace);

        KubeClient.DeleteCertificateStoreSecret(
            Context.KubeSecretName,
            Context.KubeNamespace,
            SecretTypeName,
            alias);
    }

    /// <summary>
    /// Checks if the secret exists in Kubernetes.
    /// </summary>
    /// <returns>True if the secret exists.</returns>
    protected bool SecretExists()
    {
        try
        {
            GetSecret();
            return true;
        }
        catch (StoreNotFoundException)
        {
            return false;
        }
    }

    /// <summary>
    /// The private key field names to check during cert-only update validation.
    /// TLS handlers check only "tls.key"; Opaque handlers check all common key field names.
    /// Override in subclasses to customize which fields are considered private key fields.
    /// </summary>
    protected virtual string[] PrivateKeyFieldNames => new[] { "tls.key" };

    /// <summary>
    /// Validates that a cert-only update won't create a key/cert mismatch.
    /// Throws if the existing secret contains a private key but the incoming cert doesn't.
    /// </summary>
    protected void ValidateCertOnlyUpdate(V1Secret existingSecret)
    {
        Logger.LogDebug("Validating cert-only update for {Type} secret '{SecretName}' in namespace '{Namespace}'",
            SecretTypeName, Context.KubeSecretName, Context.KubeNamespace);
        ValidateCertOnlyUpdateCore(existingSecret, PrivateKeyFieldNames,
            SecretTypeName, Context.KubeSecretName, Context.KubeNamespace, Logger);
    }

    /// <summary>
    /// Core cert-only update validation logic, separated for testability.
    /// Iterates <paramref name="privateKeyFieldNames"/> and throws if any contains a PEM private key.
    /// </summary>
    internal static void ValidateCertOnlyUpdateCore(
        V1Secret existingSecret,
        string[] privateKeyFieldNames,
        string secretTypeName,
        string secretName,
        string secretNamespace,
        ILogger logger)
    {
        if (existingSecret?.Data == null) return;

        foreach (var field in privateKeyFieldNames)
        {
            if (!existingSecret.Data.TryGetValue(field, out var existingKeyBytes) ||
                existingKeyBytes == null || existingKeyBytes.Length == 0)
                continue;

            var existingKeyPem = Encoding.UTF8.GetString(existingKeyBytes).Trim();
            if (!string.IsNullOrEmpty(existingKeyPem) && existingKeyPem.Contains("PRIVATE KEY"))
            {
                var errorMsg = $"Cannot update {secretTypeName} secret '{secretName}' in namespace '{secretNamespace}' " +
                    $"with a certificate that has no private key. The existing secret contains a private key ({field}) " +
                    $"which would become mismatched with the new certificate. " +
                    $"Either include the private key with the certificate, or delete the existing secret first.";
                logger?.LogError(errorMsg);
                throw new InvalidOperationException(errorMsg);
            }
        }

        logger?.LogDebug("Validation passed: existing secret has no private key");
    }

    /// <summary>
    /// Builds allowed keys list from context and defaults.
    /// </summary>
    /// <param name="defaultKeys">Default keys for this handler type.</param>
    /// <returns>Combined list of allowed keys.</returns>
    protected string[] BuildAllowedKeys(string[] defaultKeys)
    {
        var keys = new List<string>();

        // Add custom field name if specified. Entries are trimmed ("a.jks, b-jks" is a.jks and b-jks): an untrimmed
        // " b-jks" never equals a field name, so the substring-match warning kept firing after its advice was followed.
        if (!string.IsNullOrEmpty(Context.CertificateDataFieldName))
        {
            keys.AddRange(Context.CertificateDataFieldName.Split(',')
                .Select(k => k.Trim()).Where(k => k.Length > 0));
        }

        // Add default keys
        keys.AddRange(defaultKeys);

        return keys.ToArray();
    }

    /// <summary>
    /// The first <c>CertificateDataFieldName</c> entry (trimmed) that names a field, or null when there is none. A new
    /// keystore is written to this field, and an alias without a <c>&lt;field&gt;/</c> prefix goes to it when the
    /// secret already has it (GitHub issue #105).
    /// <para>
    /// An entry that is only an extension is not a field name: one that starts with <c>.</c> (the K8SPKCS12 store type
    /// default is <c>.p12</c>) or that equals one of the store type's default keys without a dot (<c>jks</c>;
    /// <c>pkcs12</c>, <c>p12</c>, <c>pfx</c>, which is also what an unset property becomes). Such a store keeps the
    /// default field, so stores configured with the defaults behave as before.
    /// </para>
    /// </summary>
    protected string ConfiguredKeystoreFieldName() =>
        ConfiguredKeystoreFieldName(Context.CertificateDataFieldName, AllowedKeys);

    /// <remarks>
    /// An entry that is not a valid Kubernetes Secret data key (letters, digits, <c>-</c>, <c>_</c>, <c>.</c>; at most
    /// 253 characters) is not a field name either: the write would be rejected, and a <c>/</c> would also break the
    /// <c>&lt;field&gt;/&lt;alias&gt;</c> alias format.
    /// </remarks>
    internal static string ConfiguredKeystoreFieldName(string certificateDataFieldName, string[] defaultKeys) =>
        certificateDataFieldName?.Split(',')
            .Select(k => k.Trim())
            .FirstOrDefault(k => k.Length > 0 && k.Length <= 253 && !k.StartsWith('.') &&
                                 System.Text.RegularExpressions.Regex.IsMatch(k, "^[-._a-zA-Z0-9]+$") &&
                                 !(defaultKeys ?? Array.Empty<string>()).Any(d =>
                                     !d.Contains('.') && d.Equals(k, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// The field a new keystore is written to: the configured <c>CertificateDataFieldName</c>
    /// (<see cref="ConfiguredKeystoreFieldName"/>), otherwise <paramref name="defaultFieldName"/>.
    /// </summary>
    protected string NewKeystoreFieldName(string defaultFieldName) =>
        ConfiguredKeystoreFieldName() ?? defaultFieldName;

    /// <summary>
    /// Parses a keystore alias of the form <c>&lt;fieldName&gt;/&lt;certAlias&gt;</c> and resolves the
    /// corresponding existing data and key name from the supplied inventory.
    /// </summary>
    /// <param name="alias">The raw alias string (e.g. <c>"keystore.jks/mycert"</c> or just <c>"mycert"</c>).</param>
    /// <param name="inventory">The current K8S secret inventory (field → bytes). May be null or empty.</param>
    /// <param name="defaultFieldName">
    /// Field name to use when no prefix is present and the inventory is empty. Pass
    /// <see cref="NewKeystoreFieldName"/>, so the configured <c>CertificateDataFieldName</c> is used when there is one.
    /// </param>
    /// <returns>
    /// A tuple containing:
    /// <list type="bullet">
    ///   <item><c>fieldName</c> — the K8S secret field name extracted from the alias, or <c>null</c> if no separator was found.</item>
    ///   <item><c>certAlias</c> — the alias inside the keystore file.</item>
    ///   <item><c>existingData</c> — the current bytes for the resolved field, or <c>null</c> if the field does not yet exist.</item>
    ///   <item><c>existingKeyName</c> — the resolved field name to write to.</item>
    /// </list>
    /// </returns>
    protected (string fieldName, string certAlias, byte[] existingData, string existingKeyName) ParseKeystoreAlias(
        string alias,
        Dictionary<string, byte[]> inventory,
        string defaultFieldName)
    {
        var result = ParseKeystoreAliasCore(alias, inventory, defaultFieldName, ConfiguredKeystoreFieldName());
        Logger.LogDebug("Parsed alias '{Alias}' → field='{Field}', certAlias='{CertAlias}'",
            alias, result.fieldName ?? "(none)", result.certAlias);
        return result;
    }

    /// <summary>
    /// Core alias parsing logic, separated for testability.
    /// </summary>
    /// <param name="alias">The raw alias.</param>
    /// <param name="inventory">The keystore fields of the secret.</param>
    /// <param name="defaultFieldName">Field for an alias without a prefix when the secret has no keystore field.</param>
    /// <param name="preferredFieldName">
    /// The configured <c>CertificateDataFieldName</c>, or null. An alias without a prefix goes to this field when the
    /// secret has it; otherwise to the secret's first keystore field, as before.
    /// </param>
    internal static (string fieldName, string certAlias, byte[] existingData, string existingKeyName) ParseKeystoreAliasCore(
        string alias,
        Dictionary<string, byte[]> inventory,
        string defaultFieldName,
        string preferredFieldName = null)
    {
        var separatorIdx = alias.IndexOf('/');
        var fieldName = separatorIdx > 0 ? alias[..separatorIdx] : null;
        var certAlias = separatorIdx > 0 ? alias[(separatorIdx + 1)..] : alias;

        byte[] existingData = null;
        string existingKeyName = fieldName ?? defaultFieldName;

        if (inventory != null && inventory.Count > 0)
        {
            if (fieldName != null && inventory.TryGetValue(fieldName, out var fieldBytes))
            {
                existingData = fieldBytes;
            }
            else if (fieldName == null)
            {
                var key = (preferredFieldName == null
                              ? null
                              : inventory.Keys.FirstOrDefault(k =>
                                  k.Equals(preferredFieldName, StringComparison.OrdinalIgnoreCase)))
                          ?? inventory.Keys.First();
                existingData = inventory[key];
                existingKeyName = key;
            }
            // else: fieldName specified but not yet in inventory → existingData stays null (new field)
        }

        return (fieldName, certAlias, existingData, existingKeyName);
    }

    /// <summary>
    /// Logs entry to a method.
    /// </summary>
    /// <param name="methodName">Name of the method.</param>
    protected void LogMethodEntry(string methodName)
    {
        Logger.MethodEntry(LogLevel.Debug);
        Logger.LogDebug("Entering {Method} for {Type} in {Namespace}/{Secret}",
            methodName, SecretTypeName, Context.KubeNamespace, Context.KubeSecretName);
    }

    /// <summary>
    /// Logs exit from a method.
    /// </summary>
    /// <param name="methodName">Name of the method.</param>
    protected void LogMethodExit(string methodName)
    {
        Logger.LogDebug("Exiting {Method}", methodName);
        Logger.MethodExit(LogLevel.Debug);
    }

    #endregion
}
