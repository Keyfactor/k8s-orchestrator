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
using Keyfactor.Orchestrators.Extensions;
using Newtonsoft.Json;

namespace Keyfactor.Extensions.Orchestrator.K8S.Utilities;

/// <summary>
/// Builds a single-line, secret-safe summary of every input Keyfactor Command sends to a job.
/// Intended to be logged at Information level at the very start of a job so that a failed job
/// can be diagnosed from the orchestrator log alone, even when it fails before any store logic runs.
/// <para>
/// Redaction is fail-closed: store/job properties are printed in clear ONLY if their key is on an
/// explicit non-secret allowlist. Any other key (including new or unexpected ones, PAM references,
/// and secret-typed fields such as ServerUsername/ServerPassword/StorePassword) is reduced to a
/// presence marker (NULL / EMPTY / PRESENT). Secret lengths are deliberately not logged.
/// </para>
/// <para>
/// Values printed in clear are single-quoted with <c>\</c>, <c>'</c> and control/format/separator
/// characters escaped; unquoted keys additionally escape space, <c>=</c>, <c>,</c>, <c>{</c> and <c>}</c>.
/// A crafted value or key (e.g. an alias or property name) therefore cannot forge extra key=value
/// fields, start a new line, or visually reorder the line.
/// Building the summary never throws: a failure yields <c>SUMMARY_UNAVAILABLE(ExceptionType)</c>
/// so a diagnostic aid can never change a job's outcome.
/// </para>
/// </summary>
public static class JobInputSummary
{
    private const int MaxValueLength = 256;

    /// <summary>
    /// Store properties that are never secret (store type definition Type != Secret).
    /// </summary>
    internal static readonly ISet<string> NonSecretStoreProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "KubeNamespace", "KubeSecretName", "KubeSecretType", "KubeSecretKey",
        "CertificateDataFieldName", "PasswordFieldName", "PasswordIsK8SSecret", "PasswordIsSeparateSecret",
        "StorePasswordPath", "IncludeCertChain", "SeparateChain", "ServerUseSsl", "StoreFileName"
    };

    /// <summary>
    /// Discovery job properties that are never secret.
    /// </summary>
    internal static readonly ISet<string> NonSecretDiscoveryProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "Directories", "dirs", "Extensions", "ignoreddirs", "patterns", "compatibility", "symLinks", "ServerUseSsl"
    };

    /// <summary>
    /// Reenrollment / management job properties (entry parameters) that are never secret.
    /// subjectText and SANs are intentionally excluded: they can carry personal data
    /// (a person's CN, rfc822/UPN SANs), so they are presence-only.
    /// </summary>
    internal static readonly ISet<string> NonSecretJobProperties = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "keyType", "keySize"
    };

    /// <summary>Summarizes a Management job configuration.</summary>
    public static string Describe(ManagementJobConfiguration config) => Safe(() => DescribeCore(config));

    /// <summary>Summarizes an Inventory job configuration.</summary>
    public static string Describe(InventoryJobConfiguration config) => Safe(() => DescribeCore(config));

    /// <summary>Summarizes a Discovery job configuration.</summary>
    public static string Describe(DiscoveryJobConfiguration config) => Safe(() => DescribeCore(config));

    /// <summary>Summarizes a Reenrollment job configuration.</summary>
    public static string Describe(ReenrollmentJobConfiguration config) => Safe(() => DescribeCore(config));

    private static string Safe(Func<string> build)
    {
        try
        {
            return build();
        }
        catch (Exception ex)
        {
            // Never include ex.Message: it could quote an input value.
            return $"SUMMARY_UNAVAILABLE({ex.GetType().Name})";
        }
    }

    private static string DescribeCore(ManagementJobConfiguration config)
    {
        if (config == null) return "config=NULL";
        var sb = new StringBuilder();
        AppendCommon(sb, config);
        Append(sb, "OperationType", config.OperationType.ToString());
        Append(sb, "Overwrite", config.Overwrite.ToString());
        AppendStore(sb, config.CertificateStoreDetails);

        var cert = config.JobCertificate;
        if (cert == null)
        {
            Append(sb, "JobCertificate", "NULL");
        }
        else
        {
            Append(sb, "Alias", Quote(cert.Alias));
            Append(sb, "Thumbprint", Quote(cert.Thumbprint));
            Append(sb, "ContentsFormat", Quote(cert.ContentsFormat));
            Append(sb, "Contents", DescribeContents(cert.Contents));
            Append(sb, "PrivateKeyPassword", Presence(cert.PrivateKeyPassword));
        }

        Append(sb, "LastInventoryCount", CountOrNull(config.LastInventory));
        AppendProperties(sb, "JobProperties", config.JobProperties, NonSecretJobProperties);
        return sb.ToString();
    }

    private static string DescribeCore(InventoryJobConfiguration config)
    {
        if (config == null) return "config=NULL";
        var sb = new StringBuilder();
        AppendCommon(sb, config);
        AppendStore(sb, config.CertificateStoreDetails);
        Append(sb, "LastInventoryCount", CountOrNull(config.LastInventory));
        AppendProperties(sb, "JobProperties", config.JobProperties, NonSecretJobProperties);
        return sb.ToString();
    }

    private static string DescribeCore(DiscoveryJobConfiguration config)
    {
        if (config == null) return "config=NULL";
        var sb = new StringBuilder();
        AppendCommon(sb, config);
        Append(sb, "ClientMachine", Quote(config.ClientMachine));
        AppendProperties(sb, "JobProperties", config.JobProperties, NonSecretDiscoveryProperties);
        return sb.ToString();
    }

    private static string DescribeCore(ReenrollmentJobConfiguration config)
    {
        if (config == null) return "config=NULL";
        var sb = new StringBuilder();
        AppendCommon(sb, config);
        Append(sb, "Alias", Quote(config.Alias));
        Append(sb, "Overwrite", config.Overwrite.ToString());
        AppendStore(sb, config.CertificateStoreDetails);
        // SAN values can be personal data (rfc822/UPN): log only the count per SAN type.
        Append(sb, "SANs", config.SANs == null
            ? "NULL"
            : "{" + string.Join(", ", config.SANs
                .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
                .Select(kv => $"{EscapeKey(kv.Key)}={kv.Value?.Length ?? 0}")) + "}");
        Append(sb, "LastInventoryCount", CountOrNull(config.LastInventory));
        AppendProperties(sb, "JobProperties", config.JobProperties, NonSecretJobProperties);
        return sb.ToString();
    }

    private static void AppendCommon(StringBuilder sb, JobConfiguration config)
    {
        Append(sb, "JobId", config.JobId.ToString());
        Append(sb, "JobHistoryId", config.JobHistoryId.ToString());
        Append(sb, "JobTypeId", config.JobTypeId.ToString());
        Append(sb, "Capability", Quote(config.Capability));
        Append(sb, "UseSSL", config.UseSSL.ToString());
        Append(sb, "JobCancelled", config.JobCancelled.ToString());
        // ServerUsername/ServerPassword are Secret-typed (may hold kubeconfig or PAM references): presence only
        Append(sb, "ServerUsername", Presence(config.ServerUsername));
        Append(sb, "ServerPassword", Presence(config.ServerPassword));
    }

    private static void AppendStore(StringBuilder sb, CertificateStore store)
    {
        if (store == null)
        {
            Append(sb, "CertificateStoreDetails", "NULL");
            return;
        }

        Append(sb, "ClientMachine", Quote(store.ClientMachine));
        Append(sb, "StorePath", Quote(store.StorePath));
        Append(sb, "StoreType", store.Type.ToString());
        Append(sb, "StorePassword", Presence(store.StorePassword));

        if (store.Properties == null)
        {
            Append(sb, "StoreProperties", "NULL");
            return;
        }

        Dictionary<string, object> props;
        try
        {
            props = JsonConvert.DeserializeObject<Dictionary<string, object>>(store.Properties);
        }
        catch (Exception)
        {
            Append(sb, "StoreProperties", $"UNPARSEABLE(len={store.Properties.Length})");
            return;
        }

        AppendProperties(sb, "StoreProperties", props, NonSecretStoreProperties);
    }

    private static void AppendProperties(StringBuilder sb, string label, IDictionary<string, object> props, ISet<string> allowlist)
    {
        if (props == null)
        {
            Append(sb, label, "NULL");
            return;
        }

        var parts = props
            .OrderBy(kv => kv.Key, StringComparer.OrdinalIgnoreCase)
            .Select(kv => allowlist.Contains(kv.Key)
                ? $"{EscapeKey(kv.Key)}={Quote(kv.Value?.ToString())}"
                : $"{EscapeKey(kv.Key)}={Presence(kv.Value?.ToString())}");
        Append(sb, label, "{" + string.Join(", ", parts) + "}");
    }

    /// <summary>
    /// Describes base64 certificate contents without revealing them: encoded length, decoded length,
    /// and a structural guess (PEM, PKCS12/PFX, DER X.509) from the leading bytes.
    /// </summary>
    internal static string DescribeContents(string base64Contents)
    {
        if (base64Contents == null) return "NULL";
        if (base64Contents.Length == 0) return "EMPTY";

        byte[] bytes;
        try
        {
            bytes = Convert.FromBase64String(base64Contents);
        }
        catch (FormatException)
        {
            return $"NOT_BASE64(len={base64Contents.Length})";
        }

        return $"base64Len={base64Contents.Length} bytes={bytes.Length} looksLike={GuessFormat(bytes)}";
    }

    /// <summary>
    /// Cheap structural sniff. PFX: SEQUENCE { INTEGER 3, ... }. X.509 DER: SEQUENCE { SEQUENCE { ... } }.
    /// PEM: a "-----BEGIN CERTIFICATE-----" marker anywhere in the payload (it may follow a text preamble
    /// such as OpenSSL "Bag Attributes", including one that starts with '0', i.e. byte 0x30); any other
    /// PEM block (key, PKCS7) is PEM_NON_CERT.
    /// Precedence mirrors JobCertificateParser: PKCS12, then PEM, then DER.
    /// Not authoritative — the real parse happens in JobCertificateParser.
    /// </summary>
    internal static string GuessFormat(byte[] bytes)
    {
        if (bytes == null || bytes.Length < 4) return "UNKNOWN";

        var asn1Guess = GuessAsn1Format(bytes);
        if (asn1Guess == "PKCS12") return asn1Guess;
        var text = Encoding.ASCII.GetString(bytes);
        // The parser only takes its PEM path for certificate blocks; other PEM (keys, PKCS7) is reported
        // separately so the log line doesn't suggest a payload the parser will then reject.
        if (text.Contains("-----BEGIN CERTIFICATE-----")) return "PEM";
        if (text.Contains("-----BEGIN")) return "PEM_NON_CERT";
        return asn1Guess;
    }

    private static string GuessAsn1Format(byte[] bytes)
    {
        if (bytes[0] != 0x30) return "UNKNOWN";

        // Skip the outer SEQUENCE length (short or long form)
        var idx = 1;
        if ((bytes[idx] & 0x80) == 0) idx += 1;
        else idx += 1 + (bytes[idx] & 0x7F);

        if (idx + 2 >= bytes.Length) return "UNKNOWN";

        // PKCS12 PFX starts with version INTEGER 3
        if (bytes[idx] == 0x02 && bytes[idx + 1] == 0x01 && bytes[idx + 2] == 0x03) return "PKCS12";
        // X.509 Certificate: first element is the tbsCertificate SEQUENCE
        if (bytes[idx] == 0x30) return "DER_X509";
        return "UNKNOWN_ASN1";
    }

    private static string CountOrNull<T>(IEnumerable<T> items) => items == null ? "NULL" : items.Count().ToString();

    private static string Presence(string value)
    {
        if (value == null) return "NULL";
        if (value.Length == 0) return "EMPTY";
        return "PRESENT";
    }

    private static string Quote(string value)
    {
        if (value == null) return "NULL";
        var v = value.Length > MaxValueLength ? value.Substring(0, MaxValueLength) : value;
        var escaped = Escape(v);
        return value.Length > MaxValueLength ? $"'{escaped}'...(truncated)" : $"'{escaped}'";
    }

    /// <summary>
    /// Escapes backslash, single quote, and every control (C0/C1, DEL), format (bidi overrides,
    /// zero-width characters, BOM), line/paragraph separator and surrogate character, so a value cannot
    /// break out of its quotes, start a new log line, emit terminal escape sequences, or visually
    /// reorder the line (Trojan-Source style).
    /// </summary>
    internal static string Escape(string value) => Escape(value, isKey: false);

    private static bool NeedsUnicodeEscape(char c)
    {
        switch (char.GetUnicodeCategory(c))
        {
            case System.Globalization.UnicodeCategory.Control:            // C0, DEL, C1 (incl. U+0085, U+009B)
            case System.Globalization.UnicodeCategory.Format:             // U+200B-U+200F, U+202A-U+202E, U+2066-U+2069, U+FEFF
            case System.Globalization.UnicodeCategory.LineSeparator:      // U+2028
            case System.Globalization.UnicodeCategory.ParagraphSeparator: // U+2029
            case System.Globalization.UnicodeCategory.Surrogate:          // lone or paired surrogates, escaped unambiguously
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// Escapes an unquoted key (store/job property name, SAN type). In addition to <see cref="Escape(string)"/>,
    /// the field-structure characters '=', ',', '{', '}' and every Unicode space separator (ASCII space, NBSP,
    /// U+2000-200A, U+3000, ...) are escaped, so a crafted key cannot terminate its own field and inject a
    /// fake key=value pair, even visually.
    /// </summary>
    internal static string EscapeKey(string key) => Escape(key, isKey: true);

    private static string Escape(string value, bool isKey)
    {
        if (value == null) return "NULL";
        var sb = new StringBuilder(value.Length);
        foreach (var c in value)
        {
            if (isKey && (c == '=' || c == ',' || c == '{' || c == '}' ||
                          char.GetUnicodeCategory(c) == System.Globalization.UnicodeCategory.SpaceSeparator))
            {
                sb.Append("\\u").Append(((int)c).ToString("x4"));
                continue;
            }

            switch (c)
            {
                case '\\': sb.Append("\\\\"); break;
                case '\'': sb.Append("\\'"); break;
                case '\r': sb.Append("\\r"); break;
                case '\n': sb.Append("\\n"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (NeedsUnicodeEscape(c))
                        sb.Append("\\u").Append(((int)c).ToString("x4"));
                    else
                        sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    private static void Append(StringBuilder sb, string key, string value)
    {
        if (sb.Length > 0) sb.Append(' ');
        sb.Append(key).Append('=').Append(value);
    }
}
