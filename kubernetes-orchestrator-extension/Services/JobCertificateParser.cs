// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Keyfactor.Extensions.Orchestrator.K8S.Enums;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Logging;
using Keyfactor.PKI.Extensions;
using Keyfactor.PKI.PEM;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;

namespace Keyfactor.Extensions.Orchestrator.K8S.Services;

/// <summary>
/// Parses certificate data from job configuration into a K8SJobCertificate.
/// Handles PKCS12, DER, and PEM format detection and extraction.
/// </summary>
public class JobCertificateParser
{
    private readonly ILogger _logger;

    public JobCertificateParser(ILogger logger)
    {
        _logger = logger ?? LogHandler.GetClassLogger<JobCertificateParser>();
    }

    /// <summary>
    /// Parses certificate data from a management job configuration.
    /// </summary>
    /// <param name="config">The management job configuration.</param>
    /// <param name="includeCertChain">Whether to include the certificate chain.</param>
    /// <returns>A populated K8SJobCertificate.</returns>
    public K8SJobCertificate Parse(ManagementJobConfiguration config, bool includeCertChain)
    {
        _logger.LogDebug("Parsing job certificate data");

        var jobCert = new K8SJobCertificate();

        if (config.JobCertificate == null ||
            string.IsNullOrEmpty(config.JobCertificate.Contents))
        {
            // Normal for a Create (CreateIfMissing) job, which carries no certificate (GitHub issue #108)
            _logger.LogDebug("Job certificate contents are null or empty");
            return jobCert;
        }

        string password = config.JobCertificate.PrivateKeyPassword ?? "";
        jobCert.Password = password;

        byte[] certBytes = Convert.FromBase64String(config.JobCertificate.Contents);
        _logger.LogDebug("Certificate data length: {Length} bytes", certBytes.Length);

        if (certBytes.Length == 0)
        {
            _logger.LogError("Certificate data is empty");
            return jobCert;
        }

        return DetectAndRoute(certBytes, password, jobCert, includeCertChain, config);
    }

    /// <summary>
    /// Detects certificate format and routes to the appropriate parser.
    /// Order: PKCS12 → PEM → DER → error.
    /// PEM is checked before DER because X509CertificateParser (used by IsDerFormat)
    /// can also parse PEM data, which would cause multi-cert PEM chains to be truncated.
    /// </summary>
    private K8SJobCertificate DetectAndRoute(byte[] certBytes, string password,
        K8SJobCertificate jobCert, bool includeCertChain, ManagementJobConfiguration config)
    {
        // Try PKCS12 first (most common format for certs with keys).
        // pkcs12FailureReason is set when the data IS PKCS12 but unusable (e.g. no key entry),
        // so the final error can say so instead of claiming the data is not PKCS12.
        // Parse() coerces a NULL PrivateKeyPassword to "", so take presence from the original config value
        // to report NULL vs EMPTY consistently with the "Job inputs" log line.
        var suppliedPassword = config?.JobCertificate?.PrivateKeyPassword;
        var passwordPresence = suppliedPassword == null ? "NULL" : suppliedPassword.Length == 0 ? "EMPTY" : "PRESENT";
        var pkcs12Result = TryParsePkcs12(certBytes, password, passwordPresence, out var pkcs12FailureReason);
        if (pkcs12Result.HasValue)
        {
            return ParseFromPkcs12(pkcs12Result.Value.Store, pkcs12Result.Value.Alias,
                certBytes, password, jobCert, config);
        }

        // Check PEM format before DER — X509CertificateParser (used by IsDerFormat) can also
        // parse PEM data, so PEM must be detected first to handle multi-cert chains correctly.
        var dataStr = Encoding.UTF8.GetString(certBytes);
        if (dataStr.Contains("-----BEGIN CERTIFICATE-----"))
        {
            _logger.LogDebug("Certificate data is in PEM format");
            return ParsePemCertificate(dataStr, jobCert);
        }

        // Check DER format
        if (CertificateUtilities.IsDerFormat(certBytes))
        {
            _logger.LogDebug("Certificate data is in DER format (no private key)");
            return ParseDerCertificate(certBytes, jobCert, includeCertChain);
        }

        if (pkcs12FailureReason != null)
        {
            _logger.LogError("Failed to parse certificate data: {Reason}", pkcs12FailureReason);
            throw new InvalidOperationException($"Failed to parse certificate data: {pkcs12FailureReason}.");
        }

        _logger.LogError("Failed to parse certificate data as PKCS12, DER, or PEM format");
        throw new InvalidOperationException(
            "Failed to parse certificate data. The data does not appear to be a valid PKCS12, DER, or PEM certificate.");
    }

    /// <summary>
    /// True when BouncyCastle decoded a PFX structure but the password could not unlock it:
    /// either MAC verification failed ("MAC invalid"), or — for a PFX without MacData — decrypting
    /// a shrouded key bag failed (<see cref="InvalidCipherTextException"/>, "pad block corrupted").
    /// Both only occur after the outer PFX ASN.1 decoded, so non-PKCS12 data (DER, PEM) never matches.
    /// </summary>
    internal static bool IsPkcs12PasswordFailure(Exception ex) => IsMacFailure(ex) || IsCipherFailure(ex);

    /// <summary>
    /// True when the data decodes as a PKCS#12 PFX PDU (SEQUENCE { INTEGER 3, ContentInfo, [MacData] }).
    /// DER X.509 certificates and PEM text do not, so this cleanly separates "PKCS12 but unusable" from
    /// "not PKCS12". Reads a single ASN.1 object from a stream (ignoring trailing bytes), the same way
    /// Pkcs12Store.Load does, so a PFX followed by padding is still recognized.
    /// </summary>
    internal static bool IsPfxStructure(byte[] data) => TryDecodePfx(data, out _);

    /// <summary>
    /// Decodes the outer PFX PDU. <paramref name="hasMac"/> reports whether it carries MacData — when it does and
    /// loading got past MAC verification, the supplied password is proven correct for the file's integrity MAC.
    /// </summary>
    private static bool TryDecodePfx(byte[] data, out bool hasMac)
    {
        hasMac = false;
        try
        {
            using var asn1 = new Org.BouncyCastle.Asn1.Asn1InputStream(data);
            var pfx = Org.BouncyCastle.Asn1.Pkcs.Pfx.GetInstance(asn1.ReadObject());
            if (pfx?.AuthSafe == null) return false;
            hasMac = pfx.MacData != null;
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// True when an unencrypted (<c>data</c>) safe-contents section of the PFX holds a keyBag or
    /// pkcs8ShroudedKeyBag. Key bags inside <c>encryptedData</c> sections are not inspected (that would need
    /// the password), so false only means "none found without decrypting".
    /// </summary>
    internal static bool ContainsUnencryptedKeyBag(byte[] data)
    {
        try
        {
            using var asn1 = new Org.BouncyCastle.Asn1.Asn1InputStream(data);
            var pfx = Org.BouncyCastle.Asn1.Pkcs.Pfx.GetInstance(asn1.ReadObject());
            var authSafe = Org.BouncyCastle.Asn1.Pkcs.AuthenticatedSafe.GetInstance(
                Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(
                    Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets()));
            foreach (var contentInfo in authSafe.GetContentInfo())
            {
                if (!contentInfo.ContentType.Equals(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data)) continue;
                var bags = Org.BouncyCastle.Asn1.Asn1Sequence.GetInstance(
                    Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(
                        Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(contentInfo.Content).GetOctets()));
                foreach (var element in bags)
                {
                    var bagId = Org.BouncyCastle.Asn1.Pkcs.SafeBag.GetInstance(element).BagID;
                    if (bagId.Equals(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag) ||
                        bagId.Equals(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.KeyBag))
                        return true;
                }
            }
        }
        catch (Exception)
        {
            // Not decodable as plain PKCS12 safe contents: report "none found".
        }

        return false;
    }

    private static bool IsMacFailure(Exception ex)
    {
        for (var e = ex; e != null; e = e.InnerException)
        {
            if (e.Message != null && e.Message.Contains("MAC invalid", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsCipherFailure(Exception ex)
    {
        for (var e = ex; e != null; e = e.InnerException)
        {
            if (e is InvalidCipherTextException) return true;
        }
        return false;
    }

    /// <summary>
    /// Builds the operator-facing explanation for a PFX that decoded but could not be loaded. Never asserts the
    /// password is wrong when the file's MAC has already verified it, and never claims certainty when the
    /// failure was not cryptographic.
    /// </summary>
    internal static (string Outcome, string Detail) DescribePkcs12Failure(Exception ex, bool hasMac, string passwordPresence)
    {
        const string who = "the private key password supplied by Keyfactor Command";
        string State(bool definite) => passwordPresence switch
        {
            "NULL" => "was not supplied (NULL)",
            "EMPTY" => "was empty",
            _ => definite ? "was incorrect" : "may be incorrect"
        };

        if (IsMacFailure(ex))
            return ("could not be decrypted", $"{who} {State(true)}, or the file is corrupted");
        if (hasMac && IsCipherFailure(ex))
            return ("could not be decrypted",
                $"{who} passed the file's integrity (MAC) check but did not decrypt the private key; the file may use " +
                "a separate privacy password, or it is corrupted");
        if (hasMac)
            return ("could not be loaded",
                $"{who} was verified by the file's integrity (MAC) check; the file is malformed or uses an unsupported algorithm");
        if (IsCipherFailure(ex))
            return ("could not be decrypted", $"{who} {State(true)}, or the file is corrupted");
        // No MAC and no cipher error: a wrong key may have produced valid CBC padding by chance, so the password
        // is a possible cause but not a certain one.
        return ("could not be loaded", $"{who} {State(false)}, or the file is corrupted or uses an unsupported algorithm");
    }

    /// <summary>
    /// Attempts to parse data as PKCS12. Returns the store and alias if successful.
    /// </summary>
    private (Pkcs12Store Store, string Alias)? TryParsePkcs12(byte[] certBytes, string password,
        string passwordPresence, out string failureReason)
    {
        failureReason = null;
        try
        {
            // Format probe: DER/PEM payloads are expected to fail here, so don't log them as errors.
            // A real PKCS12 failure is logged below with the operator-facing explanation.
            var store = CertificateUtilities.LoadPkcs12Store(certBytes, password, isFormatProbe: true);
            var alias = store.Aliases.FirstOrDefault(store.IsKeyEntry);
            if (alias != null)
            {
                _logger.LogDebug("Successfully parsed as PKCS12 format, alias: {Alias}", alias);
                return (store, alias);
            }

            if (ContainsUnencryptedKeyBag(certBytes))
            {
                // BouncyCastle drops a key bag that has no friendlyName/localKeyId linking it to a certificate,
                // so "no private key entry" would be misleading here.
                _logger.LogWarning("Certificate data is PKCS12 and contains a private key, but no certificate linked to it");
                failureReason = "it is a PKCS12/PFX file that contains a private key but no certificate linked to it";
            }
            else
            {
                _logger.LogWarning("Certificate data is PKCS12 but contains no private key entry");
                failureReason = "it is a PKCS12/PFX file that contains no private key entry";
            }
        }
        catch (Exception ex) when (IsPkcs12PasswordFailure(ex) || IsPfxStructure(certBytes))
        {
            // The outer PFX structure decoded, so this IS a PKCS12 file that the supplied password does not
            // unlock (or that is corrupted). Classifying on structure — not only on the exception type — matters
            // for PFX files without a MAC: a wrong key occasionally yields valid CBC padding, and BouncyCastle then
            // fails parsing the garbage plaintext with an ASN.1/IO error instead of InvalidCipherTextException.
            TryDecodePfx(certBytes, out var hasMac);
            var (outcome, detail) = DescribePkcs12Failure(ex, hasMac, passwordPresence);
            // The BouncyCastle message stays in the local log only. The job failure message sent to Command
            // carries just the exception type, so no library-generated text derived from decrypted data
            // can ever leave the orchestrator.
            _logger.LogError(
                "Certificate data is PKCS12 but {Outcome}: {Error}. PrivateKeyPassword supplied by Command: {Presence}. Has MAC: {HasMac}",
                outcome, ex.Message, passwordPresence, hasMac);
            throw new InvalidOperationException(
                $"Certificate data is a PKCS12/PFX file but {outcome}: {detail} ({ex.GetType().Name}; see the orchestrator log for details).", ex);
        }
        catch (Exception ex)
        {
            _logger.LogDebug("Not PKCS12 format: {Error}", ex.Message);
        }

        return null;
    }

    /// <summary>
    /// Extracts certificate, key, and chain from a PKCS12 store.
    /// </summary>
    private K8SJobCertificate ParseFromPkcs12(Pkcs12Store store, string alias,
        byte[] rawBytes, string password, K8SJobCertificate jobCert, ManagementJobConfiguration config)
    {
        _logger.LogDebug("Extracting certificate data from PKCS12 store");

        var x509Obj = store.GetCertificate(alias);
        if (x509Obj?.Certificate == null)
        {
            // Previously this returned an empty K8SJobCertificate, so the job carried on with no certificate.
            const string reason = "it is a PKCS12/PFX file whose private key entry has no matching certificate";
            _logger.LogError("Failed to parse certificate data: {Reason}", reason);
            throw new InvalidOperationException($"Failed to parse certificate data: {reason}.");
        }

        var bcCert = x509Obj.Certificate;
        _logger.LogDebug("Certificate loaded: {Summary}", LoggingUtilities.GetCertificateSummary(bcCert));

        jobCert.CertPem = PemUtilities.DERToPEM(bcCert.GetEncoded(), PemUtilities.PemObjectType.Certificate);
        jobCert.CertBytes = bcCert.GetEncoded();
        jobCert.CertThumbprint = bcCert.Thumbprint();
        jobCert.Pkcs12 = rawBytes;
        jobCert.CertificateEntry = x509Obj;

        // Extract chain
        var chain = store.GetCertificateChain(alias);
        if (chain != null && chain.Length > 0)
        {
            _logger.LogDebug("Certificate chain: {Count} certificates", chain.Length);
            jobCert.CertificateEntryChain = chain;
            jobCert.ChainPem = chain.Select(c => PemUtilities.DERToPEM(c.Certificate.GetEncoded(), PemUtilities.PemObjectType.Certificate)).ToList();
        }

        // Extract private key
        ExtractPrivateKeyFromStore(store, alias, password, jobCert);

        jobCert.StorePassword = config.CertificateStoreDetails?.StorePassword;
        return jobCert;
    }

    /// <summary>
    /// Extracts the private key from a PKCS12 store and sets it on the job certificate.
    /// </summary>
    private void ExtractPrivateKeyFromStore(Pkcs12Store store, string alias,
        string password, K8SJobCertificate jobCert)
    {
        try
        {
            var keyEntry = store.GetKey(alias);
            if (keyEntry?.Key == null)
            {
                _logger.LogDebug("No private key found for alias '{Alias}'", alias);
                return;
            }

            var privateKey = keyEntry.Key;
            jobCert.PrivateKeyParameter = privateKey;
            jobCert.PrivateKeyPem = PrivateKeyFormatUtilities.ExportPrivateKeyAsPem(privateKey, PrivateKeyFormat.Pkcs8);
            jobCert.PrivateKeyBytes = CertificateUtilities.ExportPrivateKeyPkcs8(privateKey);
            jobCert.HasPrivateKey = true;

            _logger.LogDebug("Private key extracted for certificate: {Thumbprint}", jobCert.CertThumbprint);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Private key extraction failed for certificate: {Thumbprint}", jobCert.CertThumbprint);
        }
    }

    /// <summary>
    /// Parses a DER-encoded certificate (no private key).
    /// </summary>
    private K8SJobCertificate ParseDerCertificate(byte[] derBytes, K8SJobCertificate jobCert, bool includeCertChain)
    {
        if (includeCertChain)
        {
            _logger.LogWarning(
                "IncludeCertChain is enabled but certificate is DER format (no private key). " +
                "Chain cannot be included.");
        }

        var parser = new X509CertificateParser();
        var bcCert = parser.ReadCertificate(derBytes);
        if (bcCert == null)
        {
            _logger.LogError("Failed to parse DER certificate - parser returned null");
            return jobCert;
        }

        _logger.LogDebug("DER certificate loaded: {Summary}", LoggingUtilities.GetCertificateSummary(bcCert));

        jobCert.CertPem = PemUtilities.DERToPEM(bcCert.GetEncoded(), PemUtilities.PemObjectType.Certificate);
        jobCert.CertBytes = bcCert.GetEncoded();
        jobCert.CertThumbprint = bcCert.Thumbprint();
        jobCert.CertificateEntry = new X509CertificateEntry(bcCert);
        jobCert.HasPrivateKey = false;
        jobCert.CertificateEntryChain = new[] { jobCert.CertificateEntry };
        jobCert.ChainPem = new List<string> { jobCert.CertPem };

        return jobCert;
    }

    /// <summary>
    /// Parses PEM-encoded certificate(s) (no private key).
    /// </summary>
    private K8SJobCertificate ParsePemCertificate(string pemData, K8SJobCertificate jobCert)
    {
        var certificates = new List<X509Certificate>();
        using var stringReader = new StringReader(pemData);
        var pemReader = new Org.BouncyCastle.OpenSsl.PemReader(stringReader);

        object pemObject;
        while ((pemObject = pemReader.ReadObject()) != null)
        {
            if (pemObject is X509Certificate cert)
            {
                certificates.Add(cert);
            }
        }

        if (certificates.Count == 0)
        {
            // Fallback: try parsing as raw certificate data
            var parser = new X509CertificateParser();
            var bcCert = parser.ReadCertificate(Encoding.UTF8.GetBytes(pemData));
            if (bcCert != null)
                certificates.Add(bcCert);
        }

        if (certificates.Count == 0)
        {
            _logger.LogError("Failed to parse PEM certificate - no certificates found");
            return jobCert;
        }

        var leafCert = certificates[0];
        _logger.LogDebug("Leaf certificate: {Summary}", LoggingUtilities.GetCertificateSummary(leafCert));

        jobCert.CertPem = PemUtilities.DERToPEM(leafCert.GetEncoded(), PemUtilities.PemObjectType.Certificate);
        jobCert.CertBytes = leafCert.GetEncoded();
        jobCert.CertThumbprint = leafCert.Thumbprint();
        jobCert.CertificateEntry = new X509CertificateEntry(leafCert);
        jobCert.HasPrivateKey = false;

        jobCert.CertificateEntryChain = certificates
            .Select(c => new X509CertificateEntry(c))
            .ToArray();

        jobCert.ChainPem = certificates
            .Select(c => PemUtilities.DERToPEM(c.GetEncoded(), PemUtilities.PemObjectType.Certificate))
            .ToList();

        _logger.LogInformation("PEM certificate(s) parsed: {Count} certificate(s), no private key", certificates.Count);
        return jobCert;
    }
}
