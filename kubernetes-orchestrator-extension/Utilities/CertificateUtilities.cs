using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using Keyfactor.Logging;
using Keyfactor.PKI.Enums;
using Keyfactor.PKI.Extensions;
using Keyfactor.PKI.PEM;
using Microsoft.Extensions.Logging;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities.IO.Pem;
using Org.BouncyCastle.X509;

namespace Keyfactor.Extensions.Orchestrator.K8S.Utilities;

/// <summary>
/// Certificate format enumeration
/// </summary>
public enum CertificateFormat
{
    Unknown,
    Pem,
    Der,
    Pkcs12
}

/// <summary>
/// Utility class providing BouncyCastle-based implementations for certificate operations.
/// This class replaces X509Certificate2 usage to avoid deprecated APIs and ensure cross-platform compatibility.
/// </summary>
public static class CertificateUtilities
{
    private static readonly ILogger Logger = LogHandler.GetClassLogger(typeof(CertificateUtilities));

    #region Certificate Parsing

    /// <summary>
    /// Parse a certificate from byte array data, automatically detecting the format
    /// </summary>
    /// <param name="certData">Certificate data bytes</param>
    /// <param name="format">Optional format hint. If Unknown, format will be auto-detected</param>
    /// <returns>Parsed X509Certificate</returns>
    public static X509Certificate ParseCertificate(byte[] certData, CertificateFormat format = CertificateFormat.Unknown)
    {
        Logger.LogTrace("ParseCertificate called with {ByteCount} bytes, format hint: {Format}",
            certData?.Length ?? 0, format);

        if (certData == null || certData.Length == 0)
        {
            Logger.LogError("Certificate data is null or empty");
            throw new ArgumentException("Certificate data cannot be null or empty", nameof(certData));
        }

        if (format == CertificateFormat.Unknown)
        {
            Logger.LogTrace("Format not specified, detecting format");
            format = DetectFormat(certData);
            Logger.LogDebug("Detected certificate format: {Format}", format);
        }

        try
        {
            var cert = format switch
            {
                CertificateFormat.Pem => ParseCertificateFromPem(Encoding.UTF8.GetString(certData)),
                CertificateFormat.Der => ParseCertificateFromDer(certData),
                CertificateFormat.Pkcs12 => throw new ArgumentException(
                    "Use ParseCertificateFromPkcs12 for PKCS12 format certificates"),
                _ => throw new ArgumentException($"Unknown certificate format: {format}")
            };

            Logger.LogDebug("Certificate parsed successfully: {Summary}", LoggingUtilities.GetCertificateSummary(cert));
            return cert;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error parsing certificate: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Parse a certificate from PEM string
    /// </summary>
    /// <param name="pemString">PEM-encoded certificate string</param>
    /// <returns>Parsed X509Certificate</returns>
    public static X509Certificate ParseCertificateFromPem(string pemString)
    {
        Logger.LogTrace("ParseCertificateFromPem called with PEM length: {Length}", pemString?.Length ?? 0);

        if (string.IsNullOrWhiteSpace(pemString))
        {
            Logger.LogError("PEM string is null or empty");
            throw new ArgumentException("PEM string cannot be null or empty", nameof(pemString));
        }

        try
        {
            var derBytes = PemUtilities.PEMToDER(pemString);
            var certificateParser = new X509CertificateParser();
            var cert = certificateParser.ReadCertificate(derBytes);

            if (cert == null)
            {
                Logger.LogError("Failed to parse certificate from PEM");
                throw new ArgumentException("Invalid PEM certificate format");
            }

            Logger.LogDebug("Certificate parsed from PEM: {Summary}", LoggingUtilities.GetCertificateSummary(cert));
            return cert;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error parsing certificate from PEM: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Parse a certificate from DER-encoded bytes
    /// </summary>
    /// <param name="derBytes">DER-encoded certificate bytes</param>
    /// <returns>Parsed X509Certificate</returns>
    public static X509Certificate ParseCertificateFromDer(byte[] derBytes)
    {
        Logger.LogTrace("ParseCertificateFromDer called with {ByteCount} bytes", derBytes?.Length ?? 0);

        if (derBytes == null || derBytes.Length == 0)
        {
            Logger.LogError("DER bytes are null or empty");
            throw new ArgumentException("DER bytes cannot be null or empty", nameof(derBytes));
        }

        try
        {
            var certificateParser = new X509CertificateParser();
            var cert = certificateParser.ReadCertificate(derBytes);

            Logger.LogDebug("Certificate parsed from DER: {Summary}", LoggingUtilities.GetCertificateSummary(cert));
            return cert;
        }
        catch (Exception ex)
        {
            // Debug, not Error: the exception is rethrown and the caller decides how serious it is. Callers such as
            // CertificateChainExtractor probe arbitrary secret data as DER, where "not a certificate" is expected.
            Logger.LogDebug(ex, "Error parsing certificate from DER: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Parse a certificate from a PKCS12/PFX store
    /// </summary>
    /// <param name="pkcs12Bytes">PKCS12 store bytes</param>
    /// <param name="password">Store password</param>
    /// <param name="alias">Optional alias. If null, first key entry will be used</param>
    /// <returns>Parsed X509Certificate</returns>
    public static X509Certificate ParseCertificateFromPkcs12(byte[] pkcs12Bytes, string password, string alias = null)
    {
        Logger.LogTrace("ParseCertificateFromPkcs12 called with {ByteCount} bytes, alias: {Alias}",
            pkcs12Bytes?.Length ?? 0, alias ?? "null");
        Logger.LogTrace("Password: {Password}", LoggingUtilities.RedactPassword(password));

        if (pkcs12Bytes == null || pkcs12Bytes.Length == 0)
        {
            Logger.LogError("PKCS12 bytes are null or empty");
            throw new ArgumentException("PKCS12 bytes cannot be null or empty", nameof(pkcs12Bytes));
        }

        try
        {
            var store = LoadPkcs12Store(pkcs12Bytes, password);

            if (string.IsNullOrEmpty(alias))
            {
                alias = store.Aliases.FirstOrDefault(a => store.IsKeyEntry(a));
                Logger.LogDebug("No alias specified, using first key entry: {Alias}", alias ?? "null");
            }

            if (alias == null)
            {
                Logger.LogError("No key entry found in PKCS12 store");
                throw new ArgumentException("No key entry found in PKCS12 store");
            }

            var certEntry = store.GetCertificate(alias);
            var cert = certEntry?.Certificate;

            if (cert != null)
            {
                Logger.LogDebug("Certificate loaded from PKCS12: {Summary}", LoggingUtilities.GetCertificateSummary(cert));
            }
            else
            {
                Logger.LogWarning("Certificate entry for alias '{Alias}' is null", alias);
            }

            return cert;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error parsing certificate from PKCS12: {Message}", ex.Message);
            throw;
        }
    }

    #endregion

    #region Certificate Properties

    /// <summary>
    /// Get the certificate thumbprint (SHA-1 hash of DER-encoded certificate)
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Uppercase hexadecimal string representation of SHA-1 hash</returns>
    public static string GetThumbprint(X509Certificate cert)
    {
        Logger.LogTrace("GetThumbprint called for certificate: {Subject}", cert?.SubjectDN?.ToString() ?? "null");

        if (cert == null)
        {
            Logger.LogError("Certificate is null");
            throw new ArgumentNullException(nameof(cert));
        }

        try
        {
            var thumbprint = BouncyCastleX509Extensions.Thumbprint(cert);
            Logger.LogTrace("Computed thumbprint: {Thumbprint}", thumbprint);
            return thumbprint;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error computing thumbprint: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Get the Common Name (CN) from the certificate subject
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Subject Common Name or empty string if not found</returns>
    public static string GetSubjectCN(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return BouncyCastleX509Extensions.CommonName(cert) ?? string.Empty;
    }

    /// <summary>
    /// Get the full subject Distinguished Name
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Subject DN string</returns>
    public static string GetSubjectDN(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return cert.SubjectDN.ToString();
    }

    /// <summary>
    /// Get the Common Name (CN) from the certificate issuer
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Issuer Common Name or empty string if not found</returns>
    public static string GetIssuerCN(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        var issuer = cert.IssuerDN;
        var oids = issuer.GetOidList();
        var values = issuer.GetValueList();

        for (var i = 0; i < oids.Count; i++)
        {
            if (oids[i].ToString() == X509Name.CN.Id)
                return values[i].ToString();
        }

        return string.Empty;
    }

    /// <summary>
    /// Get the full issuer Distinguished Name
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Issuer DN string</returns>
    public static string GetIssuerDN(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return cert.IssuerDN.ToString();
    }

    /// <summary>
    /// Get the certificate validity start date
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>NotBefore date</returns>
    public static DateTime GetNotBefore(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return cert.NotBefore;
    }

    /// <summary>
    /// Get the certificate validity end date
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>NotAfter date</returns>
    public static DateTime GetNotAfter(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return cert.NotAfter;
    }

    /// <summary>
    /// Get the certificate serial number
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Serial number as hexadecimal string</returns>
    public static string GetSerialNumber(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return BouncyCastleX509Extensions.SerialNumber(cert);
    }

    /// <summary>
    /// Get the public key algorithm name
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Algorithm name: "RSA", "ECDSA", "DSA", or "Unknown"</returns>
    public static string GetKeyAlgorithm(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        // Use direct type checking instead of obsolete EncryptionKeyType enum
        var publicKey = cert.GetPublicKey();
        return publicKey switch
        {
            RsaKeyParameters => "RSA",
            ECPublicKeyParameters => "ECDSA",
            DsaPublicKeyParameters => "DSA",
            Ed25519PublicKeyParameters => "Ed25519",
            Ed448PublicKeyParameters => "Ed448",
            _ => "Unknown"
        };
    }

    /// <summary>
    /// Get the public key bytes
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>Public key bytes</returns>
    public static byte[] GetPublicKey(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        var publicKeyInfo = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(cert.GetPublicKey());
        return publicKeyInfo.GetEncoded();
    }

    #endregion

    #region Private Key Operations

    /// <summary>
    /// Extract private key from PKCS12 store
    /// </summary>
    /// <param name="store">PKCS12 store</param>
    /// <param name="alias">Key alias. If null, first key entry will be used</param>
    /// <param name="password">Key password (may differ from store password)</param>
    /// <returns>Private key parameter</returns>
    public static AsymmetricKeyParameter ExtractPrivateKey(Pkcs12Store store, string alias = null, string password = null)
    {
        Logger.LogTrace("ExtractPrivateKey called with alias: {Alias}", alias ?? "null");

        if (store == null)
        {
            Logger.LogError("PKCS12 store is null");
            throw new ArgumentNullException(nameof(store));
        }

        try
        {
            if (string.IsNullOrEmpty(alias))
            {
                alias = store.Aliases.FirstOrDefault(a => store.IsKeyEntry(a));
                Logger.LogDebug("No alias specified, using first key entry: {Alias}", alias ?? "null");
            }

            if (alias == null)
            {
                Logger.LogError("No key entry found in PKCS12 store");
                throw new ArgumentException("No key entry found in PKCS12 store");
            }

            if (!store.IsKeyEntry(alias))
            {
                Logger.LogError("Alias '{Alias}' does not have a private key entry", alias);
                throw new ArgumentException($"Alias '{alias}' does not have a private key entry");
            }

            var keyEntry = store.GetKey(alias);
            var key = keyEntry?.Key;

            if (key != null)
            {
                Logger.LogDebug("Private key extracted: {KeyInfo}", LoggingUtilities.RedactPrivateKey(key));
            }
            else
            {
                Logger.LogWarning("Key entry for alias '{Alias}' is null", alias);
            }

            return key;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error extracting private key: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Extract private key as PEM string
    /// </summary>
    /// <param name="privateKey">Private key parameter</param>
    /// <param name="keyType">Key type for PEM header (e.g., "RSA PRIVATE KEY", "EC PRIVATE KEY"). If null, will be auto-detected.</param>
    /// <returns>PEM-encoded private key</returns>
    public static string ExtractPrivateKeyAsPem(AsymmetricKeyParameter privateKey, string keyType = null)
    {
        if (privateKey == null)
            throw new ArgumentNullException(nameof(privateKey));

        if (string.IsNullOrEmpty(keyType))
        {
            keyType = privateKey switch
            {
                RsaPrivateCrtKeyParameters => "RSA PRIVATE KEY",
                ECPrivateKeyParameters => "EC PRIVATE KEY",
                DsaPrivateKeyParameters => "DSA PRIVATE KEY",
                _ => throw new ArgumentException("Unsupported private key type")
            };
        }

        using var stringWriter = new StringWriter();
        var pemWriter = new PemWriter(stringWriter);
        var privateKeyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);
        var privateKeyBytes = privateKeyInfo.ToAsn1Object().GetEncoded();
        var pemObject = new PemObject(keyType, privateKeyBytes);
        pemWriter.WriteObject(pemObject);
        pemWriter.Writer.Flush();

        return stringWriter.ToString();
    }

    /// <summary>
    /// Export private key in PKCS#8 format
    /// </summary>
    /// <param name="privateKey">Private key parameter</param>
    /// <returns>PKCS#8 encoded private key bytes</returns>
    public static byte[] ExportPrivateKeyPkcs8(AsymmetricKeyParameter privateKey)
    {
        Logger.LogTrace("ExportPrivateKeyPkcs8 called");

        if (privateKey == null)
        {
            Logger.LogError("Private key is null");
            throw new ArgumentNullException(nameof(privateKey));
        }

        try
        {
            var privateKeyInfo = PrivateKeyInfoFactory.CreatePrivateKeyInfo(privateKey);
            var encoded = privateKeyInfo.ToAsn1Object().GetEncoded();

            Logger.LogTrace("Private key exported to PKCS#8: {KeyBytes}", LoggingUtilities.RedactPrivateKeyBytes(encoded));
            return encoded;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error exporting private key to PKCS#8: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Get the private key algorithm type
    /// </summary>
    /// <param name="privateKey">Private key parameter</param>
    /// <returns>Key type: "RSA", "EC", "DSA", or "Unknown"</returns>
    public static string GetPrivateKeyType(AsymmetricKeyParameter privateKey)
    {
        if (privateKey == null)
            throw new ArgumentNullException(nameof(privateKey));

        return privateKey switch
        {
            RsaPrivateCrtKeyParameters => "RSA",
            ECPrivateKeyParameters => "EC",
            DsaPrivateKeyParameters => "DSA",
            _ => "Unknown"
        };
    }

    #endregion

    #region Chain Operations

    /// <summary>
    /// Load certificate chain from PEM data
    /// </summary>
    /// <param name="pemData">PEM data containing multiple certificates</param>
    /// <returns>List of certificates in order</returns>
    public static List<X509Certificate> LoadCertificateChain(string pemData)
    {
        Logger.LogTrace("LoadCertificateChain called with PEM data length: {Length}", pemData?.Length ?? 0);

        if (string.IsNullOrWhiteSpace(pemData))
        {
            Logger.LogDebug("PEM data is null or empty, returning empty certificate list");
            return new List<X509Certificate>();
        }

        try
        {
            var pemReader = new PemReader(new StringReader(pemData));
            var certificates = new List<X509Certificate>();
            var blockIndex = 0;

            PemObject pemObject;
            while ((pemObject = pemReader.ReadPemObject()) != null)
            {
                if (pemObject.Type == "CERTIFICATE")
                {
                    // Upstream BouncyCastle behaviour (BouncyCastle.Cryptography 2.6.2), deliberately not worked around
                    // here: PemReader accepts any well-formed Base-64 body inside a CERTIFICATE block and
                    // X509CertificateParser.ReadCertificate returns null (it does not throw) when those bytes are not an
                    // X.509 certificate. So a placeholder such as
                    // "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----" (or an empty body) is not rejected, and
                    // ReadCertificate returns null for it. We skip that block (logged at Debug) rather than add the null, so
                    // every entry in the returned list is a real certificate and callers need not null-check. Only a body
                    // that is not valid Base-64 throws (FormatException), which is left to propagate.
                    blockIndex++;
                    var certificateParser = new X509CertificateParser();
                    var certificate = certificateParser.ReadCertificate(pemObject.Content);
                    if (certificate == null)
                    {
                        Logger.LogDebug(
                            "CERTIFICATE block {BlockIndex} in PEM data ({ByteCount} decoded bytes) did not contain an X.509 certificate; skipping it",
                            blockIndex, pemObject.Content?.Length ?? 0);
                        continue;
                    }

                    certificates.Add(certificate);
                    Logger.LogTrace("Loaded certificate {Index}: {Summary}",
                        certificates.Count, LoggingUtilities.GetCertificateSummary(certificate));
                }
            }

            Logger.LogDebug("Loaded {Count} certificates from PEM chain", certificates.Count);
            return certificates;
        }
        catch (Exception ex)
        {
            Logger.LogError(ex, "Error loading certificate chain from PEM: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Extract certificate chain from PKCS12 store
    /// </summary>
    /// <param name="pkcs12Bytes">PKCS12 store bytes</param>
    /// <param name="password">Store password</param>
    /// <param name="alias">Optional alias. If null, first key entry will be used</param>
    /// <returns>List of certificates in chain order</returns>
    public static List<X509Certificate> ExtractChainFromPkcs12(byte[] pkcs12Bytes, string password, string alias = null)
    {
        if (pkcs12Bytes == null || pkcs12Bytes.Length == 0)
            throw new ArgumentException("PKCS12 bytes cannot be null or empty", nameof(pkcs12Bytes));

        var store = LoadPkcs12Store(pkcs12Bytes, password);

        if (string.IsNullOrEmpty(alias))
            alias = store.Aliases.FirstOrDefault(a => store.IsKeyEntry(a));

        if (alias == null)
            return new List<X509Certificate>();

        var chain = store.GetCertificateChain(alias);
        return chain?.Select(entry => entry.Certificate).ToList() ?? new List<X509Certificate>();
    }

    #endregion

    #region Format Detection and Conversion

    /// <summary>
    /// Detect the certificate format from byte array data
    /// </summary>
    /// <param name="data">Certificate data bytes</param>
    /// <returns>Detected format</returns>
    public static CertificateFormat DetectFormat(byte[] data)
    {
        Logger.LogTrace("DetectFormat called with {ByteCount} bytes", data?.Length ?? 0);

        if (data == null || data.Length == 0)
        {
            Logger.LogDebug("Data is null or empty, format: Unknown");
            return CertificateFormat.Unknown;
        }

        // Check for PEM format (starts with "-----BEGIN")
        var header = Encoding.UTF8.GetString(data.Take(Math.Min(30, data.Length)).ToArray());
        if (header.Contains("-----BEGIN"))
        {
            Logger.LogDebug("Detected format: PEM");
            return CertificateFormat.Pem;
        }

        // Check for PKCS12 format (starts with 0x30 0x82 or 0x30 0x80)
        if (data.Length >= 2 && data[0] == 0x30 && (data[1] == 0x82 || data[1] == 0x80 || data[1] == 0x84))
        {
            Logger.LogTrace("Data starts with ASN.1 sequence tag, checking if DER or PKCS12");

            // Try to parse as DER certificate first
            try
            {
                var parser = new X509CertificateParser();
                parser.ReadCertificate(data);
                Logger.LogDebug("Detected format: DER");
                return CertificateFormat.Der;
            }
            catch
            {
                // If DER parsing fails, it might be PKCS12
                Logger.LogTrace("Not DER format, checking if PKCS12");
                try
                {
                    var storeBuilder = new Pkcs12StoreBuilder();
                    var store = storeBuilder.Build();
                    using var ms = new MemoryStream(data);
                    store.Load(ms, Array.Empty<char>());
                    Logger.LogDebug("Detected format: PKCS12");
                    return CertificateFormat.Pkcs12;
                }
                catch
                {
                    Logger.LogDebug("Could not detect format, returning Unknown");
                    return CertificateFormat.Unknown;
                }
            }
        }

        Logger.LogDebug("No recognizable format detected, returning Unknown");
        return CertificateFormat.Unknown;
    }

    /// <summary>
    /// Convert certificate to PEM format
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>PEM-encoded certificate string</returns>
    public static string ConvertToPem(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return PemUtilities.DERToPEM(cert.GetEncoded(), PemUtilities.PemObjectType.Certificate);
    }

    /// <summary>
    /// Convert certificate to DER format
    /// </summary>
    /// <param name="cert">Certificate</param>
    /// <returns>DER-encoded certificate bytes</returns>
    public static byte[] ConvertToDer(X509Certificate cert)
    {
        if (cert == null)
            throw new ArgumentNullException(nameof(cert));

        return cert.GetEncoded();
    }

    #endregion

    #region Helper Methods

    /// <summary>
    /// Load a PKCS12 store from bytes
    /// </summary>
    /// <param name="pkcs12Data">PKCS12 store bytes</param>
    /// <param name="password">Store password</param>
    /// <returns>Loaded PKCS12 store</returns>
    public static Pkcs12Store LoadPkcs12Store(byte[] pkcs12Data, string password) =>
        LoadPkcs12Store(pkcs12Data, password, isFormatProbe: false);

    /// <summary>
    /// Load a PKCS12 store from bytes.
    /// </summary>
    /// <param name="pkcs12Data">PKCS12 store bytes</param>
    /// <param name="password">Store password</param>
    /// <param name="isFormatProbe">
    /// True when the caller is only testing whether the data is PKCS12 (e.g. JobCertificateParser trying PKCS12
    /// before PEM/DER). A load failure is then expected for DER/PEM payloads, so it is logged at Debug without a
    /// stack trace; the caller is responsible for logging a real failure. False logs failures at Error.
    /// </param>
    /// <returns>Loaded PKCS12 store</returns>
    public static Pkcs12Store LoadPkcs12Store(byte[] pkcs12Data, string password, bool isFormatProbe)
    {
        Logger.LogTrace("LoadPkcs12Store called with {ByteCount} bytes", pkcs12Data?.Length ?? 0);
        Logger.LogTrace("Password: {Password}", LoggingUtilities.RedactPassword(password));

        if (pkcs12Data == null || pkcs12Data.Length == 0)
        {
            Logger.LogError("PKCS12 data is null or empty");
            throw new ArgumentException("PKCS12 data cannot be null or empty", nameof(pkcs12Data));
        }

        try
        {
            var storeBuilder = new Pkcs12StoreBuilder();
            var store = storeBuilder.Build();

            using var ms = new MemoryStream(pkcs12Data);
            var passwordChars = string.IsNullOrEmpty(password) ? Array.Empty<char>() : password.ToCharArray();
            store.Load(ms, passwordChars);

            var aliasCount = store.Aliases.Count();
            Logger.LogDebug("PKCS12 store loaded successfully with {AliasCount} aliases", aliasCount);

            return store;
        }
        catch (Exception ex)
        {
            if (isFormatProbe)
                Logger.LogDebug("PKCS12 load attempt failed ({ExceptionType}): {Message}", ex.GetType().Name, ex.Message);
            else
                Logger.LogError(ex, "Error loading PKCS12 store: {Message}", ex.Message);
            throw;
        }
    }

    /// <summary>
    /// Check if data is in DER format
    /// </summary>
    /// <param name="data">Data bytes</param>
    /// <returns>True if DER format</returns>
    public static bool IsDerFormat(byte[] data)
    {
        try
        {
            var parser = new X509CertificateParser();
            var cert = parser.ReadCertificate(data);
            // ReadCertificate returns null for invalid/incomplete data instead of throwing
            return cert != null;
        }
        catch
        {
            return false;
        }
    }

    #endregion
}
