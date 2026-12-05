// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Text;
using Keyfactor.Extensions.Orchestrator.K8S.Services;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using static Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Services;

/// <summary>
/// Unit tests for JobCertificateParser covering DER, PEM, PKCS12, and error paths.
/// </summary>
public class JobCertificateParserTests
{
    private readonly JobCertificateParser _parser;
    private readonly ILogger _logger;

    public JobCertificateParserTests()
    {
        _logger = new Mock<ILogger>().Object;
        _parser = new JobCertificateParser(_logger);
    }

    #region Helper Methods

    private static ManagementJobConfiguration CreateConfig(string base64Contents, string password = null, string storePassword = null)
    {
        return new ManagementJobConfiguration
        {
            JobCertificate = new ManagementJobCertificate
            {
                Contents = base64Contents,
                PrivateKeyPassword = password
            },
            CertificateStoreDetails = new CertificateStore
            {
                StorePassword = storePassword
            }
        };
    }

    private static ManagementJobConfiguration CreateNullCertConfig()
    {
        return new ManagementJobConfiguration
        {
            JobCertificate = null,
            CertificateStoreDetails = null
        };
    }

    #endregion

    #region Null/Empty Input Tests

    [Fact]
    public void Parse_NullJobCertificate_ReturnsEmptyJobCert()
    {
        var config = CreateNullCertConfig();

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.Null(result.CertBytes);
        Assert.False(result.HasPrivateKey);
    }

    [Fact]
    public void Parse_EmptyContents_ReturnsEmptyJobCert()
    {
        var config = CreateConfig("");

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.Null(result.CertBytes);
    }

    [Fact]
    public void Parse_EmptyBase64Data_ReturnsEmptyJobCert()
    {
        // Base64 of empty byte array
        var config = CreateConfig(Convert.ToBase64String(Array.Empty<byte>()));

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.Null(result.CertBytes);
    }

    #endregion

    #region DER Format Tests

    [Fact]
    public void Parse_DerCertificate_ParsesCorrectly()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "DER Parser Test");
        var derBytes = certInfo.Certificate.GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(derBytes));

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.NotNull(result.CertPem);
        Assert.Contains("-----BEGIN CERTIFICATE-----", result.CertPem);
        Assert.NotNull(result.CertBytes);
        Assert.NotNull(result.CertThumbprint);
        Assert.NotNull(result.CertificateEntry);
        Assert.False(result.HasPrivateKey);
        Assert.NotNull(result.CertificateEntryChain);
        Assert.Single(result.CertificateEntryChain);
        Assert.NotNull(result.ChainPem);
        Assert.Single(result.ChainPem);
    }

    [Fact]
    public void Parse_DerCertificate_WithIncludeCertChain_StillParses()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "DER Chain Test");
        var derBytes = certInfo.Certificate.GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(derBytes));

        // includeCertChain=true with DER triggers a warning but still parses
        var result = _parser.Parse(config, true);

        Assert.NotNull(result);
        Assert.NotNull(result.CertPem);
        Assert.False(result.HasPrivateKey);
    }

    [Fact]
    public void Parse_DerCertificate_SetsCorrectFields()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.EcP256, "DER EC Test");
        var derBytes = certInfo.Certificate.GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(derBytes));

        var result = _parser.Parse(config, false);

        Assert.Equal(certInfo.Certificate, result.CertificateEntry.Certificate);
        Assert.Equal(derBytes, result.CertBytes);
    }

    #endregion

    #region PEM Format Tests

    [Fact]
    public void Parse_SinglePemCertificate_ParsesCorrectly()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PEM Parser Test");
        var pem = CertificateTestHelper.ConvertCertificateToPem(certInfo.Certificate);
        var config = CreateConfig(Convert.ToBase64String(Encoding.UTF8.GetBytes(pem)));

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.NotNull(result.CertPem);
        Assert.Contains("-----BEGIN CERTIFICATE-----", result.CertPem);
        Assert.NotNull(result.CertBytes);
        Assert.NotNull(result.CertThumbprint);
        Assert.NotNull(result.CertificateEntry);
        Assert.False(result.HasPrivateKey);
        Assert.NotNull(result.CertificateEntryChain);
        Assert.Single(result.CertificateEntryChain);
        Assert.NotNull(result.ChainPem);
        Assert.Single(result.ChainPem);
    }

    [Fact]
    public void Parse_MultiplePemCertificates_ParsesMultiple()
    {
        var cert1 = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PEM Multi Test 1");
        var cert2 = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PEM Multi Test 2");

        // Build PEM with explicit BEGIN/END markers to ensure BouncyCastle PemReader parses both
        var sb = new StringBuilder();
        sb.AppendLine("-----BEGIN CERTIFICATE-----");
        sb.AppendLine(Convert.ToBase64String(cert1.Certificate.GetEncoded()));
        sb.AppendLine("-----END CERTIFICATE-----");
        sb.AppendLine("-----BEGIN CERTIFICATE-----");
        sb.AppendLine(Convert.ToBase64String(cert2.Certificate.GetEncoded()));
        sb.AppendLine("-----END CERTIFICATE-----");
        var config = CreateConfig(Convert.ToBase64String(Encoding.UTF8.GetBytes(sb.ToString())));

        var result = _parser.Parse(config, false);

        Assert.NotNull(result);
        Assert.NotNull(result.CertPem);
        Assert.False(result.HasPrivateKey);
        Assert.NotNull(result.CertificateEntryChain);
        Assert.Equal(2, result.CertificateEntryChain.Length);
        Assert.NotNull(result.ChainPem);
        Assert.Equal(2, result.ChainPem.Count);
    }

    [Fact]
    public void Parse_PemCertificate_SetsLeafAsFirst()
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "PEM Leaf First Test");
        var sb = new StringBuilder();
        foreach (var certInfo in chain)
        {
            sb.Append(CertificateTestHelper.ConvertCertificateToPem(certInfo.Certificate));
        }
        var config = CreateConfig(Convert.ToBase64String(Encoding.UTF8.GetBytes(sb.ToString())));

        var result = _parser.Parse(config, false);

        // First cert in chain should be the leaf
        Assert.Equal(chain[0].Certificate, result.CertificateEntry.Certificate);
    }

    #endregion

    #region PKCS12 Format Tests

    [Fact]
    public void Parse_Pkcs12WithKey_ParsesCorrectly()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PKCS12 Parser Test");
        var pkcs12Bytes = CertificateTestHelper.GeneratePkcs12(
            certInfo.Certificate, certInfo.KeyPair, "testpass", "testalias");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), "testpass", "storepass");

        var result = _parser.Parse(config, true);

        Assert.NotNull(result);
        Assert.NotNull(result.CertPem);
        Assert.Contains("-----BEGIN CERTIFICATE-----", result.CertPem);
        Assert.NotNull(result.CertBytes);
        Assert.NotNull(result.CertThumbprint);
        Assert.True(result.HasPrivateKey);
        Assert.NotNull(result.PrivateKeyPem);
        Assert.Contains("-----BEGIN PRIVATE KEY-----", result.PrivateKeyPem);
        Assert.NotNull(result.PrivateKeyBytes);
        Assert.NotNull(result.PrivateKeyParameter);
        Assert.NotNull(result.Pkcs12);
        Assert.Equal("testpass", result.Password);
    }

    [Fact]
    public void Parse_Pkcs12WithChain_IncludesChain()
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "PKCS12 Chain Test");
        var leafInfo = chain[0];
        var chainCerts = new[] { chain[1].Certificate, chain[2].Certificate };
        var pkcs12Bytes = CertificateTestHelper.GeneratePkcs12(
            leafInfo.Certificate, leafInfo.KeyPair, "pass", "leaf", chainCerts);
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), "pass");

        var result = _parser.Parse(config, true);

        Assert.NotNull(result);
        Assert.True(result.HasPrivateKey);
        Assert.NotNull(result.CertificateEntryChain);
        Assert.True(result.CertificateEntryChain.Length >= 1);
        Assert.NotNull(result.ChainPem);
    }

    [Fact]
    public void Parse_Pkcs12_SetsStorePassword()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PKCS12 StorePass Test");
        var pkcs12Bytes = CertificateTestHelper.GeneratePkcs12(
            certInfo.Certificate, certInfo.KeyPair, "certpass", "alias1");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), "certpass", "mystorepass");

        var result = _parser.Parse(config, false);

        Assert.Equal("mystorepass", result.StorePassword);
    }

    #endregion

    #region Invalid Data Tests

    [Fact]
    public void Parse_InvalidData_ThrowsInvalidOperationException()
    {
        // Random bytes that aren't PKCS12, DER, or PEM
        var randomBytes = new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
        var config = CreateConfig(Convert.ToBase64String(randomBytes));

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));
        Assert.Contains("does not appear to be a valid PKCS12, DER, or PEM", ex.Message);
    }

    [Theory]
    [InlineData(null, "was not supplied (NULL)")]
    [InlineData("", "was empty")]
    [InlineData("wrongpass", "was incorrect")]
    public void Parse_Pkcs12WithMissingOrWrongPassword_ThrowsActionablePasswordError(string? suppliedPassword, string expectedWord)
    {
        // Reproduces the field failure: Command delivered a password-protected PFX but PrivateKeyPassword was empty.
        // NULL and EMPTY are reported distinctly, matching the "Job inputs" log line.
        var pkcs12Bytes = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "realpassword", "testalias");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), suppliedPassword);

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        // The MAC check fails deterministically, so this is always the definite "could not be decrypted" form.
        Assert.Contains("PKCS12/PFX file but could not be decrypted", ex.Message);
        Assert.Contains(expectedWord, ex.Message);
        Assert.DoesNotContain("does not appear to be a valid", ex.Message);
        Assert.DoesNotContain("realpassword", ex.Message);
    }

    [Theory]
    [InlineData(null, "was not supplied (NULL)")]
    [InlineData("", "was empty")]
    [InlineData("wrongpass", "incorrect")] // "was incorrect" (cipher failure) or "may be incorrect" (lucky padding)
    public void Parse_MaclessPkcs12WithMissingOrWrongPassword_ThrowsActionablePasswordError(string? suppliedPassword, string expectedWord)
    {
        // A PFX without MacData skips the MAC check, so a bad password only surfaces when the
        // shrouded key bag is decrypted. That must still be reported as a password problem.
        var pkcs12Bytes = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "realpassword", "testalias");
        var withMac = Org.BouncyCastle.Asn1.Pkcs.Pfx.GetInstance(pkcs12Bytes);
        var maclessBytes = new Org.BouncyCastle.Asn1.Pkcs.Pfx(withMac.AuthSafe, null).GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(maclessBytes), suppliedPassword);

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        // Usually a cipher failure ("could not be decrypted"); ~1/256 a wrong key yields valid padding and the
        // structure-only path reports "could not be loaded". Either way it is the PKCS12-specific error.
        Assert.Contains("PKCS12/PFX file but could not be", ex.Message);
        Assert.Contains(expectedWord, ex.Message);
        Assert.DoesNotContain("does not appear to be a valid", ex.Message);
        Assert.DoesNotContain("realpassword", ex.Message);
    }

    [Fact]
    public void Parse_PfxStructureWithUnreadableContent_ThrowsActionableErrorNotGenericFormatError()
    {
        // Deterministic stand-in for the MAC-less case where a wrong key happens to yield valid CBC padding:
        // the PFX PDU decodes, but loading fails with an ASN.1/IO error rather than InvalidCipherTextException.
        // It must still be classified as "PKCS12 but unusable", never as "not PKCS12/DER/PEM".
        var authSafe = new Org.BouncyCastle.Asn1.Pkcs.ContentInfo(
            Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data,
            new Org.BouncyCastle.Asn1.DerOctetString(new byte[] { 0x04, 0x01, 0x00 }));
        var pfxBytes = new Org.BouncyCastle.Asn1.Pkcs.Pfx(authSafe, null).GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(pfxBytes), "somepassword");

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        // Structure-only match: must not assert the password is wrong.
        Assert.Contains("PKCS12/PFX file but could not be loaded", ex.Message);
        Assert.Contains("may be incorrect", ex.Message);
        Assert.Contains("unsupported algorithm", ex.Message);
        Assert.DoesNotContain("was incorrect", ex.Message);
        Assert.DoesNotContain("does not appear to be a valid", ex.Message);
        Assert.DoesNotContain("somepassword", ex.Message);
    }

    [Fact]
    public void Parse_PfxWithValidMacButUnloadableContent_SaysPasswordVerifiedNotIncorrect()
    {
        // A PFX whose integrity MAC verifies proves the password is right; a later load failure must not be
        // blamed on the password.
        const string password = "correct-password";
        var authSafe = new Org.BouncyCastle.Asn1.Pkcs.ContentInfo(
            Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data,
            new Org.BouncyCastle.Asn1.DerOctetString(new byte[] { 0x04, 0x01, 0x00 }));
        var pfxBytes = new Org.BouncyCastle.Asn1.Pkcs.Pfx(authSafe, BuildSha1MacData(authSafe, password)).GetEncoded();
        var config = CreateConfig(Convert.ToBase64String(pfxBytes), password);

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        Assert.Contains("PKCS12/PFX file but could not be loaded", ex.Message);
        Assert.Contains("was verified by the file's integrity (MAC) check", ex.Message);
        Assert.DoesNotContain("incorrect", ex.Message);
        Assert.DoesNotContain(password, ex.Message);
    }

    [Fact]
    public void Parse_Pkcs12PasswordFailure_FailureMessageCarriesExceptionTypeNotLibraryText()
    {
        var pkcs12Bytes = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "realpassword", "testalias");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), "wrongpass");

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        // The BouncyCastle message ("PKCS12 key store MAC invalid - ...") stays in the local log only.
        Assert.DoesNotContain("MAC invalid", ex.Message);
        Assert.Contains(ex.InnerException!.GetType().Name, ex.Message);
        Assert.Contains("see the orchestrator log", ex.Message);
    }

    [Theory]
    [InlineData("mac", false, "PRESENT", "could not be decrypted", "was incorrect, or the file is corrupted")]
    [InlineData("mac", true, "EMPTY", "could not be decrypted", "was empty, or the file is corrupted")]
    [InlineData("cipher", true, "PRESENT", "could not be decrypted", "passed the file's integrity (MAC) check but did not decrypt")]
    [InlineData("other", true, "PRESENT", "could not be loaded", "was verified by the file's integrity (MAC) check")]
    [InlineData("cipher", false, "NULL", "could not be decrypted", "was not supplied (NULL), or the file is corrupted")]
    [InlineData("other", false, "PRESENT", "could not be loaded", "may be incorrect, or the file is corrupted or uses an unsupported algorithm")]
    public void DescribePkcs12Failure_CoversEveryBranch(string kind, bool hasMac, string presence, string outcome, string detail)
    {
        Exception ex = kind switch
        {
            "mac" => new System.IO.IOException("PKCS12 key store MAC invalid - wrong password or corrupted file."),
            "cipher" => new Org.BouncyCastle.Crypto.InvalidCipherTextException("pad block corrupted"),
            _ => new ArgumentException("Bad sequence size: 3")
        };

        var result = JobCertificateParser.DescribePkcs12Failure(ex, hasMac, presence);

        Assert.Equal(outcome, result.Outcome);
        Assert.Contains(detail, result.Detail);
    }

    private static Org.BouncyCastle.Asn1.Pkcs.MacData BuildSha1MacData(
        Org.BouncyCastle.Asn1.Pkcs.ContentInfo authSafe, string password)
    {
        // RFC 7292 appendix B MAC: HMAC-SHA1 keyed with the PKCS12 KDF (ID=3) over the authSafe content octets.
        var data = ((Org.BouncyCastle.Asn1.Asn1OctetString)authSafe.Content).GetOctets();
        var salt = new byte[20];
        new Org.BouncyCastle.Security.SecureRandom().NextBytes(salt);
        const int iterations = 1024;
        var generator = new Org.BouncyCastle.Crypto.Generators.Pkcs12ParametersGenerator(
            new Org.BouncyCastle.Crypto.Digests.Sha1Digest());
        generator.Init(Org.BouncyCastle.Crypto.PbeParametersGenerator.Pkcs12PasswordToBytes(password.ToCharArray()),
            salt, iterations);
        var key = (Org.BouncyCastle.Crypto.Parameters.KeyParameter)generator.GenerateDerivedMacParameters(160);
        var hmac = new Org.BouncyCastle.Crypto.Macs.HMac(new Org.BouncyCastle.Crypto.Digests.Sha1Digest());
        hmac.Init(key);
        hmac.BlockUpdate(data, 0, data.Length);
        var mac = new byte[hmac.GetMacSize()];
        hmac.DoFinal(mac, 0);
        var digestInfo = new Org.BouncyCastle.Asn1.X509.DigestInfo(
            new Org.BouncyCastle.Asn1.X509.AlgorithmIdentifier(
                Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers.IdSha1, Org.BouncyCastle.Asn1.DerNull.Instance), mac);
        return new Org.BouncyCastle.Asn1.Pkcs.MacData(digestInfo, salt, iterations);
    }

    /// <summary>
    /// Rebuilds a CachedCertificateProvider PFX keeping only its unencrypted (data) section, which holds the
    /// shrouded key bag; the certificate (in the encryptedData section) is dropped. MAC removed.
    /// </summary>
    private static byte[] BuildKeyOnlyPfx(string password, bool stripKeyAttributes)
    {
        var original = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, password, "keyonly");
        var pfx = Org.BouncyCastle.Asn1.Pkcs.Pfx.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(original));
        var authSafe = Org.BouncyCastle.Asn1.Pkcs.AuthenticatedSafe.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(
            Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(pfx.AuthSafe.Content).GetOctets()));
        var dataSection = System.Linq.Enumerable.First(authSafe.GetContentInfo(),
            ci => ci.ContentType.Equals(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data));
        var bags = Org.BouncyCastle.Asn1.Asn1Sequence.GetInstance(Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(
            Org.BouncyCastle.Asn1.Asn1OctetString.GetInstance(dataSection.Content).GetOctets()));
        var newBags = new Org.BouncyCastle.Asn1.Asn1EncodableVector();
        foreach (var element in bags)
        {
            var bag = Org.BouncyCastle.Asn1.Pkcs.SafeBag.GetInstance(element);
            newBags.Add(stripKeyAttributes ? new Org.BouncyCastle.Asn1.Pkcs.SafeBag(bag.BagID, bag.BagValue) : bag);
        }
        var newData = new Org.BouncyCastle.Asn1.Pkcs.ContentInfo(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data,
            new Org.BouncyCastle.Asn1.DerOctetString(new Org.BouncyCastle.Asn1.DerSequence(newBags).GetEncoded()));
        var newAuthSafe = new Org.BouncyCastle.Asn1.Pkcs.AuthenticatedSafe(new[] { newData });
        return new Org.BouncyCastle.Asn1.Pkcs.Pfx(
            new Org.BouncyCastle.Asn1.Pkcs.ContentInfo(Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers.Data,
                new Org.BouncyCastle.Asn1.DerOctetString(newAuthSafe.GetEncoded())), null).GetEncoded();
    }

    [Fact]
    public void Parse_KeyOnlyPfxWithFriendlyName_FailsInsteadOfReturningEmptyCertificate()
    {
        // BouncyCastle keeps a key entry whose bag has a friendlyName even without a certificate. This used to
        // return an empty K8SJobCertificate (logged "Unable to retrieve certificate") and let the job continue.
        var config = CreateConfig(Convert.ToBase64String(BuildKeyOnlyPfx("pw", stripKeyAttributes: false)), "pw");

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        Assert.Contains("private key entry has no matching certificate", ex.Message);
    }

    [Fact]
    public void Parse_KeyOnlyPfxWithoutAttributes_SaysKeyHasNoLinkedCertificate()
    {
        // BouncyCastle drops a key bag with no friendlyName/localKeyId when there is no certificate, so the store
        // has no key entry. The message must not claim the file has no private key.
        var config = CreateConfig(Convert.ToBase64String(BuildKeyOnlyPfx("pw", stripKeyAttributes: true)), "pw");

        var ex = Assert.Throws<InvalidOperationException>(() => _parser.Parse(config, false));

        Assert.Contains("contains a private key but no certificate linked to it", ex.Message);
        Assert.DoesNotContain("contains no private key entry", ex.Message);
    }

    [Fact]
    public void ContainsUnencryptedKeyBag_DetectsKeyBagsOnly()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "Key Bag Detection Test");

        Assert.True(JobCertificateParser.ContainsUnencryptedKeyBag(BuildKeyOnlyPfx("pw", stripKeyAttributes: true)));
        Assert.True(JobCertificateParser.ContainsUnencryptedKeyBag(
            CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "pw", "alias")));
        Assert.False(JobCertificateParser.ContainsUnencryptedKeyBag(certInfo.Certificate.GetEncoded()));
        Assert.False(JobCertificateParser.ContainsUnencryptedKeyBag(new byte[] { 0x01, 0x02, 0x03, 0x04 }));
    }

    [Fact]
    public void IsPfxStructure_DistinguishesPfxFromDerPemAndGarbage()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "PFX Structure Test");
        var pfx = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "pw", "alias");

        Assert.True(JobCertificateParser.IsPfxStructure(pfx));
        // Trailing bytes are ignored, as Pkcs12Store.Load ignores them.
        Assert.True(JobCertificateParser.IsPfxStructure([.. pfx, 0x00, 0x00, 0x00]));
        Assert.False(JobCertificateParser.IsPfxStructure(certInfo.Certificate.GetEncoded()));
        Assert.False(JobCertificateParser.IsPfxStructure(
            Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")));
        Assert.False(JobCertificateParser.IsPfxStructure(new byte[] { 0x01, 0x02, 0x03, 0x04 }));
    }

    [Fact]
    public void Parse_DerCertificateWithEmptyPassword_StillParsesAsDer()
    {
        // Command sends key-less deployments as DER with no PrivateKeyPassword: observed as NULL on 26.2 via the
        // job-inputs log line; on 25.x the older trace logging could not distinguish NULL from empty.
        // Both must fall through to DER (NULL is covered by the default CreateConfig path).
        // The PKCS12 attempt fails with an ASN.1 error (not a MAC error) and must fall through to DER.
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "DER Empty Password Test");
        var config = CreateConfig(Convert.ToBase64String(certInfo.Certificate.GetEncoded()), "");

        var result = _parser.Parse(config, true);

        Assert.False(result.HasPrivateKey);
        Assert.NotNull(result.CertPem);
    }

    [Fact]
    public void IsPkcs12PasswordFailure_DetectsMacErrorOnly()
    {
        Assert.True(JobCertificateParser.IsPkcs12PasswordFailure(
            new System.IO.IOException("PKCS12 key store MAC invalid - wrong password or corrupted file.")));
        Assert.True(JobCertificateParser.IsPkcs12PasswordFailure(
            new Exception("outer", new System.IO.IOException("PKCS12 key store MAC invalid"))));
        Assert.True(JobCertificateParser.IsPkcs12PasswordFailure(
            new Org.BouncyCastle.Crypto.InvalidCipherTextException("pad block corrupted")));
        Assert.False(JobCertificateParser.IsPkcs12PasswordFailure(
            new ArgumentException("illegal object in GetInstance: Org.BouncyCastle.Asn1.DLSequence")));
    }

    [Fact]
    public void Parse_SetsPasswordFromConfig()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "Password Test");
        var pkcs12Bytes = CertificateTestHelper.GeneratePkcs12(
            certInfo.Certificate, certInfo.KeyPair, "mypassword", "alias1");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), "mypassword");

        var result = _parser.Parse(config, false);

        Assert.Equal("mypassword", result.Password);
    }

    [Fact]
    public void Parse_NullPassword_DefaultsToEmpty()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "NullPass Test");
        var pkcs12Bytes = CertificateTestHelper.GeneratePkcs12(
            certInfo.Certificate, certInfo.KeyPair, "", "alias1");
        var config = CreateConfig(Convert.ToBase64String(pkcs12Bytes), null);

        var result = _parser.Parse(config, false);

        Assert.Equal("", result.Password);
    }

    #endregion
}
