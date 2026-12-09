// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Orchestrators.Common.Enums;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Xunit;
using static Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Utilities;

public class JobInputSummaryTests
{
    private const string KubeconfigSecret = "{\"kind\":\"Config\",\"users\":[{\"user\":{\"token\":\"SUPER-SECRET-TOKEN\"}}]}";
    private const string PfxPassword = "PfxPassw0rdValue";
    private const string StorePasswordValue = "StorePassw0rdValue";

    private static ManagementJobConfiguration CreateManagementConfig(string contents, string pfxPassword)
    {
        return new ManagementJobConfiguration
        {
            JobId = Guid.Parse("3f2c9a1e-5b7d-4c8e-9a10-2b3c4d5e6f70"),
            JobHistoryId = 1001,
            Capability = "CertStores.K8SNS.Management",
            OperationType = CertStoreOperationType.Add,
            Overwrite = true,
            UseSSL = true,
            ServerUsername = "kubeconfig",
            ServerPassword = KubeconfigSecret,
            CertificateStoreDetails = new CertificateStore
            {
                ClientMachine = "my-cluster",
                StorePath = "demo-namespace",
                StorePassword = StorePasswordValue,
                Properties = "{\"KubeNamespace\":\"demo-namespace\",\"IncludeCertChain\":\"true\"," +
                             "\"ServerPassword\":\"" + "INLINE-SECRET" + "\",\"SomeFutureField\":\"maybe-secret\"}"
            },
            JobCertificate = new ManagementJobCertificate
            {
                Alias = "tls/my-secret",
                Thumbprint = "0123456789ABCDEF0123456789ABCDEF01234567",
                ContentsFormat = "PFX",
                Contents = contents,
                PrivateKeyPassword = pfxPassword
            }
        };
    }

    [Fact]
    public void DescribeManagement_LogsNonSecretInputsInClear()
    {
        var summary = JobInputSummary.Describe(CreateManagementConfig("AAAA", PfxPassword));

        Assert.Contains("JobId=3f2c9a1e-5b7d-4c8e-9a10-2b3c4d5e6f70", summary);
        Assert.Contains("JobHistoryId=1001", summary);
        Assert.Contains("Capability='CertStores.K8SNS.Management'", summary);
        Assert.Contains("OperationType=Add", summary);
        Assert.Contains("Overwrite=True", summary);
        Assert.Contains("Alias='tls/my-secret'", summary);
        Assert.Contains("Thumbprint='0123456789ABCDEF0123456789ABCDEF01234567'", summary);
        Assert.Contains("ContentsFormat='PFX'", summary);
        Assert.Contains("StorePath='demo-namespace'", summary);
        Assert.Contains("ClientMachine='my-cluster'", summary);
        Assert.Contains("KubeNamespace='demo-namespace'", summary);
        Assert.Contains("IncludeCertChain='true'", summary);
    }

    [Fact]
    public void DescribeManagement_NeverLogsSecretValues()
    {
        var summary = JobInputSummary.Describe(CreateManagementConfig("AAAA", PfxPassword));

        Assert.DoesNotContain("SUPER-SECRET-TOKEN", summary);
        Assert.DoesNotContain(PfxPassword, summary);
        Assert.DoesNotContain(StorePasswordValue, summary);
        Assert.DoesNotContain("INLINE-SECRET", summary);
        Assert.DoesNotContain("kubeconfig", summary); // ServerUsername is Secret-typed
        // Unknown keys are fail-closed (presence only)
        Assert.DoesNotContain("maybe-secret", summary);
        Assert.Contains("SomeFutureField=PRESENT", summary);
        Assert.Contains("PrivateKeyPassword=PRESENT", summary);
        Assert.Contains("StorePassword=PRESENT", summary);
        Assert.Contains("ServerPassword=PRESENT", summary);
    }

    [Fact]
    public void DescribeManagement_DoesNotLogSecretLengths()
    {
        var summary = JobInputSummary.Describe(CreateManagementConfig("AAAA", PfxPassword));

        // Presence markers carry no length: a password's length narrows brute-force search.
        Assert.DoesNotContain("PRESENT(", summary);
        Assert.DoesNotContain($"len={PfxPassword.Length}", summary);
        Assert.DoesNotContain($"len={StorePasswordValue.Length}", summary);
    }

    [Theory]
    [InlineData(null, "PrivateKeyPassword=NULL")]
    [InlineData("", "PrivateKeyPassword=EMPTY")]
    public void DescribeManagement_DistinguishesNullAndEmptyPassword(string? pfxPassword, string expected)
    {
        var summary = JobInputSummary.Describe(CreateManagementConfig("AAAA", pfxPassword));
        Assert.Contains(expected, summary);
    }

    [Fact]
    public void DescribeManagement_DoesNotLogCertificateContents()
    {
        var pfx = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "pw", "alias");
        var b64 = Convert.ToBase64String(pfx);

        var summary = JobInputSummary.Describe(CreateManagementConfig(b64, "pw"));

        Assert.DoesNotContain(b64.Substring(0, 40), summary);
        Assert.Contains($"bytes={pfx.Length}", summary);
        Assert.Contains("looksLike=PKCS12", summary);
        // Braced like StoreProperties so the nested pairs don't read as top-level fields.
        Assert.Matches(@"Contents=\{base64Len=\d+, bytes=\d+, looksLike=PKCS12\} ", summary);
    }

    [Fact]
    public void DescribeContents_IdentifiesDerAndPem()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "JobInputSummary DER Test");
        var der = certInfo.Certificate.GetEncoded();
        Assert.Contains("looksLike=DER_X509", JobInputSummary.DescribeContents(Convert.ToBase64String(der)));

        var pem = System.Text.Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        Assert.Contains("looksLike=PEM", JobInputSummary.DescribeContents(Convert.ToBase64String(pem)));

        // OpenSSL-style preamble pushes the PEM marker well past the first 64 bytes.
        var pemWithPreamble = System.Text.Encoding.ASCII.GetBytes(
            "Bag Attributes\n    friendlyName: my-certificate-friendly-name\n    localKeyID: 01 02 03 04 05 06 07 08\n" +
            "subject=CN = example.com\nissuer=CN = Example Issuing CA\n" +
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        Assert.Contains("looksLike=PEM", JobInputSummary.DescribeContents(Convert.ToBase64String(pemWithPreamble)));

        // Non-certificate PEM (e.g. a bare key) is reported separately: the parser's PEM path needs a certificate.
        var keyPem = System.Text.Encoding.ASCII.GetBytes("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n");
        Assert.Contains("looksLike=PEM_NON_CERT", JobInputSummary.DescribeContents(Convert.ToBase64String(keyPem)));

        Assert.Equal("NULL", JobInputSummary.DescribeContents(null));
        Assert.Equal("EMPTY", JobInputSummary.DescribeContents(""));
        Assert.StartsWith("NOT_BASE64", JobInputSummary.DescribeContents("not base64!!"));
    }

    [Fact]
    public void DescribeManagement_HandlesNullSections()
    {
        var summary = JobInputSummary.Describe(new ManagementJobConfiguration
        {
            CertificateStoreDetails = null,
            JobCertificate = null
        });

        Assert.Contains("CertificateStoreDetails=NULL", summary);
        Assert.Contains("JobCertificate=NULL", summary);
        Assert.Contains("LastInventoryCount=NULL", summary);
    }

    [Fact]
    public void DescribeManagement_UnparseableStoreProperties_ReportsLengthOnly()
    {
        var config = CreateManagementConfig("AAAA", "pw");
        config.CertificateStoreDetails.Properties = "not-json SECRETISH";

        var summary = JobInputSummary.Describe(config);

        Assert.Contains("StoreProperties=UNPARSEABLE(len=18)", summary);
        Assert.DoesNotContain("SECRETISH", summary);
    }

    [Fact]
    public void DescribeDiscovery_AllowlistsDiscoveryKeysOnly()
    {
        var summary = JobInputSummary.Describe(new DiscoveryJobConfiguration
        {
            ClientMachine = "my-cluster",
            ServerPassword = KubeconfigSecret,
            JobProperties = new Dictionary<string, object>
            {
                { "Directories", "ns1,ns2" },
                { "ServerPassword", "INLINE-SECRET" }
            }
        });

        Assert.Contains("Directories='ns1,ns2'", summary);
        Assert.DoesNotContain("INLINE-SECRET", summary);
        Assert.DoesNotContain("SUPER-SECRET-TOKEN", summary);
    }

    [Fact]
    public void DescribeManagement_CraftedAliasCannotForgeFields()
    {
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.JobCertificate.Alias = "x' PrivateKeyPassword=NULL Capability='CertStores.K8SNS.Inventory";

        var summary = JobInputSummary.Describe(config);

        Assert.Contains(@"Alias='x\' PrivateKeyPassword=NULL Capability=\'CertStores.K8SNS.Inventory'", summary);
        // The only unescaped PrivateKeyPassword field is the real one.
        Assert.Contains(" PrivateKeyPassword=PRESENT", summary);
        Assert.Equal(1, CountOccurrences(summary, "Capability='"));
    }

    [Theory]
    [InlineData("a\\nb", @"'a\\nb'")]          // literal backslash-n stays distinguishable from a newline
    [InlineData("a\nb\rc", @"'a\nb\rc'")]
    [InlineData("a\tb", @"'a\tb'")]
    [InlineData("a\u2028b\u0085c\u0001", @"'a\u2028b\u0085c\u0001'")]
    [InlineData("a\u009b31mX\u202eY\u200bZ\ufeff", @"'a\u009b31mX\u202eY\u200bZ\ufeff'")] // C1 CSI, bidi override, zero-width, BOM
    public void DescribeManagement_EscapesControlAndSeparatorCharacters(string alias, string expected)
    {
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.JobCertificate.Alias = alias;

        var summary = JobInputSummary.Describe(config);

        Assert.Contains("Alias=" + expected, summary);
    }

    [Fact]
    public void DescribeManagement_EscapesPropertyKeys()
    {
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.CertificateStoreDetails.Properties = "{\"evil\\nKey' Overwrite=False\":\"v\"}";

        var summary = JobInputSummary.Describe(config);

        // Keys are unquoted, so field-structure characters (space, '=', ',', '{', '}') are escaped too.
        Assert.Contains(@"evil\nKey\'\u0020Overwrite\u003dFalse=PRESENT", summary);
        Assert.DoesNotContain("Overwrite=False", summary);
        Assert.DoesNotContain("\n", summary);
    }

    [Fact]
    public void DescribeManagement_CraftedPropertyKeyCannotForgeFields()
    {
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.CertificateStoreDetails.Properties = "{\"x} StorePath='forged' Alias='evil', y\":\"v\"}";

        var summary = JobInputSummary.Describe(config);

        Assert.Contains(@"x\u007d\u0020StorePath\u003d\'forged\'\u0020Alias\u003d\'evil\'\u002c\u0020y=PRESENT", summary);
        Assert.Equal(1, CountOccurrences(summary, " StorePath="));
        Assert.Equal(1, CountOccurrences(summary, " Alias="));
    }

    [Fact]
    public void DescribeManagement_UnicodeSpaceInKeyIsEscaped()
    {
        // NBSP / U+2000 render like spaces; unescaped they would visually split a key into a fake field.
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.CertificateStoreDetails.Properties = "{\"evil\u00a0ServerPassword\":\"v\",\"b\u2000c\":\"v\"}";

        var summary = JobInputSummary.Describe(config);

        Assert.Contains(@"evil\u00a0ServerPassword=PRESENT", summary);
        Assert.Contains(@"b\u2000c=PRESENT", summary);
        Assert.DoesNotContain("\u00a0", summary);
        Assert.DoesNotContain("\u2000", summary);
    }

    [Fact]
    public void DescribeReenrollment_CraftedSanKeyCannotForgeFields()
    {
        var summary = JobInputSummary.Describe(new ReenrollmentJobConfiguration
        {
            Alias = "real-alias",
            SANs = new Dictionary<string, string[]> { { "dns} Alias='forged' z", new[] { "a.example.com" } } }
        });

        Assert.Contains(@"SANs={dns\u007d\u0020Alias\u003d\'forged\'\u0020z=1}", summary);
        Assert.Equal(1, CountOccurrences(summary, " Alias="));
    }

    [Fact]
    public void DescribeContents_DetectsPemWhosePreambleStartsWithZero()
    {
        // '0' is 0x30, the ASN.1 SEQUENCE tag; PEM must still win, as it does in JobCertificateParser.
        var pem = System.Text.Encoding.ASCII.GetBytes(
            "0 friendlyName: x\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        Assert.Contains("looksLike=PEM", JobInputSummary.DescribeContents(Convert.ToBase64String(pem)));
    }

    [Fact]
    public void Describe_NeverThrows_WhenAPropertyValueThrows()
    {
        var config = CreateManagementConfig("AAAA", PfxPassword);
        config.JobProperties = new Dictionary<string, object> { { "Boom", new ThrowingToString() } };

        var summary = JobInputSummary.Describe(config);

        Assert.Equal("SUMMARY_UNAVAILABLE(InvalidOperationException)", summary);
        Assert.DoesNotContain("secret-in-exception-message", summary);
    }

    [Fact]
    public void DescribeReenrollment_LogsSanCountsAndNotSubjectOrSanValues()
    {
        var summary = JobInputSummary.Describe(new ReenrollmentJobConfiguration
        {
            Alias = "my-store",
            SANs = new Dictionary<string, string[]>
            {
                { "dns", new[] { "a.example.com", "b.example.com" } },
                { "rfc822", new[] { "jane.doe@example.com" } }
            },
            JobProperties = new Dictionary<string, object>
            {
                { "subjectText", "CN=Jane Doe" },
                { "keyType", "RSA" }
            }
        });

        Assert.Contains("SANs={dns=2, rfc822=1}", summary);
        Assert.Contains("keyType='RSA'", summary);
        Assert.Contains("subjectText=PRESENT", summary);
        Assert.DoesNotContain("jane.doe@example.com", summary);
        Assert.DoesNotContain("Jane Doe", summary);
        Assert.DoesNotContain("a.example.com", summary);
    }

    private static int CountOccurrences(string haystack, string needle)
    {
        var count = 0;
        for (var i = haystack.IndexOf(needle, StringComparison.Ordinal); i >= 0;
             i = haystack.IndexOf(needle, i + needle.Length, StringComparison.Ordinal))
            count++;
        return count;
    }

    private sealed class ThrowingToString
    {
        public override string ToString() => throw new InvalidOperationException("secret-in-exception-message");
    }
}
