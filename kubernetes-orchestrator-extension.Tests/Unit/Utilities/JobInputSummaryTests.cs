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
        Assert.Contains("SomeFutureField=PRESENT(len=12)", summary);
        Assert.Contains("PrivateKeyPassword=PRESENT(len=16)", summary);
    }

    [Theory]
    [InlineData(null, "PrivateKeyPassword=NULL")]
    [InlineData("", "PrivateKeyPassword=EMPTY")]
    public void DescribeManagement_DistinguishesNullAndEmptyPassword(string pfxPassword, string expected)
    {
        var summary = JobInputSummary.Describe(CreateManagementConfig("AAAA", pfxPassword));
        Assert.Contains(expected, summary);
    }

    [Fact]
    public void DescribeManagement_DoesNotLogCertificateContents()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "JobInputSummary Contents Test");
        var pfx = GeneratePkcs12(certInfo.Certificate, certInfo.KeyPair, "pw", "alias");
        var b64 = Convert.ToBase64String(pfx);

        var summary = JobInputSummary.Describe(CreateManagementConfig(b64, "pw"));

        Assert.DoesNotContain(b64.Substring(0, 40), summary);
        Assert.Contains($"bytes={pfx.Length}", summary);
        Assert.Contains("looksLike=PKCS12", summary);
    }

    [Fact]
    public void DescribeContents_IdentifiesDerAndPem()
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "JobInputSummary DER Test");
        var der = certInfo.Certificate.GetEncoded();
        Assert.Contains("looksLike=DER_X509", JobInputSummary.DescribeContents(Convert.ToBase64String(der)));

        var pem = System.Text.Encoding.ASCII.GetBytes("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n");
        Assert.Contains("looksLike=PEM", JobInputSummary.DescribeContents(Convert.ToBase64String(pem)));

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
}
