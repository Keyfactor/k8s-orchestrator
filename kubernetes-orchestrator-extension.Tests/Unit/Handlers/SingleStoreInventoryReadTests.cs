// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System.Collections.Generic;
using System.Text;
using k8s.Autorest;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Handlers;

/// <summary>
/// Single-store K8STLSSecr / K8SSecret inventory derives the certificates and the private-key flag from ONE read of
/// the secret. It used to read the secret a second time for the flag and swallow any failure of that read, which
/// reported "no private key" to Command under a Success. A read failure other than "not found" must surface.
/// </summary>
public class SingleStoreInventoryReadTests
{
    private const string Ns = "single-read";

    private static ISecretOperationContext Context(string name)
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(Ns);
        mock.Setup(c => c.KubeSecretName).Returns(name);
        mock.Setup(c => c.StorePath).Returns($"{Ns}/{name}");
        mock.Setup(c => c.StorePassword).Returns(string.Empty);
        mock.Setup(c => c.PasswordSecretPath).Returns(string.Empty);
        mock.Setup(c => c.PasswordFieldName).Returns(string.Empty);
        mock.Setup(c => c.IncludeCertChain).Returns(true);
        mock.Setup(c => c.CertificateDataFieldName).Returns(string.Empty);
        return mock.Object;
    }

    private static Dictionary<string, byte[]> CertAndKey()
    {
        var pem = Encoding.UTF8.GetBytes(CertificateTestHelper.ConvertCertificateToPem(
            CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "single-read").Certificate));
        return new Dictionary<string, byte[]> { ["tls.crt"] = pem, ["tls.key"] = new byte[] { 1, 2, 3 } };
    }

    private static MockedKubeClient Client(params string[] forbiddenReads) => MockedKubeClientFactory.Create(new[]
    {
        MockedKubeClientFactory.Secret(Ns, "tls-store", "kubernetes.io/tls", CertAndKey()),
        MockedKubeClientFactory.Secret(Ns, "opaque-store", "Opaque", CertAndKey())
    }, forbiddenSecretReads: forbiddenReads);

    private static SecretHandlerBase Handler(string kind, MockedKubeClient kube, string name) => kind == "tls"
        ? new TlsSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(name))
        : new OpaqueSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(name));

    [Theory]
    [InlineData("tls", "tls-store")]
    [InlineData("opaque", "opaque-store")]
    public void GetInventoryEntries_ReadsTheSecretOnce_AndReportsTheKey(string kind, string name)
    {
        var kube = Client();

        var entry = Assert.Single(Handler(kind, kube, name).GetInventoryEntries(1));

        Assert.Single(entry.Certificates);
        Assert.True(entry.HasPrivateKey);
        Assert.Equal(1, kube.ReadSecretCallCount);
    }

    [Theory]
    [InlineData("tls", "tls-store")]
    [InlineData("opaque", "opaque-store")]
    public void HasPrivateKey_ReadForbidden_ThrowsInsteadOfReportingNoKey(string kind, string name)
    {
        var kube = Client($"{Ns}/{name}");

        var ex = Assert.Throws<HttpOperationException>(() => Handler(kind, kube, name).HasPrivateKey());

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, ex.Response.StatusCode);
    }

    [Theory]
    [InlineData("tls")]
    [InlineData("opaque")]
    public void HasPrivateKey_StoreDoesNotExist_IsFalse(string kind)
    {
        Assert.False(Handler(kind, Client(), "missing").HasPrivateKey());
    }
}
