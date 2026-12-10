// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Threading;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using Xunit;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Handlers;

/// <summary>
/// GitHub issue #107: a Management Create (CreateIfMissing) job on a K8SNS or K8SCluster store sends no alias and no
/// certificate. It used to fail with "Invalid namespace/cluster alias format: ''", which Command retried indefinitely.
/// The store is the namespace (or the cluster) itself, so nothing is created: the job checks that it exists.
/// </summary>
public class NamespaceClusterCreateTests
{
    private static ISecretOperationContext Context(string ns)
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(ns);
        mock.Setup(c => c.KubeSecretName).Returns("");
        mock.Setup(c => c.StorePath).Returns(ns);
        return mock.Object;
    }

    private static void AssertNoSecretWrites(MockedKubeClient kube)
    {
        kube.Core.Verify(c => c.CreateNamespacedSecretWithHttpMessagesAsync(
            It.IsAny<V1Secret>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(),
            It.IsAny<bool?>(), It.IsAny<IReadOnlyDictionary<string, IReadOnlyList<string>>>(),
            It.IsAny<CancellationToken>()), Times.Never);
        kube.Core.Verify(c => c.ReplaceNamespacedSecretWithHttpMessagesAsync(
            It.IsAny<V1Secret>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(),
            It.IsAny<string>(), It.IsAny<bool?>(), It.IsAny<IReadOnlyDictionary<string, IReadOnlyList<string>>>(),
            It.IsAny<CancellationToken>()), Times.Never);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    public void Namespace_Create_ExistingNamespace_SucceedsWithoutWriting(string alias)
    {
        var kube = MockedKubeClientFactory.Create(Array.Empty<V1Secret>(), namespaces: new[] { "apps", "other" });

        var result = new NamespaceSecretHandler(kube.Client, NullLogger.Instance, Context("apps"))
            .HandleAdd(new K8SJobCertificate(), alias ?? "", overwrite: false);

        Assert.NotNull(result);   // ManagementBase reports a null result as a failed write
        AssertNoSecretWrites(kube);
    }

    [Fact]
    public void Namespace_Create_MissingNamespace_FailsNamingIt()
    {
        var kube = MockedKubeClientFactory.Create(Array.Empty<V1Secret>(), namespaces: new[] { "other" });

        var ex = Assert.Throws<StoreNotFoundException>(() =>
            new NamespaceSecretHandler(kube.Client, NullLogger.Instance, Context("apps"))
                .HandleAdd(new K8SJobCertificate(), "", overwrite: false));

        Assert.Contains("namespace 'apps' does not exist", ex.Message);
        AssertNoSecretWrites(kube);
    }

    [Fact]
    public void Cluster_Create_ClusterAnswers_SucceedsWithoutWriting()
    {
        var kube = MockedKubeClientFactory.Create(Array.Empty<V1Secret>(), namespaces: new[] { "default" });

        var result = new ClusterSecretHandler(kube.Client, NullLogger.Instance, Context(""))
            .HandleAdd(new K8SJobCertificate(), "", overwrite: false);

        Assert.NotNull(result);
        AssertNoSecretWrites(kube);
    }

    [Fact]
    public void Namespace_AddWithBadAlias_StillReportsTheAliasFormat()
    {
        // Only the Create case (no alias AND no certificate) is a check; an Add with a malformed alias still fails.
        var kube = MockedKubeClientFactory.Create(Array.Empty<V1Secret>(), namespaces: new[] { "apps" });
        var cert = new K8SJobCertificate { CertPem = "-----BEGIN CERTIFICATE-----\nx\n-----END CERTIFICATE-----" };

        var ex = Assert.Throws<ArgumentException>(() =>
            new NamespaceSecretHandler(kube.Client, NullLogger.Instance, Context("apps")).HandleAdd(cert, "", false));

        Assert.Contains("Invalid namespace alias format", ex.Message);
    }
}
