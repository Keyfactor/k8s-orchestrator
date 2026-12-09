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
using k8s.Autorest;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Orchestrators.Common.Enums;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Orchestrators.Extensions.Interfaces;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using ClusterInventory = Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8SCluster.Inventory;
using IncompleteInventoryException = Keyfactor.Extensions.Orchestrator.K8S.Jobs.IncompleteInventoryException;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Handlers;

/// <summary>
/// A namespace where the service account may not list secrets (403) must not fail the whole K8SCluster inventory:
/// it is skipped, the other namespaces are inventoried, and the job reports a Warning naming it. If no namespace can
/// be listed, or the namespaces that can be listed hold no certificates, the job fails without submitting (an empty
/// submission would mark every certificate as removed). K8SNS inventory, whose only namespace is the forbidden one,
/// still fails.
/// </summary>
public class ClusterInventoryForbiddenNamespaceTests
{
    private static ISecretOperationContext Context(string ns)
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(ns);
        mock.Setup(c => c.KubeSecretName).Returns(string.Empty);
        mock.Setup(c => c.StorePath).Returns(ns);
        mock.Setup(c => c.StorePassword).Returns(string.Empty);
        mock.Setup(c => c.PasswordSecretPath).Returns(string.Empty);
        mock.Setup(c => c.PasswordFieldName).Returns(string.Empty);
        mock.Setup(c => c.IncludeCertChain).Returns(true);
        mock.Setup(c => c.CertificateDataFieldName).Returns(string.Empty);
        return mock.Object;
    }

    private static List<V1Secret> Secrets()
    {
        var cert = CertificateTestHelper.ConvertCertificateToPem(
            CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "forbidden-ns").Certificate);
        var data = new Dictionary<string, byte[]> { ["tls.crt"] = Encoding.UTF8.GetBytes(cert) };
        return new List<V1Secret>
        {
            MockedKubeClientFactory.Secret("app-a", "web-a", "kubernetes.io/tls", data),
            MockedKubeClientFactory.Secret("kube-system", "sys", "kubernetes.io/tls", data),
            MockedKubeClientFactory.Secret("app-b", "web-b", "kubernetes.io/tls", data)
        };
    }

    [Fact]
    public void ClusterHandler_ForbiddenNamespace_IsSkippedAndReportedAsWarning()
    {
        var kube = MockedKubeClientFactory.Create(Secrets(), forbiddenSecretListNamespaces: new[] { "kube-system" });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        var entries = handler.GetInventoryEntries(1);

        Assert.Equal(new[] { "app-a/secrets/tls/web-a", "app-b/secrets/tls/web-b" },
            entries.Select(e => e.Alias).OrderBy(a => a));
        var warning = Assert.Single(handler.InventoryWarnings);
        Assert.Contains("kube-system", warning);
    }

    [Fact]
    public void ClusterHandler_ManyForbiddenNamespaces_WarningNamesAtMostTen()
    {
        var forbidden = Enumerable.Range(1, 12).Select(i => $"locked-{i:D2}").ToArray();
        var secrets = Secrets();
        secrets.AddRange(forbidden.Select(ns => MockedKubeClientFactory.Secret(ns, "s", "kubernetes.io/tls",
            secrets[0].Data)));
        var kube = MockedKubeClientFactory.Create(secrets, forbiddenSecretListNamespaces: forbidden);
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        handler.GetInventoryEntries(1);

        var warning = Assert.Single(handler.InventoryWarnings, w => w.Contains("12 namespace(s)"));
        Assert.Contains("locked-10 and 2 more", warning);
        Assert.DoesNotContain("locked-11", warning);
    }

    [Fact]
    public void ClusterHandler_OnlyAnEmptyNamespaceListable_ThrowsInsteadOfReturningAnEmptyInventory()
    {
        // Namespace-scoped service account: it can list only "default", which holds no certificates.
        var kube = MockedKubeClientFactory.Create(Secrets(), namespaces: new[] { "default" },
            forbiddenSecretListNamespaces: new[] { "app-a", "kube-system", "app-b" });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        var ex = Assert.Throws<IncompleteInventoryException>(() => handler.GetInventoryEntries(1));

        Assert.StartsWith("Inventory was not submitted", ex.Message);
        Assert.Contains("3 of 4 namespace(s) (app-a, kube-system, app-b)", ex.Message);
        Assert.Contains("the 1 it could list (default)", ex.Message);
        Assert.Contains("namespace-scoped", ex.Message);
    }

    [Fact]
    public void ClusterHandler_ListableNamespaceHoldsOnlyCertlessSecrets_Throws()
    {
        // The listable namespace is not empty: it holds an Opaque secret with application credentials and no
        // certificate. That secret still yields an inventory entry, but nothing would be submitted for it.
        var secrets = Secrets();
        secrets.Add(MockedKubeClientFactory.Secret("team-a", "app-credentials", "Opaque",
            new Dictionary<string, byte[]> { ["username"] = Encoding.UTF8.GetBytes("svc") }));
        var kube = MockedKubeClientFactory.Create(secrets,
            forbiddenSecretListNamespaces: new[] { "app-a", "kube-system", "app-b" });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        var ex = Assert.Throws<IncompleteInventoryException>(() => handler.GetInventoryEntries(1));

        Assert.Contains("the 1 it could list (team-a)", ex.Message);
    }

    [Fact]
    public void ClusterHandler_CertlessSecretsButNoForbiddenNamespace_ReturnsWithoutWarnings()
    {
        // A fully readable cluster that simply holds no certificates is a legitimate empty inventory.
        var kube = MockedKubeClientFactory.Create(new[]
        {
            MockedKubeClientFactory.Secret("team-a", "app-credentials", "Opaque",
                new Dictionary<string, byte[]> { ["username"] = Encoding.UTF8.GetBytes("svc") })
        });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("team-a"));

        Assert.DoesNotContain(handler.GetInventoryEntries(1), e => e.Certificates.Count > 0);
        Assert.Empty(handler.InventoryWarnings);
    }

    [Fact]
    public void ClusterHandler_MostNamespacesForbidden_WarnsServiceAccountLooksNamespaceScoped()
    {
        var kube = MockedKubeClientFactory.Create(Secrets(), forbiddenSecretListNamespaces: new[] { "kube-system", "app-b" });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        Assert.Single(handler.GetInventoryEntries(1));

        Assert.Equal(2, handler.InventoryWarnings.Count);
        Assert.StartsWith("The service account could list secrets in only 1 of 3 namespace(s)", handler.InventoryWarnings[0]);
    }

    [Fact]
    public void ClusterHandler_NoForbiddenNamespace_HasNoWarnings()
    {
        var kube = MockedKubeClientFactory.Create(Secrets());
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        Assert.Equal(3, handler.GetInventoryEntries(1).Count);
        Assert.Empty(handler.InventoryWarnings);
    }

    [Fact]
    public void ClusterHandler_EveryNamespaceForbidden_Throws()
    {
        var kube = MockedKubeClientFactory.Create(Secrets(),
            forbiddenSecretListNamespaces: new[] { "app-a", "kube-system", "app-b" });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("app-a"));

        Assert.Throws<HttpOperationException>(() => handler.GetInventoryEntries(1));
    }

    [Fact]
    public void NamespaceHandler_ForbiddenNamespace_StillThrows()
    {
        var kube = MockedKubeClientFactory.Create(Secrets(), forbiddenSecretListNamespaces: new[] { "kube-system" });
        var handler = new NamespaceSecretHandler(kube.Client, new Mock<ILogger>().Object, Context("kube-system"));

        Assert.Throws<HttpOperationException>(() => handler.GetInventoryEntries(1));
    }

    /// <summary>Real K8SCluster inventory job whose Kubernetes API is an in-memory fake.</summary>
    private sealed class FakeClusterInventory : ClusterInventory
    {
        private readonly IEnumerable<V1Secret> _secrets;
        private readonly string[] _forbidden;

        /// <summary>Extra (secret-less) namespaces that exist in the fake cluster.</summary>
        public IEnumerable<string> Namespaces { get; init; }

        public FakeClusterInventory(IEnumerable<V1Secret> secrets, params string[] forbidden)
            : base(new Mock<IPAMSecretResolver>().Object)
        {
            _secrets = secrets;
            _forbidden = forbidden;
            Logger = new Mock<ILogger>().Object;
        }

        protected override List<InventoryEntry> GetInventoryEntries(long jobId)
        {
            MockedKubeClientFactory.Attach(KubeClient, _secrets, Namespaces, forbiddenSecretListNamespaces: _forbidden);
            return base.GetInventoryEntries(jobId);
        }
    }

    private static InventoryJobConfiguration Config() => new()
    {
        Capability = "K8SCluster",
        JobHistoryId = 9,
        CertificateStoreDetails = new CertificateStore
        {
            ClientMachine = "cluster",
            StorePath = "cluster",
            Properties = "{\"KubeSecretType\":\"cluster\"}"
        },
        ServerUsername = string.Empty,
        ServerPassword = MockedKubeClientFactory.BuildKubeconfig(),
        UseSSL = true
    };

    [Fact]
    public void ClusterInventoryJob_ForbiddenNamespace_SubmitsTheRestAndReturnsWarning()
    {
        var submitted = new List<CurrentInventoryItem>();
        var result = new FakeClusterInventory(Secrets(), "kube-system").ProcessJob(Config(), items =>
        {
            submitted.AddRange(items);
            return true;
        });

        Assert.True(result.Result == OrchestratorJobStatusJobResult.Warning,
            $"Expected Warning but got {result.Result}: {result.FailureMessage}");
        Assert.Contains("kube-system", result.FailureMessage);
        Assert.Equal(2, submitted.Count);
    }

    [Fact]
    public void ClusterInventoryJob_OnlyAnEmptyNamespaceListable_FailsWithoutSubmitting()
    {
        var submitted = false;

        // "default" exists but holds no secrets, so it is the only namespace that can be listed. Submitting the
        // resulting empty inventory would make Command remove every certificate of the store.
        var job = new FakeClusterInventory(Secrets(), "app-a", "kube-system", "app-b") { Namespaces = new[] { "default" } };
        var result = job
            .ProcessJob(Config(), _ =>
            {
                submitted = true;
                return true;
            });

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.StartsWith("Inventory was not submitted", result.FailureMessage);
        Assert.False(submitted);
    }

    [Fact]
    public void ClusterInventoryJob_EveryNamespaceForbidden_FailsWithoutSubmitting()
    {
        var submitted = false;
        var result = new FakeClusterInventory(Secrets(), "app-a", "kube-system", "app-b").ProcessJob(Config(), _ =>
        {
            submitted = true;
            return true;
        });

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.False(submitted);
    }
}
