// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Text;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Orchestrators.Common.Enums;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Orchestrators.Extensions.Interfaces;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using IncompleteInventoryException = Keyfactor.Extensions.Orchestrator.K8S.Jobs.IncompleteInventoryException;
using JksInventory = Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8SJKS.Inventory;
using NamespaceInventory = Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8SNS.Inventory;
using TlsInventory = Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8STLSSecr.Inventory;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;
using SecretInventory = Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreTypes.K8SSecret.Inventory;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Jobs;

/// <summary>
/// An inventory job must not report Success (and must not submit an empty inventory, which makes Command remove every
/// certificate) when it could not actually read the store: a missing store password secret, a submission Command
/// rejected, or secrets that could not be read during a K8SCluster / K8SNS fan-out.
/// </summary>
public class InventoryResultTests
{
    private const string Ns = "inv-ns";

    private static byte[] CertPem() => Encoding.UTF8.GetBytes(CertificateTestHelper.ConvertCertificateToPem(
        CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "inventory-result").Certificate));

    /// <summary>Real inventory jobs whose Kubernetes API is an in-memory fake.</summary>
    private sealed class FakeJksInventory : JksInventory
    {
        private readonly IEnumerable<V1Secret> _secrets;

        public FakeJksInventory(IEnumerable<V1Secret> secrets) : base(new Mock<IPAMSecretResolver>().Object)
        {
            _secrets = secrets;
            Logger = new Mock<ILogger>().Object;
        }

        protected override List<InventoryEntry> GetInventoryEntries(long jobId)
        {
            MockedKubeClientFactory.Attach(KubeClient, _secrets);
            return base.GetInventoryEntries(jobId);
        }
    }

    private sealed class FakeSecretInventory : SecretInventory
    {
        private readonly IEnumerable<V1Secret> _secrets;

        public FakeSecretInventory(IEnumerable<V1Secret> secrets) : base(new Mock<IPAMSecretResolver>().Object)
        {
            _secrets = secrets;
            Logger = new Mock<ILogger>().Object;
        }

        protected override List<InventoryEntry> GetInventoryEntries(long jobId)
        {
            MockedKubeClientFactory.Attach(KubeClient, _secrets);
            return base.GetInventoryEntries(jobId);
        }
    }

    private sealed class FakeTlsInventory : TlsInventory
    {
        private readonly IEnumerable<V1Secret> _secrets;
        private readonly string[] _forbiddenReads;

        public FakeTlsInventory(IEnumerable<V1Secret> secrets, params string[] forbiddenReads)
            : base(new Mock<IPAMSecretResolver>().Object)
        {
            _secrets = secrets;
            _forbiddenReads = forbiddenReads;
            Logger = new Mock<ILogger>().Object;
        }

        protected override List<InventoryEntry> GetInventoryEntries(long jobId)
        {
            MockedKubeClientFactory.Attach(KubeClient, _secrets, forbiddenSecretReads: _forbiddenReads);
            return base.GetInventoryEntries(jobId);
        }
    }

    private sealed class FakeNamespaceInventory : NamespaceInventory
    {
        private readonly IEnumerable<V1Secret> _secrets;

        public FakeNamespaceInventory(IEnumerable<V1Secret> secrets) : base(new Mock<IPAMSecretResolver>().Object)
        {
            _secrets = secrets;
            Logger = new Mock<ILogger>().Object;
        }

        protected override List<InventoryEntry> GetInventoryEntries(long jobId)
        {
            MockedKubeClientFactory.Attach(KubeClient, _secrets, namespaces: new[] { "default" });
            return base.GetInventoryEntries(jobId);
        }
    }

    private static InventoryJobConfiguration Config(string capability, string storePath, string properties) => new()
    {
        Capability = capability,
        JobHistoryId = 11,
        CertificateStoreDetails = new CertificateStore
        {
            ClientMachine = "lab-cluster",
            StorePath = storePath,
            Properties = properties
        },
        ServerUsername = string.Empty,
        ServerPassword = MockedKubeClientFactory.BuildKubeconfig(),
        UseSSL = true
    };

    [Fact]
    public void JksInventory_StorePasswordSecretMissing_FailsWithoutSubmitting()
    {
        // Regression: the missing PASSWORD secret surfaced as StoreNotFoundException, which inventory treats as "the
        // store does not exist" -> empty submission + Success -> every alias removed from Command.
        var store = MockedKubeClientFactory.Secret(Ns, "jks-store", "Opaque",
            new Dictionary<string, byte[]> { ["keystore.jks"] = new byte[] { 1, 2, 3 } });
        var job = new FakeJksInventory(new[] { store });
        var submitted = false;

        var result = job.ProcessJob(Config("K8SJKS", $"{Ns}/jks-store",
            "{\"KubeSecretType\":\"jks\",\"PasswordIsK8SSecret\":true," +
            $"\"StorePasswordPath\":\"{Ns}/missing-pass\",\"PasswordFieldName\":\"password\"}}"), _ =>
        {
            submitted = true;
            return true;
        });

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.Contains("missing-pass", result.FailureMessage);
        Assert.False(submitted);
    }

    [Fact]
    public void Inventory_SubmissionNotAccepted_ReportsFailure()
    {
        var job = new FakeSecretInventory(new[]
        {
            MockedKubeClientFactory.Secret(Ns, "cert", "Opaque", new Dictionary<string, byte[]> { ["tls.crt"] = CertPem() })
        });

        var result = job.ProcessJob(Config("K8SSecret", $"{Ns}/cert", "{\"KubeSecretType\":\"secret\"}"), _ => false);

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.Contains("not accepted", result.FailureMessage);
    }

    [Theory]
    [InlineData("K8STLSSecr", "tls_secret", "kubernetes.io/tls")]
    [InlineData("K8SSecret", "secret", "Opaque")]
    public void SingleSecretInventory_ReadForbidden_FailsWithoutSubmitting(string capability, string kubeType, string secretType)
    {
        // Regression: a 403 reading the store secret was reported as "store not found", so the job submitted an empty
        // inventory as Success and Command removed the certificate.
        var secret = MockedKubeClientFactory.Secret(Ns, "store", secretType, new Dictionary<string, byte[]> { ["tls.crt"] = CertPem() });
        var submitted = false;
        var config = Config(capability, $"{Ns}/store", $"{{\"KubeSecretType\":\"{kubeType}\"}}");

        var result = new FakeTlsInventory(new[] { secret }, $"{Ns}/store").ProcessJob(config, _ =>
        {
            submitted = true;
            return true;
        });

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.False(submitted);
    }

    [Fact]
    public void Inventory_StoreNotFound_SubmissionNotAccepted_ReportsFailure()
    {
        var result = new FakeSecretInventory(new List<V1Secret>())
            .ProcessJob(Config("K8SSecret", $"{Ns}/missing", "{\"KubeSecretType\":\"secret\"}"), _ => false);

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.Contains("not accepted", result.FailureMessage);
    }

    [Fact]
    public void NamespaceInventory_NamespaceDoesNotExist_ReportsStoreNotFound()
    {
        var submitted = new List<CurrentInventoryItem>();
        var result = new FakeNamespaceInventory(new List<V1Secret>())
            .ProcessJob(Config("K8SNS", "missing-ns", "{\"KubeSecretType\":\"namespace\"}"), items =>
            {
                submitted.AddRange(items);
                return true;
            });

        Assert.Equal(OrchestratorJobStatusJobResult.Success, result.Result);
        Assert.Contains("Store not found", result.FailureMessage);
        Assert.Contains("missing-ns", result.FailureMessage);
        Assert.Empty(submitted);
    }

    #region Unreadable secrets in K8SCluster / K8SNS inventory

    /// <summary>Secret data that throws on any access, so the inner inventory handler fails on this secret.</summary>
    private sealed class ThrowingData : IDictionary<string, byte[]>
    {
        private static Exception Boom() => new InvalidOperationException("boom-detail-not-for-command");
        public byte[] this[string key] { get => throw Boom(); set => throw Boom(); }
        public ICollection<string> Keys => throw Boom();
        public ICollection<byte[]> Values => throw Boom();
        public int Count => throw Boom();
        public bool IsReadOnly => true;
        public void Add(string key, byte[] value) => throw Boom();
        public void Add(KeyValuePair<string, byte[]> item) => throw Boom();
        public void Clear() => throw Boom();
        public bool Contains(KeyValuePair<string, byte[]> item) => throw Boom();
        public bool ContainsKey(string key) => throw Boom();
        public void CopyTo(KeyValuePair<string, byte[]>[] array, int arrayIndex) => throw Boom();
        public bool Remove(string key) => throw Boom();
        public bool Remove(KeyValuePair<string, byte[]> item) => throw Boom();
        public bool TryGetValue(string key, [MaybeNullWhen(false)] out byte[] value) => throw Boom();
        public IEnumerator<KeyValuePair<string, byte[]>> GetEnumerator() => throw Boom();
        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private static List<V1Secret> SecretsWithOneUnreadable() => new()
    {
        MockedKubeClientFactory.Secret(Ns, "good", "kubernetes.io/tls", new Dictionary<string, byte[]> { ["tls.crt"] = CertPem() }),
        new V1Secret
        {
            Metadata = new V1ObjectMeta { Name = "broken", NamespaceProperty = Ns },
            Type = "Opaque",
            Data = new ThrowingData()
        }
    };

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

    [Fact]
    public void ClusterHandler_UnreadableSecret_IsAnInventoryWarningWithoutErrorDetail()
    {
        var kube = MockedKubeClientFactory.Create(SecretsWithOneUnreadable());
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        var entries = handler.GetInventoryEntries(1);

        Assert.Single(entries);
        var warning = Assert.Single(handler.InventoryWarnings);
        Assert.Contains($"1 secret(s) could not be read ({Ns}/broken)", warning);
        Assert.DoesNotContain("boom", warning);
    }

    [Fact]
    public void NamespaceHandler_UnreadableSecret_IsAnInventoryWarning()
    {
        var kube = MockedKubeClientFactory.Create(SecretsWithOneUnreadable());
        var handler = new NamespaceSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        handler.GetInventoryEntries(1);

        Assert.Contains($"({Ns}/broken)", Assert.Single(handler.InventoryWarnings));
    }

    [Fact]
    public void Handler_WarningsAreResetOnEachInventory()
    {
        var kube = MockedKubeClientFactory.Create(SecretsWithOneUnreadable());
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        handler.GetInventoryEntries(1);
        handler.GetInventoryEntries(2);

        Assert.Single(handler.InventoryWarnings);
    }

    private static V1Secret Unreadable(string name) => new()
    {
        Metadata = new V1ObjectMeta { Name = name, NamespaceProperty = Ns },
        Type = "Opaque",
        Data = new ThrowingData()
    };

    private static V1Secret Certless(string name) => MockedKubeClientFactory.Secret(Ns, name, "Opaque",
        new Dictionary<string, byte[]> { ["username"] = Encoding.UTF8.GetBytes("svc") });

    [Fact]
    public void ClusterHandler_EverySecretUnreadable_ThrowsInsteadOfReturningAnEmptyInventory()
    {
        // Every namespace can be listed, so the forbidden-namespace rule does not apply; the secrets that failed may
        // be exactly the ones holding the store's certificates.
        var kube = MockedKubeClientFactory.Create(new[] { Unreadable("broken") });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        var ex = Assert.Throws<IncompleteInventoryException>(() => handler.GetInventoryEntries(1));

        Assert.StartsWith($"Inventory was not submitted: 1 secret(s) could not be read ({Ns}/broken)", ex.Message);
        Assert.DoesNotContain("boom", ex.Message);
    }

    [Fact]
    public void ClusterHandler_UnreadableSecretAndOnlyCertlessSecrets_Throws()
    {
        // The certless secret yields an entry, but nothing would be submitted for it.
        var kube = MockedKubeClientFactory.Create(new[] { Unreadable("broken"), Certless("app-credentials") });
        var handler = new ClusterSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        Assert.Throws<IncompleteInventoryException>(() => handler.GetInventoryEntries(1));
    }

    [Fact]
    public void NamespaceHandler_EverySecretUnreadable_ThrowsInsteadOfReturningAnEmptyInventory()
    {
        var kube = MockedKubeClientFactory.Create(new[] { Unreadable("broken"), Certless("app-credentials") });
        var handler = new NamespaceSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(Ns));

        var ex = Assert.Throws<IncompleteInventoryException>(() => handler.GetInventoryEntries(1));

        Assert.Contains($"({Ns}/broken)", ex.Message);
    }

    [Fact]
    public void NamespaceInventoryJob_EverySecretUnreadable_FailsWithoutSubmitting()
    {
        var submitted = false;
        var result = new FakeNamespaceInventory(new List<V1Secret> { Unreadable("broken") })
            .ProcessJob(Config("K8SNS", Ns, "{\"KubeSecretType\":\"namespace\"}"), _ =>
            {
                submitted = true;
                return true;
            });

        Assert.Equal(OrchestratorJobStatusJobResult.Failure, result.Result);
        Assert.StartsWith("Inventory was not submitted", result.FailureMessage);
        Assert.False(submitted);
    }

    #endregion
}
