// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading.Tasks;
using k8s;
using k8s.Autorest;
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs.Base;
using Keyfactor.Orchestrators.Common.Enums;
using Keyfactor.Orchestrators.Extensions;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Xunit;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Jobs;

/// <summary>
/// Audit trail for secret access. K8SCluster / K8SNS inventory reads secret data from one list call per namespace
/// instead of a GET per secret; the list call and every secret inventoried from it must still leave AUDIT records,
/// and the store_access outcome must match the job result reported to Command.
/// </summary>
public class AuditTrailTests
{
    private sealed class CapturingLogger : ILogger
    {
        public List<string> Messages { get; } = new();

        public IDisposable BeginScope<TState>(TState state) where TState : notnull => null!;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (Messages) Messages.Add(formatter(state, exception));
        }

        public List<string> Audit(string kind) => Messages.Where(m => m.StartsWith("AUDIT " + kind + ":")).ToList();
    }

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

    /// <summary>Routes the fake client's secret operations through <paramref name="log"/>.</summary>
    private static void UseLogger(MockedKubeClient kube, ILogger log)
    {
        var k8s = (IKubernetes)typeof(KubeCertificateManagerClient)
            .GetProperty("Client", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(kube.Client)!;
        typeof(KubeCertificateManagerClient)
            .GetField("_secretOperations", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(kube.Client, new SecretOperations(k8s, log, log));
    }

    private static List<k8s.Models.V1Secret> TlsSecrets()
    {
        var cert = CertificateTestHelper.ConvertCertificateToPem(
            CachedCertificateProvider.GetOrCreate(KeyType.Rsa2048, "audit-trail").Certificate);
        var data = new Dictionary<string, byte[]> { ["tls.crt"] = Encoding.UTF8.GetBytes(cert) };
        return new List<k8s.Models.V1Secret>
        {
            MockedKubeClientFactory.Secret("audit-a", "web-1", "kubernetes.io/tls", data),
            MockedKubeClientFactory.Secret("audit-a", "web-2", "kubernetes.io/tls", data),
            MockedKubeClientFactory.Secret("audit-b", "web-3", "kubernetes.io/tls", data)
        };
    }

    [Fact]
    public void ClusterInventory_WritesSecretListAndPerSecretReadRecords()
    {
        var log = new CapturingLogger();
        var kube = MockedKubeClientFactory.Create(TlsSecrets());
        UseLogger(kube, log);
        kube.Client.AuditJobHistoryId = 77;

        var entries = new ClusterSecretHandler(kube.Client, log, Context("audit-a")).GetInventoryEntries(1);

        Assert.Equal(3, entries.Count);
        var lists = log.Audit("secret_list");
        Assert.Contains("AUDIT secret_list: Namespace=audit-a Count=2 JobHistoryId=77 Outcome=SUCCESS", lists);
        Assert.Contains("AUDIT secret_list: Namespace=audit-b Count=1 JobHistoryId=77 Outcome=SUCCESS", lists);

        var reads = log.Audit("secret_read");
        Assert.Equal(3, reads.Count);
        Assert.All(reads, r => Assert.EndsWith("Found=True Source=LIST JobHistoryId=77 Outcome=SUCCESS", r));
        Assert.Contains(reads, r => r.Contains("SecretName=web-3 Namespace=audit-b "));
    }

    [Fact]
    public void ListSecrets_Forbidden_WritesFailedListRecordAndRethrows()
    {
        var log = new CapturingLogger();
        var kube = MockedKubeClientFactory.Create(TlsSecrets(), forbiddenSecretListNamespaces: new[] { "audit-a" });
        var k8s = (IKubernetes)typeof(KubeCertificateManagerClient)
            .GetProperty("Client", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(kube.Client)!;

        Assert.Throws<HttpOperationException>(() => new SecretOperations(k8s, log, log).ListSecrets("audit-a"));

        var line = Assert.Single(log.Audit("secret_list"));
        Assert.Equal("AUDIT secret_list: Namespace=audit-a Count=0 JobHistoryId=NONE Outcome=FAILED:403", line);
    }

    [Fact]
    public void GetJksSecret_WritesSecretReadRecord()
    {
        var log = new CapturingLogger();
        var kube = MockedKubeClientFactory.Create(new[]
        {
            MockedKubeClientFactory.Secret("ks-ns", "jks-store", "Opaque",
                new Dictionary<string, byte[]> { ["keystore.jks"] = new byte[] { 1 } })
        });
        UseLogger(kube, log);

        kube.Client.GetJksSecret("jks-store", "ks-ns");

        Assert.Equal("AUDIT secret_read: SecretName=jks-store Namespace=ks-ns Found=True JobHistoryId=NONE Outcome=SUCCESS",
            Assert.Single(log.Audit("secret_read")));
    }

    [Fact]
    public void GetPkcs12Secret_Missing_WritesNotFoundRecordAndThrowsStoreNotFound()
    {
        var log = new CapturingLogger();
        var kube = MockedKubeClientFactory.Create(new List<k8s.Models.V1Secret>());
        UseLogger(kube, log);

        Assert.Throws<Keyfactor.Extensions.Orchestrator.K8S.Jobs.StoreNotFoundException>(
            () => kube.Client.GetPkcs12Secret("p12-store", "ks-ns"));

        Assert.Equal("AUDIT secret_read: SecretName=p12-store Namespace=ks-ns Found=False JobHistoryId=NONE Outcome=NOT_FOUND",
            Assert.Single(log.Audit("secret_read")));
    }

    [Fact]
    public void DeleteSecret_WritesStartedRecordBeforeTheCallAndOutcomeAfter()
    {
        var log = new CapturingLogger();
        var core = new Mock<ICoreV1Operations>();
        List<string> deletesAtCallTime = null;
        core.SetReturnsDefault(Task.FromResult(new HttpOperationResponse<k8s.Models.V1Status>
        {
            Body = new k8s.Models.V1Status()
        }));
        var k8s = new Mock<IKubernetes>();
        // The API is reached through CoreV1: what the trail holds at that moment is what survives a crash mid-call.
        k8s.Setup(c => c.CoreV1).Returns(() =>
        {
            deletesAtCallTime = log.Audit("secret_delete");
            return core.Object;
        });

        new SecretOperations(k8s.Object, log, log) { JobHistoryId = 5 }.DeleteSecret("web-1", "audit-a");

        const string started = "AUDIT secret_delete: SecretName=web-1 Namespace=audit-a JobHistoryId=5 Outcome=STARTED";
        Assert.Equal(new[] { started }, deletesAtCallTime);
        Assert.Equal(
            new[] { started, "AUDIT secret_delete: SecretName=web-1 Namespace=audit-a JobHistoryId=5 Outcome=SUCCESS" },
            log.Audit("secret_delete"));
    }

    [Fact]
    public void SecretAuditRecords_GoToTheAuditLogger_NotTheDiagnosticLogger()
    {
        var diagnostic = new CapturingLogger();
        var audit = new CapturingLogger();
        var kube = MockedKubeClientFactory.Create(TlsSecrets());
        var k8s = (IKubernetes)typeof(KubeCertificateManagerClient)
            .GetProperty("Client", BindingFlags.NonPublic | BindingFlags.Instance)!
            .GetValue(kube.Client)!;
        typeof(KubeCertificateManagerClient)
            .GetField("_secretOperations", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(kube.Client, new SecretOperations(k8s, diagnostic, audit));

        // The handler is given only the diagnostic logger; its per-secret records must still reach the audit logger.
        new ClusterSecretHandler(kube.Client, diagnostic, Context("audit-a")).GetInventoryEntries(1);

        Assert.DoesNotContain(diagnostic.Messages, m => m.StartsWith("AUDIT "));
        Assert.Equal(2, audit.Audit("secret_list").Count);
        Assert.Equal(3, audit.Audit("secret_read").Count);
        Assert.All(audit.Messages, m => Assert.StartsWith("AUDIT ", m));
    }

    private sealed class StoreAccessProbe : ManagementBase
    {
        public StoreAccessProbe(ILogger diagnostic, ILogger audit) : base(null)
        {
            Logger = diagnostic;
            AuditLogger = audit;
        }

        public void Audit(string outcome) => LogStoreAccessAudit(outcome, 7);
    }

    [Fact]
    public void StoreAccessRecord_GoesToTheAuditLogger_NotTheJobLogger()
    {
        var diagnostic = new CapturingLogger();
        var audit = new CapturingLogger();

        new StoreAccessProbe(diagnostic, audit).Audit("STARTED");

        Assert.Empty(diagnostic.Messages);
        Assert.EndsWith("JobHistoryId=7 Outcome=STARTED", Assert.Single(audit.Audit("store_access")));
    }

    [Fact]
    public void AuditLoggerName_IsTheDocumentedCategory()
    {
        // The logger name is part of the documented contract: logging rules that retain the audit trail match on it.
        Assert.Equal("Keyfactor.Extensions.Orchestrator.K8S.Audit",
            Keyfactor.Extensions.Orchestrator.K8S.Utilities.AuditLog.Category);
    }

    private sealed class OutcomeProbe : ManagementBase
    {
        public OutcomeProbe() : base(null) { }

        public static string Map(JobResult result) => AuditOutcome(result);
    }

    [Theory]
    [InlineData(OrchestratorJobStatusJobResult.Success, "COMPLETED")]
    [InlineData(OrchestratorJobStatusJobResult.Warning, "WARNING")]
    [InlineData(OrchestratorJobStatusJobResult.Failure, "FAILED")]
    [InlineData(OrchestratorJobStatusJobResult.Unknown, "UNKNOWN")]
    public void AuditOutcome_MatchesJobResult(OrchestratorJobStatusJobResult status, string expected)
    {
        Assert.Equal(expected, OutcomeProbe.Map(new JobResult { Result = status }));
    }

    [Fact]
    public void AuditOutcome_NullResult_IsUnknown()
    {
        Assert.Equal("UNKNOWN", OutcomeProbe.Map(null!));
    }
}
