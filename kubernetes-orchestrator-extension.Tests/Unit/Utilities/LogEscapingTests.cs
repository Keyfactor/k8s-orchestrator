// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs.Base;
using Keyfactor.Extensions.Orchestrator.K8S.Utilities;
using Keyfactor.Orchestrators.Extensions;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Utilities;

public class LogEscapingTests
{
    [Theory]
    [InlineData("my-namespace")]
    [InlineData("cluster1/ns1/secrets/tls/my-secret")]
    [InlineData("CertStores.K8SNS.Management")]
    public void EscapeUnquoted_OrdinaryValues_AreUnchanged(string value)
    {
        // AUDIT records must look exactly as before for normal Kubernetes names and store paths.
        Assert.Equal(value, LogEscaping.EscapeUnquoted(value));
        Assert.Same(value, LogEscaping.EscapeUnquoted(value));
    }

    [Fact]
    public void EscapeUnquoted_Null_StaysNull()
    {
        Assert.Null(LogEscaping.EscapeUnquoted(null));
    }

    [Theory]
    [InlineData("a b", @"a\u0020b")]
    [InlineData("a=b", @"a\u003db")]
    [InlineData("a,b{c}", @"a\u002cb\u007bc\u007d")]
    [InlineData("a\u00a0b", @"a\u00a0b")] // NBSP renders like a space
    [InlineData("a\nb", @"a\nb")]
    [InlineData("a\u202eb", @"a\u202eb")] // bidi override
    [InlineData("a'b\\c", @"a\'b\\c")]
    public void EscapeUnquoted_EscapesFieldStructureAndUnsafeCharacters(string value, string expected)
    {
        Assert.Equal(expected, LogEscaping.EscapeUnquoted(value));
    }

    [Fact]
    public void Escape_Quoted_LeavesSpacesAndEqualsAlone()
    {
        // Inside quotes, spaces and '=' cannot end the field, so they are not escaped.
        Assert.Equal(@"a b=c \'d\' \u009b", LogEscaping.Escape("a b=c 'd' \u009b"));
    }

    [Fact]
    public void LogStoreAccessAudit_EscapesCommandSuppliedValues()
    {
        var logger = new CapturingLogger();
        var job = new AuditProbeJob(logger)
        {
            StorePath = "ns1 Outcome=COMPLETED",
            KubeNamespace = "ns1",
            KubeSecretName = "my-secret\u202e"
        };

        job.Audit("FAILED", 42);

        var line = Assert.Single(logger.Messages);
        Assert.Contains(@"StorePath=ns1\u0020Outcome\u003dCOMPLETED ", line);
        Assert.Contains(@"SecretName=my-secret\u202e ", line);
        Assert.Contains("Namespace=ns1 ", line);
        Assert.EndsWith("JobHistoryId=42 Outcome=FAILED", line);
        Assert.Equal(1, line.Split("Outcome=").Length - 1);
    }

    private sealed class AuditProbeJob : ManagementBase
    {
        public AuditProbeJob(ILogger logger) : base(null)
        {
            Logger = logger;
            AuditLogger = logger;
            Capability = "CertStores.K8SNS.Management";
        }

        public void Audit(string outcome, long jobHistoryId) => LogStoreAccessAudit(outcome, jobHistoryId);
    }

    private sealed class CapturingLogger : ILogger
    {
        public List<string> Messages { get; } = new();

        public IDisposable BeginScope<TState>(TState state) where TState : notnull => null!;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter) => Messages.Add(formatter(state, exception));
    }
}
