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
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Xunit;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Clients;

/// <summary>
/// K8SJKS / K8SPKCS12 inventory and management select keystore fields by substring (the part of the field name after
/// the last dot contains an allowed key), which is looser than the rule discovery uses (equals an allowed key or ends
/// with <c>.&lt;allowed key&gt;</c>). A future release is planned to narrow selection to the discovery rule. Until
/// then selection is unchanged, and a field that is selected ONLY by the substring rule is called out with a Warning
/// so the stores that depend on it can be found first.
/// </summary>
public class KeystoreFieldSubstringWarningTests
{
    private static readonly byte[] Bytes = { 1, 2, 3 };
    private static readonly string[] JksKeys = { "jks", "keystore.jks", "truststore.jks" };

    private sealed class CapturingLogger : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = new();

        public IDisposable BeginScope<TState>(TState state) where TState : notnull => null!;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (Entries) Entries.Add((logLevel, formatter(state, exception)));
        }

        public List<string> Warnings => Entries.Where(e => e.Level == LogLevel.Warning).Select(e => e.Message).ToList();
    }

    /// <summary>A fake client holding one secret, whose diagnostic logger is captured.</summary>
    private static (KubeCertificateManagerClient Client, CapturingLogger Log) Client(string ns, string name,
        params string[] fields)
    {
        var kube = MockedKubeClientFactory.Create(new[]
        {
            MockedKubeClientFactory.Secret(ns, name, "Opaque", fields.ToDictionary(f => f, _ => Bytes))
        });
        var log = new CapturingLogger();
        typeof(KubeCertificateManagerClient)
            .GetField("_logger", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(kube.Client, log);
        return (kube.Client, log);
    }

    [Theory]
    [InlineData("jks")]
    [InlineData("keystore.jks")]
    [InlineData("KEYSTORE.JKS")]
    [InlineData("my-app.jks")]
    public void IsKeystoreFieldByExtension_NameEqualsOrEndsWithDotKey_IsTrue(string field)
    {
        Assert.True(KubeCertificateManagerClient.IsKeystoreFieldByExtension(field, JksKeys));
    }

    [Theory]
    [InlineData("keystore-jks")]
    [InlineData("jks-checksum")]
    [InlineData("myjksstore")]
    [InlineData("app.jks-old")]
    public void IsKeystoreFieldByExtension_NameOnlyContainsTheKey_IsFalse(string field)
    {
        Assert.False(KubeCertificateManagerClient.IsKeystoreFieldByExtension(field, JksKeys));
    }

    [Fact]
    public void GetJksSecret_FieldSelectedBySubstringOnly_IsStillSelectedAndWarned()
    {
        var (client, log) = Client("ns", "js", "keystore.jks", "keystore-jks");

        var result = client.GetJksSecret("js", "ns", allowedKeys: JksKeys.ToList());

        // Selection is unchanged: both fields are still read as keystores.
        Assert.Equal(new[] { "keystore-jks", "keystore.jks" }, result.Inventory.Keys.OrderBy(k => k, StringComparer.Ordinal));
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("Field 'keystore-jks' of secret 'ns/js' is read as a JKS keystore only because", warning);
        Assert.Contains("CertificateDataFieldName", warning);
    }

    [Fact]
    public void GetPkcs12Secret_FieldSelectedBySubstringOnly_IsStillSelectedAndWarned()
    {
        var (client, log) = Client("ns", "ps", "store.pfx", "pfxdata");

        var result = client.GetPkcs12Secret("ps", "ns", allowedKeys: new List<string> { "p12", "pfx", "pkcs12" });

        Assert.Equal(new[] { "pfxdata", "store.pfx" }, result.Inventory.Keys.OrderBy(k => k, StringComparer.Ordinal));
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("Field 'pfxdata' of secret 'ns/ps' is read as a PKCS12 keystore only because", warning);
    }

    [Fact]
    public void GetJksSecret_FieldsNamedByExtension_AreNotWarned()
    {
        var (client, log) = Client("ns", "js", "keystore.jks", "truststore.jks", "jks");

        client.GetJksSecret("js", "ns", allowedKeys: JksKeys.ToList());

        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void GetJksSecret_SubstringFieldNamedInCertificateDataFieldName_IsNotWarned()
    {
        // The documented way to keep such a field once selection is narrowed: its exact name is an allowed key
        // (handlers add the store's CertificateDataFieldName values to the allowed keys).
        var (client, log) = Client("ns", "js", "keystore-jks");

        var result = client.GetJksSecret("js", "ns", allowedKeys: new List<string> { "keystore-jks", "jks" });

        Assert.Equal(new[] { "keystore-jks" }, result.Inventory.Keys);
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void GetJksSecret_SkippedPasswordField_IsNotWarned()
    {
        // The password field is not read as a keystore at all, so there is nothing to warn about.
        var (client, log) = Client("ns", "js", "keystore.jks", "jks-password");

        client.GetJksSecret("js", "ns", passwordPath: "jks-password", allowedKeys: JksKeys.ToList());

        Assert.Empty(log.Warnings);
    }
}
