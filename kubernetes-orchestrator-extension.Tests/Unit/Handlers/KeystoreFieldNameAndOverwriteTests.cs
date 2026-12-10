// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using k8s.Autorest;
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Clients;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Extensions.Orchestrator.K8S.Jobs;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Handlers;

/// <summary>
/// K8SJKS/K8SPKCS12 management and the keystore field name:
/// <list type="bullet">
///   <item>#105: a new keystore is written to the configured <c>CertificateDataFieldName</c>, not always
///   <c>keystore.jks</c>/<c>keystore.pfx</c>;</item>
///   <item>#126: a configured field name that contains a dot (<c>app.keystore</c>) is read;</item>
///   <item>#106: an Add with <c>Overwrite=false</c> still replaces an existing alias, as every release since 1.x did,
///   and now says so with a Warning and an AUDIT record.</item>
/// </list>
/// </summary>
public class KeystoreFieldNameAndOverwriteTests
{
    private const string Ns = "ks-field";
    private const string Name = "ks";
    private const string Pw = "command-pw";

    private static ISecretOperationContext Context(string certificateDataFieldName = "", string commandPassword = Pw)
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(Ns);
        mock.Setup(c => c.KubeSecretName).Returns(Name);
        mock.Setup(c => c.StorePath).Returns($"{Ns}/{Name}");
        mock.Setup(c => c.StorePassword).Returns(commandPassword);
        mock.Setup(c => c.PasswordSecretPath).Returns("");
        mock.Setup(c => c.PasswordFieldName).Returns("password");
        mock.Setup(c => c.PasswordIsK8SSecret).Returns(false);
        mock.Setup(c => c.IncludeCertChain).Returns(true);
        mock.Setup(c => c.CertificateDataFieldName).Returns(certificateDataFieldName);
        return mock.Object;
    }

    private static byte[] Jks(string alias = "mykey", string password = Pw)
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-field-leaf");
        var store = new JksStore();
        store.SetKeyEntry(alias, chain[0].KeyPair.Private, password.ToCharArray(),
            new[] { chain[0].Certificate, chain[1].Certificate });
        using var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray());
        return ms.ToArray();
    }

    private static byte[] P12(string alias = "mykey")
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-field-leaf");
        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry(alias, new AsymmetricKeyEntry(chain[0].KeyPair.Private),
            new[] { new X509CertificateEntry(chain[0].Certificate), new X509CertificateEntry(chain[1].Certificate) });
        using var ms = new MemoryStream();
        store.Save(ms, Pw.ToCharArray(), new SecureRandom());
        return ms.ToArray();
    }

    private static List<string> JksAliases(byte[] data)
    {
        using var ms = new MemoryStream(data);
        var store = new JksStore();
        store.Load(ms, Pw.ToCharArray());
        return store.Aliases.ToList();
    }

    private static K8SJobCertificate NewCertificate() => new()
    {
        Pkcs12 = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "certpw", "added"),
        Password = "certpw",
        CertPem = "-----BEGIN CERTIFICATE-----\nplaceholder\n-----END CERTIFICATE-----",
        CertThumbprint = NewThumbprint
    };

    private const string NewThumbprint = "0123456789ABCDEF0123456789ABCDEF01234567";

    private sealed class CapturingLogger : ILogger
    {
        private readonly List<(LogLevel Level, string Message)> _entries = new();
        public IDisposable BeginScope<TState>(TState state) where TState : notnull => null!;
        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            lock (_entries) _entries.Add((logLevel, formatter(state, exception)));
        }

        public List<string> Warnings => _entries.Where(e => e.Level == LogLevel.Warning).Select(e => e.Message).ToList();
        public List<string> All => _entries.Select(e => e.Message).ToList();
    }

    /// <summary>Routes the fake client's secret operations, and so its AUDIT records, through <paramref name="audit"/>.</summary>
    private static void UseAuditLogger(MockedKubeClient kube, ILogger audit)
    {
        var k8s = (k8s.IKubernetes)typeof(KubeCertificateManagerClient)
            .GetProperty("Client", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .GetValue(kube.Client)!;
        typeof(KubeCertificateManagerClient)
            .GetField("_secretOperations", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(kube.Client, new SecretOperations(k8s, null, audit));
    }

    private static MockedKubeClient Cluster(Dictionary<string, byte[]> keystoreSecretData)
    {
        var secrets = new List<V1Secret>();
        if (keystoreSecretData != null) secrets.Add(MockedKubeClientFactory.Secret(Ns, Name, "Opaque", keystoreSecretData));
        return MockedKubeClientFactory.Create(secrets, namespaces: new[] { Ns });
    }

    /// <summary>Captures the secret written by a create or a replace.</summary>
    private static Func<V1Secret> CaptureWrites(MockedKubeClient kube)
    {
        V1Secret written = null;
        kube.Core.Setup(c => c.ReplaceNamespacedSecretWithHttpMessagesAsync(
                It.IsAny<V1Secret>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(),
                It.IsAny<string>(), It.IsAny<bool?>(), It.IsAny<IReadOnlyDictionary<string, IReadOnlyList<string>>>(),
                It.IsAny<CancellationToken>()))
            .Returns((V1Secret body, string _, string _, string _, string _, string _, bool? _,
                IReadOnlyDictionary<string, IReadOnlyList<string>> _, CancellationToken _) =>
            {
                written = body;
                return Task.FromResult(new HttpOperationResponse<V1Secret> { Body = body });
            });
        kube.Core.Setup(c => c.CreateNamespacedSecretWithHttpMessagesAsync(
                It.IsAny<V1Secret>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(), It.IsAny<string>(),
                It.IsAny<bool?>(), It.IsAny<IReadOnlyDictionary<string, IReadOnlyList<string>>>(),
                It.IsAny<CancellationToken>()))
            .Returns((V1Secret body, string _, string _, string _, string _, bool? _,
                IReadOnlyDictionary<string, IReadOnlyList<string>> _, CancellationToken _) =>
            {
                written = body;
                return Task.FromResult(new HttpOperationResponse<V1Secret> { Body = body });
            });
        return () => written;
    }

    // ------------------------------------------------------------------ #105

    [Theory]
    [InlineData("app.jks", "app.jks")]
    [InlineData(" app.jks , other.jks", "app.jks")]
    [InlineData("keystore", "keystore")]
    [InlineData("", "keystore.jks")]
    [InlineData("jks", "keystore.jks")]           // what an unset property becomes: an extension, not a field name
    [InlineData(".jks", "keystore.jks")]
    [InlineData("JKS, app.jks", "app.jks")]        // the first entry that names a field
    [InlineData("my keystore.jks", "keystore.jks")] // not a valid Secret data key
    [InlineData("a/b.jks, app.jks", "app.jks")]     // '/' would also break the <field>/<alias> format
    public void Jks_CreateEmptyStore_WritesTheConfiguredField(string configured, string expectedField)
    {
        var kube = Cluster(null);
        var written = CaptureWrites(kube);

        new JksSecretHandler(kube.Client, new CapturingLogger(), Context(configured)).CreateEmptyStore();

        Assert.Equal(new[] { expectedField }, written()!.Data.Keys.ToArray());
    }

    [Theory]
    [InlineData("keystore.p12", "keystore.p12")]
    [InlineData("", "keystore.pfx")]
    [InlineData(".p12", "keystore.pfx")]          // the K8SPKCS12 store type default
    [InlineData("pfx", "keystore.pfx")]           // what an unset property becomes
    [InlineData("p12", "keystore.pfx")]
    [InlineData("pkcs12", "keystore.pfx")]
    public void Pkcs12_CreateEmptyStore_WritesTheConfiguredField(string configured, string expectedField)
    {
        var kube = Cluster(null);
        var written = CaptureWrites(kube);

        new Pkcs12SecretHandler(kube.Client, new CapturingLogger(), Context(configured)).CreateEmptyStore();

        Assert.Equal(new[] { expectedField }, written()!.Data.Keys.ToArray());
    }

    [Fact]
    public void Jks_AddToMissingSecret_WritesTheConfiguredField()
    {
        var kube = Cluster(null);
        var written = CaptureWrites(kube);

        new JksSecretHandler(kube.Client, new CapturingLogger(), Context("app.jks"))
            .HandleAdd(NewCertificate(), "leaf", overwrite: false);

        var data = written()!.Data;
        Assert.Equal(new[] { "app.jks" }, data.Keys.ToArray());
        Assert.Contains("leaf", JksAliases(data["app.jks"]));
    }

    [Fact]
    public void Pkcs12_AddToMissingSecret_WritesTheConfiguredField()
    {
        var kube = Cluster(null);
        var written = CaptureWrites(kube);

        new Pkcs12SecretHandler(kube.Client, new CapturingLogger(), Context("keystore.p12"))
            .HandleAdd(NewCertificate(), "leaf", overwrite: false);

        Assert.Equal(new[] { "keystore.p12" }, written()!.Data.Keys.ToArray());
    }

    [Fact]
    public void Jks_AddWithoutFieldPrefix_GoesToTheConfiguredFieldWhenTheSecretHasSeveral()
    {
        // Before: an alias without '<field>/' went to the first keystore field of the secret ('a.jks').
        var data = new Dictionary<string, byte[]> { ["a.jks"] = Jks(), ["app.jks"] = Jks() };
        var kube = Cluster(data);
        var written = CaptureWrites(kube);

        new JksSecretHandler(kube.Client, new CapturingLogger(), Context("APP.jks"))
            .HandleAdd(NewCertificate(), "leaf", overwrite: false);

        var result = written()!.Data;
        Assert.Contains("leaf", JksAliases(result["app.jks"]));
        Assert.DoesNotContain("leaf", JksAliases(result["a.jks"]));
    }

    [Fact]
    public void ParseKeystoreAliasCore_NoPreferredFieldInTheSecret_FallsBackToTheFirstField()
    {
        var inventory = new Dictionary<string, byte[]> { ["a.jks"] = new byte[] { 1 }, ["b.jks"] = new byte[] { 2 } };

        var (_, certAlias, existingData, existingKeyName) =
            SecretHandlerBase.ParseKeystoreAliasCore("leaf", inventory, "app.jks", "app.jks");

        Assert.Equal("leaf", certAlias);
        Assert.Equal("a.jks", existingKeyName);
        Assert.Equal(new byte[] { 1 }, existingData);
    }

    // ------------------------------------------------------------------ #126

    [Fact]
    public void Jks_Inventory_ReadsAConfiguredFieldNameThatContainsADot()
    {
        var data = new Dictionary<string, byte[]> { ["app.keystore"] = Jks() };

        var entries = new JksSecretHandler(Cluster(data).Client, new CapturingLogger(), Context("app.keystore"))
            .GetInventoryEntries(1);

        Assert.Equal("app.keystore/mykey", Assert.Single(entries).Alias);
    }

    [Fact]
    public void Pkcs12_Inventory_ReadsAConfiguredFieldNameThatContainsADot()
    {
        var data = new Dictionary<string, byte[]> { ["app.keystore"] = P12() };

        var entries = new Pkcs12SecretHandler(Cluster(data).Client, new CapturingLogger(), Context("app.keystore"))
            .GetInventoryEntries(1);

        Assert.Equal("app.keystore/mykey", Assert.Single(entries).Alias);
    }

    [Fact]
    public void Jks_Inventory_DottedFieldNotConfigured_IsStillNotRead()
    {
        var data = new Dictionary<string, byte[]> { ["app.keystore"] = Jks() };

        Assert.Empty(new JksSecretHandler(Cluster(data).Client, new CapturingLogger(), Context())
            .GetInventoryEntries(1));
    }

    [Theory]
    [InlineData("app.keystore", new[] { "app.keystore", "jks" }, true)]   // #126: the configured full name
    [InlineData("APP.KEYSTORE", new[] { "app.keystore" }, true)]
    [InlineData("x.app.keystore", new[] { "app.keystore" }, true)]       // ends with .<allowed key>
    [InlineData("app.keystore", new[] { "jks" }, false)]
    [InlineData("keystore-jks", new[] { "jks" }, true)]                  // the older substring rule is kept
    [InlineData("keystore.jks", new[] { "jks" }, true)]
    [InlineData("password", new[] { "jks", "" }, false)]                 // an empty key never matches everything
    public void IsSelectedKeystoreField_AcceptsEitherRule(string field, string[] allowed, bool expected) =>
        Assert.Equal(expected, KubeCertificateManagerClient.IsSelectedKeystoreField(field, allowed));

    // ------------------------------------------------------------------ #106

    [Fact]
    public void Jks_Add_ExistingAliasWithOverwriteFalse_ReplacesItAndReportsIt()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks() };
        var kube = Cluster(data);
        var written = CaptureWrites(kube);
        var log = new CapturingLogger();
        var audit = new CapturingLogger();
        UseAuditLogger(kube, audit);

        Assert.NotNull(new JksSecretHandler(kube.Client, log, Context())
            .HandleAdd(NewCertificate(), "keystore.jks/mykey", overwrite: false));

        Assert.Contains("mykey", JksAliases(written()!.Data["keystore.jks"]));
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("Alias 'mykey' already existed in JKS keystore field 'keystore.jks'", warning);
        Assert.Contains("although the job's Overwrite flag is false", warning);
        var record = Assert.Single(audit.All, m => m.StartsWith("AUDIT keystore_alias_replaced:", StringComparison.Ordinal));
        Assert.Contains($"StorePath={Ns}/{Name}", record);
        Assert.Contains("Field=keystore.jks Alias=mykey ReplacedThumbprint=", record);
        Assert.Matches($"ReplacedThumbprint=[0-9A-F]{{40}} NewThumbprint={NewThumbprint} Overwrite=false", record);
        Assert.EndsWith("Outcome=REPLACED", record);
    }

    [Fact]
    public void Pkcs12_Add_ExistingAliasWithOverwriteFalse_ReplacesItAndReportsIt()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.pfx"] = P12() };
        var kube = Cluster(data);
        CaptureWrites(kube);
        var log = new CapturingLogger();
        var audit = new CapturingLogger();
        UseAuditLogger(kube, audit);

        Assert.NotNull(new Pkcs12SecretHandler(kube.Client, log, Context())
            .HandleAdd(NewCertificate(), "keystore.pfx/mykey", overwrite: false));

        Assert.Contains("PKCS12 keystore field 'keystore.pfx'", Assert.Single(log.Warnings));
        Assert.Single(audit.All, m => m.StartsWith("AUDIT keystore_alias_replaced:", StringComparison.Ordinal));
    }

    [Fact]
    public void Jks_Add_EmptyPasswordKeystoreWithOverwriteFalse_StillSucceedsAndReports()
    {
        // The alias check must load the keystore the way CreateOrUpdateJks does. DeserializeRemoteCertificateStore
        // rejects an empty password, which would have failed an Add that worked before (round-9 review finding).
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(password: "") };
        var kube = Cluster(data);
        var written = CaptureWrites(kube);
        var log = new CapturingLogger();

        Assert.NotNull(new JksSecretHandler(kube.Client, log, Context(commandPassword: ""))
            .HandleAdd(NewCertificate(), "keystore.jks/mykey", overwrite: false));

        Assert.NotNull(written());
        Assert.Contains("although the job's Overwrite flag is false", Assert.Single(log.Warnings));
    }

    [Theory]
    [InlineData("keystore.jks/mykey", true)]    // existing alias, Overwrite set
    [InlineData("keystore.jks/newalias", false)] // new alias
    public void Jks_Add_OverwriteSetOrNewAlias_IsNotReported(string alias, bool overwrite)
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks() };
        var kube = Cluster(data);
        CaptureWrites(kube);
        var log = new CapturingLogger();
        var audit = new CapturingLogger();
        UseAuditLogger(kube, audit);

        new JksSecretHandler(kube.Client, log, Context()).HandleAdd(NewCertificate(), alias, overwrite);

        Assert.Empty(log.Warnings);
        Assert.DoesNotContain(audit.All, m => m.StartsWith("AUDIT keystore_alias_replaced:", StringComparison.Ordinal));
    }
}
