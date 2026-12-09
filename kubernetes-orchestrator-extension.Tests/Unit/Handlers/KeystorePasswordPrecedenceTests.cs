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
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using k8s.Autorest;
using k8s.Models;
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
/// Which store password opens a K8SJKS/K8SPKCS12 keystore. The rule is that a keystore that opened on 1.3.0 (Command
/// password first; the Kubernetes secret only without one) or on 2.0.x (the StorePasswordPath secret first) keeps
/// opening: the configured Kubernetes source is tried first, then the Command password, and a warning names the one
/// that worked when it was not the first. No job ever writes a password into a secret.
/// </summary>
public class KeystorePasswordPrecedenceTests
{
    private const string Ns = "ks-pw-precedence";
    private const string Name = "ks";
    private const string CommandPw = "command-pw";
    private const string SecretPw = "secret-pw";
    private const string StalePw = "stale-pw";

    private static ISecretOperationContext Context(bool passwordIsK8SSecret, string storePasswordPath = "",
        string commandPassword = CommandPw, string passwordField = "password")
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(Ns);
        mock.Setup(c => c.KubeSecretName).Returns(Name);
        mock.Setup(c => c.StorePath).Returns($"{Ns}/{Name}");
        mock.Setup(c => c.StorePassword).Returns(commandPassword);
        mock.Setup(c => c.PasswordSecretPath).Returns(storePasswordPath);
        mock.Setup(c => c.PasswordFieldName).Returns(passwordField);
        mock.Setup(c => c.PasswordIsK8SSecret).Returns(passwordIsK8SSecret);
        mock.Setup(c => c.IncludeCertChain).Returns(true);
        mock.Setup(c => c.CertificateDataFieldName).Returns(string.Empty);
        return mock.Object;
    }

    private static byte[] Jks(string password)
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-pw-precedence-leaf");
        var store = new JksStore();
        store.SetKeyEntry("mykey", chain[0].KeyPair.Private, password.ToCharArray(),
            new[] { chain[0].Certificate, chain[1].Certificate });
        using var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray());
        return ms.ToArray();
    }

    private static byte[] P12(string password)
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-pw-precedence-leaf");
        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry("mykey", new AsymmetricKeyEntry(chain[0].KeyPair.Private),
            new[] { new X509CertificateEntry(chain[0].Certificate), new X509CertificateEntry(chain[1].Certificate) });
        using var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray(), new SecureRandom());
        return ms.ToArray();
    }

    private static byte[] Text(string value) => Encoding.UTF8.GetBytes(value);

    private static V1Secret PasswordSecret(string name, string password) =>
        MockedKubeClientFactory.Secret(Ns, name, "Opaque", new Dictionary<string, byte[]> { ["password"] = Text(password) });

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
    }

    private static MockedKubeClient Cluster(Dictionary<string, byte[]> keystoreSecretData, params V1Secret[] others)
    {
        var secrets = new List<V1Secret>();
        if (keystoreSecretData != null) secrets.Add(MockedKubeClientFactory.Secret(Ns, Name, "Opaque", keystoreSecretData));
        secrets.AddRange(others);
        return MockedKubeClientFactory.Create(secrets);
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

    private static bool JksOpensWith(byte[] data, string password)
    {
        try
        {
            using var ms = new MemoryStream(data);
            new JksStore().Load(ms, password.ToCharArray());
            return true;
        }
        catch (IOException) { return false; }
    }

    private static K8SJobCertificate NewCertificate() => new()
    {
        Pkcs12 = CachedCertificateProvider.GetOrCreatePkcs12(KeyType.Rsa2048, "certpw", "added"),
        Password = "certpw"
    };

    // ---------------------------------------------------------------- inventory

    [Fact]
    public void Jks_SameSecret_StaleFieldButCommandPasswordOpens_FallsBackAndWarns()
    {
        // A keystore last written by 2.0.x (Command password) whose secret still holds a stale 'password' field:
        // 1.3.0 and 2.0.1 open it with the Command password, so 2.0.2 must too.
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw), ["password"] = Text(StalePw) };
        var log = new CapturingLogger();

        var entries = new JksSecretHandler(Cluster(data).Client, log, Context(true)).GetInventoryEntries(1);

        Assert.Equal("keystore.jks/mykey", Assert.Single(entries).Alias);
        var warning = Assert.Single(log.Warnings);
        Assert.Contains("does not open with the 'password' field (PasswordFieldName) of the keystore secret", warning);
        Assert.Contains("opened with the store password supplied by Command", warning);
    }

    [Fact]
    public void Pkcs12_SameSecret_StaleFieldButCommandPasswordOpens_FallsBackAndWarns()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.p12"] = P12(CommandPw), ["password"] = Text(StalePw) };
        var log = new CapturingLogger();

        var entries = new Pkcs12SecretHandler(Cluster(data).Client, log, Context(true)).GetInventoryEntries(1);

        Assert.Equal("keystore.p12/mykey", Assert.Single(entries).Alias);
        Assert.Contains("opened with the store password supplied by Command", Assert.Single(log.Warnings));
    }

    [Fact]
    public void Jks_SameSecret_FieldOpens_UsesItWithoutWarning()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(SecretPw), ["password"] = Text(SecretPw) };
        var log = new CapturingLogger();

        Assert.Single(new JksSecretHandler(Cluster(data).Client, log, Context(true)).GetInventoryEntries(1));
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Jks_StorePasswordPath_SecretPasswordWrongButCommandOpens_FallsBackAndWarns()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw) };
        var log = new CapturingLogger();

        var entries = new JksSecretHandler(Cluster(data, PasswordSecret("pw", StalePw)).Client, log,
            Context(true, $"{Ns}/pw")).GetInventoryEntries(1);

        Assert.Single(entries);
        var warning = Assert.Single(log.Warnings);
        Assert.Contains($"store password secret '{Ns}/pw' (StorePasswordPath)", warning);
        Assert.Contains("opened with the store password supplied by Command", warning);
    }

    [Fact]
    public void Pkcs12_StorePasswordPath_SecretOpens_UsesItBeforeTheCommandPassword()
    {
        // 2.0.x behaviour, kept: the StorePasswordPath secret is tried first.
        var data = new Dictionary<string, byte[]> { ["keystore.p12"] = P12(SecretPw) };
        var log = new CapturingLogger();

        Assert.Single(new Pkcs12SecretHandler(Cluster(data, PasswordSecret("pw", SecretPw)).Client, log,
            Context(false, $"{Ns}/pw")).GetInventoryEntries(1));
        Assert.Empty(log.Warnings);
    }

    [Fact]
    public void Jks_StorePasswordPath_SecretMissing_CommandPasswordSet_UsesItAndWarns()
    {
        // 1.3.0 never read the StorePasswordPath secret when Command supplied a password.
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw) };
        var log = new CapturingLogger();

        Assert.Single(new JksSecretHandler(Cluster(data).Client, log, Context(true, $"{Ns}/missing"))
            .GetInventoryEntries(1));
        Assert.Contains(log.Warnings, w => w.Contains($"'{Ns}/missing' (StorePasswordPath) was not found") &&
                                          w.Contains("using the store password supplied by Command"));
    }

    [Fact]
    public void Jks_StorePasswordPath_SecretMissing_NoCommandPassword_Fails()
    {
        // No password at all: fail (never report the store as missing, which would submit an empty inventory).
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw) };

        var ex = Assert.ThrowsAny<Exception>(() =>
            new JksSecretHandler(Cluster(data).Client, new Mock<ILogger>().Object,
                Context(true, $"{Ns}/missing", commandPassword: "")).GetInventoryEntries(1));

        Assert.IsType<InvalidK8SSecretException>(ex);
        Assert.Contains("was not found and Keyfactor Command supplied no store password", ex.Message);
    }

    [Fact]
    public void Jks_NoCommandPassword_NoFlag_UsesTheOwnSecretField_As130Did()
    {
        // 1.3.0: without a Command password, the keystore secret's PasswordFieldName field was used even when
        // PasswordIsK8SSecret was not set.
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(SecretPw), ["password"] = Text(SecretPw) };

        Assert.Single(new JksSecretHandler(Cluster(data).Client, new Mock<ILogger>().Object,
            Context(false, commandPassword: "")).GetInventoryEntries(1));
    }

    [Fact]
    public void Jks_CommandPasswordSet_NoFlag_DoesNotTryTheOwnSecretField()
    {
        // Unchanged: with a Command password and without the flag, a 'password' field is not consulted at all.
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(SecretPw), ["password"] = Text(SecretPw) };

        Assert.ThrowsAny<Exception>(() => new JksSecretHandler(Cluster(data).Client, new Mock<ILogger>().Object,
            Context(false)).GetInventoryEntries(1));
    }

    [Fact]
    public void Jks_NeitherPasswordOpens_Fails()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks("third-pw"), ["password"] = Text(StalePw) };

        var ex = Assert.ThrowsAny<Exception>(() => new JksSecretHandler(Cluster(data).Client,
            new Mock<ILogger>().Object, Context(true)).GetInventoryEntries(1));

        Assert.True(SecretHandlerBase.IsWrongStorePassword(ex), ex.ToString());
    }

    [Fact]
    public void CorruptKeystore_IsNotRetriedWithTheNextPassword()
    {
        // Only a wrong password moves on to the next candidate.
        Assert.False(SecretHandlerBase.IsWrongStorePassword(new IOException("unexpected end of stream")));
        Assert.True(SecretHandlerBase.IsWrongStorePassword(new IOException("password incorrect or store tampered with")));
    }

    // ---------------------------------------------------------------- management

    [Fact]
    public void Jks_Add_StaleField_SavesWithThePasswordThatOpenedIt_AndLeavesTheFieldAlone()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw), ["password"] = Text(StalePw) };
        var kube = Cluster(data);
        var written = CaptureWrites(kube);
        var log = new CapturingLogger();

        new JksSecretHandler(kube.Client, log, Context(true)).HandleAdd(NewCertificate(), "keystore.jks/added", false);

        var secret = written();
        Assert.NotNull(secret);
        Assert.True(JksOpensWith(secret.Data["keystore.jks"], CommandPw), "keystore must keep the password that opened it");
        Assert.Equal(StalePw, Encoding.UTF8.GetString(secret.Data["password"]));   // no password is ever written
        Assert.Contains(log.Warnings, w => w.Contains("opened with the store password supplied by Command"));
    }

    [Fact]
    public void Pkcs12_Remove_StorePasswordPathSecretWrong_SavesWithTheCommandPassword()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.p12"] = P12(CommandPw) };
        var kube = Cluster(data, PasswordSecret("pw", StalePw));
        var written = CaptureWrites(kube);

        new Pkcs12SecretHandler(kube.Client, new Mock<ILogger>().Object, Context(true, $"{Ns}/pw"))
            .HandleRemove("keystore.p12/mykey");

        var secret = written();
        var store = new Pkcs12StoreBuilder().Build();
        using var ms = new MemoryStream(secret.Data["keystore.p12"]);
        store.Load(ms, CommandPw.ToCharArray());
        Assert.Empty(store.Aliases.Cast<string>());
        Assert.Single(secret.Data);   // no password field added
    }

    [Fact]
    public void Jks_CreateEmptyStore_WritesNoPasswordField()
    {
        // As in every released 1.x version: a new keystore secret holds only the keystore.
        var kube = Cluster(null);
        var written = CaptureWrites(kube);

        new JksSecretHandler(kube.Client, new Mock<ILogger>().Object, Context(true)).CreateEmptyStore();

        var secret = written();
        Assert.Equal(new[] { "keystore.jks" }, secret.Data.Keys.ToArray());
        Assert.True(JksOpensWith(secret.Data["keystore.jks"], CommandPw));
    }
}
