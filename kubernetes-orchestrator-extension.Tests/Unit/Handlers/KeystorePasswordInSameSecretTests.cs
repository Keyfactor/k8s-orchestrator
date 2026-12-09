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
using k8s.Models;
using Keyfactor.Extensions.Orchestrator.K8S.Handlers;
using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Microsoft.Extensions.Logging;
using Moq;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Handlers;

/// <summary>
/// A keystore whose password is kept in the keystore's own secret (<c>PasswordIsK8SSecret</c> with no
/// <c>StorePasswordPath</c>, or a <c>StorePasswordPath</c> that names the keystore secret itself). The password is
/// read from the <c>PasswordFieldName</c> field of that secret; without <c>PasswordIsK8SSecret</c> the store password
/// supplied by Command is used, as before.
/// </summary>
public class KeystorePasswordInSameSecretTests
{
    private const string Ns = "ks-same-secret";
    private const string Name = "ks";
    private const string InSecretPw = "in-secret-pw";
    private const string CommandPw = "command-pw";

    private static ISecretOperationContext Context(bool passwordIsK8SSecret, string passwordField,
        string storePasswordPath = "")
    {
        var mock = new Mock<ISecretOperationContext>();
        mock.Setup(c => c.KubeNamespace).Returns(Ns);
        mock.Setup(c => c.KubeSecretName).Returns(Name);
        mock.Setup(c => c.StorePath).Returns($"{Ns}/{Name}");
        mock.Setup(c => c.StorePassword).Returns(CommandPw);
        mock.Setup(c => c.PasswordSecretPath).Returns(storePasswordPath);
        mock.Setup(c => c.PasswordFieldName).Returns(passwordField);
        mock.Setup(c => c.PasswordIsK8SSecret).Returns(passwordIsK8SSecret);
        mock.Setup(c => c.IncludeCertChain).Returns(true);
        mock.Setup(c => c.CertificateDataFieldName).Returns(string.Empty);
        return mock.Object;
    }

    private static byte[] Jks(string password)
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-same-secret-leaf");
        var store = new JksStore();
        store.SetKeyEntry("mykey", chain[0].KeyPair.Private, password.ToCharArray(),
            new[] { chain[0].Certificate, chain[1].Certificate });
        using var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray());
        return ms.ToArray();
    }

    private static byte[] P12(string password)
    {
        var chain = CachedCertificateProvider.GetOrCreateChain(KeyType.Rsa2048, "ks-same-secret-leaf");
        var store = new Pkcs12StoreBuilder().Build();
        store.SetKeyEntry("mykey", new AsymmetricKeyEntry(chain[0].KeyPair.Private),
            new[] { new X509CertificateEntry(chain[0].Certificate), new X509CertificateEntry(chain[1].Certificate) });
        using var ms = new MemoryStream();
        store.Save(ms, password.ToCharArray(), new SecureRandom());
        return ms.ToArray();
    }

    private static List<InventoryEntry> InventoryJks(Dictionary<string, byte[]> data, ISecretOperationContext context)
    {
        var kube = MockedKubeClientFactory.Create(new[] { MockedKubeClientFactory.Secret(Ns, Name, "Opaque", data) });
        return new JksSecretHandler(kube.Client, new Mock<ILogger>().Object, context).GetInventoryEntries(1);
    }

    private static List<InventoryEntry> InventoryP12(Dictionary<string, byte[]> data, ISecretOperationContext context)
    {
        var kube = MockedKubeClientFactory.Create(new[] { MockedKubeClientFactory.Secret(Ns, Name, "Opaque", data) });
        return new Pkcs12SecretHandler(kube.Client, new Mock<ILogger>().Object, context).GetInventoryEntries(1);
    }

    private static byte[] Text(string value) => Encoding.UTF8.GetBytes(value);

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

    /// <summary>JKS inventory of the keystore secret, with other secrets (e.g. a password secret) in the fake cluster.</summary>
    private static List<InventoryEntry> InventoryJks(Dictionary<string, byte[]> data, ISecretOperationContext context,
        ILogger logger, params V1Secret[] otherSecrets)
    {
        var secrets = new List<V1Secret> { MockedKubeClientFactory.Secret(Ns, Name, "Opaque", data) };
        secrets.AddRange(otherSecrets);
        var kube = MockedKubeClientFactory.Create(secrets);
        return new JksSecretHandler(kube.Client, logger, context).GetInventoryEntries(1);
    }

    [Theory]
    [InlineData("password")]
    [InlineData("JksPassword")] // contains the allowed key "jks": must be read as the password, not as a keystore
    public void Jks_PasswordIsK8SSecret_NoPath_UsesThePasswordFieldOfTheKeystoreSecret(string passwordField)
    {
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(InSecretPw),
            // kubectl-created secrets often carry a trailing newline
            [passwordField] = Text(InSecretPw + "\n")
        };

        var entry = Assert.Single(InventoryJks(data, Context(true, passwordField)));

        Assert.Equal("keystore.jks/mykey", entry.Alias);
        Assert.True(entry.HasPrivateKey);
    }

    [Fact]
    public void Pkcs12_PasswordIsK8SSecret_NoPath_UsesThePasswordFieldOfTheKeystoreSecret()
    {
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.p12"] = P12(InSecretPw),
            ["PfxPassword"] = Text(InSecretPw)
        };

        var entry = Assert.Single(InventoryP12(data, Context(true, "PfxPassword")));

        Assert.Equal("keystore.p12/mykey", entry.Alias);
    }

    [Fact]
    public void Jks_PasswordIsK8SSecretNotSet_UsesTheCommandPassword_EvenIfAPasswordFieldExists()
    {
        // Unchanged behaviour: a 'password' field in the secret is not consulted unless PasswordIsK8SSecret is set.
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(CommandPw),
            ["password"] = Text("some-other-value")
        };

        Assert.Single(InventoryJks(data, Context(false, "password")));
    }

    [Fact]
    public void Jks_PasswordIsK8SSecret_FieldMissing_FallsBackToTheCommandPassword()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw) };

        Assert.Single(InventoryJks(data, Context(true, "password")));
    }

    [Theory]
    [InlineData(Ns + "/" + Name)]
    [InlineData(Name)]
    public void Jks_StorePasswordPathNamesTheKeystoreSecret_ReadsThePasswordAndDoesNotParseItAsAKeystore(
        string storePasswordPath)
    {
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(InSecretPw),
            ["jks-password"] = Text(InSecretPw)
        };

        var entries = InventoryJks(data, Context(true, "jks-password", storePasswordPath));

        Assert.Equal(new[] { "keystore.jks/mykey" }, entries.Select(e => e.Alias));
    }

    [Fact]
    public void Jks_PasswordIsK8SSecret_WrongPasswordInField_FallsBackToTheCommandPassword()
    {
        // A keystore that opened on 1.3.0 or 2.0.1 (both used the Command password here) keeps opening: the field is
        // tried first, then the Command password, with a warning (KeystorePasswordPrecedenceTests covers the details).
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(CommandPw),
            ["password"] = Text("not-the-password")
        };

        Assert.Single(InventoryJks(data, Context(true, "password")));
    }

    [Fact]
    public void Jks_PasswordIsK8SSecret_FieldMissing_WarnsOncePerRead_NotOncePerKeystoreField()
    {
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(CommandPw),
            ["truststore.jks"] = Jks(CommandPw)
        };
        var log = new CapturingLogger();

        Assert.Equal(2, InventoryJks(data, Context(true, "password"), log).Count);

        var warning = Assert.Single(log.Warnings);
        Assert.Contains("PasswordIsK8SSecret is set without a StorePasswordPath", warning);
        Assert.Contains("is missing", warning);
    }

    [Fact]
    public void Jks_PasswordIsK8SSecret_FieldEmpty_FallsBackToTheCommandPassword_AndSaysEmpty()
    {
        // An empty field is treated like a missing one (the store keeps working with the Command password),
        // but the warning must not claim the field does not exist.
        var data = new Dictionary<string, byte[]>
        {
            ["keystore.jks"] = Jks(CommandPw),
            ["password"] = Array.Empty<byte>()
        };
        var log = new CapturingLogger();

        Assert.Single(InventoryJks(data, Context(true, "password"), log));

        var warning = Assert.Single(log.Warnings);
        Assert.Contains("'password' field (PasswordFieldName)", warning);
        Assert.Contains("is empty", warning);
    }

    [Fact]
    public void Jks_StorePasswordPathSecretLacksTheField_WarnsAndFallsBackToTheCommandPassword()
    {
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(CommandPw) };
        var passwordSecret = MockedKubeClientFactory.Secret(Ns, "pw", "Opaque",
            new Dictionary<string, byte[]> { ["other"] = Text(InSecretPw) });
        var log = new CapturingLogger();

        Assert.Single(InventoryJks(data, Context(true, "password", $"{Ns}/pw"), log, passwordSecret));

        var warning = Assert.Single(log.Warnings);
        Assert.Contains($"'{Ns}/pw' (StorePasswordPath) has no 'password' field", warning);
        Assert.DoesNotContain(InSecretPw, warning);
        Assert.DoesNotContain(CommandPw, warning);
    }

    [Fact]
    public void Jks_StorePasswordPath_EmptyPasswordFieldName_ReadsThePasswordField()
    {
        // An empty PasswordFieldName means the default 'password', as on the same-secret path.
        var data = new Dictionary<string, byte[]> { ["keystore.jks"] = Jks(InSecretPw) };
        var passwordSecret = MockedKubeClientFactory.Secret(Ns, "pw", "Opaque",
            new Dictionary<string, byte[]> { ["password"] = Text(InSecretPw) });
        var log = new CapturingLogger();

        Assert.Single(InventoryJks(data, Context(false, "", $"{Ns}/pw"), log, passwordSecret));
        Assert.Empty(log.Warnings);
    }
}
