// Copyright 2024 Keyfactor
// Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
// You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0
// Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the specific language governing permissions
// and limitations under the License.

using Keyfactor.Orchestrators.K8S.Tests.Helpers;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.X509;
using Xunit;
using KeyType = Keyfactor.Orchestrators.K8S.Tests.Helpers.CertificateTestHelper.KeyType;

namespace Keyfactor.Orchestrators.K8S.Tests.Unit.Utilities;

/// <summary>
/// The EC test certificates must name their curve by OID in the SubjectPublicKeyInfo (RFC 5480 namedCurve). Certificates
/// with explicit domain parameters were written to the lab by the integration tests, and Keyfactor Command 26.2.1 fails
/// to import them (NullReferenceException in its curve lookup), which made every K8SCluster inventory submission that
/// covered those secrets "not accepted".
/// </summary>
public class EcTestCertificateNamedCurveTests
{
    [Theory]
    [InlineData(KeyType.EcP256, "secp256r1")]
    [InlineData(KeyType.EcP384, "secp384r1")]
    [InlineData(KeyType.EcP521, "secp521r1")]
    public void GeneratedEcCertificate_NamesCurveByOid(KeyType keyType, string curveName)
    {
        var certInfo = CertificateTestHelper.GenerateCertificate(keyType, $"Named Curve {curveName}");

        AssertNamedCurve(certInfo.Certificate, curveName);
    }

    [Theory]
    [InlineData(KeyType.EcP256, "secp256r1")]
    [InlineData(KeyType.EcP384, "secp384r1")]
    [InlineData(KeyType.EcP521, "secp521r1")]
    public void CachedEcCertificate_NamesCurveByOid(KeyType keyType, string curveName)
    {
        var certInfo = CachedCertificateProvider.GetOrCreate(keyType, $"Cached Named Curve {curveName}");

        AssertNamedCurve(certInfo.Certificate, curveName);
    }

    private static void AssertNamedCurve(X509Certificate certificate, string curveName)
    {
        var parameters = X962Parameters.GetInstance(certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Parameters);

        Assert.True(parameters.IsNamedCurve, "SubjectPublicKeyInfo carries explicit EC domain parameters, not a named curve");
        Assert.Equal(SecNamedCurves.GetOid(curveName), DerObjectIdentifier.GetInstance(parameters.Parameters));
    }
}
