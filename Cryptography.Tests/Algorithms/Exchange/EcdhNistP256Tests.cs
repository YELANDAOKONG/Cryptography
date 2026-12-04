using Cryptography.Algorithms.Exchange;
using Cryptography.Tests.Algorithms.Exchange.Base;

namespace Cryptography.Tests.Algorithms.Exchange;

public class EcdhNistP256Tests : ExchangeAlgorithmTestBase<EcdhNistP256>
{
    protected override string ExpectedIdentifier => "ECDH-NIST-P256";

    [Fact]
    public void DeriveSharedSecret_WithLeadingZero_ShouldReturnFullWidth()
    {
        // Test-only keys and expected secret generated using System.Security.Cryptography.ECDiffieHellman.
        var privateKey = Convert.FromBase64String(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgZ+QmaXsJZg1/IoiqWOoSQmj6pfMlP2p/BHTk" +
            "X98AthShRANCAARI+wNv2698e1DfipqP2+X19YiGJeET65PWMcSHYuc66TNNqIN5tAZjnOU/KnK+iUGPVVo" +
            "ofgpWQeOCiRyMgKXu");
        var peerPublicKey = Convert.FromBase64String(
            "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdERq2NFm5Nxpx8TdeNrdm1uU2Qd/JYP6WuGEN5mzDRlN6DNt" +
            "v2ERi+lGykNbo9zEbdZuneF7Yhp6BSFppsTmqg==");
        var expected = Convert.FromHexString("003771A387D5CFBF26616A6FFA4C9071D26B017A2BED01C03C87D43E82D376AC");

        Assert.Equal(expected, Algorithm.DeriveSharedSecret(privateKey, peerPublicKey));
    }
}
