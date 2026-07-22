using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhNistP256 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-NIST-P256";
    protected override string CurveName => "secp256r1";
}