using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhNistP521 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-NIST-P521";
    protected override string CurveName => "secp521r1";
}