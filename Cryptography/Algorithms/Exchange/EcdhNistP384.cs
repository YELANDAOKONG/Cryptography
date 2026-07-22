using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhNistP384 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-NIST-P384";
    protected override string CurveName => "secp384r1";
}