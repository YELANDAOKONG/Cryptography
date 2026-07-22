using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhSecp256K1 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-SECP256K1";
    protected override string CurveName => "secp256k1";
}