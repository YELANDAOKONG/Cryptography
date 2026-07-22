using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhBrainpoolP256 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-BRAINPOOL-P256";
    protected override string CurveName => "brainpoolP256r1"; 
}