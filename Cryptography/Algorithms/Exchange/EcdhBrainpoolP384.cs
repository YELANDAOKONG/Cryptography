using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhBrainpoolP384 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-BRAINPOOL-P384";
    protected override string CurveName => "brainpoolP384r1";
}