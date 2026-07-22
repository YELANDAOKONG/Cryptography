using Cryptography.Algorithms.Exchange.Base;

namespace Cryptography.Algorithms.Exchange;

public class EcdhBrainpoolP512 : EcdhAlgorithmBase
{
    public override string Identifier() => "ECDH-BRAINPOOL-P512";
    // Note: Brainpool is 512 bits, unlike NIST which is 521 bits
    protected override string CurveName => "brainpoolP512r1";
}