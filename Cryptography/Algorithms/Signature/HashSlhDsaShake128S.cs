using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake128S : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake128S()
        : base(SlhDsaParameters.slh_dsa_shake_128s_with_shake128, true, "HASHSLH-DSA-SHAKE-128S-WITH-SHAKE128") { }
}
