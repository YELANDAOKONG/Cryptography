using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake192F : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake192F()
        : base(SlhDsaParameters.slh_dsa_shake_192f_with_shake256, true, "HASHSLH-DSA-SHAKE-192F-WITH-SHAKE256") { }
}
