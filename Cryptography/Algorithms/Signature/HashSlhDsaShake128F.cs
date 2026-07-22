using Org.BouncyCastle.Crypto.Parameters;

using Cryptography.Algorithms.Signature.Base;

namespace Cryptography.Algorithms.Signature;

public sealed class HashSlhDsaShake128F : SlhDsaAlgorithmBase
{
    public HashSlhDsaShake128F()
        : base(SlhDsaParameters.slh_dsa_shake_128f_with_shake128, true, "HASHSLH-DSA-SHAKE-128F-WITH-SHAKE128") { }
}
