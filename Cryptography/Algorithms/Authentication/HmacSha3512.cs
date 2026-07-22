using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha3512 : HmacAlgorithmBase
{
    public HmacSha3512() : base(() => new Sha3Digest(512), "HMAC/SHA3-512") { }
}
