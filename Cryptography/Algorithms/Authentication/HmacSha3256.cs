using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha3256 : HmacAlgorithmBase
{
    public HmacSha3256() : base(() => new Sha3Digest(256), "HMAC/SHA3-256") { }
}
