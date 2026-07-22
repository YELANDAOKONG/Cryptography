using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha3384 : HmacAlgorithmBase
{
    public HmacSha3384() : base(() => new Sha3Digest(384), "HMAC/SHA3-384") { }
}
