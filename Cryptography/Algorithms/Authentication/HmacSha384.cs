using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha384 : HmacAlgorithmBase
{
    public HmacSha384() : base(() => new Sha384Digest(), "HMAC/SHA-384") { }
}
