using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha256 : HmacAlgorithmBase
{
    public HmacSha256() : base(() => new Sha256Digest(), "HMAC/SHA-256") { }
}
