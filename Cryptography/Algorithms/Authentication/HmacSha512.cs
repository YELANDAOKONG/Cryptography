using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Authentication;

public class HmacSha512 : HmacAlgorithmBase
{
    public HmacSha512() : base(() => new Sha512Digest(), "HMAC/SHA-512") { }
}
