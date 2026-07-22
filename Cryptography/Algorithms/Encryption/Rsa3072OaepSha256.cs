using Cryptography.Algorithms.Encryption.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Encryption;

public class Rsa3072OaepSha256 : RsaOaepAlgorithmBase
{
    public Rsa3072OaepSha256() : base(3072, () => new Sha256Digest()) { }

    public override string Identifier => "RSA-3072-OAEP/SHA-256";
}
