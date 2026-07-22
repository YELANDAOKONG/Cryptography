using Cryptography.Algorithms.Encryption.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Encryption;

public class Rsa4096OaepSha256 : RsaOaepAlgorithmBase
{
    public Rsa4096OaepSha256() : base(4096, () => new Sha256Digest()) { }

    public override string Identifier => "RSA-4096-OAEP/SHA-256";
}
