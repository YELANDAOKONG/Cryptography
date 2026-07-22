using Cryptography.Algorithms.Encryption.Base;

using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Encryption;

public class Rsa2048OaepSha256 : RsaOaepAlgorithmBase
{
    public Rsa2048OaepSha256() : base(2048, () => new Sha256Digest()) { }

    public override string Identifier => "RSA-2048-OAEP/SHA-256";
}
