using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Rsa4096OaepSha256Tests : RsaOaepTestBase<Rsa4096OaepSha256>
{
    protected override string ExpectedIdentifier => "RSA-4096-OAEP/SHA-256";

    protected override int ExpectedKeySizeBits => 4096;
}
