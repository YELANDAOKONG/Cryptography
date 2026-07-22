using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Rsa3072OaepSha256Tests : RsaOaepTestBase<Rsa3072OaepSha256>
{
    protected override string ExpectedIdentifier => "RSA-3072-OAEP/SHA-256";

    protected override int ExpectedKeySizeBits => 3072;
}
