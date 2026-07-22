using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Twofish192CbcTests : CbcTestBase<Twofish192Cbc>
{
    protected override string ExpectedIdentifier => "TWOFISH-192-CBC";
    protected override int ExpectedKeySizeBits => 192;
    protected override int ExpectedIvSizeBytes => 16;
}