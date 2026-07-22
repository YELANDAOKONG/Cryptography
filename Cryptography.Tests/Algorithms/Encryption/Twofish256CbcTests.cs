using Cryptography.Algorithms.Encryption;
using Cryptography.Tests.Algorithms.Encryption.Base;

namespace Cryptography.Tests.Algorithms.Encryption;

public class Twofish256CbcTests : CbcTestBase<Twofish256Cbc>
{
    protected override string ExpectedIdentifier => "TWOFISH-256-CBC";
    protected override int ExpectedKeySizeBits => 256;
    protected override int ExpectedIvSizeBytes => 16;
}