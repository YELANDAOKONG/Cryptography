using Cryptography.Algorithms.Authentication.Base;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Macs;

namespace Cryptography.Algorithms.Authentication;

public sealed class Aes128Cmac : FixedKeyMacAlgorithmBase
{
    public Aes128Cmac() : base("AES-128-CMAC", 16, 8, static () => new CMac(AesUtilities.CreateEngine())) { }
}
