using Cryptography.Algorithms.Derivation;
using Cryptography.Interfaces;
using Cryptography.Models;
using System.Text;

namespace Cryptography.Tests.Algorithms.Derivation;

public class KmacKdfTests
{
    [Fact]
    public void AlgorithmType_ShouldBeDerivation()
    {
        IDerivationAlgorithm algo = new Kmac256Kdf();
        Assert.Equal(AlgorithmType.Derivation, algo.Type());
    }

    [Fact]
    public void DeriveKey_WithSaltAndInfo_ShouldAffectOutput()
    {
        var kdf = new Kmac128Kdf();
        var key = new byte[32]; // Zero key
        var salt = System.Text.Encoding.UTF8.GetBytes("salt");
        var info = System.Text.Encoding.UTF8.GetBytes("info");

        // Case 1: Key only
        var out1 = kdf.DeriveKey(key, null, 32, null);
        
        // Case 2: Key + Salt
        var out2 = kdf.DeriveKey(key, salt, 32, null);
        
        // Case 3: Key + Info
        var out3 = kdf.DeriveKey(key, null, 32, info);
        
        // Case 4: Key + Salt + Info
        var out4 = kdf.DeriveKey(key, salt, 32, info);

        // All should be unique
        Assert.NotEqual(out1, out2);
        Assert.NotEqual(out1, out3);
        Assert.NotEqual(out2, out3);
        Assert.NotEqual(out3, out4);
    }

    [Fact]
    public void DeriveKey_CustomizationString_ShouldActAsDomainSeparation()
    {
        var key = new byte[32];
        var salt = new byte[16];
        
        var kdfA = new Kmac256Kdf("Domain-A");
        var kdfB = new Kmac256Kdf("Domain-B");

        var outA = kdfA.DeriveKey(key, salt);
        var outB = kdfB.DeriveKey(key, salt);

        Assert.NotEqual(outA, outB);
    }

    [Fact]
    public void DeriveKey_VariableLength_ShouldWork()
    {
        var kdf = new Kmac256Kdf();
        var key = new byte[32];

        // Should support deriving a very long key (e.g., for AES-256 + HMAC keys)
        var derived = kdf.DeriveKey(key, null, 64); 
        
        Assert.Equal(64, derived.Length);
    }
}