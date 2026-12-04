using Cryptography.Interfaces;

namespace Cryptography.Tests.Algorithms.Signature.Base;

public abstract class HeavySignatureAlgorithmTestBase<T> : SignatureAlgorithmTestBase<T>
    where T : ISignatureAlgorithm, new()
{
    [SignatureFact(isHeavy: true)]
    public override void GenerateKeyPair_ShouldReturnValidKeys()
    {
        base.GenerateKeyPair_ShouldReturnValidKeys();
    }

    [SignatureFact(isHeavy: true)]
    public override void SignAndVerify_ShouldWorkWithRandomData()
    {
        base.SignAndVerify_ShouldWorkWithRandomData();
    }

    [SignatureFact(isHeavy: true)]
    public override void Verify_WithTamperedData_ShouldReturnFalse()
    {
        base.Verify_WithTamperedData_ShouldReturnFalse();
    }

    [SignatureFact(isHeavy: true)]
    public override void Verify_WithTamperedSignature_ShouldReturnFalse()
    {
        base.Verify_WithTamperedSignature_ShouldReturnFalse();
    }
}
