using Cryptography.Algorithms.Encapsulation;
using Cryptography.Interfaces;
using CryptographyTests.Algorithms.Encapsulation.Base;

namespace CryptographyTests.Algorithms.Encapsulation;

public class MlKem768Tests : MlKemTestsBase
{
    protected override IEncapsulationAlgorithm CreateAlgorithm() => new MlKem768();
    protected override string ExpectedIdentifier => "ML-KEM-768";
    
    // ML-KEM-768 parameters: Shared Secret 32, CipherText 1088 bytes
    protected override int ExpectedSharedSecretLength => 32;
    protected override int ExpectedCipherTextLength => 1088;
}