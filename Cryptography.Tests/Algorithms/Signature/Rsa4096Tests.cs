using Cryptography.Algorithms.Signature;
using Cryptography.Interfaces;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public abstract class Rsa4096TestBase<T> : SignatureAlgorithmTestBase<T> where T : ISignatureAlgorithm, new()
{
    protected override bool SkipHeavyKeyGeneration => true;
}

// PKCS1
public class Rsa4096Pkcs1Sha256Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha256> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA-256"; }
public class Rsa4096Pkcs1Sha384Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha384> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA-384"; }
public class Rsa4096Pkcs1Sha512Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha512> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA-512"; }
public class Rsa4096Pkcs1Sha3256Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha3256> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA3-256"; }
public class Rsa4096Pkcs1Sha3384Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha3384> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA3-384"; }
public class Rsa4096Pkcs1Sha3512Tests : Rsa4096TestBase<Rsa4096Pkcs1Sha3512> { protected override string ExpectedIdentifier => "RSA-4096-PKCS1/SHA3-512"; }

// PSS
public class Rsa4096PssSha256Tests : Rsa4096TestBase<Rsa4096PssSha256> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA-256"; }
public class Rsa4096PssSha384Tests : Rsa4096TestBase<Rsa4096PssSha384> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA-384"; }
public class Rsa4096PssSha512Tests : Rsa4096TestBase<Rsa4096PssSha512> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA-512"; }
public class Rsa4096PssSha3256Tests : Rsa4096TestBase<Rsa4096PssSha3256> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA3-256"; }
public class Rsa4096PssSha3384Tests : Rsa4096TestBase<Rsa4096PssSha3384> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA3-384"; }
public class Rsa4096PssSha3512Tests : Rsa4096TestBase<Rsa4096PssSha3512> { protected override string ExpectedIdentifier => "RSA-4096-PSS/SHA3-512"; }
