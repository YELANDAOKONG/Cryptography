using Cryptography.Algorithms.Signature;
using Cryptography.Interfaces;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public abstract class Rsa3072TestBase<T> : SignatureAlgorithmTestBase<T> where T : ISignatureAlgorithm, new()
{
    // RSA 3072 key generation is slow, mark as heavy to allow skipping in quick test runs
    protected override bool SkipHeavyKeyGeneration => true;
}

// PKCS1
public class Rsa3072Pkcs1Sha256Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha256> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA-256"; }
public class Rsa3072Pkcs1Sha384Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha384> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA-384"; }
public class Rsa3072Pkcs1Sha512Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha512> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA-512"; }
public class Rsa3072Pkcs1Sha3256Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha3256> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA3-256"; }
public class Rsa3072Pkcs1Sha3384Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha3384> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA3-384"; }
public class Rsa3072Pkcs1Sha3512Tests : Rsa3072TestBase<Rsa3072Pkcs1Sha3512> { protected override string ExpectedIdentifier => "RSA-3072-PKCS1/SHA3-512"; }

// PSS
public class Rsa3072PssSha256Tests : Rsa3072TestBase<Rsa3072PssSha256> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA-256"; }
public class Rsa3072PssSha384Tests : Rsa3072TestBase<Rsa3072PssSha384> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA-384"; }
public class Rsa3072PssSha512Tests : Rsa3072TestBase<Rsa3072PssSha512> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA-512"; }
public class Rsa3072PssSha3256Tests : Rsa3072TestBase<Rsa3072PssSha3256> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA3-256"; }
public class Rsa3072PssSha3384Tests : Rsa3072TestBase<Rsa3072PssSha3384> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA3-384"; }
public class Rsa3072PssSha3512Tests : Rsa3072TestBase<Rsa3072PssSha3512> { protected override string ExpectedIdentifier => "RSA-3072-PSS/SHA3-512"; }
