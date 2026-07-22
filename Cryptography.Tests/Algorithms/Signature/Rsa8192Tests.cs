using Cryptography.Algorithms.Signature;
using Cryptography.Interfaces;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public abstract class Rsa8192TestBase<T> : SignatureAlgorithmTestBase<T> where T : ISignatureAlgorithm, new()
{
    protected override bool SkipHeavyKeyGeneration => true;
}

// PKCS1
public class Rsa8192Pkcs1Sha256Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha256> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA-256"; }
public class Rsa8192Pkcs1Sha384Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha384> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA-384"; }
public class Rsa8192Pkcs1Sha512Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha512> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA-512"; }
public class Rsa8192Pkcs1Sha3256Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha3256> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA3-256"; }
public class Rsa8192Pkcs1Sha3384Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha3384> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA3-384"; }
public class Rsa8192Pkcs1Sha3512Tests : Rsa8192TestBase<Rsa8192Pkcs1Sha3512> { protected override string ExpectedIdentifier => "RSA-8192-PKCS1/SHA3-512"; }

// PSS
public class Rsa8192PssSha256Tests : Rsa8192TestBase<Rsa8192PssSha256> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA-256"; }
public class Rsa8192PssSha384Tests : Rsa8192TestBase<Rsa8192PssSha384> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA-384"; }
public class Rsa8192PssSha512Tests : Rsa8192TestBase<Rsa8192PssSha512> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA-512"; }
public class Rsa8192PssSha3256Tests : Rsa8192TestBase<Rsa8192PssSha3256> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA3-256"; }
public class Rsa8192PssSha3384Tests : Rsa8192TestBase<Rsa8192PssSha3384> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA3-384"; }
public class Rsa8192PssSha3512Tests : Rsa8192TestBase<Rsa8192PssSha3512> { protected override string ExpectedIdentifier => "RSA-8192-PSS/SHA3-512"; }
