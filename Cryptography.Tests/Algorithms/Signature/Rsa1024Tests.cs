using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

// PKCS1
public class Rsa1024Pkcs1Sha256Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha256> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA-256"; }
public class Rsa1024Pkcs1Sha384Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha384> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA-384"; }
public class Rsa1024Pkcs1Sha512Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha512> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA-512"; }
public class Rsa1024Pkcs1Sha3256Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha3256> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA3-256"; }
public class Rsa1024Pkcs1Sha3384Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha3384> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA3-384"; }
public class Rsa1024Pkcs1Sha3512Tests : SignatureAlgorithmTestBase<Rsa1024Pkcs1Sha3512> { protected override string ExpectedIdentifier => "RSA-1024-PKCS1/SHA3-512"; }

// PSS
public class Rsa1024PssSha256Tests : SignatureAlgorithmTestBase<Rsa1024PssSha256> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA-256"; }
public class Rsa1024PssSha384Tests : SignatureAlgorithmTestBase<Rsa1024PssSha384> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA-384"; }
public class Rsa1024PssSha512Tests : SignatureAlgorithmTestBase<Rsa1024PssSha512> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA-512"; }
public class Rsa1024PssSha3256Tests : SignatureAlgorithmTestBase<Rsa1024PssSha3256> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA3-256"; }
public class Rsa1024PssSha3384Tests : SignatureAlgorithmTestBase<Rsa1024PssSha3384> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA3-384"; }
public class Rsa1024PssSha3512Tests : SignatureAlgorithmTestBase<Rsa1024PssSha3512> { protected override string ExpectedIdentifier => "RSA-1024-PSS/SHA3-512"; }
