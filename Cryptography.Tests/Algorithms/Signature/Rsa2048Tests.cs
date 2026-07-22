using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

// PKCS1
public class Rsa2048Pkcs1Sha256Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha256> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA-256"; }
public class Rsa2048Pkcs1Sha384Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha384> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA-384"; }
public class Rsa2048Pkcs1Sha512Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha512> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA-512"; }
public class Rsa2048Pkcs1Sha3256Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha3256> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA3-256"; }
public class Rsa2048Pkcs1Sha3384Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha3384> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA3-384"; }
public class Rsa2048Pkcs1Sha3512Tests : SignatureAlgorithmTestBase<Rsa2048Pkcs1Sha3512> { protected override string ExpectedIdentifier => "RSA-2048-PKCS1/SHA3-512"; }

// PSS
public class Rsa2048PssSha256Tests : SignatureAlgorithmTestBase<Rsa2048PssSha256> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA-256"; }
public class Rsa2048PssSha384Tests : SignatureAlgorithmTestBase<Rsa2048PssSha384> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA-384"; }
public class Rsa2048PssSha512Tests : SignatureAlgorithmTestBase<Rsa2048PssSha512> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA-512"; }
public class Rsa2048PssSha3256Tests : SignatureAlgorithmTestBase<Rsa2048PssSha3256> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA3-256"; }
public class Rsa2048PssSha3384Tests : SignatureAlgorithmTestBase<Rsa2048PssSha3384> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA3-384"; }
public class Rsa2048PssSha3512Tests : SignatureAlgorithmTestBase<Rsa2048PssSha3512> { protected override string ExpectedIdentifier => "RSA-2048-PSS/SHA3-512"; }
