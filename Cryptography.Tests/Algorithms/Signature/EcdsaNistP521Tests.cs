using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaNistP521Sha256Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA-256"; }
public class EcdsaNistP521Sha384Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA-384"; }
public class EcdsaNistP521Sha512Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA-512"; }
public class EcdsaNistP521Sha3256Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha3256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA3-256"; }
public class EcdsaNistP521Sha3384Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha3384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA3-384"; }
public class EcdsaNistP521Sha3512Tests : SignatureAlgorithmTestBase<EcdsaNistP521Sha3512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521/SHA3-512"; }
public class EcdsaNistP521RawTests : SignatureAlgorithmTestBase<EcdsaNistP521> { protected override string ExpectedIdentifier => "ECDSA-NIST-P521"; }