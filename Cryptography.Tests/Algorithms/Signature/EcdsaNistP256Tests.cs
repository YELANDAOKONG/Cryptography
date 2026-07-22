using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaNistP256Sha256Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA-256"; }
public class EcdsaNistP256Sha384Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA-384"; }
public class EcdsaNistP256Sha512Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA-512"; }
public class EcdsaNistP256Sha3256Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha3256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA3-256"; }
public class EcdsaNistP256Sha3384Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha3384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA3-384"; }
public class EcdsaNistP256Sha3512Tests : SignatureAlgorithmTestBase<EcdsaNistP256Sha3512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256/SHA3-512"; }
public class EcdsaNistP256RawTests : SignatureAlgorithmTestBase<EcdsaNistP256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P256"; }