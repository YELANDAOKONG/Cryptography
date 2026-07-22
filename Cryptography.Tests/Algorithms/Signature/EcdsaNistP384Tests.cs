using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaNistP384Sha256Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA-256"; }
public class EcdsaNistP384Sha384Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA-384"; }
public class EcdsaNistP384Sha512Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA-512"; }
public class EcdsaNistP384Sha3256Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha3256> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA3-256"; }
public class EcdsaNistP384Sha3384Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha3384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA3-384"; }
public class EcdsaNistP384Sha3512Tests : SignatureAlgorithmTestBase<EcdsaNistP384Sha3512> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384/SHA3-512"; }
public class EcdsaNistP384RawTests : SignatureAlgorithmTestBase<EcdsaNistP384> { protected override string ExpectedIdentifier => "ECDSA-NIST-P384"; }