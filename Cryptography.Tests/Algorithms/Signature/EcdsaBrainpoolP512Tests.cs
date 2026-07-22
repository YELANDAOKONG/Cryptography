using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaBrainpoolP512Sha256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA-256"; }
public class EcdsaBrainpoolP512Sha384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA-384"; }
public class EcdsaBrainpoolP512Sha512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA-512"; }
public class EcdsaBrainpoolP512Sha3256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha3256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA3-256"; }
public class EcdsaBrainpoolP512Sha3384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha3384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA3-384"; }
public class EcdsaBrainpoolP512Sha3512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512Sha3512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512/SHA3-512"; }
public class EcdsaBrainpoolP512RawTests : SignatureAlgorithmTestBase<EcdsaBrainpoolP512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P512"; }