using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaBrainpoolP256Sha256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA-256"; }
public class EcdsaBrainpoolP256Sha384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA-384"; }
public class EcdsaBrainpoolP256Sha512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA-512"; }
public class EcdsaBrainpoolP256Sha3256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha3256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA3-256"; }
public class EcdsaBrainpoolP256Sha3384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha3384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA3-384"; }
public class EcdsaBrainpoolP256Sha3512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256Sha3512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256/SHA3-512"; }
public class EcdsaBrainpoolP256RawTests : SignatureAlgorithmTestBase<EcdsaBrainpoolP256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P256"; }