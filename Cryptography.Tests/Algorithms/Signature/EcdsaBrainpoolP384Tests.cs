using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaBrainpoolP384Sha256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA-256"; }
public class EcdsaBrainpoolP384Sha384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA-384"; }
public class EcdsaBrainpoolP384Sha512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA-512"; }
public class EcdsaBrainpoolP384Sha3256Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha3256> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA3-256"; }
public class EcdsaBrainpoolP384Sha3384Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha3384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA3-384"; }
public class EcdsaBrainpoolP384Sha3512Tests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384Sha3512> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384/SHA3-512"; }
public class EcdsaBrainpoolP384RawTests : SignatureAlgorithmTestBase<EcdsaBrainpoolP384> { protected override string ExpectedIdentifier => "ECDSA-BRAINPOOL-P384"; }