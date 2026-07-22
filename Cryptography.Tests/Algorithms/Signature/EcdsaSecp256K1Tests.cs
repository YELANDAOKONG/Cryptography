using Cryptography.Algorithms.Signature;
using Cryptography.Tests.Algorithms.Signature.Base;

namespace Cryptography.Tests.Algorithms.Signature;

public class EcdsaSecp256K1Sha256Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha256> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA-256"; }
public class EcdsaSecp256K1Sha384Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha384> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA-384"; }
public class EcdsaSecp256K1Sha512Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha512> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA-512"; }
public class EcdsaSecp256K1Sha3256Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha3256> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA3-256"; }
public class EcdsaSecp256K1Sha3384Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha3384> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA3-384"; }
public class EcdsaSecp256K1Sha3512Tests : SignatureAlgorithmTestBase<EcdsaSecp256K1Sha3512> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1/SHA3-512"; }
public class EcdsaSecp256K1RawTests : SignatureAlgorithmTestBase<EcdsaSecp256K1> { protected override string ExpectedIdentifier => "ECDSA-SECP256K1"; }