using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// Brainpool P-512 Variants

public class EcdsaBrainpoolP512Sha256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha256() : base("brainpoolP512r1", () => new Sha256Digest(), "ECDSA-BRAINPOOL-P512/SHA-256") { } }
public class EcdsaBrainpoolP512Sha384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha384() : base("brainpoolP512r1", () => new Sha384Digest(), "ECDSA-BRAINPOOL-P512/SHA-384") { } }
public class EcdsaBrainpoolP512Sha512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha512() : base("brainpoolP512r1", () => new Sha512Digest(), "ECDSA-BRAINPOOL-P512/SHA-512") { } }

public class EcdsaBrainpoolP512Sha3256 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha3256() : base("brainpoolP512r1", () => new Sha3Digest(256), "ECDSA-BRAINPOOL-P512/SHA3-256") { } }
public class EcdsaBrainpoolP512Sha3384 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha3384() : base("brainpoolP512r1", () => new Sha3Digest(384), "ECDSA-BRAINPOOL-P512/SHA3-384") { } }
public class EcdsaBrainpoolP512Sha3512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512Sha3512() : base("brainpoolP512r1", () => new Sha3Digest(512), "ECDSA-BRAINPOOL-P512/SHA3-512") { } }

public class EcdsaBrainpoolP512 : EcdsaAlgorithmBase { public EcdsaBrainpoolP512() : base("brainpoolP512r1", () => new NullDigest(), "ECDSA-BRAINPOOL-P512") { } }