using Cryptography.Algorithms.Signature.Base;
using Org.BouncyCastle.Crypto.Digests;

namespace Cryptography.Algorithms.Signature;

// PKCS1 Variants
public class Rsa2048Pkcs1Sha256 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha256() : base(2048, () => new Sha256Digest(), false, "RSA-2048-PKCS1/SHA-256") { } }
public class Rsa2048Pkcs1Sha384 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha384() : base(2048, () => new Sha384Digest(), false, "RSA-2048-PKCS1/SHA-384") { } }
public class Rsa2048Pkcs1Sha512 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha512() : base(2048, () => new Sha512Digest(), false, "RSA-2048-PKCS1/SHA-512") { } }
public class Rsa2048Pkcs1Sha3256 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha3256() : base(2048, () => new Sha3Digest(256), false, "RSA-2048-PKCS1/SHA3-256") { } }
public class Rsa2048Pkcs1Sha3384 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha3384() : base(2048, () => new Sha3Digest(384), false, "RSA-2048-PKCS1/SHA3-384") { } }
public class Rsa2048Pkcs1Sha3512 : RsaAlgorithmBase { public Rsa2048Pkcs1Sha3512() : base(2048, () => new Sha3Digest(512), false, "RSA-2048-PKCS1/SHA3-512") { } }

// PSS Variants
public class Rsa2048PssSha256 : RsaAlgorithmBase { public Rsa2048PssSha256() : base(2048, () => new Sha256Digest(), true, "RSA-2048-PSS/SHA-256") { } }
public class Rsa2048PssSha384 : RsaAlgorithmBase { public Rsa2048PssSha384() : base(2048, () => new Sha384Digest(), true, "RSA-2048-PSS/SHA-384") { } }
public class Rsa2048PssSha512 : RsaAlgorithmBase { public Rsa2048PssSha512() : base(2048, () => new Sha512Digest(), true, "RSA-2048-PSS/SHA-512") { } }
public class Rsa2048PssSha3256 : RsaAlgorithmBase { public Rsa2048PssSha3256() : base(2048, () => new Sha3Digest(256), true, "RSA-2048-PSS/SHA3-256") { } }
public class Rsa2048PssSha3384 : RsaAlgorithmBase { public Rsa2048PssSha3384() : base(2048, () => new Sha3Digest(384), true, "RSA-2048-PSS/SHA3-384") { } }
public class Rsa2048PssSha3512 : RsaAlgorithmBase { public Rsa2048PssSha3512() : base(2048, () => new Sha3Digest(512), true, "RSA-2048-PSS/SHA3-512") { } }
