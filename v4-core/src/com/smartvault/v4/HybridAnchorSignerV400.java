package com.smartvault.v4;

import com.smartvault.v2.VaultStorage;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;

/**
 * Hybrid {@code Ed25519 + ML-DSA-65} signature provider for SmartVault v4.0.0 (suite {@code 0x02}).
 * <p>
 * Dual-signs the owner-pinned audit root ({@code SHA-256(sealed_k0)}) and the external Share-2
 * monotonic rollback witness. Verification requires BOTH signatures to pass without short-circuiting.
 */
public final class HybridAnchorSignerV400 {

    public static final byte SUITE_HYBRID_PQC_V400 = 0x02;
    public static final String ALGORITHM_ID = "SV-SIG-ED25519-MLDSA65-V1";
    public static final String DOMAIN_TAG = "SV400-SIG-HYBRID";

    public static final int ED25519_PUB_BYTES = 44;
    public static final int ED25519_PRIV_BYTES = 48;
    public static final int ED25519_SIG_BYTES = 64;

    public static final int MLDSA65_PUB_BYTES = 1974;
    public static final int MLDSA65_PRIV_BYTES = 54;
    public static final int MLDSA65_SIG_BYTES = 3309;

    private static final byte[] DOMAIN_BYTES =
            "SV400-SIG-ED25519-MLDSA65".getBytes(StandardCharsets.US_ASCII);

    public static final HybridAnchorSignerV400 INSTANCE = new HybridAnchorSignerV400();

    public record HybridPublicKey(byte[] ed25519X509, byte[] mlDsaX509) {
        public HybridPublicKey {
            if (ed25519X509 == null || ed25519X509.length != ED25519_PUB_BYTES) {
                throw new IllegalArgumentException("Expected " + ED25519_PUB_BYTES + "-byte Ed25519 public key");
            }
            if (mlDsaX509 == null || mlDsaX509.length != MLDSA65_PUB_BYTES) {
                throw new IllegalArgumentException("Expected " + MLDSA65_PUB_BYTES + "-byte ML-DSA-65 public key");
            }
        }
    }

    public record HybridPrivateKey(byte[] ed25519Pkcs8, byte[] mlDsaPkcs8) {
        public void wipe() {
            VaultStorage.wipe(ed25519Pkcs8);
            VaultStorage.wipe(mlDsaPkcs8);
        }
    }

    public record HybridKeyPair(HybridPublicKey publicKey, HybridPrivateKey privateKey) {}

    public record HybridSignature(byte[] ed25519Sig, byte[] mlDsaSig) {
        public HybridSignature {
            if (ed25519Sig == null || ed25519Sig.length != ED25519_SIG_BYTES) {
                throw new IllegalArgumentException("Expected " + ED25519_SIG_BYTES + "-byte Ed25519 signature");
            }
            if (mlDsaSig == null || mlDsaSig.length != MLDSA65_SIG_BYTES) {
                throw new IllegalArgumentException("Expected " + MLDSA65_SIG_BYTES + "-byte ML-DSA-65 signature");
            }
        }
    }

    private HybridAnchorSignerV400() {}

    public HybridKeyPair generateSigningKeyPair() throws GeneralSecurityException {
        KeyPair edKp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        KeyPair dsaKp = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
        try {
            HybridPublicKey pub = new HybridPublicKey(edKp.getPublic().getEncoded(), dsaKp.getPublic().getEncoded());
            HybridPrivateKey priv = new HybridPrivateKey(edKp.getPrivate().getEncoded(), dsaKp.getPrivate().getEncoded());
            return new HybridKeyPair(pub, priv);
        } finally {
            VaultStorage.tryDestroy(edKp.getPrivate());
            VaultStorage.tryDestroy(dsaKp.getPrivate());
        }
    }

    public HybridSignature sign(HybridPrivateKey signingKey, byte[] contextDomain, byte[] message)
            throws GeneralSecurityException {
        byte[] input = buildDomainInput(contextDomain, message);
        PrivateKey edPriv = KeyFactory.getInstance("Ed25519")
                .generatePrivate(new PKCS8EncodedKeySpec(signingKey.ed25519Pkcs8()));
        PrivateKey dsaPriv = KeyFactory.getInstance("ML-DSA-65")
                .generatePrivate(new PKCS8EncodedKeySpec(signingKey.mlDsaPkcs8()));
        try {
            Signature edSig = Signature.getInstance("Ed25519");
            edSig.initSign(edPriv);
            edSig.update(input);
            byte[] s1 = edSig.sign();

            Signature dsaSig = Signature.getInstance("ML-DSA-65");
            dsaSig.initSign(dsaPriv);
            dsaSig.update(input);
            byte[] s2 = dsaSig.sign();

            return new HybridSignature(s1, s2);
        } finally {
            VaultStorage.tryDestroy(edPriv);
            VaultStorage.tryDestroy(dsaPriv);
            VaultStorage.wipe(input);
        }
    }

    /**
     * Verifies BOTH {@code Ed25519} and {@code ML-DSA-65} signatures without short-circuiting.
     */
    public boolean verify(
            HybridPublicKey verifyingKey,
            byte[] contextDomain,
            byte[] message,
            HybridSignature signature
    ) throws GeneralSecurityException {
        if (verifyingKey == null || signature == null) {
            return false;
        }
        byte[] input = buildDomainInput(contextDomain, message);
        try {
            PublicKey edPub = KeyFactory.getInstance("Ed25519")
                    .generatePublic(new X509EncodedKeySpec(verifyingKey.ed25519X509()));
            PublicKey dsaPub = KeyFactory.getInstance("ML-DSA-65")
                    .generatePublic(new X509EncodedKeySpec(verifyingKey.mlDsaX509()));

            boolean edOk;
            try {
                Signature edVer = Signature.getInstance("Ed25519");
                edVer.initVerify(edPub);
                edVer.update(input);
                edOk = edVer.verify(signature.ed25519Sig());
            } catch (java.security.SignatureException ex) {
                edOk = false;
            }

            boolean dsaOk;
            try {
                Signature dsaVer = Signature.getInstance("ML-DSA-65");
                dsaVer.initVerify(dsaPub);
                dsaVer.update(input);
                dsaOk = dsaVer.verify(signature.mlDsaSig());
            } catch (java.security.SignatureException ex) {
                dsaOk = false;
            }

            return edOk && dsaOk;
        } finally {
            VaultStorage.wipe(input);
        }
    }

    private static byte[] buildDomainInput(byte[] contextDomain, byte[] message) {
        byte[] ctx = (contextDomain == null) ? new byte[0] : contextDomain;
        byte[] msg = (message == null) ? new byte[0] : message;
        ByteBuffer buf = ByteBuffer.allocate(DOMAIN_BYTES.length + 4 + ctx.length + 4 + msg.length);
        buf.put(DOMAIN_BYTES);
        buf.putInt(ctx.length);
        buf.put(ctx);
        buf.putInt(msg.length);
        buf.put(msg);
        return buf.array();
    }
}
