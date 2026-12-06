package com.smartvault.v3;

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
 * Algorithm-agile digital signature provider for SmartVault v3.4.0+ audit-root pinning
 * and Share 2 monotonic witness attestation.
 * <p>
 * {@link Ed25519AnchorSignerProvider} uses standard JDK 17 {@code Ed25519} (44-byte X.509
 * public key, 64-byte signature) under suite {@code 0x01}, establishing a clean drop-in
 * seam for {@code ML-DSA-65} (JDK 25 JEP 497, suite {@code 0x02}) in {@code v4.0.0}.
 */
public interface AnchorSignerProvider {

    byte algorithmSuiteId();

    String algorithmId();

    String domainTag();

    int maxPublicKeyBytes();

    int maxSignatureBytes();

    KeyPair generateSigningKeyPair() throws GeneralSecurityException;

    PublicKey decodePublicKey(byte[] x509Bytes) throws GeneralSecurityException;

    PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException;

    byte[] sign(PrivateKey signingKey, byte[] contextDomain, byte[] message)
            throws GeneralSecurityException;

    boolean verify(PublicKey verifyingKey, byte[] contextDomain, byte[] message, byte[] signature)
            throws GeneralSecurityException;

    static AnchorSignerProvider forSuite(byte suiteId) throws GeneralSecurityException {
        if (suiteId == RatchetKemProvider.SUITE_CLASSICAL_X25519_ED25519) {
            return Ed25519AnchorSignerProvider.INSTANCE;
        }
        throw new GeneralSecurityException(
                "Unsupported AnchorSigner suite ID: 0x" + Integer.toHexString(suiteId & 0xFF));
    }

    /**
     * Classical JDK 17 Ed25519 anchor signer ({@code 44}-byte X.509 pubkey, {@code 64}-byte sig).
     */
    final class Ed25519AnchorSignerProvider implements AnchorSignerProvider {

        public static final Ed25519AnchorSignerProvider INSTANCE = new Ed25519AnchorSignerProvider();

        private static final byte[] DOMAIN_BYTES =
                "SV340-SIGN-ED25519".getBytes(StandardCharsets.US_ASCII);

        private Ed25519AnchorSignerProvider() {}

        @Override
        public byte algorithmSuiteId() {
            return RatchetKemProvider.SUITE_CLASSICAL_X25519_ED25519;
        }

        @Override
        public String algorithmId() {
            return "SV-SIG-ED25519-V1";
        }

        @Override
        public String domainTag() {
            return "SV340-SIGN-ED25519";
        }

        @Override
        public int maxPublicKeyBytes() {
            return 44;
        }

        @Override
        public int maxSignatureBytes() {
            return 64;
        }

        @Override
        public KeyPair generateSigningKeyPair() throws GeneralSecurityException {
            return KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        }

        @Override
        public PublicKey decodePublicKey(byte[] x509Bytes) throws GeneralSecurityException {
            if (x509Bytes == null || x509Bytes.length == 0) {
                throw new GeneralSecurityException("Empty Ed25519 public key");
            }
            return KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(x509Bytes));
        }

        @Override
        public PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException {
            if (pkcs8Bytes == null || pkcs8Bytes.length == 0) {
                throw new GeneralSecurityException("Empty Ed25519 private key");
            }
            return KeyFactory.getInstance("Ed25519").generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
        }

        @Override
        public byte[] sign(PrivateKey signingKey, byte[] contextDomain, byte[] message)
                throws GeneralSecurityException {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(signingKey);
            sig.update(buildDomainInput(contextDomain, message));
            return sig.sign();
        }

        @Override
        public boolean verify(
                PublicKey verifyingKey,
                byte[] contextDomain,
                byte[] message,
                byte[] signature
        ) throws GeneralSecurityException {
            if (signature == null || signature.length == 0) {
                return false;
            }
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(verifyingKey);
            sig.update(buildDomainInput(contextDomain, message));
            return sig.verify(signature);
        }

        private static byte[] buildDomainInput(byte[] contextDomain, byte[] message) {
            byte[] ctx = (contextDomain == null) ? new byte[0] : contextDomain;
            byte[] msg = (message == null) ? new byte[0] : message;
            ByteBuffer buf = ByteBuffer.allocate(
                    DOMAIN_BYTES.length + 4 + ctx.length + 4 + msg.length);
            buf.put(DOMAIN_BYTES);
            buf.putInt(ctx.length);
            buf.put(ctx);
            buf.putInt(msg.length);
            buf.put(msg);
            return buf.array();
        }
    }
}
