package com.smartvault.v3;

import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.List;

/**
 * Algorithm-agile Key Encapsulation / Ratchet KEM provider for SmartVault v3.4.0+.
 * <p>
 * Abstracts owner key encapsulation (audit root sealing, shield challenge derivation, and
 * shift-suffix recovery) so {@code v3.4.0}'s classical {@code X25519} implementation
 * ({@link X25519RatchetKemProvider}, suite {@code 0x01}) can be swapped cleanly for a hybrid
 * {@code X25519 + ML-KEM-768} provider (suite {@code 0x02}, JDK 25 JEP 496) in {@code v4.0.0}.
 */
public interface RatchetKemProvider {

    byte SUITE_CLASSICAL_X25519_ED25519 = 0x01;
    byte SUITE_HYBRID_PQC_RESERVED = 0x02;

    String SHIFT_ALPHABET = VaultStorage.SHIFT_ALPHABET;

    record EncapsulatedSecret(byte[] ephemeralPublicKey, byte[] sharedSecret) {
        public void wipe() {
            VaultStorage.wipe(ephemeralPublicKey);
            VaultStorage.wipe(sharedSecret);
        }
    }

    byte algorithmSuiteId();

    String algorithmId();

    String domainTag();

    int maxPublicKeyBytes();

    KeyPair generateOwnerKeyPair() throws GeneralSecurityException;

    PublicKey decodePublicKey(byte[] x509Bytes) throws GeneralSecurityException;

    PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException;

    EncapsulatedSecret encapsulate(PublicKey recipientPublicKey) throws GeneralSecurityException;

    byte[] decapsulate(PrivateKey recipientPrivateKey, byte[] ephemeralPublicKey)
            throws GeneralSecurityException;

    char deriveShiftChar(PrivateKey priv, PublicKey pub) throws GeneralSecurityException;

    String computeShiftSuffix(byte[] ownerPrivPkcs8Bytes, List<byte[]> challengePubKeys)
            throws GeneralSecurityException;

    byte[] sealSecretForOwner(
            byte[] secret32,
            PublicKey ownerPublicKey,
            byte[] contextSalt,
            byte[] contextAad
    ) throws IOException, GeneralSecurityException;

    byte[] unsealSecretForOwner(
            byte[] sealedBlob,
            PrivateKey ownerPrivateKey,
            byte[] contextSalt,
            byte[] contextAad
    ) throws IOException, GeneralSecurityException;

    static RatchetKemProvider forSuite(byte suiteId) throws GeneralSecurityException {
        if (suiteId == SUITE_CLASSICAL_X25519_ED25519) {
            return X25519RatchetKemProvider.INSTANCE;
        }
        throw new GeneralSecurityException("Unsupported KEM suite ID: 0x" + Integer.toHexString(suiteId & 0xFF));
    }

    /**
     * Classical JDK 17 X25519 KEM provider ({@code suiteId = 0x01}).
     */
    final class X25519RatchetKemProvider implements RatchetKemProvider {

        public static final X25519RatchetKemProvider INSTANCE = new X25519RatchetKemProvider();

        private static final byte[] SEAL_MAGIC = "SV340KEM".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] SEAL_INFO = "SV340-KEM-X25519-SEAL".getBytes(StandardCharsets.US_ASCII);
        private static final byte[] DOMAIN_BYTES = "SV340-KEM-X25519".getBytes(StandardCharsets.US_ASCII);
        private static final int GCM_IV_BYTES = 12;
        private static final int GCM_TAG_BITS = 128;

        private X25519RatchetKemProvider() {}

        @Override
        public byte algorithmSuiteId() {
            return SUITE_CLASSICAL_X25519_ED25519;
        }

        @Override
        public String algorithmId() {
            return "SV-KEM-X25519-V1";
        }

        @Override
        public String domainTag() {
            return "SV340-KEM-X25519";
        }

        @Override
        public int maxPublicKeyBytes() {
            return 62;
        }

        @Override
        public KeyPair generateOwnerKeyPair() throws GeneralSecurityException {
            return KeyPairGenerator.getInstance("X25519").generateKeyPair();
        }

        @Override
        public PublicKey decodePublicKey(byte[] x509Bytes) throws GeneralSecurityException {
            if (x509Bytes == null || x509Bytes.length == 0) {
                throw new GeneralSecurityException("Empty X25519 public key");
            }
            return KeyFactory.getInstance("X25519").generatePublic(new X509EncodedKeySpec(x509Bytes));
        }

        @Override
        public PrivateKey decodePrivateKey(byte[] pkcs8Bytes) throws GeneralSecurityException {
            if (pkcs8Bytes == null || pkcs8Bytes.length == 0) {
                throw new GeneralSecurityException("Empty X25519 private key");
            }
            return KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(pkcs8Bytes));
        }

        @Override
        public EncapsulatedSecret encapsulate(PublicKey recipientPublicKey)
                throws GeneralSecurityException {
            KeyPair ephKp = KeyPairGenerator.getInstance("X25519").generateKeyPair();
            byte[] ephPub = ephKp.getPublic().getEncoded();
            byte[] shared = null;
            try {
                KeyAgreement ka = KeyAgreement.getInstance("X25519");
                ka.init(ephKp.getPrivate());
                ka.doPhase(recipientPublicKey, true);
                shared = ka.generateSecret();
                return new EncapsulatedSecret(ephPub, shared);
            } finally {
                VaultStorage.tryDestroy(ephKp.getPrivate());
            }
        }

        @Override
        public byte[] decapsulate(PrivateKey recipientPrivateKey, byte[] ephemeralPublicKey)
                throws GeneralSecurityException {
            PublicKey ephPub = decodePublicKey(ephemeralPublicKey);
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(recipientPrivateKey);
            ka.doPhase(ephPub, true);
            return ka.generateSecret();
        }

        @Override
        public char deriveShiftChar(PrivateKey priv, PublicKey pub) throws GeneralSecurityException {
            byte[] sharedSecret = null;
            byte[] digest = null;
            try {
                KeyAgreement ka = KeyAgreement.getInstance("X25519");
                ka.init(priv);
                ka.doPhase(pub, true);
                sharedSecret = ka.generateSecret();
                MessageDigest sha = MessageDigest.getInstance("SHA-256");
                sha.update(DOMAIN_BYTES);
                sha.update(sharedSecret);
                digest = sha.digest();
                return SHIFT_ALPHABET.charAt(Byte.toUnsignedInt(digest[0]) % SHIFT_ALPHABET.length());
            } finally {
                VaultStorage.wipe(sharedSecret);
                VaultStorage.wipe(digest);
            }
        }

        @Override
        public String computeShiftSuffix(byte[] ownerPrivPkcs8Bytes, List<byte[]> challengePubKeys)
                throws GeneralSecurityException {
            PrivateKey ownerPriv = decodePrivateKey(ownerPrivPkcs8Bytes);
            try {
                StringBuilder suffix = new StringBuilder(challengePubKeys.size());
                for (byte[] ephPubBytes : challengePubKeys) {
                    PublicKey ephPub = decodePublicKey(ephPubBytes);
                    suffix.append(deriveShiftChar(ownerPriv, ephPub));
                }
                return suffix.toString();
            } finally {
                VaultStorage.tryDestroy(ownerPriv);
            }
        }

        @Override
        public byte[] sealSecretForOwner(
                byte[] secret32,
                PublicKey ownerPublicKey,
                byte[] contextSalt,
                byte[] contextAad
        ) throws IOException, GeneralSecurityException {
            EncapsulatedSecret enc = encapsulate(ownerPublicKey);
            byte[] aesKey = null;
            byte[] iv = new byte[GCM_IV_BYTES];
            byte[] aad = null;
            byte[] ciphertext = null;
            try {
                aesKey = PepperedBloomFilter.hkdf(enc.sharedSecret(), contextSalt, SEAL_INFO);
                VaultStorage.fillRandomBytes(iv);
                aad = concat(DOMAIN_BYTES, contextAad, enc.ephemeralPublicKey());

                SecretKey key = new SecretKeySpec(aesKey, "AES");
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
                cipher.updateAAD(aad);
                ciphertext = cipher.doFinal(secret32);

                ByteArrayOutputStream baos = new ByteArrayOutputStream();
                try (DataOutputStream out = new DataOutputStream(baos)) {
                    out.write(SEAL_MAGIC);
                    out.writeByte(algorithmSuiteId());
                    out.writeShort(enc.ephemeralPublicKey().length);
                    out.write(enc.ephemeralPublicKey());
                    out.write(iv);
                    out.writeShort(ciphertext.length);
                    out.write(ciphertext);
                }
                return baos.toByteArray();
            } finally {
                enc.wipe();
                VaultStorage.wipe(aesKey);
                VaultStorage.wipe(iv);
                VaultStorage.wipe(aad);
                VaultStorage.wipe(ciphertext);
            }
        }

        @Override
        public byte[] unsealSecretForOwner(
                byte[] sealedBlob,
                PrivateKey ownerPrivateKey,
                byte[] contextSalt,
                byte[] contextAad
        ) throws IOException, GeneralSecurityException {
            byte[] ephPubBytes = null;
            byte[] iv = null;
            byte[] ciphertext = null;
            byte[] sharedSecret = null;
            byte[] aesKey = null;
            byte[] aad = null;
            try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(sealedBlob))) {
                byte[] magic = new byte[SEAL_MAGIC.length];
                in.readFully(magic);
                if (!Arrays.equals(SEAL_MAGIC, magic)) {
                    throw new GeneralSecurityException("Invalid sealed KEM blob magic");
                }
                byte suite = in.readByte();
                if (suite != algorithmSuiteId()) {
                    throw new GeneralSecurityException("Unexpected KEM suite ID in sealed blob: " + suite);
                }
                int ephLen = in.readUnsignedShort();
                if (ephLen <= 0 || ephLen > 512) {
                    throw new GeneralSecurityException("Invalid ephemeral KEM public key length");
                }
                ephPubBytes = new byte[ephLen];
                in.readFully(ephPubBytes);
                iv = new byte[GCM_IV_BYTES];
                in.readFully(iv);
                int ctLen = in.readUnsignedShort();
                if (ctLen < 32 + 16 || ctLen > 256) {
                    throw new GeneralSecurityException("Invalid sealed secret ciphertext length");
                }
                ciphertext = new byte[ctLen];
                in.readFully(ciphertext);
                if (in.read() != -1) {
                    throw new GeneralSecurityException("Trailing bytes in sealed KEM blob");
                }

                sharedSecret = decapsulate(ownerPrivateKey, ephPubBytes);
                aesKey = PepperedBloomFilter.hkdf(sharedSecret, contextSalt, SEAL_INFO);
                aad = concat(DOMAIN_BYTES, contextAad, ephPubBytes);

                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                        new GCMParameterSpec(GCM_TAG_BITS, iv));
                cipher.updateAAD(aad);
                return cipher.doFinal(ciphertext);
            } finally {
                VaultStorage.wipe(ephPubBytes);
                VaultStorage.wipe(iv);
                VaultStorage.wipe(ciphertext);
                VaultStorage.wipe(sharedSecret);
                VaultStorage.wipe(aesKey);
                VaultStorage.wipe(aad);
            }
        }

        private static byte[] concat(byte[] a, byte[] b, byte[] c) {
            byte[] out = new byte[a.length + b.length + c.length];
            System.arraycopy(a, 0, out, 0, a.length);
            System.arraycopy(b, 0, out, a.length, b.length);
            System.arraycopy(c, 0, out, a.length + b.length, c.length);
            return out;
        }
    }
}
