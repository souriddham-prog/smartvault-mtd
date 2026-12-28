package com.smartvault.v4;

import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.KDF;
import javax.crypto.KEM;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.HKDFParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/**
 * O(1)-space Hybrid {@code X25519 + ML-KEM-768} Key Encapsulation and Forward-Secure Ratchet
 * provider for SmartVault v4.0.0 (suite {@code 0x02}).
 * <p>
 * Uses standard JDK 25 APIs ({@link KEM} with {@code ML-KEM}, {@link KDF} with
 * {@code HKDF-SHA256}, and {@link KeyAgreement} with {@code X25519}). Performs a single
 * hybrid encapsulation at setup ({@code Shield 0}):
 * <pre>
 *   IKM = ss_x25519 || ss_mlkem || ct_mlkem || pk_x25519
 *   R_0 = HKDF-SHA256(IKM, salt, "SV400-HYBRID-R0")
 * </pre>
 * Subsequent shield ratchets advance symmetrically via
 * {@code R_{t+1} = HKDF-Expand(R_t, "SV400-RATCHET" || t)}, keeping header size strictly O(1).
 */
public final class HybridKemProviderV400 {

    public static final byte SUITE_HYBRID_PQC_V400 = 0x02;
    public static final String ALGORITHM_ID = "SV-KEM-X25519-MLKEM768-V1";
    public static final String DOMAIN_TAG = "SV400-KEM-HYBRID";
    public static final String SHIFT_ALPHABET = VaultStorage.SHIFT_ALPHABET;

    public static final int X25519_PUB_BYTES = 44;
    public static final int X25519_PRIV_BYTES = 48;
    public static final int MLKEM768_PUB_BYTES = 1206;
    public static final int MLKEM768_PRIV_BYTES = 86;
    public static final int MLKEM768_CT_BYTES = 1088;
    public static final int ROOT_KEY_BYTES = 32;
    public static final int WRAPPED_RATCHET_BYTES = 60; // 12B IV + 32B CT + 16B GCM tag

    private static final byte[] DOMAIN_BYTES = DOMAIN_TAG.getBytes(StandardCharsets.US_ASCII);
    private static final byte[] R0_INFO = "SV400-HYBRID-R0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_PREFIX = "SV400-RATCHET".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHIFT_PREFIX = "SV400-SHIFT".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_MAGIC = "SV400KEM".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_INFO = "SV400-HYBRID-SEAL".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_WRAP_INFO = "SV400-RATCHET-WRAP".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_WRAP_AAD = "SV400-RATCHET-STATE".getBytes(StandardCharsets.US_ASCII);
    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    public static final HybridKemProviderV400 INSTANCE = new HybridKemProviderV400();

    public record HybridPublicKey(byte[] x25519X509, byte[] mlKemX509) {
        public HybridPublicKey {
            if (x25519X509 == null || x25519X509.length != X25519_PUB_BYTES) {
                throw new IllegalArgumentException("Expected " + X25519_PUB_BYTES + "-byte X25519 public key");
            }
            if (mlKemX509 == null || mlKemX509.length != MLKEM768_PUB_BYTES) {
                throw new IllegalArgumentException("Expected " + MLKEM768_PUB_BYTES + "-byte ML-KEM-768 public key");
            }
        }
    }

    public record HybridPrivateKey(byte[] x25519Pkcs8, byte[] mlKemPkcs8) {
        public void wipe() {
            VaultStorage.wipe(x25519Pkcs8);
            VaultStorage.wipe(mlKemPkcs8);
        }
    }

    public record HybridKeyPair(HybridPublicKey publicKey, HybridPrivateKey privateKey) {}

    public record RatchetCapsule(byte[] x25519EphPub, byte[] mlKemCiphertext) {
        public RatchetCapsule {
            if (x25519EphPub == null || x25519EphPub.length != X25519_PUB_BYTES) {
                throw new IllegalArgumentException("Expected " + X25519_PUB_BYTES + "-byte ephemeral X25519 pubkey");
            }
            if (mlKemCiphertext == null || mlKemCiphertext.length != MLKEM768_CT_BYTES) {
                throw new IllegalArgumentException("Expected " + MLKEM768_CT_BYTES + "-byte ML-KEM-768 ciphertext");
            }
        }
    }

    public record InitialRatchet(RatchetCapsule capsule, byte[] r0) {
        public void wipe() {
            VaultStorage.wipe(r0);
        }
    }

    private HybridKemProviderV400() {}

    public HybridKeyPair generateOwnerKeyPair() throws GeneralSecurityException {
        KeyPair xKp = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        KeyPair mKp = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
        try {
            HybridPublicKey pub = new HybridPublicKey(xKp.getPublic().getEncoded(), mKp.getPublic().getEncoded());
            HybridPrivateKey priv = new HybridPrivateKey(xKp.getPrivate().getEncoded(), mKp.getPrivate().getEncoded());
            return new HybridKeyPair(pub, priv);
        } finally {
            VaultStorage.tryDestroy(xKp.getPrivate());
            VaultStorage.tryDestroy(mKp.getPrivate());
        }
    }

    /**
     * Performs a single hybrid {@code X25519 + ML-KEM-768} encapsulation at setup ({@code Shield 0})
     * and derives {@code R_0 = HKDF-SHA256(ss_x25519 || ss_mlkem || ct_mlkem || pk_x25519, salt, "SV400-HYBRID-R0")}.
     */
    public InitialRatchet encapsulateInitialRatchet(HybridPublicKey ownerPub, byte[] vaultSalt)
            throws GeneralSecurityException {
        KeyPair ephX = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        PublicKey ownerXPub = KeyFactory.getInstance("X25519")
                .generatePublic(new X509EncodedKeySpec(ownerPub.x25519X509()));
        PublicKey ownerMPub = KeyFactory.getInstance("ML-KEM-768")
                .generatePublic(new X509EncodedKeySpec(ownerPub.mlKemX509()));

        byte[] pkX25519 = ephX.getPublic().getEncoded();
        byte[] ssX = null;
        byte[] ssM = null;
        byte[] ctM = null;
        byte[] ikm = null;
        SecretKey mlSecret = null;
        try {
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(ephX.getPrivate());
            ka.doPhase(ownerXPub, true);
            ssX = ka.generateSecret();

            KEM kem = KEM.getInstance("ML-KEM");
            KEM.Encapsulated enc = kem.newEncapsulator(ownerMPub).encapsulate();
            mlSecret = enc.key();
            ssM = mlSecret.getEncoded();
            ctM = enc.encapsulation();

            ikm = combineIkm(ssX, ssM, ctM, pkX25519);
            byte[] r0 = hkdfExtractAndExpand(ikm, vaultSalt, R0_INFO, ROOT_KEY_BYTES);
            return new InitialRatchet(new RatchetCapsule(pkX25519, ctM), r0);
        } finally {
            VaultStorage.tryDestroy(ephX.getPrivate());
            VaultStorage.tryDestroy(mlSecret);
            VaultStorage.wipe(ssX);
            VaultStorage.wipe(ssM);
            VaultStorage.wipe(ikm);
        }
    }

    /**
     * Decapsulates the setup capsule with the owner's hybrid private key to recover {@code R_0}.
     */
    public byte[] decapsulateInitialRatchet(
            HybridPrivateKey ownerPriv,
            RatchetCapsule capsule,
            byte[] vaultSalt
    ) throws GeneralSecurityException {
        PrivateKey xPriv = KeyFactory.getInstance("X25519")
                .generatePrivate(new PKCS8EncodedKeySpec(ownerPriv.x25519Pkcs8()));
        PrivateKey mPriv = KeyFactory.getInstance("ML-KEM-768")
                .generatePrivate(new PKCS8EncodedKeySpec(ownerPriv.mlKemPkcs8()));
        PublicKey ephXPub = KeyFactory.getInstance("X25519")
                .generatePublic(new X509EncodedKeySpec(capsule.x25519EphPub()));

        byte[] ssX = null;
        byte[] ssM = null;
        byte[] ikm = null;
        SecretKey mlSecret = null;
        try {
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(xPriv);
            ka.doPhase(ephXPub, true);
            ssX = ka.generateSecret();

            KEM kem = KEM.getInstance("ML-KEM");
            mlSecret = kem.newDecapsulator(mPriv).decapsulate(capsule.mlKemCiphertext());
            ssM = mlSecret.getEncoded();

            ikm = combineIkm(ssX, ssM, capsule.mlKemCiphertext(), capsule.x25519EphPub());
            return hkdfExtractAndExpand(ikm, vaultSalt, R0_INFO, ROOT_KEY_BYTES);
        } finally {
            VaultStorage.tryDestroy(xPriv);
            VaultStorage.tryDestroy(mPriv);
            VaultStorage.tryDestroy(mlSecret);
            VaultStorage.wipe(ssX);
            VaultStorage.wipe(ssM);
            VaultStorage.wipe(ikm);
        }
    }

    /**
     * Forward-secure O(1) ratchet step: {@code R_{t+1} = HKDF-Expand(R_t, "SV400-RATCHET" || t)}.
     */
    public byte[] ratchetNext(byte[] currentRt, int stepT) throws GeneralSecurityException {
        if (currentRt == null || currentRt.length != ROOT_KEY_BYTES) {
            throw new IllegalArgumentException("Expected 32-byte ratchet key R_t");
        }
        byte[] info = ByteBuffer.allocate(RATCHET_PREFIX.length + 4)
                .put(RATCHET_PREFIX)
                .putInt(stepT)
                .array();
        return hkdfExpandOnly(currentRt, info, ROOT_KEY_BYTES);
    }

    /**
     * Derives the deterministic shift character for shield step {@code t} from {@code R_{t+1}}.
     */
    public char deriveShiftChar(byte[] rNext, int stepT) throws GeneralSecurityException {
        byte[] info = ByteBuffer.allocate(SHIFT_PREFIX.length + 4)
                .put(SHIFT_PREFIX)
                .putInt(stepT)
                .array();
        byte[] b = hkdfExpandOnly(rNext, info, 1);
        try {
            return SHIFT_ALPHABET.charAt(Byte.toUnsignedInt(b[0]) % SHIFT_ALPHABET.length());
        } finally {
            VaultStorage.wipe(b);
        }
    }

    /**
     * Derives the per-layer AES-256-CTR key bound to pepper, salt, step index, shift char, and {@code R_{t+1}}.
     */
    public SecretKey deriveLayerAesKey(
            byte[] vaultSalt,
            byte[] pepper,
            int stepT,
            char shiftChar,
            byte[] rNext
    ) throws GeneralSecurityException {
        byte[] ikm = concat(pepper, rNext);
        byte[] info = ("SV400_HKDF_LAYER_" + stepT + "_" + shiftChar).getBytes(StandardCharsets.UTF_8);
        byte[] okm = null;
        try {
            okm = hkdfExtractAndExpand(ikm, vaultSalt, info, 32);
            return new SecretKeySpec(okm, "AES");
        } finally {
            VaultStorage.wipe(ikm);
            VaultStorage.wipe(okm);
        }
    }

    /**
     * Recovers the {@code shieldLevel}-character shift suffix from {@code R_0}.
     */
    public String computeShiftSuffix(
            HybridPrivateKey ownerPriv,
            RatchetCapsule capsule,
            byte[] vaultSalt,
            int shieldLevel
    ) throws GeneralSecurityException {
        if (shieldLevel <= 0) {
            return "";
        }
        byte[] rCurr = decapsulateInitialRatchet(ownerPriv, capsule, vaultSalt);
        try {
            StringBuilder suffix = new StringBuilder(shieldLevel);
            for (int t = 0; t < shieldLevel; t++) {
                suffix.append(deriveShiftChar(rCurr, t));
                byte[] rNext = ratchetNext(rCurr, t);
                VaultStorage.wipe(rCurr);
                rCurr = rNext;
            }
            return suffix.toString();
        } finally {
            VaultStorage.wipe(rCurr);
        }
    }

    /**
     * Encrypts the live 32-byte ratchet state {@code R_t} under {@code HKDF(pepper, salt, "SV400-RATCHET-WRAP")}.
     */
    public byte[] wrapRatchetState(byte[] pepper, byte[] salt, byte[] ratchetState)
            throws GeneralSecurityException {
        byte[] key = hkdfExtractAndExpand(pepper, salt, RATCHET_WRAP_INFO, 32);
        byte[] iv = new byte[GCM_IV_BYTES];
        VaultStorage.fillRandomBytes(iv);
        byte[] aad = concat(RATCHET_WRAP_AAD, salt);
        byte[] ct = null;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            ct = c.doFinal(ratchetState);
            return concat(iv, ct);
        } finally {
            VaultStorage.wipe(key);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(ct);
        }
    }

    public byte[] unwrapRatchetState(byte[] pepper, byte[] salt, byte[] wrapped)
            throws GeneralSecurityException {
        if (wrapped == null || wrapped.length != WRAPPED_RATCHET_BYTES) {
            throw new GeneralSecurityException("Invalid wrapped ratchet state length");
        }
        byte[] key = hkdfExtractAndExpand(pepper, salt, RATCHET_WRAP_INFO, 32);
        byte[] iv = Arrays.copyOfRange(wrapped, 0, GCM_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(wrapped, GCM_IV_BYTES, wrapped.length);
        byte[] aad = concat(RATCHET_WRAP_AAD, salt);
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            return c.doFinal(ct);
        } finally {
            VaultStorage.wipe(key);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
            VaultStorage.wipe(aad);
        }
    }

    /**
     * Seals a 32-byte secret (e.g., audit root {@code k_0}) to the owner's hybrid public key
     * using {@code X25519 + ML-KEM-768 + HKDF-SHA256 + AES-256-GCM}.
     */
    public byte[] sealSecretForOwner(
            byte[] secret32,
            HybridPublicKey ownerPub,
            byte[] contextSalt,
            byte[] contextAad
    ) throws IOException, GeneralSecurityException {
        InitialRatchet enc = encapsulateInitialRatchet(ownerPub, contextSalt);
        byte[] aesKey = null;
        byte[] iv = new byte[GCM_IV_BYTES];
        byte[] aad = null;
        byte[] ct = null;
        try {
            aesKey = hkdfExpandOnly(enc.r0(), SEAL_INFO, 32);
            VaultStorage.fillRandomBytes(iv);
            aad = concat(concat(DOMAIN_BYTES, contextAad),
                    concat(enc.capsule().x25519EphPub(), enc.capsule().mlKemCiphertext()));

            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            ct = c.doFinal(secret32);

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream o = new DataOutputStream(baos)) {
                o.write(SEAL_MAGIC);
                o.writeByte(SUITE_HYBRID_PQC_V400);
                o.write(enc.capsule().x25519EphPub());
                o.write(enc.capsule().mlKemCiphertext());
                o.write(iv);
                o.writeShort(ct.length);
                o.write(ct);
            }
            return baos.toByteArray();
        } finally {
            enc.wipe();
            VaultStorage.wipe(aesKey);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(ct);
        }
    }

    public byte[] unsealSecretForOwner(
            byte[] sealedBlob,
            HybridPrivateKey ownerPriv,
            byte[] contextSalt,
            byte[] contextAad
    ) throws IOException, GeneralSecurityException {
        byte[] ephX = null;
        byte[] ctM = null;
        byte[] iv = null;
        byte[] ct = null;
        byte[] r0 = null;
        byte[] aesKey = null;
        byte[] aad = null;
        try (DataInputStream i = new DataInputStream(new ByteArrayInputStream(sealedBlob))) {
            byte[] magic = new byte[SEAL_MAGIC.length];
            i.readFully(magic);
            if (!Arrays.equals(SEAL_MAGIC, magic)) {
                throw new GeneralSecurityException("Invalid sealed hybrid KEM magic");
            }
            byte suite = i.readByte();
            if (suite != SUITE_HYBRID_PQC_V400) {
                throw new GeneralSecurityException("Unexpected KEM suite ID: 0x" + Integer.toHexString(suite & 0xFF));
            }
            ephX = new byte[X25519_PUB_BYTES];
            i.readFully(ephX);
            ctM = new byte[MLKEM768_CT_BYTES];
            i.readFully(ctM);
            iv = new byte[GCM_IV_BYTES];
            i.readFully(iv);
            int ctLen = i.readUnsignedShort();
            if (ctLen < 32 + 16 || ctLen > 256) {
                throw new GeneralSecurityException("Invalid sealed ciphertext length");
            }
            ct = new byte[ctLen];
            i.readFully(ct);
            if (i.read() != -1) {
                throw new GeneralSecurityException("Trailing bytes in sealed hybrid KEM blob");
            }

            RatchetCapsule capsule = new RatchetCapsule(ephX, ctM);
            r0 = decapsulateInitialRatchet(ownerPriv, capsule, contextSalt);
            aesKey = hkdfExpandOnly(r0, SEAL_INFO, 32);
            aad = concat(concat(DOMAIN_BYTES, contextAad), concat(ephX, ctM));

            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            return c.doFinal(ct);
        } finally {
            VaultStorage.wipe(ephX);
            VaultStorage.wipe(ctM);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
            VaultStorage.wipe(r0);
            VaultStorage.wipe(aesKey);
            VaultStorage.wipe(aad);
        }
    }

    public static byte[] hkdfExtractAndExpand(byte[] ikm, byte[] salt, byte[] info, int outLen)
            throws GeneralSecurityException {
        KDF kdf = KDF.getInstance("HKDF-SHA256");
        HKDFParameterSpec spec = HKDFParameterSpec.ofExtract()
                .addIKM(ikm)
                .addSalt((salt == null || salt.length == 0) ? new byte[32] : salt)
                .thenExpand(info, outLen);
        return kdf.deriveData(spec);
    }

    public static byte[] hkdfExpandOnly(byte[] prk, byte[] info, int outLen)
            throws GeneralSecurityException {
        KDF kdf = KDF.getInstance("HKDF-SHA256");
        SecretKey prkKey = new SecretKeySpec(prk, "HKDF-SHA256");
        HKDFParameterSpec spec = HKDFParameterSpec.expandOnly(prkKey, info, outLen);
        try {
            return kdf.deriveData(spec);
        } finally {
            VaultStorage.tryDestroy(prkKey);
        }
    }

    private static byte[] combineIkm(byte[] ssX, byte[] ssM, byte[] ctM, byte[] pkX) {
        ByteBuffer bb = ByteBuffer.allocate(ssX.length + ssM.length + ctM.length + pkX.length);
        bb.put(ssX);
        bb.put(ssM);
        bb.put(ctM);
        bb.put(pkX);
        return bb.array();
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
}
