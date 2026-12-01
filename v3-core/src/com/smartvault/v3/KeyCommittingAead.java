package com.smartvault.v3;

import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.List;

/**
 * CMT-4 style Key-Committing AEAD for SmartVault v3.1.0 file slots.
 * <p>
 * Eliminates standard AES-GCM's non-key-committing ambiguity by deriving independent
 * encryption and commitment subkeys via HMAC-SHA256, binding the slot index and
 * SHA-256 filename hash into a SHA3-256 key commitment tag {@code C_key}, and
 * verifying {@code C_key} in constant time before attempting AES-GCM decryption.
 * <p>
 * Binary layout:
 * {@code "SV31SLOT" (8B) || N (12B) || C_key (32B) || gcmCiphertextWithTag}.
 */
public final class KeyCommittingAead {

    public static final byte[] SLOT_MAGIC = "SV31SLOT".getBytes(StandardCharsets.US_ASCII);
    public static final int NONCE_BYTES = 12;
    public static final int COMMITMENT_BYTES = 32;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_TAG_BYTES = 16;
    public static final int HEADER_BYTES = SLOT_MAGIC.length + NONCE_BYTES + COMMITMENT_BYTES; // 52 bytes

    private static final byte[] ENC_DOMAIN = "SV31-ENC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] CMT_DOMAIN = "SV31-CMT".getBytes(StandardCharsets.US_ASCII);

    public record SealedSlot(byte[] envelope, byte[] keyCommitment) {}

    private KeyCommittingAead() {
    }

    /**
     * Computes SHA-256 of the slot's filename (UTF-8).
     */
    public static byte[] hashFilename(Path filePath) throws NoSuchAlgorithmException {
        String name = (filePath != null && filePath.getFileName() != null)
                ? filePath.getFileName().toString()
                : String.valueOf(filePath);
        return MessageDigest.getInstance("SHA-256").digest(name.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Encrypts {@code plaintext} into an authenticated, key-committing slot envelope.
     */
    public static SealedSlot encryptSlot(
            byte[] slotKey,
            int slotIndex,
            byte[] filenameHash,
            byte[] plaintext
    ) throws GeneralSecurityException {
        if (slotKey == null || slotKey.length != 32) {
            throw new IllegalArgumentException("slotKey must be 32 bytes");
        }
        if (filenameHash == null || filenameHash.length != 32) {
            throw new IllegalArgumentException("filenameHash must be 32 bytes");
        }

        byte[] nonce = new byte[NONCE_BYTES];
        VaultStorage.fillRandomBytes(nonce);
        byte[] idxBe = intToBeBytes(slotIndex);

        byte[] kEnc = null;
        byte[] kCmt = null;
        byte[] cKey = null;
        byte[] aad = null;
        byte[] ciphertext = null;
        try {
            kEnc = deriveSubkey(slotKey, ENC_DOMAIN, nonce, idxBe);
            kCmt = deriveSubkey(slotKey, CMT_DOMAIN, nonce, idxBe);
            cKey = computeKeyCommitment(kCmt, nonce, idxBe, filenameHash);
            aad = buildAad(cKey, idxBe, filenameHash);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(kEnc, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            ciphertext = cipher.doFinal(plaintext);

            ByteArrayOutputStream out = new ByteArrayOutputStream(HEADER_BYTES + ciphertext.length);
            out.writeBytes(SLOT_MAGIC);
            out.writeBytes(nonce);
            out.writeBytes(cKey);
            out.writeBytes(ciphertext);
            return new SealedSlot(out.toByteArray(), Arrays.copyOf(cKey, cKey.length));
        } finally {
            VaultStorage.wipe(nonce);
            VaultStorage.wipe(kEnc);
            VaultStorage.wipe(kCmt);
            VaultStorage.wipe(cKey);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(ciphertext);
        }
    }

    /**
     * Verifies {@code C_key} in constant time before decrypting the slot with AES-256-GCM.
     */
    public static byte[] decryptSlot(
            byte[] slotKey,
            int slotIndex,
            byte[] filenameHash,
            byte[] envelope
    ) throws GeneralSecurityException {
        if (slotKey == null || slotKey.length != 32) {
            throw new IllegalArgumentException("slotKey must be 32 bytes");
        }
        if (filenameHash == null || filenameHash.length != 32) {
            throw new IllegalArgumentException("filenameHash must be 32 bytes");
        }
        if (envelope == null || envelope.length < HEADER_BYTES + GCM_TAG_BYTES) {
            throw new AEADBadTagException("Truncated or invalid slot envelope");
        }
        for (int i = 0; i < SLOT_MAGIC.length; i++) {
            if (envelope[i] != SLOT_MAGIC[i]) {
                throw new AEADBadTagException("Invalid slot magic header");
            }
        }

        byte[] nonce = Arrays.copyOfRange(envelope, SLOT_MAGIC.length, SLOT_MAGIC.length + NONCE_BYTES);
        byte[] storedCKey = Arrays.copyOfRange(envelope, SLOT_MAGIC.length + NONCE_BYTES, HEADER_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(envelope, HEADER_BYTES, envelope.length);
        byte[] idxBe = intToBeBytes(slotIndex);

        byte[] kEnc = null;
        byte[] kCmt = null;
        byte[] expectedCKey = null;
        byte[] aad = null;
        try {
            kCmt = deriveSubkey(slotKey, CMT_DOMAIN, nonce, idxBe);
            expectedCKey = computeKeyCommitment(kCmt, nonce, idxBe, filenameHash);

            // Constant-time commitment check before invoking AES-GCM decryption
            if (!MessageDigest.isEqual(storedCKey, expectedCKey)) {
                throw new AEADBadTagException("Key commitment verification failed");
            }

            kEnc = deriveSubkey(slotKey, ENC_DOMAIN, nonce, idxBe);
            aad = buildAad(expectedCKey, idxBe, filenameHash);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE,
                    new SecretKeySpec(kEnc, "AES"), new GCMParameterSpec(GCM_TAG_BITS, nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(ciphertext);
        } finally {
            VaultStorage.wipe(nonce);
            VaultStorage.wipe(storedCKey);
            VaultStorage.wipe(ciphertext);
            VaultStorage.wipe(kEnc);
            VaultStorage.wipe(kCmt);
            VaultStorage.wipe(expectedCKey);
            VaultStorage.wipe(aad);
        }
    }

    /**
     * Extracts the 32-byte key commitment tag {@code C_key} from a valid slot envelope.
     */
    public static byte[] extractSlotCommitment(byte[] envelope) throws GeneralSecurityException {
        if (envelope == null || envelope.length < HEADER_BYTES + GCM_TAG_BYTES) {
            throw new AEADBadTagException("Truncated slot envelope");
        }
        for (int i = 0; i < SLOT_MAGIC.length; i++) {
            if (envelope[i] != SLOT_MAGIC[i]) {
                throw new AEADBadTagException("Invalid slot magic header");
            }
        }
        return Arrays.copyOfRange(envelope, SLOT_MAGIC.length + NONCE_BYTES, HEADER_BYTES);
    }

    /**
     * Computes a SHA3-256 batch commitment over an ordered list of slot key commitments.
     */
    public static byte[] computeBatchCommitment(List<byte[]> slotCommitments)
            throws NoSuchAlgorithmException {
        MessageDigest sha3 = MessageDigest.getInstance("SHA3-256");
        sha3.update(intToBeBytes(slotCommitments.size()));
        for (byte[] c : slotCommitments) {
            sha3.update(intToBeBytes(c.length));
            sha3.update(c);
        }
        return sha3.digest();
    }

    /**
     * Computes the exact plaintext byte size enclosed by a {@code SV31SLOT} envelope on disk.
     */
    public static long plaintextSizeFromSlotSize(long encryptedSlotBytes) {
        long overhead = HEADER_BYTES + GCM_TAG_BYTES;
        return Math.max(0L, encryptedSlotBytes - overhead);
    }

    private static byte[] deriveSubkey(byte[] slotKey, byte[] domain, byte[] nonce, byte[] idxBe)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(slotKey, "HmacSHA256"));
        mac.update(domain);
        mac.update(nonce);
        mac.update(idxBe);
        return mac.doFinal();
    }

    private static byte[] computeKeyCommitment(
            byte[] kCmt, byte[] nonce, byte[] idxBe, byte[] filenameHash
    ) throws NoSuchAlgorithmException {
        MessageDigest sha3 = MessageDigest.getInstance("SHA3-256");
        sha3.update(kCmt);
        sha3.update(nonce);
        sha3.update(idxBe);
        sha3.update(filenameHash);
        return sha3.digest();
    }

    private static byte[] buildAad(byte[] cKey, byte[] idxBe, byte[] filenameHash) {
        byte[] aad = new byte[cKey.length + idxBe.length + filenameHash.length];
        System.arraycopy(cKey, 0, aad, 0, cKey.length);
        System.arraycopy(idxBe, 0, aad, cKey.length, idxBe.length);
        System.arraycopy(filenameHash, 0, aad, cKey.length + idxBe.length, filenameHash.length);
        return aad;
    }

    private static byte[] intToBeBytes(int val) {
        return new byte[]{
                (byte) (val >>> 24),
                (byte) (val >>> 16),
                (byte) (val >>> 8),
                (byte) val
        };
    }
}
