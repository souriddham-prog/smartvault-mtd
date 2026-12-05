package com.smartvault.v3;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Pepper-bound positional Bloom sketch. The fixed-size AEAD blob gives computational
 * indistinguishability to disk-only observers under AES-GCM/HKDF assumptions; it does
 * not provide information-theoretic zero mutual information.
 */
public final class PepperedBloomFilter {
    public static final int FILTER_BYTES = 32;
    public static final int BLOB_BYTES = 60;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BYTES = 16;
    private static final byte[] KEY_INFO = "SV33-BLOOM-KEY".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ENC_INFO = "SV33-BLOOM-ENC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] AAD_DOMAIN = "SV33-BLOOM-V1".getBytes(StandardCharsets.US_ASCII);

    private PepperedBloomFilter() {}

    public static byte[] encode(char[] password, byte[] pepper, byte[] salt) throws GeneralSecurityException {
        requireInputs(pepper, salt);
        byte[] key = hkdf(pepper, salt, KEY_INFO);
        byte[] utf8 = utf8(password);
        byte[] out = new byte[FILTER_BYTES];
        try {
            byte[] framed = new byte[utf8.length + 2];
            framed[0] = '^';
            System.arraycopy(utf8, 0, framed, 1, utf8.length);
            framed[framed.length - 1] = '$';
            for (int i = 0; i + 1 < framed.length; i++) {
                byte[] msg = ByteBuffer.allocate(4).putInt(i).array();
                byte[] input = Arrays.copyOf(msg, msg.length + 2);
                input[4] = framed[i]; input[5] = framed[i + 1];
                byte[] digest = hmac(key, input);
                setBit(out, ((digest[0] & 255) << 8 | (digest[1] & 255)) & 255);
                setBit(out, ((digest[2] & 255) << 8 | (digest[3] & 255)) & 255);
                wipe(msg); wipe(input); wipe(digest);
            }
            wipe(framed);
            return out;
        } finally { wipe(key); wipe(utf8); }
    }

    public static byte[] encrypt(char[] password, byte[] pepper, byte[] salt, SecureRandom rng)
            throws GeneralSecurityException {
        requireInputs(pepper, salt);
        if (rng == null) throw new IllegalArgumentException("SecureRandom is required");
        byte[] filter = encode(password, pepper, salt);
        byte[] encKey = hkdf(pepper, salt, ENC_INFO);
        byte[] nonce = new byte[NONCE_BYTES]; rng.nextBytes(nonce);
        byte[] aad = aad(salt);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(encKey, "AES"),
                    new GCMParameterSpec(TAG_BYTES * 8, nonce));
            cipher.updateAAD(aad);
            byte[] encrypted = cipher.doFinal(filter);
            byte[] blob = new byte[BLOB_BYTES];
            System.arraycopy(nonce, 0, blob, 0, NONCE_BYTES);
            System.arraycopy(encrypted, 0, blob, NONCE_BYTES, encrypted.length);
            wipe(encrypted);
            return blob;
        } finally { wipe(filter); wipe(encKey); wipe(nonce); wipe(aad); }
    }

    public static byte[] decrypt(byte[] blob, byte[] pepper, byte[] salt) throws GeneralSecurityException {
        requireInputs(pepper, salt);
        if (blob == null || blob.length != BLOB_BYTES) throw new GeneralSecurityException("Invalid Bloom blob length");
        byte[] encKey = hkdf(pepper, salt, ENC_INFO);
        byte[] nonce = Arrays.copyOfRange(blob, 0, NONCE_BYTES);
        byte[] ciphertext = Arrays.copyOfRange(blob, NONCE_BYTES, BLOB_BYTES);
        byte[] aad = aad(salt);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(encKey, "AES"),
                    new GCMParameterSpec(TAG_BYTES * 8, nonce));
            cipher.updateAAD(aad);
            byte[] filter = cipher.doFinal(ciphertext);
            if (filter.length != FILTER_BYTES) { wipe(filter); throw new AEADBadTagException("Invalid Bloom plaintext size"); }
            return filter;
        } finally { wipe(encKey); wipe(nonce); wipe(ciphertext); wipe(aad); }
    }

    public static double similarity(byte[] left, byte[] right) {
        if (left == null || right == null || left.length != FILTER_BYTES || right.length != FILTER_BYTES)
            throw new IllegalArgumentException("Filters must be 32 bytes");
        int intersection = 0, a = 0, b = 0;
        for (int i = 0; i < FILTER_BYTES; i++) {
            int x = left[i] & 255, y = right[i] & 255;
            intersection += Integer.bitCount(x & y); a += Integer.bitCount(x); b += Integer.bitCount(y);
        }
        return a + b == 0 ? 1.0 : (2.0 * intersection) / (a + b);
    }

    /** Research-only local randomized response; production unlocks should use the unperturbed filter. */
    public static byte[] applyRandomizedResponse(byte[] filter, double epsilon0, SecureRandom rng) {
        if (filter == null || filter.length != FILTER_BYTES || rng == null || epsilon0 < 0 || Double.isNaN(epsilon0))
            throw new IllegalArgumentException("Invalid randomized-response arguments");
        byte[] out = Arrays.copyOf(filter, filter.length);
        double q = Double.isInfinite(epsilon0) ? 0.0 : 1.0 / (1.0 + Math.exp(epsilon0));
        for (int i = 0; i < FILTER_BYTES * 8; i++) if (rng.nextDouble() < q) out[i >>> 3] ^= (byte) (1 << (i & 7));
        return out;
    }

    /** Debiased intersection estimate for empirical evaluation; caller supplies true filter bit counts. */
    public static double estimateDebiasedOverlap(byte[] noisyA, byte[] noisyB, double epsilon0) {
        if (noisyA == null || noisyB == null || noisyA.length != FILTER_BYTES || noisyB.length != FILTER_BYTES
                || epsilon0 < 0 || Double.isNaN(epsilon0)) throw new IllegalArgumentException("Invalid overlap inputs");
        double q = Double.isInfinite(epsilon0) ? 0.0 : 1.0 / (1.0 + Math.exp(epsilon0));
        double scale = 1.0 - 2.0 * q;
        if (scale == 0) return Double.NaN;
        int intersection = 0, countA = 0, countB = 0;
        for (int i = 0; i < FILTER_BYTES; i++) {
            int a = noisyA[i] & 255, b = noisyB[i] & 255;
            intersection += Integer.bitCount(a & b); countA += Integer.bitCount(a); countB += Integer.bitCount(b);
        }
        double n = FILTER_BYTES * 8.0;
        double estIntersection = (intersection - q * (countA + countB) + n * q * q) / (scale * scale);
        double estA = (countA - n * q) / scale, estB = (countB - n * q) / scale;
        double denom = estA + estB;
        return denom <= 0 ? Double.NaN : Math.max(0, Math.min(1, 2 * estIntersection / denom));
    }

    public static byte[] hkdf(byte[] ikm, byte[] salt, byte[] info) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        byte[] actualSalt = salt.length == 0 ? new byte[32] : salt;
        mac.init(new SecretKeySpec(actualSalt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        try {
            mac.init(new SecretKeySpec(prk, "HmacSHA256")); mac.update(info); mac.update((byte) 1);
            return mac.doFinal();
        } finally { wipe(prk); if (actualSalt != salt) wipe(actualSalt); }
    }

    private static byte[] aad(byte[] salt) { byte[] a = Arrays.copyOf(AAD_DOMAIN, AAD_DOMAIN.length + salt.length); System.arraycopy(salt, 0, a, AAD_DOMAIN.length, salt.length); return a; }
    private static byte[] hmac(byte[] key, byte[] msg) throws GeneralSecurityException { Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(key, "HmacSHA256")); return m.doFinal(msg); }
    private static void setBit(byte[] b, int i) { b[i >>> 3] |= (byte) (1 << (i & 7)); }
    private static byte[] utf8(char[] c) throws GeneralSecurityException {
        try { java.nio.ByteBuffer b = StandardCharsets.UTF_8.newEncoder().encode(java.nio.CharBuffer.wrap(c)); byte[] o = new byte[b.remaining()]; b.get(o); if (b.hasArray()) wipe(b.array()); return o; }
        catch (java.nio.charset.CharacterCodingException e) { throw new GeneralSecurityException("Invalid password characters", e); }
    }
    private static void requireInputs(byte[] pepper, byte[] salt) { if (pepper == null || pepper.length != 32 || salt == null || salt.length != 16) throw new IllegalArgumentException("Expected 32-byte pepper and 16-byte salt"); }
    private static void wipe(byte[] b) { if (b != null) Arrays.fill(b, (byte) 0); }
}