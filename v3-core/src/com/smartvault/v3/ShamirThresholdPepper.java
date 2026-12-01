package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Consumer;

/**
 * Threshold (k=2, n=3) Shamir Secret Sharing over GF(2^8) using the AES irreducible
 * polynomial {@code 0x11B} (x^8 + x^4 + x^3 + x + 1) for SmartVault v3.2.0's 32-byte pepper.
 */
public final class ShamirThresholdPepper {

    public static final int SECRET_BYTES = 32;
    public static final int THRESHOLD_K = 2;
    public static final int TOTAL_SHARES_N = 3;
    public static final String SHARE3_PREFIX = "SV32-S3-";

    private static final int AES_REDUCTION_POLY = 0x11B;
    private static final byte[] SHARE_FILE_MAGIC = "SV32SHP\0".getBytes(StandardCharsets.US_ASCII);
    private static final int SHARE_CHK_BYTES = 8;
    private static final int SHARE_FILE_BYTES =
            SHARE_FILE_MAGIC.length + 1 + SECRET_BYTES + SHARE_CHK_BYTES; // 49 bytes
    private static final int SHARE3_CHK_BYTES = 3;
    private static final int SHARE3_RAW_BYTES = SECRET_BYTES + SHARE3_CHK_BYTES; // 35 bytes = 56 Base32 chars

    private static final char[] BASE32_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".toCharArray();

    public record Share(int x, byte[] y) {
        public void wipe() {
            VaultStorage.wipe(y);
        }
    }

    public record SplitResult(
            Share share1,
            Share share2,
            Share share3,
            String share3String,
            byte[] pepperSha3_256
    ) {
        public void wipeAllShares() {
            if (share1 != null) share1.wipe();
            if (share2 != null) share2.wipe();
            if (share3 != null) share3.wipe();
        }
    }

    private ShamirThresholdPepper() {
    }

    /**
     * Splits a 32-byte pepper into 3 shares (threshold k=2) over GF(2^8).
     */
    public static SplitResult split(byte[] secret) throws NoSuchAlgorithmException {
        if (secret == null || secret.length != SECRET_BYTES) {
            throw new IllegalArgumentException("Pepper secret must be 32 bytes.");
        }

        byte[] a1 = new byte[SECRET_BYTES];
        VaultStorage.fillRandomBytes(a1);
        byte[] y1 = new byte[SECRET_BYTES];
        byte[] y2 = new byte[SECRET_BYTES];
        byte[] y3 = new byte[SECRET_BYTES];

        try {
            for (int j = 0; j < SECRET_BYTES; j++) {
                int c0 = secret[j] & 0xFF;
                int c1 = a1[j] & 0xFF;
                y1[j] = (byte) (c0 ^ gfMul(c1, 1));
                y2[j] = (byte) (c0 ^ gfMul(c1, 2));
                y3[j] = (byte) (c0 ^ gfMul(c1, 3));
            }
            byte[] commitment = sha3_256(secret);
            String share3Token = formatShare3String(y3);
            return new SplitResult(
                    new Share(1, y1),
                    new Share(2, y2),
                    new Share(3, y3),
                    share3Token,
                    commitment
            );
        } finally {
            VaultStorage.wipe(a1);
        }
    }

    /**
     * Reconstructs the 32-byte pepper via GF(2^8) Lagrange interpolation at x=0 and verifies
     * {@code SHA3-256(pepper)} against {@code expectedPepperSha3} when provided.
     */
    public static byte[] reconstruct(Share s1, Share s2, byte[] expectedPepperSha3)
            throws GeneralSecurityException {
        validateShare(s1);
        validateShare(s2);
        if (s1.x() == s2.x()) {
            throw new IllegalArgumentException("Two distinct share coordinates are required.");
        }

        int x1 = s1.x();
        int x2 = s2.x();
        int denomInv = gfInv(x1 ^ x2);
        int l1 = gfMul(x2, denomInv);
        int l2 = gfMul(x1, denomInv);

        byte[] reconstructed = new byte[SECRET_BYTES];
        byte[] actualSha3 = null;
        try {
            for (int j = 0; j < SECRET_BYTES; j++) {
                int v1 = s1.y()[j] & 0xFF;
                int v2 = s2.y()[j] & 0xFF;
                reconstructed[j] = (byte) (gfMul(v1, l1) ^ gfMul(v2, l2));
            }
            if (expectedPepperSha3 != null) {
                if (expectedPepperSha3.length != 32) {
                    VaultStorage.wipe(reconstructed);
                    throw new GeneralSecurityException("Invalid SHA3-256 pepper commitment length.");
                }
                actualSha3 = sha3_256(reconstructed);
                if (!MessageDigest.isEqual(actualSha3, expectedPepperSha3)) {
                    VaultStorage.wipe(reconstructed);
                    throw new GeneralSecurityException(
                            "Pepper share verification failed: SHA3-256 commitment mismatch.");
                }
            }
            return reconstructed;
        } finally {
            VaultStorage.wipe(actualSha3);
        }
    }

    public static byte[] sha3_256(byte[] input) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA3-256").digest(input);
    }

    public static void saveShareFile(
            Path path,
            Share share,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        validateShare(share);
        byte[] chk = computeShareFileChecksum(share.x(), share.y());
        ByteArrayOutputStream baos = new ByteArrayOutputStream(SHARE_FILE_BYTES);
        baos.writeBytes(SHARE_FILE_MAGIC);
        baos.write(share.x());
        baos.writeBytes(share.y());
        baos.writeBytes(chk);
        byte[] blob = baos.toByteArray();
        try {
            EncryptedKeyStore.atomicWriteHardened(path, blob, warningLogger);
        } finally {
            VaultStorage.wipe(chk);
            VaultStorage.wipe(blob);
        }
    }

    public static Share loadShareFile(Path path) throws IOException, GeneralSecurityException {
        if (path == null || !Files.isRegularFile(path)) {
            throw new IOException("Share file not found: " + path);
        }
        byte[] data = Files.readAllBytes(path);
        byte[] y = null;
        byte[] expectedChk = null;
        try {
            if (data.length != SHARE_FILE_BYTES) {
                throw new GeneralSecurityException("Corrupt or truncated pepper share file: " + path);
            }
            for (int i = 0; i < SHARE_FILE_MAGIC.length; i++) {
                if (data[i] != SHARE_FILE_MAGIC[i]) {
                    throw new GeneralSecurityException("Invalid pepper share file header: " + path);
                }
            }
            int x = data[SHARE_FILE_MAGIC.length] & 0xFF;
            if (x <= 0) {
                throw new GeneralSecurityException("Invalid share coordinate x=" + x);
            }
            int yOffset = SHARE_FILE_MAGIC.length + 1;
            y = Arrays.copyOfRange(data, yOffset, yOffset + SECRET_BYTES);
            byte[] actualChk = Arrays.copyOfRange(
                    data, yOffset + SECRET_BYTES, SHARE_FILE_BYTES);
            expectedChk = computeShareFileChecksum(x, y);
            if (!MessageDigest.isEqual(actualChk, expectedChk)) {
                VaultStorage.wipe(actualChk);
                throw new GeneralSecurityException("Pepper share file integrity check failed: " + path);
            }
            VaultStorage.wipe(actualChk);
            byte[] yCopy = y;
            y = null;
            return new Share(x, yCopy);
        } finally {
            VaultStorage.wipe(data);
            VaultStorage.wipe(y);
            VaultStorage.wipe(expectedChk);
        }
    }

    public static String formatShare3String(byte[] share3Y) throws NoSuchAlgorithmException {
        if (share3Y == null || share3Y.length != SECRET_BYTES) {
            throw new IllegalArgumentException("Share 3 payload must be 32 bytes.");
        }
        byte[] chk = computeShare3Checksum(share3Y);
        byte[] raw = new byte[SHARE3_RAW_BYTES];
        System.arraycopy(share3Y, 0, raw, 0, SECRET_BYTES);
        System.arraycopy(chk, 0, raw, SECRET_BYTES, SHARE3_CHK_BYTES);
        try {
            String b32 = encodeBase32(raw);
            StringBuilder sb = new StringBuilder(SHARE3_PREFIX.length() + b32.length() + 8);
            sb.append(SHARE3_PREFIX);
            for (int i = 0; i < b32.length(); i++) {
                if (i > 0 && (i % 8 == 0)) {
                    sb.append('-');
                }
                sb.append(b32.charAt(i));
            }
            return sb.toString();
        } finally {
            VaultStorage.wipe(chk);
            VaultStorage.wipe(raw);
        }
    }

    public static Share parseShare3String(String token) throws GeneralSecurityException {
        if (token == null) {
            throw new GeneralSecurityException("Recovery Share 3 string must not be null.");
        }
        String norm = token.trim().toUpperCase(Locale.ROOT);
        if (!norm.startsWith(SHARE3_PREFIX)) {
            throw new GeneralSecurityException(
                    "Invalid Recovery Share 3 format (expected SV32-S3-... prefix).");
        }
        String body = norm.substring(SHARE3_PREFIX.length())
                .replace("-", "")
                .replace(" ", "");
        byte[] decoded = decodeBase32(body);
        byte[] y = null;
        byte[] actualChk = null;
        byte[] expectedChk = null;
        try {
            if (decoded.length != SHARE3_RAW_BYTES) {
                throw new GeneralSecurityException(
                        "Invalid Recovery Share 3 length (decoded " + decoded.length + " bytes).");
            }
            y = Arrays.copyOfRange(decoded, 0, SECRET_BYTES);
            actualChk = Arrays.copyOfRange(decoded, SECRET_BYTES, SHARE3_RAW_BYTES);
            expectedChk = computeShare3Checksum(y);
            if (!MessageDigest.isEqual(actualChk, expectedChk)) {
                throw new GeneralSecurityException("Recovery Share 3 checksum verification failed.");
            }
            byte[] yCopy = y;
            y = null;
            return new Share(3, yCopy);
        } finally {
            VaultStorage.wipe(decoded);
            VaultStorage.wipe(y);
            VaultStorage.wipe(actualChk);
            VaultStorage.wipe(expectedChk);
        }
    }

    public static boolean looksLikeShare3Token(String input) {
        if (input == null) {
            return false;
        }
        return input.trim().toUpperCase(Locale.ROOT).startsWith(SHARE3_PREFIX);
    }

    /**
     * Multiplies two bytes in GF(2^8) modulo {@code 0x11B} (x^8 + x^4 + x^3 + x + 1).
     */
    public static int gfMul(int a, int b) {
        int aa = a & 0xFF;
        int bb = b & 0xFF;
        int product = 0;
        for (int i = 0; i < 8; i++) {
            if ((bb & 1) != 0) {
                product ^= aa;
            }
            int hiBit = aa & 0x80;
            aa <<= 1;
            if (hiBit != 0) {
                aa ^= AES_REDUCTION_POLY;
            }
            aa &= 0xFF;
            bb >>>= 1;
        }
        return product & 0xFF;
    }

    /**
     * Computes the multiplicative inverse in GF(2^8) modulo {@code 0x11B} via a^254.
     */
    public static int gfInv(int a) {
        int val = a & 0xFF;
        if (val == 0) {
            throw new IllegalArgumentException("Zero has no multiplicative inverse in GF(2^8).");
        }
        int result = 1;
        int base = val;
        int exp = 254;
        while (exp > 0) {
            if ((exp & 1) != 0) {
                result = gfMul(result, base);
            }
            base = gfMul(base, base);
            exp >>>= 1;
        }
        return result & 0xFF;
    }

    private static void validateShare(Share share) {
        if (share == null || share.y() == null || share.y().length != SECRET_BYTES) {
            throw new IllegalArgumentException("Share payload must be 32 bytes.");
        }
        if (share.x() <= 0 || share.x() > 255) {
            throw new IllegalArgumentException("Share coordinate x must be in [1, 255].");
        }
    }

    private static byte[] computeShareFileChecksum(int x, byte[] y)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("SV32-SHARE-CHK".getBytes(StandardCharsets.US_ASCII));
        md.update((byte) (x & 0xFF));
        md.update(y);
        byte[] digest = md.digest();
        try {
            return Arrays.copyOf(digest, SHARE_CHK_BYTES);
        } finally {
            VaultStorage.wipe(digest);
        }
    }

    private static byte[] computeShare3Checksum(byte[] y) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("SV32-S3-CHK".getBytes(StandardCharsets.US_ASCII));
        md.update((byte) 3);
        md.update(y);
        byte[] digest = md.digest();
        try {
            return Arrays.copyOf(digest, SHARE3_CHK_BYTES);
        } finally {
            VaultStorage.wipe(digest);
        }
    }

    private static String encodeBase32(byte[] data) {
        StringBuilder out = new StringBuilder((data.length * 8 + 4) / 5);
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                out.append(BASE32_ALPHABET[(buffer >>> bitsLeft) & 0x1F]);
            }
        }
        if (bitsLeft > 0) {
            out.append(BASE32_ALPHABET[(buffer << (5 - bitsLeft)) & 0x1F]);
        }
        return out.toString();
    }

    private static byte[] decodeBase32(String text) throws GeneralSecurityException {
        ByteArrayOutputStream out = new ByteArrayOutputStream((text.length() * 5) / 8);
        int buffer = 0;
        int bitsLeft = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            int val;
            if (c >= 'A' && c <= 'Z') {
                val = c - 'A';
            } else if (c >= '2' && c <= '7') {
                val = 26 + (c - '2');
            } else {
                throw new GeneralSecurityException("Invalid character in Recovery Share 3 string.");
            }
            buffer = (buffer << 5) | val;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                out.write((buffer >>> bitsLeft) & 0xFF);
            }
        }
        return out.toByteArray();
    }
}
