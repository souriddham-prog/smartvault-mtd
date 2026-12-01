package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * Bellare-Yee style forward-secure hash-chained and ratcheting-MAC audit log
 * for SmartVault v3.1.0.
 * <p>
 * Log entries are written to {@code ~/.smartvault/v31/audit_chain.log}, while the current
 * ratcheting chain key in {@code ~/.smartvault/v31/.audit_chain.key} is updated atomically
 * via {@code SHA-256("SV31-RATCHET" || chainKey_i)} immediately after every append so past
 * MAC keys are irreversibly destroyed.
 */
public final class ForwardSecureAuditLog {

    private static final byte[] GENESIS_DOMAIN =
            "SMARTVAULT-V31-AUDIT-GENESIS".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_DOMAIN =
            "SV31-RATCHET".getBytes(StandardCharsets.US_ASCII);

    public record VerificationResult(
            boolean intact,
            String status,
            int entriesVerified,
            String latestHashHex,
            String detail
    ) {}

    private ForwardSecureAuditLog() {
    }

    public static byte[] computeGenesisHash(byte[] vaultSalt) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(GENESIS_DOMAIN);
        if (vaultSalt != null) {
            md.update(vaultSalt);
        }
        return md.digest();
    }

    /**
     * Initializes a fresh chain key file ({@code .audit_chain.key}) with OS-hardened permissions.
     */
    public static void initChainKey(Path keyFile, Consumer<String> warningLogger) throws IOException {
        byte[] freshKey = new byte[32];
        VaultStorage.fillRandomBytes(freshKey);
        try {
            EncryptedKeyStore.atomicWriteHardened(keyFile, freshKey, warningLogger);
        } finally {
            VaultStorage.wipe(freshKey);
        }
    }

    /**
     * Appends a hash-chained, ratcheting-MAC forensic telemetry entry and immediately
     * ratchets {@code keyFile} forward.
     */
    public static synchronized void appendEntry(
            Path logFile,
            Path keyFile,
            byte[] genesisHash,
            String tokenId,
            int slotIndex,
            String verdict,
            int shieldLevel,
            char[] attackerGuess,
            String canaryUri,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        byte[] guessBytes = VaultStorage.charsToUtf8Bytes(attackerGuess);
        byte[] guessHash = null;
        try {
            guessHash = MessageDigest.getInstance("SHA-256").digest(guessBytes);
            String entryPayload = String.format(
                    "%s | %s | %d | %s | %d | %s | %s",
                    Instant.now().toString(),
                    sanitizeField(tokenId),
                    slotIndex,
                    sanitizeField(verdict),
                    shieldLevel,
                    toHex(guessHash),
                    sanitizeField(canaryUri)
            );
            appendPayloadEntry(logFile, keyFile, genesisHash, entryPayload, warningLogger);
        } finally {
            VaultStorage.wipe(guessBytes);
            VaultStorage.wipe(guessHash);
        }
    }

    /**
     * Appends a pre-formatted payload entry to {@code logFile}, links it from the previous hash
     * (or {@code genesisHash}), computes {@code mac_i}, and ratchets {@code keyFile} forward.
     */
    public static synchronized void appendPayloadEntry(
            Path logFile,
            Path keyFile,
            byte[] genesisHash,
            String entryPayload,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        Path parent = logFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        if (!Files.exists(keyFile)) {
            initChainKey(keyFile, warningLogger);
        }

        int seq = 0;
        byte[] prevHash = Arrays.copyOf(genesisHash, genesisHash.length);
        if (Files.exists(logFile)) {
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            String lastLine = null;
            for (int i = lines.size() - 1; i >= 0; i--) {
                if (!lines.get(i).isBlank()) {
                    lastLine = lines.get(i);
                    break;
                }
            }
            if (lastLine != null) {
                ParsedLine parsed = parseLine(lastLine);
                if (parsed == null) {
                    throw new IOException("Cannot append to malformed audit log line");
                }
                seq = parsed.seq + 1;
                prevHash = parsed.hashBytes;
            }
        }

        byte[] chainKey = Files.readAllBytes(keyFile);
        byte[] entryHash = null;
        byte[] mac = null;
        byte[] nextChainKey = null;
        try {
            if (chainKey.length != 32) {
                throw new IOException("Corrupt audit chain key length in " + keyFile);
            }
            entryHash = computeEntryHash(prevHash, entryPayload);

            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(chainKey, "HmacSHA256"));
            mac = hmac.doFinal(entryHash);

            String line = String.format(
                    "seq=%d | prev=%s | hash=%s | mac=%s | %s%n",
                    seq,
                    toHex(prevHash),
                    toHex(entryHash),
                    toHex(mac),
                    entryPayload
            );
            Files.writeString(
                    logFile,
                    line,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
            EncryptedKeyStore.hardenFilePermissions(logFile, warningLogger);

            nextChainKey = ratchetKey(chainKey);
            EncryptedKeyStore.atomicWriteHardened(keyFile, nextChainKey, warningLogger);
        } finally {
            VaultStorage.wipe(prevHash);
            VaultStorage.wipe(chainKey);
            VaultStorage.wipe(entryHash);
            VaultStorage.wipe(mac);
            VaultStorage.wipe(nextChainKey);
        }
    }

    /**
     * Walks {@code logFile} from {@code seq=0} anchored at {@code genesisHash} and detects
     * any modified entry, broken {@code prev} link, sequence gap, or mid-chain deletion.
     */
    public static VerificationResult verifyChain(Path logFile, byte[] genesisHash) {
        if (genesisHash == null || genesisHash.length != 32) {
            return new VerificationResult(
                    false, "TAMPERED", 0, "", "Missing or invalid audit genesis hash.");
        }
        String genesisHex = toHex(genesisHash);
        if (logFile == null || !Files.exists(logFile)) {
            return new VerificationResult(
                    true, "INTACT", 0, genesisHex, "No audit chain entries recorded yet.");
        }

        try {
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            int expectedSeq = 0;
            byte[] expectedPrev = Arrays.copyOf(genesisHash, genesisHash.length);
            String latestHex = genesisHex;

            for (String rawLine : lines) {
                if (rawLine.isBlank()) {
                    continue;
                }
                ParsedLine parsed = parseLine(rawLine);
                if (parsed == null) {
                    return new VerificationResult(
                            false, "TAMPERED", expectedSeq, latestHex,
                            "Malformed audit entry format at seq " + expectedSeq + ".");
                }
                if (parsed.seq != expectedSeq) {
                    return new VerificationResult(
                            false, "TAMPERED", expectedSeq, latestHex,
                            "Sequence gap detected: expected seq=" + expectedSeq
                                    + " but found seq=" + parsed.seq + ".");
                }
                if (!MessageDigest.isEqual(parsed.prevBytes, expectedPrev)) {
                    return new VerificationResult(
                            false, "TAMPERED", expectedSeq, latestHex,
                            "Broken prev hash link at seq=" + parsed.seq + ".");
                }
                byte[] recomputedHash = computeEntryHash(expectedPrev, parsed.payload);
                if (!MessageDigest.isEqual(parsed.hashBytes, recomputedHash)) {
                    return new VerificationResult(
                            false, "TAMPERED", expectedSeq, latestHex,
                            "Entry hash mismatch (content modified) at seq=" + parsed.seq + ".");
                }
                expectedPrev = parsed.hashBytes;
                latestHex = toHex(parsed.hashBytes);
                expectedSeq++;
            }

            return new VerificationResult(
                    true,
                    "INTACT",
                    expectedSeq,
                    latestHex,
                    "Verified " + expectedSeq + " hash-chained audit entry/entries from genesis.");
        } catch (Exception ex) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex, "Verification error: " + ex.getMessage());
        }
    }

    private static byte[] computeEntryHash(byte[] prevHash, String payload)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(prevHash);
        md.update(payload.getBytes(StandardCharsets.UTF_8));
        return md.digest();
    }

    private static byte[] ratchetKey(byte[] currentKey) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(RATCHET_DOMAIN);
        md.update(currentKey);
        return md.digest();
    }

    private record ParsedLine(
            int seq,
            byte[] prevBytes,
            byte[] hashBytes,
            byte[] macBytes,
            String payload
    ) {}

    private static ParsedLine parseLine(String line) {
        // Format: seq=<i> | prev=<hex> | hash=<hex> | mac=<hex> | <payload>
        String[] parts = line.split(" \\| ", 5);
        if (parts.length < 5) {
            return null;
        }
        if (!parts[0].startsWith("seq=")
                || !parts[1].startsWith("prev=")
                || !parts[2].startsWith("hash=")
                || !parts[3].startsWith("mac=")) {
            return null;
        }
        try {
            int seq = Integer.parseInt(parts[0].substring(4).trim());
            byte[] prev = fromHex(parts[1].substring(5).trim());
            byte[] hash = fromHex(parts[2].substring(5).trim());
            byte[] mac = fromHex(parts[3].substring(4).trim());
            if (prev == null || prev.length != 32
                    || hash == null || hash.length != 32
                    || mac == null || mac.length != 32) {
                return null;
            }
            return new ParsedLine(seq, prev, hash, mac, parts[4]);
        } catch (NumberFormatException ex) {
            return null;
        }
    }

    private static String sanitizeField(String s) {
        return (s == null) ? "" : s.replace('\n', ' ').replace('\r', ' ').replace(" | ", " ");
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        if (hex.length() % 2 != 0) {
            return null;
        }
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                return null;
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
