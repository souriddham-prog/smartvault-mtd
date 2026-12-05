package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * Owner-verifiable forward-secure hash-chained and ratcheting-MAC audit log
 * for SmartVault v3.3.1.
 * <p>
 * At initialization, a fresh root chain key {@code k_0} is generated, sealed under the
 * owner's X25519 public key {@code pk_O} (ephemeral X25519 + HKDF-SHA256 + AES-256-GCM),
 * and paired with an authenticated tail anchor. Each append atomically persists the
 * ratcheted transition {@code k_i -> k_{i+1}} via {@code .tmp} + {@code FileChannel.force(true)}
 * before advancing. {@link #verifyChainWithOwnerKey(PrivateKey)} unseals {@code k_0},
 * replays {@code k_0 -> ... -> k_n}, and verifies the hash chain, every entry HMAC tag,
 * and the tail anchor so rewritten or truncated log entries are detected.
 */
public final class ForwardSecureAuditLogV331 {

    private static final byte[] GENESIS_DOMAIN =
            "SMARTVAULT-V331-AUDIT-GENESIS".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_DOMAIN =
            "SV331-RATCHET".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_K0_MAGIC =
            "SV331AK0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_K0_INFO =
            "SV331-AUDIT-K0-SEAL".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_K0_AAD =
            "SV331-AUDIT-K0-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TAIL_ANCHOR_MAGIC =
            "SV331TA\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TAIL_ANCHOR_DOMAIN =
            "SV331-AUDIT-TAIL".getBytes(StandardCharsets.US_ASCII);

    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;

    public record VerificationResult(
            boolean intact,
            String status,
            int entriesVerified,
            String latestHashHex,
            String detail
    ) {}

    private final Path logFile;
    private final Path keyFile;
    private final Path sealedK0File;
    private final Path tailAnchorFile;
    private final byte[] genesisHash;

    public ForwardSecureAuditLogV331(
            Path logFile,
            Path keyFile,
            Path sealedK0File,
            Path tailAnchorFile,
            byte[] genesisHash
    ) {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        this.logFile = logFile;
        this.keyFile = keyFile;
        this.sealedK0File = sealedK0File;
        this.tailAnchorFile = tailAnchorFile;
        this.genesisHash = Arrays.copyOf(genesisHash, genesisHash.length);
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
     * Stages initial audit artifacts ({@code .audit_chain.key}, sealed {@code k_0},
     * and initial tail anchor) to {@code .tmp} files with {@code FileChannel.force(true)}.
     */
    public static StagedAuditInit stageInitialArtifacts(
            Path keyFile,
            Path sealedK0File,
            Path tailAnchorFile,
            byte[] genesisHash,
            PublicKey ownerPublicKey
    ) throws IOException, GeneralSecurityException {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        if (ownerPublicKey == null) {
            throw new IllegalArgumentException("Owner X25519 public key is required");
        }

        byte[] k0 = new byte[32];
        VaultStorage.fillRandomBytes(k0);
        byte[] sealedK0 = null;
        byte[] tailAnchor = null;
        try {
            sealedK0 = sealK0ForOwner(k0, genesisHash, ownerPublicKey);
            tailAnchor = encodeTailAnchor(k0, 0, genesisHash);

            Path keyTmp = stageTempFile(keyFile, k0);
            Path k0Tmp = stageTempFile(sealedK0File, sealedK0);
            Path tailTmp = stageTempFile(tailAnchorFile, tailAnchor);
            return new StagedAuditInit(keyFile, keyTmp, sealedK0File, k0Tmp, tailAnchorFile, tailTmp);
        } finally {
            VaultStorage.wipe(k0);
            VaultStorage.wipe(sealedK0);
            VaultStorage.wipe(tailAnchor);
        }
    }

    public static final class StagedAuditInit {
        private final Path keyFile, keyTmp;
        private final Path sealedK0File, k0Tmp;
        private final Path tailAnchorFile, tailTmp;

        private StagedAuditInit(
                Path keyFile, Path keyTmp,
                Path sealedK0File, Path k0Tmp,
                Path tailAnchorFile, Path tailTmp
        ) {
            this.keyFile = keyFile;
            this.keyTmp = keyTmp;
            this.sealedK0File = sealedK0File;
            this.k0Tmp = k0Tmp;
            this.tailAnchorFile = tailAnchorFile;
            this.tailTmp = tailTmp;
        }

        public void commit(Consumer<String> warningLogger) throws IOException {
            atomicMoveHardened(keyTmp, keyFile, warningLogger);
            atomicMoveHardened(k0Tmp, sealedK0File, warningLogger);
            atomicMoveHardened(tailTmp, tailAnchorFile, warningLogger);
        }

        public void cleanupTemps() {
            deleteQuietly(keyTmp);
            deleteQuietly(k0Tmp);
            deleteQuietly(tailTmp);
        }
    }

    public void init(PublicKey ownerPublicKey, Consumer<String> warningLogger)
            throws IOException, GeneralSecurityException {
        initChain(logFile, keyFile, sealedK0File, tailAnchorFile, genesisHash, ownerPublicKey, warningLogger);
    }

    public static void initChain(
            Path logFile,
            Path keyFile,
            Path sealedK0File,
            Path tailAnchorFile,
            byte[] genesisHash,
            PublicKey ownerPublicKey,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        StagedAuditInit staged = stageInitialArtifacts(
                keyFile, sealedK0File, tailAnchorFile, genesisHash, ownerPublicKey);
        try {
            staged.commit(warningLogger);
            if (logFile != null && !Files.exists(logFile)) {
                atomicWriteSyncHardened(logFile, new byte[0], warningLogger);
            }
        } catch (Exception ex) {
            staged.cleanupTemps();
            throw ex;
        }
    }

    public void appendEntry(
            String tokenId,
            int slotIndex,
            String verdict,
            int shieldLevel,
            char[] attackerGuess,
            String detailUri,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        appendEntry(logFile, keyFile, tailAnchorFile, genesisHash,
                tokenId, slotIndex, verdict, shieldLevel, attackerGuess, detailUri, warningLogger);
    }

    public void appendPayloadEntry(String entryPayload, Consumer<String> warningLogger)
            throws IOException, GeneralSecurityException {
        appendPayloadEntry(logFile, keyFile, tailAnchorFile, genesisHash, entryPayload, warningLogger);
    }

    public static synchronized void appendEntry(
            Path logFile,
            Path keyFile,
            Path tailAnchorFile,
            byte[] genesisHash,
            String tokenId,
            int slotIndex,
            String verdict,
            int shieldLevel,
            char[] attackerGuess,
            String detailUri,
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
                    sanitizeField(detailUri)
            );
            appendPayloadEntry(logFile, keyFile, tailAnchorFile, genesisHash, entryPayload, warningLogger);
        } finally {
            VaultStorage.wipe(guessBytes);
            VaultStorage.wipe(guessHash);
        }
    }

    /**
     * Appends a hash-chained, ratcheting-MAC entry, stages {@code k_{i+1}} and the updated
     * tail anchor to {@code .tmp} with {@code force(true)}, flushes the log line, and
     * atomically replaces {@code keyFile} and {@code tailAnchorFile}.
     */
    public static synchronized void appendPayloadEntry(
            Path logFile,
            Path keyFile,
            Path tailAnchorFile,
            byte[] genesisHash,
            String entryPayload,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        if (keyFile == null || !Files.isRegularFile(keyFile)) {
            throw new IOException("Audit chain key missing: " + keyFile);
        }
        Path parent = logFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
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
        byte[] nextTailAnchor = null;
        Path keyTmp = null;
        Path tailTmp = null;
        try {
            if (chainKey.length != 32) {
                throw new IOException("Corrupt audit chain key length in " + keyFile);
            }
            entryHash = computeEntryHash(prevHash, entryPayload);

            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(chainKey, "HmacSHA256"));
            mac = hmac.doFinal(entryHash);

            nextChainKey = ratchetKey(chainKey);
            nextTailAnchor = encodeTailAnchor(nextChainKey, seq + 1, entryHash);

            // Stage k_{i+1} and tail anchor to .tmp with fsync before advancing
            keyTmp = stageTempFile(keyFile, nextChainKey);
            tailTmp = stageTempFile(tailAnchorFile, nextTailAnchor);

            String line = String.format(
                    "seq=%d | prev=%s | hash=%s | mac=%s | %s%n",
                    seq,
                    toHex(prevHash),
                    toHex(entryHash),
                    toHex(mac),
                    entryPayload
            );
            byte[] lineBytes = line.getBytes(StandardCharsets.UTF_8);
            try (FileChannel ch = FileChannel.open(
                    logFile,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.WRITE,
                    StandardOpenOption.APPEND)) {
                ByteBuffer buf = ByteBuffer.wrap(lineBytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            EncryptedKeyStore.hardenFilePermissions(logFile, warningLogger);

            atomicMoveHardened(keyTmp, keyFile, warningLogger);
            keyTmp = null;
            atomicMoveHardened(tailTmp, tailAnchorFile, warningLogger);
            tailTmp = null;
        } finally {
            deleteQuietly(keyTmp);
            deleteQuietly(tailTmp);
            VaultStorage.wipe(prevHash);
            VaultStorage.wipe(chainKey);
            VaultStorage.wipe(entryHash);
            VaultStorage.wipe(mac);
            VaultStorage.wipe(nextChainKey);
            VaultStorage.wipe(nextTailAnchor);
        }
    }

    public VerificationResult verifyChain() {
        return verifyChain(logFile, genesisHash);
    }

    /**
     * Public hash-chain verification (detects hash mismatches, broken prev links, sequence gaps,
     * and mid-chain deletions, without requiring {@code ownerSk}).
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

    /**
     * Unseals {@code k_0} using {@code ownerSk}, replays the forward ratchet {@code k_0 -> ... -> k_n},
     * and verifies the hash chain, every entry's HMAC-SHA256 tag, and the authenticated tail anchor.
     */
    public VerificationResult verifyChainWithOwnerKey(PrivateKey ownerSk) {
        return verifyChainWithOwnerKey(logFile, sealedK0File, tailAnchorFile, genesisHash, ownerSk);
    }

    public static VerificationResult verifyChainWithOwnerKey(
            Path logFile,
            Path sealedK0File,
            Path tailAnchorFile,
            byte[] genesisHash,
            PrivateKey ownerSk
    ) {
        if (genesisHash == null || genesisHash.length != 32) {
            return new VerificationResult(
                    false, "TAMPERED", 0, "", "Missing or invalid audit genesis hash.");
        }
        String genesisHex = toHex(genesisHash);
        if (ownerSk == null) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex, "Owner private key is required.");
        }
        if (sealedK0File == null || !Files.isRegularFile(sealedK0File)) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex, "Missing sealed root audit key (k_0).");
        }
        if (tailAnchorFile == null || !Files.isRegularFile(tailAnchorFile)) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex, "Missing authenticated tail anchor.");
        }

        byte[] kCurr = null;
        byte[] expectedPrev = Arrays.copyOf(genesisHash, genesisHash.length);
        try {
            kCurr = unsealK0WithOwnerKey(Files.readAllBytes(sealedK0File), genesisHash, ownerSk);
            int expectedSeq = 0;
            String latestHex = genesisHex;

            if (logFile != null && Files.exists(logFile)) {
                List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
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
                                "Entry hash mismatch at seq=" + parsed.seq + ".");
                    }

                    Mac hmac = Mac.getInstance("HmacSHA256");
                    hmac.init(new SecretKeySpec(kCurr, "HmacSHA256"));
                    byte[] expectedMac = hmac.doFinal(parsed.hashBytes);
                    boolean macOk = MessageDigest.isEqual(parsed.macBytes, expectedMac);
                    VaultStorage.wipe(expectedMac);
                    if (!macOk) {
                        return new VerificationResult(
                                false, "TAMPERED", expectedSeq, latestHex,
                                "HMAC tag verification failed at seq=" + parsed.seq
                                        + " (entry forged or rewritten without chain key).");
                    }

                    byte[] kNext = ratchetKey(kCurr);
                    VaultStorage.wipe(kCurr);
                    kCurr = kNext;

                    VaultStorage.wipe(expectedPrev);
                    expectedPrev = Arrays.copyOf(parsed.hashBytes, parsed.hashBytes.length);
                    latestHex = toHex(parsed.hashBytes);
                    expectedSeq++;
                }
            }

            if (!verifyTailAnchor(Files.readAllBytes(tailAnchorFile), kCurr, expectedSeq, expectedPrev)) {
                return new VerificationResult(
                        false, "TAMPERED", expectedSeq, latestHex,
                        "Authenticated tail anchor mismatch (log truncated or tail forged).");
            }

            return new VerificationResult(
                    true,
                    "INTACT",
                    expectedSeq,
                    latestHex,
                    "Owner-verified " + expectedSeq
                            + " audit entry/entries (hash chain, ratcheted HMACs, and tail anchor intact).");
        } catch (GeneralSecurityException ex) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex,
                    "Failed to unseal or verify root audit key k_0: " + ex.getMessage());
        } catch (Exception ex) {
            return new VerificationResult(
                    false, "TAMPERED", 0, genesisHex,
                    "Owner-key verification error: " + ex.getMessage());
        } finally {
            VaultStorage.wipe(kCurr);
            VaultStorage.wipe(expectedPrev);
        }
    }

    public static void atomicWriteSyncHardened(Path target, byte[] data, Consumer<String> warningLogger)
            throws IOException {
        Path tmp = stageTempFile(target, data);
        try {
            atomicMoveHardened(tmp, target, warningLogger);
            tmp = null;
        } finally {
            deleteQuietly(tmp);
        }
    }

    public static Path stageTempFile(Path target, byte[] data) throws IOException {
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        Files.deleteIfExists(tmp);
        try (FileChannel ch = FileChannel.open(
                tmp,
                StandardOpenOption.CREATE_NEW,
                StandardOpenOption.WRITE)) {
            ByteBuffer buf = ByteBuffer.wrap(data);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
        EncryptedKeyStore.hardenFilePermissions(tmp, null);
        return tmp;
    }

    public static void atomicMoveHardened(Path tmp, Path target, Consumer<String> warningLogger)
            throws IOException {
        try {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException | UnsupportedOperationException ex) {
            Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
        }
        EncryptedKeyStore.hardenFilePermissions(target, warningLogger);
    }

    private static void deleteQuietly(Path p) {
        if (p != null) {
            try {
                Files.deleteIfExists(p);
            } catch (IOException ignored) {
                // Best-effort temp cleanup
            }
        }
    }

    private static byte[] sealK0ForOwner(byte[] k0, byte[] genesisHash, PublicKey ownerPublicKey)
            throws IOException, GeneralSecurityException {
        KeyPair ephKp = KeyPairGenerator.getInstance("X25519").generateKeyPair();
        byte[] ephPubBytes = ephKp.getPublic().getEncoded();
        byte[] sharedSecret = null;
        byte[] aesKey = null;
        byte[] iv = new byte[GCM_IV_BYTES];
        byte[] aad = null;
        byte[] ciphertext = null;
        try {
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(ephKp.getPrivate());
            ka.doPhase(ownerPublicKey, true);
            sharedSecret = ka.generateSecret();

            aesKey = PepperedBloomFilter.hkdf(sharedSecret, genesisHash, SEAL_K0_INFO);
            VaultStorage.fillRandomBytes(iv);
            aad = concat(SEAL_K0_AAD, genesisHash, ephPubBytes);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            ciphertext = cipher.doFinal(k0);

            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(baos)) {
                out.write(SEAL_K0_MAGIC);
                out.writeShort(ephPubBytes.length);
                out.write(ephPubBytes);
                out.write(iv);
                out.writeShort(ciphertext.length);
                out.write(ciphertext);
            }
            return baos.toByteArray();
        } finally {
            VaultStorage.tryDestroy(ephKp.getPrivate());
            VaultStorage.wipe(sharedSecret);
            VaultStorage.wipe(aesKey);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(ciphertext);
        }
    }

    private static byte[] unsealK0WithOwnerKey(byte[] blob, byte[] genesisHash, PrivateKey ownerSk)
            throws IOException, GeneralSecurityException {
        byte[] ephPubBytes = null;
        byte[] iv = null;
        byte[] ciphertext = null;
        byte[] sharedSecret = null;
        byte[] aesKey = null;
        byte[] aad = null;
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(blob))) {
            byte[] magic = new byte[SEAL_K0_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(SEAL_K0_MAGIC, magic)) {
                throw new GeneralSecurityException("Invalid sealed k_0 magic");
            }
            int ephLen = in.readUnsignedShort();
            if (ephLen <= 0 || ephLen > 512) {
                throw new GeneralSecurityException("Invalid ephemeral public key length");
            }
            ephPubBytes = new byte[ephLen];
            in.readFully(ephPubBytes);
            iv = new byte[GCM_IV_BYTES];
            in.readFully(iv);
            int ctLen = in.readUnsignedShort();
            if (ctLen < 32 + 16 || ctLen > 256) {
                throw new GeneralSecurityException("Invalid sealed k_0 ciphertext length");
            }
            ciphertext = new byte[ctLen];
            in.readFully(ciphertext);
            if (in.read() != -1) {
                throw new GeneralSecurityException("Trailing bytes in sealed k_0");
            }

            PublicKey ephPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(ephPubBytes));
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(ownerSk);
            ka.doPhase(ephPub, true);
            sharedSecret = ka.generateSecret();

            aesKey = PepperedBloomFilter.hkdf(sharedSecret, genesisHash, SEAL_K0_INFO);
            aad = concat(SEAL_K0_AAD, genesisHash, ephPubBytes);

            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"),
                    new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(aad);
            byte[] k0 = cipher.doFinal(ciphertext);
            if (k0.length != 32) {
                VaultStorage.wipe(k0);
                throw new GeneralSecurityException("Invalid unsealed k_0 length");
            }
            return k0;
        } finally {
            VaultStorage.wipe(ephPubBytes);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ciphertext);
            VaultStorage.wipe(sharedSecret);
            VaultStorage.wipe(aesKey);
            VaultStorage.wipe(aad);
        }
    }

    private static byte[] encodeTailAnchor(byte[] chainKey, int entryCount, byte[] latestHash)
            throws IOException, GeneralSecurityException {
        byte[] tag = computeTailMac(chainKey, entryCount, latestHash);
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream(TAIL_ANCHOR_MAGIC.length + 4 + 32 + 32);
            try (DataOutputStream out = new DataOutputStream(baos)) {
                out.write(TAIL_ANCHOR_MAGIC);
                out.writeInt(entryCount);
                out.write(latestHash);
                out.write(tag);
            }
            return baos.toByteArray();
        } finally {
            VaultStorage.wipe(tag);
        }
    }

    private static boolean verifyTailAnchor(
            byte[] anchorBytes, byte[] chainKey, int expectedCount, byte[] expectedLatestHash
    ) throws IOException, GeneralSecurityException {
        if (anchorBytes == null || anchorBytes.length != TAIL_ANCHOR_MAGIC.length + 4 + 32 + 32) {
            return false;
        }
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(anchorBytes))) {
            byte[] magic = new byte[TAIL_ANCHOR_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(TAIL_ANCHOR_MAGIC, magic)) {
                return false;
            }
            int count = in.readInt();
            byte[] tailHash = new byte[32];
            in.readFully(tailHash);
            byte[] storedTag = new byte[32];
            in.readFully(storedTag);
            if (count != expectedCount || !MessageDigest.isEqual(tailHash, expectedLatestHash)) {
                return false;
            }
            byte[] expectedTag = computeTailMac(chainKey, expectedCount, expectedLatestHash);
            try {
                return MessageDigest.isEqual(storedTag, expectedTag);
            } finally {
                VaultStorage.wipe(expectedTag);
            }
        }
    }

    private static byte[] computeTailMac(byte[] chainKey, int entryCount, byte[] latestHash)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(chainKey, "HmacSHA256"));
        mac.update(TAIL_ANCHOR_DOMAIN);
        mac.update(ByteBuffer.allocate(4).putInt(entryCount).array());
        mac.update(latestHash);
        return mac.doFinal();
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

    private static byte[] concat(byte[] a, byte[] b, byte[] c) {
        byte[] out = new byte[a.length + b.length + c.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        System.arraycopy(c, 0, out, a.length + b.length, c.length);
        return out;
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
