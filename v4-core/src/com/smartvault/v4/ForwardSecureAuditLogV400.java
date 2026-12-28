package com.smartvault.v4;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.Mac;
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
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Consumer;

/**
 * Hybrid post-quantum owner-pinned, fail-closed atomic audit log for SmartVault v4.0.0.
 * <p>
 * Seals {@code k_0} under {@link HybridKemProviderV400} ({@code X25519 + ML-KEM-768}) and
 * dual-signs {@code SHA-256(sealed_k0) || genesisHash} under {@link HybridAnchorSignerV400}
 * ({@code Ed25519 + ML-DSA-65}). Uses a single checksummed atomic journal record with
 * crash-recovery replay, logs zero password-derived material, and fails closed whenever
 * {@code StandardCopyOption.ATOMIC_MOVE} is unsupported.
 */
public final class ForwardSecureAuditLogV400 {

    private static final byte[] GENESIS_DOMAIN =
            "SMARTVAULT-V400-AUDIT-GENESIS".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] RATCHET_DOMAIN =
            "SV400-AUDIT-RATCHET".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SEAL_K0_AAD =
            "SV400-AUDIT-K0-V1".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ROOT_PIN_SIGN_CONTEXT =
            "SV400-AUDIT-ROOT-PIN".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] JOURNAL_MAGIC =
            "SV400JRN".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TAIL_ANCHOR_DOMAIN =
            "SV400-AUDIT-TAIL".getBytes(StandardCharsets.US_ASCII);

    @FunctionalInterface
    interface AtomicMover {
        void move(Path src, Path dst) throws IOException;
    }

    static final AtomicMover STRICT_ATOMIC_MOVER = (src, dst) -> {
        try {
            Files.move(src, dst, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException | UnsupportedOperationException ex) {
            throw new IOException("Atomic move required", ex);
        }
    };

    public record VerificationResult(
            boolean intact,
            String status,
            int entriesVerified,
            String latestHashHex,
            String detail
    ) {}

    public static final class StagedAuditInit {
        private final Path sealedK0File;
        private final Path sealedK0Tmp;
        private final Path journalFile;
        private final Path journalTmp;
        private final byte[] rootPin;
        private final HybridAnchorSignerV400.HybridSignature rootPinSignature;

        private StagedAuditInit(
                Path sealedK0File,
                Path sealedK0Tmp,
                Path journalFile,
                Path journalTmp,
                byte[] rootPin,
                HybridAnchorSignerV400.HybridSignature rootPinSignature
        ) {
            this.sealedK0File = sealedK0File;
            this.sealedK0Tmp = sealedK0Tmp;
            this.journalFile = journalFile;
            this.journalTmp = journalTmp;
            this.rootPin = rootPin;
            this.rootPinSignature = rootPinSignature;
        }

        public byte[] getRootPinCopy() {
            return Arrays.copyOf(rootPin, rootPin.length);
        }

        public HybridAnchorSignerV400.HybridSignature getRootPinSignatureCopy() {
            return new HybridAnchorSignerV400.HybridSignature(
                    Arrays.copyOf(rootPinSignature.ed25519Sig(), rootPinSignature.ed25519Sig().length),
                    Arrays.copyOf(rootPinSignature.mlDsaSig(), rootPinSignature.mlDsaSig().length)
            );
        }

        public void commit(Consumer<String> warningLogger) throws IOException {
            commit(STRICT_ATOMIC_MOVER, warningLogger);
        }

        void commit(AtomicMover mover, Consumer<String> warningLogger) throws IOException {
            atomicMoveStrict(sealedK0Tmp, sealedK0File, mover, warningLogger);
            atomicMoveStrict(journalTmp, journalFile, mover, warningLogger);
        }

        public void cleanupTemps() {
            deleteQuietly(sealedK0Tmp);
            deleteQuietly(journalTmp);
        }

        public void wipeSecrets() {
            VaultStorage.wipe(rootPin);
            VaultStorage.wipe(rootPinSignature.ed25519Sig());
            VaultStorage.wipe(rootPinSignature.mlDsaSig());
        }
    }

    private record JournalRecord(
            int nextSeq,
            byte[] latestHash,
            byte[] chainKey,
            byte[] tailMac,
            String pendingLine
    ) {
        void wipe() {
            VaultStorage.wipe(latestHash);
            VaultStorage.wipe(chainKey);
            VaultStorage.wipe(tailMac);
        }
    }

    private final Path logFile;
    private final Path sealedK0File;
    private final Path journalFile;
    private final byte[] genesisHash;
    private final AtomicMover atomicMover;

    public ForwardSecureAuditLogV400(
            Path logFile,
            Path sealedK0File,
            Path journalFile,
            byte[] genesisHash
    ) {
        this(logFile, sealedK0File, journalFile, genesisHash, STRICT_ATOMIC_MOVER);
    }

    ForwardSecureAuditLogV400(
            Path logFile,
            Path sealedK0File,
            Path journalFile,
            byte[] genesisHash,
            AtomicMover atomicMover
    ) {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        this.logFile = logFile;
        this.sealedK0File = sealedK0File;
        this.journalFile = journalFile;
        this.genesisHash = Arrays.copyOf(genesisHash, genesisHash.length);
        this.atomicMover = atomicMover;
    }

    public static byte[] computeGenesisHash(byte[] vaultSalt) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(GENESIS_DOMAIN);
        if (vaultSalt != null) {
            md.update(vaultSalt);
        }
        return md.digest();
    }

    public static byte[] computeRootPin(byte[] sealedK0Bytes) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(sealedK0Bytes);
    }

    public static StagedAuditInit stageInitialArtifacts(
            Path sealedK0File,
            Path journalFile,
            byte[] genesisHash,
            HybridKemProviderV400.HybridPublicKey ownerKemPub,
            HybridAnchorSignerV400.HybridPrivateKey ownerAnchorPriv
    ) throws IOException, GeneralSecurityException {
        if (genesisHash == null || genesisHash.length != 32) {
            throw new IllegalArgumentException("genesisHash must be 32 bytes");
        }
        if (ownerKemPub == null || ownerAnchorPriv == null) {
            throw new IllegalArgumentException("Hybrid owner KEM public key and Anchor private key required");
        }

        byte[] k0 = new byte[32];
        VaultStorage.fillRandomBytes(k0);
        byte[] sealedK0 = null;
        byte[] tailMac = null;
        byte[] journalBytes = null;
        byte[] rootPin = null;
        byte[] pinSignInput = null;
        try {
            byte[] aadContext = concat(SEAL_K0_AAD, genesisHash);
            sealedK0 = HybridKemProviderV400.INSTANCE.sealSecretForOwner(
                    k0, ownerKemPub, genesisHash, aadContext);
            rootPin = computeRootPin(sealedK0);
            pinSignInput = concat(rootPin, genesisHash);
            HybridAnchorSignerV400.HybridSignature rootPinSig =
                    HybridAnchorSignerV400.INSTANCE.sign(ownerAnchorPriv, ROOT_PIN_SIGN_CONTEXT, pinSignInput);

            tailMac = computeTailMac(k0, 0, genesisHash);
            journalBytes = encodeJournalRecord(0, genesisHash, k0, tailMac, "");

            Path k0Tmp = stageTempFile(sealedK0File, sealedK0);
            Path jTmp = stageTempFile(journalFile, journalBytes);
            return new StagedAuditInit(sealedK0File, k0Tmp, journalFile, jTmp, rootPin, rootPinSig);
        } finally {
            VaultStorage.wipe(k0);
            VaultStorage.wipe(sealedK0);
            VaultStorage.wipe(tailMac);
            VaultStorage.wipe(journalBytes);
            VaultStorage.wipe(pinSignInput);
        }
    }

    public record InitOutcome(byte[] rootPin, HybridAnchorSignerV400.HybridSignature rootPinSignature) {
        public void wipe() {
            VaultStorage.wipe(rootPin);
            VaultStorage.wipe(rootPinSignature.ed25519Sig());
            VaultStorage.wipe(rootPinSignature.mlDsaSig());
        }
    }

    public InitOutcome init(
            HybridKemProviderV400.HybridPublicKey ownerKemPub,
            HybridAnchorSignerV400.HybridPrivateKey ownerAnchorPriv,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        StagedAuditInit staged = stageInitialArtifacts(
                sealedK0File, journalFile, genesisHash, ownerKemPub, ownerAnchorPriv);
        try {
            staged.commit(atomicMover, warningLogger);
            if (logFile != null && !Files.exists(logFile)) {
                atomicWriteSyncStrict(logFile, new byte[0], atomicMover, warningLogger);
            }
            return new InitOutcome(staged.getRootPinCopy(), staged.getRootPinSignatureCopy());
        } catch (Exception ex) {
            staged.cleanupTemps();
            throw ex;
        } finally {
            staged.wipeSecrets();
        }
    }

    public synchronized int getCurrentSequence() throws IOException, GeneralSecurityException {
        if (journalFile == null || !Files.isRegularFile(journalFile)) {
            return 0;
        }
        recoverJournalIfNeeded(null);
        JournalRecord rec = readJournalRecord(journalFile);
        try {
            return rec.nextSeq();
        } finally {
            rec.wipe();
        }
    }

    /**
     * Appends an audit event containing strictly non-sensitive metadata (timestamp, event type,
     * workspace slot index, and shield level — zero password-derived hashes or tokens).
     */
    public synchronized int appendEvent(
            String eventType,
            int slotIndex,
            int shieldLevel,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        String entryPayload = String.format(
                "%s | %s | slot=%d | shield=%d",
                Instant.now().toString(),
                sanitizeField(eventType),
                slotIndex,
                shieldLevel
        );
        return appendPayloadEntry(entryPayload, warningLogger);
    }

    public synchronized int appendPayloadEntry(
            String entryPayload,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        if (journalFile == null || !Files.isRegularFile(journalFile)) {
            throw new IOException("Audit journal missing: " + journalFile);
        }
        Path parent = logFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        recoverJournalIfNeeded(warningLogger);

        JournalRecord current = readJournalRecord(journalFile);
        byte[] entryHash = null;
        byte[] mac = null;
        byte[] nextChainKey = null;
        byte[] nextTailMac = null;
        byte[] nextJournalBytes = null;
        try {
            int seq = current.nextSeq();
            byte[] prevHash = current.latestHash();
            entryHash = computeEntryHash(prevHash, entryPayload);

            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(current.chainKey(), "HmacSHA256"));
            mac = hmac.doFinal(entryHash);

            nextChainKey = ratchetKey(current.chainKey());
            nextTailMac = computeTailMac(nextChainKey, seq + 1, entryHash);

            String line = String.format(
                    "seq=%d | prev=%s | hash=%s | mac=%s | %s",
                    seq,
                    toHex(prevHash),
                    toHex(entryHash),
                    toHex(mac),
                    entryPayload
            );
            nextJournalBytes = encodeJournalRecord(seq + 1, entryHash, nextChainKey, nextTailMac, line);
            atomicWriteSyncStrict(journalFile, nextJournalBytes, atomicMover, warningLogger);

            appendLineSynced(logFile, line, warningLogger);
            return seq + 1;
        } finally {
            current.wipe();
            VaultStorage.wipe(entryHash);
            VaultStorage.wipe(mac);
            VaultStorage.wipe(nextChainKey);
            VaultStorage.wipe(nextTailMac);
            VaultStorage.wipe(nextJournalBytes);
        }
    }

    public synchronized boolean recoverJournalIfNeeded(Consumer<String> warningLogger)
            throws IOException, GeneralSecurityException {
        if (journalFile == null || !Files.isRegularFile(journalFile)) {
            return false;
        }
        JournalRecord rec = readJournalRecord(journalFile);
        try {
            if (rec.pendingLine().isEmpty() || rec.nextSeq() <= 0) {
                return false;
            }
            ParsedLine pendingParsed = parseLine(rec.pendingLine());
            if (pendingParsed == null || pendingParsed.seq != rec.nextSeq() - 1
                    || !MessageDigest.isEqual(pendingParsed.hashBytes, rec.latestHash())) {
                throw new IOException("Corrupt pending line inside atomic audit journal.");
            }

            List<String> validLines = new ArrayList<>();
            boolean needsRewrite = false;
            if (Files.exists(logFile)) {
                byte[] rawLog = Files.readAllBytes(logFile);
                String text = new String(rawLog, StandardCharsets.UTF_8);
                if (!text.isEmpty() && !text.endsWith("\n")) {
                    needsRewrite = true;
                }
                String[] rawLines = text.split("\\r?\\n");
                for (int i = 0; i < rawLines.length; i++) {
                    String l = rawLines[i];
                    if (l.isBlank()) continue;
                    ParsedLine pl = parseLine(l);
                    if (pl == null && i == rawLines.length - 1) {
                        needsRewrite = true;
                        break;
                    }
                    if (pl != null) validLines.add(l);
                }
            }

            if (validLines.size() == rec.nextSeq()) {
                ParsedLine last = parseLine(validLines.get(validLines.size() - 1));
                if (last != null && last.seq == rec.nextSeq() - 1
                        && MessageDigest.isEqual(last.hashBytes, rec.latestHash())) {
                    return false;
                }
            }
            if (validLines.size() == rec.nextSeq() - 1) {
                if (needsRewrite) {
                    validLines.add(rec.pendingLine());
                    String joined = String.join(System.lineSeparator(), validLines) + System.lineSeparator();
                    atomicWriteSyncStrict(
                            logFile, joined.getBytes(StandardCharsets.UTF_8), atomicMover, warningLogger);
                } else {
                    appendLineSynced(logFile, rec.pendingLine(), warningLogger);
                }
                return true;
            }
            return false;
        } finally {
            rec.wipe();
        }
    }

    void writePendingJournalOnlyForCrashTest(String entryPayload)
            throws IOException, GeneralSecurityException {
        recoverJournalIfNeeded(null);
        JournalRecord current = readJournalRecord(journalFile);
        byte[] entryHash = null;
        byte[] mac = null;
        byte[] nextChainKey = null;
        byte[] nextTailMac = null;
        byte[] nextJournalBytes = null;
        try {
            int seq = current.nextSeq();
            byte[] prevHash = current.latestHash();
            entryHash = computeEntryHash(prevHash, entryPayload);
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(current.chainKey(), "HmacSHA256"));
            mac = hmac.doFinal(entryHash);
            nextChainKey = ratchetKey(current.chainKey());
            nextTailMac = computeTailMac(nextChainKey, seq + 1, entryHash);
            String line = String.format(
                    "seq=%d | prev=%s | hash=%s | mac=%s | %s",
                    seq, toHex(prevHash), toHex(entryHash), toHex(mac), entryPayload);
            nextJournalBytes = encodeJournalRecord(seq + 1, entryHash, nextChainKey, nextTailMac, line);
            atomicWriteSyncStrict(journalFile, nextJournalBytes, atomicMover, null);
        } finally {
            current.wipe();
            VaultStorage.wipe(entryHash);
            VaultStorage.wipe(mac);
            VaultStorage.wipe(nextChainKey);
            VaultStorage.wipe(nextTailMac);
            VaultStorage.wipe(nextJournalBytes);
        }
    }

    public VerificationResult verifyPublicStructureOnly() {
        String genesisHex = toHex(genesisHash);
        if (logFile == null || !Files.exists(logFile)) {
            return new VerificationResult(
                    true, "UNAUTHENTICATED STRUCTURE OK", 0, genesisHex,
                    "Unauthenticated Structure Check (Owner Key Required for Integrity): 0 entries.");
        }
        try {
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            int expectedSeq = 0;
            byte[] expectedPrev = Arrays.copyOf(genesisHash, genesisHash.length);
            String latestHex = genesisHex;
            for (String rawLine : lines) {
                if (rawLine.isBlank()) continue;
                ParsedLine parsed = parseLine(rawLine);
                if (parsed == null) {
                    return new VerificationResult(false, "STRUCTURE INVALID", expectedSeq, latestHex,
                            "Malformed audit entry format at seq=" + expectedSeq + ".");
                }
                if (parsed.seq != expectedSeq) {
                    return new VerificationResult(false, "STRUCTURE INVALID", expectedSeq, latestHex,
                            "Sequence gap detected: expected seq=" + expectedSeq + " found seq=" + parsed.seq + ".");
                }
                if (!MessageDigest.isEqual(parsed.prevBytes, expectedPrev)) {
                    return new VerificationResult(false, "STRUCTURE INVALID", expectedSeq, latestHex,
                            "Broken prev hash link at seq=" + parsed.seq + ".");
                }
                byte[] recomputedHash = computeEntryHash(expectedPrev, parsed.payload);
                if (!MessageDigest.isEqual(parsed.hashBytes, recomputedHash)) {
                    return new VerificationResult(false, "STRUCTURE INVALID", expectedSeq, latestHex,
                            "Entry hash mismatch at seq=" + parsed.seq + ".");
                }
                expectedPrev = parsed.hashBytes;
                latestHex = toHex(parsed.hashBytes);
                expectedSeq++;
            }
            return new VerificationResult(
                    true, "UNAUTHENTICATED STRUCTURE OK", expectedSeq, latestHex,
                    "Unauthenticated Structure Check (Owner Key Required for Integrity): "
                            + expectedSeq + " entry/entries linked.");
        } catch (Exception ex) {
            return new VerificationResult(false, "STRUCTURE INVALID", 0, genesisHex,
                    "Structure check error: " + ex.getMessage());
        }
    }

    public synchronized VerificationResult verifyChainWithOwnerKey(
            HybridKemProviderV400.HybridPrivateKey ownerKemPriv,
            HybridAnchorSignerV400.HybridPublicKey ownerAnchorPub,
            byte[] expectedRootPin,
            HybridAnchorSignerV400.HybridSignature expectedRootPinSig
    ) {
        String genesisHex = toHex(genesisHash);
        if (ownerKemPriv == null || ownerAnchorPub == null) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Hybrid owner KEM private key and Anchor public key are required.");
        }
        if (expectedRootPin == null || expectedRootPin.length != 32) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Missing 32-byte owner audit root pin.");
        }
        if (expectedRootPinSig == null) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Missing hybrid Ed25519+ML-DSA-65 signature over audit root pin.");
        }
        if (sealedK0File == null || !Files.isRegularFile(sealedK0File)) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Missing sealed root audit key.");
        }
        if (journalFile == null || !Files.isRegularFile(journalFile)) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Missing atomic audit journal.");
        }

        byte[] kCurr = null;
        byte[] expectedPrev = Arrays.copyOf(genesisHash, genesisHash.length);
        byte[] pinSignInput = null;
        JournalRecord tailRec = null;
        try {
            recoverJournalIfNeeded(null);

            byte[] sealedBytes = Files.readAllBytes(sealedK0File);
            byte[] actualPin = computeRootPin(sealedBytes);
            boolean pinMatch = MessageDigest.isEqual(actualPin, expectedRootPin);
            VaultStorage.wipe(actualPin);
            if (!pinMatch) {
                return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                        "Audit root pin mismatch: sealed k_0 was replaced or tampered.");
            }

            pinSignInput = concat(expectedRootPin, genesisHash);
            if (!HybridAnchorSignerV400.INSTANCE.verify(
                    ownerAnchorPub, ROOT_PIN_SIGN_CONTEXT, pinSignInput, expectedRootPinSig)) {
                return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                        "Hybrid Ed25519+ML-DSA-65 signature verification failed on audit root pin.");
            }

            byte[] aadContext = concat(SEAL_K0_AAD, genesisHash);
            kCurr = HybridKemProviderV400.INSTANCE.unsealSecretForOwner(
                    sealedBytes, ownerKemPriv, genesisHash, aadContext);
            if (kCurr.length != 32) {
                return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                        "Invalid unsealed root key length.");
            }

            int expectedSeq = 0;
            String latestHex = genesisHex;
            if (logFile != null && Files.exists(logFile)) {
                List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
                for (String rawLine : lines) {
                    if (rawLine.isBlank()) continue;
                    ParsedLine parsed = parseLine(rawLine);
                    if (parsed == null) {
                        return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                                "Malformed audit entry at seq=" + expectedSeq + ".");
                    }
                    if (parsed.seq != expectedSeq) {
                        return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                                "Sequence gap at seq=" + expectedSeq + ".");
                    }
                    if (!MessageDigest.isEqual(parsed.prevBytes, expectedPrev)) {
                        return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                                "Broken prev hash link at seq=" + parsed.seq + ".");
                    }
                    byte[] recomputedHash = computeEntryHash(expectedPrev, parsed.payload);
                    if (!MessageDigest.isEqual(parsed.hashBytes, recomputedHash)) {
                        return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                                "Entry hash mismatch at seq=" + parsed.seq + ".");
                    }

                    Mac hmac = Mac.getInstance("HmacSHA256");
                    hmac.init(new SecretKeySpec(kCurr, "HmacSHA256"));
                    byte[] expectedMac = hmac.doFinal(parsed.hashBytes);
                    boolean macOk = MessageDigest.isEqual(parsed.macBytes, expectedMac);
                    VaultStorage.wipe(expectedMac);
                    if (!macOk) {
                        return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                                "HMAC tag verification failed at seq=" + parsed.seq + ".");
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

            tailRec = readJournalRecord(journalFile);
            if (tailRec.nextSeq() != expectedSeq
                    || !MessageDigest.isEqual(tailRec.latestHash(), expectedPrev)) {
                return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                        "Audit journal tail count/hash mismatch.");
            }
            byte[] expectedTailMac = computeTailMac(kCurr, expectedSeq, expectedPrev);
            boolean tailOk = MessageDigest.isEqual(tailRec.tailMac(), expectedTailMac);
            VaultStorage.wipe(expectedTailMac);
            if (!tailOk) {
                return new VerificationResult(false, "TAMPERED", expectedSeq, latestHex,
                        "Authenticated tail anchor MAC mismatch.");
            }

            return new VerificationResult(
                    true, "INTACT", expectedSeq, latestHex,
                    "Owner-pinned + Hybrid Ed25519+ML-DSA-65 verification passed for "
                            + expectedSeq + " entry/entries.");
        } catch (GeneralSecurityException ex) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Owner key failed to verify sealed audit root: " + ex.getMessage());
        } catch (Exception ex) {
            return new VerificationResult(false, "TAMPERED", 0, genesisHex,
                    "Owner-pinned verification error: " + ex.getMessage());
        } finally {
            VaultStorage.wipe(kCurr);
            VaultStorage.wipe(expectedPrev);
            VaultStorage.wipe(pinSignInput);
            if (tailRec != null) tailRec.wipe();
        }
    }

    public static void atomicWriteSyncStrict(Path target, byte[] data, Consumer<String> warningLogger)
            throws IOException {
        atomicWriteSyncStrict(target, data, STRICT_ATOMIC_MOVER, warningLogger);
    }

    static void atomicWriteSyncStrict(
            Path target,
            byte[] data,
            AtomicMover mover,
            Consumer<String> warningLogger
    ) throws IOException {
        Path tmp = stageTempFile(target, data);
        try {
            atomicMoveStrict(tmp, target, mover, warningLogger);
            tmp = null;
        } finally {
            deleteQuietly(tmp);
        }
    }

    public static Path stageTempFile(Path target, byte[] data) throws IOException {
        Path parent = target.getParent();
        if (parent != null) Files.createDirectories(parent);
        Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        Files.deleteIfExists(tmp);
        try (FileChannel ch = FileChannel.open(
                tmp, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer buf = ByteBuffer.wrap(data);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
        EncryptedKeyStore.hardenFilePermissions(tmp, null);
        return tmp;
    }

    public static void atomicMoveStrict(Path tmp, Path target, Consumer<String> warningLogger)
            throws IOException {
        atomicMoveStrict(tmp, target, STRICT_ATOMIC_MOVER, warningLogger);
    }

    static void atomicMoveStrict(
            Path tmp,
            Path target,
            AtomicMover mover,
            Consumer<String> warningLogger
    ) throws IOException {
        mover.move(tmp, target);
        EncryptedKeyStore.hardenFilePermissions(target, warningLogger);
        fsyncParentDirectoryBestEffort(target.getParent());
    }

    public static void fsyncParentDirectoryBestEffort(Path dir) {
        if (dir == null || !Files.isDirectory(dir)) return;
        try (FileChannel ch = FileChannel.open(dir, StandardOpenOption.READ)) {
            ch.force(true);
        } catch (IOException | UnsupportedOperationException ignored) {
            // Windows / non-POSIX filesystems do not allow opening directories with FileChannel
        }
    }

    private static void appendLineSynced(Path logFile, String line, Consumer<String> warningLogger)
            throws IOException {
        byte[] bytes = (line + System.lineSeparator()).getBytes(StandardCharsets.UTF_8);
        try (FileChannel ch = FileChannel.open(
                logFile, StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
            ByteBuffer buf = ByteBuffer.wrap(bytes);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
        EncryptedKeyStore.hardenFilePermissions(logFile, warningLogger);
        fsyncParentDirectoryBestEffort(logFile.getParent());
    }

    private static byte[] encodeJournalRecord(
            int nextSeq,
            byte[] latestHash,
            byte[] chainKey,
            byte[] tailMac,
            String pendingLine
    ) throws IOException, NoSuchAlgorithmException {
        byte[] lineBytes = pendingLine.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream bodyOut = new ByteArrayOutputStream();
        try (DataOutputStream o = new DataOutputStream(bodyOut)) {
            o.write(JOURNAL_MAGIC);
            o.writeInt(nextSeq);
            o.write(latestHash);
            o.write(chainKey);
            o.write(tailMac);
            o.writeInt(lineBytes.length);
            o.write(lineBytes);
        }
        byte[] body = bodyOut.toByteArray();
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
        byte[] out = new byte[body.length + 32];
        System.arraycopy(body, 0, out, 0, body.length);
        System.arraycopy(digest, 0, out, body.length, 32);
        VaultStorage.wipe(body);
        VaultStorage.wipe(digest);
        return out;
    }

    private static JournalRecord readJournalRecord(Path journalFile)
            throws IOException, NoSuchAlgorithmException {
        byte[] all = Files.readAllBytes(journalFile);
        try {
            if (all.length < JOURNAL_MAGIC.length + 4 + 32 + 32 + 32 + 4 + 32) {
                throw new IOException("Truncated atomic audit journal record");
            }
            int bodyLen = all.length - 32;
            byte[] body = Arrays.copyOfRange(all, 0, bodyLen);
            byte[] storedDigest = Arrays.copyOfRange(all, bodyLen, all.length);
            byte[] actualDigest = MessageDigest.getInstance("SHA-256").digest(body);
            if (!MessageDigest.isEqual(storedDigest, actualDigest)) {
                throw new IOException("Atomic audit journal record checksum mismatch");
            }
            try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(body))) {
                byte[] magic = new byte[JOURNAL_MAGIC.length];
                in.readFully(magic);
                if (!Arrays.equals(JOURNAL_MAGIC, magic)) {
                    throw new IOException("Invalid atomic audit journal magic");
                }
                int nextSeq = in.readInt();
                byte[] latestHash = new byte[32];
                in.readFully(latestHash);
                byte[] chainKey = new byte[32];
                in.readFully(chainKey);
                byte[] tailMac = new byte[32];
                in.readFully(tailMac);
                int lineLen = in.readInt();
                if (lineLen < 0 || lineLen > 16384) {
                    throw new IOException("Invalid pending journal line length: " + lineLen);
                }
                byte[] lineBytes = new byte[lineLen];
                in.readFully(lineBytes);
                if (in.read() != -1) {
                    throw new IOException("Trailing bytes in atomic audit journal");
                }
                return new JournalRecord(
                        nextSeq, latestHash, chainKey, tailMac,
                        new String(lineBytes, StandardCharsets.UTF_8));
            }
        } finally {
            VaultStorage.wipe(all);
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
        if (parts.length < 5) return null;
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

    private static void deleteQuietly(Path p) {
        if (p != null) {
            try {
                Files.deleteIfExists(p);
            } catch (IOException ignored) {
                // Best-effort cleanup
            }
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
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
        if (hex.length() % 2 != 0) return null;
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) return null;
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
