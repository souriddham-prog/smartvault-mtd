package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Comparator;
import java.util.List;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Plausibly deniable dual-seed workspace and cryptographic orchestrator for SmartVault v3.2.0.
 * <p>
 * Combines:
 * <ul>
 *   <li>Shamir (2, 3) threshold pepper verification via {@code SHA3-256(pepper)}</li>
 *   <li>Two indistinguishable 96-byte AES-256-CTR envelopes ({@code Envelope A}, {@code Envelope B})
 *       and paired fixed-size padded manifests stored in randomized order inside {@code vault_v32.header}</li>
 *   <li>Key-committing {@code SV31SLOT} file storage via {@link KeyCommittingAead}</li>
 *   <li>Coercion workspace silent logging to {@link ForwardSecureAuditLog} and optional canary ping</li>
 *   <li>Oracle-free {@link HoneyDteCodec} fallback on wrong passwords</li>
 * </ul>
 */
public final class DuressVaultStorageV32 {

    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    public static final int ENV_NONCE_BYTES = 16;
    public static final int ENVELOPE_PAYLOAD_BYTES = SEED_BYTES + SEED_BYTES + ENV_NONCE_BYTES; // 80 bytes
    public static final int ENVELOPE_BYTES = CTR_IV_BYTES + ENVELOPE_PAYLOAD_BYTES;           // 96 bytes
    public static final int MANIFEST_BLOCK_BYTES = 8192;
    public static final int MANIFEST_BLOB_BYTES = CTR_IV_BYTES + MANIFEST_BLOCK_BYTES;        // 8208 bytes
    public static final int BLOOM_FILTER_BYTES = 32;

    private static final byte[] HEADER_MAGIC = "SVLT32\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MANIFEST_MAGIC = "SV32MAN\0".getBytes(StandardCharsets.US_ASCII);
    private static final String COERCION_VERDICT = "verdict=COERCION_ACCESS";

    public enum WorkspaceRole {
        NONE((byte) 0),
        PRIMARY((byte) 1),
        ALTERNATE((byte) 2);

        private final byte code;

        WorkspaceRole(byte code) {
            this.code = code;
        }

        public byte getCode() {
            return code;
        }

        public static WorkspaceRole fromCode(byte code) throws IOException {
            for (WorkspaceRole r : values()) {
                if (r.code == code && r != NONE) {
                    return r;
                }
            }
            throw new IOException("Invalid workspace role code: " + code);
        }
    }

    public static final class VaultHeaderV32 {
        public int shieldLevel = 0;
        public int failedAttempts = 0;
        public boolean hardLocked = false;
        public byte[] vaultSalt = new byte[16];
        public byte[] pepperCommitment = new byte[32];
        public byte[] auditGenesisHash = new byte[32];
        public byte[] ownerPublicKeyBytes = new byte[0];

        public byte[] envelopeA = new byte[ENVELOPE_BYTES];
        public byte[] commitA = new byte[32];
        public byte[] manifestA = new byte[MANIFEST_BLOB_BYTES];

        public byte[] envelopeB = new byte[ENVELOPE_BYTES];
        public byte[] commitB = new byte[32];
        public byte[] manifestB = new byte[MANIFEST_BLOB_BYTES];

        public byte[] bloomHmacKey = new byte[32];
        public BitSet passwordBloomFilter = new BitSet(256);
        public final List<byte[]> challengePubKeys = new ArrayList<>();

        public void clearSensitiveState() {
            VaultStorage.wipe(vaultSalt);
            VaultStorage.wipe(pepperCommitment);
            VaultStorage.wipe(auditGenesisHash);
            VaultStorage.wipe(envelopeA);
            VaultStorage.wipe(commitA);
            VaultStorage.wipe(manifestA);
            VaultStorage.wipe(envelopeB);
            VaultStorage.wipe(commitB);
            VaultStorage.wipe(manifestB);
            VaultStorage.wipe(bloomHmacKey);
            passwordBloomFilter.clear();
            challengePubKeys.clear();
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
        }
    }

    public record WorkspaceManifest(
            WorkspaceRole role,
            List<String> slotFileNames,
            List<Path> targetPlainFiles,
            List<Long> targetPlainSizes,
            byte[] batchCommitment
    ) {}

    public static final class UnlockResult {
        private final WorkspaceRole role;
        private final int matchedPairIndex;
        private final byte[] workspaceSeed;
        private final SecretKey coreKek;
        private final byte[] manifestKey;
        private final byte[] envelopeNonce;
        private final WorkspaceManifest manifest;

        private UnlockResult(
                WorkspaceRole role,
                int matchedPairIndex,
                byte[] workspaceSeed,
                SecretKey coreKek,
                byte[] manifestKey,
                byte[] envelopeNonce,
                WorkspaceManifest manifest
        ) {
            this.role = role;
            this.matchedPairIndex = matchedPairIndex;
            this.workspaceSeed = workspaceSeed;
            this.coreKek = coreKek;
            this.manifestKey = manifestKey;
            this.envelopeNonce = envelopeNonce;
            this.manifest = manifest;
        }

        public boolean isMatched() {
            return role == WorkspaceRole.PRIMARY || role == WorkspaceRole.ALTERNATE;
        }

        public WorkspaceRole getRole() {
            return role;
        }

        public int getMatchedPairIndex() {
            return matchedPairIndex;
        }

        public byte[] getWorkspaceSeed() {
            return workspaceSeed;
        }

        public SecretKey getCoreKek() {
            return coreKek;
        }

        public byte[] getManifestKey() {
            return manifestKey;
        }

        public byte[] getEnvelopeNonce() {
            return envelopeNonce;
        }

        public WorkspaceManifest getManifest() {
            return manifest;
        }

        public void wipe() {
            VaultStorage.wipe(workspaceSeed);
            VaultStorage.tryDestroy(coreKek);
            VaultStorage.wipe(manifestKey);
            VaultStorage.wipe(envelopeNonce);
        }
    }

    private record WorkspaceSealedBundle(
            byte[] envelope,
            byte[] commit,
            byte[] manifestBlob
    ) {
        void wipe() {
            VaultStorage.wipe(envelope);
            VaultStorage.wipe(commit);
            VaultStorage.wipe(manifestBlob);
        }
    }

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path share1File;
    private final Path defaultShare2File;
    private final Path share2ConfigFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path sessionFilesDir;
    private final Path auditLogFile;
    private final Path auditKeyFile;
    private final Path canaryTelemetryFile;

    public DuressVaultStorageV32() {
        this(VaultStorage.resolveBaseDir());
    }

    public DuressVaultStorageV32(Path baseDir) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v32");
        this.headerFile = vaultDir.resolve("vault_v32.header");
        this.share1File = vaultDir.resolve("pepper_share_1.svp");
        this.defaultShare2File = vaultDir.resolve("external_token_share_2.svp");
        this.share2ConfigFile = vaultDir.resolve(".share2_location.cfg");
        this.keysDir = baseDir.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v32.svkey");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.auditLogFile = vaultDir.resolve("audit_chain.log");
        this.auditKeyFile = vaultDir.resolve(".audit_chain.key");
        this.canaryTelemetryFile = vaultDir.resolve("audit_telemetry.log");
    }

    public Path getBaseDir() {
        return baseDir;
    }

    public Path getVaultDir() {
        return vaultDir;
    }

    public Path getHeaderFile() {
        return headerFile;
    }

    public Path getShare1File() {
        return share1File;
    }

    public Path getDefaultShare2File() {
        return defaultShare2File;
    }

    public Path getShare2ConfigFile() {
        return share2ConfigFile;
    }

    public Path getKeysDir() {
        return keysDir;
    }

    public Path getOwnerKeyFile() {
        return ownerKeyFile;
    }

    public Path getSessionFilesDir() {
        return sessionFilesDir;
    }

    public Path getAuditLogFile() {
        return auditLogFile;
    }

    public Path getAuditKeyFile() {
        return auditKeyFile;
    }

    public Path getCanaryTelemetryFile() {
        return canaryTelemetryFile;
    }

    public Path resolveSlotPath(String slotFileName) {
        return vaultDir.resolve(slotFileName);
    }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.exists(headerFile);
    }

    public void saveShare2PathConfig(Path share2Path, Consumer<String> warningLogger) throws IOException {
        ensureDirectories();
        String pathText = (share2Path != null ? share2Path : defaultShare2File).toAbsolutePath().toString();
        EncryptedKeyStore.atomicWriteHardened(
                share2ConfigFile, pathText.getBytes(StandardCharsets.UTF_8), warningLogger);
    }

    public Path loadShare2PathConfig() {
        if (Files.isRegularFile(share2ConfigFile)) {
            try {
                String txt = Files.readString(share2ConfigFile, StandardCharsets.UTF_8).trim();
                if (!txt.isEmpty()) {
                    return Path.of(txt);
                }
            } catch (IOException ignored) {
                // Fall back to default share2 location
            }
        }
        return defaultShare2File;
    }

    /**
     * Arms a fresh v3.2.0 vault with Shamir (2, 3) pepper splitting, randomized dual 96-byte
     * CTR envelopes, optional alternate workspace, and key-committed slots.
     */
    public ShamirThresholdPepper.SplitResult armVault(
            List<Path> primaryFiles,
            char[] primaryPass,
            List<Path> alternateFiles,
            char[] alternatePass,
            char[] recoveryPassphrase,
            Path customShare2Path,
            Consumer<String> logger
    ) throws Exception {
        if (primaryFiles == null || primaryFiles.isEmpty()) {
            throw new IllegalArgumentException("At least one primary file is required.");
        }
        if (primaryPass == null || primaryPass.length < 4) {
            throw new IllegalArgumentException("Primary password must be at least 4 characters.");
        }
        boolean hasAlternate = alternatePass != null && alternatePass.length > 0;
        if (hasAlternate && Arrays.equals(primaryPass, alternatePass)) {
            throw new IllegalArgumentException("Alternate password must differ from primary password.");
        }

        ensureDirectories();
        deleteAllVaultFiles();
        ensureDirectories();

        byte[] pepper = new byte[ShamirThresholdPepper.SECRET_BYTES];
        VaultStorage.fillRandomBytes(pepper);
        ShamirThresholdPepper.SplitResult split = null;
        WorkspaceSealedBundle primaryBundle = null;
        WorkspaceSealedBundle secondaryBundle = null;
        KeyPair ownerKp = null;
        byte[] ownerPrivBytes = null;

        try {
            split = ShamirThresholdPepper.split(pepper);
            Path resolvedShare2Path = (customShare2Path != null) ? customShare2Path : defaultShare2File;
            ShamirThresholdPepper.saveShareFile(share1File, split.share1(), logger);
            ShamirThresholdPepper.saveShareFile(resolvedShare2Path, split.share2(), logger);
            saveShare2PathConfig(resolvedShare2Path, logger);

            VaultHeaderV32 header = new VaultHeaderV32();
            VaultStorage.fillRandomBytes(header.vaultSalt);
            header.pepperCommitment = Arrays.copyOf(
                    split.pepperSha3_256(), split.pepperSha3_256().length);
            header.auditGenesisHash = ForwardSecureAuditLog.computeGenesisHash(header.vaultSalt);
            VaultStorage.fillRandomBytes(header.bloomHmacKey);
            header.passwordBloomFilter = VaultStorage.computeBloomFilter(primaryPass, header.bloomHmacKey);

            primaryBundle = createWorkspaceBundle(
                    WorkspaceRole.PRIMARY, primaryFiles, primaryPass, header.vaultSalt, pepper, logger);

            if (hasAlternate) {
                List<Path> altList = (alternateFiles != null) ? alternateFiles : List.of();
                secondaryBundle = createWorkspaceBundle(
                        WorkspaceRole.ALTERNATE, altList, alternatePass, header.vaultSalt, pepper, logger);
            } else {
                secondaryBundle = createDummyNoiseBundle();
            }

            // Randomize pair order so neither header position nor byte lengths leak alternate existence
            byte[] coin = new byte[1];
            VaultStorage.fillRandomBytes(coin);
            boolean primaryFirst = (coin[0] & 1) == 0;
            if (primaryFirst) {
                header.envelopeA = Arrays.copyOf(primaryBundle.envelope(), ENVELOPE_BYTES);
                header.commitA = Arrays.copyOf(primaryBundle.commit(), 32);
                header.manifestA = primaryBundle.manifestBlob();
                header.envelopeB = Arrays.copyOf(secondaryBundle.envelope(), ENVELOPE_BYTES);
                header.commitB = Arrays.copyOf(secondaryBundle.commit(), 32);
                header.manifestB = secondaryBundle.manifestBlob();
            } else {
                header.envelopeA = Arrays.copyOf(secondaryBundle.envelope(), ENVELOPE_BYTES);
                header.commitA = Arrays.copyOf(secondaryBundle.commit(), 32);
                header.manifestA = secondaryBundle.manifestBlob();
                header.envelopeB = Arrays.copyOf(primaryBundle.envelope(), ENVELOPE_BYTES);
                header.commitB = Arrays.copyOf(primaryBundle.commit(), 32);
                header.manifestB = primaryBundle.manifestBlob();
            }

            ownerKp = VaultStorage.generateX25519KeyPair();
            header.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();
            ownerPrivBytes = ownerKp.getPrivate().getEncoded();
            EncryptedKeyStore.saveEncryptedKey(ownerKeyFile, ownerPrivBytes, recoveryPassphrase, logger);

            ForwardSecureAuditLog.initChainKey(auditKeyFile, logger);
            saveHeader(header, logger);
            header.clearSensitiveState();

            return split;
        } finally {
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(ownerPrivBytes);
            if (ownerKp != null) {
                VaultStorage.tryDestroy(ownerKp.getPrivate());
            }
            if (primaryBundle != null) {
                primaryBundle.wipe();
            }
            if (secondaryBundle != null) {
                secondaryBundle.wipe();
            }
        }
    }

    public byte[] reconstructPepperWithShare1(VaultHeaderV32 header, ShamirThresholdPepper.Share secondShare)
            throws IOException, GeneralSecurityException {
        ShamirThresholdPepper.Share s1 = ShamirThresholdPepper.loadShareFile(share1File);
        try {
            return ShamirThresholdPepper.reconstruct(s1, secondShare, header.pepperCommitment);
        } finally {
            s1.wipe();
        }
    }

    public void saveHeader(VaultHeaderV32 header, Consumer<String> warningLogger) throws IOException {
        ensureDirectories();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(HEADER_MAGIC);
            out.writeInt(header.shieldLevel);
            out.writeInt(header.failedAttempts);
            out.writeBoolean(header.hardLocked);
            writeBytes(out, header.vaultSalt);
            writeBytes(out, header.pepperCommitment);
            writeBytes(out, header.auditGenesisHash);
            writeBytes(out, header.ownerPublicKeyBytes);
            writeBytes(out, header.envelopeA);
            writeBytes(out, header.commitA);
            writeBytes(out, header.manifestA);
            writeBytes(out, header.envelopeB);
            writeBytes(out, header.commitB);
            writeBytes(out, header.manifestB);
            writeBytes(out, header.bloomHmacKey);

            // Constant 32-byte Bloom filter encoding so header length never reveals password bytes
            byte[] fixedBloom = Arrays.copyOf(header.passwordBloomFilter.toByteArray(), BLOOM_FILTER_BYTES);
            writeBytes(out, fixedBloom);

            out.writeInt(header.challengePubKeys.size());
            for (byte[] pub : header.challengePubKeys) {
                writeBytes(out, pub);
            }
        }
        byte[] serialized = baos.toByteArray();
        try {
            EncryptedKeyStore.atomicWriteHardened(headerFile, serialized, warningLogger);
        } finally {
            VaultStorage.wipe(serialized);
        }
    }

    public VaultHeaderV32 loadHeader() throws IOException {
        VaultHeaderV32 header = new VaultHeaderV32();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(headerFile))) {
            byte[] magic = new byte[HEADER_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(HEADER_MAGIC, magic)) {
                throw new IOException("Invalid V3.2 vault header magic in " + headerFile);
            }
            header.shieldLevel = in.readInt();
            header.failedAttempts = in.readInt();
            header.hardLocked = in.readBoolean();
            header.vaultSalt = readBytes(in);
            header.pepperCommitment = readBytes(in);
            header.auditGenesisHash = readBytes(in);
            header.ownerPublicKeyBytes = readBytes(in);
            header.envelopeA = readBytes(in);
            header.commitA = readBytes(in);
            header.manifestA = readBytes(in);
            header.envelopeB = readBytes(in);
            header.commitB = readBytes(in);
            header.manifestB = readBytes(in);
            header.bloomHmacKey = readBytes(in);
            header.passwordBloomFilter = BitSet.valueOf(readBytes(in));

            int challengeCount = in.readInt();
            if (challengeCount < 0) {
                throw new IOException("Corrupt V3.2 header: negative challenge count " + challengeCount);
            }
            for (int i = 0; i < challengeCount; i++) {
                header.challengePubKeys.add(readBytes(in));
            }
        }
        return header;
    }

    /**
     * Unwraps both fixed-size CTR envelopes via constant-work Argon2id + reconstructed pepper,
     * identifying Primary vs Alternate workspace seamlessly or falling back to a honey seed.
     */
    public UnlockResult unwrapWithPepper(
            VaultHeaderV32 header,
            char[] guess,
            byte[] reconstructedPepper
    ) throws Exception {
        if (reconstructedPepper == null || reconstructedPepper.length != ShamirThresholdPepper.SECRET_BYTES) {
            throw new GeneralSecurityException("Valid 32-byte reconstructed pepper is required.");
        }
        int currentShield = header.shieldLevel;
        if (guess.length > currentShield
                && header.envelopeA != null && header.envelopeA.length == ENVELOPE_BYTES
                && header.envelopeB != null && header.envelopeB.length == ENVELOPE_BYTES) {
            char[] basePart = Arrays.copyOfRange(guess, 0, guess.length - currentShield);
            char[] shiftChars = Arrays.copyOfRange(guess, guess.length - currentShield, guess.length);
            SecretKey coreKek = null;
            byte[] plainA = null;
            byte[] plainB = null;
            try {
                coreKek = VaultStorageV3.deriveCoreKekWithPepper(basePart, header.vaultSalt, reconstructedPepper);
                plainA = unwrapSingleEnvelope(
                        header.envelopeA, coreKek, header.vaultSalt, reconstructedPepper, currentShield, shiftChars);
                plainB = unwrapSingleEnvelope(
                        header.envelopeB, coreKek, header.vaultSalt, reconstructedPepper, currentShield, shiftChars);

                UnlockResult matchA = tryMatchEnvelope(
                        0, plainA, header.commitA, header.manifestA, reconstructedPepper, coreKek);
                if (matchA != null) {
                    return matchA;
                }
                UnlockResult matchB = tryMatchEnvelope(
                        1, plainB, header.commitB, header.manifestB, reconstructedPepper, coreKek);
                if (matchB != null) {
                    return matchB;
                }

                // Neither envelope committed: synthesize uniform honey seed without AEADBadTagException
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                md.update(plainA);
                md.update(plainB);
                byte[] decoySeed = md.digest();
                VaultStorage.tryDestroy(coreKek);
                coreKek = null;
                return new UnlockResult(WorkspaceRole.NONE, -1, decoySeed, null, null, null, null);
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(plainA);
                VaultStorage.wipe(plainB);
                VaultStorage.tryDestroy(coreKek);
            }
        }

        // Constant-work Argon2id execution even on guesses shorter than shieldLevel
        SecretKey dummyKek = VaultStorageV3.deriveCoreKekWithPepper(guess, header.vaultSalt, reconstructedPepper);
        byte[] raw = dummyKek.getEncoded();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(raw);
            if (header.envelopeA != null) md.update(header.envelopeA);
            if (header.envelopeB != null) md.update(header.envelopeB);
            byte[] decoySeed = md.digest();
            return new UnlockResult(WorkspaceRole.NONE, -1, decoySeed, null, null, null, null);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    /**
     * Completes a real unlock (Primary or Alternate): verifies batch slot commitments, restores
     * real decrypted files via {@link KeyCommittingAead}, peels shared X25519 shield layers off
     * both envelopes cleanly, resets shield/attempts to 0, and triggers silent coercion telemetry
     * if {@code ALTERNATE} was unlocked.
     */
    public void completeRealUnlock(
            VaultHeaderV32 header,
            UnlockResult result,
            char[] fullGuess,
            byte[] reconstructedPepper
    ) throws Exception {
        if (!result.isMatched()) {
            throw new IllegalArgumentException("UnlockResult does not correspond to a real workspace.");
        }
        cleanupSessionFiles();

        WorkspaceManifest manifest = result.getManifest();
        verifyBatchCommitments(manifest);

        for (int i = 0; i < manifest.targetPlainFiles().size(); i++) {
            Path target = manifest.targetPlainFiles().get(i);
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            byte[] plain = readAndVerifySlot(
                    result.getWorkspaceSeed(),
                    i,
                    manifest.slotFileNames().get(i),
                    target
            );
            try {
                Files.write(target, plain);
            } finally {
                VaultStorage.wipe(plain);
            }
        }

        int priorShield = header.shieldLevel;
        if (priorShield > 0 && fullGuess.length > priorShield) {
            char[] shiftChars = Arrays.copyOfRange(
                    fullGuess, fullGuess.length - priorShield, fullGuess.length);
            try {
                // Peel shared X25519 CTR layers off BOTH envelopes so the dormant workspace
                // remains unlockable after shieldLevel resets to 0.
                peelSharedShieldLayersOnEnvelopeInPlace(
                        header.envelopeA, header.vaultSalt, reconstructedPepper, priorShield, shiftChars);
                peelSharedShieldLayersOnEnvelopeInPlace(
                        header.envelopeB, header.vaultSalt, reconstructedPepper, priorShield, shiftChars);
            } finally {
                VaultStorage.wipe(shiftChars);
            }
        }

        // Re-wrap the unlocked envelope with fresh random baseIV cleanly at shield 0
        byte[] freshUnlockedEnv = wrapSingleEnvelope(
                result.getWorkspaceSeed(),
                result.getManifestKey(),
                result.getEnvelopeNonce(),
                result.getCoreKek()
        );
        if (result.getMatchedPairIndex() == 0) {
            VaultStorage.wipe(header.envelopeA);
            header.envelopeA = freshUnlockedEnv;
        } else {
            VaultStorage.wipe(header.envelopeB);
            header.envelopeB = freshUnlockedEnv;
        }

        header.shieldLevel = 0;
        header.failedAttempts = 0;
        header.challengePubKeys.clear();
        saveHeader(header, null);

        if (result.getRole() == WorkspaceRole.ALTERNATE) {
            recordCoercionAccess(header, result.getWorkspaceSeed(), priorShield, fullGuess);
        }
    }

    /**
     * Re-seals modified or added plaintext files inside the unlocked workspace and clears keys.
     */
    public WorkspaceManifest sealAndPersistWorkspace(
            VaultHeaderV32 header,
            int matchedPairIndex,
            WorkspaceRole role,
            byte[] workspaceSeed,
            byte[] manifestKey,
            List<String> slotFileNames,
            List<Path> targetFiles,
            List<Long> knownSizes,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        List<Long> updatedSizes = new ArrayList<>(targetFiles.size());
        List<byte[]> commitments = new ArrayList<>(targetFiles.size());

        try {
            for (int i = 0; i < targetFiles.size(); i++) {
                Path p = targetFiles.get(i);
                String slotName = slotFileNames.get(i);
                Path slotPath = resolveSlotPath(slotName);
                if (Files.exists(p)) {
                    byte[] plain = Files.readAllBytes(p);
                    updatedSizes.add((long) plain.length);
                    try {
                        commitments.add(
                                sealAndWriteSlot(workspaceSeed, i, slotName, p, plain, logger));
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                    if (deletePlaintext) {
                        Files.deleteIfExists(p);
                    }
                } else if (Files.isRegularFile(slotPath)) {
                    long existingSize = (i < knownSizes.size())
                            ? knownSizes.get(i)
                            : KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slotPath));
                    updatedSizes.add(existingSize);
                    byte[] rawEnv = Files.readAllBytes(slotPath);
                    try {
                        commitments.add(KeyCommittingAead.extractSlotCommitment(rawEnv));
                    } finally {
                        VaultStorage.wipe(rawEnv);
                    }
                } else {
                    throw new IllegalStateException("Plaintext and encrypted slot missing for: " + p);
                }
            }

            byte[] batchCommitment = KeyCommittingAead.computeBatchCommitment(commitments);
            WorkspaceManifest nextManifest = new WorkspaceManifest(
                    role,
                    new ArrayList<>(slotFileNames),
                    new ArrayList<>(targetFiles),
                    updatedSizes,
                    batchCommitment
            );
            byte[] wrappedMan = wrapManifest(nextManifest, manifestKey);
            if (matchedPairIndex == 0) {
                VaultStorage.wipe(header.manifestA);
                header.manifestA = wrappedMan;
            } else {
                VaultStorage.wipe(header.manifestB);
                header.manifestB = wrappedMan;
            }
            saveHeader(header, logger);
            return nextManifest;
        } finally {
            for (byte[] c : commitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    public byte[] sealAndWriteSlot(
            byte[] workspaceSeed,
            int slotIndex,
            String slotFileName,
            Path originalFilePath,
            byte[] plaintext,
            Consumer<String> logger
    ) throws IOException, GeneralSecurityException {
        byte[] slotKey = VaultStorageV31.deriveSlotKey(workspaceSeed, slotIndex);
        byte[] nameHash = KeyCommittingAead.hashFilename(originalFilePath);
        try {
            KeyCommittingAead.SealedSlot sealed =
                    KeyCommittingAead.encryptSlot(slotKey, slotIndex, nameHash, plaintext);
            EncryptedKeyStore.atomicWriteHardened(
                    resolveSlotPath(slotFileName), sealed.envelope(), logger);
            return sealed.keyCommitment();
        } finally {
            VaultStorage.wipe(slotKey);
            VaultStorage.wipe(nameHash);
        }
    }

    public byte[] readAndVerifySlot(
            byte[] workspaceSeed,
            int slotIndex,
            String slotFileName,
            Path originalFilePath
    ) throws IOException, GeneralSecurityException {
        byte[] envelope = Files.readAllBytes(resolveSlotPath(slotFileName));
        byte[] slotKey = VaultStorageV31.deriveSlotKey(workspaceSeed, slotIndex);
        byte[] nameHash = KeyCommittingAead.hashFilename(originalFilePath);
        try {
            return KeyCommittingAead.decryptSlot(slotKey, slotIndex, nameHash, envelope);
        } finally {
            VaultStorage.wipe(envelope);
            VaultStorage.wipe(slotKey);
            VaultStorage.wipe(nameHash);
        }
    }

    public void verifyBatchCommitments(WorkspaceManifest manifest)
            throws IOException, GeneralSecurityException {
        List<byte[]> commitments = new ArrayList<>(manifest.slotFileNames().size());
        try {
            for (String slotName : manifest.slotFileNames()) {
                byte[] envelope = Files.readAllBytes(resolveSlotPath(slotName));
                try {
                    commitments.add(KeyCommittingAead.extractSlotCommitment(envelope));
                } finally {
                    VaultStorage.wipe(envelope);
                }
            }
            byte[] actualBatch = KeyCommittingAead.computeBatchCommitment(commitments);
            try {
                if (!MessageDigest.isEqual(manifest.batchCommitment(), actualBatch)) {
                    throw new AEADBadTagException("Workspace batch key commitment check failed.");
                }
            } finally {
                VaultStorage.wipe(actualBatch);
            }
        } finally {
            for (byte[] c : commitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    public void deleteSlotFile(String slotFileName) throws IOException {
        Path p = resolveSlotPath(slotFileName);
        Files.deleteIfExists(p);
        Files.deleteIfExists(p.resolveSibling(slotFileName + ".tmp"));
    }

    public String allocateRandomSlotFileName() {
        byte[] rnd = new byte[8];
        VaultStorage.fillRandomBytes(rnd);
        StringBuilder sb = new StringBuilder("v32_slot_");
        for (byte b : rnd) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        sb.append(".vault");
        return sb.toString();
    }

    /**
     * Ratchets BOTH 96-byte envelopes simultaneously with an ephemeral X25519 + HKDF-SHA256 layer.
     */
    public static void ratchetCtrShieldLayer(VaultHeaderV32 header, byte[] reconstructedPepper)
            throws Exception {
        KeyPair ephKp = VaultStorage.generateX25519KeyPair();
        SecretKey fastLayerKey = null;
        try {
            PublicKey ownerPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(header.ownerPublicKeyBytes));
            char shiftChar = VaultStorage.deriveShiftChar(ephKp.getPrivate(), ownerPub);
            fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                    header.vaultSalt, reconstructedPepper, header.shieldLevel, shiftChar);

            ratchetCtrEnvelopeInPlace(header.envelopeA, fastLayerKey, header.shieldLevel);
            ratchetCtrEnvelopeInPlace(header.envelopeB, fastLayerKey, header.shieldLevel);

            header.challengePubKeys.add(ephKp.getPublic().getEncoded());
            header.shieldLevel++;
        } finally {
            VaultStorage.tryDestroy(ephKp.getPrivate());
            VaultStorage.tryDestroy(fastLayerKey);
        }
    }

    public void updatePasswordForUnlockedPair(
            VaultHeaderV32 header,
            UnlockResult unlocked,
            char[] newBasePass,
            byte[] reconstructedPepper
    ) throws Exception {
        SecretKey newKek = VaultStorageV3.deriveCoreKekWithPepper(
                newBasePass, header.vaultSalt, reconstructedPepper);
        try {
            byte[] reWrappedEnv = wrapSingleEnvelope(
                    unlocked.getWorkspaceSeed(),
                    unlocked.getManifestKey(),
                    unlocked.getEnvelopeNonce(),
                    newKek
            );
            if (unlocked.getMatchedPairIndex() == 0) {
                VaultStorage.wipe(header.envelopeA);
                header.envelopeA = reWrappedEnv;
            } else {
                VaultStorage.wipe(header.envelopeB);
                header.envelopeB = reWrappedEnv;
            }
            if (unlocked.getRole() == WorkspaceRole.PRIMARY) {
                header.passwordBloomFilter = VaultStorage.computeBloomFilter(newBasePass, header.bloomHmacKey);
            }
            header.shieldLevel = 0;
            header.failedAttempts = 0;
            header.challengePubKeys.clear();
            saveHeader(header, null);
        } finally {
            VaultStorage.tryDestroy(newKek);
        }
    }

    public boolean areSlotFilesPresent() {
        if (!headerExists()) {
            return false;
        }
        try {
            return !listAllSlotFilesSorted().isEmpty();
        } catch (IOException ex) {
            return false;
        }
    }

    /**
     * Generates deterministic, exact-size, canary-embedded read-only session files without
     * exposing which workspace or filenames exist, and records the event to {@link ForwardSecureAuditLog}.
     */
    public List<Path> materializeHoneySession(
            VaultHeaderV32 header,
            byte[] decoySeed,
            String verdict,
            char[] attackerGuess
    ) throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<Path> slotFiles = listAllSlotFilesSorted();
        int count = Math.max(1, slotFiles.size());
        List<String> syntheticNames = VaultStorageV31.synthesizePlausibleFilenames(
                decoySeed, header.envelopeA, count);
        List<Path> outPaths = new ArrayList<>(count);

        for (int i = 0; i < count; i++) {
            long plainLen = (i < slotFiles.size())
                    ? Math.max(256L, KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slotFiles.get(i))))
                    : 1024L;
            String synthName = syntheticNames.get(i);
            Path targetPath = sessionFilesDir.resolve(synthName);

            String tokenId = CanaryTokenInjector.deriveTokenId(header.vaultSalt, decoySeed, i);
            String canaryUrl = CanaryTokenInjector.buildCanaryUrl(tokenId);
            byte[] decoyBytes = HoneyDteCodec.generateExactSizeDecoy(
                    decoySeed, Path.of(synthName), plainLen, i, canaryUrl);
            try {
                Files.write(targetPath, decoyBytes);
            } finally {
                VaultStorage.wipe(decoyBytes);
            }
            ForwardSecureAuditLog.appendEntry(
                    auditLogFile,
                    auditKeyFile,
                    header.auditGenesisHash,
                    tokenId,
                    i,
                    verdict,
                    header.shieldLevel,
                    attackerGuess,
                    canaryUrl,
                    null
            );
            outPaths.add(targetPath);
        }
        return outPaths;
    }

    public void cleanupSessionFiles() throws IOException {
        if (!Files.exists(sessionFilesDir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(sessionFilesDir)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }

    public void deleteAllVaultFiles() throws IOException {
        cleanupSessionFiles();
        Files.deleteIfExists(headerFile);
        Files.deleteIfExists(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        Files.deleteIfExists(auditKeyFile);
        Files.deleteIfExists(auditKeyFile.resolveSibling(auditKeyFile.getFileName().toString() + ".tmp"));
        Files.deleteIfExists(auditLogFile);
        Files.deleteIfExists(canaryTelemetryFile);
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v32_slot_*.vault*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    // --- PRIVATE CRYPTOGRAPHIC & SERIALIZATION HELPERS ---

    private WorkspaceSealedBundle createWorkspaceBundle(
            WorkspaceRole role,
            List<Path> files,
            char[] password,
            byte[] vaultSalt,
            byte[] pepper,
            Consumer<String> logger
    ) throws Exception {
        byte[] workspaceSeed = new byte[SEED_BYTES];
        byte[] manifestKey = new byte[SEED_BYTES];
        byte[] envNonce = new byte[ENV_NONCE_BYTES];
        VaultStorage.fillRandomBytes(workspaceSeed);
        VaultStorage.fillRandomBytes(manifestKey);
        VaultStorage.fillRandomBytes(envNonce);

        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(password, vaultSalt, pepper);
        List<String> slotNames = new ArrayList<>(files.size());
        List<Long> plainSizes = new ArrayList<>(files.size());
        List<byte[]> slotCommitments = new ArrayList<>(files.size());
        try {
            for (int i = 0; i < files.size(); i++) {
                Path p = files.get(i);
                String slotName = allocateRandomSlotFileName();
                byte[] plain = Files.readAllBytes(p);
                plainSizes.add((long) plain.length);
                try {
                    slotCommitments.add(
                            sealAndWriteSlot(workspaceSeed, i, slotName, p, plain, logger));
                } finally {
                    VaultStorage.wipe(plain);
                }
                Files.deleteIfExists(p);
                slotNames.add(slotName);
            }

            byte[] batchCmt = KeyCommittingAead.computeBatchCommitment(slotCommitments);
            WorkspaceManifest manifest = new WorkspaceManifest(
                    role, slotNames, new ArrayList<>(files), plainSizes, batchCmt);
            byte[] envelope = wrapSingleEnvelope(workspaceSeed, manifestKey, envNonce, kek);
            byte[] commit = computeWorkspaceCommitment(pepper, workspaceSeed, envNonce);
            byte[] manifestBlob = wrapManifest(manifest, manifestKey);
            return new WorkspaceSealedBundle(envelope, commit, manifestBlob);
        } finally {
            VaultStorage.wipe(workspaceSeed);
            VaultStorage.wipe(manifestKey);
            VaultStorage.wipe(envNonce);
            VaultStorage.tryDestroy(kek);
            for (byte[] c : slotCommitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    private static WorkspaceSealedBundle createDummyNoiseBundle() {
        byte[] env = new byte[ENVELOPE_BYTES];
        byte[] cmt = new byte[32];
        byte[] man = new byte[MANIFEST_BLOB_BYTES];
        VaultStorage.fillRandomBytes(env);
        VaultStorage.fillRandomBytes(cmt);
        VaultStorage.fillRandomBytes(man);
        return new WorkspaceSealedBundle(env, cmt, man);
    }

    private void recordCoercionAccess(
            VaultHeaderV32 header,
            byte[] workspaceSeed,
            int priorShieldLevel,
            char[] guess
    ) throws IOException, GeneralSecurityException {
        String tokenId = CanaryTokenInjector.deriveTokenId(header.vaultSalt, workspaceSeed, 0);
        String canaryUrl = CanaryTokenInjector.buildCanaryUrl(tokenId);
        ForwardSecureAuditLog.appendEntry(
                auditLogFile,
                auditKeyFile,
                header.auditGenesisHash,
                tokenId,
                0,
                COERCION_VERDICT,
                priorShieldLevel,
                guess,
                canaryUrl,
                null
        );

        String envCanary = System.getenv("SMARTVAULT_CANARY_URL");
        if (envCanary != null && !envCanary.isBlank()) {
            CanaryTokenInjector.appendTelemetry(
                    canaryTelemetryFile,
                    tokenId,
                    0,
                    canaryUrl,
                    COERCION_VERDICT,
                    priorShieldLevel,
                    guess,
                    null
            );
            fireCanaryWebhookAsync(canaryUrl);
        }
    }

    private static void fireCanaryWebhookAsync(String canaryUrl) {
        Thread hookThread = new Thread(() -> {
            try {
                HttpClient client = HttpClient.newBuilder()
                        .connectTimeout(Duration.ofSeconds(2))
                        .build();
                HttpRequest req = HttpRequest.newBuilder(URI.create(canaryUrl))
                        .timeout(Duration.ofSeconds(2))
                        .GET()
                        .build();
                client.send(req, HttpResponse.BodyHandlers.discarding());
            } catch (Exception ignored) {
                // Silent fire-and-forget when offline or unreachable
            }
        }, "SmartVaultV32-CanaryHook");
        hookThread.setDaemon(true);
        hookThread.start();
    }

    private List<Path> listAllSlotFilesSorted() throws IOException {
        List<Path> paths = new ArrayList<>();
        if (!Files.isDirectory(vaultDir)) {
            return paths;
        }
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v32_slot_*.vault")) {
            for (Path p : stream) {
                if (Files.isRegularFile(p)) {
                    paths.add(p);
                }
            }
        }
        paths.sort(Comparator.comparing(p -> p.getFileName().toString()));
        return paths;
    }

    private static byte[] wrapSingleEnvelope(
            byte[] workspaceSeed,
            byte[] manifestKey,
            byte[] envNonce,
            SecretKey coreKek
    ) throws GeneralSecurityException {
        byte[] plain = new byte[ENVELOPE_PAYLOAD_BYTES];
        System.arraycopy(workspaceSeed, 0, plain, 0, SEED_BYTES);
        System.arraycopy(manifestKey, 0, plain, SEED_BYTES, SEED_BYTES);
        System.arraycopy(envNonce, 0, plain, SEED_BYTES * 2, ENV_NONCE_BYTES);

        byte[] baseIv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(baseIv);
        byte[] ct = null;
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.ENCRYPT_MODE, coreKek, new IvParameterSpec(baseIv));
            ct = ctr.doFinal(plain);

            byte[] out = new byte[ENVELOPE_BYTES];
            System.arraycopy(baseIv, 0, out, 0, CTR_IV_BYTES);
            System.arraycopy(ct, 0, out, CTR_IV_BYTES, ct.length);
            return out;
        } finally {
            VaultStorage.wipe(plain);
            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
        }
    }

    private static byte[] unwrapSingleEnvelope(
            byte[] envelope,
            SecretKey coreKek,
            byte[] vaultSalt,
            byte[] reconstructedPepper,
            int shieldLevel,
            char[] shiftChars
    ) throws Exception {
        byte[] baseIv = Arrays.copyOfRange(envelope, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(envelope, CTR_IV_BYTES, envelope.length);
        try {
            for (int i = shieldLevel - 1; i >= 0; i--) {
                SecretKey layerKey = VaultStorage.deriveFastHkdfLayerKey(
                        vaultSalt, reconstructedPepper, i, shiftChars[i]);
                byte[] layerIv = deriveLayerCtrIv(baseIv, i);
                try {
                    Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
                    ctr.init(Cipher.DECRYPT_MODE, layerKey, new IvParameterSpec(layerIv));
                    byte[] next = ctr.doFinal(ct);
                    VaultStorage.wipe(ct);
                    ct = next;
                } finally {
                    VaultStorage.wipe(layerIv);
                    VaultStorage.tryDestroy(layerKey);
                }
            }
            Cipher inner = Cipher.getInstance("AES/CTR/NoPadding");
            inner.init(Cipher.DECRYPT_MODE, coreKek, new IvParameterSpec(baseIv));
            return inner.doFinal(ct);
        } finally {
            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
        }
    }

    private static void peelSharedShieldLayersOnEnvelopeInPlace(
            byte[] envelope,
            byte[] vaultSalt,
            byte[] reconstructedPepper,
            int shieldLevel,
            char[] shiftChars
    ) throws Exception {
        byte[] baseIv = Arrays.copyOfRange(envelope, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(envelope, CTR_IV_BYTES, envelope.length);
        try {
            for (int i = shieldLevel - 1; i >= 0; i--) {
                SecretKey layerKey = VaultStorage.deriveFastHkdfLayerKey(
                        vaultSalt, reconstructedPepper, i, shiftChars[i]);
                byte[] layerIv = deriveLayerCtrIv(baseIv, i);
                try {
                    Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
                    ctr.init(Cipher.DECRYPT_MODE, layerKey, new IvParameterSpec(layerIv));
                    byte[] next = ctr.doFinal(ct);
                    VaultStorage.wipe(ct);
                    ct = next;
                } finally {
                    VaultStorage.wipe(layerIv);
                    VaultStorage.tryDestroy(layerKey);
                }
            }
            System.arraycopy(ct, 0, envelope, CTR_IV_BYTES, ct.length);
        } finally {
            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
        }
    }

    private static UnlockResult tryMatchEnvelope(
            int pairIndex,
            byte[] plainEnvelope,
            byte[] expectedCommit,
            byte[] encryptedManifest,
            byte[] pepper,
            SecretKey coreKek
    ) throws IOException, GeneralSecurityException {
        if (plainEnvelope == null || plainEnvelope.length != ENVELOPE_PAYLOAD_BYTES
                || expectedCommit == null || expectedCommit.length != 32) {
            return null;
        }
        byte[] seed = Arrays.copyOfRange(plainEnvelope, 0, SEED_BYTES);
        byte[] manKey = Arrays.copyOfRange(plainEnvelope, SEED_BYTES, SEED_BYTES * 2);
        byte[] nonce = Arrays.copyOfRange(plainEnvelope, SEED_BYTES * 2, ENVELOPE_PAYLOAD_BYTES);
        byte[] actualCommit = computeWorkspaceCommitment(pepper, seed, nonce);
        byte[] manPlain = null;
        try {
            if (!MessageDigest.isEqual(actualCommit, expectedCommit)) {
                return null;
            }
            manPlain = decryptManifestBytes(encryptedManifest, manKey);
            WorkspaceManifest manifest = parseManifest(manPlain);

            // Transfer ownership of seed, manKey, nonce, and clone of coreKek to UnlockResult
            SecretKey kekCopy = new SecretKeySpec(coreKek.getEncoded(), "AES");
            UnlockResult res = new UnlockResult(
                    manifest.role(), pairIndex, seed, kekCopy, manKey, nonce, manifest);
            seed = null;
            manKey = null;
            nonce = null;
            return res;
        } finally {
            VaultStorage.wipe(actualCommit);
            VaultStorage.wipe(manPlain);
            VaultStorage.wipe(seed);
            VaultStorage.wipe(manKey);
            VaultStorage.wipe(nonce);
        }
    }

    private static byte[] wrapManifest(WorkspaceManifest manifest, byte[] manifestKey)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(MANIFEST_MAGIC);
            out.writeByte(manifest.role().getCode());
            out.writeInt(manifest.slotFileNames().size());
            for (int i = 0; i < manifest.slotFileNames().size(); i++) {
                out.writeUTF(manifest.slotFileNames().get(i));
                out.writeUTF(manifest.targetPlainFiles().get(i).toAbsolutePath().toString());
                long sz = (i < manifest.targetPlainSizes().size())
                        ? manifest.targetPlainSizes().get(i)
                        : 0L;
                out.writeLong(sz);
            }
            writeBytes(out, manifest.batchCommitment());
        }
        byte[] raw = baos.toByteArray();
        int paddedLen = MANIFEST_BLOCK_BYTES;
        while (paddedLen < raw.length) {
            paddedLen += 4096;
        }
        byte[] padded = new byte[paddedLen];
        VaultStorage.fillRandomBytes(padded);
        System.arraycopy(raw, 0, padded, 0, raw.length);

        byte[] iv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(iv);
        byte[] ct = null;
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(manifestKey, "AES"), new IvParameterSpec(iv));
            ct = ctr.doFinal(padded);
            byte[] out = new byte[CTR_IV_BYTES + ct.length];
            System.arraycopy(iv, 0, out, 0, CTR_IV_BYTES);
            System.arraycopy(ct, 0, out, CTR_IV_BYTES, ct.length);
            return out;
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.wipe(padded);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
        }
    }

    private static byte[] decryptManifestBytes(byte[] blob, byte[] manifestKey)
            throws GeneralSecurityException {
        byte[] iv = Arrays.copyOfRange(blob, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(blob, CTR_IV_BYTES, blob.length);
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.DECRYPT_MODE, new SecretKeySpec(manifestKey, "AES"), new IvParameterSpec(iv));
            return ctr.doFinal(ct);
        } finally {
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
        }
    }

    private static WorkspaceManifest parseManifest(byte[] plain) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plain))) {
            byte[] magic = new byte[MANIFEST_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(MANIFEST_MAGIC, magic)) {
                throw new IOException("Invalid V3.2 manifest magic.");
            }
            WorkspaceRole role = WorkspaceRole.fromCode(in.readByte());
            int count = in.readInt();
            if (count < 0) {
                throw new IOException("Corrupt V3.2 manifest count: " + count);
            }
            List<String> slotNames = new ArrayList<>(count);
            List<Path> files = new ArrayList<>(count);
            List<Long> sizes = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                slotNames.add(in.readUTF());
                files.add(Path.of(in.readUTF()));
                sizes.add(in.readLong());
            }
            byte[] batchCmt = readBytes(in);
            return new WorkspaceManifest(role, slotNames, files, sizes, batchCmt);
        }
    }

    private static byte[] computeWorkspaceCommitment(
            byte[] pepper, byte[] workspaceSeed, byte[] envNonce
    ) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(pepper, "HmacSHA256"));
        mac.update("SV32-WS-COMMIT".getBytes(StandardCharsets.US_ASCII));
        mac.update(workspaceSeed);
        mac.update(envNonce);
        return mac.doFinal();
    }

    private static void ratchetCtrEnvelopeInPlace(byte[] ivAndCt, SecretKey layerKey, int layerIndex)
            throws GeneralSecurityException {
        byte[] baseIv = Arrays.copyOfRange(ivAndCt, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(ivAndCt, CTR_IV_BYTES, ivAndCt.length);
        byte[] layerIv = deriveLayerCtrIv(baseIv, layerIndex);
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.ENCRYPT_MODE, layerKey, new IvParameterSpec(layerIv));
            byte[] nextCt = ctr.doFinal(ct);
            System.arraycopy(nextCt, 0, ivAndCt, CTR_IV_BYTES, nextCt.length);
            VaultStorage.wipe(nextCt);
        } finally {
            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
            VaultStorage.wipe(layerIv);
        }
    }

    private static byte[] deriveLayerCtrIv(byte[] baseIv, int layerIndex)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(baseIv);
        md.update(("V32_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
        byte[] full = md.digest();
        try {
            return Arrays.copyOf(full, CTR_IV_BYTES);
        } finally {
            VaultStorage.wipe(full);
        }
    }

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0) {
            throw new IOException("Corrupt V3.2 structure length: " + len);
        }
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
