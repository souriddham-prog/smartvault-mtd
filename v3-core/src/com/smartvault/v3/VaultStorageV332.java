package com.smartvault.v3;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Final audit-hardened v3.3.2 dual-workspace cryptographic storage engine.
 * <p>
 * Closes all v3.3.1 Critical, High, and Medium Java findings:
 * <ul>
 *   <li>Strict {@code Files.getFileStore} separation for external Share 2 with in-memory {@code CREATE_NEW} write.</li>
 *   <li>Full AEAD slot decryption verification before plaintext deletion, recoverable commit marker, and no post-delete rollback.</li>
 *   <li>Owner-pinned audit root ({@code SHA-256(sealed_k0)} in {@code .svkey}) and single atomic audit journal with crash replay.</li>
 *   <li>Zero password-derived hashes in audit entries.</li>
 *   <li>Generation-based re-sealing ({@code gen + 1}) with old-slot pruning only after manifest commit.</li>
 *   <li>Pre-check pepper-authenticated attempt accounting ({@code HKDF(P, salt, "SV332-ATTEMPT-MAC")}).</li>
 *   <li>Constant-length header padding across all shield levels and single vs. dual workspace modes.</li>
 * </ul>
 */
public final class VaultStorageV332 {

    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    public static final int ENV_NONCE_BYTES = 16;
    public static final int ENVELOPE_PAYLOAD_BYTES = SEED_BYTES * 2 + ENV_NONCE_BYTES; // 80
    public static final int ENVELOPE_BYTES = CTR_IV_BYTES + ENVELOPE_PAYLOAD_BYTES;    // 96
    public static final int MANIFEST_BLOCK_BYTES = 8192;
    public static final int MANIFEST_BYTES = CTR_IV_BYTES + MANIFEST_BLOCK_BYTES;      // 8208
    public static final int MAC_BYTES = 32;
    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    public static final int MAX_CHALLENGE_SLOTS = 8;
    public static final int KEY_SLOT_BYTES = 64; // 2-byte length + 62-byte padded X25519 X.509 payload

    private static final byte[] MAGIC = "SVLT332\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAN_MAGIC = "SV332MN\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OWNER_BUNDLE_MAGIC = "SV332KEY".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHARE_FILE_MAGIC = "SV32SHP\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_DOMAIN = "SV332-WS-COMMIT".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MANIFEST_MAC_INFO = "SV332-MANIFEST-MAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ATTEMPT_MAC_INFO = "SV332-ATTEMPT-MAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PATH_BIND_PREFIX = "SV332-PATH:".getBytes(StandardCharsets.UTF_8);

    @FunctionalInterface
    interface StoreComparator {
        boolean sameStore(Path a, Path b) throws IOException;
    }

    @FunctionalInterface
    interface PlaintextDeleter {
        boolean delete(Path p) throws IOException;
    }

    public static final class Header {
        public int shieldLevel;
        public int failedAttempts;
        public boolean hardLocked;
        public byte[] salt = new byte[16];
        public byte[] pepperCommitment = new byte[32];
        public byte[] auditGenesisHash = new byte[32];
        public byte[] attemptMac = new byte[MAC_BYTES];
        public byte[] ownerPublicKey = new byte[0];
        public byte[] bloomBlob = new byte[PepperedBloomFilter.BLOB_BYTES];
        public byte[] envelopeA = new byte[ENVELOPE_BYTES];
        public byte[] commitA = new byte[32];
        public byte[] manifestA = new byte[MANIFEST_BYTES];
        public byte[] manifestMacA = new byte[MAC_BYTES];
        public byte[] envelopeB = new byte[ENVELOPE_BYTES];
        public byte[] commitB = new byte[32];
        public byte[] manifestB = new byte[MANIFEST_BYTES];
        public byte[] manifestMacB = new byte[MAC_BYTES];
        public final List<byte[]> challengePubKeys = new ArrayList<>();

        public void wipe() {
            VaultStorage.wipe(salt);
            VaultStorage.wipe(pepperCommitment);
            VaultStorage.wipe(auditGenesisHash);
            VaultStorage.wipe(attemptMac);
            VaultStorage.wipe(bloomBlob);
            VaultStorage.wipe(envelopeA);
            VaultStorage.wipe(commitA);
            VaultStorage.wipe(manifestA);
            VaultStorage.wipe(manifestMacA);
            VaultStorage.wipe(envelopeB);
            VaultStorage.wipe(commitB);
            VaultStorage.wipe(manifestB);
            VaultStorage.wipe(manifestMacB);
            for (byte[] pk : challengePubKeys) {
                VaultStorage.wipe(pk);
            }
            challengePubKeys.clear();
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
        }
    }

    public enum Role { NONE, PRIMARY, ALTERNATE }

    public record Workspace(
            Role role,
            int pairIndex,
            long generation,
            byte[] seed,
            byte[] manifestKey,
            byte[] envelopeNonce,
            SecretKey coreKek,
            List<String> slots,
            List<String> paths,
            List<Long> sizes,
            byte[] batchCommitment,
            byte[] manifestBlob,
            byte[] manifestMac
    ) {
        public boolean matched() {
            return role == Role.PRIMARY || role == Role.ALTERNATE;
        }

        public void wipe() {
            VaultStorage.wipe(seed);
            VaultStorage.wipe(manifestKey);
            VaultStorage.wipe(envelopeNonce);
            VaultStorage.tryDestroy(coreKek);
            VaultStorage.wipe(batchCommitment);
            VaultStorage.wipe(manifestBlob);
            VaultStorage.wipe(manifestMac);
        }
    }

    public record OwnerKeyBundle(byte[] ownerPrivPkcs8, byte[] auditRootPin) {
        public void wipe() {
            VaultStorage.wipe(ownerPrivPkcs8);
            VaultStorage.wipe(auditRootPin);
        }
    }

    private record StagedWrite(Path tmpPath, Path targetPath) {}

    private record StagedBundle(
            byte[] env,
            byte[] commit,
            byte[] manifest,
            byte[] manifestMac,
            List<StagedWrite> stagedSlots,
            List<byte[]> slotCommitments,
            List<byte[]> slotPathHashes,
            byte[] seedCopy
    ) {
        void wipe() {
            VaultStorage.wipe(env);
            VaultStorage.wipe(commit);
            VaultStorage.wipe(manifest);
            VaultStorage.wipe(manifestMac);
            VaultStorage.wipe(seedCopy);
            for (byte[] c : slotCommitments) VaultStorage.wipe(c);
            for (byte[] h : slotPathHashes) VaultStorage.wipe(h);
        }
    }

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path commitMarkerFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path share1File;
    private final Path share2ConfigFile;
    private final Path sessionFilesDir;
    private final Path auditLogFile;
    private final Path auditSealedK0File;
    private final Path auditJournalFile;
    private final StoreComparator storeComparator;

    public VaultStorageV332() {
        this(VaultStorage.resolveBaseDir());
    }

    public VaultStorageV332(Path base) {
        this(base, VaultStorageV332::areSameFileStore);
    }

    VaultStorageV332(Path base, StoreComparator storeComparator) {
        this.baseDir = base;
        this.vaultDir = base.resolve("v332");
        this.headerFile = vaultDir.resolve("vault_v332.header");
        this.commitMarkerFile = vaultDir.resolve(".init_commit.marker");
        this.keysDir = base.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v332.svkey");
        this.share1File = vaultDir.resolve("pepper_share_1.svp");
        this.share2ConfigFile = vaultDir.resolve(".share2_location.cfg");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.auditLogFile = vaultDir.resolve("audit_chain.log");
        this.auditSealedK0File = vaultDir.resolve(".audit_k0.sealed");
        this.auditJournalFile = vaultDir.resolve(".audit_journal.dat");
        this.storeComparator = storeComparator;
    }

    public Path getBaseDir() { return baseDir; }
    public Path getVaultDir() { return vaultDir; }
    public Path getHeaderFile() { return headerFile; }
    public Path getCommitMarkerFile() { return commitMarkerFile; }
    public Path getKeysDir() { return keysDir; }
    public Path getOwnerKeyFile() { return ownerKeyFile; }
    public Path getShare1File() { return share1File; }
    public Path getShare2ConfigFile() { return share2ConfigFile; }
    public Path getSessionFilesDir() { return sessionFilesDir; }
    public Path getAuditLogFile() { return auditLogFile; }
    public Path getAuditSealedK0File() { return auditSealedK0File; }
    public Path getAuditJournalFile() { return auditJournalFile; }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.isRegularFile(headerFile);
    }

    public ForwardSecureAuditLogV332 openAuditLog(Header h) {
        return new ForwardSecureAuditLogV332(
                auditLogFile, auditSealedK0File, auditJournalFile, h.auditGenesisHash);
    }

    public Path loadShare2PathConfig() {
        if (Files.isRegularFile(share2ConfigFile)) {
            try {
                String txt = Files.readString(share2ConfigFile, StandardCharsets.UTF_8).trim();
                if (!txt.isEmpty()) {
                    return Path.of(txt);
                }
            } catch (IOException ignored) {
                // Ignore unreadable config
            }
        }
        return null;
    }

    /**
     * Resolves real/canonical parent directories and compares {@code Files.getFileStore}
     * rather than root paths (accurately handling distinct POSIX mounts under {@code /}).
     */
    public static boolean areSameFileStore(Path share1Parent, Path share2Parent) throws IOException {
        Path real1 = findNearestExistingRealAncestor(share1Parent);
        Path real2 = findNearestExistingRealAncestor(share2Parent);
        if (real1 == null || real2 == null) {
            return true;
        }
        return Files.getFileStore(real1).equals(Files.getFileStore(real2));
    }

    public void validateExternalShare2Path(Path share2Path) throws IOException {
        if (share2Path == null) {
            throw new IllegalArgumentException("External share path required");
        }
        ensureDirectories();
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        if (Files.exists(normShare2, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isDirectory(normShare2)) {
                throw new IllegalArgumentException("External Share 2 path must be a file, not a directory: " + normShare2);
            }
            throw new FileAlreadyExistsException(
                    "External Share 2 target already exists and will not be overwritten: " + normShare2);
        }
        Path parent = normShare2.getParent();
        if (parent == null) {
            throw new IllegalArgumentException("External Share 2 path must have a parent directory.");
        }
        Path normVaultDir = vaultDir.toAbsolutePath().normalize();
        Path normKeysDir = keysDir.toAbsolutePath().normalize();
        if (parent.equals(normVaultDir) || normShare2.startsWith(normVaultDir)) {
            throw new IllegalArgumentException("External Share 2 cannot reside inside " + normVaultDir);
        }
        if (parent.equals(normKeysDir) || normShare2.startsWith(normKeysDir)) {
            throw new IllegalArgumentException("External Share 2 cannot reside inside " + normKeysDir);
        }
        Path realVault = vaultDir.toRealPath();
        Path realShare2Parent = findNearestExistingRealAncestor(parent);
        if (realShare2Parent == null) {
            throw new IllegalArgumentException("External Share 2 parent path has no existing volume: " + parent);
        }
        if (realShare2Parent.equals(realVault) || realShare2Parent.startsWith(realVault)) {
            throw new IllegalArgumentException("External Share 2 resolves inside vault directory: " + realVault);
        }
        if (Files.exists(keysDir) && realShare2Parent.equals(keysDir.toRealPath())) {
            throw new IllegalArgumentException("External Share 2 resolves inside keys directory.");
        }
        if (storeComparator.sameStore(realVault, realShare2Parent)) {
            throw new IllegalArgumentException(
                    "External Share 2 must reside on a separate FileStore/volume from Share 1 (" + realVault + ").");
        }
    }

    /**
     * Detects and cleans up or finishes an interrupted initialization commit using {@code .init_commit.marker}.
     */
    public void recoverInterruptedInitIfPresent() throws IOException {
        if (!Files.isRegularFile(commitMarkerFile)) {
            return;
        }
        if (Files.isRegularFile(headerFile)) {
            // Header reached final location; verify it is readable and clear marker
            try {
                Header h = loadHeader();
                h.wipe();
                Files.deleteIfExists(commitMarkerFile);
                return;
            } catch (IOException ignored) {
                // Fall through to clean partial state if header was corrupt
            }
        }
        List<String> lines = Files.readAllLines(commitMarkerFile, StandardCharsets.UTF_8);
        for (String line : lines) {
            String trimmed = line.trim();
            if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
                deleteQuietly(Path.of(trimmed));
            }
        }
        deleteQuietly(commitMarkerFile);
    }

    public ShamirThresholdPepper.SplitResult initializeVault(
            List<Path> primaryFiles,
            char[] primaryPass,
            List<Path> alternateFiles,
            char[] alternatePass,
            char[] recoveryPass,
            Path share2Path,
            Consumer<String> logger
    ) throws Exception {
        return initializeVaultInternal(
                primaryFiles, primaryPass, alternateFiles, alternatePass, recoveryPass,
                share2Path, Files::deleteIfExists, logger);
    }

    ShamirThresholdPepper.SplitResult initializeVaultInternal(
            List<Path> primaryFiles,
            char[] primaryPass,
            List<Path> alternateFiles,
            char[] alternatePass,
            char[] recoveryPass,
            Path share2Path,
            PlaintextDeleter plaintextDeleter,
            Consumer<String> logger
    ) throws Exception {
        recoverInterruptedInitIfPresent();
        if (Files.exists(headerFile)) {
            throw new IllegalStateException(
                    "Vault already initialized at " + headerFile + "; explicit vault reset required.");
        }
        if (primaryFiles == null || primaryFiles.isEmpty() || primaryPass == null || primaryPass.length < 4) {
            throw new IllegalArgumentException("A primary file and password of at least four characters are required");
        }
        boolean dual = alternatePass != null && alternatePass.length > 0;
        if (dual && Arrays.equals(primaryPass, alternatePass)) {
            throw new IllegalArgumentException("Workspace passwords must differ");
        }
        if (recoveryPass == null || recoveryPass.length < EncryptedKeyStore.MIN_RECOVERY_PASSPHRASE_LEN) {
            throw new IllegalArgumentException(
                    "Recovery passphrase must be at least " + EncryptedKeyStore.MIN_RECOVERY_PASSPHRASE_LEN + " characters.");
        }

        ensureDirectories();
        validateExternalShare2Path(share2Path);
        Path resolvedShare2 = share2Path.toAbsolutePath().normalize();
        if (resolvedShare2.getParent() != null) {
            Files.createDirectories(resolvedShare2.getParent());
        }
        if (Files.exists(ownerKeyFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(
                    "Owner key file already exists and will not be overwritten: " + ownerKeyFile);
        }

        List<Path> normPrimary = validateAndCanonicalizeInputs(primaryFiles);
        List<Path> normAlt = dual && alternateFiles != null
                ? validateAndCanonicalizeInputs(alternateFiles)
                : List.of();
        Set<Path> primarySet = new HashSet<>(normPrimary);
        for (Path ap : normAlt) {
            if (primarySet.contains(ap)) {
                throw new IllegalArgumentException("Duplicate file across primary and alternate workspaces: " + ap);
            }
        }

        byte[] pepper = new byte[32];
        VaultStorage.fillRandomBytes(pepper);
        ShamirThresholdPepper.SplitResult split = null;
        StagedBundle bundleA = null;
        StagedBundle bundleB = null;
        Header h = new Header();
        KeyPair kp = null;
        byte[] ownerPriv = null;
        ForwardSecureAuditLogV332.StagedAuditInit stagedAudit = null;
        List<StagedWrite> stagedWrites = new ArrayList<>();
        List<Path> committedTargets = new ArrayList<>();
        boolean ownerKeyCreated = false;
        boolean share2Created = false;
        boolean commitVerified = false;

        try {
            split = ShamirThresholdPepper.split(pepper);
            VaultStorage.fillRandomBytes(h.salt);
            h.pepperCommitment = Arrays.copyOf(split.pepperSha3_256(), 32);
            h.auditGenesisHash = ForwardSecureAuditLogV332.computeGenesisHash(h.salt);
            h.attemptMac = computeAttemptMac(pepper, h.salt, 0, 0, false);
            h.bloomBlob = PepperedBloomFilter.encrypt(primaryPass, pepper, h.salt, new SecureRandom());

            kp = VaultStorage.generateX25519KeyPair();
            h.ownerPublicKey = kp.getPublic().getEncoded();
            ownerPriv = kp.getPrivate().getEncoded();

            stagedAudit = ForwardSecureAuditLogV332.stageInitialArtifacts(
                    auditSealedK0File, auditJournalFile, h.auditGenesisHash, kp.getPublic());
            byte[] auditRootPin = stagedAudit.getRootPinCopy();
            try {
                byte[] bundlePayload = encodeOwnerKeyBundle(ownerPriv, auditRootPin);
                byte[] svkeyEnvelope = encryptSvkeyEnvelopeInMemory(bundlePayload, recoveryPass);
                VaultStorage.wipe(bundlePayload);
                try {
                    writeCreateNewSyncedHardened(ownerKeyFile, svkeyEnvelope, logger);
                    ownerKeyCreated = true;
                } finally {
                    VaultStorage.wipe(svkeyEnvelope);
                }
            } finally {
                VaultStorage.wipe(auditRootPin);
            }

            // Stage Share 1 and Share 2 config locally; write Share 2 directly in memory via CREATE_NEW
            byte[] s1Bytes = serializeShareInMemory(split.share1());
            byte[] s2Bytes = serializeShareInMemory(split.share2());
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV332.stageTempFile(share1File, s1Bytes), share1File));
                writeCreateNewSyncedHardened(resolvedShare2, s2Bytes, logger);
                share2Created = true;
            } finally {
                VaultStorage.wipe(s1Bytes);
                VaultStorage.wipe(s2Bytes);
            }

            byte[] s2Cfg = resolvedShare2.toString().getBytes(StandardCharsets.UTF_8);
            stagedWrites.add(new StagedWrite(
                    ForwardSecureAuditLogV332.stageTempFile(share2ConfigFile, s2Cfg), share2ConfigFile));

            // Stage slots (generation 0) + full AEAD round-trip verification of each staged slot
            bundleA = stageWorkspaceBundle(Role.PRIMARY, 0L, normPrimary, primaryPass, h.salt, pepper);
            bundleB = dual
                    ? stageWorkspaceBundle(Role.ALTERNATE, 0L, normAlt, alternatePass, h.salt, pepper)
                    : dummyBundle();
            stagedWrites.addAll(bundleA.stagedSlots());
            stagedWrites.addAll(bundleB.stagedSlots());

            byte[] coin = new byte[1];
            new SecureRandom().nextBytes(coin);
            if ((coin[0] & 1) == 0) {
                putBundle(h, true, bundleA);
                putBundle(h, false, bundleB);
            } else {
                putBundle(h, true, bundleB);
                putBundle(h, false, bundleA);
            }

            byte[] headerBytes = serializeHeader(h);
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV332.stageTempFile(headerFile, headerBytes), headerFile));
            } finally {
                VaultStorage.wipe(headerBytes);
            }

            // Write recoverable commit marker before atomic moves
            writeCommitMarker(stagedWrites);

            for (StagedWrite sw : stagedWrites) {
                ForwardSecureAuditLogV332.atomicMoveHardened(sw.tmpPath(), sw.targetPath(), logger);
                committedTargets.add(sw.targetPath());
            }
            stagedAudit.commit(logger);
            committedTargets.add(auditSealedK0File);
            committedTargets.add(auditJournalFile);
            if (!Files.exists(auditLogFile)) {
                ForwardSecureAuditLogV332.atomicWriteSyncHardened(auditLogFile, new byte[0], logger);
                committedTargets.add(auditLogFile);
            }

            // Full AEAD slot decryption verification on committed slots BEFORE touching any plaintext
            verifyCommittedArtifactsFullAead(bundleA, normPrimary, bundleB, normAlt, resolvedShare2);
            commitVerified = true;
            deleteQuietly(commitMarkerFile);

            // Plaintext deletion phase: NEVER roll back committed vault if any deletion fails
            List<Path> allPlaintexts = new ArrayList<>(normPrimary.size() + normAlt.size());
            allPlaintexts.addAll(normPrimary);
            allPlaintexts.addAll(normAlt);
            for (Path p : allPlaintexts) {
                try {
                    plaintextDeleter.delete(p);
                } catch (Exception delEx) {
                    if (logger != null) {
                        logger.accept("[WARN] Vault committed, but failed to delete original plaintext "
                                + p + ": " + delEx.getMessage());
                    }
                }
            }
            return split;
        } catch (Exception ex) {
            if (!commitVerified) {
                if (split != null) {
                    split.wipeAllShares();
                }
                for (StagedWrite sw : stagedWrites) {
                    deleteQuietly(sw.tmpPath());
                }
                if (stagedAudit != null) {
                    stagedAudit.cleanupTemps();
                }
                for (Path committed : committedTargets) {
                    deleteQuietly(committed);
                }
                if (ownerKeyCreated) {
                    deleteQuietly(ownerKeyFile);
                }
                if (share2Created) {
                    deleteQuietly(resolvedShare2);
                }
                deleteQuietly(commitMarkerFile);
            }
            throw ex;
        } finally {
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(ownerPriv);
            if (kp != null) {
                VaultStorage.tryDestroy(kp.getPrivate());
            }
            h.wipe();
            if (bundleA != null) bundleA.wipe();
            if (bundleB != null) bundleB.wipe();
        }
    }

    /**
     * Explicit reset of all v3.3.2 vault state inside {@code vaultDir} (and owner key in {@code keysDir}).
     */
    public void resetVault() throws IOException {
        cleanupSessionFiles();
        deleteQuietly(commitMarkerFile);
        deleteQuietly(headerFile);
        deleteQuietly(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        deleteQuietly(share1File);
        deleteQuietly(share1File.resolveSibling(share1File.getFileName().toString() + ".tmp"));
        deleteQuietly(share2ConfigFile);
        deleteQuietly(share2ConfigFile.resolveSibling(share2ConfigFile.getFileName().toString() + ".tmp"));
        deleteQuietly(auditSealedK0File);
        deleteQuietly(auditSealedK0File.resolveSibling(auditSealedK0File.getFileName().toString() + ".tmp"));
        deleteQuietly(auditJournalFile);
        deleteQuietly(auditJournalFile.resolveSibling(auditJournalFile.getFileName().toString() + ".tmp"));
        deleteQuietly(auditLogFile);
        deleteQuietly(ownerKeyFile);
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v332_slot_*.vault*")) {
                for (Path p : s) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    public static OwnerKeyBundle loadOwnerKeyBundle(Path svkeyPath, char[] recoveryPassphrase)
            throws IOException, GeneralSecurityException {
        byte[] decrypted = EncryptedKeyStore.loadDecryptedKey(svkeyPath, recoveryPassphrase);
        try {
            if (decrypted.length >= OWNER_BUNDLE_MAGIC.length + 2 + 32) {
                boolean hasMagic = true;
                for (int i = 0; i < OWNER_BUNDLE_MAGIC.length; i++) {
                    if (decrypted[i] != OWNER_BUNDLE_MAGIC[i]) {
                        hasMagic = false;
                        break;
                    }
                }
                if (hasMagic) {
                    try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(decrypted))) {
                        byte[] m = new byte[OWNER_BUNDLE_MAGIC.length];
                        in.readFully(m);
                        int privLen = in.readUnsignedShort();
                        if (privLen <= 0 || privLen > 1024) {
                            throw new GeneralSecurityException("Invalid owner private key length in .svkey bundle");
                        }
                        byte[] priv = new byte[privLen];
                        in.readFully(priv);
                        byte[] pin = new byte[32];
                        in.readFully(pin);
                        if (in.read() != -1) {
                            VaultStorage.wipe(priv);
                            VaultStorage.wipe(pin);
                            throw new GeneralSecurityException("Trailing bytes in .svkey bundle");
                        }
                        return new OwnerKeyBundle(priv, pin);
                    }
                }
            }
            return new OwnerKeyBundle(Arrays.copyOf(decrypted, decrypted.length), new byte[0]);
        } finally {
            VaultStorage.wipe(decrypted);
        }
    }

    public byte[] reconstructPepper(Header h, ShamirThresholdPepper.Share other)
            throws IOException, GeneralSecurityException {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        ShamirThresholdPepper.Share one = ShamirThresholdPepper.loadShareFile(share1File);
        try {
            return ShamirThresholdPepper.reconstruct(one, other, h.pepperCommitment);
        } finally {
            one.wipe();
        }
    }

    public void verifyAttemptMac(Header h, byte[] pepper) throws GeneralSecurityException {
        byte[] expected = computeAttemptMac(pepper, h.salt, h.failedAttempts, h.shieldLevel, h.hardLocked);
        try {
            if (!MessageDigest.isEqual(h.attemptMac, expected)) {
                throw new AEADBadTagException("Attempt accounting MAC verification failed.");
            }
        } finally {
            VaultStorage.wipe(expected);
        }
    }

    /**
     * Pre-check authenticated attempt reservation:
     * verifies the pepper-bound attempt MAC, refuses hard-locked vaults, increments
     * {@code failedAttempts}, updates {@code attemptMac}, and durably syncs the header
     * BEFORE running Argon2id KDF/decryption.
     */
    public void beginAttempt(Header h, byte[] pepper, Consumer<String> logger)
            throws IOException, GeneralSecurityException {
        if (pepper == null || pepper.length != ShamirThresholdPepper.SECRET_BYTES) {
            throw new GeneralSecurityException("Valid 32-byte reconstructed pepper is required.");
        }
        verifyAttemptMac(h, pepper);
        if (h.hardLocked || h.failedAttempts >= MAX_ATTEMPTS) {
            if (!h.hardLocked) {
                shredOnHardLockout(h, pepper, logger);
            }
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        h.failedAttempts++;
        refreshAttemptMacInPlace(h, pepper);
        saveHeader(h, logger);
    }

    /**
     * Finalizes a failed unlock attempt after KDF/decryption did not match a real workspace:
     * shreds on attempt {@code MAX_ATTEMPTS}, or ratchets X25519 shield uniformly by attempt count.
     */
    public void finalizeFailedAttempt(
            Header h,
            byte[] pepper,
            boolean ratchetShield,
            Consumer<String> logger
    ) throws Exception {
        if (h.hardLocked) {
            return;
        }
        if (h.failedAttempts >= MAX_ATTEMPTS) {
            shredOnHardLockout(h, pepper, logger);
            return;
        }
        if (ratchetShield && h.shieldLevel < MAX_CHALLENGE_SLOTS) {
            ratchetCtrShieldLayer(h, pepper);
            refreshAttemptMacInPlace(h, pepper);
            saveHeader(h, logger);
        }
    }

    /**
     * Constant-work envelope decryption supporting X25519 shield layers and oracle-free fallback.
     * Note: call {@link #beginAttempt(Header, byte[], Consumer)} before calling this in online
     * unlock flows so the attempt counter is durably reserved prior to Argon2id.
     */
    public Workspace unlock(Header h, char[] fullGuess, byte[] pepper) throws Exception {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        if (pepper == null || pepper.length != ShamirThresholdPepper.SECRET_BYTES) {
            throw new GeneralSecurityException("Valid 32-byte reconstructed pepper is required.");
        }
        verifyAttemptMac(h, pepper);

        int currentShield = h.shieldLevel;
        if (fullGuess != null && fullGuess.length > currentShield
                && h.envelopeA != null && h.envelopeA.length == ENVELOPE_BYTES
                && h.envelopeB != null && h.envelopeB.length == ENVELOPE_BYTES) {
            char[] basePart = Arrays.copyOfRange(fullGuess, 0, fullGuess.length - currentShield);
            char[] shiftChars = Arrays.copyOfRange(fullGuess, fullGuess.length - currentShield, fullGuess.length);
            SecretKey kek = null;
            byte[] plainA = null;
            byte[] plainB = null;
            try {
                kek = VaultStorageV3.deriveCoreKekWithPepper(basePart, h.salt, pepper);
                plainA = unwrapSingleEnvelope(h.envelopeA, kek, h.salt, pepper, currentShield, shiftChars);
                plainB = unwrapSingleEnvelope(h.envelopeB, kek, h.salt, pepper, currentShield, shiftChars);

                Workspace matchA = tryMatchEnvelope(
                        0, plainA, h.commitA, h.manifestA, h.manifestMacA, h.salt, pepper, kek);
                if (matchA != null) {
                    return matchA;
                }
                Workspace matchB = tryMatchEnvelope(
                        1, plainB, h.commitB, h.manifestB, h.manifestMacB, h.salt, pepper, kek);
                if (matchB != null) {
                    return matchB;
                }

                byte[] decoy = MessageDigest.getInstance("SHA-256").digest(concat(plainA, plainB));
                return new Workspace(Role.NONE, -1, 0L, decoy, null, null, null,
                        List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(plainA);
                VaultStorage.wipe(plainB);
                VaultStorage.tryDestroy(kek);
            }
        }

        char[] safeGuess = fullGuess == null ? new char[0] : fullGuess;
        SecretKey dummyKek = VaultStorageV3.deriveCoreKekWithPepper(safeGuess, h.salt, pepper);
        byte[] raw = dummyKek.getEncoded();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(raw);
            if (h.envelopeA != null) md.update(h.envelopeA);
            if (h.envelopeB != null) md.update(h.envelopeB);
            byte[] decoy = md.digest();
            return new Workspace(Role.NONE, -1, 0L, decoy, null, null, null,
                    List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    public void completeUnlock(Header h, Workspace w, char[] fullGuess, byte[] pepper) throws Exception {
        if (!w.matched()) {
            throw new GeneralSecurityException("No workspace matched");
        }
        verifyManifestMac(h, w, pepper);
        verifyBatchCommitments(w);
        List<Path> validatedTargets = new ArrayList<>(w.paths().size());
        for (String pathStr : w.paths()) {
            validatedTargets.add(validateRestorePath(Path.of(pathStr)));
        }

        cleanupSessionFiles();
        for (int i = 0; i < w.slots().size(); i++) {
            Path target = validatedTargets.get(i);
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            byte[] file = readSlot(w.seed(), i, w.slots().get(i), target);
            try {
                ForwardSecureAuditLogV332.atomicWriteSyncHardened(target, file, null);
            } finally {
                VaultStorage.wipe(file);
            }
        }

        int priorShield = h.shieldLevel;
        if (priorShield > 0 && fullGuess != null && fullGuess.length > priorShield) {
            char[] shiftChars = Arrays.copyOfRange(fullGuess, fullGuess.length - priorShield, fullGuess.length);
            try {
                peelSharedShieldLayersOnEnvelopeInPlace(h.envelopeA, h.salt, pepper, priorShield, shiftChars);
                peelSharedShieldLayersOnEnvelopeInPlace(h.envelopeB, h.salt, pepper, priorShield, shiftChars);
            } finally {
                VaultStorage.wipe(shiftChars);
            }
        }

        byte[] freshEnv = wrapSingleEnvelope(w.seed(), w.manifestKey(), w.envelopeNonce(), w.coreKek());
        if (w.pairIndex() == 0) {
            VaultStorage.wipe(h.envelopeA);
            h.envelopeA = freshEnv;
        } else {
            VaultStorage.wipe(h.envelopeB);
            h.envelopeB = freshEnv;
        }
        h.shieldLevel = 0;
        h.failedAttempts = 0;
        for (byte[] pk : h.challengePubKeys) {
            VaultStorage.wipe(pk);
        }
        h.challengePubKeys.clear();
        refreshAttemptMacInPlace(h, pepper);
        saveHeader(h, null);

        if (w.role() == Role.ALTERNATE) {
            logAlternateAccess(h, 0, priorShield);
        }
    }

    /**
     * Generation-based re-sealing ({@code gen + 1}):
     * writes all slots under generation {@code gen + 1}, verifies full AEAD decryption, commits
     * the new manifest referencing {@code gen + 1}, and prunes old {@code gen} slots ONLY after
     * header/manifest commit succeeds.
     */
    public Workspace sealWorkspace(
            Header h,
            Workspace w,
            byte[] pepper,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        return sealWorkspaceInternal(h, w, pepper, deletePlaintext, null, logger);
    }

    Workspace sealWorkspaceInternal(
            Header h,
            Workspace w,
            byte[] pepper,
            boolean deletePlaintext,
            Runnable preManifestCommitHookForTest,
            Consumer<String> logger
    ) throws Exception {
        if (!w.matched()) {
            throw new GeneralSecurityException("No workspace matched");
        }
        long nextGen = w.generation() + 1L;
        List<String> oldSlots = new ArrayList<>(w.slots());
        List<String> newSlots = new ArrayList<>(w.paths().size());
        List<String> paths = new ArrayList<>(w.paths());
        List<Long> sizes = new ArrayList<>(paths.size());
        List<byte[]> commitments = new ArrayList<>(paths.size());
        List<StagedWrite> stagedSlots = new ArrayList<>(paths.size());
        List<Path> plaintextsToDelete = new ArrayList<>();

        try {
            for (int i = 0; i < paths.size(); i++) {
                Path p = canonicalizeForBinding(Path.of(paths.get(i)));
                String nextSlotName = randomSlot(nextGen);
                Path nextSlotPath = vaultDir.resolve(nextSlotName);
                byte[] plain;
                if (Files.exists(p)) {
                    plain = Files.readAllBytes(p);
                    if (deletePlaintext) {
                        plaintextsToDelete.add(p);
                    }
                } else {
                    Path oldSlotPath = vaultDir.resolve(oldSlots.get(i));
                    if (!Files.isRegularFile(oldSlotPath)) {
                        throw new IllegalStateException("Plaintext and encrypted slot missing for: " + p);
                    }
                    plain = readSlot(w.seed(), i, oldSlots.get(i), p);
                }

                sizes.add((long) plain.length);
                try {
                    byte[] key = VaultStorageV31.deriveSlotKey(w.seed(), i);
                    byte[] pathHash = hashCanonicalPath(p);
                    try {
                        KeyCommittingAead.SealedSlot sealed =
                                KeyCommittingAead.encryptSlot(key, i, pathHash, plain);
                        Path tmpSlot = ForwardSecureAuditLogV332.stageTempFile(nextSlotPath, sealed.envelope());
                        // Verify full AEAD round-trip on staged gen+1 slot
                        verifyStagedSlotAead(tmpSlot, key, i, pathHash, plain);
                        stagedSlots.add(new StagedWrite(tmpSlot, nextSlotPath));
                        commitments.add(sealed.keyCommitment());
                        newSlots.add(nextSlotName);
                    } finally {
                        VaultStorage.wipe(key);
                        VaultStorage.wipe(pathHash);
                    }
                } finally {
                    VaultStorage.wipe(plain);
                }
            }

            for (StagedWrite sw : stagedSlots) {
                ForwardSecureAuditLogV332.atomicMoveHardened(sw.tmpPath(), sw.targetPath(), logger);
            }

            byte[] batch = KeyCommittingAead.computeBatchCommitment(commitments);
            byte[] manPlain = encodeManifest(w.role(), nextGen, newSlots, paths, sizes, batch);
            byte[] manBlob = encryptManifest(manPlain, w.manifestKey());
            byte[] manMac = computeManifestMac(pepper, w.seed(), h.salt, manBlob, batch);
            VaultStorage.wipe(manPlain);

            if (preManifestCommitHookForTest != null) {
                preManifestCommitHookForTest.run();
            }

            if (w.pairIndex() == 0) {
                VaultStorage.wipe(h.manifestA);
                VaultStorage.wipe(h.manifestMacA);
                h.manifestA = manBlob;
                h.manifestMacA = manMac;
            } else {
                VaultStorage.wipe(h.manifestB);
                VaultStorage.wipe(h.manifestMacB);
                h.manifestB = manBlob;
                h.manifestMacB = manMac;
            }
            saveHeader(h, logger);

            // Prune old generation slots ONLY AFTER new manifest commit succeeds
            for (String oldSlot : oldSlots) {
                deleteQuietly(vaultDir.resolve(oldSlot));
            }
            for (Path p : plaintextsToDelete) {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception delEx) {
                    if (logger != null) {
                        logger.accept("[WARN] Re-sealed vault, but failed to delete plaintext "
                                + p + ": " + delEx.getMessage());
                    }
                }
            }

            SecretKey kekCopy = new SecretKeySpec(w.coreKek().getEncoded(), "AES");
            return new Workspace(
                    w.role(),
                    w.pairIndex(),
                    nextGen,
                    Arrays.copyOf(w.seed(), SEED_BYTES),
                    Arrays.copyOf(w.manifestKey(), SEED_BYTES),
                    Arrays.copyOf(w.envelopeNonce(), ENV_NONCE_BYTES),
                    kekCopy,
                    newSlots,
                    paths,
                    sizes,
                    batch,
                    Arrays.copyOf(manBlob, manBlob.length),
                    Arrays.copyOf(manMac, manMac.length)
            );
        } catch (Exception ex) {
            for (StagedWrite sw : stagedSlots) {
                deleteQuietly(sw.tmpPath());
            }
            throw ex;
        } finally {
            for (byte[] c : commitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    public void shredOnHardLockout(Header h, byte[] pepperOrNull, Consumer<String> logger)
            throws IOException, GeneralSecurityException {
        h.hardLocked = true;
        shredBytes(h.envelopeA);
        shredBytes(h.envelopeB);
        shredBytes(h.manifestA);
        shredBytes(h.manifestB);
        shredBytes(h.manifestMacA);
        shredBytes(h.manifestMacB);
        shredBytes(h.commitA);
        shredBytes(h.commitB);
        shredBytes(h.pepperCommitment);
        shredBytes(h.bloomBlob);
        for (byte[] pk : h.challengePubKeys) {
            VaultStorage.wipe(pk);
        }
        h.challengePubKeys.clear();
        if (pepperOrNull != null && pepperOrNull.length == ShamirThresholdPepper.SECRET_BYTES) {
            refreshAttemptMacInPlace(h, pepperOrNull);
        } else {
            shredBytes(h.attemptMac);
        }
        saveHeader(h, logger);

        if (Files.isRegularFile(share1File)) {
            long len = Files.size(share1File);
            byte[] zeros = new byte[(int) Math.min(Math.max(len, 64L), 4096L)];
            try {
                ForwardSecureAuditLogV332.atomicWriteSyncHardened(share1File, zeros, null);
            } finally {
                VaultStorage.wipe(zeros);
            }
            Files.deleteIfExists(share1File);
        }
    }

    public static void ratchetCtrShieldLayer(Header h, byte[] reconstructedPepper) throws Exception {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked.");
        }
        if (h.challengePubKeys.size() >= MAX_CHALLENGE_SLOTS) {
            throw new GeneralSecurityException("Maximum shield challenge slots reached.");
        }
        KeyPair ephKp = VaultStorage.generateX25519KeyPair();
        SecretKey fastLayerKey = null;
        try {
            PublicKey ownerPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(h.ownerPublicKey));
            char shiftChar = VaultStorage.deriveShiftChar(ephKp.getPrivate(), ownerPub);
            fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                    h.salt, reconstructedPepper, h.shieldLevel, shiftChar);

            ratchetCtrEnvelopeInPlace(h.envelopeA, fastLayerKey, h.shieldLevel);
            ratchetCtrEnvelopeInPlace(h.envelopeB, fastLayerKey, h.shieldLevel);

            h.challengePubKeys.add(ephKp.getPublic().getEncoded());
            h.shieldLevel++;
        } finally {
            VaultStorage.tryDestroy(ephKp.getPrivate());
            VaultStorage.tryDestroy(fastLayerKey);
        }
    }

    public static String computeShiftSuffix(Header h, byte[] ownerPrivPkcs8Bytes) throws Exception {
        if (h.hardLocked) {
            throw new IllegalStateException("Vault is hard-locked.");
        }
        if (h.challengePubKeys.isEmpty()) {
            return "";
        }
        return VaultStorage.computeShiftSuffix(ownerPrivPkcs8Bytes, h.challengePubKeys);
    }

    public void updatePasswordForUnlockedPair(
            Header h,
            Workspace w,
            char[] newBasePass,
            byte[] reconstructedPepper
    ) throws Exception {
        if (h.hardLocked || !w.matched()) {
            throw new GeneralSecurityException("Cannot update password in current vault state.");
        }
        SecretKey newKek = VaultStorageV3.deriveCoreKekWithPepper(newBasePass, h.salt, reconstructedPepper);
        try {
            byte[] reWrappedEnv = wrapSingleEnvelope(
                    w.seed(), w.manifestKey(), w.envelopeNonce(), newKek);
            if (w.pairIndex() == 0) {
                VaultStorage.wipe(h.envelopeA);
                h.envelopeA = reWrappedEnv;
            } else {
                VaultStorage.wipe(h.envelopeB);
                h.envelopeB = reWrappedEnv;
            }
            if (w.role() == Role.PRIMARY) {
                byte[] nextBloom = PepperedBloomFilter.encrypt(
                        newBasePass, reconstructedPepper, h.salt, new SecureRandom());
                VaultStorage.wipe(h.bloomBlob);
                h.bloomBlob = nextBloom;
            }
            h.shieldLevel = 0;
            h.failedAttempts = 0;
            for (byte[] pk : h.challengePubKeys) {
                VaultStorage.wipe(pk);
            }
            h.challengePubKeys.clear();
            refreshAttemptMacInPlace(h, reconstructedPepper);
            saveHeader(h, null);
        } finally {
            VaultStorage.tryDestroy(newKek);
        }
    }

    /**
     * Records coercion/alternate-workspace access without any password-derived hashes.
     */
    public void logAlternateAccess(Header h, int slotIndex, int priorShield)
            throws IOException, GeneralSecurityException {
        openAuditLog(h).appendEvent("COERCION_ACCESS", slotIndex, priorShield, null);
    }

    /**
     * Generates deterministic session files and logs strictly non-password metadata.
     */
    public List<Path> materializeFallbackSession(Header h, byte[] seed, String eventType)
            throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<Path> slots = listSlots();
        int count = Math.max(1, slots.size());
        List<String> syntheticNames = VaultStorageV31.synthesizePlausibleFilenames(seed, h.envelopeA, count);
        List<Path> out = new ArrayList<>(count);
        ForwardSecureAuditLogV332 log = openAuditLog(h);

        for (int x = 0; x < count; x++) {
            String name = syntheticNames.get(x);
            Path p = sessionFilesDir.resolve(name);
            long plainLen = (x < slots.size())
                    ? Math.max(256L, KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slots.get(x))))
                    : 1024L;
            String tokenId = CanaryTokenInjector.deriveTokenId(h.salt, seed, x);
            String detailUri = CanaryTokenInjector.buildCanaryUrl(tokenId);
            byte[] d = HoneyDteCodec.generateExactSizeDecoy(seed, Path.of(name), plainLen, x, detailUri);
            try {
                ForwardSecureAuditLogV332.atomicWriteSyncHardened(p, d, null);
            } finally {
                VaultStorage.wipe(d);
            }
            log.appendEvent(eventType, x, h.shieldLevel, null);
            out.add(p);
        }
        return out;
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

    public List<Path> listSlots() throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(vaultDir)) {
            return out;
        }
        try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v332_slot_*.vault")) {
            for (Path p : s) {
                if (Files.isRegularFile(p)) {
                    out.add(p);
                }
            }
        }
        out.sort(Comparator.comparing(p -> p.getFileName().toString()));
        return out;
    }

    public boolean areSlotFilesPresent() {
        if (!headerExists()) {
            return false;
        }
        try {
            return !listSlots().isEmpty();
        } catch (IOException ex) {
            return false;
        }
    }

    public void saveHeader(Header h, Consumer<String> logger) throws IOException {
        ensureDirectories();
        byte[] raw = serializeHeader(h);
        try {
            ForwardSecureAuditLogV332.atomicWriteSyncHardened(headerFile, raw, logger);
        } finally {
            VaultStorage.wipe(raw);
        }
    }

    public Header loadHeader() throws IOException {
        Header h = new Header();
        try (DataInputStream i = new DataInputStream(Files.newInputStream(headerFile))) {
            byte[] magic = new byte[MAGIC.length];
            i.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException("Invalid v3.3.2 header");
            }
            h.shieldLevel = i.readInt();
            h.failedAttempts = i.readInt();
            h.hardLocked = i.readBoolean();
            h.salt = readFixed(i, 16);
            h.pepperCommitment = readFixed(i, 32);
            h.auditGenesisHash = readFixed(i, 32);
            h.attemptMac = readFixed(i, MAC_BYTES);
            h.ownerPublicKey = readFixedKeySlot(i);
            h.bloomBlob = readFixed(i, PepperedBloomFilter.BLOB_BYTES);
            h.envelopeA = readFixed(i, ENVELOPE_BYTES);
            h.commitA = readFixed(i, 32);
            h.manifestA = readFixed(i, MANIFEST_BYTES);
            h.manifestMacA = readFixed(i, MAC_BYTES);
            h.envelopeB = readFixed(i, ENVELOPE_BYTES);
            h.commitB = readFixed(i, 32);
            h.manifestB = readFixed(i, MANIFEST_BYTES);
            h.manifestMacB = readFixed(i, MAC_BYTES);

            int challengeCount = i.readInt();
            if (challengeCount < 0 || challengeCount > MAX_CHALLENGE_SLOTS) {
                throw new IOException("Invalid challenge public key count: " + challengeCount);
            }
            for (int slot = 0; slot < MAX_CHALLENGE_SLOTS; slot++) {
                if (slot < challengeCount) {
                    h.challengePubKeys.add(readFixedKeySlot(i));
                } else {
                    byte[] dummy = new byte[KEY_SLOT_BYTES];
                    i.readFully(dummy);
                    VaultStorage.wipe(dummy);
                }
            }
            if (i.read() != -1) {
                throw new IOException("Trailing header bytes");
            }
        }
        return h;
    }

    public void verifyBatchCommitments(Workspace w) throws IOException, GeneralSecurityException {
        List<byte[]> commitments = new ArrayList<>(w.slots().size());
        try {
            for (String slotName : w.slots()) {
                byte[] env = Files.readAllBytes(vaultDir.resolve(slotName));
                try {
                    commitments.add(KeyCommittingAead.extractSlotCommitment(env));
                } finally {
                    VaultStorage.wipe(env);
                }
            }
            byte[] actualBatch = KeyCommittingAead.computeBatchCommitment(commitments);
            try {
                if (!MessageDigest.isEqual(w.batchCommitment(), actualBatch)) {
                    throw new AEADBadTagException("Workspace batch key commitment verification failed.");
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

    public Path validateRestorePath(Path candidate) throws IOException {
        if (candidate == null || !candidate.isAbsolute()) {
            throw new SecurityException("Restore path must be absolute: " + candidate);
        }
        for (Path part : candidate) {
            String seg = part.toString();
            if ("..".equals(seg) || ".".equals(seg)) {
                throw new SecurityException("Path traversal segment rejected: " + candidate);
            }
        }
        Path norm = candidate.normalize();
        if (Files.exists(norm, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(norm)) {
            throw new SecurityException("Restore target is a symbolic link: " + norm);
        }
        Path cur = norm.getParent();
        while (cur != null && cur.getNameCount() > 1) {
            if (Files.exists(cur, LinkOption.NOFOLLOW_LINKS) && Files.isSymbolicLink(cur)) {
                throw new SecurityException("Symbolic link escape in restore path ancestor: " + cur);
            }
            cur = cur.getParent();
        }
        Path normVaultDir = vaultDir.toAbsolutePath().normalize();
        Path normKeysDir = keysDir.toAbsolutePath().normalize();
        if (norm.startsWith(normVaultDir) || norm.startsWith(normKeysDir)) {
            throw new SecurityException("Restore path cannot target internal vault directories: " + norm);
        }
        return norm;
    }

    public static byte[] hashCanonicalPath(Path canonicalPath) throws NoSuchAlgorithmException {
        String s = canonicalizeForBinding(canonicalPath).toString();
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(PATH_BIND_PREFIX);
        md.update(s.getBytes(StandardCharsets.UTF_8));
        return md.digest();
    }

    public static byte[] computeManifestMac(
            byte[] pepper,
            byte[] workspaceSeed,
            byte[] salt,
            byte[] manifestBlob,
            byte[] batchCommitment
    ) throws GeneralSecurityException {
        byte[] ikm = concat(pepper, workspaceSeed);
        byte[] key = null;
        try {
            key = PepperedBloomFilter.hkdf(ikm, salt, MANIFEST_MAC_INFO);
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            mac.update(manifestBlob);
            mac.update(batchCommitment);
            return mac.doFinal();
        } finally {
            VaultStorage.wipe(ikm);
            VaultStorage.wipe(key);
        }
    }

    public static byte[] computeAttemptMac(
            byte[] pepper,
            byte[] salt,
            int failedAttempts,
            int shieldLevel,
            boolean hardLocked
    ) throws GeneralSecurityException {
        byte[] key = PepperedBloomFilter.hkdf(pepper, salt, ATTEMPT_MAC_INFO);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            ByteBuffer buf = ByteBuffer.allocate(9);
            buf.putInt(failedAttempts);
            buf.putInt(shieldLevel);
            buf.put((byte) (hardLocked ? 1 : 0));
            return mac.doFinal(buf.array());
        } finally {
            VaultStorage.wipe(key);
        }
    }

    private void refreshAttemptMacInPlace(Header h, byte[] pepper) throws GeneralSecurityException {
        byte[] nextMac = computeAttemptMac(pepper, h.salt, h.failedAttempts, h.shieldLevel, h.hardLocked);
        VaultStorage.wipe(h.attemptMac);
        h.attemptMac = nextMac;
    }

    private void verifyManifestMac(Header h, Workspace w, byte[] pepper) throws GeneralSecurityException {
        byte[] expectedMac = computeManifestMac(
                pepper, w.seed(), h.salt, w.manifestBlob(), w.batchCommitment());
        try {
            if (!MessageDigest.isEqual(w.manifestMac(), expectedMac)) {
                throw new AEADBadTagException("Manifest MAC verification failed.");
            }
        } finally {
            VaultStorage.wipe(expectedMac);
        }
    }

    /**
     * Serializes the header to an exact fixed constant byte length regardless of
     * {@code shieldLevel} or single vs. dual workspace mode.
     */
    private byte[] serializeHeader(Header h) throws IOException {
        if (h.challengePubKeys.size() > MAX_CHALLENGE_SLOTS) {
            throw new IOException("Challenge key count exceeds fixed header capacity: " + h.challengePubKeys.size());
        }
        ByteArrayOutputStream b = new ByteArrayOutputStream(18000);
        try (DataOutputStream o = new DataOutputStream(b)) {
            o.write(MAGIC);
            o.writeInt(h.shieldLevel);
            o.writeInt(h.failedAttempts);
            o.writeBoolean(h.hardLocked);
            writeFixed(o, h.salt, 16);
            writeFixed(o, h.pepperCommitment, 32);
            writeFixed(o, h.auditGenesisHash, 32);
            writeFixed(o, h.attemptMac, MAC_BYTES);
            writeFixedKeySlot(o, h.ownerPublicKey);
            writeFixed(o, h.bloomBlob, PepperedBloomFilter.BLOB_BYTES);
            writeFixed(o, h.envelopeA, ENVELOPE_BYTES);
            writeFixed(o, h.commitA, 32);
            writeFixed(o, h.manifestA, MANIFEST_BYTES);
            writeFixed(o, h.manifestMacA, MAC_BYTES);
            writeFixed(o, h.envelopeB, ENVELOPE_BYTES);
            writeFixed(o, h.commitB, 32);
            writeFixed(o, h.manifestB, MANIFEST_BYTES);
            writeFixed(o, h.manifestMacB, MAC_BYTES);

            o.writeInt(h.challengePubKeys.size());
            for (int slot = 0; slot < MAX_CHALLENGE_SLOTS; slot++) {
                if (slot < h.challengePubKeys.size()) {
                    writeFixedKeySlot(o, h.challengePubKeys.get(slot));
                } else {
                    writeRandomDummyKeySlot(o);
                }
            }
        }
        return b.toByteArray();
    }

    private static void writeFixedKeySlot(DataOutputStream o, byte[] key) throws IOException {
        int maxPayload = KEY_SLOT_BYTES - 2;
        if (key == null || key.length > maxPayload) {
            throw new IOException("Key exceeds fixed slot size: " + (key == null ? 0 : key.length));
        }
        byte[] slot = new byte[KEY_SLOT_BYTES];
        VaultStorage.fillRandomBytes(slot);
        slot[0] = (byte) ((key.length >>> 8) & 0xFF);
        slot[1] = (byte) (key.length & 0xFF);
        System.arraycopy(key, 0, slot, 2, key.length);
        o.write(slot);
        VaultStorage.wipe(slot);
    }

    private static void writeRandomDummyKeySlot(DataOutputStream o) throws IOException {
        byte[] slot = new byte[KEY_SLOT_BYTES];
        VaultStorage.fillRandomBytes(slot);
        o.write(slot);
        VaultStorage.wipe(slot);
    }

    private static byte[] readFixedKeySlot(DataInputStream i) throws IOException {
        byte[] slot = new byte[KEY_SLOT_BYTES];
        i.readFully(slot);
        int len = ((slot[0] & 0xFF) << 8) | (slot[1] & 0xFF);
        int maxPayload = KEY_SLOT_BYTES - 2;
        if (len > maxPayload) {
            VaultStorage.wipe(slot);
            throw new IOException("Corrupt fixed key slot length: " + len);
        }
        byte[] out = Arrays.copyOfRange(slot, 2, 2 + len);
        VaultStorage.wipe(slot);
        return out;
    }

    private StagedBundle stageWorkspaceBundle(
            Role role,
            long generation,
            List<Path> files,
            char[] password,
            byte[] salt,
            byte[] pepper
    ) throws Exception {
        byte[] seed = new byte[SEED_BYTES];
        byte[] mk = new byte[SEED_BYTES];
        byte[] nonce = new byte[ENV_NONCE_BYTES];
        VaultStorage.fillRandomBytes(seed);
        VaultStorage.fillRandomBytes(mk);
        VaultStorage.fillRandomBytes(nonce);

        List<String> slots = new ArrayList<>(files.size());
        List<String> paths = new ArrayList<>(files.size());
        List<Long> sizes = new ArrayList<>(files.size());
        List<byte[]> cs = new ArrayList<>(files.size());
        List<byte[]> pathHashes = new ArrayList<>(files.size());
        List<StagedWrite> stagedSlots = new ArrayList<>(files.size());
        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(password, salt, pepper);
        byte[] manPlain = null;

        try {
            for (int i = 0; i < files.size(); i++) {
                Path p = canonicalizeForBinding(files.get(i));
                byte[] plain = Files.readAllBytes(p);
                String sn = randomSlot(generation);
                sizes.add((long) plain.length);
                try {
                    byte[] key = VaultStorageV31.deriveSlotKey(seed, i);
                    byte[] pathHash = hashCanonicalPath(p);
                    try {
                        KeyCommittingAead.SealedSlot sealed =
                                KeyCommittingAead.encryptSlot(key, i, pathHash, plain);
                        Path targetSlot = vaultDir.resolve(sn);
                        Path tmpSlot = ForwardSecureAuditLogV332.stageTempFile(targetSlot, sealed.envelope());
                        // Full AEAD slot decryption verification on staged .tmp before proceeding
                        verifyStagedSlotAead(tmpSlot, key, i, pathHash, plain);
                        stagedSlots.add(new StagedWrite(tmpSlot, targetSlot));
                        cs.add(sealed.keyCommitment());
                        pathHashes.add(Arrays.copyOf(pathHash, pathHash.length));
                    } finally {
                        VaultStorage.wipe(key);
                        VaultStorage.wipe(pathHash);
                    }
                } finally {
                    VaultStorage.wipe(plain);
                }
                slots.add(sn);
                paths.add(p.toString());
            }

            byte[] batch = KeyCommittingAead.computeBatchCommitment(cs);
            manPlain = encodeManifest(role, generation, slots, paths, sizes, batch);
            byte[] manifestBlob = encryptManifest(manPlain, mk);
            byte[] manifestMac = computeManifestMac(pepper, seed, salt, manifestBlob, batch);
            byte[] env = wrapSingleEnvelope(seed, mk, nonce, kek);
            byte[] cmt = commit(pepper, seed, nonce);
            VaultStorage.wipe(batch);
            return new StagedBundle(
                    env, cmt, manifestBlob, manifestMac, stagedSlots, cs, pathHashes,
                    Arrays.copyOf(seed, SEED_BYTES));
        } catch (Exception ex) {
            for (StagedWrite sw : stagedSlots) deleteQuietly(sw.tmpPath());
            for (byte[] c : cs) VaultStorage.wipe(c);
            for (byte[] ph : pathHashes) VaultStorage.wipe(ph);
            throw ex;
        } finally {
            VaultStorage.tryDestroy(kek);
            VaultStorage.wipe(seed);
            VaultStorage.wipe(mk);
            VaultStorage.wipe(nonce);
            VaultStorage.wipe(manPlain);
        }
    }

    private static void verifyStagedSlotAead(
            Path slotFile,
            byte[] slotKey,
            int idx,
            byte[] pathHash,
            byte[] expectedPlain
    ) throws IOException, GeneralSecurityException {
        byte[] env = Files.readAllBytes(slotFile);
        byte[] decrypted = null;
        try {
            decrypted = KeyCommittingAead.decryptSlot(slotKey, idx, pathHash, env);
            if (!MessageDigest.isEqual(decrypted, expectedPlain)) {
                throw new AEADBadTagException("Staged slot AEAD round-trip plaintext mismatch: " + slotFile);
            }
        } finally {
            VaultStorage.wipe(env);
            VaultStorage.wipe(decrypted);
        }
    }

    private void verifyCommittedArtifactsFullAead(
            StagedBundle bundleA,
            List<Path> filesA,
            StagedBundle bundleB,
            List<Path> filesB,
            Path resolvedShare2
    ) throws IOException, GeneralSecurityException {
        Header verifyHeader = loadHeader();
        verifyHeader.wipe();
        if (!Files.isReadable(share1File) || !Files.isReadable(resolvedShare2) || !Files.isReadable(ownerKeyFile)) {
            throw new IOException("Post-commit verification failed: share or owner keystore is unreadable.");
        }
        verifyCommittedBundleFullAead(bundleA, filesA);
        verifyCommittedBundleFullAead(bundleB, filesB);
    }

    private void verifyCommittedBundleFullAead(StagedBundle bundle, List<Path> originalFiles)
            throws IOException, GeneralSecurityException {
        for (int i = 0; i < bundle.stagedSlots().size(); i++) {
            Path slotPath = bundle.stagedSlots().get(i).targetPath();
            if (!Files.isReadable(slotPath)) {
                throw new IOException("Post-commit slot unreadable: " + slotPath);
            }
            byte[] env = Files.readAllBytes(slotPath);
            byte[] slotKey = VaultStorageV31.deriveSlotKey(bundle.seedCopy(), i);
            byte[] decrypted = null;
            byte[] originalPlain = Files.readAllBytes(originalFiles.get(i));
            try {
                byte[] actualCmt = KeyCommittingAead.extractSlotCommitment(env);
                try {
                    if (!MessageDigest.isEqual(actualCmt, bundle.slotCommitments().get(i))) {
                        throw new AEADBadTagException("Post-commit slot commitment mismatch: " + slotPath);
                    }
                } finally {
                    VaultStorage.wipe(actualCmt);
                }
                decrypted = KeyCommittingAead.decryptSlot(
                        slotKey, i, bundle.slotPathHashes().get(i), env);
                if (!MessageDigest.isEqual(decrypted, originalPlain)) {
                    throw new AEADBadTagException("Post-commit full AEAD decryption mismatch: " + slotPath);
                }
            } finally {
                VaultStorage.wipe(env);
                VaultStorage.wipe(slotKey);
                VaultStorage.wipe(decrypted);
                VaultStorage.wipe(originalPlain);
            }
        }
    }

    private void writeCommitMarker(List<StagedWrite> stagedWrites) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("# SV332 INIT COMMITTING\n");
        for (StagedWrite sw : stagedWrites) {
            sb.append(sw.targetPath().toAbsolutePath().normalize()).append('\n');
        }
        sb.append(auditSealedK0File.toAbsolutePath().normalize()).append('\n');
        sb.append(auditJournalFile.toAbsolutePath().normalize()).append('\n');
        sb.append(auditLogFile.toAbsolutePath().normalize()).append('\n');
        ForwardSecureAuditLogV332.atomicWriteSyncHardened(
                commitMarkerFile, sb.toString().getBytes(StandardCharsets.UTF_8), null);
    }

    private static void writeCreateNewSyncedHardened(
            Path target,
            byte[] data,
            Consumer<String> warningLogger
    ) throws IOException {
        try (FileChannel ch = FileChannel.open(
                target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
            ByteBuffer buf = ByteBuffer.wrap(data);
            while (buf.hasRemaining()) {
                ch.write(buf);
            }
            ch.force(true);
        }
        EncryptedKeyStore.hardenFilePermissions(target, warningLogger);
        ForwardSecureAuditLogV332.fsyncParentDirectoryBestEffort(target.getParent());
    }

    private static byte[] serializeShareInMemory(ShamirThresholdPepper.Share share)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update("SV32-SHARE-CHK".getBytes(StandardCharsets.US_ASCII));
        md.update((byte) (share.x() & 0xFF));
        md.update(share.y());
        byte[] full = md.digest();
        byte[] chk = Arrays.copyOf(full, 8);
        VaultStorage.wipe(full);

        byte[] out = new byte[SHARE_FILE_MAGIC.length + 1 + 32 + 8];
        System.arraycopy(SHARE_FILE_MAGIC, 0, out, 0, SHARE_FILE_MAGIC.length);
        out[SHARE_FILE_MAGIC.length] = (byte) (share.x() & 0xFF);
        System.arraycopy(share.y(), 0, out, SHARE_FILE_MAGIC.length + 1, 32);
        System.arraycopy(chk, 0, out, SHARE_FILE_MAGIC.length + 1 + 32, 8);
        VaultStorage.wipe(chk);
        return out;
    }

    private static byte[] encodeOwnerKeyBundle(byte[] ownerPrivPkcs8, byte[] auditRootPin)
            throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(OWNER_BUNDLE_MAGIC.length + 2 + ownerPrivPkcs8.length + 32);
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(OWNER_BUNDLE_MAGIC);
            out.writeShort(ownerPrivPkcs8.length);
            out.write(ownerPrivPkcs8);
            out.write(auditRootPin);
        }
        return baos.toByteArray();
    }

    private static byte[] encryptSvkeyEnvelopeInMemory(byte[] plainPayload, char[] recoveryPassphrase)
            throws IOException, GeneralSecurityException {
        byte[] salt = new byte[EncryptedKeyStore.SALT_BYTES];
        byte[] iv = new byte[EncryptedKeyStore.IV_BYTES];
        byte[] header = new byte[EncryptedKeyStore.HEADER_BYTES];
        byte[] ciphertext = null;
        SecretKey kek = null;
        try {
            VaultStorage.fillRandomBytes(salt);
            VaultStorage.fillRandomBytes(iv);
            System.arraycopy(EncryptedKeyStore.MAGIC, 0, header, 0, EncryptedKeyStore.MAGIC.length);
            System.arraycopy(salt, 0, header, EncryptedKeyStore.MAGIC.length, EncryptedKeyStore.SALT_BYTES);
            System.arraycopy(iv, 0, header, EncryptedKeyStore.MAGIC.length + EncryptedKeyStore.SALT_BYTES, EncryptedKeyStore.IV_BYTES);

            kek = Argon2idKdf.deriveAes256Key(recoveryPassphrase, salt, null, null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(EncryptedKeyStore.GCM_TAG_BITS, iv));
            cipher.updateAAD(header);
            ciphertext = cipher.doFinal(plainPayload);

            byte[] env = new byte[header.length + ciphertext.length];
            System.arraycopy(header, 0, env, 0, header.length);
            System.arraycopy(ciphertext, 0, env, header.length, ciphertext.length);
            return env;
        } finally {
            VaultStorage.wipe(salt);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(header);
            VaultStorage.wipe(ciphertext);
            VaultStorage.tryDestroy(kek);
        }
    }

    private List<Path> validateAndCanonicalizeInputs(List<Path> files) throws IOException {
        List<Path> out = new ArrayList<>(files.size());
        Set<Path> seen = new HashSet<>();
        Path normVaultDir = vaultDir.toAbsolutePath().normalize();
        Path normKeysDir = keysDir.toAbsolutePath().normalize();
        for (Path raw : files) {
            if (raw == null) {
                throw new IllegalArgumentException("Input file path must not be null.");
            }
            if (Files.isSymbolicLink(raw)) {
                throw new IllegalArgumentException("Symbolic links cannot be guarded directly: " + raw);
            }
            if (!Files.isRegularFile(raw)) {
                throw new IllegalArgumentException("Input path is not a regular file: " + raw);
            }
            Path canon = canonicalizeForBinding(raw);
            if (canon.startsWith(normVaultDir) || canon.startsWith(normKeysDir)) {
                throw new IllegalArgumentException("Cannot guard internal vault files: " + canon);
            }
            if (!seen.add(canon)) {
                throw new IllegalArgumentException("Duplicate input file: " + canon);
            }
            out.add(canon);
        }
        return out;
    }

    private static Path canonicalizeForBinding(Path p) {
        Path abs = p.toAbsolutePath().normalize();
        Path parent = abs.getParent();
        if (parent != null && Files.exists(parent)) {
            try {
                return parent.toRealPath().resolve(abs.getFileName()).normalize();
            } catch (IOException ignored) {
                // Fall back to normalized absolute path
            }
        }
        return abs;
    }

    private static Path findNearestExistingRealAncestor(Path path) throws IOException {
        Path cur = path.toAbsolutePath().normalize();
        while (cur != null && !Files.exists(cur)) {
            cur = cur.getParent();
        }
        return cur == null ? null : cur.toRealPath();
    }

    private Workspace tryMatchEnvelope(
            int pairIndex,
            byte[] plain,
            byte[] expectedCommit,
            byte[] manifestBlob,
            byte[] storedManifestMac,
            byte[] salt,
            byte[] pepper,
            SecretKey coreKek
    ) throws Exception {
        if (plain == null || plain.length != ENVELOPE_PAYLOAD_BYTES
                || expectedCommit == null || expectedCommit.length != 32) {
            return null;
        }
        byte[] seed = Arrays.copyOfRange(plain, 0, SEED_BYTES);
        byte[] mk = Arrays.copyOfRange(plain, SEED_BYTES, SEED_BYTES * 2);
        byte[] nonce = Arrays.copyOfRange(plain, SEED_BYTES * 2, ENVELOPE_PAYLOAD_BYTES);
        byte[] actualCommit = commit(pepper, seed, nonce);
        byte[] rawManifest = null;
        try {
            if (!MessageDigest.isEqual(actualCommit, expectedCommit)) {
                return null;
            }
            rawManifest = decryptManifest(manifestBlob, mk);
            Workspace parsed = decodeManifest(
                    rawManifest, pairIndex, seed, mk, nonce, coreKek, manifestBlob, storedManifestMac);
            if (!parsed.matched()) {
                throw new AEADBadTagException("Manifest structure verification failed.");
            }
            byte[] expectedMac = computeManifestMac(
                    pepper, seed, salt, manifestBlob, parsed.batchCommitment());
            boolean macOk;
            try {
                macOk = MessageDigest.isEqual(storedManifestMac, expectedMac);
            } finally {
                VaultStorage.wipe(expectedMac);
            }
            if (!macOk) {
                parsed.wipe();
                throw new AEADBadTagException("Manifest MAC verification failed.");
            }
            seed = null;
            mk = null;
            nonce = null;
            return parsed;
        } finally {
            VaultStorage.wipe(actualCommit);
            VaultStorage.wipe(rawManifest);
            VaultStorage.wipe(seed);
            VaultStorage.wipe(mk);
            VaultStorage.wipe(nonce);
        }
    }

    private Workspace decodeManifest(
            byte[] raw,
            int pairIndex,
            byte[] seed,
            byte[] mk,
            byte[] nonce,
            SecretKey coreKek,
            byte[] manifestBlob,
            byte[] manifestMac
    ) {
        try (DataInputStream i = new DataInputStream(new ByteArrayInputStream(raw))) {
            byte[] m = new byte[MAN_MAGIC.length];
            i.readFully(m);
            if (!Arrays.equals(m, MAN_MAGIC)) {
                return none();
            }
            int role = i.readUnsignedByte();
            long generation = i.readLong();
            int n = i.readInt();
            if (generation < 0 || n < 0 || n > 512) {
                return none();
            }
            List<String> s = new ArrayList<>(n);
            List<String> p = new ArrayList<>(n);
            List<Long> z = new ArrayList<>(n);
            for (int x = 0; x < n; x++) {
                s.add(i.readUTF());
                p.add(i.readUTF());
                z.add(i.readLong());
            }
            byte[] batch = new byte[32];
            i.readFully(batch);
            Role r = role == 1 ? Role.PRIMARY : role == 2 ? Role.ALTERNATE : Role.NONE;
            if (r == Role.NONE) {
                return none();
            }
            SecretKey kekCopy = new SecretKeySpec(coreKek.getEncoded(), "AES");
            return new Workspace(
                    r, pairIndex, generation,
                    Arrays.copyOf(seed, SEED_BYTES),
                    Arrays.copyOf(mk, SEED_BYTES),
                    Arrays.copyOf(nonce, ENV_NONCE_BYTES),
                    kekCopy,
                    s, p, z,
                    batch,
                    Arrays.copyOf(manifestBlob, manifestBlob.length),
                    Arrays.copyOf(manifestMac, manifestMac.length)
            );
        } catch (Exception ex) {
            return none();
        }
    }

    private byte[] encodeManifest(
            Role role, long generation, List<String> s, List<String> p, List<Long> z, byte[] batch
    ) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (DataOutputStream o = new DataOutputStream(b)) {
            o.write(MAN_MAGIC);
            o.writeByte(role == Role.PRIMARY ? 1 : 2);
            o.writeLong(generation);
            o.writeInt(s.size());
            for (int i = 0; i < s.size(); i++) {
                o.writeUTF(s.get(i));
                o.writeUTF(p.get(i));
                o.writeLong(z.get(i));
            }
            o.write(batch);
        }
        byte[] raw = b.toByteArray();
        if (raw.length > MANIFEST_BLOCK_BYTES) {
            VaultStorage.wipe(raw);
            throw new IOException("Workspace manifest exceeds fixed capacity");
        }
        byte[] out = new byte[MANIFEST_BLOCK_BYTES];
        VaultStorage.fillRandomBytes(out);
        System.arraycopy(raw, 0, out, 0, raw.length);
        VaultStorage.wipe(raw);
        return out;
    }

    private byte[] encryptManifest(byte[] plain, byte[] key) throws GeneralSecurityException {
        byte[] iv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(iv);
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
        byte[] ct = c.doFinal(plain);
        byte[] out = concat(iv, ct);
        VaultStorage.wipe(iv);
        VaultStorage.wipe(ct);
        return out;
    }

    private byte[] decryptManifest(byte[] blob, byte[] key) throws IOException, GeneralSecurityException {
        if (blob.length != MANIFEST_BYTES) {
            throw new IOException("Invalid manifest size");
        }
        Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
        c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                new IvParameterSpec(Arrays.copyOfRange(blob, 0, CTR_IV_BYTES)));
        return c.doFinal(blob, CTR_IV_BYTES, MANIFEST_BLOCK_BYTES);
    }

    private static byte[] wrapSingleEnvelope(
            byte[] seed, byte[] mk, byte[] nonce, SecretKey key
    ) throws GeneralSecurityException {
        byte[] plain = concat(seed, mk, nonce);
        byte[] iv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(iv);
        byte[] ct = null;
        try {
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
            ct = c.doFinal(plain);
            return concat(iv, ct);
        } finally {
            VaultStorage.wipe(plain);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
        }
    }

    private static byte[] unwrapSingleEnvelope(
            byte[] env,
            SecretKey coreKek,
            byte[] salt,
            byte[] pepper,
            int shieldLevel,
            char[] shiftChars
    ) throws Exception {
        if (env.length != ENVELOPE_BYTES) {
            throw new IOException("Bad envelope size");
        }
        byte[] baseIv = Arrays.copyOfRange(env, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(env, CTR_IV_BYTES, env.length);
        try {
            for (int i = shieldLevel - 1; i >= 0; i--) {
                SecretKey layerKey = VaultStorage.deriveFastHkdfLayerKey(salt, pepper, i, shiftChars[i]);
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
            byte[] env,
            byte[] salt,
            byte[] pepper,
            int shieldLevel,
            char[] shiftChars
    ) throws Exception {
        byte[] baseIv = Arrays.copyOfRange(env, 0, CTR_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(env, CTR_IV_BYTES, env.length);
        try {
            for (int i = shieldLevel - 1; i >= 0; i--) {
                SecretKey layerKey = VaultStorage.deriveFastHkdfLayerKey(salt, pepper, i, shiftChars[i]);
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
            System.arraycopy(ct, 0, env, CTR_IV_BYTES, ct.length);
        } finally {
            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
        }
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

    private static byte[] deriveLayerCtrIv(byte[] baseIv, int layerIndex) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(baseIv);
        md.update(("V332_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
        byte[] full = md.digest();
        try {
            return Arrays.copyOf(full, CTR_IV_BYTES);
        } finally {
            VaultStorage.wipe(full);
        }
    }

    private static byte[] commit(byte[] pepper, byte[] seed, byte[] nonce) throws GeneralSecurityException {
        Mac m = Mac.getInstance("HmacSHA256");
        m.init(new SecretKeySpec(pepper, "HmacSHA256"));
        m.update(COMMIT_DOMAIN);
        m.update(seed);
        return m.doFinal(nonce);
    }

    private byte[] readSlot(byte[] seed, int idx, String name, Path canonicalTarget)
            throws IOException, GeneralSecurityException {
        byte[] env = Files.readAllBytes(vaultDir.resolve(name));
        byte[] key = VaultStorageV31.deriveSlotKey(seed, idx);
        byte[] pathHash = hashCanonicalPath(canonicalTarget);
        try {
            return KeyCommittingAead.decryptSlot(key, idx, pathHash, env);
        } finally {
            VaultStorage.wipe(env);
            VaultStorage.wipe(key);
            VaultStorage.wipe(pathHash);
        }
    }

    private static StagedBundle dummyBundle() {
        byte[] e = new byte[ENVELOPE_BYTES];
        byte[] c = new byte[32];
        byte[] m = new byte[MANIFEST_BYTES];
        byte[] mac = new byte[MAC_BYTES];
        VaultStorage.fillRandomBytes(e);
        VaultStorage.fillRandomBytes(c);
        VaultStorage.fillRandomBytes(m);
        VaultStorage.fillRandomBytes(mac);
        return new StagedBundle(e, c, m, mac, List.of(), List.of(), List.of(), new byte[0]);
    }

    private static Workspace none() {
        return new Workspace(Role.NONE, -1, 0L, new byte[32], null, null, null,
                List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
    }

    private static void putBundle(Header h, boolean first, StagedBundle b) {
        if (first) {
            h.envelopeA = Arrays.copyOf(b.env(), ENVELOPE_BYTES);
            h.commitA = Arrays.copyOf(b.commit(), 32);
            h.manifestA = Arrays.copyOf(b.manifest(), MANIFEST_BYTES);
            h.manifestMacA = Arrays.copyOf(b.manifestMac(), MAC_BYTES);
        } else {
            h.envelopeB = Arrays.copyOf(b.env(), ENVELOPE_BYTES);
            h.commitB = Arrays.copyOf(b.commit(), 32);
            h.manifestB = Arrays.copyOf(b.manifest(), MANIFEST_BYTES);
            h.manifestMacB = Arrays.copyOf(b.manifestMac(), MAC_BYTES);
        }
    }

    private static String randomSlot(long generation) {
        byte[] r = new byte[8];
        VaultStorage.fillRandomBytes(r);
        return "v332_slot_g" + generation + "_" + HexFormat.of().formatHex(r) + ".vault";
    }

    private static void shredBytes(byte[] b) {
        if (b != null && b.length > 0) {
            VaultStorage.fillRandomBytes(b);
            VaultStorage.wipe(b);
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
        byte[] c = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, c, a.length, b.length);
        return c;
    }

    private static byte[] concat(byte[] a, byte[] b, byte[] c) {
        return concat(concat(a, b), c);
    }

    private static void writeFixed(DataOutputStream o, byte[] b, int n) throws IOException {
        if (b.length != n) {
            throw new IOException("Invalid fixed field length: expected " + n + " got " + b.length);
        }
        o.write(b);
    }

    private static byte[] readFixed(DataInputStream i, int n) throws IOException {
        byte[] b = new byte[n];
        i.readFully(b);
        return b;
    }
}
