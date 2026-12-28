package com.smartvault.v4;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;
import com.smartvault.v3.KeyCommittingAead;
import com.smartvault.v3.PepperedBloomFilter;
import com.smartvault.v3.ShamirThresholdPepper;
import com.smartvault.v3.VaultStorageV3;
import com.smartvault.v3.VaultStorageV31;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.filechooser.FileSystemView;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.NonWritableChannelException;
import java.nio.channels.OverlappingFileLockException;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * SmartVault v4.0.0 Post-Quantum Core & Living CBOM Storage Engine.
 * <p>
 * Versioned header magic {@code SV400\0\0\0}, algorithm suite {@code 0x02}
 * ({@code Hybrid-X25519-MLKEM768+Ed25519-MLDSA65}), and strictly constant O(1)
 * {@link #FIXED_HEADER_BYTES} ({@code 26995} bytes) across single/dual workspaces
 * and all shield levels.
 * <p>
 * Enforces all v3.4.0 crash-safety invariants plus v4.0.0 audit fixes:
 * unlock-time Share 2 {@code FileStore} separation re-verification, zero HTTP POST
 * calls (no {@code HoneyDteCodec} / {@code SMARTVAULT_LLM_URL}), unconditional
 * alternate workspace routing, and Living CBOM export via {@link CbomExporterV400}.
 */
public final class VaultStorageV400 {

    public static final byte SUITE_HYBRID_PQC_V400 = HybridKemProviderV400.SUITE_HYBRID_PQC_V400; // 0x02
    public static final int FIXED_HEADER_BYTES = 26995;

    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    public static final int ENV_NONCE_BYTES = 16;
    public static final int ENVELOPE_PAYLOAD_BYTES = SEED_BYTES * 2 + ENV_NONCE_BYTES; // 80
    public static final int ENVELOPE_BYTES = CTR_IV_BYTES + ENVELOPE_PAYLOAD_BYTES;    // 96
    public static final int MANIFEST_BLOCK_BYTES = 8192;
    public static final int MANIFEST_BYTES = CTR_IV_BYTES + MANIFEST_BLOCK_BYTES;      // 8208
    public static final int MAC_BYTES = 32;
    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    public static final int MAX_SHIELD_LEVEL = 8;
    public static final int WRAPPED_WITNESS_SLOT_BYTES = 200; // 2B len + 200B slot = 202B (holds 130B)
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;

    private static final byte[] MAGIC = "SV400\0\0\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAN_MAGIC = "SV400MN\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] OWNER_BUNDLE_MAGIC = "SV400KEY".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] SHARE_FILE_MAGIC = "SV32SHP\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WITNESS_MAGIC = "SV400WT\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WITNESS_SIGN_CONTEXT = "SV400-MONOTONIC-WITNESS".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WITNESS_WRAP_INFO = "SV400-WITNESS-WRAP".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] WITNESS_WRAP_AAD = "SV400-WITNESS-KEY".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_DOMAIN = "SV400-WS-COMMIT".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MANIFEST_MAC_INFO = "SV400-MANIFEST-MAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ATTEMPT_MAC_INFO = "SV400-ATTEMPT-MAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PATH_BIND_PREFIX = "SV400-PATH:".getBytes(StandardCharsets.UTF_8);

    @FunctionalInterface
    interface StoreComparator {
        boolean sameStore(Path a, Path b) throws IOException;
    }

    @FunctionalInterface
    interface PlaintextDeleter {
        boolean delete(Path p) throws IOException;
    }

    public record Share2SeparationAssessment(
            boolean distinctFileStore,
            boolean detectedExternalOrRemovable,
            String advisoryNote
    ) {}

    public static final class Header {
        public byte suiteId = SUITE_HYBRID_PQC_V400;
        public int shieldLevel;
        public int failedAttempts;
        public boolean hardLocked;
        public long witnessSeq;
        public long rotationEpochMillis;
        public byte[] salt = new byte[16];
        public byte[] pepperCommitment = new byte[32];
        public byte[] auditGenesisHash = new byte[32];
        public byte[] attemptMac = new byte[MAC_BYTES];

        public byte[] ownerKemX25519Pub = new byte[HybridKemProviderV400.X25519_PUB_BYTES];
        public byte[] ownerKemMlKemPub = new byte[HybridKemProviderV400.MLKEM768_PUB_BYTES];
        public byte[] ownerAnchorEd25519Pub = new byte[HybridAnchorSignerV400.ED25519_PUB_BYTES];
        public byte[] ownerAnchorMlDsaPub = new byte[HybridAnchorSignerV400.MLDSA65_PUB_BYTES];
        public byte[] witnessEd25519Pub = new byte[HybridAnchorSignerV400.ED25519_PUB_BYTES];
        public byte[] witnessMlDsaPub = new byte[HybridAnchorSignerV400.MLDSA65_PUB_BYTES];
        public byte[] wrappedWitnessKeys = new byte[0];

        public byte[] auditRootEd25519Sig = new byte[HybridAnchorSignerV400.ED25519_SIG_BYTES];
        public byte[] auditRootMlDsaSig = new byte[HybridAnchorSignerV400.MLDSA65_SIG_BYTES];

        // Strictly O(1)-space ratchet state: single setup capsule + live encrypted R_t
        public byte[] ratchetCapsuleX25519Pub = new byte[HybridKemProviderV400.X25519_PUB_BYTES];
        public byte[] ratchetCapsuleMlKemCt = new byte[HybridKemProviderV400.MLKEM768_CT_BYTES];
        public byte[] wrappedRatchetState = new byte[HybridKemProviderV400.WRAPPED_RATCHET_BYTES];

        public byte[] bloomBlob = new byte[PepperedBloomFilter.BLOB_BYTES];
        public byte[] envelopeA = new byte[ENVELOPE_BYTES];
        public byte[] commitA = new byte[32];
        public byte[] manifestA = new byte[MANIFEST_BYTES];
        public byte[] manifestMacA = new byte[MAC_BYTES];
        public byte[] envelopeB = new byte[ENVELOPE_BYTES];
        public byte[] commitB = new byte[32];
        public byte[] manifestB = new byte[MANIFEST_BYTES];
        public byte[] manifestMacB = new byte[MAC_BYTES];

        public HybridKemProviderV400.HybridPublicKey ownerKemPublicKey() {
            return new HybridKemProviderV400.HybridPublicKey(ownerKemX25519Pub, ownerKemMlKemPub);
        }

        public HybridAnchorSignerV400.HybridPublicKey ownerAnchorPublicKey() {
            return new HybridAnchorSignerV400.HybridPublicKey(ownerAnchorEd25519Pub, ownerAnchorMlDsaPub);
        }

        public HybridAnchorSignerV400.HybridPublicKey witnessPublicKey() {
            return new HybridAnchorSignerV400.HybridPublicKey(witnessEd25519Pub, witnessMlDsaPub);
        }

        public HybridAnchorSignerV400.HybridSignature auditRootSignature() {
            return new HybridAnchorSignerV400.HybridSignature(auditRootEd25519Sig, auditRootMlDsaSig);
        }

        public HybridKemProviderV400.RatchetCapsule ratchetCapsule() {
            return new HybridKemProviderV400.RatchetCapsule(ratchetCapsuleX25519Pub, ratchetCapsuleMlKemCt);
        }

        public void wipe() {
            VaultStorage.wipe(salt);
            VaultStorage.wipe(pepperCommitment);
            VaultStorage.wipe(auditGenesisHash);
            VaultStorage.wipe(attemptMac);
            VaultStorage.wipe(wrappedWitnessKeys);
            VaultStorage.wipe(wrappedRatchetState);
            VaultStorage.wipe(bloomBlob);
            VaultStorage.wipe(envelopeA);
            VaultStorage.wipe(commitA);
            VaultStorage.wipe(manifestA);
            VaultStorage.wipe(manifestMacA);
            VaultStorage.wipe(envelopeB);
            VaultStorage.wipe(commitB);
            VaultStorage.wipe(manifestB);
            VaultStorage.wipe(manifestMacB);
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
            witnessSeq = 0L;
            rotationEpochMillis = 0L;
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

    public record OwnerKeyBundle(
            byte suiteId,
            HybridKemProviderV400.HybridPrivateKey ownerKemPrivateKey,
            HybridAnchorSignerV400.HybridPrivateKey ownerAnchorPrivateKey,
            byte[] auditRootPin
    ) {
        public void wipe() {
            ownerKemPrivateKey.wipe();
            ownerAnchorPrivateKey.wipe();
            VaultStorage.wipe(auditRootPin);
        }
    }

    private record MonotonicWitness(
            byte suiteId,
            long witnessSeq,
            int attemptCounter,
            int auditSequence,
            byte[] headerRootDigest,
            HybridAnchorSignerV400.HybridSignature signature
    ) {
        void wipe() {
            VaultStorage.wipe(headerRootDigest);
            VaultStorage.wipe(signature.ed25519Sig());
            VaultStorage.wipe(signature.mlDsaSig());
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

    private record PlaintextSnapshot(
            Path path,
            boolean lockAcquired,
            long size,
            FileTime mtime,
            byte[] sha256
    ) {
        void wipe() {
            VaultStorage.wipe(sha256);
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
    private final ForwardSecureAuditLogV400.AtomicMover atomicMover;

    public VaultStorageV400() {
        this(VaultStorage.resolveBaseDir());
    }

    public VaultStorageV400(Path base) {
        this(base, VaultStorageV400::areSameFileStore, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
    }

    VaultStorageV400(
            Path base,
            StoreComparator storeComparator,
            ForwardSecureAuditLogV400.AtomicMover atomicMover
    ) {
        this.baseDir = base;
        this.vaultDir = base.resolve("v400");
        this.headerFile = vaultDir.resolve("vault_v400.header");
        this.commitMarkerFile = vaultDir.resolve(".init_commit.marker");
        this.keysDir = base.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v400.svkey");
        this.share1File = vaultDir.resolve("pepper_share_1.svp");
        this.share2ConfigFile = vaultDir.resolve(".share2_location.cfg");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.auditLogFile = vaultDir.resolve("audit_chain.log");
        this.auditSealedK0File = vaultDir.resolve(".audit_k0.sealed");
        this.auditJournalFile = vaultDir.resolve(".audit_journal.dat");
        this.storeComparator = storeComparator;
        this.atomicMover = atomicMover;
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

    public static Path witnessPathFor(Path share2Path) {
        return share2Path.resolveSibling(share2Path.getFileName().toString() + ".witness");
    }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.isRegularFile(headerFile);
    }

    public ForwardSecureAuditLogV400 openAuditLog(Header h) {
        return new ForwardSecureAuditLogV400(
                auditLogFile, auditSealedK0File, auditJournalFile, h.auditGenesisHash, atomicMover);
    }

    public Path loadShare2PathConfig() {
        if (Files.isRegularFile(share2ConfigFile)) {
            try {
                String txt = Files.readString(share2ConfigFile, StandardCharsets.UTF_8).trim();
                if (!txt.isEmpty()) return Path.of(txt);
            } catch (IOException ignored) {
                // Ignore unreadable config
            }
        }
        return null;
    }

    public void exportCbomJson(Header h, Path outputPath, double xYears, double yYears, double zYears)
            throws IOException {
        Instant rot = (h != null && h.rotationEpochMillis > 0)
                ? Instant.ofEpochMilli(h.rotationEpochMillis)
                : Instant.now();
        int shield = (h != null) ? h.shieldLevel : 0;
        CbomExporterV400.exportJson(outputPath, rot, shield, FIXED_HEADER_BYTES, xYears, yYears, zYears);
    }

    public void exportCbomCsv(Header h, Path outputPath, double xYears, double yYears, double zYears)
            throws IOException {
        Instant rot = (h != null && h.rotationEpochMillis > 0)
                ? Instant.ofEpochMilli(h.rotationEpochMillis)
                : Instant.now();
        int shield = (h != null) ? h.shieldLevel : 0;
        CbomExporterV400.exportCsv(outputPath, rot, shield, xYears, yYears, zYears);
    }

    public void ensureNoInterruptedInitialization() throws IOException {
        if (Files.exists(commitMarkerFile, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Interrupted initialization; manual recovery required");
        }
    }

    public static boolean areSameFileStore(Path share1Parent, Path share2Parent) throws IOException {
        Path real1 = findNearestExistingRealAncestor(share1Parent);
        Path real2 = findNearestExistingRealAncestor(share2Parent);
        if (real1 == null || real2 == null) return true;
        return Files.getFileStore(real1).equals(Files.getFileStore(real2));
    }

    public Share2SeparationAssessment assessShare2Separation(Path share2Path) throws IOException {
        if (share2Path == null) {
            return new Share2SeparationAssessment(false, false, "No Share 2 path supplied.");
        }
        ensureDirectories();
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        Path parent = normShare2.getParent();
        if (parent == null) {
            return new Share2SeparationAssessment(false, false, "No Share 2 parent directory.");
        }
        Path realVault = vaultDir.toRealPath();
        Path realShare2Parent = findNearestExistingRealAncestor(parent);
        boolean distinctStore = realShare2Parent != null && !storeComparator.sameStore(realVault, realShare2Parent);

        boolean detectedExternal = false;
        String detail = "Distinct FileStore verified.";
        if (realShare2Parent != null) {
            try {
                FileStore fs = Files.getFileStore(realShare2Parent);
                Object attr = null;
                try {
                    attr = fs.getAttribute("volume:isRemovable");
                } catch (UnsupportedOperationException | IOException ignored) {
                    // Attribute unsupported on this platform/store
                }
                if (Boolean.TRUE.equals(attr)) {
                    detectedExternal = true;
                    detail = "OS reported removable FileStore (" + fs.name() + ").";
                } else {
                    String pathLower = realShare2Parent.toString().toLowerCase(Locale.ROOT);
                    String typeLower = fs.type().toLowerCase(Locale.ROOT);
                    if (pathLower.startsWith("/media/") || pathLower.startsWith("/mnt/")
                            || pathLower.startsWith("/volumes/") || pathLower.startsWith("/run/media/")
                            || typeLower.contains("fat") || typeLower.contains("exfat")) {
                        detectedExternal = true;
                        detail = "External/removable mount pattern detected (" + fs.type() + ").";
                    } else {
                        try {
                            Path root = realShare2Parent.getRoot();
                            if (root != null) {
                                String desc = FileSystemView.getFileSystemView()
                                        .getSystemTypeDescription(root.toFile());
                                if (desc != null && desc.toLowerCase(Locale.ROOT).contains("removable")) {
                                    detectedExternal = true;
                                    detail = "OS volume description indicates removable drive (" + desc + ").";
                                }
                            }
                        } catch (Exception ignored) {
                            // Headless / non-Windows fallback
                        }
                        if (!detectedExternal) {
                            detail = "Distinct FileStore (" + fs.type()
                                    + "), but OS could not confirm physical removability; confirm physical separation.";
                        }
                    }
                }
            } catch (IOException ex) {
                detail = "Distinct FileStore check could not inspect volume attributes: " + ex.getMessage();
            }
        }
        return new Share2SeparationAssessment(distinctStore, detectedExternal, detail);
    }

    public void validateExternalShare2Path(Path share2Path) throws IOException {
        if (share2Path == null) {
            throw new IllegalArgumentException("External share path required");
        }
        ensureDirectories();
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        if (Files.exists(normShare2, LinkOption.NOFOLLOW_LINKS)) {
            if (Files.isDirectory(normShare2)) {
                throw new IllegalArgumentException("External Share 2 path must be a file: " + normShare2);
            }
            throw new FileAlreadyExistsException(
                    "External Share 2 target already exists and will not be overwritten: " + normShare2);
        }
        Path witnessTarget = witnessPathFor(normShare2);
        if (Files.exists(witnessTarget, LinkOption.NOFOLLOW_LINKS)) {
            throw new FileAlreadyExistsException(
                    "External Share 2 witness already exists and will not be overwritten: " + witnessTarget);
        }
        validateShare2SeparationCommon(normShare2);
    }

    /**
     * Audit fix (v4.0.0): Re-verifies external Share 2 {@code FileStore} separation at
     * unlock / password-change time as well as initialization.
     */
    public void validateShare2FileStoreForUnlock(Path share2Path) throws IOException {
        if (share2Path == null) {
            throw new IllegalArgumentException("External share path required");
        }
        ensureDirectories();
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        if (!Files.isRegularFile(normShare2)) {
            throw new IOException("External Share 2 file not found: " + normShare2);
        }
        validateShare2SeparationCommon(normShare2);
    }

    private void validateShare2SeparationCommon(Path normShare2) throws IOException {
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

    public byte[] reconstructPepperFromShare2File(Header h, Path share2Path)
            throws IOException, GeneralSecurityException {
        validateShare2FileStoreForUnlock(share2Path);
        ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(share2Path);
        try {
            return reconstructPepper(h, s2);
        } finally {
            s2.wipe();
        }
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
        ensureNoInterruptedInitialization();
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
        Path resolvedWitness = witnessPathFor(resolvedShare2);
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
        HybridKemProviderV400.HybridKeyPair ownerKemKp = null;
        HybridAnchorSignerV400.HybridKeyPair ownerAnchorKp = null;
        HybridAnchorSignerV400.HybridKeyPair witnessKp = null;
        HybridKemProviderV400.InitialRatchet initialRatchet = null;
        ForwardSecureAuditLogV400.StagedAuditInit stagedAudit = null;
        List<StagedWrite> stagedWrites = new ArrayList<>();
        List<Path> committedTargets = new ArrayList<>();
        boolean ownerKeyCreated = false;
        boolean share2Created = false;
        boolean witnessCreated = false;
        boolean commitVerified = false;

        try {
            split = ShamirThresholdPepper.split(pepper);
            h.suiteId = SUITE_HYBRID_PQC_V400;
            h.rotationEpochMillis = System.currentTimeMillis();
            VaultStorage.fillRandomBytes(h.salt);
            h.pepperCommitment = Arrays.copyOf(split.pepperSha3_256(), 32);
            h.auditGenesisHash = ForwardSecureAuditLogV400.computeGenesisHash(h.salt);
            h.witnessSeq = 1L;
            h.attemptMac = computeAttemptMac(pepper, h.salt, 0, 0, false, h.witnessSeq);
            h.bloomBlob = PepperedBloomFilter.encrypt(primaryPass, pepper, h.salt, new SecureRandom());

            ownerKemKp = HybridKemProviderV400.INSTANCE.generateOwnerKeyPair();
            ownerAnchorKp = HybridAnchorSignerV400.INSTANCE.generateSigningKeyPair();
            witnessKp = HybridAnchorSignerV400.INSTANCE.generateSigningKeyPair();

            h.ownerKemX25519Pub = ownerKemKp.publicKey().x25519X509();
            h.ownerKemMlKemPub = ownerKemKp.publicKey().mlKemX509();
            h.ownerAnchorEd25519Pub = ownerAnchorKp.publicKey().ed25519X509();
            h.ownerAnchorMlDsaPub = ownerAnchorKp.publicKey().mlDsaX509();
            h.witnessEd25519Pub = witnessKp.publicKey().ed25519X509();
            h.witnessMlDsaPub = witnessKp.publicKey().mlDsaX509();
            h.wrappedWitnessKeys = wrapWitnessKeys(pepper, h.salt, witnessKp.privateKey());

            // Single O(1) hybrid X25519 + ML-KEM-768 encapsulation at Shield 0
            initialRatchet = HybridKemProviderV400.INSTANCE.encapsulateInitialRatchet(
                    ownerKemKp.publicKey(), h.salt);
            h.ratchetCapsuleX25519Pub = initialRatchet.capsule().x25519EphPub();
            h.ratchetCapsuleMlKemCt = initialRatchet.capsule().mlKemCiphertext();
            h.wrappedRatchetState = HybridKemProviderV400.INSTANCE.wrapRatchetState(
                    pepper, h.salt, initialRatchet.r0());

            stagedAudit = ForwardSecureAuditLogV400.stageInitialArtifacts(
                    auditSealedK0File, auditJournalFile, h.auditGenesisHash,
                    ownerKemKp.publicKey(), ownerAnchorKp.privateKey());
            byte[] auditRootPin = stagedAudit.getRootPinCopy();
            HybridAnchorSignerV400.HybridSignature rootSig = stagedAudit.getRootPinSignatureCopy();
            h.auditRootEd25519Sig = rootSig.ed25519Sig();
            h.auditRootMlDsaSig = rootSig.mlDsaSig();

            try {
                byte[] bundlePayload = encodeOwnerKeyBundle(
                        h.suiteId, ownerKemKp.privateKey(), ownerAnchorKp.privateKey(), auditRootPin);
                byte[] svkeyEnvelope = encryptSvkeyEnvelopeInMemory(bundlePayload, recoveryPass);
                VaultStorage.wipe(bundlePayload);
                try {
                    writeCreateNewRestrictedSynced(ownerKeyFile, svkeyEnvelope, logger);
                    ownerKeyCreated = true;
                } finally {
                    VaultStorage.wipe(svkeyEnvelope);
                }
            } finally {
                VaultStorage.wipe(auditRootPin);
            }

            byte[] s1Bytes = serializeShareInMemory(split.share1());
            byte[] s2Bytes = serializeShareInMemory(split.share2());
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV400.stageTempFile(share1File, s1Bytes), share1File));
                writeCreateNewRestrictedSynced(resolvedShare2, s2Bytes, logger);
                share2Created = true;
            } finally {
                VaultStorage.wipe(s1Bytes);
                VaultStorage.wipe(s2Bytes);
            }

            byte[] s2Cfg = resolvedShare2.toString().getBytes(StandardCharsets.UTF_8);
            stagedWrites.add(new StagedWrite(
                    ForwardSecureAuditLogV400.stageTempFile(share2ConfigFile, s2Cfg), share2ConfigFile));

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

            byte[] headerDigest = computeHeaderRootDigest(h);
            byte[] initWitnessBytes = buildSignedWitnessBytes(
                    h.suiteId, h.witnessSeq, 0, 0, headerDigest, witnessKp.privateKey());
            VaultStorage.wipe(headerDigest);
            try {
                writeCreateNewRestrictedSynced(resolvedWitness, initWitnessBytes, logger);
                witnessCreated = true;
            } finally {
                VaultStorage.wipe(initWitnessBytes);
            }

            byte[] headerBytes = serializeHeader(h);
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV400.stageTempFile(headerFile, headerBytes), headerFile));
            } finally {
                VaultStorage.wipe(headerBytes);
            }

            writeCommitMarker(stagedWrites);

            for (StagedWrite sw : stagedWrites) {
                ForwardSecureAuditLogV400.atomicMoveStrict(sw.tmpPath(), sw.targetPath(), atomicMover, logger);
                committedTargets.add(sw.targetPath());
            }
            stagedAudit.commit(atomicMover, logger);
            committedTargets.add(auditSealedK0File);
            committedTargets.add(auditJournalFile);
            if (!Files.exists(auditLogFile)) {
                ForwardSecureAuditLogV400.atomicWriteSyncStrict(
                        auditLogFile, new byte[0], atomicMover, logger);
                committedTargets.add(auditLogFile);
            }

            verifyCommittedArtifactsFullAead(
                    bundleA, normPrimary, bundleB, normAlt, resolvedShare2, resolvedWitness);
            commitVerified = true;
            Files.deleteIfExists(commitMarkerFile);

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
                if (split != null) split.wipeAllShares();
                for (StagedWrite sw : stagedWrites) deleteQuietly(sw.tmpPath());
                if (stagedAudit != null) stagedAudit.cleanupTemps();
                for (Path committed : committedTargets) deleteQuietly(committed);
                if (ownerKeyCreated) deleteQuietly(ownerKeyFile);
                if (share2Created) deleteQuietly(resolvedShare2);
                if (witnessCreated) deleteQuietly(resolvedWitness);
                deleteQuietly(commitMarkerFile);
            }
            throw ex;
        } finally {
            VaultStorage.wipe(pepper);
            if (ownerKemKp != null) ownerKemKp.privateKey().wipe();
            if (ownerAnchorKp != null) ownerAnchorKp.privateKey().wipe();
            if (witnessKp != null) witnessKp.privateKey().wipe();
            if (initialRatchet != null) initialRatchet.wipe();
            if (stagedAudit != null) stagedAudit.wipeSecrets();
            h.wipe();
            if (bundleA != null) bundleA.wipe();
            if (bundleB != null) bundleB.wipe();
        }
    }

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
            try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v400_slot_*.vault*")) {
                for (Path p : s) Files.deleteIfExists(p);
            }
        }
    }

    public static OwnerKeyBundle loadOwnerKeyBundle(Path svkeyPath, char[] recoveryPassphrase)
            throws IOException, GeneralSecurityException {
        byte[] decrypted = EncryptedKeyStore.loadDecryptedKey(svkeyPath, recoveryPassphrase);
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(decrypted))) {
            byte[] m = new byte[OWNER_BUNDLE_MAGIC.length];
            in.readFully(m);
            if (!Arrays.equals(OWNER_BUNDLE_MAGIC, m)) {
                throw new GeneralSecurityException("Invalid v4.0.0 .svkey bundle magic");
            }
            byte suiteId = in.readByte();
            if (suiteId != SUITE_HYBRID_PQC_V400) {
                throw new GeneralSecurityException("Unexpected .svkey suite ID: 0x"
                        + Integer.toHexString(suiteId & 0xFF));
            }
            byte[] xPriv = readLenPrefixed(in, 256);
            byte[] mlKemPriv = readLenPrefixed(in, 4096);
            byte[] edPriv = readLenPrefixed(in, 256);
            byte[] mlDsaPriv = readLenPrefixed(in, 8192);
            byte[] pin = new byte[32];
            in.readFully(pin);
            if (in.read() != -1) {
                VaultStorage.wipe(xPriv);
                VaultStorage.wipe(mlKemPriv);
                VaultStorage.wipe(edPriv);
                VaultStorage.wipe(mlDsaPriv);
                VaultStorage.wipe(pin);
                throw new GeneralSecurityException("Trailing bytes in v4.0.0 .svkey bundle");
            }
            return new OwnerKeyBundle(
                    suiteId,
                    new HybridKemProviderV400.HybridPrivateKey(xPriv, mlKemPriv),
                    new HybridAnchorSignerV400.HybridPrivateKey(edPriv, mlDsaPriv),
                    pin
            );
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
        byte[] expected = computeAttemptMac(
                pepper, h.salt, h.failedAttempts, h.shieldLevel, h.hardLocked, h.witnessSeq);
        try {
            if (!MessageDigest.isEqual(h.attemptMac, expected)) {
                throw new AEADBadTagException("Attempt accounting MAC verification failed.");
            }
        } finally {
            VaultStorage.wipe(expected);
        }
    }

    public void verifyWitnessAgainstHost(Header h, Path witnessFile)
            throws IOException, GeneralSecurityException {
        if (witnessFile == null || !Files.isRegularFile(witnessFile)) {
            throw new IOException("External Share 2 monotonic witness missing: " + witnessFile);
        }
        MonotonicWitness witness = readWitnessFile(witnessFile);
        byte[] hostHeaderDigest = null;
        try {
            if (witness.suiteId() != h.suiteId) {
                throw new GeneralSecurityException("Witness algorithm suite mismatch.");
            }
            byte[] payload = encodeWitnessPayload(
                    witness.suiteId(),
                    witness.witnessSeq(),
                    witness.attemptCounter(),
                    witness.auditSequence(),
                    witness.headerRootDigest()
            );
            boolean sigValid = HybridAnchorSignerV400.INSTANCE.verify(
                    h.witnessPublicKey(), WITNESS_SIGN_CONTEXT, payload, witness.signature());
            VaultStorage.wipe(payload);
            if (!sigValid) {
                throw new AEADBadTagException(
                        "External Share 2 witness hybrid Ed25519+ML-DSA-65 signature verification failed.");
            }

            int hostAuditSeq = openAuditLog(h).getCurrentSequence();
            hostHeaderDigest = computeHeaderRootDigest(h);
            if (h.witnessSeq < witness.witnessSeq()) {
                throw new SecurityException("Host snapshot rollback detected: host witnessSeq ("
                        + h.witnessSeq + ") < external witnessSeq (" + witness.witnessSeq() + ").");
            }
            if (hostAuditSeq < witness.auditSequence()) {
                throw new SecurityException("Host audit rollback detected: host auditSeq ("
                        + hostAuditSeq + ") < external witness auditSeq (" + witness.auditSequence() + ").");
            }
            if (h.witnessSeq == witness.witnessSeq()) {
                if (h.failedAttempts < witness.attemptCounter()) {
                    throw new SecurityException("Host attempt rollback detected against external witness.");
                }
                if (!MessageDigest.isEqual(hostHeaderDigest, witness.headerRootDigest())) {
                    throw new SecurityException("Host header rollback/tamper detected against external witness.");
                }
            }
        } finally {
            witness.wipe();
            VaultStorage.wipe(hostHeaderDigest);
        }
    }

    public void beginAttempt(Header h, byte[] pepper, Path witnessFileOrNull, Consumer<String> logger)
            throws IOException, GeneralSecurityException {
        if (pepper == null || pepper.length != ShamirThresholdPepper.SECRET_BYTES) {
            throw new GeneralSecurityException("Valid 32-byte reconstructed pepper is required.");
        }
        verifyAttemptMac(h, pepper);
        if (witnessFileOrNull != null) {
            verifyWitnessAgainstHost(h, witnessFileOrNull);
        }
        if (h.hardLocked || h.failedAttempts >= MAX_ATTEMPTS) {
            if (!h.hardLocked) {
                shredOnHardLockout(h, pepper, witnessFileOrNull, logger);
            }
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        h.failedAttempts++;
        advanceWitnessAndPersist(h, pepper, witnessFileOrNull, logger);
    }

    public void finalizeFailedAttempt(
            Header h,
            byte[] pepper,
            boolean ratchetShield,
            Path witnessFileOrNull,
            Consumer<String> logger
    ) throws Exception {
        if (h.hardLocked) return;
        if (h.failedAttempts >= MAX_ATTEMPTS) {
            shredOnHardLockout(h, pepper, witnessFileOrNull, logger);
            return;
        }
        if (ratchetShield && h.shieldLevel < MAX_SHIELD_LEVEL) {
            ratchetHybridShieldLayer(h, pepper);
            advanceWitnessAndPersist(h, pepper, witnessFileOrNull, logger);
        }
    }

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
                if (matchA != null) return matchA;
                Workspace matchB = tryMatchEnvelope(
                        1, plainB, h.commitB, h.manifestB, h.manifestMacB, h.salt, pepper, kek);
                if (matchB != null) return matchB;

                byte[] fallbackSeed = MessageDigest.getInstance("SHA-256").digest(concat(plainA, plainB));
                return new Workspace(Role.NONE, -1, 0L, fallbackSeed, null, null, null,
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
            return new Workspace(Role.NONE, -1, 0L, md.digest(), null, null, null,
                    List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    public void completeUnlock(
            Header h,
            Workspace w,
            char[] fullGuess,
            byte[] pepper,
            Path witnessFileOrNull
    ) throws Exception {
        completeUnlockInternal(h, w, fullGuess, pepper, witnessFileOrNull, null, -1);
    }

    void completeUnlockInternal(
            Header h,
            Workspace w,
            char[] fullGuess,
            byte[] pepper,
            Path witnessFileOrNull,
            Runnable auditFailureHookForTest,
            int failAfterMoveIndexForTest
    ) throws Exception {
        if (!w.matched()) throw new GeneralSecurityException("No workspace matched");
        verifyManifestMac(h, w, pepper);
        verifyBatchCommitments(w);
        if (witnessFileOrNull != null) verifyWitnessAgainstHost(h, witnessFileOrNull);

        List<Path> validatedTargets = new ArrayList<>(w.paths().size());
        for (String pathStr : w.paths()) {
            Path target = validateRestorePath(Path.of(pathStr));
            if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                throw new FileAlreadyExistsException(
                        "Refusing to overwrite pre-existing restore target: " + target);
            }
            validatedTargets.add(target);
        }

        List<Path> stagedTempFiles = new ArrayList<>(validatedTargets.size());
        List<Path> movedTargets = new ArrayList<>(validatedTargets.size());
        List<Path> createdParents = new ArrayList<>();

        try {
            for (int i = 0; i < w.slots().size(); i++) {
                Path target = validatedTargets.get(i);
                Path parent = target.getParent();
                if (parent != null && !Files.exists(parent)) {
                    Files.createDirectories(parent);
                    createdParents.add(parent);
                }
                Path stagingDir = (parent != null) ? parent : vaultDir;
                Path staged = createRestrictedTempFile(stagingDir, ".sv400-restore-", ".tmp");
                stagedTempFiles.add(staged);

                byte[] plain = readSlot(w.seed(), i, w.slots().get(i), target);
                byte[] expectedDigest = sha256(plain);
                try {
                    try (FileChannel ch = FileChannel.open(
                            staged, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                        ByteBuffer buf = ByteBuffer.wrap(plain);
                        while (buf.hasRemaining()) ch.write(buf);
                        ch.force(true);
                    }
                    byte[] actualDigest = sha256(Files.readAllBytes(staged));
                    boolean ok = MessageDigest.isEqual(expectedDigest, actualDigest);
                    VaultStorage.wipe(actualDigest);
                    if (!ok) throw new IOException("Staged plaintext verification failed for " + target);
                } finally {
                    VaultStorage.wipe(plain);
                    VaultStorage.wipe(expectedDigest);
                }
            }

            int priorShield = h.shieldLevel;
            if (w.role() == Role.ALTERNATE) {
                logAlternateAccess(h, 0, priorShield);
            }
            if (auditFailureHookForTest != null) auditFailureHookForTest.run();

            for (int i = 0; i < validatedTargets.size(); i++) {
                if (failAfterMoveIndexForTest >= 0 && i == failAfterMoveIndexForTest) {
                    throw new IOException("Simulated move failure at restore slot " + i);
                }
                Path staged = stagedTempFiles.get(i);
                Path target = validatedTargets.get(i);
                if (Files.exists(target, LinkOption.NOFOLLOW_LINKS)) {
                    throw new FileAlreadyExistsException(
                            "Refusing to overwrite existing restore target: " + target);
                }
                try {
                    Files.move(staged, target, StandardCopyOption.ATOMIC_MOVE);
                } catch (AtomicMoveNotSupportedException | UnsupportedOperationException ex) {
                    throw new IOException("Atomic move required", ex);
                }
                ForwardSecureAuditLogV400.fsyncParentDirectoryBestEffort(target.getParent());
                movedTargets.add(target);
            }
            stagedTempFiles.clear();

            cleanupSessionFiles();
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
            resetRatchetCycleToFreshCapsule(h, pepper);
            h.shieldLevel = 0;
            h.failedAttempts = 0;
            advanceWitnessAndPersist(h, pepper, witnessFileOrNull, null);
        } catch (Exception ex) {
            for (Path staged : stagedTempFiles) scrubAndDeleteQuietly(staged);
            for (Path moved : movedTargets) scrubAndDeleteQuietly(moved);
            for (int i = createdParents.size() - 1; i >= 0; i--) {
                try {
                    Files.deleteIfExists(createdParents.get(i));
                } catch (IOException ignored) {
                    // Best-effort empty parent cleanup
                }
            }
            w.wipe();
            throw ex;
        }
    }

    public Workspace sealWorkspace(
            Header h,
            Workspace w,
            byte[] pepper,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        return sealWorkspace(h, w, pepper, null, deletePlaintext, logger);
    }

    public Workspace sealWorkspace(
            Header h,
            Workspace w,
            byte[] pepper,
            Path witnessFileOrNull,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        return sealWorkspaceInternal(h, w, pepper, witnessFileOrNull, deletePlaintext, null, null, logger);
    }

    Workspace sealWorkspaceInternal(
            Header h,
            Workspace w,
            byte[] pepper,
            Path witnessFileOrNull,
            boolean deletePlaintext,
            Runnable preManifestCommitHookForTest,
            Runnable prePlaintextDeleteHookForTest,
            Consumer<String> logger
    ) throws Exception {
        if (!w.matched()) throw new GeneralSecurityException("No workspace matched");
        long nextGen = w.generation() + 1L;
        List<String> oldSlots = new ArrayList<>(w.slots());
        List<String> newSlots = new ArrayList<>(w.paths().size());
        List<String> paths = new ArrayList<>(w.paths());
        List<Long> sizes = new ArrayList<>(paths.size());
        List<byte[]> commitments = new ArrayList<>(paths.size());
        List<StagedWrite> stagedSlots = new ArrayList<>(paths.size());
        List<PlaintextSnapshot> plaintextSnapshots = new ArrayList<>();

        try {
            for (int i = 0; i < paths.size(); i++) {
                Path p = canonicalizeForBinding(Path.of(paths.get(i)));
                String nextSlotName = randomSlot(nextGen);
                Path nextSlotPath = vaultDir.resolve(nextSlotName);
                byte[] plain;
                if (Files.exists(p)) {
                    ReadWithMeta snap = readPlaintextWithLockAndMetadata(p);
                    plain = snap.readBytes;
                    if (deletePlaintext) {
                        plaintextSnapshots.add(new PlaintextSnapshot(
                                p, snap.lockAcquired, snap.size, snap.mtime, snap.sha256));
                    } else {
                        VaultStorage.wipe(snap.sha256);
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
                        Path tmpSlot = ForwardSecureAuditLogV400.stageTempFile(nextSlotPath, sealed.envelope());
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
                ForwardSecureAuditLogV400.atomicMoveStrict(sw.tmpPath(), sw.targetPath(), atomicMover, logger);
            }

            byte[] batch = KeyCommittingAead.computeBatchCommitment(commitments);
            byte[] manPlain = encodeManifest(w.role(), nextGen, newSlots, paths, sizes, batch);
            byte[] manBlob = encryptManifest(manPlain, w.manifestKey());
            byte[] manMac = computeManifestMac(pepper, w.seed(), h.salt, manBlob, batch);
            VaultStorage.wipe(manPlain);

            if (preManifestCommitHookForTest != null) preManifestCommitHookForTest.run();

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
            if (witnessFileOrNull != null && Files.isRegularFile(witnessFileOrNull)) {
                advanceWitnessAndPersist(h, pepper, witnessFileOrNull, logger);
            } else {
                saveHeader(h, logger);
            }

            for (String oldSlot : oldSlots) deleteQuietly(vaultDir.resolve(oldSlot));
            if (prePlaintextDeleteHookForTest != null) prePlaintextDeleteHookForTest.run();

            for (PlaintextSnapshot snap : plaintextSnapshots) {
                try {
                    if (!snap.lockAcquired()) {
                        if (logger != null) {
                            logger.accept("[WARN] Could not acquire exclusive lock on " + snap.path()
                                    + "; retained plaintext on disk.");
                        }
                        continue;
                    }
                    if (!verifyPlaintextUnchangedForDelete(snap)) {
                        if (logger != null) {
                            logger.accept("[WARN] Concurrent modification detected on " + snap.path()
                                    + "; retained modified plaintext instead of deleting user edits.");
                        }
                        continue;
                    }
                    Files.deleteIfExists(snap.path());
                } catch (Exception delEx) {
                    if (logger != null) {
                        logger.accept("[WARN] Re-sealed vault, but could not verify/delete plaintext "
                                + snap.path() + ": " + delEx.getMessage());
                    }
                } finally {
                    snap.wipe();
                }
            }

            SecretKey kekCopy = new SecretKeySpec(w.coreKek().getEncoded(), "AES");
            return new Workspace(
                    w.role(), w.pairIndex(), nextGen,
                    Arrays.copyOf(w.seed(), SEED_BYTES),
                    Arrays.copyOf(w.manifestKey(), SEED_BYTES),
                    Arrays.copyOf(w.envelopeNonce(), ENV_NONCE_BYTES),
                    kekCopy, newSlots, paths, sizes, batch,
                    Arrays.copyOf(manBlob, manBlob.length),
                    Arrays.copyOf(manMac, manMac.length)
            );
        } catch (Exception ex) {
            for (StagedWrite sw : stagedSlots) deleteQuietly(sw.tmpPath());
            for (PlaintextSnapshot snap : plaintextSnapshots) snap.wipe();
            throw ex;
        } finally {
            for (byte[] c : commitments) VaultStorage.wipe(c);
        }
    }

    public void updatePasswordForUnlockedPair(
            Header h,
            Workspace w,
            char[] newBasePass,
            byte[] reconstructedPepper,
            Path witnessFileOrNull
    ) throws Exception {
        if (h.hardLocked || !w.matched()) {
            throw new GeneralSecurityException("Cannot update password in current vault state.");
        }
        if (newBasePass == null || newBasePass.length < 4) {
            throw new IllegalArgumentException("New password must be at least 4 characters.");
        }

        byte[] otherEnv = (w.pairIndex() == 0) ? h.envelopeB : h.envelopeA;
        byte[] otherCommit = (w.pairIndex() == 0) ? h.commitB : h.commitA;
        SecretKey candKek = VaultStorageV3.deriveCoreKekWithPepper(newBasePass, h.salt, reconstructedPepper);
        byte[] otherPlain = null;
        try {
            otherPlain = unwrapSingleEnvelope(otherEnv, candKek, h.salt, reconstructedPepper, 0, new char[0]);
            if (otherPlain.length == ENVELOPE_PAYLOAD_BYTES && otherCommit.length == 32) {
                byte[] otherSeed = Arrays.copyOfRange(otherPlain, 0, SEED_BYTES);
                byte[] otherNonce = Arrays.copyOfRange(otherPlain, SEED_BYTES * 2, ENVELOPE_PAYLOAD_BYTES);
                byte[] actualOtherCommit = commit(reconstructedPepper, otherSeed, otherNonce);
                boolean matchesOther = MessageDigest.isEqual(actualOtherCommit, otherCommit);
                VaultStorage.wipe(otherSeed);
                VaultStorage.wipe(otherNonce);
                VaultStorage.wipe(actualOtherCommit);
                if (matchesOther) {
                    throw new IllegalArgumentException(
                            "New password matches the other workspace password; workspace passwords must differ.");
                }
            }

            byte[] reWrappedEnv = wrapSingleEnvelope(
                    w.seed(), w.manifestKey(), w.envelopeNonce(), candKek);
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
            resetRatchetCycleToFreshCapsule(h, reconstructedPepper);
            h.shieldLevel = 0;
            h.failedAttempts = 0;
            advanceWitnessAndPersist(h, reconstructedPepper, witnessFileOrNull, null);
        } finally {
            VaultStorage.wipe(otherPlain);
            VaultStorage.tryDestroy(candKek);
        }
    }

    public void shredOnHardLockout(
            Header h,
            byte[] pepperOrNull,
            Path witnessFileOrNull,
            Consumer<String> logger
    ) throws IOException, GeneralSecurityException {
        h.hardLocked = true;
        if (pepperOrNull != null && pepperOrNull.length == ShamirThresholdPepper.SECRET_BYTES
                && witnessFileOrNull != null && Files.isRegularFile(witnessFileOrNull)) {
            h.witnessSeq++;
            h.attemptMac = computeAttemptMac(
                    pepperOrNull, h.salt, h.failedAttempts, h.shieldLevel, h.hardLocked, h.witnessSeq);
            updateWitnessFileBeforeShred(h, pepperOrNull, witnessFileOrNull, logger);
        }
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
        shredBytes(h.wrappedRatchetState);
        shredBytes(h.wrappedWitnessKeys);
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
                ForwardSecureAuditLogV400.atomicWriteSyncStrict(share1File, zeros, atomicMover, null);
            } finally {
                VaultStorage.wipe(zeros);
            }
            Files.deleteIfExists(share1File);
        }
    }

    /**
     * O(1)-space Hybrid {@code X25519 + ML-KEM-768} ratchet step:
     * unwraps {@code R_t}, derives {@code shiftChar = deriveShiftChar(R_t, t)},
     * advances {@code R_{t+1} = HKDF-Expand(R_t, "SV400-RATCHET" || t)},
     * re-wraps {@code R_{t+1}} into the same fixed 60-byte header slot, and wipes {@code R_t}.
     */
    public static void ratchetHybridShieldLayer(Header h, byte[] reconstructedPepper) throws Exception {
        if (h.hardLocked) throw new GeneralSecurityException("Vault is hard-locked.");
        if (h.shieldLevel >= MAX_SHIELD_LEVEL) {
            throw new GeneralSecurityException("Maximum shield level reached.");
        }
        byte[] rCurr = HybridKemProviderV400.INSTANCE.unwrapRatchetState(
                reconstructedPepper, h.salt, h.wrappedRatchetState);
        byte[] rNext = null;
        SecretKey fastLayerKey = null;
        try {
            int stepT = h.shieldLevel;
            char shiftChar = HybridKemProviderV400.INSTANCE.deriveShiftChar(rCurr, stepT);
            rNext = HybridKemProviderV400.INSTANCE.ratchetNext(rCurr, stepT);

            fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                    h.salt, reconstructedPepper, stepT, shiftChar);
            ratchetCtrEnvelopeInPlace(h.envelopeA, fastLayerKey, stepT);
            ratchetCtrEnvelopeInPlace(h.envelopeB, fastLayerKey, stepT);

            byte[] nextWrapped = HybridKemProviderV400.INSTANCE.wrapRatchetState(
                    reconstructedPepper, h.salt, rNext);
            VaultStorage.wipe(h.wrappedRatchetState);
            h.wrappedRatchetState = nextWrapped;
            h.shieldLevel++;
        } finally {
            VaultStorage.wipe(rCurr);
            VaultStorage.wipe(rNext);
            VaultStorage.tryDestroy(fastLayerKey);
        }
    }

    public static String computeShiftSuffix(
            Header h,
            HybridKemProviderV400.HybridPrivateKey ownerKemPriv
    ) throws GeneralSecurityException {
        if (h.hardLocked) throw new IllegalStateException("Vault is hard-locked.");
        if (h.shieldLevel <= 0) return "";
        return HybridKemProviderV400.INSTANCE.computeShiftSuffix(
                ownerKemPriv, h.ratchetCapsule(), h.salt, h.shieldLevel);
    }

    private static void resetRatchetCycleToFreshCapsule(Header h, byte[] pepper)
            throws GeneralSecurityException {
        HybridKemProviderV400.InitialRatchet fresh =
                HybridKemProviderV400.INSTANCE.encapsulateInitialRatchet(h.ownerKemPublicKey(), h.salt);
        try {
            VaultStorage.wipe(h.ratchetCapsuleX25519Pub);
            VaultStorage.wipe(h.ratchetCapsuleMlKemCt);
            VaultStorage.wipe(h.wrappedRatchetState);
            h.ratchetCapsuleX25519Pub = fresh.capsule().x25519EphPub();
            h.ratchetCapsuleMlKemCt = fresh.capsule().mlKemCiphertext();
            h.wrappedRatchetState = HybridKemProviderV400.INSTANCE.wrapRatchetState(
                    pepper, h.salt, fresh.r0());
            h.rotationEpochMillis = System.currentTimeMillis();
        } finally {
            fresh.wipe();
        }
    }

    public void logAlternateAccess(Header h, int slotIndex, int priorShield)
            throws IOException, GeneralSecurityException {
        openAuditLog(h).appendEvent("ALTERNATE_ACCESS", slotIndex, priorShield, null);
    }

    /**
     * Audit fix (v4.0.0): Strictly offline exact-size synthetic session generator using
     * pure local AES-256-CTR. Zero calls to {@code HoneyDteCodec}, zero {@code SMARTVAULT_LLM_URL},
     * and zero HTTP POST requests of filenames or keystreams.
     */
    public List<Path> materializeFallbackSession(
            Header h,
            byte[] seed,
            String eventType,
            byte[] pepperOrNull,
            Path witnessFileOrNull
    ) throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<Path> slots = listSlots();
        int count = Math.max(1, slots.size());
        List<String> syntheticNames = VaultStorageV31.synthesizePlausibleFilenames(seed, h.envelopeA, count);
        List<Path> out = new ArrayList<>(count);
        ForwardSecureAuditLogV400 log = openAuditLog(h);

        for (int x = 0; x < count; x++) {
            String name = syntheticNames.get(x);
            Path p = sessionFilesDir.resolve(name);
            long plainLen = (x < slots.size())
                    ? Math.max(256L, KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slots.get(x))))
                    : 1024L;
            byte[] content = generateOfflineExactSizeArtifact(seed, name, plainLen, x);
            try {
                ForwardSecureAuditLogV400.atomicWriteSyncStrict(p, content, atomicMover, null);
            } finally {
                VaultStorage.wipe(content);
            }
            log.appendEvent(eventType, x, h.shieldLevel, null);
            out.add(p);
        }
        if (pepperOrNull != null && witnessFileOrNull != null && Files.isRegularFile(witnessFileOrNull)) {
            advanceWitnessAndPersist(h, pepperOrNull, witnessFileOrNull, null);
        }
        return out;
    }

    private static byte[] generateOfflineExactSizeArtifact(byte[] seed, String name, long plainLen, int index)
            throws GeneralSecurityException {
        int len = (int) Math.min(plainLen, 64L * 1024L * 1024L);
        byte[] key = HybridKemProviderV400.hkdfExtractAndExpand(
                seed,
                ("SV400-OFFLINE-" + index).getBytes(StandardCharsets.US_ASCII),
                name.getBytes(StandardCharsets.UTF_8),
                32);
        byte[] iv = new byte[CTR_IV_BYTES];
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                concat(seed, ByteBuffer.allocate(4).putInt(index).array()));
        System.arraycopy(digest, 0, iv, 0, CTR_IV_BYTES);
        VaultStorage.wipe(digest);

        byte[] zeros = new byte[len];
        try {
            Cipher c = Cipher.getInstance("AES/CTR/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
            return c.doFinal(zeros);
        } finally {
            VaultStorage.wipe(key);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(zeros);
        }
    }

    public void cleanupSessionFiles() throws IOException {
        if (!Files.exists(sessionFilesDir)) return;
        try (Stream<Path> walk = Files.walk(sessionFilesDir)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) Files.deleteIfExists(p);
        }
    }

    public List<Path> listSlots() throws IOException {
        List<Path> out = new ArrayList<>();
        if (!Files.isDirectory(vaultDir)) return out;
        try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v400_slot_*.vault")) {
            for (Path p : s) {
                if (Files.isRegularFile(p)) out.add(p);
            }
        }
        out.sort(Comparator.comparing(p -> p.getFileName().toString()));
        return out;
    }

    public boolean areSlotFilesPresent() {
        if (!headerExists()) return false;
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
            ForwardSecureAuditLogV400.atomicWriteSyncStrict(headerFile, raw, atomicMover, logger);
        } finally {
            VaultStorage.wipe(raw);
        }
    }

    public Header loadHeader() throws IOException {
        ensureNoInterruptedInitialization();
        return loadHeaderCheckingUnmarked();
    }

    private Header loadHeaderCheckingUnmarked() throws IOException {
        byte[] all = Files.readAllBytes(headerFile);
        if (all.length != FIXED_HEADER_BYTES) {
            throw new IOException("Invalid v4.0.0 header size: expected " + FIXED_HEADER_BYTES
                    + " bytes, got " + all.length);
        }
        Header h = new Header();
        try (DataInputStream i = new DataInputStream(new ByteArrayInputStream(all))) {
            byte[] magic = new byte[MAGIC.length];
            i.readFully(magic);
            if (!Arrays.equals(magic, MAGIC)) {
                throw new IOException("Invalid v4.0.0 header magic");
            }
            h.suiteId = i.readByte();
            if (h.suiteId != SUITE_HYBRID_PQC_V400) {
                throw new IOException("Unsupported v4.0.0 algorithm suite ID: 0x"
                        + Integer.toHexString(h.suiteId & 0xFF));
            }
            h.shieldLevel = i.readInt();
            h.failedAttempts = i.readInt();
            h.hardLocked = i.readBoolean();
            h.witnessSeq = i.readLong();
            h.rotationEpochMillis = i.readLong();
            h.salt = readFixed(i, 16);
            h.pepperCommitment = readFixed(i, 32);
            h.auditGenesisHash = readFixed(i, 32);
            h.attemptMac = readFixed(i, MAC_BYTES);

            h.ownerKemX25519Pub = readFixed(i, HybridKemProviderV400.X25519_PUB_BYTES);
            h.ownerKemMlKemPub = readFixed(i, HybridKemProviderV400.MLKEM768_PUB_BYTES);
            h.ownerAnchorEd25519Pub = readFixed(i, HybridAnchorSignerV400.ED25519_PUB_BYTES);
            h.ownerAnchorMlDsaPub = readFixed(i, HybridAnchorSignerV400.MLDSA65_PUB_BYTES);
            h.witnessEd25519Pub = readFixed(i, HybridAnchorSignerV400.ED25519_PUB_BYTES);
            h.witnessMlDsaPub = readFixed(i, HybridAnchorSignerV400.MLDSA65_PUB_BYTES);
            h.wrappedWitnessKeys = readFixedSlot(i, WRAPPED_WITNESS_SLOT_BYTES + 2);

            h.auditRootEd25519Sig = readFixed(i, HybridAnchorSignerV400.ED25519_SIG_BYTES);
            h.auditRootMlDsaSig = readFixed(i, HybridAnchorSignerV400.MLDSA65_SIG_BYTES);

            h.ratchetCapsuleX25519Pub = readFixed(i, HybridKemProviderV400.X25519_PUB_BYTES);
            h.ratchetCapsuleMlKemCt = readFixed(i, HybridKemProviderV400.MLKEM768_CT_BYTES);
            h.wrappedRatchetState = readFixed(i, HybridKemProviderV400.WRAPPED_RATCHET_BYTES);
            h.bloomBlob = readFixed(i, PepperedBloomFilter.BLOB_BYTES);

            h.envelopeA = readFixed(i, ENVELOPE_BYTES);
            h.commitA = readFixed(i, 32);
            h.manifestA = readFixed(i, MANIFEST_BYTES);
            h.manifestMacA = readFixed(i, MAC_BYTES);
            h.envelopeB = readFixed(i, ENVELOPE_BYTES);
            h.commitB = readFixed(i, 32);
            h.manifestB = readFixed(i, MANIFEST_BYTES);
            h.manifestMacB = readFixed(i, MAC_BYTES);

            if (i.read() != -1) {
                throw new IOException("Trailing header bytes");
            }
        } finally {
            VaultStorage.wipe(all);
        }
        return h;
    }

    public byte[] serializeHeader(Header h) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream(FIXED_HEADER_BYTES);
        try (DataOutputStream o = new DataOutputStream(b)) {
            o.write(MAGIC);
            o.writeByte(h.suiteId);
            o.writeInt(h.shieldLevel);
            o.writeInt(h.failedAttempts);
            o.writeBoolean(h.hardLocked);
            o.writeLong(h.witnessSeq);
            o.writeLong(h.rotationEpochMillis);
            writeFixed(o, h.salt, 16);
            writeFixed(o, h.pepperCommitment, 32);
            writeFixed(o, h.auditGenesisHash, 32);
            writeFixed(o, h.attemptMac, MAC_BYTES);

            writeFixed(o, h.ownerKemX25519Pub, HybridKemProviderV400.X25519_PUB_BYTES);
            writeFixed(o, h.ownerKemMlKemPub, HybridKemProviderV400.MLKEM768_PUB_BYTES);
            writeFixed(o, h.ownerAnchorEd25519Pub, HybridAnchorSignerV400.ED25519_PUB_BYTES);
            writeFixed(o, h.ownerAnchorMlDsaPub, HybridAnchorSignerV400.MLDSA65_PUB_BYTES);
            writeFixed(o, h.witnessEd25519Pub, HybridAnchorSignerV400.ED25519_PUB_BYTES);
            writeFixed(o, h.witnessMlDsaPub, HybridAnchorSignerV400.MLDSA65_PUB_BYTES);
            writeFixedSlot(o, h.wrappedWitnessKeys, WRAPPED_WITNESS_SLOT_BYTES + 2);

            writeFixed(o, h.auditRootEd25519Sig, HybridAnchorSignerV400.ED25519_SIG_BYTES);
            writeFixed(o, h.auditRootMlDsaSig, HybridAnchorSignerV400.MLDSA65_SIG_BYTES);

            writeFixed(o, h.ratchetCapsuleX25519Pub, HybridKemProviderV400.X25519_PUB_BYTES);
            writeFixed(o, h.ratchetCapsuleMlKemCt, HybridKemProviderV400.MLKEM768_CT_BYTES);
            writeFixed(o, h.wrappedRatchetState, HybridKemProviderV400.WRAPPED_RATCHET_BYTES);
            writeFixed(o, h.bloomBlob, PepperedBloomFilter.BLOB_BYTES);

            writeFixed(o, h.envelopeA, ENVELOPE_BYTES);
            writeFixed(o, h.commitA, 32);
            writeFixed(o, h.manifestA, MANIFEST_BYTES);
            writeFixed(o, h.manifestMacA, MAC_BYTES);
            writeFixed(o, h.envelopeB, ENVELOPE_BYTES);
            writeFixed(o, h.commitB, 32);
            writeFixed(o, h.manifestB, MANIFEST_BYTES);
            writeFixed(o, h.manifestMacB, MAC_BYTES);
        }
        byte[] out = b.toByteArray();
        if (out.length != FIXED_HEADER_BYTES) {
            VaultStorage.wipe(out);
            throw new IOException("Serialized SV400 header length mismatch: expected "
                    + FIXED_HEADER_BYTES + " got " + out.length);
        }
        return out;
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
            for (byte[] c : commitments) VaultStorage.wipe(c);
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
            byte[] pepper, byte[] workspaceSeed, byte[] salt, byte[] manifestBlob, byte[] batchCommitment
    ) throws GeneralSecurityException {
        byte[] ikm = concat(pepper, workspaceSeed);
        byte[] key = null;
        try {
            key = HybridKemProviderV400.hkdfExtractAndExpand(ikm, salt, MANIFEST_MAC_INFO, 32);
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
            byte[] pepper, byte[] salt, int failedAttempts, int shieldLevel, boolean hardLocked, long witnessSeq
    ) throws GeneralSecurityException {
        byte[] key = HybridKemProviderV400.hkdfExtractAndExpand(pepper, salt, ATTEMPT_MAC_INFO, 32);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            ByteBuffer buf = ByteBuffer.allocate(17);
            buf.putInt(failedAttempts);
            buf.putInt(shieldLevel);
            buf.put((byte) (hardLocked ? 1 : 0));
            buf.putLong(witnessSeq);
            return mac.doFinal(buf.array());
        } finally {
            VaultStorage.wipe(key);
        }
    }

    private void advanceWitnessAndPersist(
            Header h, byte[] pepper, Path witnessFileOrNull, Consumer<String> logger
    ) throws IOException, GeneralSecurityException {
        h.witnessSeq++;
        refreshAttemptMacInPlace(h, pepper);
        saveHeader(h, logger);

        if (witnessFileOrNull != null) {
            HybridAnchorSignerV400.HybridPrivateKey witnessPriv =
                    unwrapWitnessKeys(pepper, h.salt, h.wrappedWitnessKeys);
            try {
                int auditSeq = openAuditLog(h).getCurrentSequence();
                byte[] headerDigest = computeHeaderRootDigest(h);
                byte[] nextWitness = buildSignedWitnessBytes(
                        h.suiteId, h.witnessSeq, h.failedAttempts, auditSeq, headerDigest, witnessPriv);
                VaultStorage.wipe(headerDigest);
                try {
                    writeWitnessAtomicRestricted(witnessFileOrNull, nextWitness, logger);
                } finally {
                    VaultStorage.wipe(nextWitness);
                }
            } finally {
                witnessPriv.wipe();
            }
        }
    }

    private void updateWitnessFileBeforeShred(
            Header h, byte[] pepper, Path witnessFile, Consumer<String> logger
    ) throws IOException, GeneralSecurityException {
        HybridAnchorSignerV400.HybridPrivateKey witnessPriv =
                unwrapWitnessKeys(pepper, h.salt, h.wrappedWitnessKeys);
        try {
            int auditSeq = openAuditLog(h).getCurrentSequence();
            byte[] headerDigest = computeHeaderRootDigest(h);
            byte[] nextWitness = buildSignedWitnessBytes(
                    h.suiteId, h.witnessSeq, h.failedAttempts, auditSeq, headerDigest, witnessPriv);
            VaultStorage.wipe(headerDigest);
            try {
                writeWitnessAtomicRestricted(witnessFile, nextWitness, logger);
            } finally {
                VaultStorage.wipe(nextWitness);
            }
        } finally {
            witnessPriv.wipe();
        }
    }

    private void writeWitnessAtomicRestricted(Path witnessFile, byte[] data, Consumer<String> logger)
            throws IOException {
        Path parent = witnessFile.getParent();
        Path tmp = createRestrictedTempFile(parent, "." + witnessFile.getFileName().toString() + ".", ".tmp");
        try {
            try (FileChannel ch = FileChannel.open(
                    tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(data);
                while (buf.hasRemaining()) ch.write(buf);
                ch.force(true);
            }
            ForwardSecureAuditLogV400.atomicMoveStrict(tmp, witnessFile, atomicMover, logger);
            tmp = null;
        } finally {
            deleteQuietly(tmp);
        }
    }

    private void refreshAttemptMacInPlace(Header h, byte[] pepper) throws GeneralSecurityException {
        byte[] nextMac = computeAttemptMac(
                pepper, h.salt, h.failedAttempts, h.shieldLevel, h.hardLocked, h.witnessSeq);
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

    private static byte[] computeHeaderRootDigest(Header h) throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        ByteBuffer bb = ByteBuffer.allocate(26);
        bb.put(h.suiteId);
        bb.putInt(h.shieldLevel);
        bb.putInt(h.failedAttempts);
        bb.put((byte) (h.hardLocked ? 1 : 0));
        bb.putLong(h.witnessSeq);
        bb.putLong(h.rotationEpochMillis);
        md.update(bb.array());
        md.update(h.salt);
        md.update(h.pepperCommitment);
        md.update(h.auditGenesisHash);
        md.update(h.attemptMac);
        md.update(h.ownerKemX25519Pub);
        md.update(h.ownerKemMlKemPub);
        md.update(h.ownerAnchorEd25519Pub);
        md.update(h.ownerAnchorMlDsaPub);
        md.update(h.witnessEd25519Pub);
        md.update(h.witnessMlDsaPub);
        md.update(h.auditRootEd25519Sig);
        md.update(h.auditRootMlDsaSig);
        md.update(h.ratchetCapsuleX25519Pub);
        md.update(h.ratchetCapsuleMlKemCt);
        md.update(h.wrappedRatchetState);
        md.update(h.envelopeA);
        md.update(h.commitA);
        md.update(h.manifestA);
        md.update(h.manifestMacA);
        md.update(h.envelopeB);
        md.update(h.commitB);
        md.update(h.manifestB);
        md.update(h.manifestMacB);
        return md.digest();
    }

    private static byte[] wrapWitnessKeys(
            byte[] pepper, byte[] salt, HybridAnchorSignerV400.HybridPrivateKey witnessPriv
    ) throws GeneralSecurityException {
        byte[] key = HybridKemProviderV400.hkdfExtractAndExpand(pepper, salt, WITNESS_WRAP_INFO, 32);
        byte[] iv = new byte[GCM_IV_BYTES];
        VaultStorage.fillRandomBytes(iv);
        byte[] aad = concat(WITNESS_WRAP_AAD, salt);
        byte[] plain = concat(witnessPriv.ed25519Pkcs8(), witnessPriv.mlDsaPkcs8());
        byte[] ct = null;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            ct = c.doFinal(plain);
            return concat(iv, ct);
        } finally {
            VaultStorage.wipe(key);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(plain);
            VaultStorage.wipe(ct);
        }
    }

    private static HybridAnchorSignerV400.HybridPrivateKey unwrapWitnessKeys(
            byte[] pepper, byte[] salt, byte[] wrapped
    ) throws GeneralSecurityException {
        if (wrapped == null || wrapped.length < GCM_IV_BYTES + 16) {
            throw new AEADBadTagException("Corrupt wrapped hybrid witness signing keys.");
        }
        byte[] key = HybridKemProviderV400.hkdfExtractAndExpand(pepper, salt, WITNESS_WRAP_INFO, 32);
        byte[] iv = Arrays.copyOfRange(wrapped, 0, GCM_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(wrapped, GCM_IV_BYTES, wrapped.length);
        byte[] aad = concat(WITNESS_WRAP_AAD, salt);
        byte[] plain = null;
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
            c.updateAAD(aad);
            plain = c.doFinal(ct);
            int expected = HybridAnchorSignerV400.ED25519_PRIV_BYTES + HybridAnchorSignerV400.MLDSA65_PRIV_BYTES;
            if (plain.length != expected) {
                throw new AEADBadTagException("Unexpected unwrapped hybrid witness key length: " + plain.length);
            }
            byte[] ed = Arrays.copyOfRange(plain, 0, HybridAnchorSignerV400.ED25519_PRIV_BYTES);
            byte[] mldsa = Arrays.copyOfRange(plain, HybridAnchorSignerV400.ED25519_PRIV_BYTES, expected);
            return new HybridAnchorSignerV400.HybridPrivateKey(ed, mldsa);
        } finally {
            VaultStorage.wipe(key);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ct);
            VaultStorage.wipe(aad);
            VaultStorage.wipe(plain);
        }
    }

    private static byte[] encodeWitnessPayload(
            byte suiteId, long witnessSeq, int attemptCounter, int auditSequence, byte[] headerRootDigest
    ) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(WITNESS_MAGIC.length + 1 + 8 + 4 + 4 + 32);
        try (DataOutputStream o = new DataOutputStream(baos)) {
            o.write(WITNESS_MAGIC);
            o.writeByte(suiteId);
            o.writeLong(witnessSeq);
            o.writeInt(attemptCounter);
            o.writeInt(auditSequence);
            o.write(headerRootDigest);
        }
        return baos.toByteArray();
    }

    private static byte[] buildSignedWitnessBytes(
            byte suiteId,
            long witnessSeq,
            int attemptCounter,
            int auditSequence,
            byte[] headerRootDigest,
            HybridAnchorSignerV400.HybridPrivateKey witnessPriv
    ) throws IOException, GeneralSecurityException {
        byte[] payload = encodeWitnessPayload(
                suiteId, witnessSeq, attemptCounter, auditSequence, headerRootDigest);
        try {
            HybridAnchorSignerV400.HybridSignature sig =
                    HybridAnchorSignerV400.INSTANCE.sign(witnessPriv, WITNESS_SIGN_CONTEXT, payload);
            ByteArrayOutputStream baos = new ByteArrayOutputStream(
                    payload.length + HybridAnchorSignerV400.ED25519_SIG_BYTES + HybridAnchorSignerV400.MLDSA65_SIG_BYTES);
            try (DataOutputStream o = new DataOutputStream(baos)) {
                o.write(payload);
                o.write(sig.ed25519Sig());
                o.write(sig.mlDsaSig());
            }
            return baos.toByteArray();
        } finally {
            VaultStorage.wipe(payload);
        }
    }

    private static MonotonicWitness readWitnessFile(Path witnessFile) throws IOException {
        byte[] all = Files.readAllBytes(witnessFile);
        try (DataInputStream i = new DataInputStream(new ByteArrayInputStream(all))) {
            byte[] magic = new byte[WITNESS_MAGIC.length];
            i.readFully(magic);
            if (!Arrays.equals(WITNESS_MAGIC, magic)) {
                throw new IOException("Invalid v4.0.0 witness file magic: " + witnessFile);
            }
            byte suiteId = i.readByte();
            long seq = i.readLong();
            int attempts = i.readInt();
            int auditSeq = i.readInt();
            byte[] digest = new byte[32];
            i.readFully(digest);
            byte[] edSig = readFixed(i, HybridAnchorSignerV400.ED25519_SIG_BYTES);
            byte[] mlSig = readFixed(i, HybridAnchorSignerV400.MLDSA65_SIG_BYTES);
            if (i.read() != -1) {
                throw new IOException("Trailing bytes in v4.0.0 witness file: " + witnessFile);
            }
            return new MonotonicWitness(
                    suiteId, seq, attempts, auditSeq, digest,
                    new HybridAnchorSignerV400.HybridSignature(edSig, mlSig));
        } finally {
            VaultStorage.wipe(all);
        }
    }

    private static void writeFixedSlot(DataOutputStream o, byte[] data, int slotBytes) throws IOException {
        int maxPayload = slotBytes - 2;
        if (data == null || data.length > maxPayload) {
            throw new IOException("Field exceeds fixed slot capacity: " + (data == null ? 0 : data.length));
        }
        byte[] slot = new byte[slotBytes];
        VaultStorage.fillRandomBytes(slot);
        slot[0] = (byte) ((data.length >>> 8) & 0xFF);
        slot[1] = (byte) (data.length & 0xFF);
        System.arraycopy(data, 0, slot, 2, data.length);
        o.write(slot);
        VaultStorage.wipe(slot);
    }

    private static byte[] readFixedSlot(DataInputStream i, int slotBytes) throws IOException {
        byte[] slot = new byte[slotBytes];
        i.readFully(slot);
        int len = ((slot[0] & 0xFF) << 8) | (slot[1] & 0xFF);
        int maxPayload = slotBytes - 2;
        if (len > maxPayload) {
            VaultStorage.wipe(slot);
            throw new IOException("Corrupt fixed slot length: " + len);
        }
        byte[] out = Arrays.copyOfRange(slot, 2, 2 + len);
        VaultStorage.wipe(slot);
        return out;
    }

    private static final class ReadWithMeta {
        final boolean lockAcquired;
        final long size;
        final FileTime mtime;
        final byte[] sha256;
        final byte[] readBytes;

        ReadWithMeta(boolean lockAcquired, long size, FileTime mtime, byte[] sha256, byte[] readBytes) {
            this.lockAcquired = lockAcquired;
            this.size = size;
            this.mtime = mtime;
            this.sha256 = sha256;
            this.readBytes = readBytes;
        }
    }

    private static ReadWithMeta readPlaintextWithLockAndMetadata(Path p)
            throws IOException, NoSuchAlgorithmException {
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            FileLock lock = null;
            boolean lockAcquired = false;
            try {
                try {
                    lock = ch.tryLock();
                    lockAcquired = (lock != null);
                } catch (OverlappingFileLockException | IOException ex) {
                    lockAcquired = false;
                }
                long size = ch.size();
                if (size > Integer.MAX_VALUE - 8) {
                    throw new IOException("File too large to seal: " + p);
                }
                ByteBuffer buf = ByteBuffer.allocate((int) size);
                while (buf.hasRemaining()) {
                    if (ch.read(buf) < 0) break;
                }
                byte[] bytes = buf.array();
                FileTime mtime = Files.getLastModifiedTime(p);
                return new ReadWithMeta(lockAcquired, size, mtime, sha256(bytes), bytes);
            } finally {
                if (lock != null) {
                    try {
                        lock.release();
                    } catch (IOException ignored) {
                        // Ignore
                    }
                }
            }
        } catch (NonWritableChannelException | IOException openEx) {
            byte[] bytes = Files.readAllBytes(p);
            FileTime mtime = Files.getLastModifiedTime(p);
            return new ReadWithMeta(false, bytes.length, mtime, sha256(bytes), bytes);
        }
    }

    private static boolean verifyPlaintextUnchangedForDelete(PlaintextSnapshot snap)
            throws IOException, NoSuchAlgorithmException {
        Path p = snap.path();
        if (!Files.isRegularFile(p)) return false;
        try (FileChannel ch = FileChannel.open(p, StandardOpenOption.READ, StandardOpenOption.WRITE)) {
            FileLock lock = null;
            try {
                try {
                    lock = ch.tryLock();
                } catch (OverlappingFileLockException | IOException ex) {
                    return false;
                }
                if (lock == null) return false;
                long curSize = ch.size();
                FileTime curMtime = Files.getLastModifiedTime(p);
                if (curSize != snap.size() || !curMtime.equals(snap.mtime())) return false;
                ByteBuffer buf = ByteBuffer.allocate((int) curSize);
                while (buf.hasRemaining()) {
                    if (ch.read(buf) < 0) break;
                }
                byte[] curBytes = buf.array();
                byte[] curDigest = sha256(curBytes);
                boolean same = MessageDigest.isEqual(curDigest, snap.sha256());
                VaultStorage.wipe(curBytes);
                VaultStorage.wipe(curDigest);
                return same;
            } finally {
                if (lock != null) {
                    try {
                        lock.release();
                    } catch (IOException ignored) {
                        // Ignore
                    }
                }
            }
        }
    }

    private StagedBundle stageWorkspaceBundle(
            Role role, long generation, List<Path> files, char[] password, byte[] salt, byte[] pepper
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
                        Path tmpSlot = ForwardSecureAuditLogV400.stageTempFile(targetSlot, sealed.envelope());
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
            Path slotFile, byte[] slotKey, int idx, byte[] pathHash, byte[] expectedPlain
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
            Path resolvedShare2,
            Path resolvedWitness
    ) throws IOException, GeneralSecurityException {
        Header verifyHeader = loadHeaderCheckingUnmarked();
        verifyHeader.wipe();
        if (!Files.isReadable(share1File) || !Files.isReadable(resolvedShare2)
                || !Files.isReadable(resolvedWitness) || !Files.isReadable(ownerKeyFile)) {
            throw new IOException("Post-commit verification failed: share, witness, or owner keystore unreadable.");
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
        sb.append("# SV400 INIT COMMITTING\n");
        for (StagedWrite sw : stagedWrites) {
            sb.append(sw.targetPath().toAbsolutePath().normalize()).append('\n');
        }
        sb.append(auditSealedK0File.toAbsolutePath().normalize()).append('\n');
        sb.append(auditJournalFile.toAbsolutePath().normalize()).append('\n');
        sb.append(auditLogFile.toAbsolutePath().normalize()).append('\n');
        ForwardSecureAuditLogV400.atomicWriteSyncStrict(
                commitMarkerFile, sb.toString().getBytes(StandardCharsets.UTF_8), atomicMover, null);
    }

    private static void writeCreateNewRestrictedSynced(
            Path target, byte[] data, Consumer<String> warningLogger
    ) throws IOException {
        Path parent = target.getParent();
        if (parent != null) Files.createDirectories(parent);
        PosixFileAttributeView posixParent = (parent != null)
                ? Files.getFileAttributeView(parent, PosixFileAttributeView.class)
                : null;
        if (posixParent != null) {
            Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
            try (SeekableByteChannel ch = Files.newByteChannel(
                    target,
                    EnumSet.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE),
                    PosixFilePermissions.asFileAttribute(perms))) {
                ByteBuffer buf = ByteBuffer.wrap(data);
                while (buf.hasRemaining()) ch.write(buf);
                if (ch instanceof FileChannel fc) fc.force(true);
            }
        } else {
            try (FileChannel ch = FileChannel.open(
                    target, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)) {
                EncryptedKeyStore.hardenFilePermissions(target, warningLogger);
                ByteBuffer buf = ByteBuffer.wrap(data);
                while (buf.hasRemaining()) ch.write(buf);
                ch.force(true);
            }
        }
        ForwardSecureAuditLogV400.fsyncParentDirectoryBestEffort(parent);
    }

    private static Path createRestrictedTempFile(Path dir, String prefix, String suffix) throws IOException {
        Files.createDirectories(dir);
        PosixFileAttributeView posixView = Files.getFileAttributeView(dir, PosixFileAttributeView.class);
        if (posixView != null) {
            Set<PosixFilePermission> perms = PosixFilePermissions.fromString("rw-------");
            return Files.createTempFile(dir, prefix, suffix, PosixFilePermissions.asFileAttribute(perms));
        }
        Path tmp = Files.createTempFile(dir, prefix, suffix);
        EncryptedKeyStore.hardenFilePermissions(tmp, null);
        return tmp;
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

    private static byte[] encodeOwnerKeyBundle(
            byte suiteId,
            HybridKemProviderV400.HybridPrivateKey kemPriv,
            HybridAnchorSignerV400.HybridPrivateKey anchorPriv,
            byte[] auditRootPin
    ) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream(512);
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(OWNER_BUNDLE_MAGIC);
            out.writeByte(suiteId);
            writeLenPrefixed(out, kemPriv.x25519Pkcs8());
            writeLenPrefixed(out, kemPriv.mlKemPkcs8());
            writeLenPrefixed(out, anchorPriv.ed25519Pkcs8());
            writeLenPrefixed(out, anchorPriv.mlDsaPkcs8());
            out.write(auditRootPin);
        }
        return baos.toByteArray();
    }

    private static void writeLenPrefixed(DataOutputStream out, byte[] data) throws IOException {
        out.writeShort(data.length);
        out.write(data);
    }

    private static byte[] readLenPrefixed(DataInputStream in, int maxLen) throws IOException {
        int len = in.readUnsignedShort();
        if (len <= 0 || len > maxLen) {
            throw new IOException("Invalid length-prefixed field: " + len);
        }
        byte[] out = new byte[len];
        in.readFully(out);
        return out;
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
            if (raw == null) throw new IllegalArgumentException("Input file path must not be null.");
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
            if (!MessageDigest.isEqual(actualCommit, expectedCommit)) return null;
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
            byte[] raw, int pairIndex, byte[] seed, byte[] mk, byte[] nonce,
            SecretKey coreKek, byte[] manifestBlob, byte[] manifestMac
    ) {
        try (DataInputStream i = new DataInputStream(new ByteArrayInputStream(raw))) {
            byte[] m = new byte[MAN_MAGIC.length];
            i.readFully(m);
            if (!Arrays.equals(m, MAN_MAGIC)) return none();
            int role = i.readUnsignedByte();
            long generation = i.readLong();
            int n = i.readInt();
            if (generation < 0 || n < 0 || n > 512) return none();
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
            if (r == Role.NONE) return none();
            SecretKey kekCopy = new SecretKeySpec(coreKek.getEncoded(), "AES");
            return new Workspace(
                    r, pairIndex, generation,
                    Arrays.copyOf(seed, SEED_BYTES),
                    Arrays.copyOf(mk, SEED_BYTES),
                    Arrays.copyOf(nonce, ENV_NONCE_BYTES),
                    kekCopy, s, p, z, batch,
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
        if (blob.length != MANIFEST_BYTES) throw new IOException("Invalid manifest size");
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
            byte[] env, SecretKey coreKek, byte[] salt, byte[] pepper, int shieldLevel, char[] shiftChars
    ) throws Exception {
        if (env.length != ENVELOPE_BYTES) throw new IOException("Bad envelope size");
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
            byte[] env, byte[] salt, byte[] pepper, int shieldLevel, char[] shiftChars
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
        md.update(("V400_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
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
        return "v400_slot_g" + generation + "_" + HexFormat.of().formatHex(r) + ".vault";
    }

    private static void shredBytes(byte[] b) {
        if (b != null && b.length > 0) {
            VaultStorage.fillRandomBytes(b);
            VaultStorage.wipe(b);
        }
    }

    private static void scrubAndDeleteQuietly(Path p) {
        if (p == null) return;
        try {
            if (Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)) {
                long len = Files.size(p);
                if (len > 0) {
                    try (FileChannel ch = FileChannel.open(p, StandardOpenOption.WRITE)) {
                        byte[] zeros = new byte[(int) Math.min(len, 8192L)];
                        long rem = len;
                        while (rem > 0) {
                            int chunk = (int) Math.min(rem, zeros.length);
                            ch.write(ByteBuffer.wrap(zeros, 0, chunk));
                            rem -= chunk;
                        }
                        ch.force(true);
                    }
                }
                Files.deleteIfExists(p);
            }
        } catch (IOException ignored) {
            deleteQuietly(p);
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

    private static byte[] sha256(byte[] data) throws NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(data);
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
