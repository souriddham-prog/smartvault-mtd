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
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileStore;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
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
 * Hardened v3.3.1 dual-workspace cryptographic storage engine.
 * <p>
 * Closes all v3.3.0 audit findings:
 * <ol>
 *   <li>Enforces external Share 2 placement outside {@code v331/} and on a distinct volume unless overridden in tests.</li>
 *   <li>Prevents silent header/share overwrite and commits initialization atomically via fsynced {@code .tmp} staging.</li>
 *   <li>Authenticates fixed-size CTR manifests with a pepper-bound MAC and binds canonical full paths into slot AAD.</li>
 *   <li>Uses {@link ForwardSecureAuditLogV331} with owner-key-sealed {@code k_0} and authenticated tail anchor.</li>
 *   <li>Persists attempt accounting and hard lockout shredding, wires X25519 ratcheting/recovery, and exposes no similarity leaks.</li>
 * </ol>
 */
public final class VaultStorageV331 {

    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    public static final int ENV_NONCE_BYTES = 16;
    public static final int ENVELOPE_PAYLOAD_BYTES = SEED_BYTES * 2 + ENV_NONCE_BYTES; // 80
    public static final int ENVELOPE_BYTES = CTR_IV_BYTES + ENVELOPE_PAYLOAD_BYTES;    // 96
    public static final int MANIFEST_BLOCK_BYTES = 8192;
    public static final int MANIFEST_BYTES = CTR_IV_BYTES + MANIFEST_BLOCK_BYTES;      // 8208
    public static final int MAC_BYTES = 32;
    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;

    private static final byte[] MAGIC = "SVLT331\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAN_MAGIC = "SV331MN\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] COMMIT_DOMAIN = "SV331-WS-COMMIT".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MANIFEST_MAC_INFO = "SV331-MANIFEST-MAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PATH_BIND_PREFIX = "SV331-PATH:".getBytes(StandardCharsets.UTF_8);

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path share1File;
    private final Path share2ConfigFile;
    private final Path sessionFilesDir;
    private final Path auditLogFile;
    private final Path auditKeyFile;
    private final Path auditSealedK0File;
    private final Path auditTailAnchorFile;

    public static final class Header {
        public int shieldLevel;
        public int failedAttempts;
        public boolean hardLocked;
        public byte[] salt = new byte[16];
        public byte[] pepperCommitment = new byte[32];
        public byte[] auditGenesisHash = new byte[32];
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

    private record StagedWrite(Path tmpPath, Path targetPath) {}

    private record StagedBundle(
            byte[] env,
            byte[] commit,
            byte[] manifest,
            byte[] manifestMac,
            List<StagedWrite> stagedSlots,
            List<byte[]> slotCommitments
    ) {
        void wipe() {
            VaultStorage.wipe(env);
            VaultStorage.wipe(commit);
            VaultStorage.wipe(manifest);
            VaultStorage.wipe(manifestMac);
            for (byte[] c : slotCommitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    public VaultStorageV331() {
        this(VaultStorage.resolveBaseDir());
    }

    public VaultStorageV331(Path base) {
        this.baseDir = base;
        this.vaultDir = base.resolve("v331");
        this.headerFile = vaultDir.resolve("vault_v331.header");
        this.keysDir = base.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v331.svkey");
        this.share1File = vaultDir.resolve("pepper_share_1.svp");
        this.share2ConfigFile = vaultDir.resolve(".share2_location.cfg");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.auditLogFile = vaultDir.resolve("audit_chain.log");
        this.auditKeyFile = vaultDir.resolve(".audit_chain.key");
        this.auditSealedK0File = vaultDir.resolve(".audit_k0.sealed");
        this.auditTailAnchorFile = vaultDir.resolve(".audit_tail.anchor");
    }

    public Path getBaseDir() { return baseDir; }
    public Path getVaultDir() { return vaultDir; }
    public Path getHeaderFile() { return headerFile; }
    public Path getKeysDir() { return keysDir; }
    public Path getOwnerKeyFile() { return ownerKeyFile; }
    public Path getShare1File() { return share1File; }
    public Path getShare2ConfigFile() { return share2ConfigFile; }
    public Path getSessionFilesDir() { return sessionFilesDir; }
    public Path getAuditLogFile() { return auditLogFile; }
    public Path getAuditKeyFile() { return auditKeyFile; }
    public Path getAuditSealedK0File() { return auditSealedK0File; }
    public Path getAuditTailAnchorFile() { return auditTailAnchorFile; }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.isRegularFile(headerFile);
    }

    public ForwardSecureAuditLogV331 openAuditLog(Header h) {
        return new ForwardSecureAuditLogV331(
                auditLogFile, auditKeyFile, auditSealedK0File, auditTailAnchorFile, h.auditGenesisHash);
    }

    public void saveShare2PathConfig(Path share2Path, Consumer<String> logger) throws IOException {
        if (share2Path == null) {
            throw new IllegalArgumentException("External share path required");
        }
        ensureDirectories();
        byte[] bytes = share2Path.toAbsolutePath().normalize().toString().getBytes(StandardCharsets.UTF_8);
        ForwardSecureAuditLogV331.atomicWriteSyncHardened(share2ConfigFile, bytes, logger);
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
     * Checks whether {@code share2Path} resolves to the same directory as {@code vaultDir} or
     * resides on the same filesystem volume as Share 1.
     */
    public boolean isSameFilesystemAsShare1(Path share2Path) throws IOException {
        if (share2Path == null) {
            return true;
        }
        ensureDirectories();
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        Path normVaultDir = vaultDir.toAbsolutePath().normalize();
        Path vaultAncestor = findNearestExistingAncestor(normVaultDir);
        Path share2Ancestor = findNearestExistingAncestor(normShare2);
        if (vaultAncestor == null || share2Ancestor == null) {
            return true;
        }
        FileStore s1Store = Files.getFileStore(vaultAncestor);
        FileStore s2Store = Files.getFileStore(share2Ancestor);
        if (s1Store.equals(s2Store)) {
            return true;
        }
        Path r1 = vaultAncestor.getRoot();
        Path r2 = share2Ancestor.getRoot();
        return r1 != null && r1.equals(r2);
    }

    public void validateExternalShare2Path(Path share2Path, boolean allowSameFilesystemForTests)
            throws IOException {
        if (share2Path == null) {
            throw new IllegalArgumentException("External share path required");
        }
        Path normShare2 = share2Path.toAbsolutePath().normalize();
        if (Files.isDirectory(normShare2)) {
            throw new IllegalArgumentException("External Share 2 path must be a file, not a directory: " + normShare2);
        }
        Path parent = normShare2.getParent();
        if (parent == null) {
            throw new IllegalArgumentException("External Share 2 path must have a parent directory.");
        }
        Path normVaultDir = vaultDir.toAbsolutePath().normalize();
        Path normKeysDir = keysDir.toAbsolutePath().normalize();

        if (parent.equals(normVaultDir) || normShare2.startsWith(normVaultDir)) {
            throw new IllegalArgumentException(
                    "External Share 2 cannot be stored in the vault directory: " + normVaultDir);
        }
        if (parent.equals(normKeysDir) || normShare2.startsWith(normKeysDir)) {
            throw new IllegalArgumentException(
                    "External Share 2 cannot be stored in the keys directory: " + normKeysDir);
        }
        if (Files.exists(parent) && Files.exists(normVaultDir) && Files.isSameFile(parent, normVaultDir)) {
            throw new IllegalArgumentException(
                    "External Share 2 cannot resolve to the vault directory: " + normVaultDir);
        }
        if (!allowSameFilesystemForTests && isSameFilesystemAsShare1(normShare2)) {
            throw new IllegalArgumentException(
                    "External Share 2 must be placed on a separate filesystem/volume from Share 1 ("
                            + normVaultDir + ").");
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
        return initializeVault(
                primaryFiles, primaryPass, alternateFiles, alternatePass, recoveryPass,
                share2Path, false, logger);
    }

    /**
     * Crash-safe, atomic v3.3.1 vault initialization:
     * <ul>
     *   <li>Refuses to overwrite an existing {@code vault_v331.header}.</li>
     *   <li>Requires a validated external {@code share2Path}.</li>
     *   <li>Stages all encrypted slots, shares, keystore, audit keys, and header to {@code .tmp}
     *       with {@code FileChannel.force(true)}, atomically moves them into place, verifies all
     *       committed artifacts are readable/valid, and only then deletes original plaintext files.</li>
     * </ul>
     */
    public ShamirThresholdPepper.SplitResult initializeVault(
            List<Path> primaryFiles,
            char[] primaryPass,
            List<Path> alternateFiles,
            char[] alternatePass,
            char[] recoveryPass,
            Path share2Path,
            boolean allowSameFilesystemForTests,
            Consumer<String> logger
    ) throws Exception {
        if (Files.exists(headerFile)) {
            throw new IllegalStateException(
                    "Vault already initialized at " + headerFile + "; explicit vault reset required before re-initializing.");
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
        validateExternalShare2Path(share2Path, allowSameFilesystemForTests);
        Path resolvedShare2 = share2Path.toAbsolutePath().normalize();
        if (resolvedShare2.getParent() != null) {
            Files.createDirectories(resolvedShare2.getParent());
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
        ForwardSecureAuditLogV331.StagedAuditInit stagedAudit = null;
        List<StagedWrite> stagedWrites = new ArrayList<>();
        List<Path> committedTargets = new ArrayList<>();

        try {
            split = ShamirThresholdPepper.split(pepper);
            VaultStorage.fillRandomBytes(h.salt);
            h.pepperCommitment = Arrays.copyOf(split.pepperSha3_256(), 32);
            h.auditGenesisHash = ForwardSecureAuditLogV331.computeGenesisHash(h.salt);
            h.bloomBlob = PepperedBloomFilter.encrypt(primaryPass, pepper, h.salt, new SecureRandom());

            kp = VaultStorage.generateX25519KeyPair();
            h.ownerPublicKey = kp.getPublic().getEncoded();
            ownerPriv = kp.getPrivate().getEncoded();

            // Stage .svkey, Share 1, Share 2, and Share 2 config to .tmp with force(true)
            byte[] svkeyEnvelope = buildEncryptedSvkeyEnvelope(ownerPriv, recoveryPass);
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV331.stageTempFile(ownerKeyFile, svkeyEnvelope), ownerKeyFile));
            } finally {
                VaultStorage.wipe(svkeyEnvelope);
            }

            byte[] s1Bytes = buildShareFileBytes(split.share1());
            byte[] s2Bytes = buildShareFileBytes(split.share2());
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV331.stageTempFile(share1File, s1Bytes), share1File));
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV331.stageTempFile(resolvedShare2, s2Bytes), resolvedShare2));
            } finally {
                VaultStorage.wipe(s1Bytes);
                VaultStorage.wipe(s2Bytes);
            }

            byte[] s2Cfg = resolvedShare2.toString().getBytes(StandardCharsets.UTF_8);
            stagedWrites.add(new StagedWrite(
                    ForwardSecureAuditLogV331.stageTempFile(share2ConfigFile, s2Cfg), share2ConfigFile));

            // Stage encrypted slots and workspace bundles (do NOT delete originals yet)
            bundleA = stageWorkspaceBundle(Role.PRIMARY, normPrimary, primaryPass, h.salt, pepper);
            bundleB = dual
                    ? stageWorkspaceBundle(Role.ALTERNATE, normAlt, alternatePass, h.salt, pepper)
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

            stagedAudit = ForwardSecureAuditLogV331.stageInitialArtifacts(
                    auditKeyFile, auditSealedK0File, auditTailAnchorFile, h.auditGenesisHash, kp.getPublic());

            byte[] headerBytes = serializeHeader(h);
            try {
                stagedWrites.add(new StagedWrite(
                        ForwardSecureAuditLogV331.stageTempFile(headerFile, headerBytes), headerFile));
            } finally {
                VaultStorage.wipe(headerBytes);
            }

            // Atomically commit all staged artifacts
            for (StagedWrite sw : stagedWrites) {
                ForwardSecureAuditLogV331.atomicMoveHardened(sw.tmpPath(), sw.targetPath(), logger);
                committedTargets.add(sw.targetPath());
            }
            stagedAudit.commit(logger);
            committedTargets.add(auditKeyFile);
            committedTargets.add(auditSealedK0File);
            committedTargets.add(auditTailAnchorFile);
            if (!Files.exists(auditLogFile)) {
                ForwardSecureAuditLogV331.atomicWriteSyncHardened(auditLogFile, new byte[0], logger);
                committedTargets.add(auditLogFile);
            }

            // Verify committed header, shares, and slot files are readable before deleting plaintexts
            verifyCommittedArtifacts(bundleA, bundleB, resolvedShare2);

            for (Path p : normPrimary) {
                Files.deleteIfExists(p);
            }
            for (Path p : normAlt) {
                Files.deleteIfExists(p);
            }
            return split;
        } catch (Exception ex) {
            if (split != null) {
                split.wipeAllShares();
            }
            for (StagedWrite sw : stagedWrites) {
                deleteQuietly(sw.tmpPath());
            }
            if (stagedAudit != null) {
                stagedAudit.cleanupTemps();
            }
            // Roll back committed vault artifacts if initialization failed before completion
            for (Path committed : committedTargets) {
                deleteQuietly(committed);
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
     * Explicitly resets all v3.3.1 vault state inside {@code vaultDir} so a new vault can be created.
     */
    public void resetVault() throws IOException {
        cleanupSessionFiles();
        deleteQuietly(headerFile);
        deleteQuietly(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        deleteQuietly(share1File);
        deleteQuietly(share1File.resolveSibling(share1File.getFileName().toString() + ".tmp"));
        deleteQuietly(share2ConfigFile);
        deleteQuietly(share2ConfigFile.resolveSibling(share2ConfigFile.getFileName().toString() + ".tmp"));
        deleteQuietly(auditKeyFile);
        deleteQuietly(auditKeyFile.resolveSibling(auditKeyFile.getFileName().toString() + ".tmp"));
        deleteQuietly(auditSealedK0File);
        deleteQuietly(auditSealedK0File.resolveSibling(auditSealedK0File.getFileName().toString() + ".tmp"));
        deleteQuietly(auditTailAnchorFile);
        deleteQuietly(auditTailAnchorFile.resolveSibling(auditTailAnchorFile.getFileName().toString() + ".tmp"));
        deleteQuietly(auditLogFile);
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v331_slot_*.vault*")) {
                for (Path p : s) {
                    Files.deleteIfExists(p);
                }
            }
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

    public byte[] decryptBloom(Header h, byte[] pepper) throws GeneralSecurityException {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        return PepperedBloomFilter.decrypt(h.bloomBlob, pepper, h.salt);
    }

    /**
     * Constant-work envelope decryption supporting X25519 shield layers and oracle-free fallback.
     * When {@code P} and workspace seed {@code S} verify via {@code commitA/commitB}, the
     * pepper-bound manifest MAC is strictly verified before returning a matched {@link Workspace}.
     */
    public Workspace unlock(Header h, char[] fullGuess, byte[] pepper) throws Exception {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked; key material has been shredded.");
        }
        if (pepper == null || pepper.length != ShamirThresholdPepper.SECRET_BYTES) {
            throw new GeneralSecurityException("Valid 32-byte reconstructed pepper is required.");
        }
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
                return new Workspace(Role.NONE, -1, decoy, null, null, null,
                        List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(plainA);
                VaultStorage.wipe(plainB);
                VaultStorage.tryDestroy(kek);
            }
        }

        // Constant-work Argon2id execution even on short guesses
        char[] safeGuess = fullGuess == null ? new char[0] : fullGuess;
        SecretKey dummyKek = VaultStorageV3.deriveCoreKekWithPepper(safeGuess, h.salt, pepper);
        byte[] raw = dummyKek.getEncoded();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(raw);
            if (h.envelopeA != null) md.update(h.envelopeA);
            if (h.envelopeB != null) md.update(h.envelopeB);
            byte[] decoy = md.digest();
            return new Workspace(Role.NONE, -1, decoy, null, null, null,
                    List.of(), List.of(), List.of(), new byte[0], new byte[0], new byte[0]);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    /**
     * Completes a verified online unlock: verifies manifest MAC, SHA3-256 batch commitment, and
     * all restore paths before restoring any file; peels shared X25519 shield layers off both
     * envelopes; resets shield/attempts to 0; and logs alternate workspace activation silently.
     */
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
                ForwardSecureAuditLogV331.atomicWriteSyncHardened(target, file, null);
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
        saveHeader(h, null);

        if (w.role() == Role.ALTERNATE) {
            logAlternateAccess(h, w.seed(), priorShield, fullGuess);
        }
    }

    /**
     * Verifies manifest MAC, batch commitment, and restore paths, then restores files to disk.
     */
    public void restoreWorkspace(Header h, Workspace w, byte[] pepper) throws Exception {
        if (!w.matched()) {
            throw new GeneralSecurityException("No workspace matched");
        }
        verifyManifestMac(h, w, pepper);
        verifyBatchCommitments(w);
        List<Path> validatedTargets = new ArrayList<>(w.paths().size());
        for (String pathStr : w.paths()) {
            validatedTargets.add(validateRestorePath(Path.of(pathStr)));
        }
        for (int i = 0; i < w.slots().size(); i++) {
            Path target = validatedTargets.get(i);
            Path parent = target.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            byte[] file = readSlot(w.seed(), i, w.slots().get(i), target);
            try {
                ForwardSecureAuditLogV331.atomicWriteSyncHardened(target, file, null);
            } finally {
                VaultStorage.wipe(file);
            }
        }
    }

    /**
     * Re-seals the unlocked workspace, updates batch commitment and pepper-bound manifest MAC,
     * persists the header atomically, and deletes plaintext files only after slot writes succeed.
     */
    public Workspace sealWorkspace(
            Header h,
            Workspace w,
            byte[] pepper,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        if (!w.matched()) {
            throw new GeneralSecurityException("No workspace matched");
        }
        List<String> slots = new ArrayList<>(w.slots());
        List<String> paths = new ArrayList<>(w.paths());
        List<Long> sizes = new ArrayList<>(paths.size());
        List<byte[]> commitments = new ArrayList<>(paths.size());
        List<StagedWrite> stagedSlots = new ArrayList<>();
        List<Path> plaintextsToDelete = new ArrayList<>();

        try {
            for (int i = 0; i < paths.size(); i++) {
                Path p = canonicalizeForBinding(Path.of(paths.get(i)));
                String slotName = slots.get(i);
                Path slotPath = vaultDir.resolve(slotName);
                if (Files.exists(p)) {
                    byte[] plain = Files.readAllBytes(p);
                    sizes.add((long) plain.length);
                    try {
                        byte[] key = VaultStorageV31.deriveSlotKey(w.seed(), i);
                        byte[] pathHash = hashCanonicalPath(p);
                        try {
                            KeyCommittingAead.SealedSlot sealed =
                                    KeyCommittingAead.encryptSlot(key, i, pathHash, plain);
                            Path tmpSlot = ForwardSecureAuditLogV331.stageTempFile(slotPath, sealed.envelope());
                            stagedSlots.add(new StagedWrite(tmpSlot, slotPath));
                            commitments.add(sealed.keyCommitment());
                        } finally {
                            VaultStorage.wipe(key);
                            VaultStorage.wipe(pathHash);
                        }
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                    if (deletePlaintext) {
                        plaintextsToDelete.add(p);
                    }
                } else if (Files.isRegularFile(slotPath)) {
                    long existingSize = (i < w.sizes().size())
                            ? w.sizes().get(i)
                            : KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(slotPath));
                    sizes.add(existingSize);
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

            for (StagedWrite sw : stagedSlots) {
                ForwardSecureAuditLogV331.atomicMoveHardened(sw.tmpPath(), sw.targetPath(), logger);
            }

            byte[] batch = KeyCommittingAead.computeBatchCommitment(commitments);
            byte[] manPlain = encodeManifest(w.role(), slots, paths, sizes, batch);
            byte[] manBlob = encryptManifest(manPlain, w.manifestKey());
            byte[] manMac = computeManifestMac(pepper, w.seed(), h.salt, manBlob, batch);
            VaultStorage.wipe(manPlain);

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

            for (Path p : plaintextsToDelete) {
                Files.deleteIfExists(p);
            }

            SecretKey kekCopy = new SecretKeySpec(w.coreKek().getEncoded(), "AES");
            return new Workspace(
                    w.role(),
                    w.pairIndex(),
                    Arrays.copyOf(w.seed(), SEED_BYTES),
                    Arrays.copyOf(w.manifestKey(), SEED_BYTES),
                    Arrays.copyOf(w.envelopeNonce(), ENV_NONCE_BYTES),
                    kekCopy,
                    slots,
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

    /**
     * Atomically persists incremented failed attempt count {@code a} and either hard-locks + shreds
     * key material at {@code a == 5}, or ratchets the X25519 CTR shield layer if requested.
     */
    public void recordFailedAttempt(
            Header h,
            byte[] pepperOrNull,
            boolean ratchetShield,
            Consumer<String> logger
    ) throws Exception {
        if (h.hardLocked) {
            return;
        }
        h.failedAttempts++;
        if (h.failedAttempts >= MAX_ATTEMPTS) {
            shredOnHardLockout(h, logger);
            return;
        }
        if (ratchetShield && pepperOrNull != null && pepperOrNull.length == ShamirThresholdPepper.SECRET_BYTES) {
            ratchetCtrShieldLayer(h, pepperOrNull);
        }
        saveHeader(h, logger);
    }

    /**
     * Cryptographically shreds all header key material and Share 1 on hard lockout.
     */
    public void shredOnHardLockout(Header h, Consumer<String> logger) throws IOException {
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
        saveHeader(h, logger);

        if (Files.isRegularFile(share1File)) {
            long len = Files.size(share1File);
            byte[] zeros = new byte[(int) Math.min(Math.max(len, 64L), 4096L)];
            try {
                ForwardSecureAuditLogV331.atomicWriteSyncHardened(share1File, zeros, null);
            } finally {
                VaultStorage.wipe(zeros);
            }
            Files.deleteIfExists(share1File);
        }
    }

    /**
     * Ratchets BOTH 96-byte envelopes simultaneously with an ephemeral X25519 + HKDF-SHA256 layer.
     */
    public static void ratchetCtrShieldLayer(Header h, byte[] reconstructedPepper) throws Exception {
        if (h.hardLocked) {
            throw new GeneralSecurityException("Vault is hard-locked.");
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
            saveHeader(h, null);
        } finally {
            VaultStorage.tryDestroy(newKek);
        }
    }

    public void logAlternateAccess(Header h, byte[] seed, int priorShield, char[] guess)
            throws IOException, GeneralSecurityException {
        String tokenId = CanaryTokenInjector.deriveTokenId(h.salt, seed, 0);
        String detailUri = CanaryTokenInjector.buildCanaryUrl(tokenId);
        openAuditLog(h).appendEntry(
                tokenId, 0, "COERCION_ACCESS", priorShield, guess, detailUri, null);
    }

    public List<Path> materializeFallbackSession(
            Header h,
            byte[] seed,
            String verdict,
            char[] guess
    ) throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<Path> slots = listSlots();
        int count = Math.max(1, slots.size());
        List<String> syntheticNames = VaultStorageV31.synthesizePlausibleFilenames(seed, h.envelopeA, count);
        List<Path> out = new ArrayList<>(count);
        ForwardSecureAuditLogV331 log = openAuditLog(h);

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
                ForwardSecureAuditLogV331.atomicWriteSyncHardened(p, d, null);
            } finally {
                VaultStorage.wipe(d);
            }
            log.appendEntry(tokenId, x, verdict, h.shieldLevel, guess, detailUri, null);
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
        try (DirectoryStream<Path> s = Files.newDirectoryStream(vaultDir, "v331_slot_*.vault")) {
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
            ForwardSecureAuditLogV331.atomicWriteSyncHardened(headerFile, raw, logger);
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
                throw new IOException("Invalid v3.3.1 header");
            }
            h.shieldLevel = i.readInt();
            h.failedAttempts = i.readInt();
            h.hardLocked = i.readBoolean();
            h.salt = readFixed(i, 16);
            h.pepperCommitment = readFixed(i, 32);
            h.auditGenesisHash = readFixed(i, 32);
            h.ownerPublicKey = readVar(i, 1024);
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
            if (challengeCount < 0 || challengeCount > 64) {
                throw new IOException("Invalid challenge public key count: " + challengeCount);
            }
            for (int c = 0; c < challengeCount; c++) {
                h.challengePubKeys.add(readVar(i, 512));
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

    private byte[] serializeHeader(Header h) throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (DataOutputStream o = new DataOutputStream(b)) {
            o.write(MAGIC);
            o.writeInt(h.shieldLevel);
            o.writeInt(h.failedAttempts);
            o.writeBoolean(h.hardLocked);
            writeFixed(o, h.salt, 16);
            writeFixed(o, h.pepperCommitment, 32);
            writeFixed(o, h.auditGenesisHash, 32);
            writeVar(o, h.ownerPublicKey);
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
            for (byte[] pk : h.challengePubKeys) {
                writeVar(o, pk);
            }
        }
        return b.toByteArray();
    }

    private StagedBundle stageWorkspaceBundle(
            Role role,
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
        List<StagedWrite> stagedSlots = new ArrayList<>(files.size());
        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(password, salt, pepper);
        byte[] manPlain = null;
        byte[] envPlain = null;

        try {
            for (int i = 0; i < files.size(); i++) {
                Path p = canonicalizeForBinding(files.get(i));
                byte[] plain = Files.readAllBytes(p);
                String sn = randomSlot();
                sizes.add((long) plain.length);
                try {
                    byte[] key = VaultStorageV31.deriveSlotKey(seed, i);
                    byte[] pathHash = hashCanonicalPath(p);
                    try {
                        KeyCommittingAead.SealedSlot sealed =
                                KeyCommittingAead.encryptSlot(key, i, pathHash, plain);
                        Path targetSlot = vaultDir.resolve(sn);
                        Path tmpSlot = ForwardSecureAuditLogV331.stageTempFile(targetSlot, sealed.envelope());
                        stagedSlots.add(new StagedWrite(tmpSlot, targetSlot));
                        cs.add(sealed.keyCommitment());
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
            manPlain = encodeManifest(role, slots, paths, sizes, batch);
            byte[] manifestBlob = encryptManifest(manPlain, mk);
            byte[] manifestMac = computeManifestMac(pepper, seed, salt, manifestBlob, batch);
            envPlain = concat(seed, mk, nonce);
            byte[] env = wrapSingleEnvelope(seed, mk, nonce, kek);
            byte[] cmt = commit(pepper, seed, nonce);
            VaultStorage.wipe(batch);
            return new StagedBundle(env, cmt, manifestBlob, manifestMac, stagedSlots, cs);
        } catch (Exception ex) {
            for (StagedWrite sw : stagedSlots) {
                deleteQuietly(sw.tmpPath());
            }
            for (byte[] c : cs) {
                VaultStorage.wipe(c);
            }
            throw ex;
        } finally {
            VaultStorage.tryDestroy(kek);
            VaultStorage.wipe(seed);
            VaultStorage.wipe(mk);
            VaultStorage.wipe(nonce);
            VaultStorage.wipe(manPlain);
            VaultStorage.wipe(envPlain);
        }
    }

    private void verifyCommittedArtifacts(StagedBundle a, StagedBundle b, Path resolvedShare2)
            throws IOException, GeneralSecurityException {
        Header verifyHeader = loadHeader();
        verifyHeader.wipe();
        if (!Files.isReadable(share1File) || !Files.isReadable(resolvedShare2) || !Files.isReadable(ownerKeyFile)) {
            throw new IOException("Post-commit verification failed: share or owner keystore is unreadable.");
        }
        verifyBundleSlotsReadable(a);
        verifyBundleSlotsReadable(b);
    }

    private void verifyBundleSlotsReadable(StagedBundle bundle)
            throws IOException, GeneralSecurityException {
        for (int i = 0; i < bundle.stagedSlots().size(); i++) {
            Path slotPath = bundle.stagedSlots().get(i).targetPath();
            if (!Files.isReadable(slotPath)) {
                throw new IOException("Post-commit slot unreadable: " + slotPath);
            }
            byte[] env = Files.readAllBytes(slotPath);
            try {
                byte[] actualCmt = KeyCommittingAead.extractSlotCommitment(env);
                try {
                    if (!MessageDigest.isEqual(actualCmt, bundle.slotCommitments().get(i))) {
                        throw new AEADBadTagException("Post-commit slot commitment mismatch: " + slotPath);
                    }
                } finally {
                    VaultStorage.wipe(actualCmt);
                }
            } finally {
                VaultStorage.wipe(env);
            }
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

    private static byte[] buildEncryptedSvkeyEnvelope(byte[] pkcs8PrivateKeyBytes, char[] recoveryPassphrase)
            throws IOException, GeneralSecurityException {
        Path tmpMem = Files.createTempFile("sv331-key-", ".tmp");
        try {
            EncryptedKeyStore.saveEncryptedKey(tmpMem, pkcs8PrivateKeyBytes, recoveryPassphrase, null);
            return Files.readAllBytes(tmpMem);
        } finally {
            Files.deleteIfExists(tmpMem);
        }
    }

    private static byte[] buildShareFileBytes(ShamirThresholdPepper.Share share)
            throws IOException, GeneralSecurityException {
        Path tmpMem = Files.createTempFile("sv331-share-", ".tmp");
        try {
            ShamirThresholdPepper.saveShareFile(tmpMem, share, null);
            return Files.readAllBytes(tmpMem);
        } finally {
            Files.deleteIfExists(tmpMem);
        }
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
            // Pepper and real seed verified: any manifest parse or MAC failure is tampering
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
            int n = i.readInt();
            if (n < 0 || n > 512) {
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
                    r, pairIndex,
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

    private byte[] encodeManifest(Role role, List<String> s, List<String> p, List<Long> z, byte[] batch)
            throws IOException {
        ByteArrayOutputStream b = new ByteArrayOutputStream();
        try (DataOutputStream o = new DataOutputStream(b)) {
            o.write(MAN_MAGIC);
            o.writeByte(role == Role.PRIMARY ? 1 : 2);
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
        md.update(("V331_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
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
        return new StagedBundle(e, c, m, mac, List.of(), List.of());
    }

    private static Workspace none() {
        return new Workspace(Role.NONE, -1, new byte[32], null, null, null,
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

    private static String randomSlot() {
        byte[] r = new byte[8];
        VaultStorage.fillRandomBytes(r);
        return "v331_slot_" + HexFormat.of().formatHex(r) + ".vault";
    }

    private static Path findNearestExistingAncestor(Path path) {
        Path cur = path.toAbsolutePath().normalize();
        while (cur != null && !Files.exists(cur)) {
            cur = cur.getParent();
        }
        return cur;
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

    private static void writeVar(DataOutputStream o, byte[] b) throws IOException {
        o.writeShort(b.length);
        o.write(b);
    }

    private static byte[] readVar(DataInputStream i, int max) throws IOException {
        int n = i.readUnsignedShort();
        if (n > max) {
            throw new IOException("Oversized header field: " + n);
        }
        return readFixed(i, n);
    }
}
