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
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Consumer;
import java.util.stream.Stream;

/**
 * Storage and cryptographic orchestrator for SmartVault v3.1.0.
 * <p>
 * Hardens V3.0 with:
 * <ul>
 *   <li>CMT-4 style key-committing slot AEAD ({@link KeyCommittingAead})</li>
 *   <li>Honey-encrypted, fixed-size padded metadata manifest inside {@code vault_v31.header}
 *       (zero plaintext filenames/paths on disk)</li>
 *   <li>Bellare-Yee forward-secure hash-chained audit logging ({@link ForwardSecureAuditLog})</li>
 * </ul>
 */
public final class VaultStorageV31 {

    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    public static final int MANIFEST_BLOCK_BYTES = 8192;

    private static final byte[] HEADER_MAGIC = "SVLT31\0".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MANIFEST_MAGIC = "SV31MAN\0".getBytes(StandardCharsets.US_ASCII);

    private static final String[] PLAUSIBLE_SYNTHETIC_NAMES = {
            "Q4_Budget_Summary.csv",
            "project_roadmap.md",
            "api_config.json",
            "architecture_notes.pdf",
            "deployment_checklist.txt",
            "service_telemetry.log",
            "quarterly_forecast.csv",
            "infra_runbook.md",
            "gateway_routes.json",
            "compliance_brief.pdf",
            "release_retrospective.txt",
            "cluster_events.log"
    };

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path sessionFilesDir;
    private final Path auditLogFile;
    private final Path auditKeyFile;
    private final Path externalPepperFile;

    public static final class VaultHeaderV31 {
        public int slotCount = 0;
        public int shieldLevel = 0;
        public int failedAttempts = 0;
        public boolean hardLocked = false;
        public byte[] vaultSalt = new byte[16];
        public byte[] auditGenesisHash = new byte[32];
        public byte[] ctrHoneyEnvelope = new byte[0];  // 16B baseIv || 32B CT
        public byte[] encryptedManifest = new byte[0]; // 16B manifestIv || padded CT
        public byte[] dekCommitment = new byte[0];     // 32B HMAC-SHA256(appPepper, masterSeed)
        public byte[] ownerPublicKeyBytes = new byte[0];
        public byte[] bloomHmacKey = new byte[32];
        public BitSet passwordBloomFilter = new BitSet(256);
        public final List<byte[]> challengePubKeys = new ArrayList<>();

        public void clearSensitiveState() {
            VaultStorage.wipe(vaultSalt);
            VaultStorage.wipe(auditGenesisHash);
            VaultStorage.wipe(ctrHoneyEnvelope);
            VaultStorage.wipe(encryptedManifest);
            VaultStorage.wipe(dekCommitment);
            VaultStorage.wipe(bloomHmacKey);
            ctrHoneyEnvelope = new byte[0];
            encryptedManifest = new byte[0];
            dekCommitment = new byte[0];
            passwordBloomFilter.clear();
            challengePubKeys.clear();
            slotCount = 0;
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
        }
    }

    public record VaultManifest(
            List<Path> targetPlainFiles,
            List<Long> targetPlainSizes,
            byte[] batchCommitment
    ) {}

    public record UnwrappedState(
            byte[] candidateSeed,
            byte[] candidateManifestBytes
    ) {
        public void wipe() {
            VaultStorage.wipe(candidateSeed);
            VaultStorage.wipe(candidateManifestBytes);
        }
    }

    public record CompatRecoveryContext(
            VaultStorageV3 compatStorage,
            Path tempHeaderToDelete,
            Path tempDirToDelete
    ) {
        public void cleanup() {
            try {
                if (tempHeaderToDelete != null) {
                    Files.deleteIfExists(tempHeaderToDelete);
                }
                if (tempDirToDelete != null) {
                    Files.deleteIfExists(tempDirToDelete.resolve("v3").resolve("vault_v3.header"));
                    Files.deleteIfExists(tempDirToDelete.resolve("v3"));
                    Files.deleteIfExists(tempDirToDelete);
                }
            } catch (IOException ignored) {
                // Best-effort cleanup of public challenge copy
            }
        }
    }

    public VaultStorageV31() {
        this(VaultStorage.resolveBaseDir(), resolveExternalPepperFile());
    }

    public VaultStorageV31(Path baseDir, Path externalPepperFile) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v31");
        this.headerFile = vaultDir.resolve("vault_v31.header");
        this.keysDir = baseDir.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v31.svkey");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.auditLogFile = vaultDir.resolve("audit_chain.log");
        this.auditKeyFile = vaultDir.resolve(".audit_chain.key");
        this.externalPepperFile = externalPepperFile;
    }

    public static Path resolveExternalPepperFile() {
        return Path.of(System.getProperty("user.home"), ".smartvault_v31.pepper");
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

    public Path getExternalPepperFile() {
        return externalPepperFile;
    }

    public Path getSlotPath(int index) {
        return vaultDir.resolve("v31_item_" + index + ".vault");
    }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.exists(headerFile);
    }

    public byte[] loadOrInitExternalPepper(Consumer<String> logger) throws IOException {
        String envPepper = System.getenv("SMARTVAULT_PEPPER");
        if (envPepper != null && !envPepper.isBlank()) {
            if (logger != null) {
                logger.accept("[PEPPER] Loaded from SMARTVAULT_PEPPER environment variable.");
            }
            return envPepper.getBytes(StandardCharsets.UTF_8);
        }
        if (Files.exists(externalPepperFile)) {
            if (logger != null) {
                logger.accept("[PEPPER] Loaded external secret from " + externalPepperFile);
            }
            byte[] raw = Files.readAllBytes(externalPepperFile);
            try {
                return decodeBase64Trimmed(raw);
            } finally {
                VaultStorage.wipe(raw);
            }
        }
        byte[] freshPepper = new byte[32];
        VaultStorage.fillRandomBytes(freshPepper);
        byte[] encoded = Base64.getEncoder().encode(freshPepper);
        try {
            EncryptedKeyStore.atomicWriteHardened(externalPepperFile, encoded, logger);
        } finally {
            VaultStorage.wipe(encoded);
        }
        if (logger != null) {
            logger.accept("[PEPPER] Generated new hardened external secret at " + externalPepperFile);
        }
        return freshPepper;
    }

    public void saveOwnerEncryptedKey(
            byte[] pkcs8PrivateBytes,
            char[] recoveryPassphrase,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        ensureDirectories();
        EncryptedKeyStore.saveEncryptedKey(
                ownerKeyFile, pkcs8PrivateBytes, recoveryPassphrase, warningLogger);
    }

    /**
     * Atomically writes {@code vault_v31.header} without any plaintext filenames or paths.
     */
    public void saveHeader(VaultHeaderV31 header, Consumer<String> warningLogger) throws IOException {
        ensureDirectories();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(HEADER_MAGIC);
            out.writeInt(header.slotCount);
            out.writeInt(header.shieldLevel);
            out.writeInt(header.failedAttempts);
            out.writeBoolean(header.hardLocked);
            writeBytes(out, header.vaultSalt);
            writeBytes(out, header.auditGenesisHash);
            writeBytes(out, header.ctrHoneyEnvelope);
            writeBytes(out, header.encryptedManifest);
            writeBytes(out, header.dekCommitment);
            writeBytes(out, header.ownerPublicKeyBytes);
            writeBytes(out, header.bloomHmacKey);
            writeBytes(out, header.passwordBloomFilter.toByteArray());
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

    public VaultHeaderV31 loadHeader() throws IOException {
        VaultHeaderV31 header = new VaultHeaderV31();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(headerFile))) {
            byte[] magic = new byte[HEADER_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(HEADER_MAGIC, magic)) {
                throw new IOException("Invalid V3.1 vault header magic in " + headerFile);
            }
            header.slotCount = in.readInt();
            if (header.slotCount < 0) {
                throw new IOException("Corrupt V3.1 header: negative slot count " + header.slotCount);
            }
            header.shieldLevel = in.readInt();
            header.failedAttempts = in.readInt();
            header.hardLocked = in.readBoolean();
            header.vaultSalt = readBytes(in);
            header.auditGenesisHash = readBytes(in);
            header.ctrHoneyEnvelope = readBytes(in);
            header.encryptedManifest = readBytes(in);
            header.dekCommitment = readBytes(in);
            header.ownerPublicKeyBytes = readBytes(in);
            header.bloomHmacKey = readBytes(in);
            header.passwordBloomFilter = BitSet.valueOf(readBytes(in));

            int challengeCount = in.readInt();
            if (challengeCount < 0) {
                throw new IOException("Corrupt V3.1 header: negative challenge count " + challengeCount);
            }
            for (int i = 0; i < challengeCount; i++) {
                header.challengePubKeys.add(readBytes(in));
            }
        }
        return header;
    }

    // --- KEY-COMMITTING SLOT OPERATIONS ---

    public static byte[] deriveSlotKey(byte[] masterSeed, int slotIndex)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(masterSeed, "HmacSHA256"));
        mac.update("SV31-SLOT-KEY".getBytes(StandardCharsets.US_ASCII));
        mac.update(intToBeBytes(slotIndex));
        return mac.doFinal();
    }

    public byte[] sealAndWriteSlot(
            byte[] masterSeed,
            int slotIndex,
            Path filePath,
            byte[] plaintext,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        byte[] slotKey = deriveSlotKey(masterSeed, slotIndex);
        byte[] nameHash = KeyCommittingAead.hashFilename(filePath);
        try {
            KeyCommittingAead.SealedSlot sealed =
                    KeyCommittingAead.encryptSlot(slotKey, slotIndex, nameHash, plaintext);
            EncryptedKeyStore.atomicWriteHardened(
                    getSlotPath(slotIndex), sealed.envelope(), warningLogger);
            return sealed.keyCommitment();
        } finally {
            VaultStorage.wipe(slotKey);
            VaultStorage.wipe(nameHash);
        }
    }

    public byte[] readAndVerifySlot(
            byte[] masterSeed,
            int slotIndex,
            Path filePath
    ) throws IOException, GeneralSecurityException {
        byte[] envelope = Files.readAllBytes(getSlotPath(slotIndex));
        byte[] slotKey = deriveSlotKey(masterSeed, slotIndex);
        byte[] nameHash = KeyCommittingAead.hashFilename(filePath);
        try {
            return KeyCommittingAead.decryptSlot(slotKey, slotIndex, nameHash, envelope);
        } finally {
            VaultStorage.wipe(envelope);
            VaultStorage.wipe(slotKey);
            VaultStorage.wipe(nameHash);
        }
    }

    public void verifyBatchCommitments(VaultManifest manifest)
            throws IOException, GeneralSecurityException {
        List<byte[]> commitments = new ArrayList<>(manifest.targetPlainFiles().size());
        for (int i = 0; i < manifest.targetPlainFiles().size(); i++) {
            byte[] envelope = Files.readAllBytes(getSlotPath(i));
            try {
                commitments.add(KeyCommittingAead.extractSlotCommitment(envelope));
            } finally {
                VaultStorage.wipe(envelope);
            }
        }
        byte[] actualBatch = KeyCommittingAead.computeBatchCommitment(commitments);
        try {
            if (!MessageDigest.isEqual(manifest.batchCommitment(), actualBatch)) {
                throw new AEADBadTagException("Vault slot batch commitment verification failed");
            }
        } finally {
            VaultStorage.wipe(actualBatch);
            for (byte[] c : commitments) {
                VaultStorage.wipe(c);
            }
        }
    }

    public void deleteSlot(int index) throws IOException {
        Path slot = getSlotPath(index);
        Files.deleteIfExists(slot);
        Files.deleteIfExists(slot.resolveSibling(slot.getFileName().toString() + ".tmp"));
    }

    public boolean areAllRealSlotsIntact(VaultHeaderV31 header) {
        if (!headerExists()
                || header.ctrHoneyEnvelope == null
                || header.ctrHoneyEnvelope.length < CTR_IV_BYTES + SEED_BYTES
                || header.encryptedManifest == null
                || header.encryptedManifest.length < CTR_IV_BYTES + MANIFEST_BLOCK_BYTES) {
            return false;
        }
        try {
            for (int i = 0; i < header.slotCount; i++) {
                Path slot = getSlotPath(i);
                if (!Files.isRegularFile(slot)
                        || Files.size(slot) < KeyCommittingAead.HEADER_BYTES + KeyCommittingAead.GCM_TAG_BYTES) {
                    return false;
                }
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    // --- ENCRYPTED METADATA MANIFEST & CTR HONEY ENVELOPE ---

    public static byte[] wrapManifest(VaultManifest manifest, SecretKey coreKek)
            throws IOException, GeneralSecurityException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(MANIFEST_MAGIC);
            out.writeInt(manifest.targetPlainFiles().size());
            for (int i = 0; i < manifest.targetPlainFiles().size(); i++) {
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

        byte[] manifestIv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(manifestIv);
        byte[] manifestKey = deriveManifestKey(coreKek);
        byte[] ct = null;
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(manifestKey, "AES"), new IvParameterSpec(manifestIv));
            ct = ctr.doFinal(padded);

            byte[] out = new byte[CTR_IV_BYTES + ct.length];
            System.arraycopy(manifestIv, 0, out, 0, CTR_IV_BYTES);
            System.arraycopy(ct, 0, out, CTR_IV_BYTES, ct.length);
            return out;
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.wipe(padded);
            VaultStorage.wipe(manifestKey);
            VaultStorage.wipe(ct);
        }
    }

    public static VaultManifest parseManifest(byte[] plainManifestBytes) throws IOException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(plainManifestBytes))) {
            byte[] magic = new byte[MANIFEST_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(MANIFEST_MAGIC, magic)) {
                throw new IOException("Invalid encrypted manifest magic");
            }
            int count = in.readInt();
            if (count < 0) {
                throw new IOException("Corrupt manifest count: " + count);
            }
            List<Path> files = new ArrayList<>(count);
            List<Long> sizes = new ArrayList<>(count);
            for (int i = 0; i < count; i++) {
                files.add(Path.of(in.readUTF()));
                sizes.add(in.readLong());
            }
            byte[] batchCmt = readBytes(in);
            return new VaultManifest(files, sizes, batchCmt);
        }
    }

    /**
     * Ratchets BOTH {@code ctrHoneyEnvelope} and {@code encryptedManifest} with a fresh
     * ephemeral X25519 + HKDF-SHA256 CTR layer.
     */
    public static void ratchetCtrShieldLayer(VaultHeaderV31 header, byte[] appPepper)
            throws Exception {
        KeyPair ephKp = VaultStorage.generateX25519KeyPair();
        SecretKey fastLayerKey = null;
        try {
            PublicKey ownerPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(header.ownerPublicKeyBytes));
            char shiftChar = VaultStorage.deriveShiftChar(ephKp.getPrivate(), ownerPub);
            fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                    header.vaultSalt, appPepper, header.shieldLevel, shiftChar);

            ratchetCtrBlobInPlace(header.ctrHoneyEnvelope, fastLayerKey, header.shieldLevel);
            ratchetCtrBlobInPlace(header.encryptedManifest, fastLayerKey, header.shieldLevel);

            header.challengePubKeys.add(ephKp.getPublic().getEncoded());
            header.shieldLevel++;
        } finally {
            VaultStorage.tryDestroy(ephKp.getPrivate());
            VaultStorage.tryDestroy(fastLayerKey);
        }
    }

    /**
     * Unwraps both {@code ctrHoneyEnvelope} and {@code encryptedManifest} using unauthenticated
     * AES-256-CTR with constant-work Argon2id execution (never throws {@code AEADBadTagException}).
     */
    public static UnwrappedState unwrapVault(
            VaultHeaderV31 header,
            char[] guess,
            byte[] appPepper
    ) throws Exception {
        int currentShield = header.shieldLevel;
        if (guess.length > currentShield
                && header.ctrHoneyEnvelope != null
                && header.ctrHoneyEnvelope.length == CTR_IV_BYTES + SEED_BYTES
                && header.encryptedManifest != null
                && header.encryptedManifest.length >= CTR_IV_BYTES + MANIFEST_BLOCK_BYTES) {
            char[] basePart = Arrays.copyOfRange(guess, 0, guess.length - currentShield);
            char[] shiftChars = Arrays.copyOfRange(guess, guess.length - currentShield, guess.length);
            SecretKey coreKek = null;
            byte[] manifestKey = null;

            byte[] seedIv = Arrays.copyOfRange(header.ctrHoneyEnvelope, 0, CTR_IV_BYTES);
            byte[] seedCt = Arrays.copyOfRange(
                    header.ctrHoneyEnvelope, CTR_IV_BYTES, header.ctrHoneyEnvelope.length);
            byte[] manIv = Arrays.copyOfRange(header.encryptedManifest, 0, CTR_IV_BYTES);
            byte[] manCt = Arrays.copyOfRange(
                    header.encryptedManifest, CTR_IV_BYTES, header.encryptedManifest.length);
            try {
                for (int i = currentShield - 1; i >= 0; i--) {
                    SecretKey fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                            header.vaultSalt, appPepper, i, shiftChars[i]);
                    try {
                        seedCt = peelCtrLayer(seedCt, seedIv, fastLayerKey, i);
                        manCt = peelCtrLayer(manCt, manIv, fastLayerKey, i);
                    } finally {
                        VaultStorage.tryDestroy(fastLayerKey);
                    }
                }

                coreKek = VaultStorageV3.deriveCoreKekWithPepper(basePart, header.vaultSalt, appPepper);
                Cipher seedCtr = Cipher.getInstance("AES/CTR/NoPadding");
                seedCtr.init(Cipher.DECRYPT_MODE, coreKek, new IvParameterSpec(seedIv));
                byte[] candidateSeed = seedCtr.doFinal(seedCt);

                manifestKey = deriveManifestKey(coreKek);
                Cipher manCtr = Cipher.getInstance("AES/CTR/NoPadding");
                manCtr.init(Cipher.DECRYPT_MODE,
                        new SecretKeySpec(manifestKey, "AES"), new IvParameterSpec(manIv));
                byte[] candidateManifest = manCtr.doFinal(manCt);

                return new UnwrappedState(candidateSeed, candidateManifest);
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(seedIv);
                VaultStorage.wipe(seedCt);
                VaultStorage.wipe(manIv);
                VaultStorage.wipe(manCt);
                VaultStorage.wipe(manifestKey);
                VaultStorage.tryDestroy(coreKek);
            }
        }

        // Constant-work Argon2id execution on short guesses
        SecretKey dummyKek = VaultStorageV3.deriveCoreKekWithPepper(guess, header.vaultSalt, appPepper);
        byte[] raw = dummyKek.getEncoded();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(raw);
            if (header.ctrHoneyEnvelope != null) {
                md.update(header.ctrHoneyEnvelope);
            }
            byte[] pseudoSeed = md.digest();
            byte[] pseudoMan = MessageDigest.getInstance("SHA-256").digest(pseudoSeed);
            return new UnwrappedState(pseudoSeed, pseudoMan);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    /**
     * Synthesizes deterministic, plausible decoy filenames from the CTR-decrypted manifest seed
     * so neither the header on disk nor a honey session reveals any real filenames.
     */
    public static List<String> synthesizePlausibleFilenames(
            byte[] candidateSeed,
            byte[] candidateManifestBytes,
            int slotCount
    ) throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(candidateSeed);
        if (candidateManifestBytes != null && candidateManifestBytes.length > 0) {
            md.update(candidateManifestBytes, 0, Math.min(64, candidateManifestBytes.length));
        }
        byte[] permSeed = md.digest();

        try {
            List<String> pool = new ArrayList<>(Arrays.asList(PLAUSIBLE_SYNTHETIC_NAMES));
            // Deterministic Fisher-Yates shuffle driven by SHA-256 stream from permSeed
            for (int i = pool.size() - 1; i > 0; i--) {
                byte[] step = MessageDigest.getInstance("SHA-256").digest(
                        concat(permSeed, intToBeBytes(i)));
                int swapIdx = (Byte.toUnsignedInt(step[0]) << 8 | Byte.toUnsignedInt(step[1])) % (i + 1);
                String tmp = pool.get(i);
                pool.set(i, pool.get(swapIdx));
                pool.set(swapIdx, tmp);
            }

            List<String> out = new ArrayList<>(slotCount);
            for (int i = 0; i < slotCount; i++) {
                if (i < pool.size()) {
                    out.add(pool.get(i));
                } else {
                    String base = pool.get(i % pool.size());
                    int dot = base.lastIndexOf('.');
                    out.add((dot > 0)
                            ? (base.substring(0, dot) + "_" + (i + 1) + base.substring(dot))
                            : (base + "_" + (i + 1)));
                }
            }
            return out;
        } finally {
            VaultStorage.wipe(permSeed);
        }
    }

    /**
     * Materializes exact-size, canary-embedded artifacts with synthesized filenames into
     * {@code session_files/} and appends hash-chained entries to {@link ForwardSecureAuditLog}.
     */
    public List<Path> materializeHoneySession(
            VaultHeaderV31 header,
            UnwrappedState unwrapped,
            String verdict,
            char[] attackerGuess,
            boolean logAudit
    ) throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<String> syntheticNames = synthesizePlausibleFilenames(
                unwrapped.candidateSeed(), unwrapped.candidateManifestBytes(), header.slotCount);
        List<Path> outPaths = new ArrayList<>(header.slotCount);

        for (int i = 0; i < header.slotCount; i++) {
            long encryptedSize = Files.size(getSlotPath(i));
            long exactPlainBytes = KeyCommittingAead.plaintextSizeFromSlotSize(encryptedSize);
            String synthName = syntheticNames.get(i);
            Path targetPath = sessionFilesDir.resolve(synthName);

            String tokenId = CanaryTokenInjector.deriveTokenId(
                    header.vaultSalt, unwrapped.candidateSeed(), i);
            String canaryUrl = CanaryTokenInjector.buildCanaryUrl(tokenId);
            byte[] content = HoneyDteCodec.generateExactSizeDecoy(
                    unwrapped.candidateSeed(),
                    Path.of(synthName),
                    exactPlainBytes,
                    i,
                    canaryUrl
            );
            try {
                Files.write(targetPath, content);
            } finally {
                VaultStorage.wipe(content);
            }
            if (logAudit) {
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
            }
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
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v31_item_*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    /**
     * Prepares a temporary public-challenge-only {@link VaultStorageV3} view so
     * {@link RecoveryDialogV3} can operate directly inside {@code ~/.smartvault/keys/}
     * without disturbing any existing V3.0 vault.
     */
    public CompatRecoveryContext prepareCompatRecovery(VaultHeaderV31 header) throws IOException {
        ensureDirectories();
        VaultStorageV3.VaultHeaderV3 publicView = new VaultStorageV3.VaultHeaderV3();
        publicView.shieldLevel = header.shieldLevel;
        publicView.failedAttempts = header.failedAttempts;
        publicView.hardLocked = header.hardLocked;
        publicView.ownerPublicKeyBytes = Arrays.copyOf(
                header.ownerPublicKeyBytes, header.ownerPublicKeyBytes.length);
        publicView.vaultSalt = Arrays.copyOf(header.vaultSalt, header.vaultSalt.length);
        publicView.bloomHmacKey = Arrays.copyOf(header.bloomHmacKey, header.bloomHmacKey.length);
        publicView.challengePubKeys.addAll(header.challengePubKeys);

        Path defaultV3Header = baseDir.resolve("v3").resolve("vault_v3.header");
        if (!Files.exists(defaultV3Header)) {
            VaultStorageV3 compat = new VaultStorageV3(baseDir, externalPepperFile);
            compat.saveHeader(publicView, null);
            return new CompatRecoveryContext(compat, defaultV3Header, null);
        }

        Path tempBase = Files.createTempDirectory("smartvault-v31-rec-");
        VaultStorageV3 compat = new VaultStorageV3(tempBase, externalPepperFile);
        compat.saveHeader(publicView, null);
        return new CompatRecoveryContext(compat, null, tempBase);
    }

    public static boolean verifyMasterSeed(
            byte[] candidateSeed,
            VaultHeaderV31 header,
            byte[] appPepper
    ) throws GeneralSecurityException {
        if (candidateSeed == null
                || header.dekCommitment == null
                || header.dekCommitment.length != 32) {
            return false;
        }
        byte[] actual = VaultStorageV3.computeSeedCommitment(candidateSeed, appPepper);
        try {
            return MessageDigest.isEqual(header.dekCommitment, actual);
        } finally {
            VaultStorage.wipe(actual);
        }
    }

    // --- INTERNAL CRYPTO & SERIALIZATION HELPERS ---

    private static byte[] deriveManifestKey(SecretKey coreKek) throws GeneralSecurityException {
        byte[] raw = coreKek.getEncoded();
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(raw, "HmacSHA256"));
            return mac.doFinal("SV31-MANIFEST-CTR".getBytes(StandardCharsets.US_ASCII));
        } finally {
            VaultStorage.wipe(raw);
        }
    }

    private static void ratchetCtrBlobInPlace(byte[] ivAndCt, SecretKey layerKey, int layerIndex)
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

    private static byte[] peelCtrLayer(
            byte[] ct, byte[] baseIv, SecretKey layerKey, int layerIndex
    ) throws GeneralSecurityException {
        byte[] layerIv = deriveLayerCtrIv(baseIv, layerIndex);
        try {
            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.DECRYPT_MODE, layerKey, new IvParameterSpec(layerIv));
            return ctr.doFinal(ct);
        } finally {
            VaultStorage.wipe(ct);
            VaultStorage.wipe(layerIv);
        }
    }

    private static byte[] deriveLayerCtrIv(byte[] baseIv, int layerIndex)
            throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(baseIv);
        md.update(("V31_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
        byte[] full = md.digest();
        try {
            return Arrays.copyOf(full, CTR_IV_BYTES);
        } finally {
            VaultStorage.wipe(full);
        }
    }

    private static byte[] decodeBase64Trimmed(byte[] raw) {
        int start = 0;
        int end = raw.length;
        while (start < end && raw[start] <= ' ') start++;
        while (end > start && raw[end - 1] <= ' ') end--;
        byte[] slice = Arrays.copyOfRange(raw, start, end);
        try {
            return Base64.getDecoder().decode(slice);
        } finally {
            VaultStorage.wipe(slice);
        }
    }

    private static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    private static byte[] intToBeBytes(int val) {
        return new byte[]{
                (byte) (val >>> 24),
                (byte) (val >>> 16),
                (byte) (val >>> 8),
                (byte) val
        };
    }

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0) {
            throw new IOException("Corrupt V3.1 structure: negative byte array length " + len);
        }
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
