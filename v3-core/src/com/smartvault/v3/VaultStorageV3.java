package com.smartvault.v3;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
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
 * Storage and cryptographic engine for SmartVault v3.0.0.
 * <p>
 * Wraps the master seed inside an unauthenticated <b>AES-256-CTR</b> envelope under
 * Pre-HMAC Pepper + {@link Argon2idKdf} so offline password guesses never receive an
 * {@code AEADBadTagException} oracle, stores exact plaintext file byte lengths in
 * {@code vault_v3.header}, and uses {@link EncryptedKeyStore} for {@code .svkey} storage.
 */
public final class VaultStorageV3 {

    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;
    public static final int CTR_IV_BYTES = 16;
    public static final int SEED_BYTES = 32;
    private static final byte[] HEADER_MAGIC = "SVLT30\0".getBytes(StandardCharsets.US_ASCII);

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path sessionFilesDir;
    private final Path telemetryLogFile;
    private final Path externalPepperFile;

    /**
     * In-memory representation of {@code vault_v3.header}.
     */
    public static final class VaultHeaderV3 {
        public final List<Path> targetPlainFiles = new ArrayList<>();
        public final List<Long> targetPlainSizes = new ArrayList<>();
        public int shieldLevel = 0;
        public int failedAttempts = 0;
        public boolean hardLocked = false;
        public byte[] vaultSalt = new byte[16];
        public byte[] ctrHoneyEnvelope = new byte[0]; // 16B baseIv || 32B AES-CTR ciphertext
        public byte[] dekCommitment = new byte[0];    // 32B HMAC-SHA256(appPepper, masterSeed)
        public byte[] ownerPublicKeyBytes = new byte[0];
        public byte[] bloomHmacKey = new byte[32];
        public BitSet passwordBloomFilter = new BitSet(256);
        public final List<byte[]> challengePubKeys = new ArrayList<>();

        public void clearSensitiveState() {
            VaultStorage.wipe(vaultSalt);
            VaultStorage.wipe(ctrHoneyEnvelope);
            VaultStorage.wipe(dekCommitment);
            VaultStorage.wipe(bloomHmacKey);
            ctrHoneyEnvelope = new byte[0];
            dekCommitment = new byte[0];
            passwordBloomFilter.clear();
            challengePubKeys.clear();
            targetPlainFiles.clear();
            targetPlainSizes.clear();
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
        }
    }

    public VaultStorageV3() {
        this(VaultStorage.resolveBaseDir(), resolveExternalPepperFile());
    }

    public VaultStorageV3(Path baseDir, Path externalPepperFile) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v3");
        this.headerFile = vaultDir.resolve("vault_v3.header");
        this.keysDir = baseDir.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v3.svkey");
        this.sessionFilesDir = vaultDir.resolve("session_files");
        this.telemetryLogFile = vaultDir.resolve("audit_telemetry.log");
        this.externalPepperFile = externalPepperFile;
    }

    public static Path resolveExternalPepperFile() {
        return Path.of(System.getProperty("user.home"), ".smartvault_v3.pepper");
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

    public Path getTelemetryLogFile() {
        return telemetryLogFile;
    }

    public Path getExternalPepperFile() {
        return externalPepperFile;
    }

    public Path getSlotPath(int index) {
        return vaultDir.resolve("v3_item_" + index + ".vault");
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

    public void saveHeader(VaultHeaderV3 header, Consumer<String> warningLogger) throws IOException {
        ensureDirectories();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(HEADER_MAGIC);
            out.writeInt(header.targetPlainFiles.size());
            for (int i = 0; i < header.targetPlainFiles.size(); i++) {
                out.writeUTF(header.targetPlainFiles.get(i).toAbsolutePath().toString());
                long sz = (i < header.targetPlainSizes.size()) ? header.targetPlainSizes.get(i) : 0L;
                out.writeLong(sz);
            }
            out.writeInt(header.shieldLevel);
            out.writeInt(header.failedAttempts);
            out.writeBoolean(header.hardLocked);
            writeBytes(out, header.vaultSalt);
            writeBytes(out, header.ctrHoneyEnvelope);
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

    public VaultHeaderV3 loadHeader() throws IOException {
        VaultHeaderV3 header = new VaultHeaderV3();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(headerFile))) {
            byte[] magic = new byte[HEADER_MAGIC.length];
            in.readFully(magic);
            if (!Arrays.equals(HEADER_MAGIC, magic)) {
                throw new IOException("Invalid V3 vault header magic in " + headerFile);
            }
            int fileCount = in.readInt();
            if (fileCount < 0) {
                throw new IOException("Corrupt V3 header: negative file count " + fileCount);
            }
            for (int i = 0; i < fileCount; i++) {
                header.targetPlainFiles.add(Path.of(in.readUTF()));
                header.targetPlainSizes.add(in.readLong());
            }
            header.shieldLevel = in.readInt();
            header.failedAttempts = in.readInt();
            header.hardLocked = in.readBoolean();
            header.vaultSalt = readBytes(in);
            header.ctrHoneyEnvelope = readBytes(in);
            header.dekCommitment = readBytes(in);
            header.ownerPublicKeyBytes = readBytes(in);
            header.bloomHmacKey = readBytes(in);
            header.passwordBloomFilter = BitSet.valueOf(readBytes(in));

            int challengeCount = in.readInt();
            if (challengeCount < 0) {
                throw new IOException("Corrupt V3 header: negative challenge count " + challengeCount);
            }
            for (int i = 0; i < challengeCount; i++) {
                header.challengePubKeys.add(readBytes(in));
            }
        }
        return header;
    }

    public void writeSlot(int index, byte[] encryptedData, Consumer<String> warningLogger)
            throws IOException {
        ensureDirectories();
        EncryptedKeyStore.atomicWriteHardened(getSlotPath(index), encryptedData, warningLogger);
    }

    public byte[] readSlot(int index) throws IOException {
        return Files.readAllBytes(getSlotPath(index));
    }

    public void deleteSlot(int index) throws IOException {
        Path slot = getSlotPath(index);
        Files.deleteIfExists(slot);
        Files.deleteIfExists(slot.resolveSibling(slot.getFileName().toString() + ".tmp"));
    }

    public boolean areAllRealSlotsIntact(VaultHeaderV3 header) {
        if (!headerExists()
                || header.ctrHoneyEnvelope == null
                || header.ctrHoneyEnvelope.length < CTR_IV_BYTES + SEED_BYTES) {
            return false;
        }
        try {
            for (int i = 0; i < header.targetPlainFiles.size(); i++) {
                Path slot = getSlotPath(i);
                if (!Files.isRegularFile(slot)
                        || Files.size(slot) < VaultStorage.GCM_IV_BYTES + 16L) {
                    return false;
                }
            }
            return true;
        } catch (IOException ex) {
            return false;
        }
    }

    /**
     * Materializes exact-byte-length, canary-embedded artifacts into {@code session_files/}
     * without touching any real encrypted {@code .vault} slots.
     */
    public List<Path> materializeSessionArtifacts(
            VaultHeaderV3 header,
            byte[] ctrSeedBytes,
            String verdict,
            char[] attackerGuess,
            boolean logTelemetry
    ) throws IOException, GeneralSecurityException {
        cleanupSessionFiles();
        Files.createDirectories(sessionFilesDir);

        List<Path> outPaths = new ArrayList<>();
        Set<String> usedNames = new HashSet<>();
        for (int i = 0; i < header.targetPlainFiles.size(); i++) {
            Path original = header.targetPlainFiles.get(i);
            long exactBytes = (i < header.targetPlainSizes.size()) ? header.targetPlainSizes.get(i) : 0L;
            String baseName = (original.getFileName() != null)
                    ? original.getFileName().toString()
                    : ("file_" + i + ".txt");
            String safeName = usedNames.add(baseName) ? baseName : ("slot_" + i + "_" + baseName);
            Path targetPath = sessionFilesDir.resolve(safeName);

            String tokenId = CanaryTokenInjector.deriveTokenId(header.vaultSalt, ctrSeedBytes, i);
            String canaryUrl = CanaryTokenInjector.buildCanaryUrl(tokenId);
            byte[] content = HoneyDteCodec.generateExactSizeDecoy(
                    ctrSeedBytes, original, exactBytes, i, canaryUrl);
            try {
                Files.write(targetPath, content);
            } finally {
                VaultStorage.wipe(content);
            }
            if (logTelemetry) {
                CanaryTokenInjector.appendTelemetry(
                        telemetryLogFile,
                        tokenId,
                        i,
                        canaryUrl,
                        verdict,
                        header.shieldLevel,
                        attackerGuess,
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
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v3_item_*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    // --- CRYPTOGRAPHIC PRIMITIVES (ARGON2ID + UNAUTHENTICATED AES-256-CTR ENVELOPE) ---

    public static SecretKey deriveCoreKekWithPepper(
            char[] password,
            byte[] vaultSalt,
            byte[] appPepper
    ) throws GeneralSecurityException {
        byte[] pwBytes = VaultStorage.charsToUtf8Bytes(password);
        byte[] peppered = null;
        byte[] rawKek = null;
        try {
            Mac preMac = Mac.getInstance("HmacSHA256");
            preMac.init(new SecretKeySpec(appPepper, "HmacSHA256"));
            peppered = preMac.doFinal(pwBytes);
            rawKek = Argon2idKdf.derive(
                    peppered,
                    vaultSalt,
                    null,
                    null,
                    Argon2idKdf.DEFAULT_PARALLELISM,
                    Argon2idKdf.DEFAULT_OUTPUT_LENGTH,
                    Argon2idKdf.DEFAULT_MEMORY_KIB,
                    Argon2idKdf.DEFAULT_ITERATIONS
            );
            return new SecretKeySpec(rawKek, "AES");
        } finally {
            VaultStorage.wipe(pwBytes);
            VaultStorage.wipe(peppered);
            VaultStorage.wipe(rawKek);
        }
    }

    /**
     * Encrypts the 32-byte {@code masterSeed} using unauthenticated AES-256-CTR.
     */
    public static byte[] wrapCtrEnvelope(byte[] masterSeed, SecretKey coreKek)
            throws GeneralSecurityException {
        if (masterSeed == null || masterSeed.length != SEED_BYTES) {
            throw new IllegalArgumentException("masterSeed must be 32 bytes");
        }
        byte[] baseIv = new byte[CTR_IV_BYTES];
        VaultStorage.fillRandomBytes(baseIv);
        Cipher cipher = Cipher.getInstance("AES/CTR/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, coreKek, new IvParameterSpec(baseIv));
        byte[] ct = cipher.doFinal(masterSeed);

        byte[] out = new byte[CTR_IV_BYTES + ct.length];
        System.arraycopy(baseIv, 0, out, 0, CTR_IV_BYTES);
        System.arraycopy(ct, 0, out, CTR_IV_BYTES, ct.length);
        VaultStorage.wipe(ct);
        return out;
    }

    /**
     * Applies an ephemeral X25519 + HKDF-SHA256 CTR shield layer over {@code header.ctrHoneyEnvelope}.
     */
    public static void ratchetCtrShieldLayer(VaultHeaderV3 header, byte[] appPepper)
            throws Exception {
        KeyPair ephKp = VaultStorage.generateX25519KeyPair();
        SecretKey fastLayerKey = null;
        byte[] layerIv = null;
        try {
            PublicKey ownerPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(header.ownerPublicKeyBytes));
            char shiftChar = VaultStorage.deriveShiftChar(ephKp.getPrivate(), ownerPub);
            fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                    header.vaultSalt, appPepper, header.shieldLevel, shiftChar);

            byte[] baseIv = Arrays.copyOfRange(header.ctrHoneyEnvelope, 0, CTR_IV_BYTES);
            layerIv = deriveLayerCtrIv(baseIv, header.shieldLevel);
            byte[] ct = Arrays.copyOfRange(header.ctrHoneyEnvelope, CTR_IV_BYTES, header.ctrHoneyEnvelope.length);

            Cipher ctr = Cipher.getInstance("AES/CTR/NoPadding");
            ctr.init(Cipher.ENCRYPT_MODE, fastLayerKey, new IvParameterSpec(layerIv));
            byte[] nextCt = ctr.doFinal(ct);

            System.arraycopy(nextCt, 0, header.ctrHoneyEnvelope, CTR_IV_BYTES, nextCt.length);
            header.challengePubKeys.add(ephKp.getPublic().getEncoded());
            header.shieldLevel++;

            VaultStorage.wipe(baseIv);
            VaultStorage.wipe(ct);
            VaultStorage.wipe(nextCt);
        } finally {
            VaultStorage.wipe(layerIv);
            VaultStorage.tryDestroy(ephKp.getPrivate());
            VaultStorage.tryDestroy(fastLayerKey);
        }
    }

    /**
     * Unwraps the unauthenticated AES-256-CTR envelope with constant-work Argon2id execution.
     * <p>
     * Never throws {@code AEADBadTagException} on any password input: every wrong password
     * produces a uniformly distributed 32-byte candidate seed for {@link HoneyDteCodec}.
     */
    public static byte[] unwrapCtrEnvelope(
            VaultHeaderV3 header,
            char[] guess,
            byte[] appPepper
    ) throws Exception {
        int currentShield = header.shieldLevel;
        if (guess.length > currentShield
                && header.ctrHoneyEnvelope != null
                && header.ctrHoneyEnvelope.length == CTR_IV_BYTES + SEED_BYTES) {
            char[] basePart = Arrays.copyOfRange(guess, 0, guess.length - currentShield);
            char[] shiftChars = Arrays.copyOfRange(guess, guess.length - currentShield, guess.length);
            SecretKey coreKek = null;
            byte[] baseIv = Arrays.copyOfRange(header.ctrHoneyEnvelope, 0, CTR_IV_BYTES);
            byte[] ct = Arrays.copyOfRange(header.ctrHoneyEnvelope, CTR_IV_BYTES, header.ctrHoneyEnvelope.length);
            try {
                for (int i = currentShield - 1; i >= 0; i--) {
                    SecretKey fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                            header.vaultSalt, appPepper, i, shiftChars[i]);
                    byte[] layerIv = deriveLayerCtrIv(baseIv, i);
                    try {
                        Cipher layerCtr = Cipher.getInstance("AES/CTR/NoPadding");
                        layerCtr.init(Cipher.DECRYPT_MODE, fastLayerKey, new IvParameterSpec(layerIv));
                        byte[] peeled = layerCtr.doFinal(ct);
                        VaultStorage.wipe(ct);
                        ct = peeled;
                    } finally {
                        VaultStorage.wipe(layerIv);
                        VaultStorage.tryDestroy(fastLayerKey);
                    }
                }
                coreKek = deriveCoreKekWithPepper(basePart, header.vaultSalt, appPepper);
                Cipher innerCtr = Cipher.getInstance("AES/CTR/NoPadding");
                innerCtr.init(Cipher.DECRYPT_MODE, coreKek, new IvParameterSpec(baseIv));
                return innerCtr.doFinal(ct);
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(baseIv);
                VaultStorage.wipe(ct);
                VaultStorage.tryDestroy(coreKek);
            }
        }

        // Constant-work Argon2id execution on short guesses
        SecretKey dummyKek = deriveCoreKekWithPepper(guess, header.vaultSalt, appPepper);
        byte[] raw = dummyKek.getEncoded();
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(raw);
            if (header.ctrHoneyEnvelope != null) {
                md.update(header.ctrHoneyEnvelope);
            }
            return md.digest();
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.tryDestroy(dummyKek);
        }
    }

    public static byte[] computeSeedCommitment(byte[] masterSeed, byte[] appPepper)
            throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(appPepper, "HmacSHA256"));
        return mac.doFinal(masterSeed);
    }

    public static boolean verifyMasterSeed(
            byte[] candidateSeed,
            VaultHeaderV3 header,
            byte[] appPepper
    ) throws GeneralSecurityException {
        if (candidateSeed == null
                || header.dekCommitment == null
                || header.dekCommitment.length != 32) {
            return false;
        }
        byte[] actual = computeSeedCommitment(candidateSeed, appPepper);
        try {
            return MessageDigest.isEqual(header.dekCommitment, actual);
        } finally {
            VaultStorage.wipe(actual);
        }
    }

    public static SecretKey deriveRealDek(byte[] masterSeed) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(masterSeed, "HmacSHA256"));
        byte[] dekBytes = mac.doFinal("SMARTVAULT_V3_REAL_DEK".getBytes(StandardCharsets.US_ASCII));
        try {
            return new SecretKeySpec(dekBytes, "AES");
        } finally {
            VaultStorage.wipe(dekBytes);
        }
    }

    private static byte[] deriveLayerCtrIv(byte[] baseIv, int layerIndex)
            throws GeneralSecurityException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(baseIv);
        md.update(("V3_CTR_LAYER_" + layerIndex).getBytes(StandardCharsets.US_ASCII));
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

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        int len = in.readInt();
        if (len < 0) {
            throw new IOException("Corrupt V3 header: negative byte array length " + len);
        }
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
