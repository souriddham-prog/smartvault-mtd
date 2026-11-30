package com.smartvault.v2;

import javax.crypto.SecretKey;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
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
 * Storage, Argon2id key-derivation, encrypted-keystore, and Honey Encryption
 * storage helper for SmartVault v2.3.0.
 * <p>
 * Stores v2.3 vaults in {@code ~/.smartvault/v23/vault_v23.header} using the exact
 * binary layout of {@code vault_v2.header} for compatibility with {@link OwnerResolverV2}
 * and {@link RecoveryDialogV23}.
 */
public final class VaultStorageV23 {

    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path keysDir;
    private final Path ownerKeyFile;
    private final Path decoySessionDir;
    private final Path auditLogFile;
    private final Path externalPepperFile;

    public VaultStorageV23() {
        this(VaultStorage.resolveBaseDir(), resolveExternalPepperFile());
    }

    public VaultStorageV23(Path baseDir, Path externalPepperFile) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v23");
        this.headerFile = vaultDir.resolve("vault_v23.header");
        this.keysDir = baseDir.resolve("keys");
        this.ownerKeyFile = keysDir.resolve("owner_private_key_v23.svkey");
        this.decoySessionDir = vaultDir.resolve("decoy_session");
        this.auditLogFile = vaultDir.resolve("honey_audit.log");
        this.externalPepperFile = externalPepperFile;
    }

    public static Path resolveExternalPepperFile() {
        return Path.of(System.getProperty("user.home"), ".smartvault_v23.pepper");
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

    public Path getDecoySessionDir() {
        return decoySessionDir;
    }

    public Path getAuditLogFile() {
        return auditLogFile;
    }

    public Path getExternalPepperFile() {
        return externalPepperFile;
    }

    public Path getSlotPath(int index) {
        return vaultDir.resolve("v23_item_" + index + ".vault");
    }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Files.createDirectories(keysDir);
    }

    public boolean headerExists() {
        return Files.exists(headerFile);
    }

    /**
     * Loads the external pepper from {@code SMARTVAULT_PEPPER} or {@code ~/.smartvault_v23.pepper},
     * generating and persisting a hardened 32-byte secret if absent.
     */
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
     * Atomically writes {@code vault_v23.header} using the exact binary layout of {@code vault_v2.header}.
     */
    public void saveHeader(VaultStorage.VaultHeader header, Consumer<String> warningLogger)
            throws IOException {
        ensureDirectories();
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.writeInt(header.targetPlainFiles.size());
            for (Path p : header.targetPlainFiles) {
                out.writeUTF(p.toAbsolutePath().toString());
            }
            out.writeInt(header.shieldLevel);
            out.writeInt(header.failedAttempts);
            out.writeBoolean(header.hardLocked);
            writeBytes(out, header.vaultSalt);
            writeBytes(out, header.wrappedDek);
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

    /**
     * Loads {@code vault_v23.header} using the exact binary layout of {@code vault_v2.header}.
     */
    public VaultStorage.VaultHeader loadHeader() throws IOException {
        VaultStorage.VaultHeader header = new VaultStorage.VaultHeader();
        try (DataInputStream in = new DataInputStream(Files.newInputStream(headerFile))) {
            int fileCount = in.readInt();
            if (fileCount < 0) {
                throw new IOException("Corrupt vault header: negative file count " + fileCount);
            }
            for (int i = 0; i < fileCount; i++) {
                header.targetPlainFiles.add(Path.of(in.readUTF()));
            }
            header.shieldLevel = in.readInt();
            header.failedAttempts = in.readInt();
            header.hardLocked = in.readBoolean();
            header.vaultSalt = readBytes(in);
            header.wrappedDek = readBytes(in);
            header.ownerPublicKeyBytes = readBytes(in);
            header.bloomHmacKey = readBytes(in);
            header.passwordBloomFilter = BitSet.valueOf(readBytes(in));

            int challengeCount = in.readInt();
            if (challengeCount < 0) {
                throw new IOException("Corrupt vault header: negative challenge count " + challengeCount);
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

    /**
     * Verifies that {@code vault_v23.header} and every encrypted {@code .vault} slot exist
     * and contain valid minimum-length AES-GCM envelopes before entering a decoy session.
     */
    public boolean areAllRealSlotsIntact(VaultStorage.VaultHeader header) {
        if (!headerExists() || header.wrappedDek == null || header.wrappedDek.length == 0) {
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
     * Materializes deterministic decoy files inside {@code decoy_session/} without touching
     * any real encrypted {@code .vault} files or {@code vault_v23.header}.
     */
    public List<Path> materializeDecoys(VaultStorage.VaultHeader header, char[] wrongGuess)
            throws IOException, NoSuchAlgorithmException {
        cleanupDecoySession();
        Files.createDirectories(decoySessionDir);

        List<Path> decoyFiles = new ArrayList<>();
        Set<String> usedNames = new HashSet<>();
        for (int i = 0; i < header.targetPlainFiles.size(); i++) {
            Path original = header.targetPlainFiles.get(i);
            String baseName = (original.getFileName() != null)
                    ? original.getFileName().toString()
                    : ("file_" + i + ".txt");
            String safeName = usedNames.add(baseName) ? baseName : ("slot_" + i + "_" + baseName);
            Path decoyPath = decoySessionDir.resolve(safeName);

            byte[] content = HoneyVaultEngine.generateDecoyContent(
                    original, header.vaultSalt, wrongGuess, i);
            try {
                Files.write(decoyPath, content);
            } finally {
                VaultStorage.wipe(content);
            }
            decoyFiles.add(decoyPath);
        }
        return decoyFiles;
    }

    /**
     * Cleans up {@code decoy_session/} without modifying or overwriting real {@code .vault} slots.
     */
    public void cleanupDecoySession() throws IOException {
        if (!Files.exists(decoySessionDir)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(decoySessionDir)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }

    public void deleteAllVaultFiles() throws IOException {
        cleanupDecoySession();
        Files.deleteIfExists(headerFile);
        Files.deleteIfExists(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v23_item_*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    public static SecretKey deriveCoreKekWithPepper(
            char[] password, byte[] vaultSalt, byte[] appPepper) throws Exception {
        return VaultStorageV22.deriveCoreKekWithPepper(password, vaultSalt, appPepper);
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
            throw new IOException("Corrupt vault header: negative byte array length " + len);
        }
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
