package com.smartvault.v2;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.function.Consumer;

/**
 * Storage and Argon2id key-derivation helper for SmartVault v2.2.0.
 * <p>
 * Stores vault metadata under {@code ~/.smartvault/v22/vault_v22.header} using the
 * exact binary layout of {@code vault_v2.header} so {@link OwnerResolverV2} and
 * {@link RecoveryDialog} remain 100% compatible, while upgrading the core KDF to
 * Pre-HMAC External Pepper + RFC 9106 Argon2id (64 MiB, 3 iterations).
 */
public final class VaultStorageV22 {

    public static final int MAX_ATTEMPTS = VaultStorage.MAX_ATTEMPTS;

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path ownerKeyBackup;
    private final Path externalPepperFile;

    public VaultStorageV22() {
        this(VaultStorage.resolveBaseDir(), resolveExternalPepperFile());
    }

    public VaultStorageV22(Path baseDir, Path externalPepperFile) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v22");
        this.headerFile = vaultDir.resolve("vault_v22.header");
        this.ownerKeyBackup = baseDir.resolve("keys").resolve("owner_private_key_v22.txt");
        this.externalPepperFile = externalPepperFile;
    }

    public static Path resolveExternalPepperFile() {
        return Path.of(System.getProperty("user.home"), ".smartvault_v22.pepper");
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

    public Path getOwnerKeyBackup() {
        return ownerKeyBackup;
    }

    public Path getExternalPepperFile() {
        return externalPepperFile;
    }

    public Path getSlotPath(int index) {
        return vaultDir.resolve("v22_item_" + index + ".vault");
    }

    public void ensureDirectories() throws IOException {
        Files.createDirectories(vaultDir);
        Path keyParent = ownerKeyBackup.getParent();
        if (keyParent != null) {
            Files.createDirectories(keyParent);
        }
    }

    public boolean headerExists() {
        return Files.exists(headerFile);
    }

    /**
     * Loads the external pepper from {@code SMARTVAULT_PEPPER} or {@code ~/.smartvault_v22.pepper},
     * generating and persisting a fresh 32-byte secret with {@code rw-------} permissions if absent.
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
            VaultStorage.atomicWrite(externalPepperFile, encoded);
            VaultStorage.restrictFilePermissions(externalPepperFile);
        } finally {
            VaultStorage.wipe(encoded);
        }
        if (logger != null) {
            logger.accept("[PEPPER] Generated new external secret at " + externalPepperFile);
        }
        return freshPepper;
    }

    public void saveOwnerPrivateKey(byte[] pkcs8PrivateBytes) throws IOException {
        ensureDirectories();
        byte[] encoded = Base64.getEncoder().encode(pkcs8PrivateBytes);
        try {
            VaultStorage.atomicWrite(ownerKeyBackup, encoded);
            VaultStorage.restrictFilePermissions(ownerKeyBackup);
        } finally {
            VaultStorage.wipe(encoded);
        }
    }

    /**
     * Atomically writes {@code vault_v22.header} using the exact binary layout of {@code vault_v2.header}.
     */
    public void saveHeader(VaultStorage.VaultHeader header) throws IOException {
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
            VaultStorage.atomicWrite(headerFile, serialized);
            VaultStorage.restrictFilePermissions(headerFile);
        } finally {
            VaultStorage.wipe(serialized);
        }
    }

    /**
     * Loads {@code vault_v22.header} using the exact binary layout of {@code vault_v2.header}.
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

    public void writeSlot(int index, byte[] encryptedData) throws IOException {
        ensureDirectories();
        Path slot = getSlotPath(index);
        VaultStorage.atomicWrite(slot, encryptedData);
        VaultStorage.restrictFilePermissions(slot);
    }

    public byte[] readSlot(int index) throws IOException {
        return Files.readAllBytes(getSlotPath(index));
    }

    public void deleteSlot(int index) throws IOException {
        Path slot = getSlotPath(index);
        Files.deleteIfExists(slot);
        Files.deleteIfExists(slot.resolveSibling(slot.getFileName().toString() + ".tmp"));
    }

    public void deleteAllVaultFiles() throws IOException {
        Files.deleteIfExists(headerFile);
        Files.deleteIfExists(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v22_item_*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    /**
     * Derives the 256-bit core KEK using Pre-HMAC External Pepper + RFC 9106 Argon2id
     * (64 MiB, 3 iterations, parallelism 1).
     */
    public static SecretKey deriveCoreKekWithPepper(char[] password, byte[] vaultSalt, byte[] appPepper)
            throws Exception {
        byte[] pwBytes = VaultStorage.charsToUtf8Bytes(password);
        byte[] pepperedInput = null;
        byte[] rawKek = null;
        try {
            Mac preMac = Mac.getInstance("HmacSHA256");
            preMac.init(new SecretKeySpec(appPepper, "HmacSHA256"));
            pepperedInput = preMac.doFinal(pwBytes);
            rawKek = Argon2idKdf.derive(
                    pepperedInput,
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
            VaultStorage.wipe(pepperedInput);
            VaultStorage.wipe(rawKek);
        }
    }

    /**
     * Creates a temporary v2-compatible {@link VaultStorage} view pointing to a copy of
     * {@code vault_v22.header} so {@link RecoveryDialog} can operate without modifying v2.1 files.
     */
    public Path prepareCompatRecoveryDir() throws IOException {
        Path compatBase = Files.createTempDirectory("smartvault-v22-rec-");
        Path compatHeader = compatBase.resolve("v2").resolve("vault_v2.header");
        Files.createDirectories(compatHeader.getParent());
        Files.copy(headerFile, compatHeader);
        VaultStorage.restrictFilePermissions(compatHeader);
        return compatBase;
    }

    public static void cleanupCompatRecoveryDir(Path compatBase) {
        if (compatBase == null) {
            return;
        }
        try {
            Files.deleteIfExists(compatBase.resolve("v2").resolve("vault_v2.header"));
            Files.deleteIfExists(compatBase.resolve("v2"));
            Files.deleteIfExists(compatBase);
        } catch (IOException ignored) {
            // Best-effort cleanup of temp public header copy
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
            throw new IOException("Corrupt vault header: negative byte array length " + len);
        }
        byte[] b = new byte[len];
        in.readFully(b);
        return b;
    }
}
