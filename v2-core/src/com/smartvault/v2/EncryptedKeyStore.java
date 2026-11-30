package com.smartvault.v2;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclEntryPermission;
import java.nio.file.attribute.AclEntryType;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.UserPrincipal;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Authenticated, password-encrypted keystore for the owner's X25519 private key
 * ({@code owner_private_key_v23.svkey}).
 * <p>
 * Binary envelope format:
 * <pre>
 *   [8 bytes]  Magic header: "SVKEY23\0"
 *   [16 bytes] Random Argon2id salt
 *   [12 bytes] Random AES-256-GCM IV (96-bit)
 *   [N bytes]  AES-256-GCM ciphertext + 128-bit authentication tag
 * </pre>
 * The envelope header (magic || salt || IV) is authenticated as GCM AAD, and the KEK is
 * derived via {@link Argon2idKdf} (64 MiB, t=3, p=1).
 */
public final class EncryptedKeyStore {

    public static final byte[] MAGIC = "SVKEY23\0".getBytes(StandardCharsets.US_ASCII);
    public static final int SALT_BYTES = 16;
    public static final int IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final int HEADER_BYTES = MAGIC.length + SALT_BYTES + IV_BYTES; // 36 bytes
    public static final int MIN_RECOVERY_PASSPHRASE_LEN = 8;

    private EncryptedKeyStore() {
    }

    public static Path resolveDefaultKeysDir() {
        return VaultStorage.resolveBaseDir().resolve("keys");
    }

    public static Path resolveDefaultKeyFile() {
        return resolveDefaultKeysDir().resolve("owner_private_key_v23.svkey");
    }

    /**
     * Encrypts raw PKCS#8 X25519 private key bytes with {@code recoveryPassphrase} using
     * Argon2id (64 MiB, t=3, p=1) + AES-256-GCM and writes atomically with OS-level
     * owner-only file permissions.
     */
    public static void saveEncryptedKey(
            Path targetFile,
            byte[] pkcs8PrivateKeyBytes,
            char[] recoveryPassphrase,
            Consumer<String> warningLogger
    ) throws IOException, GeneralSecurityException {
        if (recoveryPassphrase == null || recoveryPassphrase.length < MIN_RECOVERY_PASSPHRASE_LEN) {
            throw new IllegalArgumentException(
                    "Recovery Passphrase must be at least " + MIN_RECOVERY_PASSPHRASE_LEN + " characters.");
        }
        if (pkcs8PrivateKeyBytes == null || pkcs8PrivateKeyBytes.length == 0) {
            throw new IllegalArgumentException("Private key bytes must not be empty.");
        }

        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        byte[] header = new byte[HEADER_BYTES];
        byte[] ciphertext = null;
        byte[] envelope = null;
        SecretKey kek = null;

        try {
            VaultStorage.fillRandomBytes(salt);
            VaultStorage.fillRandomBytes(iv);

            System.arraycopy(MAGIC, 0, header, 0, MAGIC.length);
            System.arraycopy(salt, 0, header, MAGIC.length, SALT_BYTES);
            System.arraycopy(iv, 0, header, MAGIC.length + SALT_BYTES, IV_BYTES);

            kek = Argon2idKdf.deriveAes256Key(recoveryPassphrase, salt, null, null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, kek, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(header);
            ciphertext = cipher.doFinal(pkcs8PrivateKeyBytes);

            ByteArrayOutputStream baos = new ByteArrayOutputStream(HEADER_BYTES + ciphertext.length);
            baos.write(header);
            baos.write(ciphertext);
            envelope = baos.toByteArray();

            atomicWriteHardened(targetFile, envelope, warningLogger);
        } finally {
            VaultStorage.wipe(salt);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(header);
            VaultStorage.wipe(ciphertext);
            VaultStorage.wipe(envelope);
            VaultStorage.tryDestroy(kek);
        }
    }

    /**
     * Reads and decrypts a {@code .svkey} file in RAM using {@code recoveryPassphrase}.
     * Caller is responsible for wiping the returned byte array when finished.
     */
    public static byte[] loadDecryptedKey(Path keyFile, char[] recoveryPassphrase)
            throws IOException, GeneralSecurityException {
        if (recoveryPassphrase == null) {
            throw new IllegalArgumentException("Recovery Passphrase must not be null.");
        }
        byte[] envelope = Files.readAllBytes(keyFile);
        byte[] header = null;
        byte[] salt = null;
        byte[] iv = null;
        byte[] ciphertext = null;
        SecretKey kek = null;

        try {
            if (envelope.length < HEADER_BYTES + 16) {
                throw new IOException("Corrupt or truncated .svkey file: " + keyFile);
            }
            header = Arrays.copyOfRange(envelope, 0, HEADER_BYTES);
            for (int i = 0; i < MAGIC.length; i++) {
                if (header[i] != MAGIC[i]) {
                    throw new IOException("Invalid .svkey magic header in " + keyFile);
                }
            }
            salt = Arrays.copyOfRange(header, MAGIC.length, MAGIC.length + SALT_BYTES);
            iv = Arrays.copyOfRange(header, MAGIC.length + SALT_BYTES, HEADER_BYTES);
            ciphertext = Arrays.copyOfRange(envelope, HEADER_BYTES, envelope.length);

            kek = Argon2idKdf.deriveAes256Key(recoveryPassphrase, salt, null, null);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, kek, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(header);
            return cipher.doFinal(ciphertext);
        } catch (AEADBadTagException ex) {
            throw ex;
        } finally {
            VaultStorage.wipe(envelope);
            VaultStorage.wipe(header);
            VaultStorage.wipe(salt);
            VaultStorage.wipe(iv);
            VaultStorage.wipe(ciphertext);
            VaultStorage.tryDestroy(kek);
        }
    }

    /**
     * Checks whether the file begins with the {@code "SVKEY23\0"} magic header.
     */
    public static boolean isEncryptedKeyFile(Path path) {
        if (path == null || !Files.isRegularFile(path)) {
            return false;
        }
        try {
            byte[] data = Files.readAllBytes(path);
            try {
                if (data.length < HEADER_BYTES + 16) {
                    return false;
                }
                for (int i = 0; i < MAGIC.length; i++) {
                    if (data[i] != MAGIC[i]) {
                        return false;
                    }
                }
                return true;
            } finally {
                VaultStorage.wipe(data);
            }
        } catch (IOException ex) {
            return false;
        }
    }

    /**
     * Atomically writes {@code data} to {@code target} via a sibling {@code .tmp} file
     * and applies owner-only OS permissions before and after replacement.
     */
    public static void atomicWriteHardened(Path target, byte[] data, Consumer<String> warningLogger)
            throws IOException {
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        try {
            Files.deleteIfExists(tmp);
            Files.createFile(tmp);
            hardenFilePermissions(tmp, null);
            Files.write(tmp, data);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException | UnsupportedOperationException ex) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
            hardenFilePermissions(target, warningLogger);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * Restricts file permissions to the current user only:
     * POSIX {@code 600} ({@code rw-------}) on Linux/macOS, or {@link AclFileAttributeView}
     * owner-only ACL on Windows. Logs a warning and continues gracefully if unsupported.
     */
    public static void hardenFilePermissions(Path path, Consumer<String> warningLogger) {
        try {
            PosixFileAttributeView posixView =
                    Files.getFileAttributeView(path, PosixFileAttributeView.class);
            if (posixView != null) {
                Set<PosixFilePermission> perms = EnumSet.of(
                        PosixFilePermission.OWNER_READ,
                        PosixFilePermission.OWNER_WRITE
                );
                posixView.setPermissions(perms);
                return;
            }
        } catch (UnsupportedOperationException | IOException ex) {
            if (warningLogger != null) {
                warningLogger.accept("[WARN] Could not apply POSIX 600 permissions to "
                        + path + ": " + ex.getMessage());
            }
            return;
        }

        try {
            AclFileAttributeView aclView =
                    Files.getFileAttributeView(path, AclFileAttributeView.class);
            if (aclView != null) {
                UserPrincipal owner = aclView.getOwner();
                AclEntry ownerOnly = AclEntry.newBuilder()
                        .setType(AclEntryType.ALLOW)
                        .setPrincipal(owner)
                        .setPermissions(EnumSet.allOf(AclEntryPermission.class))
                        .build();
                aclView.setAcl(Collections.singletonList(ownerOnly));
                return;
            }
        } catch (UnsupportedOperationException | IOException ex) {
            if (warningLogger != null) {
                warningLogger.accept("[WARN] Could not apply Windows owner-only ACL to "
                        + path + ": " + ex.getMessage());
            }
            return;
        }

        if (warningLogger != null) {
            warningLogger.accept("[WARN] Neither POSIX nor ACL file hardening supported for " + path);
        }
    }
}
