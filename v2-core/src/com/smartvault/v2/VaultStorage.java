package com.smartvault.v2;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.Destroyable;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.List;
import java.util.function.Consumer;

/**
 * Storage and cryptographic primitive helper for SmartVault V2 / v2.1.0.
 * <p>
 * Preserves 100% binary compatibility with {@link OwnerResolverV2} and
 * {@link SmartVaultV2Window} while adding atomic crash-safe writes,
 * POSIX 600 permission hardening, and explicit memory wiping.
 */
public final class VaultStorage {

    public static final int OWASP_PBKDF2_ITERATIONS = 600_000;
    public static final int MAX_ATTEMPTS = 5;
    public static final int GCM_TAG_BITS = 128;
    public static final int GCM_IV_BYTES = 12;
    public static final String SHIFT_ALPHABET =
            "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final Path baseDir;
    private final Path vaultDir;
    private final Path headerFile;
    private final Path ownerKeyBackup;
    private final Path externalPepperFile;

    /**
     * In-memory representation of {@code vault_v2.header}.
     */
    public static final class VaultHeader {
        public final List<Path> targetPlainFiles = new ArrayList<>();
        public int shieldLevel = 0;
        public int failedAttempts = 0;
        public boolean hardLocked = false;
        public byte[] vaultSalt = new byte[16];
        public byte[] wrappedDek = new byte[0];
        public byte[] ownerPublicKeyBytes = new byte[0];
        public byte[] bloomHmacKey = new byte[32];
        public BitSet passwordBloomFilter = new BitSet(256);
        public final List<byte[]> challengePubKeys = new ArrayList<>();

        public void clearSensitiveState() {
            wipe(vaultSalt);
            wipe(wrappedDek);
            wipe(bloomHmacKey);
            wrappedDek = new byte[0];
            passwordBloomFilter.clear();
            challengePubKeys.clear();
            targetPlainFiles.clear();
            shieldLevel = 0;
            failedAttempts = 0;
            hardLocked = false;
        }
    }

    public VaultStorage() {
        this(resolveBaseDir(), resolveExternalPepperFile());
    }

    public VaultStorage(Path baseDir, Path externalPepperFile) {
        this.baseDir = baseDir;
        this.vaultDir = baseDir.resolve("v2");
        this.headerFile = vaultDir.resolve("vault_v2.header");
        this.ownerKeyBackup = baseDir.resolve("keys").resolve("owner_private_key_v2.txt");
        this.externalPepperFile = externalPepperFile;
    }

    public static Path resolveBaseDir() {
        String envHome = System.getenv("SMARTVAULT_HOME");
        if (envHome != null && !envHome.isBlank()) {
            return Path.of(envHome);
        }
        return Path.of(System.getProperty("user.home"), ".smartvault");
    }

    public static Path resolveExternalPepperFile() {
        return Path.of(System.getProperty("user.home"), ".smartvault_v2.pepper");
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
        return vaultDir.resolve("v2_item_" + index + ".vault");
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
     * Loads the external pepper from {@code SMARTVAULT_PEPPER} or the user-home
     * pepper file, generating and persisting one with {@code rw-------} permissions if absent.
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
                wipe(raw);
            }
        }
        byte[] freshPepper = new byte[32];
        SECURE_RANDOM.nextBytes(freshPepper);
        byte[] encoded = Base64.getEncoder().encode(freshPepper);
        try {
            atomicWrite(externalPepperFile, encoded);
            restrictFilePermissions(externalPepperFile);
        } finally {
            wipe(encoded);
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
            atomicWrite(ownerKeyBackup, encoded);
            restrictFilePermissions(ownerKeyBackup);
        } finally {
            wipe(encoded);
        }
    }

    /**
     * Atomically writes {@code header} in exact {@link OwnerResolverV2} binary order.
     */
    public void saveHeader(VaultHeader header) throws IOException {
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
            atomicWrite(headerFile, serialized);
            restrictFilePermissions(headerFile);
        } finally {
            wipe(serialized);
        }
    }

    /**
     * Reads {@code vault_v2.header} in exact {@link OwnerResolverV2} binary order.
     */
    public VaultHeader loadHeader() throws IOException {
        VaultHeader header = new VaultHeader();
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
        atomicWrite(slot, encryptedData);
        restrictFilePermissions(slot);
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
     * Removes {@code vault_v2.header} and any {@code v2_item_*.vault} or {@code .tmp} files
     * inside {@code vaultDir} so a fresh vault can be initialized cleanly.
     */
    public void deleteAllVaultFiles() throws IOException {
        Files.deleteIfExists(headerFile);
        Files.deleteIfExists(headerFile.resolveSibling(headerFile.getFileName().toString() + ".tmp"));
        if (Files.isDirectory(vaultDir)) {
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v2_item_*")) {
                for (Path p : stream) {
                    Files.deleteIfExists(p);
                }
            }
        }
    }

    /**
     * Writes data to a sibling {@code .tmp} file and atomically replaces {@code target}.
     */
    public static void atomicWrite(Path target, byte[] data) throws IOException {
        Path parent = target.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        Path tmp = target.resolveSibling(target.getFileName().toString() + ".tmp");
        try {
            Files.write(tmp, data);
            try {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException | UnsupportedOperationException ex) {
                Files.move(tmp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    /**
     * Applies POSIX {@code 600} ({@code rw-------}) permissions on Linux/macOS and fails
     * gracefully on Windows / non-POSIX filesystems.
     */
    public static void restrictFilePermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows / non-POSIX filesystem
        }
    }

    // --- CRYPTOGRAPHIC PRIMITIVES (V2 COMPATIBLE) ---

    public static SecretKey generateAes256Key() throws Exception {
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256, SECURE_RANDOM);
        return kg.generateKey();
    }

    public static void fillRandomBytes(byte[] target) {
        SECURE_RANDOM.nextBytes(target);
    }

    public static KeyPair generateX25519KeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        return kpg.generateKeyPair();
    }

    public static SecretKey deriveCoreKekWithPepper(char[] password, byte[] vaultSalt, byte[] appPepper)
            throws Exception {
        byte[] pwBytes = charsToUtf8Bytes(password);
        byte[] macBytes = null;
        byte[] b64Bytes = null;
        char[] pepperedChars = null;
        PBEKeySpec spec = null;
        SecretKey derived = null;
        byte[] rawKek = null;
        try {
            Mac preMac = Mac.getInstance("HmacSHA256");
            preMac.init(new SecretKeySpec(appPepper, "HmacSHA256"));
            macBytes = preMac.doFinal(pwBytes);
            b64Bytes = Base64.getEncoder().encode(macBytes);
            pepperedChars = new char[b64Bytes.length];
            for (int i = 0; i < b64Bytes.length; i++) {
                pepperedChars[i] = (char) (b64Bytes[i] & 0xFF);
            }
            spec = new PBEKeySpec(pepperedChars, vaultSalt, OWASP_PBKDF2_ITERATIONS, 256);
            wipe(pepperedChars);
            pepperedChars = null;

            SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            derived = skf.generateSecret(spec);
            rawKek = derived.getEncoded();
            return new SecretKeySpec(rawKek, "AES");
        } finally {
            wipe(pwBytes);
            wipe(macBytes);
            wipe(b64Bytes);
            wipe(pepperedChars);
            wipe(rawKek);
            if (spec != null) {
                spec.clearPassword();
            }
            tryDestroy(derived);
        }
    }

    public static SecretKey deriveFastHkdfLayerKey(
            byte[] vaultSalt, byte[] appPepper, int layerIndex, char shiftChar) throws Exception {
        byte[] prk = null;
        byte[] okm = null;
        try {
            Mac extract = Mac.getInstance("HmacSHA256");
            extract.init(new SecretKeySpec(vaultSalt, "HmacSHA256"));
            prk = extract.doFinal(appPepper);

            Mac expand = Mac.getInstance("HmacSHA256");
            expand.init(new SecretKeySpec(prk, "HmacSHA256"));
            byte[] info = ("SMARTVAULT_V2_HKDF_LAYER_" + layerIndex + "_" + shiftChar)
                    .getBytes(StandardCharsets.UTF_8);
            expand.update(info);
            expand.update((byte) 0x01);
            okm = expand.doFinal();
            return new SecretKeySpec(okm, "AES");
        } finally {
            wipe(prk);
            wipe(okm);
        }
    }

    public static BitSet computeBloomFilter(char[] input, byte[] bloomHmacKey) throws Exception {
        BitSet bits = new BitSet(256);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(bloomHmacKey, "HmacSHA256"));

        char[] padded = new char[input.length + 2];
        padded[0] = '^';
        System.arraycopy(input, 0, padded, 1, input.length);
        padded[padded.length - 1] = '$';
        char[] bigram = new char[2];
        try {
            for (int i = 0; i < padded.length - 1; i++) {
                bigram[0] = padded[i];
                bigram[1] = padded[i + 1];
                byte[] bigramBytes = charsToUtf8Bytes(bigram);
                byte[] posBytes = ("@" + (i / 2)).getBytes(StandardCharsets.UTF_8);
                try {
                    mac.update(bigramBytes);
                    mac.update(posBytes);
                    byte[] h = mac.doFinal();
                    bits.set(h[0] & 0xFF);
                    bits.set(h[1] & 0xFF);
                } finally {
                    wipe(bigramBytes);
                }
            }
            return bits;
        } finally {
            wipe(padded);
            wipe(bigram);
        }
    }

    public static double bloomSimilarity(BitSet passwordBloomFilter, char[] guess, byte[] bloomHmacKey)
            throws Exception {
        BitSet g = computeBloomFilter(guess, bloomHmacKey);
        return bloomSimilarity(passwordBloomFilter, g);
    }

    public static double bloomSimilarity(BitSet passwordBloomFilter, String guess, byte[] bloomHmacKey)
            throws Exception {
        char[] chars = guess.toCharArray();
        try {
            return bloomSimilarity(passwordBloomFilter, chars, bloomHmacKey);
        } finally {
            wipe(chars);
        }
    }

    private static double bloomSimilarity(BitSet passwordBloomFilter, BitSet guessFilter) {
        BitSet inter = (BitSet) passwordBloomFilter.clone();
        inter.and(guessFilter);
        int total = passwordBloomFilter.cardinality() + guessFilter.cardinality();
        return (total == 0) ? 0.0 : (2.0 * inter.cardinality()) / total;
    }

    public static byte[] aesGcmEncrypt(byte[] data, SecretKey key) throws Exception {
        byte[] iv = new byte[GCM_IV_BYTES];
        SECURE_RANDOM.nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ct = c.doFinal(data);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    public static byte[] aesGcmDecrypt(byte[] ivAndCt, SecretKey key) throws Exception {
        if (ivAndCt == null || ivAndCt.length < GCM_IV_BYTES + 16) {
            throw new IllegalArgumentException("Invalid AES-GCM ciphertext buffer");
        }
        byte[] iv = Arrays.copyOfRange(ivAndCt, 0, GCM_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(ivAndCt, GCM_IV_BYTES, ivAndCt.length);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return c.doFinal(ct);
    }

    public static char deriveShiftChar(PrivateKey priv, PublicKey pub) throws Exception {
        byte[] sharedSecret = null;
        byte[] digest = null;
        try {
            KeyAgreement ka = KeyAgreement.getInstance("X25519");
            ka.init(priv);
            ka.doPhase(pub, true);
            sharedSecret = ka.generateSecret();
            digest = MessageDigest.getInstance("SHA-256").digest(sharedSecret);
            return SHIFT_ALPHABET.charAt(Byte.toUnsignedInt(digest[0]) % SHIFT_ALPHABET.length());
        } finally {
            wipe(sharedSecret);
            wipe(digest);
        }
    }

    public static String computeShiftSuffix(byte[] ownerPrivPkcs8Bytes, List<byte[]> challengePubKeys)
            throws Exception {
        KeyFactory kf = KeyFactory.getInstance("X25519");
        PrivateKey ownerPriv = kf.generatePrivate(new PKCS8EncodedKeySpec(ownerPrivPkcs8Bytes));
        try {
            StringBuilder suffix = new StringBuilder(challengePubKeys.size());
            for (byte[] ephPubBytes : challengePubKeys) {
                PublicKey ephPub = kf.generatePublic(new X509EncodedKeySpec(ephPubBytes));
                suffix.append(deriveShiftChar(ownerPriv, ephPub));
            }
            return suffix.toString();
        } finally {
            tryDestroy(ownerPriv);
        }
    }

    /**
     * Generates an ephemeral X25519 keypair, derives a shift character via ECDH with the
     * owner's public key, wraps {@code header.wrappedDek} in a fresh HKDF layer, and updates
     * {@code header} in place.
     */
    public static void ratchetShieldLayer(VaultHeader header, byte[] appPepper) throws Exception {
        KeyPair ephKp = generateX25519KeyPair();
        SecretKey fastLayerKey = null;
        try {
            PublicKey ownerPub = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(header.ownerPublicKeyBytes));
            char shiftChar = deriveShiftChar(ephKp.getPrivate(), ownerPub);
            fastLayerKey = deriveFastHkdfLayerKey(header.vaultSalt, appPepper, header.shieldLevel, shiftChar);
            byte[] nextWrapped = aesGcmEncrypt(header.wrappedDek, fastLayerKey);
            wipe(header.wrappedDek);
            header.wrappedDek = nextWrapped;
            header.challengePubKeys.add(ephKp.getPublic().getEncoded());
            header.shieldLevel++;
        } finally {
            tryDestroy(ephKp.getPrivate());
            tryDestroy(fastLayerKey);
        }
    }

    // --- MEMORY & ENCODING UTILITIES ---

    public static byte[] decodeBase64Chars(char[] input) {
        int count = 0;
        for (char c : input) {
            if (!Character.isWhitespace(c)) {
                count++;
            }
        }
        byte[] ascii = new byte[count];
        int idx = 0;
        try {
            for (char c : input) {
                if (!Character.isWhitespace(c)) {
                    if (c > 0x7F) {
                        throw new IllegalArgumentException("Non-ASCII character in Base64 key");
                    }
                    ascii[idx++] = (byte) c;
                }
            }
            return Base64.getDecoder().decode(ascii);
        } finally {
            wipe(ascii);
        }
    }

    private static byte[] decodeBase64Trimmed(byte[] raw) {
        int start = 0;
        int end = raw.length;
        while (start < end && (raw[start] <= ' ')) start++;
        while (end > start && (raw[end - 1] <= ' ')) end--;
        byte[] slice = Arrays.copyOfRange(raw, start, end);
        try {
            return Base64.getDecoder().decode(slice);
        } finally {
            wipe(slice);
        }
    }

    public static byte[] charsToUtf8Bytes(char[] chars) {
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = new byte[bb.remaining()];
        bb.get(out);
        if (bb.hasArray()) {
            wipe(bb.array());
        }
        return out;
    }

    public static char[] trimChars(char[] chars) {
        if (chars == null) {
            return new char[0];
        }
        int start = 0;
        int end = chars.length;
        while (start < end && chars[start] <= ' ') start++;
        while (end > start && chars[end - 1] <= ' ') end--;
        return Arrays.copyOfRange(chars, start, end);
    }

    public static void wipe(byte[] buf) {
        if (buf != null) {
            Arrays.fill(buf, (byte) 0);
        }
    }

    public static void wipe(char[] buf) {
        if (buf != null) {
            Arrays.fill(buf, '\0');
        }
    }

    public static void tryDestroy(Destroyable obj) {
        if (obj != null) {
            try {
                obj.destroy();
            } catch (Exception ignored) {
                // Not all JCE key classes support Destroyable.destroy()
            }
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
