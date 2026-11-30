package com.smartvault.v2;

import javax.crypto.AEADBadTagException;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Self-test suite for SmartVault v2.3.0 validating:
 * <ol>
 *   <li>{@link EncryptedKeyStore} Argon2id + AES-256-GCM round-trip, wrong passphrase
 *       rejection ({@link AEADBadTagException}), and ciphertext tamper detection.</li>
 *   <li>{@link HoneyVaultEngine} deterministic decoy generation, password diversity,
 *       format validity ({@code .txt}, {@code .csv}, {@code .json}), and SHA-256 audit logging.</li>
 *   <li>Zero data loss across a simulated Honey Session (real {@code .vault} slots and
 *       {@code vault_v23.header} remain untouched and recoverable with the real password +
 *       {@code .svkey} key).</li>
 * </ol>
 */
public final class V23SecuritySelfTest {

    public static void main(String[] args) throws Exception {
        Path tempRoot = Files.createTempDirectory("smartvault-v23-selftest-");
        try {
            testEncryptedKeyStore(tempRoot);
            testHoneyVaultEngine(tempRoot);
            testZeroDataLossHoneySession(tempRoot);
            System.out.println("ALL V2.3.0 SECURITY TESTS: PASS");
        } finally {
            deleteTree(tempRoot);
        }
    }

    private static void testEncryptedKeyStore(Path tempRoot) throws Exception {
        KeyPair kp = VaultStorage.generateX25519KeyPair();
        byte[] origPriv = kp.getPrivate().getEncoded();
        Path svkey = tempRoot.resolve("keys").resolve("owner_private_key_v23.svkey");
        char[] goodPass = "Recovery#Vault2026".toCharArray();
        char[] wrongPass = "WrongRecoveryPass99".toCharArray();

        List<String> warnings = new ArrayList<>();
        EncryptedKeyStore.saveEncryptedKey(svkey, origPriv, goodPass, warnings::add);
        if (!warnings.isEmpty()) {
            throw new AssertionError("Unexpected permission warning: " + warnings);
        }
        if (!EncryptedKeyStore.isEncryptedKeyFile(svkey)) {
            throw new AssertionError("Missing SVKEY23 magic header in " + svkey);
        }

        // 1a. Right passphrase succeeds byte-for-byte
        byte[] decrypted = EncryptedKeyStore.loadDecryptedKey(svkey, goodPass);
        if (!Arrays.equals(origPriv, decrypted)) {
            throw new AssertionError("Decrypted X25519 private key mismatch!");
        }
        VaultStorage.wipe(decrypted);

        // 1b. Wrong passphrase throws AEADBadTagException
        boolean failedWrongPass = false;
        try {
            EncryptedKeyStore.loadDecryptedKey(svkey, wrongPass);
        } catch (AEADBadTagException expected) {
            failedWrongPass = true;
        }
        if (!failedWrongPass) {
            throw new AssertionError("Expected AEADBadTagException on wrong Recovery Passphrase!");
        }

        // 1c. Single ciphertext byte tamper throws AEADBadTagException
        Path tampered = tempRoot.resolve("keys").resolve("tampered.svkey");
        byte[] raw = Files.readAllBytes(svkey);
        raw[EncryptedKeyStore.HEADER_BYTES + 2] ^= 0x01;
        Files.write(tampered, raw);

        boolean failedTamper = false;
        try {
            EncryptedKeyStore.loadDecryptedKey(tampered, goodPass);
        } catch (AEADBadTagException expected) {
            failedTamper = true;
        }
        if (!failedTamper) {
            throw new AssertionError("Expected AEADBadTagException on tampered ciphertext byte!");
        }

        VaultStorage.wipe(goodPass);
        VaultStorage.wipe(wrongPass);
        VaultStorage.wipe(origPriv);
        System.out.println("[OK] EncryptedKeyStore round-trip, wrong-passphrase, tamper & ACL checks passed.");
    }

    private static void testHoneyVaultEngine(Path tempRoot) throws Exception {
        byte[] salt = new byte[16];
        VaultStorage.fillRandomBytes(salt);

        char[] wrong1 = "falcon123".toCharArray();
        char[] wrong2 = "falcon124".toCharArray();

        Path txtPath = Path.of("meeting_notes.txt");
        Path csvPath = Path.of("quarterly_ledger.csv");
        Path jsonPath = Path.of("service_config.json");

        // 2a. Determinism: same wrong password -> identical decoys
        byte[] txtA1 = HoneyVaultEngine.generateDecoyContent(txtPath, salt, wrong1, 0);
        byte[] txtA2 = HoneyVaultEngine.generateDecoyContent(txtPath, salt, wrong1, 0);
        if (!Arrays.equals(txtA1, txtA2)) {
            throw new AssertionError("HoneyVaultEngine .txt output was not deterministic!");
        }

        byte[] csvA1 = HoneyVaultEngine.generateDecoyContent(csvPath, salt, wrong1, 1);
        byte[] csvA2 = HoneyVaultEngine.generateDecoyContent(csvPath, salt, wrong1, 1);
        if (!Arrays.equals(csvA1, csvA2)) {
            throw new AssertionError("HoneyVaultEngine .csv output was not deterministic!");
        }

        byte[] jsonA1 = HoneyVaultEngine.generateDecoyContent(jsonPath, salt, wrong1, 2);
        byte[] jsonA2 = HoneyVaultEngine.generateDecoyContent(jsonPath, salt, wrong1, 2);
        if (!Arrays.equals(jsonA1, jsonA2)) {
            throw new AssertionError("HoneyVaultEngine .json output was not deterministic!");
        }

        // 2b. Diversity: different wrong passwords -> distinct decoys
        byte[] txtB = HoneyVaultEngine.generateDecoyContent(txtPath, salt, wrong2, 0);
        byte[] csvB = HoneyVaultEngine.generateDecoyContent(csvPath, salt, wrong2, 1);
        byte[] jsonB = HoneyVaultEngine.generateDecoyContent(jsonPath, salt, wrong2, 2);
        if (Arrays.equals(txtA1, txtB) || Arrays.equals(csvA1, csvB) || Arrays.equals(jsonA1, jsonB)) {
            throw new AssertionError("Different wrong passwords produced identical decoy content!");
        }

        // 2c. Format validation (.txt, .csv, .json)
        String txtStr = new String(txtA1, StandardCharsets.UTF_8);
        if (txtStr.isBlank() || txtStr.length() < 40) {
            throw new AssertionError("Decoy .txt content is unexpectedly short/blank");
        }

        String csvStr = new String(csvA1, StandardCharsets.UTF_8);
        String[] csvLines = csvStr.trim().split("\\R");
        if (csvLines.length < 5 || csvLines[0].split(",").length != 6) {
            throw new AssertionError("Decoy .csv format invalid: " + csvStr);
        }
        for (String row : csvLines) {
            if (row.split(",").length != 6) {
                throw new AssertionError("Inconsistent .csv column count in row: " + row);
            }
        }

        String jsonStr = new String(jsonA1, StandardCharsets.UTF_8).trim();
        if (!jsonStr.startsWith("{") || !jsonStr.endsWith("}")
                || !jsonStr.contains("\"service\":") || !jsonStr.contains("\"telemetry\":")) {
            throw new AssertionError("Decoy .json format invalid: " + jsonStr);
        }

        // 2d. Audit log checks (records SHA-256 fingerprint, never plaintext guess)
        Path auditLog = tempRoot.resolve("v23").resolve("honey_audit.log");
        String sessionId = HoneyVaultEngine.deriveSessionId(salt, wrong1);
        HoneyVaultEngine.appendAuditLog(auditLog, "AUTOMATED_CRACKER", 1, wrong1, sessionId, null);
        String logContent = Files.readString(auditLog, StandardCharsets.UTF_8);
        if (logContent.contains("falcon123") || !logContent.contains("guess_sha256=")) {
            throw new AssertionError("Audit log leaked plaintext or omitted SHA-256 hash!");
        }

        VaultStorage.wipe(wrong1);
        VaultStorage.wipe(wrong2);
        System.out.println("[OK] HoneyVaultEngine determinism, diversity, format & audit checks passed.");
    }

    private static void testZeroDataLossHoneySession(Path tempRoot) throws Exception {
        Path vaultBase = tempRoot.resolve("vault_home");
        VaultStorageV23 storage = new VaultStorageV23(vaultBase, tempRoot.resolve(".pepper23"));
        storage.ensureDirectories();

        byte[] pepper = storage.loadOrInitExternalPepper(null);
        char[] basePass = "RealBase#99".toCharArray();
        char[] recoveryPass = "SeparateRecovery#2026".toCharArray();

        Path plain1 = tempRoot.resolve("secrets.txt");
        Path plain2 = tempRoot.resolve("budget.csv");
        byte[] realData1 = "Real secret project blueprint v2.3".getBytes(StandardCharsets.UTF_8);
        byte[] realData2 = "id,amount\n1,9999.00\n".getBytes(StandardCharsets.UTF_8);
        Files.write(plain1, realData1);
        Files.write(plain2, realData2);

        VaultStorage.VaultHeader header = new VaultStorage.VaultHeader();
        VaultStorage.fillRandomBytes(header.vaultSalt);
        VaultStorage.fillRandomBytes(header.bloomHmacKey);
        header.targetPlainFiles.add(plain1);
        header.targetPlainFiles.add(plain2);

        SecretKey dek = VaultStorage.generateAes256Key();
        storage.writeSlot(0, VaultStorage.aesGcmEncrypt(realData1, dek), null);
        storage.writeSlot(1, VaultStorage.aesGcmEncrypt(realData2, dek), null);
        Files.deleteIfExists(plain1);
        Files.deleteIfExists(plain2);

        SecretKey coreKek = VaultStorageV23.deriveCoreKekWithPepper(basePass, header.vaultSalt, pepper);
        header.wrappedDek = VaultStorage.aesGcmEncrypt(dek.getEncoded(), coreKek);
        header.passwordBloomFilter = VaultStorage.computeBloomFilter(basePass, header.bloomHmacKey);

        KeyPair ownerKp = VaultStorage.generateX25519KeyPair();
        header.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();
        storage.saveOwnerEncryptedKey(ownerKp.getPrivate().getEncoded(), recoveryPass, null);
        storage.saveHeader(header, null);

        // Record SHA-256 of encrypted slots before Honey Session
        byte[] slot0Before = sha256File(storage.getSlotPath(0));
        byte[] slot1Before = sha256File(storage.getSlotPath(1));

        // Simulate Honey Session trigger (ratchet shield + materialize decoys + cleanup)
        char[] attackerGuess = "password123".toCharArray();
        VaultStorage.ratchetShieldLayer(header, pepper);
        storage.saveHeader(header, null);
        List<Path> decoys = storage.materializeDecoys(header, attackerGuess);
        if (decoys.size() != 2 || !Files.exists(decoys.get(0)) || !Files.exists(decoys.get(1))) {
            throw new AssertionError("Decoy files were not materialized into decoy_session/");
        }
        storage.cleanupDecoySession();

        // Confirm real encrypted slots are byte-for-byte untouched
        if (!Arrays.equals(slot0Before, sha256File(storage.getSlotPath(0)))
                || !Arrays.equals(slot1Before, sha256File(storage.getSlotPath(1)))) {
            throw new AssertionError("Real encrypted .vault slots were altered during Honey Session!");
        }
        if (!storage.areAllRealSlotsIntact(header)) {
            throw new AssertionError("Real vault slots reported non-intact after Honey Session!");
        }

        // Recover via EncryptedKeyStore + OwnerResolverV2 header compatibility & decrypt real files
        VaultStorage.VaultHeader reloaded = storage.loadHeader();
        byte[] recoveredPriv = EncryptedKeyStore.loadDecryptedKey(storage.getOwnerKeyFile(), recoveryPass);
        String suffix = VaultStorage.computeShiftSuffix(recoveredPriv, reloaded.challengePubKeys);

        // Verify OwnerResolverV2 can also read vault_v23.header cleanly
        String b64Priv = java.util.Base64.getEncoder().encodeToString(recoveredPriv);
        PrintStream origOut = System.out;
        java.io.InputStream origIn = System.in;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setIn(new ByteArrayInputStream((b64Priv + "\n").getBytes(StandardCharsets.UTF_8)));
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            OwnerResolverV2.main(new String[]{storage.getHeaderFile().toString()});
        } finally {
            System.setOut(origOut);
            System.setIn(origIn);
        }
        if (!captured.toString(StandardCharsets.UTF_8)
                .contains("Append this suffix to your V2 Base Password: " + suffix)) {
            throw new AssertionError("OwnerResolverV2 failed on vault_v23.header!");
        }

        SecretKey layerKey = VaultStorage.deriveFastHkdfLayerKey(
                reloaded.vaultSalt, pepper, 0, suffix.charAt(0));
        byte[] inner = VaultStorage.aesGcmDecrypt(reloaded.wrappedDek, layerKey);
        SecretKey checkKek = VaultStorageV23.deriveCoreKekWithPepper(basePass, reloaded.vaultSalt, pepper);
        SecretKey unwrappedDek = new SecretKeySpec(VaultStorage.aesGcmDecrypt(inner, checkKek), "AES");

        byte[] restored1 = VaultStorage.aesGcmDecrypt(storage.readSlot(0), unwrappedDek);
        byte[] restored2 = VaultStorage.aesGcmDecrypt(storage.readSlot(1), unwrappedDek);
        if (!Arrays.equals(realData1, restored1) || !Arrays.equals(realData2, restored2)) {
            throw new AssertionError("Real data mismatch after Honey Session recovery!");
        }

        VaultStorage.wipe(recoveredPriv);
        VaultStorage.wipe(basePass);
        VaultStorage.wipe(recoveryPass);
        VaultStorage.wipe(attackerGuess);
        System.out.println("[OK] Zero data loss & OwnerResolverV2 recovery verified (suffix=" + suffix + ").");
    }

    private static byte[] sha256File(Path path) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
    }

    private static void deleteTree(Path root) throws Exception {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            List<Path> paths = walk.sorted(Comparator.reverseOrder()).toList();
            for (Path p : paths) {
                Files.deleteIfExists(p);
            }
        }
    }
}
