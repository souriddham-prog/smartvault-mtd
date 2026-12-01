package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Security and correctness self-test suite for SmartVault v3.1.0.
 */
public final class V31SecuritySelfTest {

    public static void main(String[] args) throws Exception {
        Path tempRoot = Files.createTempDirectory("smartvault-v31-selftest-");
        try {
            testKeyCommittingAead();
            testHoneyEncryptedManifestLeakage(tempRoot);
            testForwardSecureAuditLog(tempRoot);
            testZeroDataLossAndSvkeyRecovery(tempRoot);
            System.out.println("ALL V3.1.0 SECURITY TESTS: PASS");
        } finally {
            deleteTree(tempRoot);
        }
    }

    private static void testKeyCommittingAead() throws Exception {
        byte[] slotKey0 = new byte[32];
        byte[] slotKey1 = new byte[32];
        byte[] wrongKey = new byte[32];
        VaultStorage.fillRandomBytes(slotKey0);
        VaultStorage.fillRandomBytes(slotKey1);
        VaultStorage.fillRandomBytes(wrongKey);

        byte[] filenameHash0 = KeyCommittingAead.hashFilename(Path.of("secret_alpha.txt"));
        byte[] filenameHash1 = KeyCommittingAead.hashFilename(Path.of("secret_beta.json"));
        byte[] plaintext0 = "Classified v3.1.0 slot zero payload".getBytes(StandardCharsets.UTF_8);
        byte[] plaintext1 = "{\"slot\":1,\"classified\":true}".getBytes(StandardCharsets.UTF_8);

        KeyCommittingAead.SealedSlot sealed0 =
                KeyCommittingAead.encryptSlot(slotKey0, 0, filenameHash0, plaintext0);
        KeyCommittingAead.SealedSlot sealed1 =
                KeyCommittingAead.encryptSlot(slotKey1, 1, filenameHash1, plaintext1);

        byte[] extractedCommit = KeyCommittingAead.extractSlotCommitment(sealed0.envelope());
        if (!Arrays.equals(extractedCommit, sealed0.keyCommitment())) {
            throw new AssertionError("Extracted C_key did not match sealed commitment!");
        }

        byte[] recovered = KeyCommittingAead.decryptSlot(slotKey0, 0, filenameHash0, sealed0.envelope());
        if (!Arrays.equals(plaintext0, recovered)) {
            throw new AssertionError("Key-committing AEAD round-trip plaintext mismatch!");
        }

        boolean rejectedWrongKey = false;
        try {
            KeyCommittingAead.decryptSlot(wrongKey, 0, filenameHash0, sealed0.envelope());
        } catch (GeneralSecurityException expected) {
            rejectedWrongKey = true;
        }
        if (!rejectedWrongKey) {
            throw new AssertionError("Wrong key was NOT rejected by KeyCommittingAead!");
        }

        boolean rejectedSwappedSlot = false;
        try {
            KeyCommittingAead.decryptSlot(slotKey0, 1, filenameHash0, sealed0.envelope());
        } catch (GeneralSecurityException expected) {
            rejectedSwappedSlot = true;
        }
        if (!rejectedSwappedSlot) {
            throw new AssertionError("Swapped slotIndex was NOT rejected by KeyCommittingAead!");
        }

        int commitOffset = indexOfSubarray(sealed0.envelope(), sealed0.keyCommitment());
        if (commitOffset < 0) {
            throw new AssertionError("Could not locate C_key inside sealed slot envelope!");
        }
        byte[] tamperedEnvelope = Arrays.copyOf(sealed0.envelope(), sealed0.envelope().length);
        tamperedEnvelope[commitOffset] ^= 0x01;
        boolean rejectedTamperedCommit = false;
        try {
            KeyCommittingAead.decryptSlot(slotKey0, 0, filenameHash0, tamperedEnvelope);
        } catch (GeneralSecurityException expected) {
            rejectedTamperedCommit = true;
        }
        if (!rejectedTamperedCommit) {
            throw new AssertionError("Tampered C_key was NOT rejected before decryption!");
        }

        byte[] batchOriginal = KeyCommittingAead.computeBatchCommitment(
                List.of(sealed0.keyCommitment(), sealed1.keyCommitment()));
        byte[] batchSwapped = KeyCommittingAead.computeBatchCommitment(
                List.of(sealed1.keyCommitment(), sealed0.keyCommitment()));
        byte[] mutatedCommit1 = Arrays.copyOf(sealed1.keyCommitment(), sealed1.keyCommitment().length);
        mutatedCommit1[mutatedCommit1.length - 1] ^= 0x80;
        byte[] batchMutated = KeyCommittingAead.computeBatchCommitment(
                List.of(sealed0.keyCommitment(), mutatedCommit1));

        if (batchOriginal.length != 32
                || Arrays.equals(batchOriginal, batchSwapped)
                || Arrays.equals(batchOriginal, batchMutated)) {
            throw new AssertionError("Batch SHA3-256 commitment failed sensitivity checks!");
        }

        VaultStorage.wipe(slotKey0);
        VaultStorage.wipe(slotKey1);
        VaultStorage.wipe(wrongKey);
        System.out.println("[OK] KeyCommittingAead round-trip, wrong-key, swapped-slot, tampered C_key, and SHA3-256 batch tests passed.");
    }

    private static void testHoneyEncryptedManifestLeakage(Path tempRoot) throws Exception {
        Path v31Home = tempRoot.resolve("v31_manifest_test");
        VaultStorageV31 storage = new VaultStorageV31(v31Home, tempRoot.resolve(".pepper31_manifest"));
        storage.ensureDirectories();

        byte[] pepper = storage.loadOrInitExternalPepper(null);
        char[] realPass = "ManifestOwnerPass#31".toCharArray();

        Path secretFile = tempRoot.resolve("TOP_SECRET_MERGER_2026.pdf");
        byte[] payload = "Confidential merger memo payload".getBytes(StandardCharsets.UTF_8);
        Files.write(secretFile, payload);

        VaultStorageV31.VaultHeaderV31 header = new VaultStorageV31.VaultHeaderV31();
        header.vaultSalt = new byte[16];
        header.bloomHmacKey = new byte[32];
        VaultStorage.fillRandomBytes(header.vaultSalt);
        VaultStorage.fillRandomBytes(header.bloomHmacKey);
        header.auditGenesisHash = ForwardSecureAuditLog.computeGenesisHash(header.vaultSalt);
        header.slotCount = 1;

        byte[] masterSeed = new byte[VaultStorageV31.SEED_BYTES];
        VaultStorage.fillRandomBytes(masterSeed);

        byte[] slotCommit = storage.sealAndWriteSlot(masterSeed, 0, secretFile, payload, null);
        byte[] batchCommit = KeyCommittingAead.computeBatchCommitment(List.of(slotCommit));
        VaultStorageV31.VaultManifest manifest = new VaultStorageV31.VaultManifest(
                List.of(secretFile),
                List.of((long) payload.length),
                batchCommit
        );

        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(realPass, header.vaultSalt, pepper);
        header.ctrHoneyEnvelope = VaultStorageV3.wrapCtrEnvelope(masterSeed, kek);
        header.encryptedManifest = VaultStorageV31.wrapManifest(manifest, kek);
        header.dekCommitment = VaultStorageV3.computeSeedCommitment(masterSeed, pepper);
        header.passwordBloomFilter = VaultStorage.computeBloomFilter(realPass, header.bloomHmacKey);

        KeyPair kp = VaultStorage.generateX25519KeyPair();
        header.ownerPublicKeyBytes = kp.getPublic().getEncoded();
        storage.saveHeader(header, null);

        byte[] rawHeaderBytes = Files.readAllBytes(storage.getHeaderFile());
        if (rawHeaderBytes.length < VaultStorageV31.MANIFEST_BLOCK_BYTES) {
            throw new AssertionError("Encrypted header was not padded to at least 8192 bytes!");
        }
        String rawUtf8Lower = new String(rawHeaderBytes, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        String rawIsoLower = new String(rawHeaderBytes, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
        String rawUtf16LeLower = new String(rawHeaderBytes, StandardCharsets.UTF_16LE).toLowerCase(Locale.ROOT);
        if (rawUtf8Lower.contains("top_secret_merger_2026")
                || rawIsoLower.contains("top_secret_merger_2026")
                || rawUtf16LeLower.contains("top_secret_merger_2026")
                || containsSubarray(rawHeaderBytes, "TOP_SECRET_MERGER_2026".getBytes(StandardCharsets.UTF_8))) {
            throw new AssertionError("Plaintext filename leaked inside vault_v31.header!");
        }

        VaultStorageV31.VaultHeaderV31 reloaded = storage.loadHeader();
        VaultStorageV31.UnwrappedState realUnwrapped = VaultStorageV31.unwrapVault(reloaded, realPass, pepper);
        VaultStorageV31.VaultManifest parsed = VaultStorageV31.parseManifest(realUnwrapped.candidateManifestBytes());
        storage.verifyBatchCommitments(parsed);
        if (!parsed.targetPlainFiles().get(0).getFileName().toString().equals("TOP_SECRET_MERGER_2026.pdf")) {
            throw new AssertionError("Unwrapped manifest did not restore real filename!");
        }
        realUnwrapped.wipe();

        char[] wrongPass = "AttackerManifestGuess!".toCharArray();
        VaultStorageV31.UnwrappedState wrongUnwrapped = VaultStorageV31.unwrapVault(reloaded, wrongPass, pepper);
        List<String> decoyNames = VaultStorageV31.synthesizePlausibleFilenames(
                wrongUnwrapped.candidateSeed(), wrongUnwrapped.candidateManifestBytes(), reloaded.slotCount);
        if (decoyNames.size() != 1 || decoyNames.get(0).contains("TOP_SECRET_MERGER_2026")) {
            throw new AssertionError("Wrong password leaked or failed to synthesize plausible decoy name!");
        }
        wrongUnwrapped.wipe();

        VaultStorage.wipe(realPass);
        VaultStorage.wipe(wrongPass);
        VaultStorage.wipe(masterSeed);
        VaultStorage.wipe(pepper);
        VaultStorage.tryDestroy(kek);
        System.out.println("[OK] Honey-encrypted fixed-size manifest hid TOP_SECRET_MERGER_2026 completely from vault_v31.header.");
    }

    private static void testForwardSecureAuditLog(Path tempRoot) throws Exception {
        Path auditDir = tempRoot.resolve("audit_test");
        Files.createDirectories(auditDir);
        Path logFile = auditDir.resolve("audit_chain.log");
        Path keyFile = auditDir.resolve(".audit_chain.key");

        byte[] salt = new byte[16];
        VaultStorage.fillRandomBytes(salt);
        byte[] genesisHash = ForwardSecureAuditLog.computeGenesisHash(salt);
        ForwardSecureAuditLog.initChainKey(keyFile, null);

        Set<String> observedChainKeyDigests = new HashSet<>();
        byte[] initialKey = Files.readAllBytes(keyFile);
        if (initialKey.length != 32) {
            throw new AssertionError("Expected 32-byte audit chain key, got " + initialKey.length);
        }
        observedChainKeyDigests.add(sha256Hex(initialKey));
        VaultStorage.wipe(initialKey);

        for (int i = 0; i < 5; i++) {
            char[] guess = ("AttackerGuess#" + i).toCharArray();
            ForwardSecureAuditLog.appendEntry(
                    logFile,
                    keyFile,
                    genesisHash,
                    "tok-v31-" + i,
                    i % 2,
                    i % 2 == 0 ? "CREDENTIAL_TWEAKING" : "PROBING_PATTERN",
                    i + 1,
                    guess,
                    "https://telemetry-gateway.internal/v1/hooks/sv3-audit-" + i,
                    null
            );
            byte[] rotatedKey = Files.readAllBytes(keyFile);
            if (rotatedKey.length != 32 || !observedChainKeyDigests.add(sha256Hex(rotatedKey))) {
                throw new AssertionError("Chain key did not ratchet to a unique 32-byte key at step " + i);
            }
            VaultStorage.wipe(rotatedKey);
            VaultStorage.wipe(guess);
        }

        ForwardSecureAuditLog.VerificationResult intactResult =
                ForwardSecureAuditLog.verifyChain(logFile, genesisHash);
        if (!intactResult.intact()
                || !"INTACT".equals(intactResult.status())
                || intactResult.entriesVerified() != 5) {
            throw new AssertionError("Expected INTACT chain with 5 entries, got: " + intactResult);
        }

        List<String> intactLines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
        if (intactLines.size() != 5) {
            throw new AssertionError("Expected 5 audit log lines, found " + intactLines.size());
        }

        // Flip 1 character in entry #2 (seq=1)
        List<String> singleCharTampered = new ArrayList<>(intactLines);
        String line2 = singleCharTampered.get(1);
        int lastIdx = line2.length() - 1;
        char origChar = line2.charAt(lastIdx);
        char flippedChar = (origChar == 'X') ? 'Y' : 'X';
        singleCharTampered.set(1, line2.substring(0, lastIdx) + flippedChar);
        Files.write(logFile, singleCharTampered, StandardCharsets.UTF_8);

        ForwardSecureAuditLog.VerificationResult tamperResult =
                ForwardSecureAuditLog.verifyChain(logFile, genesisHash);
        if (tamperResult.intact() || !"TAMPERED".equals(tamperResult.status())) {
            throw new AssertionError("1-char tamper in entry #2 was NOT flagged TAMPERED: " + tamperResult);
        }

        // Restore intact 5-entry log and delete entry #3 (seq=2)
        Files.write(logFile, intactLines, StandardCharsets.UTF_8);
        ForwardSecureAuditLog.VerificationResult restoredResult =
                ForwardSecureAuditLog.verifyChain(logFile, genesisHash);
        if (!restoredResult.intact()) {
            throw new AssertionError("Restored intact audit log failed check: " + restoredResult);
        }

        List<String> deletedEntry3 = new ArrayList<>(intactLines);
        deletedEntry3.remove(2);
        Files.write(logFile, deletedEntry3, StandardCharsets.UTF_8);

        ForwardSecureAuditLog.VerificationResult deletedResult =
                ForwardSecureAuditLog.verifyChain(logFile, genesisHash);
        if (deletedResult.intact() || !"TAMPERED".equals(deletedResult.status())) {
            throw new AssertionError("Mid-chain deletion of entry #3 was NOT flagged TAMPERED: " + deletedResult);
        }

        System.out.println("[OK] ForwardSecureAuditLog 5-entry INTACT check, 6 ratcheted key states, 1-char tamper, and mid-chain deletion detection passed.");
    }

    private static void testZeroDataLossAndSvkeyRecovery(Path tempRoot) throws Exception {
        Path v31Home = tempRoot.resolve("v31_home");
        VaultStorageV31 storage = new VaultStorageV31(v31Home, tempRoot.resolve(".pepper31"));
        storage.ensureDirectories();

        byte[] pepper = storage.loadOrInitExternalPepper(null);
        char[] basePass = "OwnerSecret!31".toCharArray();
        char[] recoveryPass = "SeparateSvkeyPass#31".toCharArray();

        byte[] realBytes1 = new byte[1337];
        Arrays.fill(realBytes1, (byte) 'V');
        byte[] realBytes2 = "{\"v31\":true,\"amount\":9191}".getBytes(StandardCharsets.UTF_8);

        Path f1 = tempRoot.resolve("classified_brief.txt");
        Path f2 = tempRoot.resolve("treasury_keys.json");
        Files.write(f1, realBytes1);
        Files.write(f2, realBytes2);

        VaultStorageV31.VaultHeaderV31 header = new VaultStorageV31.VaultHeaderV31();
        header.vaultSalt = new byte[16];
        header.bloomHmacKey = new byte[32];
        VaultStorage.fillRandomBytes(header.vaultSalt);
        VaultStorage.fillRandomBytes(header.bloomHmacKey);
        header.auditGenesisHash = ForwardSecureAuditLog.computeGenesisHash(header.vaultSalt);
        header.slotCount = 2;

        byte[] masterSeed = new byte[VaultStorageV31.SEED_BYTES];
        VaultStorage.fillRandomBytes(masterSeed);

        byte[] commit0 = storage.sealAndWriteSlot(masterSeed, 0, f1, realBytes1, null);
        byte[] commit1 = storage.sealAndWriteSlot(masterSeed, 1, f2, realBytes2, null);
        byte[] batchCommitment = KeyCommittingAead.computeBatchCommitment(List.of(commit0, commit1));
        VaultStorageV31.VaultManifest manifest = new VaultStorageV31.VaultManifest(
                List.of(f1, f2),
                List.of((long) realBytes1.length, (long) realBytes2.length),
                batchCommitment
        );
        Files.deleteIfExists(f1);
        Files.deleteIfExists(f2);

        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(basePass, header.vaultSalt, pepper);
        header.ctrHoneyEnvelope = VaultStorageV3.wrapCtrEnvelope(masterSeed, kek);
        header.encryptedManifest = VaultStorageV31.wrapManifest(manifest, kek);
        header.dekCommitment = VaultStorageV3.computeSeedCommitment(masterSeed, pepper);
        header.passwordBloomFilter = VaultStorage.computeBloomFilter(basePass, header.bloomHmacKey);

        KeyPair kp = VaultStorage.generateX25519KeyPair();
        header.ownerPublicKeyBytes = kp.getPublic().getEncoded();
        storage.saveOwnerEncryptedKey(kp.getPrivate().getEncoded(), recoveryPass, null);
        storage.saveHeader(header, null);

        byte[] slot0HashBefore = sha256File(storage.getSlotPath(0));
        byte[] slot1HashBefore = sha256File(storage.getSlotPath(1));

        // Wrong-password Honey Session
        char[] badGuess = "Spring2025!".toCharArray();
        VaultStorageV31.UnwrappedState decoyUnwrapped = VaultStorageV31.unwrapVault(header, badGuess, pepper);
        if (VaultStorageV31.verifyMasterSeed(decoyUnwrapped.candidateSeed(), header, pepper)) {
            throw new AssertionError("Wrong password unexpectedly verified master seed!");
        }
        VaultStorageV31.ratchetCtrShieldLayer(header, pepper);
        storage.saveHeader(header, null);

        List<Path> sessionPaths = storage.materializeHoneySession(
                header, decoyUnwrapped, "CREDENTIAL_TWEAKING", badGuess, true);
        if (sessionPaths.size() != 2
                || Files.size(sessionPaths.get(0)) != realBytes1.length
                || Files.size(sessionPaths.get(1)) != realBytes2.length) {
            throw new AssertionError("Honey session file count/sizes did not match real slot plaintext sizes!");
        }
        for (Path decoyPath : sessionPaths) {
            String decoyName = decoyPath.getFileName().toString();
            if ("classified_brief.txt".equals(decoyName) || "treasury_keys.json".equals(decoyName)) {
                throw new AssertionError("Honey session exposed real filename: " + decoyName);
            }
        }
        decoyUnwrapped.wipe();
        storage.cleanupSessionFiles();

        if (!Arrays.equals(slot0HashBefore, sha256File(storage.getSlotPath(0)))
                || !Arrays.equals(slot1HashBefore, sha256File(storage.getSlotPath(1)))) {
            throw new AssertionError("Real .vault ciphertexts altered during deception session!");
        }

        // Recover via real password + .svkey + X25519 shift suffix
        VaultStorageV31.VaultHeaderV31 reloaded = storage.loadHeader();
        byte[] privBytes = EncryptedKeyStore.loadDecryptedKey(storage.getOwnerKeyFile(), recoveryPass);
        String suffix = VaultStorage.computeShiftSuffix(privBytes, reloaded.challengePubKeys);

        char[] fullPass = (new String(basePass) + suffix).toCharArray();
        VaultStorageV31.UnwrappedState recoveredState = VaultStorageV31.unwrapVault(reloaded, fullPass, pepper);
        if (!VaultStorageV31.verifyMasterSeed(recoveredState.candidateSeed(), reloaded, pepper)) {
            throw new AssertionError("Master seed commitment verification failed after X25519 recovery!");
        }
        VaultStorageV31.VaultManifest recoveredManifest =
                VaultStorageV31.parseManifest(recoveredState.candidateManifestBytes());
        storage.verifyBatchCommitments(recoveredManifest);

        byte[] dec1 = storage.readAndVerifySlot(
                recoveredState.candidateSeed(), 0, recoveredManifest.targetPlainFiles().get(0));
        byte[] dec2 = storage.readAndVerifySlot(
                recoveredState.candidateSeed(), 1, recoveredManifest.targetPlainFiles().get(1));
        if (!Arrays.equals(realBytes1, dec1) || !Arrays.equals(realBytes2, dec2)) {
            throw new AssertionError("Recovered plaintext mismatch after .svkey X25519 recovery!");
        }

        ForwardSecureAuditLog.VerificationResult auditRes =
                ForwardSecureAuditLog.verifyChain(storage.getAuditLogFile(), reloaded.auditGenesisHash);
        if (!auditRes.intact() || auditRes.entriesVerified() < 1) {
            throw new AssertionError("Post-deception audit chain check failed: " + auditRes);
        }

        recoveredState.wipe();
        VaultStorage.wipe(privBytes);
        VaultStorage.wipe(fullPass);
        VaultStorage.wipe(badGuess);
        VaultStorage.wipe(basePass);
        VaultStorage.wipe(recoveryPass);
        VaultStorage.wipe(masterSeed);
        VaultStorage.wipe(pepper);
        VaultStorage.tryDestroy(kek);
        System.out.println("[OK] Zero data loss, Honey Session isolation, and X25519 .svkey recovery verified (suffix=" + suffix + ").");
    }

    private static int indexOfSubarray(byte[] haystack, byte[] needle) {
        if (needle.length == 0 || haystack.length < needle.length) {
            return -1;
        }
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static boolean containsSubarray(byte[] haystack, byte[] needle) {
        return indexOfSubarray(haystack, needle) >= 0;
    }

    private static byte[] sha256File(Path path) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static void deleteTree(Path root) {
        if (root == null || !Files.exists(root)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(root)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }
}
