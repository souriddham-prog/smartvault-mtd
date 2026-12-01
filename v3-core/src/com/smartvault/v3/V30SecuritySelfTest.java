package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Comprehensive security and correctness self-test for SmartVault v3.0.0.
 */
public final class V30SecuritySelfTest {

    public static void main(String[] args) throws Exception {
        Path tempRoot = Files.createTempDirectory("smartvault-v30-selftest-");
        try {
            testOfflineOracleResistance(tempRoot);
            testExactByteSizeMatching();
            testCanaryInjection(tempRoot);
            testCredentialTweakDetection(tempRoot);
            testZeroDataLossAndRecovery(tempRoot);
            System.out.println("ALL V3.0.0 SECURITY TESTS: PASS");
        } finally {
            deleteTree(tempRoot);
        }
    }

    private static void testOfflineOracleResistance(Path tempRoot) throws Exception {
        byte[] pepper = new byte[32];
        VaultStorage.fillRandomBytes(pepper);

        VaultStorageV3.VaultHeaderV3 header = new VaultStorageV3.VaultHeaderV3();
        VaultStorage.fillRandomBytes(header.vaultSalt);
        byte[] realSeed = new byte[VaultStorageV3.SEED_BYTES];
        VaultStorage.fillRandomBytes(realSeed);

        char[] realPass = "TrueOwnerPass#30".toCharArray();
        SecretKey realKek = VaultStorageV3.deriveCoreKekWithPepper(realPass, header.vaultSalt, pepper);
        header.ctrHoneyEnvelope = VaultStorageV3.wrapCtrEnvelope(realSeed, realKek);
        header.dekCommitment = VaultStorageV3.computeSeedCommitment(realSeed, pepper);

        Set<String> seenOutputs = new HashSet<>();
        for (int i = 0; i < 10; i++) {
            char[] wrongGuess = ("WrongGuess_" + i + "_Pass!").toCharArray();
            byte[] candSeed = VaultStorageV3.unwrapCtrEnvelope(header, wrongGuess, pepper);
            if (VaultStorageV3.verifyMasterSeed(candSeed, header, pepper)) {
                throw new AssertionError("Wrong password unexpectedly matched master seed commitment!");
            }
            String token = CanaryTokenInjector.deriveTokenId(header.vaultSalt, candSeed, 0);
            byte[] decoy = HoneyDteCodec.generateExactSizeDecoy(
                    candSeed,
                    tempRoot.resolve("notes.txt"),
                    1337,
                    0,
                    CanaryTokenInjector.buildCanaryUrl(token));
            if (decoy.length != 1337) {
                throw new AssertionError("Expected 1337 bytes, got " + decoy.length);
            }
            String hexDigest = toHex(MessageDigest.getInstance("SHA-256").digest(decoy));
            if (!seenOutputs.add(hexDigest)) {
                throw new AssertionError("Two distinct wrong passwords produced identical decoys!");
            }
            VaultStorage.wipe(wrongGuess);
            VaultStorage.wipe(candSeed);
        }

        VaultStorage.wipe(realPass);
        VaultStorage.wipe(realSeed);
        VaultStorage.tryDestroy(realKek);
        System.out.println("[OK] Offline AES-CTR oracle resistance passed (10 wrong passwords, 0 exceptions, 10 distinct decoys).");
    }

    private static void testExactByteSizeMatching() throws Exception {
        byte[] seed = new byte[VaultStorageV3.SEED_BYTES];
        VaultStorage.fillRandomBytes(seed);

        int[] sizes = {1337, 4099};
        String[] extensions = {"txt", "json", "csv", "pdf", "png"};
        String canaryUrl = "https://telemetry-gateway.internal/v1/hooks/sv3-exactsize001";

        for (int targetSize : sizes) {
            for (String ext : extensions) {
                Path p = Path.of("artifact." + ext);
                byte[] out = HoneyDteCodec.generateExactSizeDecoy(seed, p, targetSize, 0, canaryUrl);
                if (out.length != targetSize) {
                    throw new AssertionError("Size mismatch for ." + ext
                            + ": expected " + targetSize + ", got " + out.length);
                }
                if ("json".equals(ext)) {
                    String s = new String(out, StandardCharsets.UTF_8).trim();
                    if (!s.startsWith("{") || !s.endsWith("}")) {
                        throw new AssertionError("Invalid JSON decoy boundaries for size " + targetSize);
                    }
                } else if ("pdf".equals(ext)) {
                    String s = new String(out, StandardCharsets.US_ASCII);
                    if (!s.startsWith("%PDF-1.4") || !s.endsWith("%%EOF\n")) {
                        throw new AssertionError("Invalid PDF decoy markers for size " + targetSize);
                    }
                } else if ("png".equals(ext)) {
                    byte[] sig = new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
                    if (!Arrays.equals(sig, Arrays.copyOf(out, 8))) {
                        throw new AssertionError("Invalid PNG header signature for size " + targetSize);
                    }
                } else if ("csv".equals(ext)) {
                    String s = new String(out, StandardCharsets.UTF_8);
                    if (!s.startsWith("record_id,date,") || s.indexOf('\n') < 0) {
                        throw new AssertionError("Invalid CSV decoy header for size " + targetSize);
                    }
                }
            }
        }
        VaultStorage.wipe(seed);
        System.out.println("[OK] Exact byte-size matching passed for .txt, .json, .csv, .pdf, .png (1,337 & 4,099 bytes).");
    }

    private static void testCanaryInjection(Path tempRoot) throws Exception {
        byte[] salt = new byte[16];
        byte[] seed = new byte[32];
        VaultStorage.fillRandomBytes(salt);
        VaultStorage.fillRandomBytes(seed);

        String tokenId = CanaryTokenInjector.deriveTokenId(salt, seed, 0);
        String tokenIdRepeat = CanaryTokenInjector.deriveTokenId(salt, seed, 0);
        if (!tokenId.equals(tokenIdRepeat)) {
            throw new AssertionError("Canary token derivation was not deterministic!");
        }
        String canaryUrl = CanaryTokenInjector.buildCanaryUrl(tokenId);

        String jsonStr = new String(HoneyDteCodec.generateExactSizeDecoy(
                seed, Path.of("cfg.json"), 1337, 0, canaryUrl), StandardCharsets.UTF_8);
        String mdStr = new String(HoneyDteCodec.generateExactSizeDecoy(
                seed, Path.of("runbook.md"), 1337, 0, canaryUrl), StandardCharsets.UTF_8);
        String pdfStr = new String(HoneyDteCodec.generateExactSizeDecoy(
                seed, Path.of("report.pdf"), 1337, 0, canaryUrl), StandardCharsets.US_ASCII);

        if (!jsonStr.contains(tokenId) || !mdStr.contains(tokenId) || !pdfStr.contains(tokenId)) {
            throw new AssertionError("Canary token missing from generated .json, .md, or .pdf decoy!");
        }
        if (!pdfStr.contains("/Subtype /Link") || !pdfStr.contains("/URI (" + canaryUrl + ")")) {
            throw new AssertionError("PDF /Annot /Link /URI canary dictionary missing!");
        }

        Path telemetryFile = tempRoot.resolve("v3").resolve("audit_telemetry.log");
        char[] guess = "Spring2025!".toCharArray();
        CanaryTokenInjector.appendTelemetry(
                telemetryFile, tokenId, 0, canaryUrl, "CREDENTIAL_TWEAKING", 1, guess, null);
        String logContent = Files.readString(telemetryFile, StandardCharsets.UTF_8);
        if (logContent.contains("Spring2025!") || !logContent.contains(tokenId)
                || !logContent.contains("guess_sha256=")) {
            throw new AssertionError("Telemetry log invalid or leaked plaintext guess!");
        }
        VaultStorage.wipe(guess);
        System.out.println("[OK] Canary token injection (.json, .md, .pdf) & silent telemetry verified.");
    }

    private static void testCredentialTweakDetection(Path tempRoot) throws Exception {
        CredentialTweakAnalyzer analyzer = new CredentialTweakAnalyzer(tempRoot.resolve("datasets"));
        analyzer.loadOrTrain();

        CredentialTweakAnalyzer.TweakReport seasonalTweak =
                analyzer.evaluateSequence(List.of("Spring2025!", "Summer2026#"));
        if (!seasonalTweak.behaviorLabel().equals("CREDENTIAL_TWEAKING")
                && !seasonalTweak.behaviorLabel().equals("AUTOMATED_CRACKER")) {
            throw new AssertionError("Expected CREDENTIAL_TWEAKING/AUTOMATED_CRACKER for Spring2025! -> Summer2026#, got: "
                    + seasonalTweak.behaviorLabel());
        }

        CredentialTweakAnalyzer.TweakReport leetTweak =
                analyzer.evaluateSequence(List.of("falcon2025", "F4lc0n2026!"));
        if (!leetTweak.behaviorLabel().equals("CREDENTIAL_TWEAKING")
                && !leetTweak.behaviorLabel().equals("AUTOMATED_CRACKER")) {
            throw new AssertionError("Expected CREDENTIAL_TWEAKING/AUTOMATED_CRACKER for falcon2025 -> F4lc0n2026!, got: "
                    + leetTweak.behaviorLabel());
        }

        CredentialTweakAnalyzer.TweakReport benignTypo1 =
                analyzer.evaluateSequence(List.of("Kestrel!94z", "Kestrwl!94z"));
        if (!benignTypo1.behaviorLabel().equals("HUMAN_MISTYPE")) {
            throw new AssertionError("Benign adjacent typo misclassified as: " + benignTypo1.behaviorLabel());
        }

        CredentialTweakAnalyzer.TweakReport benignTypo2 =
                analyzer.evaluateSequence(List.of("falcon#42", "falcpn#42"));
        if (!benignTypo2.behaviorLabel().equals("HUMAN_MISTYPE")) {
            throw new AssertionError("Benign adjacent typo #2 misclassified as: " + benignTypo2.behaviorLabel());
        }

        CredentialTweakAnalyzer.TweakReport crackerSeq =
                analyzer.evaluateSequence(List.of("password123", "admin123", "welcome1"));
        if (!crackerSeq.behaviorLabel().equals("AUTOMATED_CRACKER")) {
            throw new AssertionError("Expected AUTOMATED_CRACKER for dictionary jump sequence, got: "
                    + crackerSeq.behaviorLabel());
        }

        System.out.println("[OK] CredentialTweakAnalyzer detection & human typo tolerance verified.");
    }

    private static void testZeroDataLossAndRecovery(Path tempRoot) throws Exception {
        Path v3Home = tempRoot.resolve("v3_home");
        VaultStorageV3 storage = new VaultStorageV3(v3Home, tempRoot.resolve(".pepper30"));
        storage.ensureDirectories();

        byte[] pepper = storage.loadOrInitExternalPepper(null);
        char[] basePass = "OwnerSecret!30".toCharArray();
        char[] recoveryPass = "SeparateSvkeyPass#30".toCharArray();

        byte[] realBytes1 = new byte[1337];
        Arrays.fill(realBytes1, (byte) 'A');
        byte[] realBytes2 = "{\"real\":true,\"amount\":4242}".getBytes(StandardCharsets.UTF_8);

        Path f1 = tempRoot.resolve("confidential.txt");
        Path f2 = tempRoot.resolve("config.json");
        Files.write(f1, realBytes1);
        Files.write(f2, realBytes2);

        VaultStorageV3.VaultHeaderV3 header = new VaultStorageV3.VaultHeaderV3();
        VaultStorage.fillRandomBytes(header.vaultSalt);
        VaultStorage.fillRandomBytes(header.bloomHmacKey);
        header.targetPlainFiles.add(f1);
        header.targetPlainSizes.add((long) realBytes1.length);
        header.targetPlainFiles.add(f2);
        header.targetPlainSizes.add((long) realBytes2.length);

        byte[] masterSeed = new byte[VaultStorageV3.SEED_BYTES];
        VaultStorage.fillRandomBytes(masterSeed);
        SecretKey realDek = VaultStorageV3.deriveRealDek(masterSeed);
        storage.writeSlot(0, VaultStorage.aesGcmEncrypt(realBytes1, realDek), null);
        storage.writeSlot(1, VaultStorage.aesGcmEncrypt(realBytes2, realDek), null);
        Files.deleteIfExists(f1);
        Files.deleteIfExists(f2);

        SecretKey kek = VaultStorageV3.deriveCoreKekWithPepper(basePass, header.vaultSalt, pepper);
        header.ctrHoneyEnvelope = VaultStorageV3.wrapCtrEnvelope(masterSeed, kek);
        header.dekCommitment = VaultStorageV3.computeSeedCommitment(masterSeed, pepper);
        header.passwordBloomFilter = VaultStorage.computeBloomFilter(basePass, header.bloomHmacKey);

        KeyPair kp = VaultStorage.generateX25519KeyPair();
        header.ownerPublicKeyBytes = kp.getPublic().getEncoded();
        storage.saveOwnerEncryptedKey(kp.getPrivate().getEncoded(), recoveryPass, null);
        storage.saveHeader(header, null);

        byte[] slot0HashBefore = sha256File(storage.getSlotPath(0));
        byte[] slot1HashBefore = sha256File(storage.getSlotPath(1));

        // Simulate stealth deception session
        char[] badGuess = "Spring2025!".toCharArray();
        byte[] decoySeed = VaultStorageV3.unwrapCtrEnvelope(header, badGuess, pepper);
        VaultStorageV3.ratchetCtrShieldLayer(header, pepper);
        storage.saveHeader(header, null);
        List<Path> sessionPaths = storage.materializeSessionArtifacts(
                header, decoySeed, "CREDENTIAL_TWEAKING", badGuess, true);
        if (sessionPaths.size() != 2
                || Files.size(sessionPaths.get(0)) != realBytes1.length
                || Files.size(sessionPaths.get(1)) != realBytes2.length) {
            throw new AssertionError("Session artifact sizes did not match real file sizes!");
        }
        storage.cleanupSessionFiles();

        if (!Arrays.equals(slot0HashBefore, sha256File(storage.getSlotPath(0)))
                || !Arrays.equals(slot1HashBefore, sha256File(storage.getSlotPath(1)))) {
            throw new AssertionError("Real .vault ciphertexts altered during deception session!");
        }

        // Recover via .svkey + vault_v3.header
        VaultStorageV3.VaultHeaderV3 reloaded = storage.loadHeader();
        byte[] privBytes = EncryptedKeyStore.loadDecryptedKey(storage.getOwnerKeyFile(), recoveryPass);
        String suffix = VaultStorage.computeShiftSuffix(privBytes, reloaded.challengePubKeys);

        char[] fullPass = (new String(basePass) + suffix).toCharArray();
        byte[] recoveredSeed = VaultStorageV3.unwrapCtrEnvelope(reloaded, fullPass, pepper);
        if (!VaultStorageV3.verifyMasterSeed(recoveredSeed, reloaded, pepper)) {
            throw new AssertionError("Master seed commitment verification failed after X25519 recovery!");
        }
        SecretKey recoveredDek = VaultStorageV3.deriveRealDek(recoveredSeed);
        byte[] dec1 = VaultStorage.aesGcmDecrypt(storage.readSlot(0), recoveredDek);
        byte[] dec2 = VaultStorage.aesGcmDecrypt(storage.readSlot(1), recoveredDek);
        if (!Arrays.equals(realBytes1, dec1) || !Arrays.equals(realBytes2, dec2)) {
            throw new AssertionError("Recovered plaintext mismatch!");
        }

        VaultStorage.wipe(privBytes);
        VaultStorage.wipe(fullPass);
        VaultStorage.wipe(recoveredSeed);
        VaultStorage.wipe(decoySeed);
        VaultStorage.wipe(badGuess);
        VaultStorage.wipe(basePass);
        VaultStorage.wipe(recoveryPass);
        VaultStorage.wipe(masterSeed);
        System.out.println("[OK] Zero data loss & X25519 .svkey recovery verified (suffix=" + suffix + ").");
    }

    private static byte[] sha256File(Path path) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(path));
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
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
