package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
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
 * Automated security and functional verification suite for SmartVault v3.2.0.
 */
public final class V32SecuritySelfTest {

    public static void main(String[] args) throws Exception {
        Path tempRoot = Files.createTempDirectory("smartvault-v32-selftest-");
        try {
            testShamirThresholdPepper(tempRoot);
            testPlausibleDeniabilityAndLeakage(tempRoot);
            testWorkspaceIsolationCoercionAndRecovery(tempRoot);
            System.out.println("ALL V3.2.0 SECURITY TESTS: PASS");
        } finally {
            deleteTree(tempRoot);
        }
    }

    private static void testShamirThresholdPepper(Path tempRoot) throws Exception {
        // Verify GF(2^8) multiplicative inverse identity across all non-zero bytes
        for (int a = 1; a <= 255; a++) {
            int inv = ShamirThresholdPepper.gfInv(a);
            if (ShamirThresholdPepper.gfMul(a, inv) != 1) {
                throw new AssertionError("GF(2^8) inverse identity failed for a=" + a);
            }
        }

        byte[] pepper = new byte[ShamirThresholdPepper.SECRET_BYTES];
        VaultStorage.fillRandomBytes(pepper);

        ShamirThresholdPepper.SplitResult split = ShamirThresholdPepper.split(pepper);
        Path s1Path = tempRoot.resolve("pepper_share_1.svp");
        Path s2Path = tempRoot.resolve("external_token_share_2.svp");
        ShamirThresholdPepper.saveShareFile(s1Path, split.share1(), null);
        ShamirThresholdPepper.saveShareFile(s2Path, split.share2(), null);

        ShamirThresholdPepper.Share loadedS1 = ShamirThresholdPepper.loadShareFile(s1Path);
        ShamirThresholdPepper.Share loadedS2 = ShamirThresholdPepper.loadShareFile(s2Path);
        ShamirThresholdPepper.Share parsedS3 =
                ShamirThresholdPepper.parseShare3String(split.share3String());

        // Pairs (1,2), (1,3), (2,3)
        byte[] r12 = ShamirThresholdPepper.reconstruct(loadedS1, loadedS2, split.pepperSha3_256());
        byte[] r13 = ShamirThresholdPepper.reconstruct(loadedS1, parsedS3, split.pepperSha3_256());
        byte[] r23 = ShamirThresholdPepper.reconstruct(loadedS2, parsedS3, split.pepperSha3_256());
        if (!Arrays.equals(pepper, r12) || !Arrays.equals(pepper, r13) || !Arrays.equals(pepper, r23)) {
            throw new AssertionError("Shamir (2,3) reconstruction failed for one or more share pairs!");
        }

        // Single-share rejection
        boolean rejectedSingle = false;
        try {
            ShamirThresholdPepper.reconstruct(loadedS1, loadedS1, split.pepperSha3_256());
        } catch (IllegalArgumentException expected) {
            rejectedSingle = true;
        }
        if (!rejectedSingle) {
            throw new AssertionError("Single share was not rejected by reconstruct()!");
        }

        // 1-byte file corruption detection on .svp
        byte[] corruptFile = Files.readAllBytes(s1Path);
        corruptFile[12] ^= 0x01;
        Path corruptS1Path = tempRoot.resolve("corrupt_s1.svp");
        Files.write(corruptS1Path, corruptFile);
        boolean rejectedFileCorrupt = false;
        try {
            ShamirThresholdPepper.loadShareFile(corruptS1Path);
        } catch (GeneralSecurityException expected) {
            rejectedFileCorrupt = true;
        }
        if (!rejectedFileCorrupt) {
            throw new AssertionError("1-byte .svp corruption went undetected!");
        }

        // 1-char corruption detection on Share 3 string
        String s3 = split.share3String();
        char last = s3.charAt(s3.length() - 1);
        String badS3 = s3.substring(0, s3.length() - 1) + (last == 'A' ? 'B' : 'A');
        boolean rejectedStrCorrupt = false;
        try {
            ShamirThresholdPepper.parseShare3String(badS3);
        } catch (GeneralSecurityException expected) {
            rejectedStrCorrupt = true;
        }
        if (!rejectedStrCorrupt) {
            throw new AssertionError("1-char SV32-S3 token corruption went undetected!");
        }

        // Direct 1-byte raw share payload corruption against SHA3-256(pepper)
        byte[] badY = Arrays.copyOf(loadedS2.y(), loadedS2.y().length);
        badY[5] ^= 0x40;
        ShamirThresholdPepper.Share corruptedRawS2 = new ShamirThresholdPepper.Share(2, badY);
        boolean rejectedSha3Mismatch = false;
        try {
            ShamirThresholdPepper.reconstruct(loadedS1, corruptedRawS2, split.pepperSha3_256());
        } catch (GeneralSecurityException expected) {
            rejectedSha3Mismatch = true;
        }
        if (!rejectedSha3Mismatch) {
            throw new AssertionError("1-byte raw share corruption bypassed SHA3-256 verification!");
        }

        VaultStorage.wipe(pepper);
        VaultStorage.wipe(r12);
        VaultStorage.wipe(r13);
        VaultStorage.wipe(r23);
        loadedS1.wipe();
        loadedS2.wipe();
        parsedS3.wipe();
        corruptedRawS2.wipe();
        split.wipeAllShares();
        System.out.println("[OK] Shamir (2,3) GF(2^8) reconstruction (1+2, 1+3, 2+3), single-share rejection, and 1-byte corruption detection passed.");
    }

    private static void testPlausibleDeniabilityAndLeakage(Path tempRoot) throws Exception {
        Path singleHome = tempRoot.resolve("vault_single");
        Path dualHome = tempRoot.resolve("vault_dual");

        DuressVaultStorageV32 singleStorage = new DuressVaultStorageV32(singleHome);
        DuressVaultStorageV32 dualStorage = new DuressVaultStorageV32(dualHome);

        Path sFile1 = tempRoot.resolve("TOP_SECRET_MERGER_PRIMARY.txt");
        Files.writeString(sFile1, "Single workspace sensitive content", StandardCharsets.UTF_8);

        Path dFile1 = tempRoot.resolve("TOP_SECRET_MERGER_DUAL.txt");
        Path dAlt1 = tempRoot.resolve("CLEAN_EXPENSES_ALT.csv");
        Files.writeString(dFile1, "Primary workspace secret memo", StandardCharsets.UTF_8);
        Files.writeString(dAlt1, "item,cost\ncoffee,5\n", StandardCharsets.UTF_8);

        char[] pPass = "PrimaryOwner!32".toCharArray();
        char[] altPass = "AltWorkspace!32".toCharArray();
        char[] recPass = "RecoveryKeyPass#32".toCharArray();

        ShamirThresholdPepper.SplitResult splitSingle = singleStorage.armVault(
                List.of(sFile1), pPass, List.of(), null, recPass, null, null);
        splitSingle.wipeAllShares();

        ShamirThresholdPepper.SplitResult splitDual = dualStorage.armVault(
                List.of(dFile1), pPass, List.of(dAlt1), altPass, recPass, null, null);
        splitDual.wipeAllShares();

        byte[] singleHeaderRaw = Files.readAllBytes(singleStorage.getHeaderFile());
        byte[] dualHeaderRaw = Files.readAllBytes(dualStorage.getHeaderFile());

        if (singleHeaderRaw.length != dualHeaderRaw.length) {
            throw new AssertionError("Plausible deniability violated: single header ("
                    + singleHeaderRaw.length + "B) != dual header (" + dualHeaderRaw.length + "B)");
        }

        DuressVaultStorageV32.VaultHeaderV32 dualHdr = dualStorage.loadHeader();
        if (dualHdr.envelopeA.length != 96 || dualHdr.envelopeB.length != 96) {
            throw new AssertionError("Expected 96-byte envelopes, got "
                    + dualHdr.envelopeA.length + " and " + dualHdr.envelopeB.length);
        }

        String utf8Lower = new String(dualHeaderRaw, StandardCharsets.UTF_8).toLowerCase(Locale.ROOT);
        String isoLower = new String(dualHeaderRaw, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
        String utf16Lower = new String(dualHeaderRaw, StandardCharsets.UTF_16LE).toLowerCase(Locale.ROOT);
        if (utf8Lower.contains("top_secret") || isoLower.contains("top_secret") || utf16Lower.contains("top_secret")
                || utf8Lower.contains("clean_expenses") || isoLower.contains("clean_expenses")
                || utf16Lower.contains("clean_expenses")) {
            throw new AssertionError("Plaintext filename leaked inside vault_v32.header!");
        }

        VaultStorage.wipe(pPass);
        VaultStorage.wipe(altPass);
        VaultStorage.wipe(recPass);
        System.out.println("[OK] Plausible deniability passed: single & dual vault_v32.header identical at "
                + singleHeaderRaw.length + " bytes with zero filename leaks.");
    }

    private static void testWorkspaceIsolationCoercionAndRecovery(Path tempRoot) throws Exception {
        Path v32Home = tempRoot.resolve("v32_full_test");
        Path customShare2 = tempRoot.resolve("usb_token").resolve("share2_token.svp");
        DuressVaultStorageV32 storage = new DuressVaultStorageV32(v32Home);

        Path primaryFile = tempRoot.resolve("ws_work").resolve("board_strategy_alpha.txt");
        Path altFile = tempRoot.resolve("ws_work").resolve("travel_notes_beta.txt");
        Files.createDirectories(primaryFile.getParent());

        byte[] primaryOrigBytes = "CONFIDENTIAL PRIMARY WORKSPACE CONTENT".getBytes(StandardCharsets.UTF_8);
        byte[] altOrigBytes = "Routine travel checklist item 1".getBytes(StandardCharsets.UTF_8);
        Files.write(primaryFile, primaryOrigBytes);
        Files.write(altFile, altOrigBytes);

        char[] primaryPass = "StrongPrimary#32".toCharArray();
        char[] altPass = "QuietAltPass!32".toCharArray();
        char[] recPass = "MasterSvkeyPass#32".toCharArray();

        ShamirThresholdPepper.SplitResult split = storage.armVault(
                List.of(primaryFile),
                primaryPass,
                List.of(altFile),
                altPass,
                recPass,
                customShare2,
                null
        );
        String share3Token = split.share3String();
        split.wipeAllShares();

        if (Files.exists(primaryFile) || Files.exists(altFile)) {
            throw new AssertionError("Plaintext files were not removed cleanly after arming!");
        }

        // 1. Primary unlock using Share 1 + Share 2
        DuressVaultStorageV32.VaultHeaderV32 hdr = storage.loadHeader();
        ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(customShare2);
        byte[] pepper12 = storage.reconstructPepperWithShare1(hdr, s2);
        s2.wipe();

        DuressVaultStorageV32.UnlockResult pRes = storage.unwrapWithPepper(hdr, primaryPass, pepper12);
        if (!pRes.isMatched() || pRes.getRole() != DuressVaultStorageV32.WorkspaceRole.PRIMARY) {
            throw new AssertionError("Primary password did not route to PRIMARY workspace!");
        }
        storage.completeRealUnlock(hdr, pRes, primaryPass, pepper12);
        if (!Files.exists(primaryFile) || Files.exists(altFile)) {
            throw new AssertionError("Primary unlock violated workspace isolation!");
        }
        if (!Arrays.equals(primaryOrigBytes, Files.readAllBytes(primaryFile))) {
            throw new AssertionError("Restored primary file content mismatch!");
        }
        storage.sealAndPersistWorkspace(
                hdr,
                pRes.getMatchedPairIndex(),
                pRes.getRole(),
                pRes.getWorkspaceSeed(),
                pRes.getManifestKey(),
                pRes.getManifest().slotFileNames(),
                pRes.getManifest().targetPlainFiles(),
                pRes.getManifest().targetPlainSizes(),
                true,
                null
        );
        pRes.wipe();
        VaultStorage.wipe(pepper12);

        // 2. Alternate (Coercion) unlock using Share 1 + Share 3 (SV32-S3-...) + Read/Write test
        hdr = storage.loadHeader();
        ShamirThresholdPepper.Share s3 = ShamirThresholdPepper.parseShare3String(share3Token);
        byte[] pepper13 = storage.reconstructPepperWithShare1(hdr, s3);
        s3.wipe();

        DuressVaultStorageV32.UnlockResult aRes = storage.unwrapWithPepper(hdr, altPass, pepper13);
        if (!aRes.isMatched() || aRes.getRole() != DuressVaultStorageV32.WorkspaceRole.ALTERNATE) {
            throw new AssertionError("Alternate password did not route to ALTERNATE workspace!");
        }
        storage.completeRealUnlock(hdr, aRes, altPass, pepper13);
        if (!Files.exists(altFile) || Files.exists(primaryFile)) {
            throw new AssertionError("Alternate unlock violated workspace isolation!");
        }
        if (!Arrays.equals(altOrigBytes, Files.readAllBytes(altFile))) {
            throw new AssertionError("Restored alternate file content mismatch!");
        }

        // Verify coercion audit entry written to ForwardSecureAuditLog
        String auditContent = Files.readString(storage.getAuditLogFile(), StandardCharsets.UTF_8);
        if (!auditContent.contains("verdict=COERCION_ACCESS")) {
            throw new AssertionError("Alternate unlock did not log verdict=COERCION_ACCESS to audit_chain.log!");
        }

        // Verify Alternate workspace has FULL read/write capability
        byte[] altEditedBytes = "Routine travel checklist item 1 + hotel confirmed".getBytes(StandardCharsets.UTF_8);
        Files.write(altFile, altEditedBytes);
        storage.sealAndPersistWorkspace(
                hdr,
                aRes.getMatchedPairIndex(),
                aRes.getRole(),
                aRes.getWorkspaceSeed(),
                aRes.getManifestKey(),
                aRes.getManifest().slotFileNames(),
                aRes.getManifest().targetPlainFiles(),
                aRes.getManifest().targetPlainSizes(),
                true,
                null
        );
        aRes.wipe();

        // 3. Offline Honey Session & Zero Data Loss Check
        List<byte[]> slotHashesBefore = hashAllSlots(storage.getVaultDir());
        Set<String> seenHoneyDigests = new HashSet<>();
        byte[] lastBadSeed = null;
        char[] lastBadGuess = null;
        for (int i = 0; i < 3; i++) {
            char[] wrongGuess = ("AttackerTry_" + i + "!").toCharArray();
            DuressVaultStorageV32.UnlockResult badRes = storage.unwrapWithPepper(hdr, wrongGuess, pepper13);
            if (badRes.isMatched()) {
                throw new AssertionError("Wrong password unexpectedly matched a real workspace!");
            }
            String hex = sha256Hex(badRes.getWorkspaceSeed());
            if (!seenHoneyDigests.add(hex)) {
                throw new AssertionError("Distinct wrong passwords collapsed to same seed!");
            }
            if (lastBadSeed != null) {
                VaultStorage.wipe(lastBadSeed);
            }
            lastBadSeed = Arrays.copyOf(badRes.getWorkspaceSeed(), badRes.getWorkspaceSeed().length);
            badRes.wipe();
            if (lastBadGuess != null) {
                VaultStorage.wipe(lastBadGuess);
            }
            lastBadGuess = wrongGuess;
        }

        // Ratchet twice so shieldLevel == 2, then materialize honey session
        DuressVaultStorageV32.ratchetCtrShieldLayer(hdr, pepper13);
        DuressVaultStorageV32.ratchetCtrShieldLayer(hdr, pepper13);
        storage.saveHeader(hdr, null);

        List<Path> honeyPaths = storage.materializeHoneySession(
                hdr, lastBadSeed, "AUTOMATED_CRACKER", lastBadGuess);
        if (honeyPaths.isEmpty()) {
            throw new AssertionError("Honey session did not materialize any artifacts!");
        }
        for (Path hp : honeyPaths) {
            String name = hp.getFileName().toString();
            if (name.contains("board_strategy_alpha") || name.contains("travel_notes_beta")) {
                throw new AssertionError("Honey session leaked real filename: " + name);
            }
            if (Files.size(hp) <= 0) {
                throw new AssertionError("Honey artifact was empty: " + hp);
            }
        }
        storage.cleanupSessionFiles();
        VaultStorage.wipe(lastBadSeed);
        VaultStorage.wipe(lastBadGuess);

        List<byte[]> slotHashesAfter = hashAllSlots(storage.getVaultDir());
        if (slotHashesBefore.size() != slotHashesAfter.size()) {
            throw new AssertionError("Slot file count changed during honey session!");
        }
        for (int i = 0; i < slotHashesBefore.size(); i++) {
            if (!Arrays.equals(slotHashesBefore.get(i), slotHashesAfter.get(i))) {
                throw new AssertionError("Real .vault slot modified during honey session!");
            }
        }

        // 4. Verify ForwardSecureAuditLog intactness + tamper detection
        ForwardSecureAuditLog.VerificationResult intactAudit =
                ForwardSecureAuditLog.verifyChain(storage.getAuditLogFile(), hdr.auditGenesisHash);
        if (!intactAudit.intact() || intactAudit.entriesVerified() < 2) {
            throw new AssertionError("Expected INTACT audit chain, got: " + intactAudit);
        }
        List<String> origAuditLines = Files.readAllLines(storage.getAuditLogFile(), StandardCharsets.UTF_8);
        List<String> tamperedLines = new ArrayList<>(origAuditLines);
        String line0 = tamperedLines.get(0);
        char c0 = line0.charAt(line0.length() - 1);
        tamperedLines.set(0, line0.substring(0, line0.length() - 1) + (c0 == 'A' ? 'B' : 'A'));
        Files.write(storage.getAuditLogFile(), tamperedLines, StandardCharsets.UTF_8);
        ForwardSecureAuditLog.VerificationResult tamperedAudit =
                ForwardSecureAuditLog.verifyChain(storage.getAuditLogFile(), hdr.auditGenesisHash);
        if (tamperedAudit.intact() || !"TAMPERED".equals(tamperedAudit.status())) {
            throw new AssertionError("Audit log tamper check failed to detect modification!");
        }
        Files.write(storage.getAuditLogFile(), origAuditLines, StandardCharsets.UTF_8);

        // 5. Recover Primary via .svkey + X25519 shift suffix, AND confirm Alternate remains intact after reset
        byte[] ownerPrivBytes = EncryptedKeyStore.loadDecryptedKey(storage.getOwnerKeyFile(), recPass);
        String suffix = VaultStorage.computeShiftSuffix(ownerPrivBytes, hdr.challengePubKeys);
        VaultStorage.wipe(ownerPrivBytes);

        char[] recoveredPrimaryPass = (new String(primaryPass) + suffix).toCharArray();
        DuressVaultStorageV32.UnlockResult recPrimary =
                storage.unwrapWithPepper(hdr, recoveredPrimaryPass, pepper13);
        VaultStorage.wipe(recoveredPrimaryPass);
        if (!recPrimary.isMatched() || recPrimary.getRole() != DuressVaultStorageV32.WorkspaceRole.PRIMARY) {
            throw new AssertionError("Recovered Primary unlock failed at Shield Level 2!");
        }
        storage.completeRealUnlock(hdr, recPrimary, (new String(primaryPass) + suffix).toCharArray(), pepper13);
        if (!Arrays.equals(primaryOrigBytes, Files.readAllBytes(primaryFile))) {
            throw new AssertionError("Recovered primary content mismatch!");
        }
        recPrimary.wipe();

        // Now verify Alternate password ALSO still unlocks its edited file cleanly at reset Shield 0!
        DuressVaultStorageV32.VaultHeaderV32 postResetHdr = storage.loadHeader();
        DuressVaultStorageV32.UnlockResult postResetAlt =
                storage.unwrapWithPepper(postResetHdr, altPass, pepper13);
        if (!postResetAlt.isMatched() || postResetAlt.getRole() != DuressVaultStorageV32.WorkspaceRole.ALTERNATE) {
            throw new AssertionError("Alternate workspace broke after Primary shield reset!");
        }
        storage.completeRealUnlock(postResetHdr, postResetAlt, altPass, pepper13);
        if (!Arrays.equals(altEditedBytes, Files.readAllBytes(altFile))) {
            throw new AssertionError("Alternate read/write edits were not persisted across unlocks!");
        }
        postResetAlt.wipe();

        VaultStorage.wipe(pepper13);
        VaultStorage.wipe(primaryPass);
        VaultStorage.wipe(altPass);
        VaultStorage.wipe(recPass);
        System.out.println("[OK] Primary & Alternate isolation, read/write persistence, COERCION_ACCESS audit, honey fallback, and X25519 .svkey recovery passed (suffix=" + suffix + ").");
    }

    private static List<byte[]> hashAllSlots(Path vaultDir) throws Exception {
        List<Path> slots = new ArrayList<>();
        try (DirectoryStream<Path> stream = Files.newDirectoryStream(vaultDir, "v32_slot_*.vault")) {
            for (Path p : stream) {
                slots.add(p);
            }
        }
        slots.sort(Comparator.comparing(p -> p.getFileName().toString()));
        List<byte[]> hashes = new ArrayList<>(slots.size());
        for (Path p : slots) {
            hashes.add(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(p)));
        }
        return hashes;
    }

    private static String sha256Hex(byte[] data) throws Exception {
        byte[] d = MessageDigest.getInstance("SHA-256").digest(data);
        StringBuilder sb = new StringBuilder(d.length * 2);
        for (byte b : d) {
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
