package com.smartvault.v3;

import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

/**
 * Comprehensive security regression test suite for SmartVault v3.3.2 (final audit hardening pass).
 */
public final class V332SecuritySelfTest {

    private V332SecuritySelfTest() {}

    public static void main(String[] args) throws Exception {
        testStrictShare2CreateNewAndInMemoryWrite();
        testFaultInjectedPostDeletePreservationAndFullAead();
        testOwnerPinnedAuditRootAndCrashJournalRecovery();
        testGenerationResealAndPreCheckAttemptAccounting();
        testFixedHeaderLengthAndExportFixtures();
        System.out.println("ALL V3.3.2 SECURITY TESTS: PASS");
    }

    private static void testStrictShare2CreateNewAndInMemoryWrite() throws Exception {
        Path root = Files.createTempDirectory("sv332-share2-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("doc.txt");
            Files.writeString(pf, "strict share 2 separation test");

            char[] pass = "Primary#332".toCharArray();
            char[] rec = "Recovery#Pass332".toCharArray();

            // 1. Production VaultStorageV332 must reject same-FileStore Share 2 unconditionally
            VaultStorageV332 strictStore = new VaultStorageV332(root.resolve("strict_vault"));
            Path sameVolumeShare2 = root.resolve("same_vol_share2.svp");
            expectThrows(IllegalArgumentException.class, () ->
                    strictStore.initializeVault(List.of(pf), pass, List.of(), new char[0], rec, sameVolumeShare2, null),
                    "same FileStore Share 2 rejection");
            expectThrows(IllegalArgumentException.class, () ->
                    strictStore.initializeVault(List.of(pf), pass, List.of(), new char[0], rec, null, null),
                    "null Share 2 rejection");
            check(Files.isRegularFile(pf), "Plaintext preserved after Share 2 validation failure");

            // 2. Test store simulating distinct external FileStore verifies CREATE_NEW no-overwrite & in-memory write
            VaultStorageV332 store = new VaultStorageV332(root.resolve("vault_a"), (a, b) -> a.equals(b));
            Path extDir = root.resolve("external_mount");
            Files.createDirectories(extDir);

            Path existingShare2 = extDir.resolve("already_exists.svp");
            Files.writeString(existingShare2, "do-not-overwrite");
            expectThrows(FileAlreadyExistsException.class, () ->
                    store.initializeVault(List.of(pf), pass, List.of(), new char[0], rec, existingShare2, null),
                    "CREATE_NEW rejects existing Share 2");
            check(Files.readString(existingShare2).equals("do-not-overwrite"), "Existing Share 2 untouched");

            // Reject existing .svkey via CREATE_NEW
            Files.createDirectories(store.getKeysDir());
            Files.writeString(store.getOwnerKeyFile(), "existing-key");
            Path freshShare2 = extDir.resolve("fresh_share2.svp");
            expectThrows(FileAlreadyExistsException.class, () ->
                    store.initializeVault(List.of(pf), pass, List.of(), new char[0], rec, freshShare2, null),
                    "CREATE_NEW rejects existing .svkey");
            Files.deleteIfExists(store.getOwnerKeyFile());

            // Clean init writes Share 2 directly in memory (never creates .tmp for Share 2)
            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pass, List.of(), new char[0], rec, freshShare2, null);
            split.wipeAllShares();
            check(Files.isRegularFile(freshShare2), "External Share 2 written directly");
            check(!Files.exists(freshShare2.resolveSibling(freshShare2.getFileName() + ".tmp")),
                    "No .tmp staged for external Share 2");
            check(!Files.exists(store.getVaultDir().resolve("external_token_share_2.svp")),
                    "No Share 2 staged on vault volume");

            ShamirThresholdPepper.Share loadedS2 = ShamirThresholdPepper.loadShareFile(freshShare2);
            VaultStorageV332.Header h = store.loadHeader();
            byte[] pepper = store.reconstructPepper(h, loadedS2);
            check(pepper.length == 32, "In-memory Share 2 loads and reconstructs pepper");

            loadedS2.wipe();
            h.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Strict FileStore check, CREATE_NEW no-overwrite, and in-memory Share 2 write.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testFaultInjectedPostDeletePreservationAndFullAead() throws Exception {
        Path root = Files.createTempDirectory("sv332-fault-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path f1 = work.resolve("alpha.txt");
            Path f2 = work.resolve("beta.txt");
            Files.writeString(f1, "alpha plaintext 332");
            Files.writeString(f2, "beta plaintext 332");

            VaultStorageV332 store = new VaultStorageV332(root.resolve("vault"), (a, b) -> a.equals(b));
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            char[] pass = "Fault#Pass332".toCharArray();
            char[] rec = "Fault#Recovery332".toCharArray();

            List<String> warnings = new ArrayList<>();
            AtomicInteger deleteCalls = new AtomicInteger(0);
            ShamirThresholdPepper.SplitResult split = store.initializeVaultInternal(
                    List.of(f1, f2),
                    pass,
                    List.of(),
                    new char[0],
                    rec,
                    extShare2,
                    p -> {
                        if (deleteCalls.incrementAndGet() == 2) {
                            throw new IOException("Simulated file lock on second plaintext");
                        }
                        return Files.deleteIfExists(p);
                    },
                    warnings::add
            );
            split.wipeAllShares();

            check(!Files.exists(f1), "First plaintext deleted");
            check(Files.exists(f2), "Second plaintext survived simulated deletion failure");
            check(warnings.stream().anyMatch(w -> w.contains("failed to delete original plaintext")),
                    "Partial cleanup warning reported");
            check(Files.isRegularFile(store.getHeaderFile()), "Committed header preserved");
            check(Files.isRegularFile(store.getShare1File()), "Committed Share 1 preserved");
            check(Files.isRegularFile(extShare2), "Committed Share 2 preserved");
            check(Files.isRegularFile(store.getOwnerKeyFile()), "Committed .svkey preserved");
            check(store.listSlots().size() == 2, "Committed slots preserved");
            check(!Files.exists(store.getCommitMarkerFile()), "Commit marker cleared after commit verification");

            // Verify committed vault can still unlock and restore both files cleanly
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            VaultStorageV332.Header h = store.loadHeader();
            byte[] pepper = store.reconstructPepper(h, s2);
            store.beginAttempt(h, pepper, null);
            VaultStorageV332.Workspace ws = store.unlock(h, pass, pepper);
            check(ws.matched(), "Committed vault unlocks cleanly after partial plaintext cleanup");
            store.completeUnlock(h, ws, pass, pepper);
            check(Files.readString(f1).equals("alpha plaintext 332"), "alpha restored");
            check(Files.readString(f2).equals("beta plaintext 332"), "beta intact");

            ws.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Full AEAD verification before delete & post-delete fault preservation.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testOwnerPinnedAuditRootAndCrashJournalRecovery() throws Exception {
        Path root = Files.createTempDirectory("sv332-audit-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("primary.txt");
            Path af = work.resolve("alt.txt");
            Files.writeString(pf, "primary payload");
            Files.writeString(af, "alt payload");

            VaultStorageV332 store = new VaultStorageV332(root.resolve("vault"), (a, b) -> a.equals(b));
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            char[] primary = "Primary#Audit332".toCharArray();
            char[] alternate = "Alternate#Audit332".toCharArray();
            char[] recovery = "Recovery#Audit332".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), primary, List.of(af), alternate, recovery, extShare2, null);
            split.wipeAllShares();

            VaultStorageV332.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);

            // Unlock Alternate workspace -> triggers COERCION_ACCESS audit entry
            store.beginAttempt(h, pepper, null);
            VaultStorageV332.Workspace altWs = store.unlock(h, alternate, pepper);
            check(altWs.matched() && altWs.role() == VaultStorageV332.Role.ALTERNATE, "Alternate unlock");
            store.completeUnlock(h, altWs, alternate, pepper);
            altWs.wipe();

            // Verify zero password-derived hashes in audit log
            String logText = Files.readString(store.getAuditLogFile(), StandardCharsets.UTF_8);
            String priHashHex = sha256Hex(new String(primary).getBytes(StandardCharsets.UTF_8));
            String altHashHex = sha256Hex(new String(alternate).getBytes(StandardCharsets.UTF_8));
            check(logText.contains("COERCION_ACCESS"), "Coercion event logged");
            check(!logText.contains(priHashHex) && !logText.contains(altHashHex),
                    "Zero password-derived hashes in audit log");

            // Load owner key & pinned audit root from .svkey bundle
            VaultStorageV332.OwnerKeyBundle bundle =
                    VaultStorageV332.loadOwnerKeyBundle(store.getOwnerKeyFile(), recovery);
            check(bundle.auditRootPin().length == 32, "Audit root pin stored inside .svkey bundle");
            PrivateKey ownerSk = KeyFactory.getInstance("X25519")
                    .generatePrivate(new PKCS8EncodedKeySpec(bundle.ownerPrivPkcs8()));
            PublicKey ownerPk = KeyFactory.getInstance("X25519")
                    .generatePublic(new X509EncodedKeySpec(h.ownerPublicKey));

            ForwardSecureAuditLogV332 audit = store.openAuditLog(h);
            ForwardSecureAuditLogV332.VerificationResult ok1 =
                    audit.verifyChainWithOwnerKey(ownerSk, bundle.auditRootPin());
            check(ok1.intact() && ok1.entriesVerified() == 1, "Owner-pinned audit verification passes (1 entry)");

            // Crash-boundary journal recovery: write pending atomic journal record without flushing logFile
            audit.writePendingJournalOnlyForCrashTest("2026-12-05T12:00:00Z | CRASH_TEST_EVENT | slot=0 | shield=1");
            String preRecoverLog = Files.readString(store.getAuditLogFile(), StandardCharsets.UTF_8);
            check(!preRecoverLog.contains("CRASH_TEST_EVENT"), "Pending entry not yet in logFile before recovery");

            ForwardSecureAuditLogV332.VerificationResult recoveredRes =
                    audit.verifyChainWithOwnerKey(ownerSk, bundle.auditRootPin());
            check(recoveredRes.intact() && recoveredRes.entriesVerified() == 2,
                    "Crash-recovery replayed pending atomic journal entry");
            String postRecoverLog = Files.readString(store.getAuditLogFile(), StandardCharsets.UTF_8);
            check(postRecoverLog.contains("CRASH_TEST_EVENT"), "Pending entry durably replayed to logFile");

            // Forged-root replacement attack: attacker uses pk_O to seal a brand-new k_0' and rewrites log + journal
            Files.deleteIfExists(store.getAuditLogFile());
            ForwardSecureAuditLogV332 forgedAudit = new ForwardSecureAuditLogV332(
                    store.getAuditLogFile(), store.getAuditSealedK0File(), store.getAuditJournalFile(), h.auditGenesisHash);
            byte[] forgedPin = forgedAudit.init(ownerPk, null);
            forgedAudit.appendEvent("FORGED_BENIGN_EVENT", 0, 0, null);

            ForwardSecureAuditLogV332.VerificationResult pubOnly = forgedAudit.verifyPublicStructureOnly();
            check(pubOnly.intact(), "Unauthenticated public structure looks valid after root swap");
            ForwardSecureAuditLogV332.VerificationResult pinnedCheck =
                    forgedAudit.verifyChainWithOwnerKey(ownerSk, bundle.auditRootPin());
            check(!pinnedCheck.intact(), "Owner-pinned verifier rejected forged root replacement attack");
            VaultStorage.wipe(forgedPin);

            bundle.wipe();
            VaultStorage.tryDestroy(ownerSk);
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(primary);
            VaultStorage.wipe(alternate);
            VaultStorage.wipe(recovery);
            System.out.println("[PASS] Owner-pinned audit root, crash journal replay, zero password hashes, and forged-root rejection.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testGenerationResealAndPreCheckAttemptAccounting() throws Exception {
        Path root = Files.createTempDirectory("sv332-gen-att-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("secret.txt");
            Files.writeString(pf, "generation zero data");

            VaultStorageV332 store = new VaultStorageV332(root.resolve("vault"), (a, b) -> a.equals(b));
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            char[] pass = "GenAttempt#332".toCharArray();
            char[] rec = "Recovery#Gen332".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            VaultStorageV332.Header h = store.loadHeader();
            byte[] pepper = store.reconstructPepper(h, s2);

            // Unlock gen=0 and modify file
            store.beginAttempt(h, pepper, null);
            VaultStorageV332.Workspace ws0 = store.unlock(h, pass, pepper);
            check(ws0.generation() == 0L, "Initial generation is 0");
            store.completeUnlock(h, ws0, pass, pepper);
            Files.writeString(pf, "generation one data");

            // 1. Pre-manifest-commit crash simulation during re-seal must preserve gen=0 slots
            List<String> gen0Slots = new ArrayList<>(ws0.slots());
            final VaultStorageV332.Header initialHeader = h;
            expectThrows(RuntimeException.class, () ->
                    store.sealWorkspaceInternal(initialHeader, ws0, pepper, false, () -> {
                        throw new RuntimeException("Simulated crash before manifest commit");
                    }, null),
                    "pre-manifest-commit re-seal crash");
            for (String s : gen0Slots) {
                check(Files.isRegularFile(store.getVaultDir().resolve(s)),
                        "Old generation 0 slot preserved on pre-commit crash: " + s);
            }

            // 2. Clean re-seal bumps generation to 1 and prunes gen=0 slots ONLY after manifest commit
            VaultStorageV332.Workspace ws1 = store.sealWorkspace(h, ws0, pepper, true, null);
            check(ws1.generation() == 1L, "Generation bumped to 1");
            for (String oldSlot : gen0Slots) {
                check(!Files.exists(store.getVaultDir().resolve(oldSlot)),
                        "Old generation 0 slot pruned after manifest commit: " + oldSlot);
            }
            for (String newSlot : ws1.slots()) {
                check(newSlot.startsWith("v332_slot_g1_"), "New slot uses gen=1 prefix");
                check(Files.isRegularFile(store.getVaultDir().resolve(newSlot)), "Gen=1 slot exists");
            }
            ws0.wipe();
            ws1.wipe();
            h.wipe();

            // 3. Pre-check attempt reservation + MAC tamper rejection
            h = store.loadHeader();
            store.beginAttempt(h, pepper, null); // reserves attempt 1 BEFORE KDF
            h.wipe();
            h = store.loadHeader();
            check(h.failedAttempts == 1, "Attempt 1 persisted before KDF");

            // Tampering failedAttempts back to 0 without MAC update must be rejected
            VaultStorageV332.Header tampered = store.loadHeader();
            tampered.failedAttempts = 0;
            expectThrows(AEADBadTagException.class, () ->
                    store.beginAttempt(tampered, pepper, null),
                    "tampered attempt counter MAC rejection");
            tampered.wipe();

            // Complete attempt 1 and run attempts 2..5 -> hard lockout at 5
            store.finalizeFailedAttempt(h, pepper, true, null);
            for (int a = 2; a <= VaultStorageV332.MAX_ATTEMPTS; a++) {
                store.beginAttempt(h, pepper, null);
                VaultStorageV332.Workspace wrong = store.unlock(h, "wrong-guess".toCharArray(), pepper);
                check(!wrong.matched(), "Wrong guess did not match");
                wrong.wipe();
                store.finalizeFailedAttempt(h, pepper, true, null);
            }
            h.wipe();
            h = store.loadHeader();
            check(h.hardLocked && h.failedAttempts == VaultStorageV332.MAX_ATTEMPTS,
                    "Hard lockout enforced at attempt 5");
            check(!Files.exists(store.getShare1File()), "Share 1 shredded at hard lockout");

            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Generation-based re-sealing, pre-commit preservation, and pre-check attempt MAC accounting.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testFixedHeaderLengthAndExportFixtures() throws Exception {
        Path root = Files.createTempDirectory("sv332-fixtures-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pfSingle = work.resolve("single_doc.txt");
            Path pfDual = work.resolve("dual_primary.txt");
            Path afDual = work.resolve("dual_alt.txt");
            Files.writeString(pfSingle, "single fixture content");
            Files.writeString(pfDual, "dual primary fixture content");
            Files.writeString(afDual, "dual alternate fixture content");

            VaultStorageV332 single = new VaultStorageV332(root.resolve("single"), (a, b) -> a.equals(b));
            VaultStorageV332 dual = new VaultStorageV332(root.resolve("dual"), (a, b) -> a.equals(b));

            char[] pri = "Fixture#Primary332".toCharArray();
            char[] alt = "Fixture#Alternate332".toCharArray();
            char[] rec = "Fixture#Recovery332".toCharArray();

            Path sShare2 = root.resolve("usb").resolve("single_s2.svp");
            Path dShare2 = root.resolve("usb").resolve("dual_s2.svp");

            ShamirThresholdPepper.SplitResult sSplit = single.initializeVault(
                    List.of(pfSingle), pri, List.of(), new char[0], rec, sShare2, null);
            sSplit.wipeAllShares();
            ShamirThresholdPepper.SplitResult dSplit = dual.initializeVault(
                    List.of(pfDual), pri, List.of(afDual), alt, rec, dShare2, null);
            dSplit.wipeAllShares();

            byte[] singleBytes = Files.readAllBytes(single.getHeaderFile());
            byte[] dualBytes = Files.readAllBytes(dual.getHeaderFile());
            check(singleBytes.length == dualBytes.length,
                    "Single and dual header byte lengths identical at shield 0 (" + singleBytes.length + ")");

            // Export fixtures before ratcheting shield levels
            Path fixturesDir = resolveFixturesDir();
            Files.createDirectories(fixturesDir);
            Files.write(fixturesDir.resolve("v332_single_header.bin"), singleBytes);
            Files.write(fixturesDir.resolve("v332_dual_header.bin"), dualBytes);

            // Verify header size stays strictly constant across shield levels 1 and 2
            ShamirThresholdPepper.Share ds2 = ShamirThresholdPepper.loadShareFile(dShare2);
            VaultStorageV332.Header dh = dual.loadHeader();
            byte[] pepper = dual.reconstructPepper(dh, ds2);
            dual.beginAttempt(dh, pepper, null);
            dual.finalizeFailedAttempt(dh, pepper, true, null); // shieldLevel -> 1
            byte[] shield1Bytes = Files.readAllBytes(dual.getHeaderFile());

            dual.beginAttempt(dh, pepper, null);
            dual.finalizeFailedAttempt(dh, pepper, true, null); // shieldLevel -> 2
            byte[] shield2Bytes = Files.readAllBytes(dual.getHeaderFile());

            check(shield1Bytes.length == singleBytes.length && shield2Bytes.length == singleBytes.length,
                    "Header byte length remains strictly constant across shield levels 0, 1, 2 (" + singleBytes.length + " bytes)");

            dh.wipe();
            ds2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pri);
            VaultStorage.wipe(alt);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Fixed-length header invariant verified (" + singleBytes.length + " bytes) and fixtures exported.");
        } finally {
            deleteTree(root);
        }
    }

    private static Path resolveFixturesDir() {
        Path cwd = Path.of("").toAbsolutePath().normalize();
        if (Files.isDirectory(cwd.resolve("benchmarks"))) {
            return cwd.resolve("benchmarks").resolve("fixtures");
        }
        return cwd.resolve("benchmarks").resolve("fixtures");
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static <T extends Throwable> void expectThrows(
            Class<T> type, ThrowingRunnable action, String label
    ) throws Exception {
        try {
            action.run();
            throw new AssertionError("Expected " + type.getSimpleName() + " for: " + label);
        } catch (Throwable t) {
            if (!type.isInstance(t)) {
                throw new AssertionError("Expected " + type.getSimpleName() + " for " + label + " but got " + t, t);
            }
        }
    }

    private static void check(boolean ok, String label) {
        if (!ok) {
            throw new AssertionError("Check failed: " + label);
        }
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
        if (root == null || !Files.exists(root)) return;
        try (Stream<Path> s = Files.walk(root)) {
            s.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (Exception ignored) {
                }
            });
        } catch (Exception ignored) {
        }
    }
}
