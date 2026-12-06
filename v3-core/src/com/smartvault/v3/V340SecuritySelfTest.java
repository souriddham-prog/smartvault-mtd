package com.smartvault.v3;

import com.smartvault.v2.VaultStorage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.AclEntry;
import java.nio.file.attribute.AclFileAttributeView;
import java.nio.file.attribute.PosixFileAttributeView;
import java.nio.file.attribute.PosixFilePermission;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Stream;

/**
 * Comprehensive security regression test suite for SmartVault v3.4.0.
 */
public final class V340SecuritySelfTest {

    private V340SecuritySelfTest() {}

    public static void main(String[] args) throws Exception {
        testStealthRedactionAndInternalPathPreservation();
        testFailClosedCommitMarkerAndAtomicMove();
        testCollisionSafeRestoreAndPartialCleanup();
        testConcurrentEditProtectionOnReseal();
        testCrossWorkspaceDuplicatePasswordRejection();
        testSimulatedSessionUiParityWithoutResettingAttempts();
        testShare2PermissionsWitnessAndRollbackRejection();
        testProvidersFixedHeaderParityAndExportFixtures();
        System.out.println("ALL V3.4.0 SECURITY TESTS: PASS");
    }

    private static void testStealthRedactionAndInternalPathPreservation() throws Exception {
        String hostile = "C:\\Users\\alice\\Honey_Canary_Duress_Decoy_secret.txt";
        String redacted = SmartVaultV340Window.redactDisplayText(hostile);
        String lower = redacted.toLowerCase(Locale.ROOT);
        check(!lower.contains("honey") && !lower.contains("canary")
                && !lower.contains("duress") && !lower.contains("decoy"),
                "Display redaction stripped all forbidden stealth terms");

        Path root = Files.createTempDirectory("sv340-redact-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path realFile = work.resolve("Honey_Canary_Duress_Decoy_secret.txt");
            Files.writeString(realFile, "real unmodified path payload");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            char[] pass = "Stealth#340".toCharArray();
            char[] rec = "Recovery#Stealth340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(realFile), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();
            check(!Files.exists(realFile), "Real file sealed");

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);
            Path witness = VaultStorageV340.witnessPathFor(extShare2);

            store.beginAttempt(h, pepper, witness, null);
            VaultStorageV340.Workspace ws = store.unlock(h, pass, pepper);
            check(ws.matched() && ws.paths().get(0).endsWith("Honey_Canary_Duress_Decoy_secret.txt"),
                    "Internal path preserved unmodified");
            store.completeUnlock(h, ws, pass, pepper, witness);
            check(Files.readString(realFile).equals("real unmodified path payload"),
                    "Real file restored cleanly to unmodified path");

            ws.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Display-only stealth redaction preserves internal Paths while redacting UI strings.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testFailClosedCommitMarkerAndAtomicMove() throws Exception {
        Path root = Files.createTempDirectory("sv340-failclosed-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("doc.txt");
            Files.writeString(pf, "fail-closed payload");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            char[] pass = "FailClosed#340".toCharArray();
            char[] rec = "Recovery#FailClosed340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            // Interrupted commit marker must fail closed even when header is completely readable
            Files.writeString(store.getCommitMarkerFile(), "# INTERRUPTED");
            expectThrows(IOException.class, store::loadHeader,
                    "commitMarkerFile fails closed in loadHeader");
            Files.deleteIfExists(store.getCommitMarkerFile());

            // Non-atomic move must fail closed in both VaultStorageV340 and ForwardSecureAuditLogV340
            ForwardSecureAuditLogV340.AtomicMover nonAtomic = (src, dst) -> {
                throw new AtomicMoveNotSupportedException(src.toString(), dst.toString(), "Simulated unsupported atomic move");
            };
            Path srcTmp = ForwardSecureAuditLogV340.stageTempFile(root.resolve("audit_target.dat"), new byte[]{1, 2, 3});
            expectThrows(IOException.class, () ->
                    ForwardSecureAuditLogV340.atomicMoveStrict(srcTmp, root.resolve("audit_target.dat"), nonAtomic, null),
                    "ForwardSecureAuditLogV340 rejects non-atomic fallback");
            Files.deleteIfExists(srcTmp);

            VaultStorageV340 nonAtomicStore = new VaultStorageV340(
                    root.resolve("vault2"), (a, b) -> a.equals(b), nonAtomic);
            Path pf2 = work.resolve("doc2.txt");
            Files.writeString(pf2, "non-atomic test");
            expectThrows(IOException.class, () ->
                    nonAtomicStore.initializeVault(List.of(pf2), pass, List.of(), new char[0], rec,
                            root.resolve("usb").resolve("s2_na.svp"), null),
                    "VaultStorageV340 fails closed on AtomicMoveNotSupportedException");
            check(Files.isRegularFile(pf2), "Plaintext preserved when atomic move is unsupported");

            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Fail-closed commitMarkerFile and fail-closed ATOMIC_MOVE enforcement verified.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testCollisionSafeRestoreAndPartialCleanup() throws Exception {
        Path root = Files.createTempDirectory("sv340-restore-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path f1 = work.resolve("first.txt");
            Path f2 = work.resolve("second.txt");
            Files.writeString(f1, "first file 340");
            Files.writeString(f2, "second file 340");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            Path witness = VaultStorageV340.witnessPathFor(extShare2);
            char[] pass = "Restore#Pass340".toCharArray();
            char[] rec = "Restore#Rec340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(f1, f2), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);

            // 1. Refuse pre-existing restore target without overwriting it
            Files.writeString(f2, "existing collision file");
            store.beginAttempt(h, pepper, witness, null);
            VaultStorageV340.Workspace ws1 = store.unlock(h, pass, pepper);
            expectThrows(FileAlreadyExistsException.class, () ->
                    store.completeUnlock(h, ws1, pass, pepper, witness),
                    "collision-safe restore refuses pre-existing file");
            check(Files.readString(f2).equals("existing collision file"), "Pre-existing file not overwritten");
            check(!Files.exists(f1), "First file not left restored on collision abort");
            Files.deleteIfExists(f2);

            // 2. Audit append failure before moving staged files cleans up all temp files
            VaultStorageV340.Workspace ws2 = store.unlock(h, pass, pepper);
            expectThrows(RuntimeException.class, () ->
                    store.completeUnlockInternal(h, ws2, pass, pepper, witness, () -> {
                        throw new RuntimeException("Simulated audit append failure");
                    }, -1),
                    "audit append failure aborts restore");
            // Wait: RuntimeException caught by Exception in completeUnlockInternal
            check(!Files.exists(f1) && !Files.exists(f2), "No plaintext moved when audit fails");
            check(countTempFiles(work) == 0, "Zero restore temp files left after audit failure");

            // 3. Partial-restore cleanup when moving slot 1 fails after slot 0 already moved
            VaultStorageV340.Workspace ws3 = store.unlock(h, pass, pepper);
            expectThrows(IOException.class, () ->
                    store.completeUnlockInternal(h, ws3, pass, pepper, witness, null, 1),
                    "later slot move failure triggers partial-restore cleanup");
            check(!Files.exists(f1) && !Files.exists(f2),
                    "Slot 0 already-moved plaintext scrubbed and deleted after slot 1 failure");
            check(countTempFiles(work) == 0, "Zero restore temp files left after partial-move failure");

            // 4. Clean unlock restores both files
            VaultStorageV340.Workspace ws4 = store.unlock(h, pass, pepper);
            store.completeUnlock(h, ws4, pass, pepper, witness);
            check(Files.readString(f1).equals("first file 340") && Files.readString(f2).equals("second file 340"),
                    "Clean collision-safe restore succeeds");

            ws4.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Collision-safe restore, staged verification, and partial-restore cleanup verified.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testConcurrentEditProtectionOnReseal() throws Exception {
        Path root = Files.createTempDirectory("sv340-concurrent-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("notes.txt");
            Files.writeString(pf, "initial notes v1");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            Path witness = VaultStorageV340.witnessPathFor(extShare2);
            char[] pass = "Concurrent#340".toCharArray();
            char[] rec = "Recovery#Conc340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);
            store.beginAttempt(h, pepper, witness, null);
            VaultStorageV340.Workspace ws = store.unlock(h, pass, pepper);
            store.completeUnlock(h, ws, pass, pepper, witness);

            List<String> warnings = new ArrayList<>();
            VaultStorageV340.Workspace nextWs = store.sealWorkspaceInternal(
                    h, ws, pepper, true, null, () -> {
                        try {
                            Files.writeString(pf, "initial notes v1 -- CONCURRENT USER EDIT");
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    }, warnings::add);

            check(Files.isRegularFile(pf), "Concurrently edited plaintext retained on disk");
            check(Files.readString(pf).equals("initial notes v1 -- CONCURRENT USER EDIT"),
                    "User's concurrent edit preserved");
            check(warnings.stream().anyMatch(w -> w.contains("Concurrent modification detected")),
                    "Non-fatal concurrent-edit warning emitted");

            ws.wipe();
            nextWs.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Concurrent-edit protection on re-seal retained modified plaintext safely.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testCrossWorkspaceDuplicatePasswordRejection() throws Exception {
        Path root = Files.createTempDirectory("sv340-dup-pw-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("pri.txt");
            Path af = work.resolve("alt.txt");
            Files.writeString(pf, "primary");
            Files.writeString(af, "alternate");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            Path witness = VaultStorageV340.witnessPathFor(extShare2);
            char[] pri = "Primary#Pw340".toCharArray();
            char[] alt = "Alternate#Pw340".toCharArray();
            char[] rec = "Recovery#DupPw340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pri, List.of(af), alt, rec, extShare2, null);
            split.wipeAllShares();

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);
            store.beginAttempt(h, pepper, witness, null);
            VaultStorageV340.Workspace ws = store.unlock(h, pri, pepper);
            store.completeUnlock(h, ws, pri, pepper, witness);

            final VaultStorageV340.Header hInitial = h;
            expectThrows(IllegalArgumentException.class, () ->
                    store.updatePasswordForUnlockedPair(hInitial, ws, alt, pepper, witness),
                    "cross-workspace duplicate password rejected");

            // Original primary password must still unlock after rejection
            VaultStorageV340.Workspace reSealed = store.sealWorkspace(h, ws, pepper, true, null);
            ws.wipe();
            reSealed.wipe();
            h.wipe();

            h = store.loadHeader();
            VaultStorageV340.Workspace checkPri = store.unlock(h, pri, pepper);
            check(checkPri.matched() && checkPri.role() == VaultStorageV340.Role.PRIMARY,
                    "Original primary password preserved");
            checkPri.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pri);
            VaultStorage.wipe(alt);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Cross-workspace duplicate password rejected during password change.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testSimulatedSessionUiParityWithoutResettingAttempts() throws Exception {
        Path root = Files.createTempDirectory("sv340-sim-ui-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("real_doc.txt");
            Files.writeString(pf, "real content 340");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            Path witness = VaultStorageV340.witnessPathFor(extShare2);
            char[] pri = "Real#Pass340".toCharArray();
            char[] rec = "Recovery#Sim340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pri, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);

            // Drive 3 failed attempts -> persistent failedAttempts == 3, shieldLevel == 3
            for (int a = 1; a <= 3; a++) {
                store.beginAttempt(h, pepper, witness, null);
                VaultStorageV340.Workspace wrong = store.unlock(h, "bad-guess".toCharArray(), pepper);
                check(!wrong.matched(), "Wrong guess rejected");
                if (a == 3) {
                    store.finalizeFailedAttempt(h, pepper, true, witness, null);
                    store.materializeFallbackSession(h, wrong.seed(), "SESSION_INIT", pepper, witness);
                } else {
                    store.finalizeFailedAttempt(h, pepper, true, witness, null);
                }
                wrong.wipe();
            }

            SmartVaultV340Window.SessionUiState realUi = new SmartVaultV340Window.SessionUiState();
            realUi.enterRealSession(1);
            realUi.reLockSession();

            SmartVaultV340Window.SessionUiState simUi = new SmartVaultV340Window.SessionUiState();
            simUi.syncFromLoadedHeader(h);
            simUi.enterSimulatedSession(1);
            check(simUi.isSimulatedUnlocked() && simUi.getVisibleShieldLevel() == 0
                    && simUi.getVisibleFailedAttempts() == 0,
                    "Simulated session hides persistent shield/attempt counts");
            simUi.reLockSession();

            check(simUi.getBadgeText().equals(realUi.getBadgeText())
                    && simUi.formatStatusLine(false).equals(realUi.formatStatusLine(false)),
                    "Simulated session re-lock UI matches real unlock/re-lock state identically");

            // Reload persistent header from disk: real failedAttempts and shieldLevel MUST NOT be reset
            h.wipe();
            h = store.loadHeader();
            check(h.failedAttempts == 3 && h.shieldLevel == 3,
                    "Persistent authenticated failedAttempts (3) and shieldLevel (3) preserved");

            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pri);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Simulated session re-lock UI parity verified without resetting persistent attempts.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testShare2PermissionsWitnessAndRollbackRejection() throws Exception {
        Path root = Files.createTempDirectory("sv340-witness-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("host_doc.txt");
            Files.writeString(pf, "host witness payload");

            VaultStorageV340 store = new VaultStorageV340(
                    root.resolve("vault"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            Path extShare2 = root.resolve("usb").resolve("share2.svp");
            Path witness = VaultStorageV340.witnessPathFor(extShare2);
            char[] pass = "Witness#Pass340".toCharArray();
            char[] rec = "Witness#Rec340".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), pass, List.of(), new char[0], rec, extShare2, null);
            split.wipeAllShares();

            // Verify restrictive owner-only creation permissions on Share 2 and its witness
            verifyRestrictedPermissions(extShare2);
            verifyRestrictedPermissions(witness);

            VaultStorageV340.Header h = store.loadHeader();
            ShamirThresholdPepper.Share s2 = ShamirThresholdPepper.loadShareFile(extShare2);
            byte[] pepper = store.reconstructPepper(h, s2);
            store.verifyWitnessAgainstHost(h, witness);

            // Snapshot host state at t=1 (header, audit journal, audit log)
            byte[] snapHeader = Files.readAllBytes(store.getHeaderFile());
            byte[] snapJournal = Files.readAllBytes(store.getAuditJournalFile());
            byte[] snapLog = Files.readAllBytes(store.getAuditLogFile());

            // Advance host + external Share 2 witness at t=2 (failed attempt + ratchet + audit)
            store.beginAttempt(h, pepper, witness, null);
            store.finalizeFailedAttempt(h, pepper, true, witness, null);
            store.openAuditLog(h).appendEvent("AUTH_FAIL_LOG", 0, h.shieldLevel, null);
            // Unlock/audit update advances witness to t=2+
            VaultStorageV340.OwnerKeyBundle bundle =
                    VaultStorageV340.loadOwnerKeyBundle(store.getOwnerKeyFile(), rec);
            String suffix = VaultStorageV340.computeShiftSuffix(h, bundle.ownerKemPrivPkcs8());
            char[] pwWithSuffix = (new String(pass) + suffix).toCharArray();
            store.beginAttempt(h, pepper, witness, null);
            VaultStorageV340.Workspace ws = store.unlock(h, pwWithSuffix, pepper);
            store.completeUnlock(h, ws, pwWithSuffix, pepper, witness);
            ws.wipe();
            bundle.wipe();
            VaultStorage.wipe(pwWithSuffix);

            // Simulate whole-disk host snapshot rollback to t=1 while external Share 2 witness remains at newer t=2+
            Files.write(store.getHeaderFile(), snapHeader);
            Files.write(store.getAuditJournalFile(), snapJournal);
            Files.write(store.getAuditLogFile(), snapLog);

            VaultStorageV340.Header rewoundHeader = store.loadHeader();
            expectThrows(SecurityException.class, () ->
                    store.verifyWitnessAgainstHost(rewoundHeader, witness),
                    "host snapshot rollback rejected by Share 2 monotonic witness");
            expectThrows(SecurityException.class, () ->
                    store.beginAttempt(rewoundHeader, pepper, witness, null),
                    "beginAttempt rejects rewound host state");

            rewoundHeader.wipe();
            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Share 2 owner-only permissions, Ed25519 monotonic witness, and host rollback rejection.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testProvidersFixedHeaderParityAndExportFixtures() throws Exception {
        // Verify Ed25519AnchorSignerProvider 44B pubkey + 64B sig and X25519RatchetKemProvider
        RatchetKemProvider kem = RatchetKemProvider.forSuite(RatchetKemProvider.SUITE_CLASSICAL_X25519_ED25519);
        AnchorSignerProvider signer = AnchorSignerProvider.forSuite(RatchetKemProvider.SUITE_CLASSICAL_X25519_ED25519);
        KeyPair signKp = signer.generateSigningKeyPair();
        check(signKp.getPublic().getEncoded().length == 44, "Ed25519 X.509 pubkey is 44 bytes");
        byte[] sig = signer.sign(signKp.getPrivate(), "TEST".getBytes(StandardCharsets.US_ASCII), new byte[]{1, 2, 3});
        check(sig.length == 64, "Ed25519 signature is 64 bytes");
        check(signer.verify(signKp.getPublic(), "TEST".getBytes(StandardCharsets.US_ASCII), new byte[]{1, 2, 3}, sig),
                "Ed25519 signature verifies");

        Path root = Files.createTempDirectory("sv340-fixtures-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pfSingle = work.resolve("single_doc.txt");
            Path pfDual = work.resolve("dual_pri.txt");
            Path afDual = work.resolve("dual_alt.txt");
            Files.writeString(pfSingle, "single fixture content 340");
            Files.writeString(pfDual, "dual primary fixture content 340");
            Files.writeString(afDual, "dual alternate fixture content 340");

            VaultStorageV340 single = new VaultStorageV340(
                    root.resolve("single"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);
            VaultStorageV340 dual = new VaultStorageV340(
                    root.resolve("dual"), (a, b) -> a.equals(b), ForwardSecureAuditLogV340.STRICT_ATOMIC_MOVER);

            char[] pri = "Fixture#Primary340".toCharArray();
            char[] alt = "Fixture#Alternate340".toCharArray();
            char[] rec = "Fixture#Recovery340".toCharArray();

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

            // Also verify owner-pinned + Ed25519-signed audit log rejects forged root replacement
            VaultStorageV340.Header dh = dual.loadHeader();
            VaultStorageV340.OwnerKeyBundle bundle =
                    VaultStorageV340.loadOwnerKeyBundle(dual.getOwnerKeyFile(), rec);
            PrivateKey ownerKemSk = kem.decodePrivateKey(bundle.ownerKemPrivPkcs8());
            PublicKey ownerAnchorPk = signer.decodePublicKey(dh.ownerAnchorPublicKey);
            PublicKey ownerKemPk = kem.decodePublicKey(dh.ownerKemPublicKey);
            KeyPair attackerAnchorKp = signer.generateSigningKeyPair();

            ForwardSecureAuditLogV340 dualAudit = dual.openAuditLog(dh);
            ForwardSecureAuditLogV340.VerificationResult intactAudit = dualAudit.verifyChainWithOwnerKey(
                    ownerKemSk, ownerAnchorPk, bundle.auditRootPin(), dh.auditRootSignature);
            check(intactAudit.intact(), "Owner-pinned + Ed25519-signed audit verification passed");

            // Attacker substitutes a fresh k_0' sealed to ownerKemPk and signs with attacker's key
            ForwardSecureAuditLogV340 forgedAudit = new ForwardSecureAuditLogV340(
                    dual.getAuditLogFile(), dual.getAuditSealedK0File(), dual.getAuditJournalFile(),
                    dh.auditGenesisHash, kem, signer);
            ForwardSecureAuditLogV340.InitOutcome forgedOutcome =
                    forgedAudit.init(ownerKemPk, attackerAnchorKp.getPrivate(), null);
            ForwardSecureAuditLogV340.VerificationResult rejectedForged = forgedAudit.verifyChainWithOwnerKey(
                    ownerKemSk, ownerAnchorPk, bundle.auditRootPin(), dh.auditRootSignature);
            check(!rejectedForged.intact(), "Forged audit root rejected by owner pin + Ed25519 anchor");
            forgedOutcome.wipe();

            // Export header fixtures
            Path fixturesDir = Path.of("").toAbsolutePath().normalize().resolve("benchmarks").resolve("fixtures");
            Files.createDirectories(fixturesDir);
            Files.write(fixturesDir.resolve("v340_single_header.bin"), singleBytes);
            Files.write(fixturesDir.resolve("v340_dual_header.bin"), dualBytes);

            // Ratchet shield levels 1 and 2 and verify header size remains strictly constant
            ShamirThresholdPepper.Share ds2 = ShamirThresholdPepper.loadShareFile(dShare2);
            byte[] pepper = dual.reconstructPepper(dh, ds2);
            Path dWitness = VaultStorageV340.witnessPathFor(dShare2);

            dual.beginAttempt(dh, pepper, dWitness, null);
            dual.finalizeFailedAttempt(dh, pepper, true, dWitness, null);
            byte[] shield1Bytes = Files.readAllBytes(dual.getHeaderFile());

            dual.beginAttempt(dh, pepper, dWitness, null);
            dual.finalizeFailedAttempt(dh, pepper, true, dWitness, null);
            byte[] shield2Bytes = Files.readAllBytes(dual.getHeaderFile());

            check(shield1Bytes.length == singleBytes.length && shield2Bytes.length == singleBytes.length,
                    "v3.4.0 fixed header length constant across shield levels 0, 1, 2 (" + singleBytes.length + " bytes)");

            bundle.wipe();
            VaultStorage.tryDestroy(ownerKemSk);
            VaultStorage.tryDestroy(signKp.getPrivate());
            VaultStorage.tryDestroy(attackerAnchorKp.getPrivate());
            dh.wipe();
            ds2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pri);
            VaultStorage.wipe(alt);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] PQC-ready providers, audit signature pinning, and fixed header invariant ("
                    + singleBytes.length + " bytes) verified; fixtures exported.");
        } finally {
            deleteTree(root);
        }
    }

    private static void verifyRestrictedPermissions(Path path) throws IOException {
        PosixFileAttributeView posix = Files.getFileAttributeView(path, PosixFileAttributeView.class);
        if (posix != null) {
            Set<PosixFilePermission> perms = posix.readAttributes().permissions();
            check(perms.equals(EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)),
                    "POSIX permissions must be rw------- on " + path);
            return;
        }
        AclFileAttributeView acl = Files.getFileAttributeView(path, AclFileAttributeView.class);
        if (acl != null) {
            List<AclEntry> entries = acl.getAcl();
            check(entries.size() == 1 && entries.get(0).principal().equals(acl.getOwner()),
                    "Windows ACL must be restricted to owner only on " + path);
        }
    }

    private static long countTempFiles(Path dir) throws IOException {
        try (Stream<Path> s = Files.list(dir)) {
            return s.filter(p -> p.getFileName().toString().startsWith(".sv340-restore-")).count();
        }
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
