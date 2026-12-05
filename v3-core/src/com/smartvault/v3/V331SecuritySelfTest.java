package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Stream;

/**
 * Comprehensive security regression test suite for SmartVault v3.3.1 audit hardening.
 */
public final class V331SecuritySelfTest {

    private V331SecuritySelfTest() {}

    public static void main(String[] args) throws Exception {
        testShare2AndOverwriteGuards();
        testManifestMacPathBindingAndBatchCommitment();
        testOwnerVerifiableAuditLog();
        testPersistentAttemptsHardLockoutAndX25519Recovery();
        System.out.println("ALL V3.3.1 SECURITY TESTS: PASS");
    }

    private static void testShare2AndOverwriteGuards() throws Exception {
        Path root = Files.createTempDirectory("sv331-guard-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("guarded_primary.txt");
            Files.writeString(pf, "primary confidential payload");

            VaultStorageV331 single = new VaultStorageV331(root.resolve("single"));
            VaultStorageV331 dual = new VaultStorageV331(root.resolve("dual"));
            char[] primary = "Primary#Pass331".toCharArray();
            char[] alternate = "Alternate#Pass331".toCharArray();
            char[] recovery = "RecoveryPass331!".toCharArray();

            // 1. Null share2Path must be rejected
            expectThrows(IllegalArgumentException.class, () ->
                    single.initializeVault(List.of(pf), primary, List.of(), new char[0], recovery, null, true, null),
                    "null share2Path");

            // 2. Same-directory share2Path inside v331/ must be rejected
            Path sameDirShare = single.getVaultDir().resolve("external_token_share_2.svp");
            expectThrows(IllegalArgumentException.class, () ->
                    single.initializeVault(List.of(pf), primary, List.of(), new char[0], recovery, sameDirShare, true, null),
                    "same-directory share2Path");

            // 3. Same-filesystem share2Path without test override must be rejected
            Path extDir = root.resolve("external_share");
            Files.createDirectories(extDir);
            Path extShare1 = extDir.resolve("share2_single.svp");
            expectThrows(IllegalArgumentException.class, () ->
                    single.initializeVault(List.of(pf), primary, List.of(), new char[0], recovery, extShare1, false, null),
                    "same-filesystem share2Path without override");

            // Plaintext must NOT have been deleted on failed init
            check(Files.isRegularFile(pf), "Plaintext survived rejected init");

            // 4. Valid atomic initialization with override=true
            ShamirThresholdPepper.SplitResult sSplit = single.initializeVault(
                    List.of(pf), primary, List.of(), new char[0], recovery, extShare1, true, null);
            sSplit.wipeAllShares();
            check(!Files.exists(pf), "Plaintext deleted after commit verification");
            check(Files.isRegularFile(extShare1), "External Share 2 created");
            check(!Files.exists(single.getVaultDir().resolve("vault_v331.header.tmp")), "No leftover header .tmp");

            // 5. Overwrite guard: re-initializing when vault_v331.header exists must fail
            Path pfExtra = work.resolve("extra.txt");
            Files.writeString(pfExtra, "do not touch");
            expectThrows(IllegalStateException.class, () ->
                    single.initializeVault(List.of(pfExtra), primary, List.of(), new char[0], recovery, extShare1, true, null),
                    "overwrite existing vault");
            check(Files.isRegularFile(pfExtra), "Plaintext untouched after overwrite rejection");

            // 6. Dual-workspace fixed header size parity
            Path pf2 = work.resolve("guarded_primary_dual.txt");
            Path af2 = work.resolve("guarded_alt_dual.txt");
            Files.writeString(pf2, "dual primary payload");
            Files.writeString(af2, "dual alternate payload");
            Path extShare2 = extDir.resolve("share2_dual.svp");
            ShamirThresholdPepper.SplitResult dSplit = dual.initializeVault(
                    List.of(pf2), primary, List.of(af2), alternate, recovery, extShare2, true, null);
            dSplit.wipeAllShares();

            long singleLen = Files.size(single.getHeaderFile());
            long dualLen = Files.size(dual.getHeaderFile());
            check(singleLen == dualLen, "Single and dual header lengths match (" + singleLen + " vs " + dualLen + ")");

            VaultStorage.wipe(primary);
            VaultStorage.wipe(alternate);
            VaultStorage.wipe(recovery);
            System.out.println("[PASS] External Share 2 enforcement, overwrite guard, atomic init, and fixed header parity.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testManifestMacPathBindingAndBatchCommitment() throws Exception {
        Path root = Files.createTempDirectory("sv331-auth-");
        try {
            Path work = root.resolve("work");
            Path subA = work.resolve("dir_a");
            Path subB = work.resolve("dir_b");
            Files.createDirectories(subA);
            Files.createDirectories(subB);
            Path f1 = subA.resolve("report.txt");
            Files.writeString(f1, "sensitive report alpha");

            VaultStorageV331 store = new VaultStorageV331(root.resolve("vault"));
            Path extShare = root.resolve("usb").resolve("share2.svp");
            char[] pass = "Strong#Pass331".toCharArray();
            char[] rec = "Recovery#Pass331".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(f1), pass, List.of(), new char[0], rec, extShare, true, null);
            VaultStorageV331.Header h = store.loadHeader();
            byte[] pepper = store.reconstructPepper(h, new ShamirThresholdPepper.Share(2, Arrays.copyOf(split.share2().y(), 32)));
            split.wipeAllShares();

            // Wrong password remains oracle-free
            VaultStorageV331.Workspace wrong = store.unlock(h, "WrongPassword!".toCharArray(), pepper);
            check(!wrong.matched(), "Wrong password yields Role.NONE without exception");
            wrong.wipe();

            // 1. Manifest MAC tamper detection
            VaultStorageV331.Header tamperedMacHeader = store.loadHeader();
            tamperedMacHeader.manifestMacA[0] ^= 1;
            tamperedMacHeader.manifestMacB[0] ^= 1;
            expectThrows(AEADBadTagException.class, () ->
                    store.unlock(tamperedMacHeader, pass, pepper),
                    "tampered manifest MAC");
            tamperedMacHeader.wipe();

            // 2. Manifest ciphertext tamper detection
            VaultStorageV331.Header tamperedManHeader = store.loadHeader();
            tamperedManHeader.manifestA[24] ^= 1;
            tamperedManHeader.manifestB[24] ^= 1;
            expectThrows(AEADBadTagException.class, () ->
                    store.unlock(tamperedManHeader, pass, pepper),
                    "tampered manifest ciphertext");
            tamperedManHeader.wipe();

            // 3. Path-bound slot AAD check: same filename in dir_b must fail decryption of dir_a slot
            VaultStorageV331.Workspace ok = store.unlock(h, pass, pepper);
            check(ok.matched(), "Legitimate unlock matched");
            byte[] slotEnv = Files.readAllBytes(store.getVaultDir().resolve(ok.slots().get(0)));
            byte[] slotKey = VaultStorageV31.deriveSlotKey(ok.seed(), 0);
            byte[] wrongDirPathHash = VaultStorageV331.hashCanonicalPath(subB.resolve("report.txt"));
            expectThrows(AEADBadTagException.class, () ->
                    KeyCommittingAead.decryptSlot(slotKey, 0, wrongDirPathHash, slotEnv),
                    "same filename in different directory");
            VaultStorage.wipe(slotEnv);
            VaultStorage.wipe(slotKey);
            VaultStorage.wipe(wrongDirPathHash);

            // 4. Restore path traversal / internal directory check
            expectThrows(SecurityException.class, () ->
                    store.validateRestorePath(Path.of("relative/escape.txt")),
                    "relative restore path");
            expectThrows(SecurityException.class, () ->
                    store.validateRestorePath(work.resolve("..").resolve("escape.txt")),
                    "dot-dot traversal restore path");
            expectThrows(SecurityException.class, () ->
                    store.validateRestorePath(store.getVaultDir().resolve("vault_v331.header")),
                    "internal vault dir restore path");

            // 5. Batch-commitment tamper rejection before restoring any file
            Path slotPath = store.getVaultDir().resolve(ok.slots().get(0));
            byte[] origSlot = Files.readAllBytes(slotPath);
            byte[] badSlot = Arrays.copyOf(origSlot, origSlot.length);
            badSlot[KeyCommittingAead.SLOT_MAGIC.length + KeyCommittingAead.NONCE_BYTES] ^= 1; // flip 1 byte in C_key
            Files.write(slotPath, badSlot);
            expectThrows(AEADBadTagException.class, () ->
                    store.completeUnlock(h, ok, pass, pepper),
                    "tampered slot commitment");
            check(!Files.exists(f1), "No file restored when batch commitment fails");
            Files.write(slotPath, origSlot);

            // Clean restore succeeds
            store.completeUnlock(h, ok, pass, pepper);
            check(Files.readString(f1).equals("sensitive report alpha"), "Restored file matches original");
            ok.wipe();
            h.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(pass);
            VaultStorage.wipe(rec);
            System.out.println("[PASS] Manifest MAC, canonical path-bound slot AAD, traversal guard, and batch commitment verified.");
        } finally {
            deleteTree(root);
        }
    }

    private static void testOwnerVerifiableAuditLog() throws Exception {
        Path root = Files.createTempDirectory("sv331-audit-");
        try {
            KeyPair ownerKp = VaultStorage.generateX25519KeyPair();
            KeyPair wrongKp = VaultStorage.generateX25519KeyPair();
            byte[] salt = new byte[16];
            VaultStorage.fillRandomBytes(salt);
            byte[] genesis = ForwardSecureAuditLogV331.computeGenesisHash(salt);

            Path logFile = root.resolve("audit_chain.log");
            Path keyFile = root.resolve(".audit_chain.key");
            Path k0File = root.resolve(".audit_k0.sealed");
            Path tailFile = root.resolve(".audit_tail.anchor");

            ForwardSecureAuditLogV331 audit = new ForwardSecureAuditLogV331(
                    logFile, keyFile, k0File, tailFile, genesis);
            audit.init(ownerKp.getPublic(), null);

            audit.appendPayloadEntry("2026-12-05T00:00:00Z | tok0 | 0 | AUTH_OK | 0", null);
            audit.appendPayloadEntry("2026-12-05T00:01:00Z | tok1 | 0 | COERCION_ACCESS | 1", null);
            audit.appendPayloadEntry("2026-12-05T00:02:00Z | tok2 | 0 | AUTH_FAIL | 2", null);

            ForwardSecureAuditLogV331.VerificationResult pubOk = audit.verifyChain();
            ForwardSecureAuditLogV331.VerificationResult ownerOk = audit.verifyChainWithOwnerKey(ownerKp.getPrivate());
            check(pubOk.intact() && pubOk.entriesVerified() == 3, "Public chain intact (3 entries)");
            check(ownerOk.intact() && ownerOk.entriesVerified() == 3, "Owner-key chain intact (3 entries)");

            // Wrong owner private key must fail
            ForwardSecureAuditLogV331.VerificationResult wrongRes = audit.verifyChainWithOwnerKey(wrongKp.getPrivate());
            check(!wrongRes.intact(), "Wrong owner key rejected");

            // Forge entry seq=1 AND recompute valid public prev/hash chain through seq=2 WITHOUT knowing k_1
            List<String> lines = new ArrayList<>(Files.readAllLines(logFile, StandardCharsets.UTF_8));
            String[] p1 = lines.get(1).split(" \\| ", 5);
            String[] p2 = lines.get(2).split(" \\| ", 5);

            String forgedPayload1 = "2026-12-05T00:01:00Z | tok1 | 0 | FORGED_BENIGN | 1";
            byte[] prev1 = fromHex(p1[1].substring(5).trim());
            byte[] forgedHash1 = sha256(prev1, forgedPayload1.getBytes(StandardCharsets.UTF_8));
            // Attacker leaves old MAC on seq=1 (cannot compute HMAC under destroyed k_1)
            lines.set(1, String.format("seq=1 | prev=%s | hash=%s | %s | %s",
                    toHex(prev1), toHex(forgedHash1), p1[3], forgedPayload1));

            // Attacker also fixes seq=2 prev & hash so public hash chain looks completely valid!
            byte[] forgedHash2 = sha256(forgedHash1, p2[4].getBytes(StandardCharsets.UTF_8));
            lines.set(2, String.format("seq=2 | prev=%s | hash=%s | %s | %s",
                    toHex(forgedHash1), toHex(forgedHash2), p2[3], p2[4]));
            Files.write(logFile, lines, StandardCharsets.UTF_8);

            ForwardSecureAuditLogV331.VerificationResult pubAfterForge = audit.verifyChain();
            ForwardSecureAuditLogV331.VerificationResult ownerAfterForge = audit.verifyChainWithOwnerKey(ownerKp.getPrivate());
            check(pubAfterForge.intact(), "Public hash chain alone was fooled by recomputed hashes");
            check(!ownerAfterForge.intact(), "Owner-key verification rejected forged entry without k_i");

            // Also test truncation detection via tail anchor
            List<String> truncated = List.of(lines.get(0));
            Files.write(logFile, truncated, StandardCharsets.UTF_8);
            ForwardSecureAuditLogV331.VerificationResult ownerAfterTrunc = audit.verifyChainWithOwnerKey(ownerKp.getPrivate());
            check(!ownerAfterTrunc.intact(), "Owner-key verification rejected truncated log via tail anchor");

            VaultStorage.tryDestroy(ownerKp.getPrivate());
            VaultStorage.tryDestroy(wrongKp.getPrivate());
            System.out.println("[PASS] Owner-verifiable audit log (sealed k_0, ratcheted HMACs, tail anchor, forgery & truncation rejection).");
        } finally {
            deleteTree(root);
        }
    }

    private static void testPersistentAttemptsHardLockoutAndX25519Recovery() throws Exception {
        Path root = Files.createTempDirectory("sv331-lock-");
        try {
            Path work = root.resolve("work");
            Files.createDirectories(work);
            Path pf = work.resolve("primary_secret.txt");
            Path af = work.resolve("alt_secret.txt");
            Files.writeString(pf, "primary secret 331");
            Files.writeString(af, "alternate secret 331");

            VaultStorageV331 store = new VaultStorageV331(root.resolve("vault"));
            Path extShare = root.resolve("usb").resolve("share2.svp");
            char[] primary = "Primary#331".toCharArray();
            char[] alternate = "Alternate#331".toCharArray();
            char[] recovery = "RecoveryPassphrase#331".toCharArray();

            ShamirThresholdPepper.SplitResult split = store.initializeVault(
                    List.of(pf), primary, List.of(af), alternate, recovery, extShare, true, null);
            ShamirThresholdPepper.Share s2 = new ShamirThresholdPepper.Share(2, Arrays.copyOf(split.share2().y(), 32));
            split.wipeAllShares();

            VaultStorageV331.Header h = store.loadHeader();
            byte[] pepper = store.reconstructPepper(h, s2);

            // Fail 2 times with X25519 ratcheting enabled, reloading header from disk each time
            store.recordFailedAttempt(h, pepper, true, null);
            h.wipe();
            h = store.loadHeader();
            check(h.failedAttempts == 1 && h.shieldLevel == 1 && !h.hardLocked, "Persisted attempt 1 & shield 1");

            store.recordFailedAttempt(h, pepper, true, null);
            h.wipe();
            h = store.loadHeader();
            check(h.failedAttempts == 2 && h.shieldLevel == 2 && !h.hardLocked, "Persisted attempt 2 & shield 2");

            // Base password without X25519 shift suffix must NOT unlock while shieldLevel == 2
            VaultStorageV331.Workspace noSuffix = store.unlock(h, primary, pepper);
            check(!noSuffix.matched(), "Base password rejected while shieldLevel == 2");
            noSuffix.wipe();

            // Recover suffix via .svkey and unlock Alternate workspace cleanly
            byte[] ownerPrivBytes = EncryptedKeyStore.loadDecryptedKey(store.getOwnerKeyFile(), recovery);
            String suffix = VaultStorageV331.computeShiftSuffix(h, ownerPrivBytes);
            VaultStorage.wipe(ownerPrivBytes);
            check(suffix.length() == 2, "Recovered 2-char X25519 shift suffix");

            char[] altWithSuffix = (new String(alternate) + suffix).toCharArray();
            VaultStorageV331.Workspace altUnlock = store.unlock(h, altWithSuffix, pepper);
            check(altUnlock.matched() && altUnlock.role() == VaultStorageV331.Role.ALTERNATE, "Alternate unlock with X25519 suffix");
            store.completeUnlock(h, altUnlock, altWithSuffix, pepper);
            VaultStorage.wipe(altWithSuffix);
            check(Files.readString(af).equals("alternate secret 331"), "Alternate file restored");

            // Re-seal alternate workspace
            VaultStorageV331.Workspace reSealed = store.sealWorkspace(h, altUnlock, pepper, true, null);
            reSealed.wipe();
            altUnlock.wipe();
            h.wipe();

            // Reload header: shield & attempts reset to 0, audit log owner-verifiable
            h = store.loadHeader();
            check(h.failedAttempts == 0 && h.shieldLevel == 0, "Attempts & shield reset to 0 after real unlock");
            byte[] priv2 = EncryptedKeyStore.loadDecryptedKey(store.getOwnerKeyFile(), recovery);
            PrivateKey ownerSk = KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(priv2));
            ForwardSecureAuditLogV331.VerificationResult auditRes = store.openAuditLog(h).verifyChainWithOwnerKey(ownerSk);
            VaultStorage.wipe(priv2);
            VaultStorage.tryDestroy(ownerSk);
            check(auditRes.intact() && auditRes.entriesVerified() == 1, "Alternate COERCION_ACCESS audit entry owner-verified");

            // Primary workspace remains unlockable at shield 0 after alternate peeled shared X25519 layers
            VaultStorageV331.Workspace priUnlock = store.unlock(h, primary, pepper);
            check(priUnlock.matched() && priUnlock.role() == VaultStorageV331.Role.PRIMARY, "Primary remains unlockable after alternate unlock");
            priUnlock.wipe();

            // Drive failed attempts to MAX_ATTEMPTS (5) and verify hard lockout + shredding
            for (int a = 1; a <= VaultStorageV331.MAX_ATTEMPTS; a++) {
                store.recordFailedAttempt(h, pepper, a < 3, null);
            }
            h.wipe();
            h = store.loadHeader();
            check(h.failedAttempts == VaultStorageV331.MAX_ATTEMPTS && h.hardLocked, "Hard locked persisted at attempt 5");
            check(!Files.exists(store.getShare1File()), "Share 1 shredded and deleted on hard lockout");
            check(allZero(h.envelopeA) && allZero(h.envelopeB) && allZero(h.pepperCommitment), "Header key material shredded");

            VaultStorageV331.Header lockedHeader = h;
            expectThrows(Exception.class, () -> store.unlock(lockedHeader, primary, pepper), "unlock after hard lockout");
            expectThrows(Exception.class, () -> store.reconstructPepper(lockedHeader, s2), "pepper reconstruction after hard lockout");

            h.wipe();
            s2.wipe();
            VaultStorage.wipe(pepper);
            VaultStorage.wipe(primary);
            VaultStorage.wipe(alternate);
            VaultStorage.wipe(recovery);
            System.out.println("[PASS] Persistent attempt counter, X25519 ratcheting, .svkey recovery, dual-workspace peel, and hard lockout shredding.");
        } finally {
            deleteTree(root);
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

    private static boolean allZero(byte[] data) {
        for (byte b : data) {
            if (b != 0) return false;
        }
        return true;
    }

    private static byte[] sha256(byte[] a, byte[] b) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(a);
        md.update(b);
        return md.digest();
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) ((Character.digit(hex.charAt(i * 2), 16) << 4)
                    | Character.digit(hex.charAt(i * 2 + 1), 16));
        }
        return out;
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
