package com.smartvault.v4;

import com.smartvault.v3.ShamirThresholdPepper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Comprehensive headless security self-test for SmartVault v4.0.0 (Post-Quantum Core &amp; Living CBOM).
 * <p>
 * Asserts the literal {@code FIXED_HEADER_BYTES == 26995} constant, verifies O(1) header
 * invariance across shield levels 0–4, tests hybrid {@code X25519 + ML-KEM-768} owner recovery,
 * tests hybrid {@code Ed25519 + ML-DSA-65} dual-signature verification (failing if either signature
 * is tampered), verifies unlock-time {@code FileStore} rejection, tests CBOM JSON/CSV export,
 * and exports {@code benchmarks/fixtures/v400_single_header.bin} and
 * {@code benchmarks/fixtures/v400_dual_header.bin}.
 */
public final class V400SecuritySelfTest {

    private static final int EXPECTED_FIXED_HEADER_BYTES = 26995;

    private V400SecuritySelfTest() {}

    public static void main(String[] args) throws Exception {
        System.out.println("=== SmartVault v4.0.0 Post-Quantum Security Self-Test ===");

        // 0. Assert literal FIXED_HEADER_BYTES constant
        assertEqual(EXPECTED_FIXED_HEADER_BYTES, VaultStorageV400.FIXED_HEADER_BYTES,
                "FIXED_HEADER_BYTES literal constant");
        System.out.println("[PASS] Literal FIXED_HEADER_BYTES == " + VaultStorageV400.FIXED_HEADER_BYTES);

        testHybridKemAndSignerPrimitives();
        testDisplayRedactionAndUiParity();
        testCbomExport();
        testFailClosedCommitMarkerAndAtomicMove();
        testUnlockTimeFileStoreRejection();
        testHeaderInvarianceAndHybridRecoveryAndFixtures();
        testHybridWitnessRollbackAndPartialSigTamper();
        testCollisionSafeRestoreAndPartialCleanup();
        testConcurrentEditPreservationOnReseal();
        testCrossWorkspaceDuplicatePasswordRejection();
        testAuditLogOwnerPinAndNoPasswordHashes();
        testOfflineFallbackSession();

        System.out.println("PASS: SmartVault v4.0.0 Security Self-Test (FIXED_HEADER_BYTES="
                + VaultStorageV400.FIXED_HEADER_BYTES + ")");
    }

    private static void testHybridKemAndSignerPrimitives() throws Exception {
        HybridKemProviderV400.HybridKeyPair kp = HybridKemProviderV400.INSTANCE.generateOwnerKeyPair();
        byte[] salt = new byte[16];
        Arrays.fill(salt, (byte) 0x42);

        HybridKemProviderV400.InitialRatchet init =
                HybridKemProviderV400.INSTANCE.encapsulateInitialRatchet(kp.publicKey(), salt);
        byte[] decR0 = HybridKemProviderV400.INSTANCE.decapsulateInitialRatchet(
                kp.privateKey(), init.capsule(), salt);
        assertTrue(Arrays.equals(init.r0(), decR0), "Hybrid X25519+ML-KEM-768 R_0 mismatch");

        // Verify tampering with ML-KEM ciphertext alters R_0 (implicit rejection)
        byte[] badCt = Arrays.copyOf(init.capsule().mlKemCiphertext(),
                init.capsule().mlKemCiphertext().length);
        badCt[10] ^= 0x5A;
        byte[] badR0 = HybridKemProviderV400.INSTANCE.decapsulateInitialRatchet(
                kp.privateKey(),
                new HybridKemProviderV400.RatchetCapsule(init.capsule().x25519EphPub(), badCt),
                salt);
        assertTrue(!Arrays.equals(init.r0(), badR0), "Tampered ML-KEM ciphertext must yield different R_0");

        // Verify hybrid Ed25519 + ML-DSA-65 dual-sig rejects if EITHER signature is flipped
        HybridAnchorSignerV400.HybridKeyPair sigKp = HybridAnchorSignerV400.INSTANCE.generateSigningKeyPair();
        byte[] ctx = "SV400-TEST-CTX".getBytes(StandardCharsets.US_ASCII);
        byte[] msg = "dual-sign-payload".getBytes(StandardCharsets.UTF_8);
        HybridAnchorSignerV400.HybridSignature sig =
                HybridAnchorSignerV400.INSTANCE.sign(sigKp.privateKey(), ctx, msg);
        assertTrue(HybridAnchorSignerV400.INSTANCE.verify(sigKp.publicKey(), ctx, msg, sig),
                "Valid hybrid signature must pass");

        byte[] badEd = Arrays.copyOf(sig.ed25519Sig(), sig.ed25519Sig().length);
        badEd[0] ^= 0x01;
        assertTrue(!HybridAnchorSignerV400.INSTANCE.verify(
                        sigKp.publicKey(), ctx, msg,
                        new HybridAnchorSignerV400.HybridSignature(badEd, sig.mlDsaSig())),
                "Flipped Ed25519 signature must fail hybrid verification");

        byte[] badMl = Arrays.copyOf(sig.mlDsaSig(), sig.mlDsaSig().length);
        badMl[0] ^= 0x01;
        assertTrue(!HybridAnchorSignerV400.INSTANCE.verify(
                        sigKp.publicKey(), ctx, msg,
                        new HybridAnchorSignerV400.HybridSignature(sig.ed25519Sig(), badMl)),
                "Flipped ML-DSA-65 signature must fail hybrid verification");

        init.wipe();
        kp.privateKey().wipe();
        sigKp.privateKey().wipe();
        System.out.println("[PASS] Hybrid X25519+ML-KEM-768 and Ed25519+ML-DSA-65 primitives");
    }

    private static void testDisplayRedactionAndUiParity() {
        String raw = "C:\\data\\Honey_Decoy_canary_DURESS_report.txt";
        String redacted = SmartVaultV400Window.redactDisplayText(raw);
        assertTrue(!redacted.toLowerCase().contains("honey"), "Redaction leaked 'honey'");
        assertTrue(!redacted.toLowerCase().contains("decoy"), "Redaction leaked 'decoy'");
        assertTrue(!redacted.toLowerCase().contains("canary"), "Redaction leaked 'canary'");
        assertTrue(!redacted.toLowerCase().contains("duress"), "Redaction leaked 'duress'");

        SmartVaultV400Window.SessionUiState ui = new SmartVaultV400Window.SessionUiState();
        VaultStorageV400.Header h = new VaultStorageV400.Header();
        h.shieldLevel = 3;
        h.failedAttempts = 3;
        ui.syncFromLoadedHeader(h);
        ui.enterSimulatedSession(2);
        assertEqual(0, ui.getVisibleShieldLevel(), "Simulated session visible shield");
        assertEqual(0, ui.getVisibleFailedAttempts(), "Simulated session visible attempts");
        ui.reLockSession();
        assertEqual(0, ui.getVisibleShieldLevel(), "Re-lock visible shield parity");
        assertEqual(0, ui.getVisibleFailedAttempts(), "Re-lock visible attempts parity");
        // Persistent header must remain untouched by simulated session UI transitions
        assertEqual(3, h.shieldLevel, "Persistent shield untouched");
        assertEqual(3, h.failedAttempts, "Persistent attempts untouched");
        System.out.println("[PASS] Display-only stealth redaction and simulated UI parity");
    }

    private static void testCbomExport() throws IOException {
        Path tmp = Files.createTempDirectory("sv400_cbom_");
        try {
            Path jsonPath = tmp.resolve("cbom.json");
            Path csvPath = tmp.resolve("cbom.csv");
            Instant rot = Instant.parse("2026-12-28T00:00:00Z");

            CbomExporterV400.exportJson(jsonPath, rot, 2, VaultStorageV400.FIXED_HEADER_BYTES, 5.0, 2.0, 10.0);
            CbomExporterV400.exportCsv(csvPath, rot, 2, 5.0, 2.0, 10.0);

            String json = Files.readString(jsonPath, StandardCharsets.UTF_8);
            String csv = Files.readString(csvPath, StandardCharsets.UTF_8);

            for (String required : List.of(
                    "RBI-Q-SAFE-SETU-Annex-III-v1", "0x02", "Hybrid-X25519-MLKEM768+Ed25519-MLDSA65",
                    "ML-KEM-768", "ML-DSA-65", "X25519", "Ed25519", "Argon2id",
                    "26995", "2026-12-28T00:00:00Z", "SHORT", "MEDIUM",
                    "domainA_component", "domainB_publicKeyBytes", "domainC_standard",
                    "domainD_rotationTimestamp", "domainE_moscaRiskTag")) {
                assertTrue(json.contains(required), "CBOM JSON missing: " + required);
            }
            assertTrue(csv.contains("ML-KEM-768") && csv.contains("ML-DSA-65")
                    && csv.contains("0x02") && csv.contains("mosca_risk_tag"),
                    "CBOM CSV missing required columns/values");

            // Check LONG risk trigger when X + Y >= Z for classical-only baseline
            assertEqual(CbomExporterV400.MoscaRisk.LONG,
                    CbomExporterV400.computeMoscaRiskTag(8.0, 3.0, 10.0, false),
                    "Mosca LONG risk");
            assertEqual(CbomExporterV400.MoscaRisk.SHORT,
                    CbomExporterV400.computeMoscaRiskTag(8.0, 3.0, 10.0, true),
                    "Mosca SHORT risk for PQC hybrid");
            System.out.println("[PASS] Living CBOM JSON & CSV export (RBI Q-SAFE / SETU Annex III Domains A-E)");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testFailClosedCommitMarkerAndAtomicMove() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_failclosed_");
        try {
            Path base = tmp.resolve("home");
            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            st.ensureDirectories();
            Files.writeString(st.getCommitMarkerFile(), "INTERRUPTED", StandardCharsets.UTF_8);

            assertThrows(IOException.class, st::ensureNoInterruptedInitialization,
                    "Existing commitMarkerFile must fail closed");

            ForwardSecureAuditLogV400.AtomicMover unsupportedMover = (s, d) -> {
                throw new AtomicMoveNotSupportedException(s.toString(), d.toString(), "simulated");
            };
            Path src = tmp.resolve("a.tmp");
            Path dst = tmp.resolve("a.dat");
            Files.writeString(src, "x", StandardCharsets.UTF_8);
            assertThrows(IOException.class,
                    () -> ForwardSecureAuditLogV400.atomicMoveStrict(src, dst, unsupportedMover, null),
                    "AtomicMoveNotSupportedException must fail closed");
            System.out.println("[PASS] Fail-closed commit marker and strict ATOMIC_MOVE");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testUnlockTimeFileStoreRejection() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_filestore_");
        try {
            Path base = tmp.resolve("home");
            Path extDir = tmp.resolve("ext");
            Files.createDirectories(extDir);
            Path s2 = extDir.resolve("share2.svp");

            // Allow init with distinct-store comparator
            VaultStorageV400 initStorage = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            Path pFile = tmp.resolve("doc.txt");
            Files.writeString(pFile, "top secret v4", StandardCharsets.UTF_8);

            ShamirThresholdPepper.SplitResult split = initStorage.initializeVault(
                    List.of(pFile), "primary-pass".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            // At unlock time, simulate Share 2 now being on the SAME FileStore
            VaultStorageV400 unlockSameStore = new VaultStorageV400(
                    base, (a, b) -> true, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            VaultStorageV400.Header h = unlockSameStore.loadHeader();
            assertThrows(IllegalArgumentException.class,
                    () -> unlockSameStore.reconstructPepperFromShare2File(h, s2),
                    "Unlock-time FileStore check must reject Share 2 on same volume");
            h.wipe();
            System.out.println("[PASS] Unlock-time Share 2 FileStore separation rejection");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testHeaderInvarianceAndHybridRecoveryAndFixtures() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_invar_");
        try {
            // 1. Single workspace vault -> export v400_single_header.bin
            Path singleBase = tmp.resolve("single_home");
            Path singleExt = tmp.resolve("single_ext");
            Files.createDirectories(singleExt);
            Path singleS2 = singleExt.resolve("s2.svp");
            Path singleFile = tmp.resolve("single_doc.txt");
            Files.writeString(singleFile, "Single workspace PQ payload", StandardCharsets.UTF_8);

            VaultStorageV400 singleStorage = new VaultStorageV400(
                    singleBase, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult singleSplit = singleStorage.initializeVault(
                    List.of(singleFile), "SinglePass!1".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), singleS2, null);
            singleSplit.wipeAllShares();

            byte[] singleHeaderBytes = Files.readAllBytes(singleStorage.getHeaderFile());
            assertEqual(EXPECTED_FIXED_HEADER_BYTES, singleHeaderBytes.length,
                    "Single workspace header literal byte length");

            // 2. Dual workspace vault -> export v400_dual_header.bin & verify O(1) invariance across shield 0..4
            Path dualBase = tmp.resolve("dual_home");
            Path dualExt = tmp.resolve("dual_ext");
            Files.createDirectories(dualExt);
            Path dualS2 = dualExt.resolve("s2.svp");
            Path pFile = tmp.resolve("primary_doc.txt");
            Path aFile = tmp.resolve("alt_doc.txt");
            Files.writeString(pFile, "Primary workspace PQ payload", StandardCharsets.UTF_8);
            Files.writeString(aFile, "Alternate workspace PQ payload", StandardCharsets.UTF_8);

            VaultStorageV400 dualStorage = new VaultStorageV400(
                    dualBase, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult dualSplit = dualStorage.initializeVault(
                    List.of(pFile), "PrimaryPass!1".toCharArray(),
                    List.of(aFile), "AltPass!2".toCharArray(),
                    "RecoveryPass!42".toCharArray(), dualS2, null);
            dualSplit.wipeAllShares();

            byte[] dualHeaderBytes = Files.readAllBytes(dualStorage.getHeaderFile());
            assertEqual(EXPECTED_FIXED_HEADER_BYTES, dualHeaderBytes.length,
                    "Dual workspace header literal byte length");
            assertEqual(singleHeaderBytes.length, dualHeaderBytes.length,
                    "Single and dual header byte lengths must match");

            // Export fixtures to benchmarks/fixtures/
            Path fixturesDir = Path.of("benchmarks", "fixtures");
            Files.createDirectories(fixturesDir);
            Files.write(fixturesDir.resolve("v400_single_header.bin"), singleHeaderBytes);
            Files.write(fixturesDir.resolve("v400_dual_header.bin"), dualHeaderBytes);

            // Ratchet shield levels 0 -> 1 -> 2 -> 3 -> 4 and assert O(1) constant size at every step
            VaultStorageV400.Header h = dualStorage.loadHeader();
            byte[] pepper = dualStorage.reconstructPepperFromShare2File(h, dualS2);
            Path witness = VaultStorageV400.witnessPathFor(dualS2);

            for (int level = 1; level <= 4; level++) {
                dualStorage.beginAttempt(h, pepper, witness, null);
                dualStorage.finalizeFailedAttempt(h, pepper, true, witness, null);
                assertEqual(level, h.shieldLevel, "Shield level after ratchet");
                byte[] diskBytes = Files.readAllBytes(dualStorage.getHeaderFile());
                assertEqual(EXPECTED_FIXED_HEADER_BYTES, diskBytes.length,
                        "O(1) header size at shield level " + level);
            }

            // Recover shift suffix using hybrid X25519 + ML-KEM-768 owner private key bundle
            VaultStorageV400.OwnerKeyBundle bundle = VaultStorageV400.loadOwnerKeyBundle(
                    dualStorage.getOwnerKeyFile(), "RecoveryPass!42".toCharArray());
            String suffix = VaultStorageV400.computeShiftSuffix(h, bundle.ownerKemPrivateKey());
            assertEqual(4, suffix.length(), "Recovered hybrid shift suffix length");

            // Unlock PRIMARY workspace with base password + recovered hybrid suffix
            char[] fullPrimary = ("PrimaryPass!1" + suffix).toCharArray();
            VaultStorageV400.Workspace unlocked = dualStorage.unlock(h, fullPrimary, pepper);
            assertEqual(VaultStorageV400.Role.PRIMARY, unlocked.role(), "Primary unlock via hybrid suffix");
            dualStorage.completeUnlock(h, unlocked, fullPrimary, pepper, witness);
            assertEqual("Primary workspace PQ payload",
                    Files.readString(pFile, StandardCharsets.UTF_8), "Restored primary content");

            // Re-seal (advancing external hybrid witness), ratchet once, and unlock ALTERNATE workspace with AltPass!2 + suffix
            VaultStorageV400.Workspace resealed = dualStorage.sealWorkspace(h, unlocked, pepper, witness, true, null);
            resealed.wipe();
            unlocked.wipe();

            dualStorage.beginAttempt(h, pepper, witness, null);
            dualStorage.finalizeFailedAttempt(h, pepper, true, witness, null);
            String altSuffix = VaultStorageV400.computeShiftSuffix(h, bundle.ownerKemPrivateKey());
            char[] fullAlt = ("AltPass!2" + altSuffix).toCharArray();
            VaultStorageV400.Workspace altWs = dualStorage.unlock(h, fullAlt, pepper);
            assertEqual(VaultStorageV400.Role.ALTERNATE, altWs.role(), "Alternate unlock via hybrid suffix");
            dualStorage.completeUnlock(h, altWs, fullAlt, pepper, witness);
            assertEqual("Alternate workspace PQ payload",
                    Files.readString(aFile, StandardCharsets.UTF_8), "Restored alternate content");
            altWs.wipe();

            bundle.wipe();
            h.wipe();
            System.out.println("[PASS] O(1) SV400 header invariance (0-4), hybrid X25519+ML-KEM-768 recovery, and fixtures exported");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testHybridWitnessRollbackAndPartialSigTamper() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_witness_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path witness = VaultStorageV400.witnessPathFor(s2);
            Path pFile = tmp.resolve("w.txt");
            Files.writeString(pFile, "witness test", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(pFile), "Pass!123".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            // Snapshot older host header before advancing witness
            byte[] oldHeader = Files.readAllBytes(st.getHeaderFile());
            VaultStorageV400.Header h = st.loadHeader();
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            st.beginAttempt(h, pepper, witness, null);
            st.finalizeFailedAttempt(h, pepper, true, witness, null);

            // Rewind host header -> must be rejected by external hybrid witness
            Files.write(st.getHeaderFile(), oldHeader);
            VaultStorageV400.Header rewound = st.loadHeader();
            assertThrows(SecurityException.class,
                    () -> st.verifyWitnessAgainstHost(rewound, witness),
                    "Host snapshot rollback must be rejected by hybrid witness");

            // Flip 1 byte in Ed25519 signature portion of witness -> must reject
            byte[] origWitness = Files.readAllBytes(witness);
            int edSigOffset = origWitness.length - HybridAnchorSignerV400.MLDSA65_SIG_BYTES
                    - HybridAnchorSignerV400.ED25519_SIG_BYTES;
            byte[] edTampered = Arrays.copyOf(origWitness, origWitness.length);
            edTampered[edSigOffset] ^= 0x01;
            Files.write(witness, edTampered);
            assertThrows(GeneralSecurityException.class,
                    () -> st.verifyWitnessAgainstHost(h, witness),
                    "Tampered Ed25519 witness signature must fail");

            // Flip 1 byte in ML-DSA-65 signature portion of witness -> must reject
            byte[] mlTampered = Arrays.copyOf(origWitness, origWitness.length);
            mlTampered[mlTampered.length - 1] ^= 0x01;
            Files.write(witness, mlTampered);
            assertThrows(GeneralSecurityException.class,
                    () -> st.verifyWitnessAgainstHost(h, witness),
                    "Tampered ML-DSA-65 witness signature must fail");

            rewound.wipe();
            h.wipe();
            System.out.println("[PASS] Hybrid Ed25519+ML-DSA-65 witness rollback & partial signature tamper rejection");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testCollisionSafeRestoreAndPartialCleanup() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_restore_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path f1 = tmp.resolve("one.txt");
            Path f2 = tmp.resolve("two.txt");
            Files.writeString(f1, "file one", StandardCharsets.UTF_8);
            Files.writeString(f2, "file two", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(f1, f2), "Pass!123".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            VaultStorageV400.Header h = st.loadHeader();
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            VaultStorageV400.Workspace ws = st.unlock(h, "Pass!123".toCharArray(), pepper);

            // Simulate pre-existing target -> must refuse overwrite
            Files.writeString(f1, "do not overwrite", StandardCharsets.UTF_8);
            assertThrows(FileAlreadyExistsException.class,
                    () -> st.completeUnlock(h, ws, "Pass!123".toCharArray(), pepper, null),
                    "Restore must refuse to overwrite pre-existing file");
            assertEqual("do not overwrite", Files.readString(f1, StandardCharsets.UTF_8),
                    "Pre-existing target preserved");
            Files.deleteIfExists(f1);

            // Re-unlock and fail after moving slot 0 -> slot 0 must be scrubbed and deleted
            VaultStorageV400.Workspace ws2 = st.unlock(h, "Pass!123".toCharArray(), pepper);
            assertThrows(IOException.class,
                    () -> st.completeUnlockInternal(h, ws2, "Pass!123".toCharArray(), pepper, null, null, 1),
                    "Simulated move failure");
            assertTrue(!Files.exists(f1) && !Files.exists(f2),
                    "Partial restore must clean up moved/staged plaintext files");
            h.wipe();
            System.out.println("[PASS] Collision-safe restore and partial-restore cleanup");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testConcurrentEditPreservationOnReseal() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_reseal_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path witness = VaultStorageV400.witnessPathFor(s2);
            Path f = tmp.resolve("edit.txt");
            Files.writeString(f, "original text", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(f), "Pass!123".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            VaultStorageV400.Header h = st.loadHeader();
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            VaultStorageV400.Workspace ws = st.unlock(h, "Pass!123".toCharArray(), pepper);
            st.completeUnlock(h, ws, "Pass!123".toCharArray(), pepper, witness);

            List<String> warnings = new ArrayList<>();
            VaultStorageV400.Workspace updated = st.sealWorkspaceInternal(
                    h, ws, pepper, witness, true, null,
                    () -> {
                        try {
                            Files.writeString(f, "concurrent user edit!", StandardCharsets.UTF_8);
                        } catch (IOException e) {
                            throw new RuntimeException(e);
                        }
                    },
                    warnings::add);
            assertTrue(Files.exists(f), "Concurrently edited plaintext must NOT be deleted");
            assertEqual("concurrent user edit!", Files.readString(f, StandardCharsets.UTF_8),
                    "Concurrent edit preserved");
            assertTrue(!warnings.isEmpty(), "Expected non-fatal warning on concurrent edit");
            updated.wipe();
            ws.wipe();
            h.wipe();
            System.out.println("[PASS] Concurrent-edit preservation on generation-bumped re-seal");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testCrossWorkspaceDuplicatePasswordRejection() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_dup_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path witness = VaultStorageV400.witnessPathFor(s2);
            Path p = tmp.resolve("p.txt");
            Path a = tmp.resolve("a.txt");
            Files.writeString(p, "p", StandardCharsets.UTF_8);
            Files.writeString(a, "a", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a1, b1) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(p), "Primary!1".toCharArray(),
                    List.of(a), "Alternate!2".toCharArray(),
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            VaultStorageV400.Header h = st.loadHeader();
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            VaultStorageV400.Workspace ws = st.unlock(h, "Primary!1".toCharArray(), pepper);
            assertThrows(IllegalArgumentException.class,
                    () -> st.updatePasswordForUnlockedPair(h, ws, "Alternate!2".toCharArray(), pepper, witness),
                    "Cross-workspace duplicate password must be rejected");
            ws.wipe();
            h.wipe();
            System.out.println("[PASS] Cross-workspace duplicate password rejection");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testAuditLogOwnerPinAndNoPasswordHashes() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_audit_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path p = tmp.resolve("secret.txt");
            Files.writeString(p, "audit data", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(p), "Primary!1".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            VaultStorageV400.Header h = st.loadHeader();
            VaultStorageV400.OwnerKeyBundle bundle = VaultStorageV400.loadOwnerKeyBundle(
                    st.getOwnerKeyFile(), "RecoveryPass!42".toCharArray());
            ForwardSecureAuditLogV400 audit = st.openAuditLog(h);
            audit.appendEvent("ALTERNATE_ACCESS", 0, 1, null);

            String logText = Files.readString(st.getAuditLogFile(), StandardCharsets.UTF_8);
            assertTrue(!logText.contains("Primary!1"), "Password must never appear in audit log");

            ForwardSecureAuditLogV400.VerificationResult ok = audit.verifyChainWithOwnerKey(
                    bundle.ownerKemPrivateKey(), h.ownerAnchorPublicKey(),
                    bundle.auditRootPin(), h.auditRootSignature());
            assertTrue(ok.intact(), "Valid hybrid owner-pinned audit chain must verify: " + ok.detail());

            // Flip ML-DSA-65 signature byte on audit root -> must fail
            byte[] badMl = Arrays.copyOf(h.auditRootMlDsaSig, h.auditRootMlDsaSig.length);
            badMl[5] ^= 0x01;
            ForwardSecureAuditLogV400.VerificationResult badSig = audit.verifyChainWithOwnerKey(
                    bundle.ownerKemPrivateKey(), h.ownerAnchorPublicKey(),
                    bundle.auditRootPin(),
                    new HybridAnchorSignerV400.HybridSignature(h.auditRootEd25519Sig, badMl));
            assertTrue(!badSig.intact(), "Tampered ML-DSA-65 audit root sig must fail verification");

            // Flip Ed25519 signature byte on audit root -> must fail
            byte[] badEd = Arrays.copyOf(h.auditRootEd25519Sig, h.auditRootEd25519Sig.length);
            badEd[5] ^= 0x01;
            ForwardSecureAuditLogV400.VerificationResult badEdSig = audit.verifyChainWithOwnerKey(
                    bundle.ownerKemPrivateKey(), h.ownerAnchorPublicKey(),
                    bundle.auditRootPin(),
                    new HybridAnchorSignerV400.HybridSignature(badEd, h.auditRootMlDsaSig));
            assertTrue(!badEdSig.intact(), "Tampered Ed25519 audit root sig must fail verification");

            // Crash-boundary journal recovery test
            audit.writePendingJournalOnlyForCrashTest("2026-12-28T00:00:00Z | RECOVERED | slot=0 | shield=0");
            assertTrue(audit.recoverJournalIfNeeded(null), "Journal recovery must replay pending entry");
            ForwardSecureAuditLogV400.VerificationResult afterRec = audit.verifyChainWithOwnerKey(
                    bundle.ownerKemPrivateKey(), h.ownerAnchorPublicKey(),
                    bundle.auditRootPin(), h.auditRootSignature());
            assertTrue(afterRec.intact(), "Audit chain must remain intact after crash recovery");

            bundle.wipe();
            h.wipe();
            System.out.println("[PASS] Hybrid owner-pinned audit log, partial sig tamper rejection & crash recovery");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testOfflineFallbackSession() throws Exception {
        Path tmp = Files.createTempDirectory("sv400_offline_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("s2.svp");
            Path p = tmp.resolve("doc.txt");
            Files.writeString(p, "offline fallback check", StandardCharsets.UTF_8);

            VaultStorageV400 st = new VaultStorageV400(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(p), "Primary!1".toCharArray(),
                    List.of(), new char[0],
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            VaultStorageV400.Header h = st.loadHeader();
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            byte[] seed = new byte[32];
            Arrays.fill(seed, (byte) 0x77);
            List<Path> artifacts = st.materializeFallbackSession(
                    h, seed, "SESSION_INIT", pepper, VaultStorageV400.witnessPathFor(s2));
            assertTrue(!artifacts.isEmpty() && Files.isRegularFile(artifacts.get(0)),
                    "Offline synthetic artifact must exist");
            st.cleanupSessionFiles();
            h.wipe();
            System.out.println("[PASS] Offline AES-256-CTR fallback session (zero HTTP/LLM calls)");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAILED: " + msg);
    }

    private static void assertEqual(Object expected, Object actual, String msg) {
        if (!java.util.Objects.equals(expected, actual)) {
            throw new AssertionError("FAILED: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void assertThrows(Class<? extends Throwable> type, ThrowingRunnable r, String msg) {
        try {
            r.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) return;
            throw new AssertionError("FAILED: " + msg + " (expected " + type.getSimpleName()
                    + " but got " + t.getClass().getSimpleName() + ": " + t.getMessage() + ")", t);
        }
        throw new AssertionError("FAILED: " + msg + " (expected " + type.getSimpleName() + " but nothing thrown)");
    }

    private static void deleteTree(Path root) {
        if (root == null || !Files.exists(root)) return;
        try (var walk = Files.walk(root)) {
            walk.sorted((a, b) -> b.compareTo(a)).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // Best-effort cleanup
                }
            });
        } catch (IOException ignored) {
            // Best-effort cleanup
        }
    }
}
