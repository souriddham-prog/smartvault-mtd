package com.smartvault.v4;

import com.smartvault.v3.ShamirThresholdPepper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;

/**
 * Security self-test for SmartVault v4.0.1 patch release.
 * <p>
 * Verifies:
 * <ul>
 *   <li>Fail-closed CBOM JSON/CSV export rejects {@code h == null} and {@code rotationEpochMillis <= 0}.</li>
 *   <li>CBOM JSON/CSV export on an initialized vault succeeds and uses the exact recorded timestamp.</li>
 *   <li>Core v4.0.0 invariants remain intact ({@code FIXED_HEADER_BYTES == 26_995}, hybrid
 *       {@code X25519+ML-KEM-768} recovery, hybrid {@code Ed25519+ML-DSA-65} witness/audit verification,
 *       unlock-time {@code FileStore} separation check, and display-only stealth redaction).</li>
 * </ul>
 */
public final class V401SecuritySelfTest {

    private static final int EXPECTED_FIXED_HEADER_BYTES = 26_995;

    private V401SecuritySelfTest() {}

    public static void main(String[] args) throws Exception {
        System.out.println("=== SmartVault v4.0.1 Patch Security Self-Test ===");

        assertEqual(EXPECTED_FIXED_HEADER_BYTES, VaultStorageV401.FIXED_HEADER_BYTES,
                "FIXED_HEADER_BYTES literal constant");
        System.out.println("[PASS] Literal FIXED_HEADER_BYTES == " + VaultStorageV401.FIXED_HEADER_BYTES);

        testFailClosedCbomTimestampGuard();
        testInitializedVaultCbomAndCoreInvariants();
        testDisplayRedaction();

        System.out.println("PASS: SmartVault v4.0.1 Security Self-Test");
    }

    private static void testFailClosedCbomTimestampGuard() throws IOException {
        Path tmp = Files.createTempDirectory("sv401_cbom_guard_");
        try {
            VaultStorageV401 st = new VaultStorageV401(
                    tmp.resolve("home"),
                    (a, b) -> false,
                    ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);

            Path jsonOut = tmp.resolve("should_not_exist.json");
            Path csvOut = tmp.resolve("should_not_exist.csv");

            // Case 1: null header
            assertMissingTimestamp(() -> st.exportCbomJson(null, jsonOut, 5.0, 2.0, 10.0), "JSON null header");
            assertMissingTimestamp(() -> st.exportCbomCsv(null, csvOut, 5.0, 2.0, 10.0), "CSV null header");

            // Case 2: rotationEpochMillis == 0
            VaultStorageV400.Header zeroHeader = new VaultStorageV400.Header();
            zeroHeader.rotationEpochMillis = 0L;
            assertMissingTimestamp(() -> st.exportCbomJson(zeroHeader, jsonOut, 5.0, 2.0, 10.0), "JSON zero timestamp");
            assertMissingTimestamp(() -> st.exportCbomCsv(zeroHeader, csvOut, 5.0, 2.0, 10.0), "CSV zero timestamp");

            // Case 3: rotationEpochMillis < 0
            VaultStorageV400.Header negHeader = new VaultStorageV400.Header();
            negHeader.rotationEpochMillis = -12345L;
            assertMissingTimestamp(() -> st.exportCbomJson(negHeader, jsonOut, 5.0, 2.0, 10.0), "JSON negative timestamp");
            assertMissingTimestamp(() -> st.exportCbomCsv(negHeader, csvOut, 5.0, 2.0, 10.0), "CSV negative timestamp");

            assertTrue(!Files.exists(jsonOut), "Failed JSON export must not create output file");
            assertTrue(!Files.exists(csvOut), "Failed CSV export must not create output file");
            System.out.println("[PASS] Fail-closed CBOM rotation timestamp guard (null, 0, negative)");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testInitializedVaultCbomAndCoreInvariants() throws Exception {
        Path tmp = Files.createTempDirectory("sv401_core_");
        try {
            Path base = tmp.resolve("home");
            Path ext = tmp.resolve("ext");
            Files.createDirectories(ext);
            Path s2 = ext.resolve("share2.svp");
            Path witness = VaultStorageV401.witnessPathFor(s2);
            Path pFile = tmp.resolve("primary.txt");
            Path aFile = tmp.resolve("alt.txt");
            Files.writeString(pFile, "primary v401 payload", StandardCharsets.UTF_8);
            Files.writeString(aFile, "alt v401 payload", StandardCharsets.UTF_8);

            VaultStorageV401 st = new VaultStorageV401(
                    base, (a, b) -> false, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            ShamirThresholdPepper.SplitResult split = st.initializeVault(
                    List.of(pFile), "Primary!1".toCharArray(),
                    List.of(aFile), "Alt!2".toCharArray(),
                    "RecoveryPass!42".toCharArray(), s2, null);
            split.wipeAllShares();

            // Literal header byte length check
            byte[] headerBytes = Files.readAllBytes(st.getHeaderFile());
            assertEqual(EXPECTED_FIXED_HEADER_BYTES, headerBytes.length, "SV400 header byte length via V401");

            VaultStorageV400.Header h = st.loadHeader();
            assertTrue(h.rotationEpochMillis > 0, "Initialized vault must record rotationEpochMillis");
            String expectedIso = Instant.ofEpochMilli(h.rotationEpochMillis).toString();

            // CBOM export must succeed and contain exact recorded rotationEpochMillis
            Path jsonOut = tmp.resolve("cbom.json");
            Path csvOut = tmp.resolve("cbom.csv");
            st.exportCbomJson(h, jsonOut, 5.0, 2.0, 10.0);
            st.exportCbomCsv(h, csvOut, 5.0, 2.0, 10.0);
            String json = Files.readString(jsonOut, StandardCharsets.UTF_8);
            String csv = Files.readString(csvOut, StandardCharsets.UTF_8);
            assertTrue(json.contains("\"rotationTimestamp\": \"" + expectedIso + "\""),
                    "JSON CBOM must use exact recorded rotationEpochMillis: " + expectedIso);
            assertTrue(csv.contains("\"" + expectedIso + "\""),
                    "CSV CBOM must use exact recorded rotationEpochMillis: " + expectedIso);
            System.out.println("[PASS] Initialized vault CBOM JSON/CSV uses exact recorded rotation timestamp");

            // Unlock-time FileStore rejection check
            VaultStorageV401 sameStoreUnlock = new VaultStorageV401(
                    base, (a, b) -> true, ForwardSecureAuditLogV400.STRICT_ATOMIC_MOVER);
            assertThrows(IllegalArgumentException.class,
                    () -> sameStoreUnlock.reconstructPepperFromShare2File(h, s2),
                    "Unlock-time FileStore check must reject Share 2 on same volume");

            // Hybrid X25519+ML-KEM-768 ratchet + owner recovery check
            byte[] pepper = st.reconstructPepperFromShare2File(h, s2);
            st.beginAttempt(h, pepper, witness, null);
            st.finalizeFailedAttempt(h, pepper, true, witness, null);
            assertEqual(1, h.shieldLevel, "Shield ratcheted to 1");
            assertEqual(EXPECTED_FIXED_HEADER_BYTES, Files.readAllBytes(st.getHeaderFile()).length,
                    "O(1) header size after ratchet");

            VaultStorageV400.OwnerKeyBundle bundle = VaultStorageV401.loadOwnerKeyBundle(
                    st.getOwnerKeyFile(), "RecoveryPass!42".toCharArray());
            String suffix = VaultStorageV401.computeShiftSuffix(h, bundle.ownerKemPrivateKey());
            assertEqual(1, suffix.length(), "Recovered hybrid shift suffix length");

            char[] fullPrimary = ("Primary!1" + suffix).toCharArray();
            VaultStorageV400.Workspace ws = st.unlock(h, fullPrimary, pepper);
            assertEqual(VaultStorageV400.Role.PRIMARY, ws.role(), "Primary unlock via hybrid suffix");
            st.completeUnlock(h, ws, fullPrimary, pepper, witness);
            assertEqual("primary v401 payload", Files.readString(pFile, StandardCharsets.UTF_8),
                    "Restored primary file");

            // Hybrid Ed25519+ML-DSA-65 witness partial signature tamper rejection
            byte[] origWitness = Files.readAllBytes(witness);
            byte[] edTampered = Arrays.copyOf(origWitness, origWitness.length);
            int edOffset = edTampered.length - HybridAnchorSignerV400.MLDSA65_SIG_BYTES
                    - HybridAnchorSignerV400.ED25519_SIG_BYTES;
            edTampered[edOffset] ^= 0x01;
            Files.write(witness, edTampered);
            assertThrows(GeneralSecurityException.class,
                    () -> st.verifyWitnessAgainstHost(h, witness),
                    "Flipped Ed25519 witness sig must fail");

            byte[] mlTampered = Arrays.copyOf(origWitness, origWitness.length);
            mlTampered[mlTampered.length - 1] ^= 0x01;
            Files.write(witness, mlTampered);
            assertThrows(GeneralSecurityException.class,
                    () -> st.verifyWitnessAgainstHost(h, witness),
                    "Flipped ML-DSA-65 witness sig must fail");

            ws.wipe();
            bundle.wipe();
            h.wipe();
            System.out.println("[PASS] Hybrid X25519+ML-KEM-768, Ed25519+ML-DSA-65, and unlock-time FileStore invariants");
        } finally {
            deleteTree(tmp);
        }
    }

    private static void testDisplayRedaction() {
        String redacted = SmartVaultV401Window.redactDisplayText("honey_decoy_canary_duress.txt");
        assertTrue(!redacted.toLowerCase().contains("honey")
                && !redacted.toLowerCase().contains("decoy")
                && !redacted.toLowerCase().contains("canary")
                && !redacted.toLowerCase().contains("duress"),
                "Display redaction must scrub stealth keywords");
        System.out.println("[PASS] SmartVaultV401Window display-only stealth redaction");
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void assertMissingTimestamp(ThrowingRunnable r, String label) {
        try {
            r.run();
        } catch (IOException ex) {
            assertEqual(VaultStorageV401.MISSING_ROTATION_TIMESTAMP_MSG, ex.getMessage(),
                    label + " exact error message");
            return;
        } catch (Throwable t) {
            throw new AssertionError("FAILED: " + label + " threw unexpected " + t, t);
        }
        throw new AssertionError("FAILED: " + label + " did not throw IOException");
    }

    private static void assertTrue(boolean cond, String msg) {
        if (!cond) throw new AssertionError("FAILED: " + msg);
    }

    private static void assertEqual(Object expected, Object actual, String msg) {
        if (!Objects.equals(expected, actual)) {
            throw new AssertionError("FAILED: " + msg + " (expected=" + expected + ", actual=" + actual + ")");
        }
    }

    private static void assertThrows(Class<? extends Throwable> type, ThrowingRunnable r, String msg) {
        try {
            r.run();
        } catch (Throwable t) {
            if (type.isInstance(t)) return;
            throw new AssertionError("FAILED: " + msg + " (got " + t.getClass().getSimpleName() + ")", t);
        }
        throw new AssertionError("FAILED: " + msg + " (nothing thrown)");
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
