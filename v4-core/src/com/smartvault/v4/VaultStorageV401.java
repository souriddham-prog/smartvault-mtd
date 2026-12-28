package com.smartvault.v4;

import com.smartvault.v3.ShamirThresholdPepper;

import java.io.IOException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;

/**
 * SmartVault v4.0.1 patch storage wrapper delegating to {@link VaultStorageV400} (same {@code SV400}
 * wire format, {@code FIXED_HEADER_BYTES = 26_995}, suite {@code 0x02}).
 * <p>
 * Closes the v4.0.0 audit finding by failing closed on CBOM JSON/CSV export whenever no recorded
 * rotation timestamp is present instead of substituting {@code Instant.now()}.
 */
public final class VaultStorageV401 {

    public static final int FIXED_HEADER_BYTES = VaultStorageV400.FIXED_HEADER_BYTES;
    public static final byte SUITE_HYBRID_PQC = VaultStorageV400.SUITE_HYBRID_PQC_V400;
    public static final int MAX_ATTEMPTS = VaultStorageV400.MAX_ATTEMPTS;
    public static final String MISSING_ROTATION_TIMESTAMP_MSG =
            "No recorded rotation timestamp is available for export.";

    private final VaultStorageV400 delegate;

    public VaultStorageV401() {
        this(new VaultStorageV400());
    }

    public VaultStorageV401(Path base) {
        this(new VaultStorageV400(base));
    }

    VaultStorageV401(
            Path base,
            VaultStorageV400.StoreComparator storeComparator,
            ForwardSecureAuditLogV400.AtomicMover atomicMover
    ) {
        this(new VaultStorageV400(base, storeComparator, atomicMover));
    }

    private VaultStorageV401(VaultStorageV400 delegate) {
        this.delegate = delegate;
    }

    public VaultStorageV400 getDelegate() { return delegate; }
    public Path getBaseDir() { return delegate.getBaseDir(); }
    public Path getVaultDir() { return delegate.getVaultDir(); }
    public Path getHeaderFile() { return delegate.getHeaderFile(); }
    public Path getCommitMarkerFile() { return delegate.getCommitMarkerFile(); }
    public Path getKeysDir() { return delegate.getKeysDir(); }
    public Path getOwnerKeyFile() { return delegate.getOwnerKeyFile(); }
    public Path getShare1File() { return delegate.getShare1File(); }
    public Path getShare2ConfigFile() { return delegate.getShare2ConfigFile(); }
    public Path getSessionFilesDir() { return delegate.getSessionFilesDir(); }
    public Path getAuditLogFile() { return delegate.getAuditLogFile(); }
    public Path getAuditSealedK0File() { return delegate.getAuditSealedK0File(); }
    public Path getAuditJournalFile() { return delegate.getAuditJournalFile(); }

    public static Path witnessPathFor(Path share2Path) {
        return VaultStorageV400.witnessPathFor(share2Path);
    }

    public static String computeShiftSuffix(
            VaultStorageV400.Header h,
            HybridKemProviderV400.HybridPrivateKey ownerKemPriv
    ) throws GeneralSecurityException {
        return VaultStorageV400.computeShiftSuffix(h, ownerKemPriv);
    }

    public static VaultStorageV400.OwnerKeyBundle loadOwnerKeyBundle(
            Path svkeyPath, char[] recoveryPassphrase
    ) throws IOException, GeneralSecurityException {
        return VaultStorageV400.loadOwnerKeyBundle(svkeyPath, recoveryPassphrase);
    }

    private static Instant requireRecordedRotationTimestamp(VaultStorageV400.Header h)
            throws IOException {
        if (h == null || h.rotationEpochMillis <= 0) {
            throw new IOException(MISSING_ROTATION_TIMESTAMP_MSG);
        }
        return Instant.ofEpochMilli(h.rotationEpochMillis);
    }

    /**
     * Fail-closed RBI Q-SAFE / SETU Annex III JSON CBOM export.
     * Refuses to export when no recorded rotation timestamp exists in {@code h}.
     */
    public void exportCbomJson(
            VaultStorageV400.Header h,
            Path outputPath,
            double xYears,
            double yYears,
            double zYears
    ) throws IOException {
        Instant rot = requireRecordedRotationTimestamp(h);
        CbomExporterV400.exportJson(
                outputPath, rot, h.shieldLevel, FIXED_HEADER_BYTES, xYears, yYears, zYears);
    }

    /**
     * Fail-closed RBI Q-SAFE / SETU Annex III CSV CBOM export.
     * Refuses to export when no recorded rotation timestamp exists in {@code h}.
     */
    public void exportCbomCsv(
            VaultStorageV400.Header h,
            Path outputPath,
            double xYears,
            double yYears,
            double zYears
    ) throws IOException {
        Instant rot = requireRecordedRotationTimestamp(h);
        CbomExporterV400.exportCsv(
                outputPath, rot, h.shieldLevel, xYears, yYears, zYears);
    }

    public void ensureDirectories() throws IOException {
        delegate.ensureDirectories();
    }

    public boolean headerExists() {
        return delegate.headerExists();
    }

    public void ensureNoInterruptedInitialization() throws IOException {
        delegate.ensureNoInterruptedInitialization();
    }

    public ForwardSecureAuditLogV400 openAuditLog(VaultStorageV400.Header h) {
        return delegate.openAuditLog(h);
    }

    public Path loadShare2PathConfig() {
        return delegate.loadShare2PathConfig();
    }

    public VaultStorageV400.Share2SeparationAssessment assessShare2Separation(Path share2Path)
            throws IOException {
        return delegate.assessShare2Separation(share2Path);
    }

    public void validateExternalShare2Path(Path share2Path) throws IOException {
        delegate.validateExternalShare2Path(share2Path);
    }

    public void validateShare2FileStoreForUnlock(Path share2Path) throws IOException {
        delegate.validateShare2FileStoreForUnlock(share2Path);
    }

    public byte[] reconstructPepper(VaultStorageV400.Header h, ShamirThresholdPepper.Share other)
            throws IOException, GeneralSecurityException {
        return delegate.reconstructPepper(h, other);
    }

    public byte[] reconstructPepperFromShare2File(VaultStorageV400.Header h, Path share2Path)
            throws IOException, GeneralSecurityException {
        return delegate.reconstructPepperFromShare2File(h, share2Path);
    }

    public ShamirThresholdPepper.SplitResult initializeVault(
            List<Path> primaryFiles,
            char[] primaryPass,
            List<Path> alternateFiles,
            char[] alternatePass,
            char[] recoveryPass,
            Path share2Path,
            Consumer<String> logger
    ) throws Exception {
        return delegate.initializeVault(
                primaryFiles, primaryPass, alternateFiles, alternatePass,
                recoveryPass, share2Path, logger);
    }

    public void resetVault() throws IOException {
        delegate.resetVault();
    }

    public VaultStorageV400.Header loadHeader() throws IOException {
        return delegate.loadHeader();
    }

    public void verifyWitnessAgainstHost(VaultStorageV400.Header h, Path witnessFile)
            throws IOException, GeneralSecurityException {
        delegate.verifyWitnessAgainstHost(h, witnessFile);
    }

    public void beginAttempt(
            VaultStorageV400.Header h, byte[] pepper, Path witnessFileOrNull, Consumer<String> logger
    ) throws IOException, GeneralSecurityException {
        delegate.beginAttempt(h, pepper, witnessFileOrNull, logger);
    }

    public void finalizeFailedAttempt(
            VaultStorageV400.Header h,
            byte[] pepper,
            boolean ratchetShield,
            Path witnessFileOrNull,
            Consumer<String> logger
    ) throws Exception {
        delegate.finalizeFailedAttempt(h, pepper, ratchetShield, witnessFileOrNull, logger);
    }

    public VaultStorageV400.Workspace unlock(
            VaultStorageV400.Header h, char[] fullGuess, byte[] pepper
    ) throws Exception {
        return delegate.unlock(h, fullGuess, pepper);
    }

    public void completeUnlock(
            VaultStorageV400.Header h,
            VaultStorageV400.Workspace w,
            char[] fullGuess,
            byte[] pepper,
            Path witnessFileOrNull
    ) throws Exception {
        delegate.completeUnlock(h, w, fullGuess, pepper, witnessFileOrNull);
    }

    public VaultStorageV400.Workspace sealWorkspace(
            VaultStorageV400.Header h,
            VaultStorageV400.Workspace w,
            byte[] pepper,
            Path witnessFileOrNull,
            boolean deletePlaintext,
            Consumer<String> logger
    ) throws Exception {
        return delegate.sealWorkspace(h, w, pepper, witnessFileOrNull, deletePlaintext, logger);
    }

    public void updatePasswordForUnlockedPair(
            VaultStorageV400.Header h,
            VaultStorageV400.Workspace w,
            char[] newBasePass,
            byte[] reconstructedPepper,
            Path witnessFileOrNull
    ) throws Exception {
        delegate.updatePasswordForUnlockedPair(h, w, newBasePass, reconstructedPepper, witnessFileOrNull);
    }

    public List<Path> materializeFallbackSession(
            VaultStorageV400.Header h,
            byte[] seed,
            String eventType,
            byte[] pepperOrNull,
            Path witnessFileOrNull
    ) throws IOException, GeneralSecurityException {
        return delegate.materializeFallbackSession(h, seed, eventType, pepperOrNull, witnessFileOrNull);
    }

    public void cleanupSessionFiles() throws IOException {
        delegate.cleanupSessionFiles();
    }

    public boolean areSlotFilesPresent() {
        return delegate.areSlotFilesPresent();
    }
}
