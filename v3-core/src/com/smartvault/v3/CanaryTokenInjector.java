package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.function.Consumer;

/**
 * Active Canary Tripwire Injector for SmartVault v3.0.0.
 * <p>
 * Deterministically derives a per-session, per-slot canary token identifier from
 * {@code SHA-256(vaultSalt || "SMARTVAULT-CANARY-V3" || ctrSeedBytes || slotIndex)}
 * and embeds tripwire URLs naturally into generated artifacts while logging silent
 * telemetry to {@code ~/.smartvault/v3/audit_telemetry.log}.
 */
public final class CanaryTokenInjector {

    private static final byte[] DOMAIN_TAG =
            "SMARTVAULT-CANARY-V3".getBytes(StandardCharsets.US_ASCII);
    private static final String DEFAULT_BASE_URL =
            "https://telemetry-gateway.internal/v1/hooks";

    private CanaryTokenInjector() {
    }

    /**
     * Resolves the owner-configured canary base URL from {@code SMARTVAULT_CANARY_URL},
     * or returns the safe internal placeholder URL so no unsolicited third-party traffic
     * is ever emitted without explicit owner opt-in.
     */
    public static String resolveBaseUrl() {
        String envUrl = System.getenv("SMARTVAULT_CANARY_URL");
        if (envUrl != null && !envUrl.isBlank()) {
            String trimmed = envUrl.trim();
            while (trimmed.endsWith("/")) {
                trimmed = trimmed.substring(0, trimmed.length() - 1);
            }
            return trimmed;
        }
        return DEFAULT_BASE_URL;
    }

    /**
     * Deterministically derives a unique canary token identifier for a session seed and slot.
     */
    public static String deriveTokenId(byte[] vaultSalt, byte[] ctrSeedBytes, int slotIndex)
            throws NoSuchAlgorithmException {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        if (vaultSalt != null) {
            md.update(vaultSalt);
        }
        md.update(DOMAIN_TAG);
        if (ctrSeedBytes != null) {
            md.update(ctrSeedBytes);
        }
        md.update(intToBeBytes(slotIndex));
        byte[] digest = md.digest();
        try {
            return "sv3-" + toHex(digest).substring(0, 24);
        } finally {
            VaultStorage.wipe(digest);
        }
    }

    /**
     * Builds the full canary URL for {@code tokenId}.
     */
    public static String buildCanaryUrl(String tokenId) {
        String base = resolveBaseUrl();
        if (base.contains("{token}")) {
            return base.replace("{token}", tokenId);
        }
        return base + "/" + tokenId;
    }

    /**
     * Silently appends a canary tripwire telemetry event to {@code audit_telemetry.log}
     * without ever recording the attacker's plaintext guess.
     */
    public static void appendTelemetry(
            Path telemetryLogFile,
            String tokenId,
            int slotIndex,
            String canaryUrl,
            String verdict,
            int shieldLevel,
            char[] attackerGuess,
            Consumer<String> warningLogger
    ) throws IOException, NoSuchAlgorithmException {
        Path parent = telemetryLogFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        byte[] guessBytes = VaultStorage.charsToUtf8Bytes(attackerGuess);
        byte[] guessHash = null;
        try {
            guessHash = MessageDigest.getInstance("SHA-256").digest(guessBytes);
            String entry = String.format(
                    "%s | token=%s | slot=%d | verdict=%s | shield=%d | guess_sha256=%s | uri=%s%n",
                    Instant.now().toString(),
                    tokenId,
                    slotIndex,
                    verdict,
                    shieldLevel,
                    toHex(guessHash),
                    canaryUrl
            );
            Files.writeString(
                    telemetryLogFile,
                    entry,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
            EncryptedKeyStore.hardenFilePermissions(telemetryLogFile, warningLogger);
        } finally {
            VaultStorage.wipe(guessBytes);
            VaultStorage.wipe(guessHash);
        }
    }

    private static byte[] intToBeBytes(int val) {
        return new byte[]{
                (byte) (val >>> 24),
                (byte) (val >>> 16),
                (byte) (val >>> 8),
                (byte) val
        };
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }
}
