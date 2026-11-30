package com.smartvault.v2;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.Arrays;
import java.util.Locale;
import java.util.function.Consumer;
import java.util.zip.CRC32;

/**
 * Deterministic Distribution-Transforming Encoder (DTE) for Honey Encryption /
 * Deceptive Decoy Mode in SmartVault v2.3.0.
 * <p>
 * Derives a deterministic 256-bit seed per file slot from
 * {@code SHA-256(vaultSalt || "SMARTVAULT-HONEY-V23" || wrongPasswordBytes || slotIndex)}
 * so the same wrong guess always yields identical format-valid decoy files, while any
 * different guess yields distinct plausible decoys.
 */
public final class HoneyVaultEngine {

    private static final byte[] DOMAIN_TAG =
            "SMARTVAULT-HONEY-V23".getBytes(StandardCharsets.US_ASCII);

    private HoneyVaultEngine() {
    }

    /**
     * Derives the 32-byte deterministic seed for {@code slotIndex} and {@code wrongPassword}.
     */
    public static byte[] deriveSlotSeed(byte[] vaultSalt, char[] wrongPassword, int slotIndex)
            throws NoSuchAlgorithmException {
        byte[] pwBytes = VaultStorage.charsToUtf8Bytes(wrongPassword);
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            if (vaultSalt != null) {
                md.update(vaultSalt);
            }
            md.update(DOMAIN_TAG);
            md.update(pwBytes);
            md.update(intToBeBytes(slotIndex));
            return md.digest();
        } finally {
            VaultStorage.wipe(pwBytes);
        }
    }

    /**
     * Derives a deterministic 12-hex-char decoy session identifier from the guess and salt.
     */
    public static String deriveSessionId(byte[] vaultSalt, char[] wrongPassword)
            throws NoSuchAlgorithmException {
        byte[] seed = deriveSlotSeed(vaultSalt, wrongPassword, -1);
        try {
            return toHex(seed).substring(0, 12);
        } finally {
            VaultStorage.wipe(seed);
        }
    }

    /**
     * Generates deterministic, format-aware decoy content for {@code originalPath}.
     */
    public static byte[] generateDecoyContent(
            Path originalPath,
            byte[] vaultSalt,
            char[] wrongPassword,
            int slotIndex
    ) throws NoSuchAlgorithmException {
        byte[] seed = deriveSlotSeed(vaultSalt, wrongPassword, slotIndex);
        SeededStream prng = new SeededStream(seed);
        try {
            String fileName = (originalPath != null && originalPath.getFileName() != null)
                    ? originalPath.getFileName().toString()
                    : ("document_" + slotIndex + ".txt");
            String ext = extractExtension(fileName);

            return switch (ext) {
                case "txt" -> generateTextMemo(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "md" -> generateMarkdownNote(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "log" -> generateLogFile(prng).getBytes(StandardCharsets.UTF_8);
                case "csv" -> generateTabular(prng, ',').getBytes(StandardCharsets.UTF_8);
                case "tsv" -> generateTabular(prng, '\t').getBytes(StandardCharsets.UTF_8);
                case "json" -> generateJsonConfig(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "java" -> generateJavaSource(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "py" -> generatePythonSource(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "cpp", "cc", "cxx", "hpp", "h" ->
                        generateCppSource(fileName, prng).getBytes(StandardCharsets.UTF_8);
                case "png" -> generateMinimalPng(prng);
                case "pdf" -> generateMinimalPdf(fileName, prng);
                case "zip", "jar" -> generateSignaturePaddedBinary(
                        new byte[]{0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}, prng);
                default -> generateGenericBinary(prng);
            };
        } finally {
            prng.wipe();
            VaultStorage.wipe(seed);
        }
    }

    /**
     * Appends a forensic audit record to {@code honey_audit.log} using the SHA-256
     * fingerprint of the guess (never storing plaintext guesses).
     */
    public static void appendAuditLog(
            Path auditLogFile,
            String behaviorLabel,
            int shieldLevel,
            char[] attackerGuess,
            String decoySessionId,
            Consumer<String> warningLogger
    ) throws IOException, NoSuchAlgorithmException {
        Path parent = auditLogFile.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        byte[] guessBytes = VaultStorage.charsToUtf8Bytes(attackerGuess);
        byte[] hash = null;
        try {
            hash = MessageDigest.getInstance("SHA-256").digest(guessBytes);
            String line = String.format(
                    "%s | session=%s | verdict=%s | shield=%d | guess_sha256=%s%n",
                    Instant.now().toString(),
                    decoySessionId,
                    behaviorLabel,
                    shieldLevel,
                    toHex(hash)
            );
            Files.writeString(
                    auditLogFile,
                    line,
                    StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE,
                    StandardOpenOption.APPEND
            );
            EncryptedKeyStore.hardenFilePermissions(auditLogFile, warningLogger);
        } finally {
            VaultStorage.wipe(guessBytes);
            VaultStorage.wipe(hash);
        }
    }

    // --- FORMAT-AWARE DECOY GENERATORS ---

    private static final String[] PROJECTS = {
            "Atlas-Gateway", "Northstar-Ledger", "Helios-Ingest",
            "Orion-Sync", "Vega-Telemetry", "Cobalt-Cache"
    };
    private static final String[] TEAMS = {
            "Platform Infra", "Core Payments", "Data Engineering",
            "Site Reliability", "Edge Routing", "Analytics Ops"
    };
    private static final String[] AUTHORS = {
            "R. Kapoor", "M. Alvarez", "J. Chen", "E. Lindqvist", "S. Patel", "K. Tanaka"
    };
    private static final String[] DEPARTMENTS = {
            "Engineering", "Operations", "Finance", "Security", "Infrastructure", "Product"
    };
    private static final String[] CATEGORIES = {
            "Cloud Compute", "Storage Tier", "Audit Licensing",
            "Telemetry Quota", "Transit Bandwidth", "CI Runners"
    };

    private static String generateTextMemo(String fileName, SeededStream prng) {
        String project = pick(PROJECTS, prng);
        String owner = pick(AUTHORS, prng);
        String team = pick(TEAMS, prng);
        int quarter = 1 + prng.nextInt(4);
        int year = 2025 + prng.nextInt(2);
        int port = 8400 + prng.nextInt(500);
        String tokenHint = randomAlnum(prng, 16);
        String date = randomDate(prng, year);

        if (prng.nextInt(2) == 0) {
            return "MEETING NOTES - " + project + " (" + date + ")\n"
                    + "Source Ref: " + fileName + "\n"
                    + "Lead: " + owner + " (" + team + ")\n\n"
                    + "1. Q" + quarter + " Milestone Review:\n"
                    + "   - Migrated staging endpoint to internal-gw-" + (10 + prng.nextInt(90))
                    + ".corp.local:" + port + "\n"
                    + "   - Batch reconciliation SLA held at 99." + (90 + prng.nextInt(9)) + "%\n"
                    + "2. Action Items:\n"
                    + "   - Rotate staging API credential tag [" + tokenHint + "] before freeze\n"
                    + "   - Confirm archive retention policy (90 days) with " + pick(AUTHORS, prng) + "\n";
        }
        return "INTERNAL SANDBOX MEMO (" + date + ")\n"
                + "Project: " + project + " | Team: " + team + "\n"
                + "Maintainer: " + owner + "\n\n"
                + "Staging Service Endpoint : https://stg-" + project.toLowerCase(Locale.ROOT)
                + ".internal:" + port + "/v2\n"
                + "Rotated Read-Only Key Id : stg_ro_" + tokenHint + "\n"
                + "Fallback Mirror Window   : 0" + (1 + prng.nextInt(4)) + ":00 UTC\n"
                + "Note: Production credentials moved to hardware vault; use sandbox IDs for local QA.\n";
    }

    private static String generateMarkdownNote(String fileName, SeededStream prng) {
        String project = pick(PROJECTS, prng);
        String date = randomDate(prng, 2026);
        int sprint = 10 + prng.nextInt(30);
        return "# " + project + " — Sprint " + sprint + " Notes\n\n"
                + "* **Document:** `" + fileName + "`\n"
                + "* **Date:** " + date + "\n"
                + "* **Owner:** " + pick(AUTHORS, prng) + " (" + pick(TEAMS, prng) + ")\n\n"
                + "## Summary\n"
                + "- Completed schema validation pass #" + (100 + prng.nextInt(900)) + ".\n"
                + "- P99 worker latency stabilized at " + (12 + prng.nextInt(45)) + " ms.\n"
                + "- Next checkpoint scheduled with " + pick(AUTHORS, prng) + " on " + randomDate(prng, 2026) + ".\n";
    }

    private static String generateLogFile(SeededStream prng) {
        StringBuilder sb = new StringBuilder();
        String[] levels = {"INFO", "INFO", "DEBUG", "WARN"};
        int rows = 10 + prng.nextInt(8);
        int hour = prng.nextInt(20);
        for (int i = 0; i < rows; i++) {
            String lvl = pick(levels, prng);
            String reqId = randomAlnum(prng, 8);
            int latency = 4 + prng.nextInt(140);
            sb.append(String.format(Locale.ROOT,
                    "2026-%02d-%02dT%02d:%02d:%02dZ %-5s [worker-%d] req=%s status=200 latency_ms=%d%n",
                    1 + prng.nextInt(11), 1 + prng.nextInt(28),
                    (hour + (i / 4)) % 24, (i * 7 + prng.nextInt(6)) % 60, prng.nextInt(60),
                    lvl, 1 + prng.nextInt(4), reqId, latency));
        }
        return sb.toString();
    }

    private static String generateTabular(SeededStream prng, char sep) {
        StringBuilder sb = new StringBuilder();
        sb.append("record_id").append(sep)
                .append("date").append(sep)
                .append("department").append(sep)
                .append("category").append(sep)
                .append("amount_usd").append(sep)
                .append("status").append('\n');

        String[] statuses = {"APPROVED", "SETTLED", "PENDING", "VERIFIED"};
        int rows = 12 + prng.nextInt(9);
        int baseNum = 1000 + prng.nextInt(8000);
        for (int i = 0; i < rows; i++) {
            int cents = 2500 + prng.nextInt(450_000);
            sb.append("INV-").append(baseNum + i).append(sep)
                    .append(randomDate(prng, 2026)).append(sep)
                    .append(pick(DEPARTMENTS, prng)).append(sep)
                    .append(pick(CATEGORIES, prng)).append(sep)
                    .append(String.format(Locale.ROOT, "%d.%02d", cents / 100, cents % 100)).append(sep)
                    .append(pick(statuses, prng)).append('\n');
        }
        return sb.toString();
    }

    private static String generateJsonConfig(String fileName, SeededStream prng) {
        String service = pick(PROJECTS, prng).toLowerCase(Locale.ROOT);
        String env = (prng.nextInt(2) == 0) ? "staging" : "sandbox";
        int major = 1 + prng.nextInt(3);
        int minor = prng.nextInt(15);
        int patch = prng.nextInt(20);
        int port = 8080 + prng.nextInt(100);
        int timeoutMs = 1500 + prng.nextInt(3500);
        boolean metricsEnabled = prng.nextInt(2) == 0;
        String region = (prng.nextInt(2) == 0) ? "us-east-1" : "eu-central-1";

        return "{\n"
                + "  \"service\": \"" + jsonEscape(service) + "\",\n"
                + "  \"sourceFile\": \"" + jsonEscape(fileName) + "\",\n"
                + "  \"environment\": \"" + env + "\",\n"
                + "  \"version\": \"" + major + "." + minor + "." + patch + "\",\n"
                + "  \"region\": \"" + region + "\",\n"
                + "  \"network\": {\n"
                + "    \"bindPort\": " + port + ",\n"
                + "    \"timeoutMs\": " + timeoutMs + ",\n"
                + "    \"tlsVerify\": true\n"
                + "  },\n"
                + "  \"endpoints\": [\n"
                + "    \"https://" + jsonEscape(service) + "-a.internal:" + port + "/health\",\n"
                + "    \"https://" + jsonEscape(service) + "-b.internal:" + port + "/metrics\"\n"
                + "  ],\n"
                + "  \"telemetry\": {\n"
                + "    \"sampleRate\": 0." + (10 + prng.nextInt(85)) + ",\n"
                + "    \"metricsEnabled\": " + metricsEnabled + ",\n"
                + "    \"queueDepthLimit\": " + (128 * (1 + prng.nextInt(8))) + "\n"
                + "  },\n"
                + "  \"updatedAt\": \"" + randomDate(prng, 2026) + "T10:15:00Z\"\n"
                + "}\n";
    }

    private static String generateJavaSource(String fileName, SeededStream prng) {
        String rawStem = fileName.replaceFirst("\\.[^.]+$", "");
        String className = sanitizeIdentifier(rawStem, "ServiceConfig");
        int threshold = 10 + prng.nextInt(90);
        return "package com.example.service;\n\n"
                + "import java.time.Instant;\n\n"
                + "public final class " + className + " {\n\n"
                + "    private static final int DEFAULT_THRESHOLD = " + threshold + ";\n\n"
                + "    public static boolean isWithinBudget(int value) {\n"
                + "        return value >= 0 && value <= DEFAULT_THRESHOLD;\n"
                + "    }\n\n"
                + "    public static void main(String[] args) {\n"
                + "        System.out.println(\"" + className + " ready @ \" + Instant.now());\n"
                + "    }\n"
                + "}\n";
    }

    private static String generatePythonSource(String fileName, SeededStream prng) {
        int batchSize = 16 + prng.nextInt(128);
        String moduleTag = pick(PROJECTS, prng);
        return "\"\"\"Auto-generated telemetry helper for " + fileName + ".\"\"\"\n\n"
                + "from dataclasses import dataclass\n\n\n"
                + "@dataclass(frozen=True)\n"
                + "class BatchSettings:\n"
                + "    service_name: str = \"" + moduleTag + "\"\n"
                + "    batch_size: int = " + batchSize + "\n\n\n"
                + "def summarize(values: list[int]) -> float:\n"
                + "    return sum(values) / len(values) if values else 0.0\n\n\n"
                + "if __name__ == \"__main__\":\n"
                + "    cfg = BatchSettings()\n"
                + "    print(cfg.service_name, cfg.batch_size)\n";
    }

    private static String generateCppSource(String fileName, SeededStream prng) {
        int limit = 64 + prng.nextInt(256);
        return "// Module: " + fileName + "\n"
                + "#include <iostream>\n"
                + "#include <vector>\n\n"
                + "int compute_checksum(const std::vector<int>& items) {\n"
                + "    int acc = " + limit + ";\n"
                + "    for (int v : items) {\n"
                + "        acc = (acc * 31) ^ v;\n"
                + "    }\n"
                + "    return acc;\n"
                + "}\n\n"
                + "int main() {\n"
                + "    std::vector<int> sample{4, 8, 15, 16, 23, 42};\n"
                + "    std::cout << compute_checksum(sample) << \"\\n\";\n"
                + "    return 0;\n"
                + "}\n";
    }

    private static byte[] generateMinimalPng(SeededStream prng) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        // 8-byte PNG signature
        out.writeBytes(new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A});
        // IHDR chunk: 1x1 RGB
        byte[] ihdr = new byte[]{
                0x00, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x01,
                0x08, 0x02, 0x00, 0x00, 0x00
        };
        writePngChunk(out, "IHDR", ihdr);
        // Ancillary tEXt chunk with deterministic payload so size/content vary per wrong password
        byte[] textPayload = ("Comment\0build-" + randomAlnum(prng, 48))
                .getBytes(StandardCharsets.ISO_8859_1);
        writePngChunk(out, "tEXt", textPayload);
        // Valid zlib-compressed 1x1 scanline in IDAT (4 bytes: filter=0 + R,G,B)
        byte[] idat = new byte[]{
                0x78, (byte) 0x9C, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01
        };
        writePngChunk(out, "IDAT", idat);
        writePngChunk(out, "IEND", new byte[0]);
        return out.toByteArray();
    }

    private static void writePngChunk(ByteArrayOutputStream out, String type, byte[] data) {
        byte[] typeBytes = type.getBytes(StandardCharsets.US_ASCII);
        out.writeBytes(intToBeBytes(data.length));
        out.writeBytes(typeBytes);
        out.writeBytes(data);
        CRC32 crc = new CRC32();
        crc.update(typeBytes);
        crc.update(data);
        out.writeBytes(intToBeBytes((int) crc.getValue()));
    }

    private static byte[] generateMinimalPdf(String fileName, SeededStream prng) {
        String title = pick(PROJECTS, prng) + " (" + fileName + ")";
        String body = "%PDF-1.4\n"
                + "% Deterministic Archive Stub " + randomAlnum(prng, 24) + "\n"
                + "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
                + "2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
                + "3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj\n"
                + "% Title: " + title + "\n"
                + "trailer << /Root 1 0 R >>\n"
                + "%%EOF\n";
        return body.getBytes(StandardCharsets.US_ASCII);
    }

    private static byte[] generateSignaturePaddedBinary(byte[] signature, SeededStream prng) {
        int extra = 256 + prng.nextInt(512);
        byte[] out = new byte[signature.length + extra];
        System.arraycopy(signature, 0, out, 0, signature.length);
        byte[] pad = new byte[extra];
        prng.fillBytes(pad);
        System.arraycopy(pad, 0, out, signature.length, extra);
        return out;
    }

    private static byte[] generateGenericBinary(SeededStream prng) {
        int len = 256 + prng.nextInt(512);
        byte[] out = new byte[len];
        prng.fillBytes(out);
        return out;
    }

    // --- UTILITIES ---

    private static String extractExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static String sanitizeIdentifier(String raw, String fallback) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if ((i == 0 && Character.isJavaIdentifierStart(c))
                    || (i > 0 && Character.isJavaIdentifierPart(c))) {
                sb.append(c);
            }
        }
        if (sb.length() == 0) {
            return fallback;
        }
        if (Character.isLowerCase(sb.charAt(0))) {
            sb.setCharAt(0, Character.toUpperCase(sb.charAt(0)));
        }
        return sb.toString();
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String pick(String[] options, SeededStream prng) {
        return options[prng.nextInt(options.length)];
    }

    private static String randomDate(SeededStream prng, int year) {
        int month = 1 + prng.nextInt(12);
        int day = 1 + prng.nextInt(28);
        return String.format(Locale.ROOT, "%04d-%02d-%02d", year, month, day);
    }

    private static String randomAlnum(SeededStream prng, int len) {
        final String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append(chars.charAt(prng.nextInt(chars.length())));
        }
        return sb.toString();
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

    /**
     * Deterministic 256-bit seeded byte stream backed by SHA-256 in counter mode.
     */
    private static final class SeededStream {
        private final byte[] seed;
        private final MessageDigest digest;
        private byte[] block = new byte[0];
        private int blockPos = 0;
        private int counter = 0;

        SeededStream(byte[] seed256) throws NoSuchAlgorithmException {
            this.seed = Arrays.copyOf(seed256, seed256.length);
            this.digest = MessageDigest.getInstance("SHA-256");
        }

        byte nextByte() {
            if (blockPos >= block.length) {
                digest.reset();
                digest.update(seed);
                digest.update(intToBeBytes(counter++));
                block = digest.digest();
                blockPos = 0;
            }
            return block[blockPos++];
        }

        void fillBytes(byte[] dst) {
            for (int i = 0; i < dst.length; i++) {
                dst[i] = nextByte();
            }
        }

        int nextInt(int bound) {
            if (bound <= 0) {
                throw new IllegalArgumentException("bound must be positive");
            }
            int raw = ((nextByte() & 0x7F) << 24)
                    | ((nextByte() & 0xFF) << 16)
                    | ((nextByte() & 0xFF) << 8)
                    | (nextByte() & 0xFF);
            return raw % bound;
        }

        void wipe() {
            VaultStorage.wipe(seed);
            VaultStorage.wipe(block);
        }
    }
}
