package com.smartvault.v4;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;

/**
 * Zero-dependency Living Cryptographic Bill of Materials (CBOM) exporter for SmartVault v4.0.0,
 * aligned with <b>RBI Q-SAFE / SETU Annex III (Domains A–E)</b>.
 * <p>
 * Reports active primitives, key/ciphertext/signature sizes, KDF parameters, algorithm suite
 * ({@code 0x02 = Hybrid-X25519-MLKEM768+Ed25519-MLDSA65}), rotation timestamp, and Mosca's
 * Inequality shelf-life risk tag ({@code SHORT} / {@code MEDIUM} / {@code LONG}).
 */
public final class CbomExporterV400 {

    public static final String SCHEMA = "RBI-Q-SAFE-SETU-Annex-III-v1";
    public static final String SUITE_CODE = "0x02";
    public static final String SUITE_NAME = "Hybrid-X25519-MLKEM768+Ed25519-MLDSA65";

    public enum MoscaRisk { SHORT, MEDIUM, LONG }

    public record CbomEntry(
            // Domain A: Inventory & Identification
            String component,
            String primitiveType,
            String algorithm,
            // Domain B: Cryptographic Parameters & Sizes
            int publicKeyBytes,
            int privateKeyBytes,
            int ciphertextOrTagBytes,
            String kdfParameters,
            // Domain C: Standards & Quantum Status
            String provider,
            String standard,
            String quantumStatus,
            // Domain D: Lifecycle & Rotation
            String usageContext,
            String rotationTimestamp,
            // Domain E: Risk Assessment (Mosca's Inequality X + Y > Z)
            MoscaRisk moscaRiskTag
    ) {}

    private CbomExporterV400() {}

    public static MoscaRisk computeMoscaRiskTag(
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ,
            boolean quantumSafe
    ) {
        if (quantumSafe) {
            return MoscaRisk.SHORT;
        }
        double total = shelfLifeYearsX + migrationYearsY;
        if (total >= crqcHorizonYearsZ) {
            return MoscaRisk.LONG;
        }
        if (total >= crqcHorizonYearsZ * 0.7) {
            return MoscaRisk.MEDIUM;
        }
        return MoscaRisk.SHORT;
    }

    public static List<CbomEntry> buildEntries(
            Instant rotationTimestamp,
            int shieldLevel,
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ
    ) {
        String ts = (rotationTimestamp != null ? rotationTimestamp : Instant.now()).toString();
        MoscaRisk hybridRisk = computeMoscaRiskTag(shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ, true);
        MoscaRisk classicalOnlyRisk = computeMoscaRiskTag(shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ, false);

        return List.of(
                new CbomEntry(
                        "owner-ratchet-kem-classical",
                        "KEY_AGREEMENT",
                        "X25519",
                        HybridKemProviderV400.X25519_PUB_BYTES,
                        HybridKemProviderV400.X25519_PRIV_BYTES,
                        32,
                        "Combined into HKDF-SHA256 R_0",
                        "JDK 25+ SunEC",
                        "RFC 7748",
                        "HYBRID_COMPONENT_CLASSICAL",
                        "Setup capsule + audit k_0 sealing (paired with ML-KEM-768)",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "owner-ratchet-kem-pqc",
                        "KEM",
                        "ML-KEM-768",
                        HybridKemProviderV400.MLKEM768_PUB_BYTES,
                        HybridKemProviderV400.MLKEM768_PRIV_BYTES,
                        HybridKemProviderV400.MLKEM768_CT_BYTES,
                        "Combined into HKDF-SHA256 R_0",
                        "JDK 25+ SunJCE (JEP 496)",
                        "FIPS 203",
                        "HYBRID_PQC",
                        "O(1) setup capsule + audit k_0 sealing (Shield " + shieldLevel + ")",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "anchor-and-witness-sig-classical",
                        "SIGNATURE",
                        "Ed25519",
                        HybridAnchorSignerV400.ED25519_PUB_BYTES,
                        HybridAnchorSignerV400.ED25519_PRIV_BYTES,
                        HybridAnchorSignerV400.ED25519_SIG_BYTES,
                        "None",
                        "JDK 25+ SunEC",
                        "RFC 8032",
                        "HYBRID_COMPONENT_CLASSICAL",
                        "Dual-signed audit root & Share-2 witness (paired with ML-DSA-65)",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "anchor-and-witness-sig-pqc",
                        "SIGNATURE",
                        "ML-DSA-65",
                        HybridAnchorSignerV400.MLDSA65_PUB_BYTES,
                        HybridAnchorSignerV400.MLDSA65_PRIV_BYTES,
                        HybridAnchorSignerV400.MLDSA65_SIG_BYTES,
                        "None",
                        "JDK 25+ SunJCE (JEP 497)",
                        "FIPS 204",
                        "HYBRID_PQC",
                        "Dual-signed audit root & Share-2 monotonic witness",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "core-password-kdf",
                        "KDF",
                        "Argon2id",
                        0,
                        32,
                        32,
                        "m=65536 KiB (64 MiB), t=3, p=1, salt=16B, pepper=32B",
                        "SmartVault pure-Java RFC 9106",
                        "RFC 9106",
                        "QUANTUM_RESISTANT_SYMMETRIC",
                        "Master envelope KEK & .svkey keystore encryption",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "ratchet-and-wrapping-kdf",
                        "KDF",
                        "HKDF-SHA256",
                        0,
                        32,
                        32,
                        "O(1) R_{t+1}=HKDF-Expand(R_t, SV400-RATCHET||t)",
                        "JDK 25+ SunJCE (javax.crypto.KDF)",
                        "RFC 5869",
                        "QUANTUM_RESISTANT_SYMMETRIC",
                        "Symmetric shield ratchet, Bloom/manifest/attempt MAC keys",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "slot-key-committing-aead",
                        "AEAD",
                        "AES-256-GCM + SHA3-256 (CMT-4)",
                        0,
                        32,
                        48,
                        "Subkeys via HMAC-SHA256; 12B nonce; 32B C_key; 16B GCM tag",
                        "JDK 25+ SunJCE",
                        "NIST SP 800-38D / FIPS 202",
                        "QUANTUM_RESISTANT_SYMMETRIC",
                        "Path-bound encrypted file slots (SV31SLOT)",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "workspace-envelope-and-manifest",
                        "STREAM_CIPHER",
                        "AES-256-CTR + HMAC-SHA256",
                        0,
                        32,
                        32,
                        "16B IV; 96B envelope; 8208B fixed manifest; pepper-bound MAC",
                        "JDK 25+ SunJCE",
                        "FIPS 197 / NIST SP 800-38A",
                        "QUANTUM_RESISTANT_SYMMETRIC",
                        "Oracle-free dual-workspace envelopes & manifests",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "pepper-bound-bloom-aead",
                        "AEAD",
                        "AES-256-GCM",
                        0,
                        32,
                        28,
                        "HKDF(pepper, salt, SV33-BLOOM-ENC); 60B fixed blob",
                        "JDK 25+ SunJCE",
                        "NIST SP 800-38D",
                        "QUANTUM_RESISTANT_SYMMETRIC",
                        "Confidential password sketch (0 offline tests without Share 2)",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "threshold-pepper-sharing",
                        "SECRET_SHARING",
                        "Shamir (2, 3) GF(2^8) 0x11B",
                        0,
                        32,
                        32,
                        "k=2, n=3; SHA3-256(pepper) commitment",
                        "SmartVault pure-Java",
                        "Information-Theoretic",
                        "QUANTUM_RESISTANT_IT",
                        "Splits 32B pepper across local Share 1, external Share 2, backup Share 3",
                        ts,
                        hybridRisk
                ),
                new CbomEntry(
                        "legacy-migration-note",
                        "ADVISORY",
                        "Classical-Only (v3.x Reference)",
                        44,
                        48,
                        64,
                        "X25519+Ed25519 without PQC layer (not active in v4.0.0)",
                        "Historical v3.4.0",
                        "RFC 7748 / RFC 8032",
                        "CLASSICAL_PRE_QUANTUM_ONLY",
                        "Baseline comparison for Mosca shelf-life assessment",
                        ts,
                        classicalOnlyRisk
                )
        );
    }

    public static String toJson(
            Instant rotationTimestamp,
            int shieldLevel,
            int headerBytes,
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ
    ) {
        String ts = (rotationTimestamp != null ? rotationTimestamp : Instant.now()).toString();
        List<CbomEntry> entries = buildEntries(
                rotationTimestamp, shieldLevel, shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ);

        StringBuilder sb = new StringBuilder(4096);
        sb.append("{\n");
        sb.append("  \"schema\": \"").append(escapeJson(SCHEMA)).append("\",\n");
        sb.append("  \"product\": \"SmartVault MTD\",\n");
        sb.append("  \"version\": \"4.0.0\",\n");
        sb.append("  \"algorithmSuiteCode\": \"").append(SUITE_CODE).append("\",\n");
        sb.append("  \"algorithmSuiteName\": \"").append(escapeJson(SUITE_NAME)).append("\",\n");
        sb.append("  \"fixedHeaderBytes\": ").append(headerBytes).append(",\n");
        sb.append("  \"shieldLevel\": ").append(shieldLevel).append(",\n");
        sb.append("  \"rotationTimestamp\": \"").append(escapeJson(ts)).append("\",\n");
        sb.append("  \"moscaParameters\": {\n");
        sb.append("    \"shelfLifeYearsX\": ").append(shelfLifeYearsX).append(",\n");
        sb.append("    \"migrationYearsY\": ").append(migrationYearsY).append(",\n");
        sb.append("    \"crqcHorizonYearsZ\": ").append(crqcHorizonYearsZ).append(",\n");
        sb.append("    \"formula\": \"X + Y >= Z triggers LONG for non-quantum-safe primitives\"\n");
        sb.append("  },\n");
        sb.append("  \"domains\": {\n");
        sb.append("    \"A\": \"Inventory & Identification\",\n");
        sb.append("    \"B\": \"Cryptographic Parameters & Key Sizes\",\n");
        sb.append("    \"C\": \"Implementation & Standards Alignment\",\n");
        sb.append("    \"D\": \"Lifecycle, Usage & Rotation\",\n");
        sb.append("    \"E\": \"Mosca Shelf-Life Risk Assessment\"\n");
        sb.append("  },\n");
        sb.append("  \"components\": [\n");
        for (int i = 0; i < entries.size(); i++) {
            CbomEntry e = entries.get(i);
            sb.append("    {\n");
            sb.append("      \"domainA_component\": \"").append(escapeJson(e.component())).append("\",\n");
            sb.append("      \"domainA_primitiveType\": \"").append(escapeJson(e.primitiveType())).append("\",\n");
            sb.append("      \"domainA_algorithm\": \"").append(escapeJson(e.algorithm())).append("\",\n");
            sb.append("      \"domainA_algorithmSuite\": \"").append(SUITE_CODE).append("\",\n");
            sb.append("      \"domainB_publicKeyBytes\": ").append(e.publicKeyBytes()).append(",\n");
            sb.append("      \"domainB_privateKeyBytes\": ").append(e.privateKeyBytes()).append(",\n");
            sb.append("      \"domainB_ciphertextOrTagBytes\": ").append(e.ciphertextOrTagBytes()).append(",\n");
            sb.append("      \"domainB_kdfParameters\": \"").append(escapeJson(e.kdfParameters())).append("\",\n");
            sb.append("      \"domainC_provider\": \"").append(escapeJson(e.provider())).append("\",\n");
            sb.append("      \"domainC_standard\": \"").append(escapeJson(e.standard())).append("\",\n");
            sb.append("      \"domainC_quantumStatus\": \"").append(escapeJson(e.quantumStatus())).append("\",\n");
            sb.append("      \"domainD_usageContext\": \"").append(escapeJson(e.usageContext())).append("\",\n");
            sb.append("      \"domainD_rotationTimestamp\": \"").append(escapeJson(e.rotationTimestamp())).append("\",\n");
            sb.append("      \"domainE_moscaRiskTag\": \"").append(e.moscaRiskTag().name()).append("\"\n");
            sb.append("    }").append(i + 1 < entries.size() ? "," : "").append("\n");
        }
        sb.append("  ]\n");
        sb.append("}\n");
        return sb.toString();
    }

    public static String toCsv(
            Instant rotationTimestamp,
            int shieldLevel,
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ
    ) {
        List<CbomEntry> entries = buildEntries(
                rotationTimestamp, shieldLevel, shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ);
        StringBuilder sb = new StringBuilder(2048);
        sb.append("algorithm_suite,component,primitive_type,algorithm,public_key_bytes,private_key_bytes,")
          .append("ciphertext_or_tag_bytes,kdf_parameters,provider,standard,quantum_status,")
          .append("usage_context,rotation_timestamp,mosca_risk_tag\n");
        for (CbomEntry e : entries) {
            sb.append(csv(SUITE_CODE)).append(',')
              .append(csv(e.component())).append(',')
              .append(csv(e.primitiveType())).append(',')
              .append(csv(e.algorithm())).append(',')
              .append(e.publicKeyBytes()).append(',')
              .append(e.privateKeyBytes()).append(',')
              .append(e.ciphertextOrTagBytes()).append(',')
              .append(csv(e.kdfParameters())).append(',')
              .append(csv(e.provider())).append(',')
              .append(csv(e.standard())).append(',')
              .append(csv(e.quantumStatus())).append(',')
              .append(csv(e.usageContext())).append(',')
              .append(csv(e.rotationTimestamp())).append(',')
              .append(e.moscaRiskTag().name()).append('\n');
        }
        return sb.toString();
    }

    public static void exportJson(
            Path outputPath,
            Instant rotationTimestamp,
            int shieldLevel,
            int headerBytes,
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ
    ) throws IOException {
        Path parent = outputPath.getParent();
        if (parent != null) Files.createDirectories(parent);
        String json = toJson(rotationTimestamp, shieldLevel, headerBytes,
                shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ);
        Files.writeString(outputPath, json, StandardCharsets.UTF_8);
    }

    public static void exportCsv(
            Path outputPath,
            Instant rotationTimestamp,
            int shieldLevel,
            double shelfLifeYearsX,
            double migrationYearsY,
            double crqcHorizonYearsZ
    ) throws IOException {
        Path parent = outputPath.getParent();
        if (parent != null) Files.createDirectories(parent);
        String csv = toCsv(rotationTimestamp, shieldLevel,
                shelfLifeYearsX, migrationYearsY, crqcHorizonYearsZ);
        Files.writeString(outputPath, csv, StandardCharsets.UTF_8);
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder(s.length() + 8);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        return out.toString();
    }

    private static String csv(String s) {
        if (s == null) return "\"\"";
        return "\"" + s.replace("\"", "\"\"") + "\"";
    }
}
