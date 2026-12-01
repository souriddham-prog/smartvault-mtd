package com.smartvault.v3;

import com.smartvault.v2.VaultStorage;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;

/**
 * Offline-Resistant Honey Distribution-Transforming Encoder (DTE) & Exact Byte-Size Matcher
 * for SmartVault v3.0.0.
 * <p>
 * Expands an unauthenticated AES-256-CTR-decrypted seed into a deterministic cryptographic
 * bitstream, drives an inverse-sampling 32-bit Arithmetic Decoder over domain token CDFs and
 * a 5-gram prose continuation table, embeds active canary URIs, and pads/adjusts output so
 * every generated artifact matches the exact byte length of the protected file.
 */
public final class HoneyDteCodec {

    private static final int ARITH_TOTAL_BITS = 32;
    private static final long ARITH_FULL = 0xFFFFFFFFL;
    private static final long ARITH_HALF = 0x80000000L;
    private static final long ARITH_QUARTER = 0x40000000L;
    private static final long ARITH_THREE_QUARTERS = 0xC0000000L;

    private HoneyDteCodec() {
    }

    /**
     * Generates a deterministic, format-valid, canary-embedded artifact of exact byte length
     * {@code targetByteLength} from {@code ctrSeedBytes}.
     */
    public static byte[] generateExactSizeDecoy(
            byte[] ctrSeedBytes,
            Path originalPath,
            long targetByteLength,
            int slotIndex,
            String canaryUrl
    ) throws GeneralSecurityException {
        if (targetByteLength <= 0) {
            return new byte[0];
        }
        int targetLen = (targetByteLength > Integer.MAX_VALUE - 8)
                ? (Integer.MAX_VALUE - 8)
                : (int) targetByteLength;

        String fileName = (originalPath != null && originalPath.getFileName() != null)
                ? originalPath.getFileName().toString()
                : ("document_" + slotIndex + ".txt");
        String ext = extractExtension(fileName);

        CtrBitStream bitStream = new CtrBitStream(ctrSeedBytes, slotIndex);
        ArithmeticDecoder decoder = new ArithmeticDecoder(bitStream);
        try {
            return switch (ext) {
                case "txt" -> buildExactTextDocument(fileName, targetLen, decoder, canaryUrl, false);
                case "md" -> buildExactTextDocument(fileName, targetLen, decoder, canaryUrl, true);
                case "log" -> buildExactLogFile(targetLen, decoder, canaryUrl);
                case "json" -> buildExactJson(fileName, targetLen, decoder, canaryUrl);
                case "csv" -> buildExactTabular(targetLen, decoder, ',');
                case "tsv" -> buildExactTabular(targetLen, decoder, '\t');
                case "pdf" -> buildExactPdf(fileName, targetLen, decoder, canaryUrl);
                case "png" -> buildExactPng(targetLen, bitStream);
                case "java" -> fitUtf8ToExactBytes(buildJavaCode(fileName, decoder), targetLen, bitStream);
                case "py" -> fitUtf8ToExactBytes(buildPythonCode(fileName, decoder), targetLen, bitStream);
                case "cpp", "cc", "cxx", "hpp", "h" ->
                        fitUtf8ToExactBytes(buildCppCode(fileName, decoder), targetLen, bitStream);
                case "zip", "jar" -> buildSignatureBinary(
                        new byte[]{0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}, targetLen, bitStream);
                default -> buildGenericBinary(targetLen, bitStream);
            };
        } finally {
            bitStream.wipe();
        }
    }

    // --- TEXT / MARKDOWN / LOG WITH ARITHMETIC DTE + OPTIONAL LOCAL LLM ---

    private static byte[] buildExactTextDocument(
            String fileName,
            int targetLen,
            ArithmeticDecoder decoder,
            String canaryUrl,
            boolean markdown
    ) {
        StringBuilder sb = new StringBuilder();
        String project = decodeChoice(decoder, PROJECTS, PROJECT_WEIGHTS);
        String team = decodeChoice(decoder, TEAMS, TEAM_WEIGHTS);
        String author = decodeChoice(decoder, AUTHORS, AUTHOR_WEIGHTS);
        String date = decodeDate(decoder, 2026);
        int sprint = 14 + decoder.decodeUniform(40);

        String optionalLlmText = tryQueryOptionalLocalLlm(fileName, markdown ? "markdown" : "memo",
                decoder.decodeSeedInt(), Math.min(targetLen, 1200));

        if (markdown) {
            sb.append("# ").append(project).append(" — Operational Runbook (Sprint ").append(sprint).append(")\n\n")
              .append("* **Document:** `").append(fileName).append("`\n")
              .append("* **Maintainer:** ").append(author).append(" (").append(team).append(")\n")
              .append("* **Updated:** ").append(date).append("\n")
              .append("* **Webhook Verification:** [Status Endpoint](").append(canaryUrl).append(")\n\n")
              .append("## Diagnostic Checklist\n");
        } else {
            sb.append("OPERATIONAL BRIEFING - ").append(project).append(" (").append(date).append(")\n")
              .append("Reference: ").append(fileName).append(" | Author: ").append(author)
              .append(" (").append(team).append(")\n")
              .append("Health Callback: ").append(canaryUrl).append("\n\n");
        }

        if (optionalLlmText != null && !optionalLlmText.isBlank()) {
            sb.append(optionalLlmText).append("\n\n");
        }

        while (utf8Length(sb.toString()) < targetLen) {
            if (markdown) {
                sb.append("- ");
            }
            sb.append(decodeArithmeticSentence(decoder)).append('\n');
            if (decoder.decodeUniform(4) == 0) {
                sb.append('\n');
            }
        }
        return fitUtf8ToExactBytes(sb.toString(), targetLen, decoder.bitStream);
    }

    private static byte[] buildExactLogFile(int targetLen, ArithmeticDecoder decoder, String canaryUrl) {
        StringBuilder sb = new StringBuilder();
        String[] levels = {"INFO", "INFO", "DEBUG", "WARN"};
        int[] levelWeights = {50, 20, 20, 10};
        String[] endpoints = {"/v2/ledger/sync", "/v2/jobs/dispatch", "/v1/metrics/flush", "/v2/cache/warm"};
        int[] epWeights = {35, 25, 25, 15};

        sb.append(String.format(Locale.ROOT,
                "2026-04-12T08:15:02Z INFO  [bootstrap] Registered health hook uri=%s%n",
                canaryUrl));

        int lineIdx = 0;
        while (utf8Length(sb.toString()) < targetLen) {
            String lvl = decodeChoice(decoder, levels, levelWeights);
            String ep = decodeChoice(decoder, endpoints, epWeights);
            int worker = 1 + decoder.decodeUniform(8);
            int latency = 5 + decoder.decodeUniform(180);
            int status = (lvl.equals("WARN")) ? 429 : 200;
            String req = decodeToken(decoder, 8);
            sb.append(String.format(Locale.ROOT,
                    "2026-%02d-%02dT%02d:%02d:%02dZ %-5s [worker-%d] req=%s path=%s status=%d latency_ms=%d%n",
                    1 + decoder.decodeUniform(12),
                    1 + decoder.decodeUniform(28),
                    decoder.decodeUniform(24),
                    (lineIdx * 7 + decoder.decodeUniform(6)) % 60,
                    decoder.decodeUniform(60),
                    lvl,
                    worker,
                    req,
                    ep,
                    status,
                    latency));
            lineIdx++;
        }
        return fitUtf8ToExactBytes(sb.toString(), targetLen, decoder.bitStream);
    }

    // --- EXACT-SIZE JSON ---

    private static byte[] buildExactJson(
            String fileName,
            int targetLen,
            ArithmeticDecoder decoder,
            String canaryUrl
    ) {
        String service = decodeChoice(decoder, PROJECTS, PROJECT_WEIGHTS).toLowerCase(Locale.ROOT);
        String env = (decoder.decodeUniform(2) == 0) ? "staging" : "sandbox";
        String region = decodeChoice(decoder, new String[]{"us-east-1", "eu-central-1", "ap-southeast-1"},
                new int[]{50, 30, 20});
        int port = 8080 + decoder.decodeUniform(120);
        int timeoutMs = 1500 + decoder.decodeUniform(2500);
        String sampleRate = "0." + (15 + decoder.decodeUniform(80));
        String date = decodeDate(decoder, 2026);

        String prefix = "{\n"
                + "  \"service\": \"" + jsonEscape(service) + "\",\n"
                + "  \"sourceFile\": \"" + jsonEscape(fileName) + "\",\n"
                + "  \"environment\": \"" + env + "\",\n"
                + "  \"region\": \"" + region + "\",\n"
                + "  \"webhook_url\": \"" + jsonEscape(canaryUrl) + "\",\n"
                + "  \"network\": {\n"
                + "    \"bindPort\": " + port + ",\n"
                + "    \"timeoutMs\": " + timeoutMs + ",\n"
                + "    \"tlsVerify\": true\n"
                + "  },\n"
                + "  \"telemetry\": {\n"
                + "    \"sampleRate\": " + sampleRate + ",\n"
                + "    \"updatedAt\": \"" + date + "T10:30:00Z\"\n"
                + "  },\n"
                + "  \"notes\": \"";
        String suffix = "\"\n}\n";

        byte[] prefixBytes = prefix.getBytes(StandardCharsets.UTF_8);
        byte[] suffixBytes = suffix.getBytes(StandardCharsets.UTF_8);
        int overhead = prefixBytes.length + suffixBytes.length;

        if (targetLen >= overhead) {
            int notesLen = targetLen - overhead;
            String notes = generateArithmeticAsciiProseExact(decoder, notesLen);
            byte[] notesBytes = notes.getBytes(StandardCharsets.US_ASCII);
            ByteArrayOutputStream out = new ByteArrayOutputStream(targetLen);
            out.writeBytes(prefixBytes);
            out.writeBytes(notesBytes);
            out.writeBytes(suffixBytes);
            return out.toByteArray();
        }

        // Compact fallback if target file is smaller than full config skeleton
        String compactPrefix = "{\"webhook_url\":\"" + jsonEscape(canaryUrl) + "\",\"notes\":\"";
        String compactSuffix = "\"}";
        int compactMin = compactPrefix.getBytes(StandardCharsets.UTF_8).length
                + compactSuffix.getBytes(StandardCharsets.UTF_8).length;
        if (targetLen >= compactMin) {
            int pad = targetLen - compactMin;
            String notes = generateArithmeticAsciiProseExact(decoder, pad);
            return (compactPrefix + notes + compactSuffix).getBytes(StandardCharsets.UTF_8);
        }
        String tinyPrefix = "{\"d\":\"";
        String tinySuffix = "\"}";
        if (targetLen >= tinyPrefix.length() + tinySuffix.length()) {
            int pad = targetLen - tinyPrefix.length() - tinySuffix.length();
            return (tinyPrefix + generateArithmeticAsciiProseExact(decoder, pad) + tinySuffix)
                    .getBytes(StandardCharsets.US_ASCII);
        }
        if (targetLen >= 2) {
            byte[] out = new byte[targetLen];
            out[0] = '{';
            Arrays.fill(out, 1, targetLen - 1, (byte) ' ');
            out[targetLen - 1] = '}';
            return out;
        }
        byte[] out = new byte[targetLen];
        Arrays.fill(out, (byte) ' ');
        return out;
    }

    // --- EXACT-SIZE CSV / TSV ---

    private static byte[] buildExactTabular(int targetLen, ArithmeticDecoder decoder, char sep) {
        String header = "record_id" + sep + "date" + sep + "department" + sep
                + "category" + sep + "amount_usd" + sep + "notes\n";
        byte[] headerBytes = header.getBytes(StandardCharsets.UTF_8);
        if (targetLen <= headerBytes.length) {
            return fitUtf8ToExactBytes(header, targetLen, decoder.bitStream);
        }

        StringBuilder body = new StringBuilder(header);
        int baseNum = 1000 + decoder.decodeUniform(8000);
        int idx = 0;

        while (true) {
            int currentLen = utf8Length(body.toString());
            int remaining = targetLen - currentLen;
            if (remaining <= 0) {
                break;
            }

            String rowPrefix = "INV-" + (baseNum + idx) + sep
                    + decodeDate(decoder, 2026) + sep
                    + decodeChoice(decoder, DEPARTMENTS, DEPT_WEIGHTS) + sep
                    + decodeChoice(decoder, CATEGORIES, CAT_WEIGHTS) + sep
                    + String.format(Locale.ROOT, "%d.%02d",
                    25 + decoder.decodeUniform(4500), decoder.decodeUniform(100)) + sep;
            int prefixLen = rowPrefix.getBytes(StandardCharsets.UTF_8).length;

            if (remaining <= prefixLen + 1) {
                // Adjust final notes padding on the previous row (or fit cleanly)
                int prevNewline = body.lastIndexOf("\n", body.length() - 2);
                if (prevNewline >= 0) {
                    int insertAt = body.length() - 1;
                    String padNotes = generateArithmeticAsciiProseExact(decoder, remaining);
                    // Replace spaces/punctuation safe for CSV/TSV cell
                    padNotes = padNotes.replace(sep, ' ').replace('\n', ' ');
                    body.insert(insertAt, padNotes);
                }
                break;
            }

            // Leave room if more rows are needed, or consume remaining exact bytes on final row
            int desiredNotes = 16 + decoder.decodeUniform(28);
            if (remaining <= prefixLen + 1 + 96) {
                int exactNoteBytes = remaining - prefixLen - 1;
                String finalNotes = generateArithmeticAsciiProseExact(decoder, exactNoteBytes)
                        .replace(sep, ' ')
                        .replace('\n', ' ');
                body.append(rowPrefix).append(finalNotes).append('\n');
                break;
            } else {
                String cellNotes = generateArithmeticAsciiProseExact(decoder, desiredNotes)
                        .replace(sep, ' ')
                        .replace('\n', ' ');
                body.append(rowPrefix).append(cellNotes).append('\n');
            }
            idx++;
        }

        return fitUtf8ToExactBytes(body.toString(), targetLen, decoder.bitStream);
    }

    // --- EXACT-SIZE PDF WITH /URI CANARY ANNOTATION & VALID XREF ---

    private static byte[] buildExactPdf(
            String fileName,
            int targetLen,
            ArithmeticDecoder decoder,
            String canaryUrl
    ) {
        String title = decodeChoice(decoder, PROJECTS, PROJECT_WEIGHTS) + " Report";
        String streamText = "BT /F1 11 Tf 72 720 Td (" + pdfEscape(title + " - " + fileName)
                + ") Tj 0 -18 Td (" + pdfEscape(decodeArithmeticSentence(decoder)) + ") Tj ET\n";

        String obj1 = "1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n";
        String obj2 = "2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n";
        String obj3 = "3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
                + "/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >> "
                + "/Contents 4 0 R /Annots [5 0 R] >>\nendobj\n";
        String obj4 = "4 0 obj\n<< /Length " + streamText.length() + " >>\nstream\n"
                + streamText + "endstream\nendobj\n";
        String obj5 = "5 0 obj\n<< /Type /Annot /Subtype /Link /Rect [72 680 420 700] "
                + "/Border [0 0 0] /A << /S /URI /URI (" + pdfEscape(canaryUrl) + ") >> >>\nendobj\n";

        String header = "%PDF-1.4\n";
        String bodyObjects = header + obj1 + obj2 + obj3 + obj4 + obj5;

        int[] offsets = new int[]{
                0,
                header.length(),
                (header + obj1).length(),
                (header + obj1 + obj2).length(),
                (header + obj1 + obj2 + obj3).length(),
                (header + obj1 + obj2 + obj3 + obj4).length()
        };

        String xrefTable = buildPdfXref(offsets);
        int minFullPdfSize = bodyObjects.length() + xrefTable.length() + 64;

        if (targetLen >= minFullPdfSize) {
            int commentLen = 0;
            for (int iter = 0; iter < 4; iter++) {
                int xrefOffset = bodyObjects.length() + commentLen;
                String trailer = "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"
                        + xrefOffset + "\n%%EOF\n";
                int fixedLen = bodyObjects.length() + xrefTable.length() + trailer.length();
                commentLen = targetLen - fixedLen;
            }
            if (commentLen >= 2) {
                int xrefOffset = bodyObjects.length() + commentLen;
                String comment = buildPdfCommentExact(decoder, commentLen);
                String trailer = "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n"
                        + xrefOffset + "\n%%EOF\n";
                byte[] out = (bodyObjects + comment + xrefTable + trailer).getBytes(StandardCharsets.US_ASCII);
                if (out.length == targetLen) {
                    return out;
                }
            }
        }

        // Compact valid PDF fallback if targetLen is smaller than full multi-object skeleton
        String minPrefix = "%PDF-1.4\n% ";
        String minSuffix = "\n%%EOF\n";
        if (targetLen >= minPrefix.length() + minSuffix.length()) {
            int pad = targetLen - minPrefix.length() - minSuffix.length();
            return (minPrefix + generateArithmeticAsciiProseExact(decoder, pad) + minSuffix)
                    .getBytes(StandardCharsets.US_ASCII);
        }
        return buildSignatureBinary("%PDF-1.4\n".getBytes(StandardCharsets.US_ASCII), targetLen, decoder.bitStream);
    }

    private static String buildPdfXref(int[] offsets) {
        StringBuilder sb = new StringBuilder();
        sb.append("xref\n0 6\n");
        sb.append("0000000000 65535 f \n");
        for (int i = 1; i <= 5; i++) {
            sb.append(String.format(Locale.ROOT, "%010d 00000 n \n", offsets[i]));
        }
        return sb.toString();
    }

    private static String buildPdfCommentExact(ArithmeticDecoder decoder, int exactLen) {
        if (exactLen == 2) {
            return "%\n";
        }
        if (exactLen == 3) {
            return "% \n";
        }
        String prefix = "% ";
        String suffix = "\n";
        return prefix + generateArithmeticAsciiProseExact(decoder, exactLen - prefix.length() - suffix.length()) + suffix;
    }

    // --- EXACT-SIZE PNG WITH tEXt CHUNK PADDING ---

    private static byte[] buildExactPng(int targetLen, CtrBitStream bitStream) {
        byte[] sig = new byte[]{(byte) 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
        byte[] ihdrData = new byte[]{
                0x00, 0x00, 0x00, 0x01,
                0x00, 0x00, 0x00, 0x01,
                0x08, 0x02, 0x00, 0x00, 0x00
        };
        byte[] idatData = new byte[]{
                0x78, (byte) 0x9C, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x05, 0x00, 0x01
        };

        // Total framing without tEXt: sig(8) + IHDR(25) + IDAT(24) + IEND(12) = 69 bytes.
        // tEXt chunk adds 12 bytes framing + "Comment\0"(8) => minimum 89 bytes for padded PNG.
        int fixedOverhead = 8 + (12 + ihdrData.length) + (12 + idatData.length) + 12;
        if (targetLen >= fixedOverhead + 12) {
            int textPayloadLen = targetLen - fixedOverhead - 12;
            byte[] textData = new byte[textPayloadLen];
            byte[] keyPrefix = "Comment\0".getBytes(StandardCharsets.ISO_8859_1);
            int copyLen = Math.min(keyPrefix.length, textPayloadLen);
            System.arraycopy(keyPrefix, 0, textData, 0, copyLen);
            for (int i = copyLen; i < textPayloadLen; i++) {
                textData[i] = (byte) ('A' + (bitStream.nextByteUnsigned() % 26));
            }

            ByteArrayOutputStream out = new ByteArrayOutputStream(targetLen);
            out.writeBytes(sig);
            writePngChunk(out, "IHDR", ihdrData);
            writePngChunk(out, "tEXt", textData);
            writePngChunk(out, "IDAT", idatData);
            writePngChunk(out, "IEND", new byte[0]);
            return out.toByteArray();
        }
        return buildSignatureBinary(sig, targetLen, bitStream);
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

    // --- CODE & BINARY DECOYS ---

    private static String buildJavaCode(String fileName, ArithmeticDecoder decoder) {
        String stem = fileName.replaceFirst("\\.[^.]+$", "");
        String cls = stem.replaceAll("[^A-Za-z0-9_]", "");
        if (cls.isEmpty() || !Character.isJavaIdentifierStart(cls.charAt(0))) {
            cls = "ServiceModule";
        }
        StringBuilder sb = new StringBuilder();
        sb.append("package com.internal.service;\n\npublic final class ").append(cls).append(" {\n")
          .append("    private static final int LIMIT = ").append(32 + decoder.decodeUniform(200)).append(";\n")
          .append("    public static boolean check(int v) { return v >= 0 && v <= LIMIT; }\n")
          .append("}\n");
        while (sb.length() < 4096) {
            sb.append("// ").append(decodeArithmeticSentence(decoder)).append('\n');
        }
        return sb.toString();
    }

    private static String buildPythonCode(String fileName, ArithmeticDecoder decoder) {
        StringBuilder sb = new StringBuilder();
        sb.append("\"\"\"Module: ").append(fileName).append("\"\"\"\n")
          .append("BATCH_SIZE = ").append(16 + decoder.decodeUniform(128)).append("\n\n")
          .append("def evaluate(items: list[int]) -> float:\n")
          .append("    return sum(items) / len(items) if items else 0.0\n");
        while (sb.length() < 4096) {
            sb.append("# ").append(decodeArithmeticSentence(decoder)).append('\n');
        }
        return sb.toString();
    }

    private static String buildCppCode(String fileName, ArithmeticDecoder decoder) {
        StringBuilder sb = new StringBuilder();
        sb.append("// File: ").append(fileName).append("\n#include <vector>\n")
          .append("int checksum(const std::vector<int>& xs) {\n")
          .append("    int acc = ").append(17 + decoder.decodeUniform(99)).append(";\n")
          .append("    for (int v : xs) acc = (acc * 31) ^ v;\n    return acc;\n}\n");
        while (sb.length() < 4096) {
            sb.append("// ").append(decodeArithmeticSentence(decoder)).append('\n');
        }
        return sb.toString();
    }

    private static byte[] buildSignatureBinary(byte[] signature, int targetLen, CtrBitStream bitStream) {
        byte[] out = new byte[targetLen];
        int copyLen = Math.min(signature.length, targetLen);
        System.arraycopy(signature, 0, out, 0, copyLen);
        for (int i = copyLen; i < targetLen; i++) {
            out[i] = (byte) bitStream.nextByteUnsigned();
        }
        return out;
    }

    private static byte[] buildGenericBinary(int targetLen, CtrBitStream bitStream) {
        byte[] out = new byte[targetLen];
        for (int i = 0; i < targetLen; i++) {
            out[i] = (byte) bitStream.nextByteUnsigned();
        }
        return out;
    }

    // --- OPTIONAL LOCAL LLM HOOK (STRICTLY OPTIONAL, 4s TIMEOUT) ---

    private static String tryQueryOptionalLocalLlm(
            String fileName,
            String kind,
            int deterministicSeed,
            int maxChars
    ) {
        String url = System.getenv("SMARTVAULT_LLM_URL");
        String model = System.getenv("SMARTVAULT_LLM_MODEL");
        if (url == null || url.isBlank() || model == null || model.isBlank()) {
            return null;
        }
        try {
            String endpoint = url.trim();
            if (!endpoint.endsWith("/completions") && !endpoint.endsWith("/generate")) {
                endpoint = endpoint.endsWith("/")
                        ? (endpoint + "v1/chat/completions")
                        : (endpoint + "/v1/chat/completions");
            }
            int seed = Math.abs(deterministicSeed == Integer.MIN_VALUE ? 1 : deterministicSeed);
            String prompt = "Write realistic internal engineering " + kind + " notes for file " + fileName
                    + " (~" + Math.max(80, Math.min(400, maxChars)) + " characters).";
            String payload = "{\"model\":\"" + jsonEscape(model.trim()) + "\","
                    + "\"seed\":" + seed + ","
                    + "\"temperature\":0.7,"
                    + "\"max_tokens\":160,"
                    + "\"messages\":[{\"role\":\"user\",\"content\":\"" + jsonEscape(prompt) + "\"}]}";

            HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(4))
                    .build();
            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(endpoint))
                    .timeout(Duration.ofSeconds(4))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(payload, StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                return null;
            }
            return extractJsonStringField(resp.body(), "content");
        } catch (Exception ignored) {
            return null;
        }
    }

    private static String extractJsonStringField(String json, String key) {
        String marker = "\"" + key + "\"";
        int idx = json.indexOf(marker);
        if (idx < 0) return null;
        int colon = json.indexOf(':', idx + marker.length());
        if (colon < 0) return null;
        int q1 = json.indexOf('"', colon + 1);
        if (q1 < 0) return null;
        StringBuilder sb = new StringBuilder();
        boolean escaped = false;
        for (int i = q1 + 1; i < json.length(); i++) {
            char c = json.charAt(i);
            if (escaped) {
                if (c == 'n') sb.append('\n');
                else if (c == 't') sb.append('\t');
                else sb.append(c);
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                return sb.toString();
            } else {
                sb.append(c);
            }
        }
        return null;
    }

    // --- 5-GRAM & TOKEN ARITHMETIC DECODER ---

    private static final String[] PROJECTS = {
            "Atlas-Gateway", "Northstar-Ledger", "Helios-Ingest",
            "Orion-Sync", "Vega-Telemetry", "Cobalt-Cache"
    };
    private static final int[] PROJECT_WEIGHTS = {22, 20, 18, 16, 14, 10};

    private static final String[] TEAMS = {
            "Platform Infra", "Core Payments", "Data Engineering",
            "Site Reliability", "Edge Routing"
    };
    private static final int[] TEAM_WEIGHTS = {28, 22, 20, 18, 12};

    private static final String[] AUTHORS = {
            "R. Kapoor", "M. Alvarez", "J. Chen", "E. Lindqvist", "S. Patel", "K. Tanaka"
    };
    private static final int[] AUTHOR_WEIGHTS = {20, 18, 18, 16, 15, 13};

    private static final String[] DEPARTMENTS = {
            "Engineering", "Operations", "Finance", "Security", "Infrastructure"
    };
    private static final int[] DEPT_WEIGHTS = {30, 22, 20, 15, 13};

    private static final String[] CATEGORIES = {
            "Cloud Compute", "Storage Tier", "Audit Licensing", "Telemetry Quota", "Transit Bandwidth"
    };
    private static final int[] CAT_WEIGHTS = {28, 22, 18, 17, 15};

    private static final String[] VERBS = {
            "Completed", "Validated", "Reconciled", "Migrated", "Scheduled", "Stabilized"
    };
    private static final int[] VERB_WEIGHTS = {24, 20, 18, 15, 13, 10};

    private static final String[] OBJECTS = {
            "checkpoint verification", "staging gateway rotation", "replica quorum rebalance",
            "quarterly ledger snapshot", "partition compaction pass", "schema integrity audit"
    };
    private static final int[] OBJECT_WEIGHTS = {22, 20, 18, 15, 13, 12};

    private static final String[] OUTCOMES = {
            "within 99.94% SLA target.", "with zero backlog drift.",
            "ahead of release freeze.", "pending peer sign-off.",
            "across primary cluster nodes."
    };
    private static final int[] OUTCOME_WEIGHTS = {26, 22, 20, 17, 15};

    // 5-gram ASCII continuation fragments used by arithmetic decoding for smooth variable prose
    private static final String[] PROSE_CORPUS = {
            "The staging cluster stabilized after rolling queue partitions across us-east-1 nodes. ",
            "Weekly archive reconciliation verified checksums for batch ledger exports and metrics. ",
            "Latency percentiles improved from 42 ms to 18 ms following cache warm-up verification. ",
            "Engineering leads confirmed deployment windows and rotated sandbox credentials prior to freeze. ",
            "Automated telemetry pipelines processed 14,820 events with zero dropped frames in audit logs. "
    };

    private static String decodeArithmeticSentence(ArithmeticDecoder decoder) {
        if (decoder.decodeUniform(3) == 0) {
            return decodeFiveGramFragment(decoder, 72 + decoder.decodeUniform(48));
        }
        return decodeChoice(decoder, VERBS, VERB_WEIGHTS) + " "
                + decodeChoice(decoder, OBJECTS, OBJECT_WEIGHTS) + " for "
                + decodeChoice(decoder, PROJECTS, PROJECT_WEIGHTS) + " "
                + decodeChoice(decoder, OUTCOMES, OUTCOME_WEIGHTS);
    }

    private static String decodeFiveGramFragment(ArithmeticDecoder decoder, int maxChars) {
        String seedLine = PROSE_CORPUS[decoder.decodeUniform(PROSE_CORPUS.length)];
        int start = decoder.decodeUniform(Math.max(1, seedLine.length() - 12));
        StringBuilder out = new StringBuilder();
        out.append(Character.toUpperCase(seedLine.charAt(start)));
        for (int i = start + 1; i < Math.min(seedLine.length(), start + 5); i++) {
            out.append(seedLine.charAt(i));
        }
        while (out.length() < maxChars) {
            String tail = out.substring(Math.max(0, out.length() - 4));
            char next = sampleNextCharFromCorpus(tail, decoder);
            out.append(next);
            if (next == '.' && out.length() >= 40) {
                break;
            }
        }
        return out.toString().trim();
    }

    private static char sampleNextCharFromCorpus(String ctx, ArithmeticDecoder decoder) {
        // Collect candidate follow-up characters matching 4-char or 2-char suffix across corpus
        int[] freq = new int[128];
        int total = 0;
        for (String line : PROSE_CORPUS) {
            int from = 0;
            while ((from = line.indexOf(ctx, from)) >= 0) {
                int nextIdx = from + ctx.length();
                if (nextIdx < line.length()) {
                    char c = line.charAt(nextIdx);
                    if (c < 128) {
                        freq[c] += 4;
                        total += 4;
                    }
                }
                from++;
            }
        }
        if (total == 0 && ctx.length() >= 2) {
            String ctx2 = ctx.substring(ctx.length() - 2);
            for (String line : PROSE_CORPUS) {
                int from = 0;
                while ((from = line.indexOf(ctx2, from)) >= 0) {
                    int nextIdx = from + ctx2.length();
                    if (nextIdx < line.length()) {
                        char c = line.charAt(nextIdx);
                        if (c < 128) {
                            freq[c] += 2;
                            total += 2;
                        }
                    }
                    from++;
                }
            }
        }
        if (total == 0) {
            String fallback = "etaoinshrdlu .";
            return fallback.charAt(decoder.decodeUniform(fallback.length()));
        }
        int[] cum = new int[129];
        for (int i = 0; i < 128; i++) {
            cum[i + 1] = cum[i] + freq[i];
        }
        int idx = decoder.decodeSymbol(cum, total);
        return (char) idx;
    }

    private static String generateArithmeticAsciiProseExact(ArithmeticDecoder decoder, int exactLen) {
        if (exactLen <= 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(exactLen + 64);
        while (sb.length() < exactLen) {
            if (sb.length() > 0) {
                sb.append(' ');
            }
            sb.append(decodeArithmeticSentence(decoder));
        }
        String raw = sb.substring(0, exactLen);
        return raw.replace('"', '\'').replace('\\', '/').replace('\n', ' ').replace('\r', ' ');
    }

    private static String decodeChoice(ArithmeticDecoder decoder, String[] items, int[] weights) {
        int[] cum = new int[weights.length + 1];
        for (int i = 0; i < weights.length; i++) {
            cum[i + 1] = cum[i] + weights[i];
        }
        int idx = decoder.decodeSymbol(cum, cum[weights.length]);
        return items[idx];
    }

    private static String decodeDate(ArithmeticDecoder decoder, int year) {
        int m = 1 + decoder.decodeUniform(12);
        int d = 1 + decoder.decodeUniform(28);
        return String.format(Locale.ROOT, "%04d-%02d-%02d", year, m, d);
    }

    private static String decodeToken(ArithmeticDecoder decoder, int len) {
        final String alpha = "abcdefghjkmnpqrstuvwxyz23456789";
        StringBuilder sb = new StringBuilder(len);
        for (int i = 0; i < len; i++) {
            sb.append(alpha.charAt(decoder.decodeUniform(alpha.length())));
        }
        return sb.toString();
    }

    // --- BYTE-EXACT FITTING & ESCAPING HELPERS ---

    private static byte[] fitUtf8ToExactBytes(String text, int targetLen, CtrBitStream bitStream) {
        byte[] raw = text.getBytes(StandardCharsets.UTF_8);
        if (raw.length == targetLen) {
            return raw;
        }
        if (raw.length > targetLen) {
            int cut = targetLen;
            // Avoid slicing in the middle of a multi-byte UTF-8 character
            while (cut > 0 && (raw[cut] & 0xC0) == 0x80) {
                cut--;
            }
            byte[] out = new byte[targetLen];
            System.arraycopy(raw, 0, out, 0, cut);
            for (int i = cut; i < targetLen; i++) {
                out[i] = (i == targetLen - 1) ? (byte) '\n' : (byte) ' ';
            }
            return out;
        }
        byte[] out = new byte[targetLen];
        System.arraycopy(raw, 0, out, 0, raw.length);
        for (int i = raw.length; i < targetLen; i++) {
            out[i] = (i == targetLen - 1) ? (byte) '\n'
                    : (byte) ('a' + (bitStream.nextByteUnsigned() % 26));
        }
        return out;
    }

    private static int utf8Length(String s) {
        return s.getBytes(StandardCharsets.UTF_8).length;
    }

    private static String extractExtension(String fileName) {
        int dot = fileName.lastIndexOf('.');
        if (dot < 0 || dot == fileName.length() - 1) {
            return "";
        }
        return fileName.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    private static String jsonEscape(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String pdfEscape(String s) {
        return s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)");
    }

    private static byte[] intToBeBytes(int val) {
        return new byte[]{
                (byte) (val >>> 24),
                (byte) (val >>> 16),
                (byte) (val >>> 8),
                (byte) val
        };
    }

    // --- CRYPTOGRAPHIC BITSTREAM & 32-BIT ARITHMETIC DECODER ---

    private static final class CtrBitStream {
        private final Cipher ctrCipher;
        private final byte[] zeroInput = new byte[64];
        private byte[] buf = new byte[0];
        private int bytePos = 0;
        private int bitPos = 8;
        private int currentByte = 0;

        CtrBitStream(byte[] seed256, int slotIndex) throws GeneralSecurityException {
            byte[] ivDigest = MessageDigest.getInstance("SHA-256").digest(intToBeBytes(slotIndex));
            byte[] iv = Arrays.copyOf(ivDigest, 16);
            byte[] keyBytes = Arrays.copyOf(seed256, 32);
            try {
                this.ctrCipher = Cipher.getInstance("AES/CTR/NoPadding");
                this.ctrCipher.init(Cipher.ENCRYPT_MODE,
                        new SecretKeySpec(keyBytes, "AES"), new IvParameterSpec(iv));
            } finally {
                VaultStorage.wipe(ivDigest);
                VaultStorage.wipe(iv);
                VaultStorage.wipe(keyBytes);
            }
        }

        int nextByteUnsigned() {
            if (bytePos >= buf.length) {
                buf = ctrCipher.update(zeroInput);
                bytePos = 0;
            }
            return buf[bytePos++] & 0xFF;
        }

        int nextBit() {
            if (bitPos >= 8) {
                currentByte = nextByteUnsigned();
                bitPos = 0;
            }
            int bit = (currentByte >>> (7 - bitPos)) & 1;
            bitPos++;
            return bit;
        }

        void wipe() {
            VaultStorage.wipe(buf);
        }
    }

    /**
     * Inverse-sampling 32-bit interval arithmetic decoder consuming {@link CtrBitStream}.
     */
    private static final class ArithmeticDecoder {
        final CtrBitStream bitStream;
        private long low = 0L;
        private long high = ARITH_FULL;
        private long value = 0L;

        ArithmeticDecoder(CtrBitStream bitStream) {
            this.bitStream = bitStream;
            for (int i = 0; i < ARITH_TOTAL_BITS; i++) {
                this.value = ((this.value << 1) | bitStream.nextBit()) & ARITH_FULL;
            }
        }

        int decodeSymbol(int[] cumFreqs, int totalFreq) {
            long range = (high - low) + 1L;
            long scaled = (((value - low + 1L) * totalFreq) - 1L) / range;

            int lo = 0;
            int hi = cumFreqs.length - 2;
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (cumFreqs[mid + 1] <= scaled) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            int sym = lo;

            high = low + (range * cumFreqs[sym + 1]) / totalFreq - 1L;
            low = low + (range * cumFreqs[sym]) / totalFreq;

            while (true) {
                if (high < ARITH_HALF) {
                    // MSB is 0 for both low and high
                } else if (low >= ARITH_HALF) {
                    value -= ARITH_HALF;
                    low -= ARITH_HALF;
                    high -= ARITH_HALF;
                } else if (low >= ARITH_QUARTER && high < ARITH_THREE_QUARTERS) {
                    value -= ARITH_QUARTER;
                    low -= ARITH_QUARTER;
                    high -= ARITH_QUARTER;
                } else {
                    break;
                }
                low = (low << 1) & ARITH_FULL;
                high = ((high << 1) | 1L) & ARITH_FULL;
                value = ((value << 1) | bitStream.nextBit()) & ARITH_FULL;
            }
            return sym;
        }

        int decodeUniform(int bound) {
            if (bound <= 1) {
                return 0;
            }
            int[] cum = new int[bound + 1];
            for (int i = 0; i <= bound; i++) {
                cum[i] = i;
            }
            return decodeSymbol(cum, bound);
        }

        int decodeSeedInt() {
            return (bitStream.nextByteUnsigned() << 24)
                    | (bitStream.nextByteUnsigned() << 16)
                    | (bitStream.nextByteUnsigned() << 8)
                    | bitStream.nextByteUnsigned();
        }
    }
}
