import com.smartvault.v2.MarkovSequenceAnalyzer;
import com.smartvault.v3.CredentialTweakAnalyzer;

import java.io.BufferedReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Head-to-head evaluator comparing V2 ({@link MarkovSequenceAnalyzer}) against
 * V3 ({@link CredentialTweakAnalyzer}) on the 300 C++-generated traces in
 * {@code benchmarks/output/attack_traces.tsv}.
 */
public final class V3VsV2ClassifierBenchmark {

    private static final String[] LABELS = {
            "HUMAN_MISTYPE",
            "PROBING_PATTERN",
            "AUTOMATED_CRACKER"
    };

    private record Trace(int expectedIdx, List<String> guesses) {}

    private record EvalMetrics(
            int[][] matrix,
            int total,
            int correct,
            double accuracyPct,
            double exactCrackerRecallPct,
            double threatFlaggedPct,
            double humanFalseRatchetPct,
            double avgMicros
    ) {}

    public static void main(String[] args) throws Exception {
        Path tsvPath = (args.length > 0)
                ? Path.of(args[0])
                : Path.of("benchmarks", "output", "attack_traces.tsv");

        if (!Files.exists(tsvPath)) {
            System.err.println("Trace file not found: " + tsvPath.toAbsolutePath());
            System.exit(1);
        }

        Path datasetDir = resolveDatasetDir(tsvPath);
        List<Trace> traces = loadTraces(tsvPath);

        // Warm up JIT using throwaway analyzer instances so stateful SW-Bloom starts clean
        MarkovSequenceAnalyzer warmupV2 = new MarkovSequenceAnalyzer(datasetDir);
        warmupV2.loadOrTrain();
        CredentialTweakAnalyzer warmupV3 = new CredentialTweakAnalyzer(datasetDir);
        warmupV3.loadOrTrain();
        for (int i = 0; i < Math.min(60, traces.size()); i++) {
            warmupV2.evaluateSequence(traces.get(i).guesses());
            warmupV3.evaluateSequence(traces.get(i).guesses());
        }

        MarkovSequenceAnalyzer v2Analyzer = new MarkovSequenceAnalyzer(datasetDir);
        v2Analyzer.loadOrTrain();
        CredentialTweakAnalyzer v3Analyzer = new CredentialTweakAnalyzer(datasetDir);
        v3Analyzer.loadOrTrain();

        EvalMetrics v2 = evaluateV2(v2Analyzer, traces);
        EvalMetrics v3 = evaluateV3(v3Analyzer, traces);

        String report = formatMarkdownReport(v2, v3, tsvPath);
        Path reportPath = tsvPath.toAbsolutePath().getParent()
                .resolve("v3_vs_v2_benchmark_report.md");
        Files.writeString(reportPath, report, StandardCharsets.UTF_8);

        System.out.print(report);
    }

    private static Path resolveDatasetDir(Path tsvPath) {
        String envDatasets = System.getenv("SMARTVAULT_DATASETS");
        String envHome = System.getenv("SMARTVAULT_HOME");
        if ((envDatasets != null && !envDatasets.isBlank())
                || (envHome != null && !envHome.isBlank())) {
            return MarkovSequenceAnalyzer.resolveDefaultDatasetDir();
        }
        return tsvPath.toAbsolutePath().getParent().resolve("datasets");
    }

    private static List<Trace> loadTraces(Path tsvPath) throws Exception {
        List<Trace> traces = new ArrayList<>(300);
        try (BufferedReader br = Files.newBufferedReader(tsvPath, StandardCharsets.UTF_8)) {
            String header = br.readLine();
            if (header == null) {
                throw new IllegalStateException("Empty trace file: " + tsvPath);
            }
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split("\t", 3);
                if (parts.length < 3) {
                    continue;
                }
                int expectedIdx = labelIndex(parts[1].trim());
                if (expectedIdx < 0) {
                    continue;
                }
                List<String> guesses = Arrays.asList(parts[2].split("\\|"));
                traces.add(new Trace(expectedIdx, guesses));
            }
        }
        return traces;
    }

    private static EvalMetrics evaluateV2(MarkovSequenceAnalyzer analyzer, List<Trace> traces) {
        int[][] matrix = new int[3][3];
        int total = 0;
        int correct = 0;
        long totalNanos = 0L;

        for (Trace t : traces) {
            long t0 = System.nanoTime();
            MarkovSequenceAnalyzer.SequenceReport rep = analyzer.evaluateSequence(t.guesses());
            long dt = System.nanoTime() - t0;

            int predIdx = labelIndex(rep.behaviorLabel());
            if (predIdx < 0) {
                continue;
            }
            matrix[t.expectedIdx()][predIdx]++;
            total++;
            if (t.expectedIdx() == predIdx) {
                correct++;
            }
            totalNanos += dt;
        }
        return summarize(matrix, total, correct, totalNanos);
    }

    private static EvalMetrics evaluateV3(CredentialTweakAnalyzer analyzer, List<Trace> traces) {
        int[][] matrix = new int[3][3];
        int total = 0;
        int correct = 0;
        long totalNanos = 0L;

        for (Trace t : traces) {
            long t0 = System.nanoTime();
            CredentialTweakAnalyzer.TweakReport rep = analyzer.evaluateSequence(t.guesses());
            long dt = System.nanoTime() - t0;

            int predIdx = mapV3LabelIndex(rep.behaviorLabel());
            if (predIdx < 0) {
                continue;
            }
            matrix[t.expectedIdx()][predIdx]++;
            total++;
            if (t.expectedIdx() == predIdx) {
                correct++;
            }
            totalNanos += dt;
        }
        return summarize(matrix, total, correct, totalNanos);
    }

    private static EvalMetrics summarize(int[][] matrix, int total, int correct, long totalNanos) {
        int humanTotal = matrix[0][0] + matrix[0][1] + matrix[0][2];
        int humanMisclassified = matrix[0][1] + matrix[0][2];
        int crackerTotal = matrix[2][0] + matrix[2][1] + matrix[2][2];
        int crackerExact = matrix[2][2];
        int crackerThreat = matrix[2][1] + matrix[2][2];

        double accuracy = (total > 0) ? (100.0 * correct / total) : 0.0;
        double crackerRecall = (crackerTotal > 0) ? (100.0 * crackerExact / crackerTotal) : 0.0;
        double threatFlagged = (crackerTotal > 0) ? (100.0 * crackerThreat / crackerTotal) : 0.0;
        double humanFalseRatchet = (humanTotal > 0) ? (100.0 * humanMisclassified / humanTotal) : 0.0;
        double avgMicros = (total > 0) ? (totalNanos / 1_000.0 / total) : 0.0;

        return new EvalMetrics(
                matrix,
                total,
                correct,
                accuracy,
                crackerRecall,
                threatFlagged,
                humanFalseRatchet,
                avgMicros
        );
    }

    private static String formatMarkdownReport(EvalMetrics v2, EvalMetrics v3, Path tsvPath) {
        StringBuilder sb = new StringBuilder();
        sb.append("# SmartVault V3 vs. V2 Classifier Head-to-Head Benchmark\n\n");
        sb.append("- **Dataset:** `").append(tsvPath.toString().replace('\\', '/'))
          .append("` (").append(v3.total()).append(" sequences)\n");
        sb.append("- **Note:** V3's `CREDENTIAL_TWEAKING` verdict maps to the `PROBING_PATTERN` bucket for direct 3x3 parity.\n\n");

        sb.append("## Side-by-Side Comparison\n\n");
        sb.append("| Metric | V2 `MarkovSequenceAnalyzer` | V3 `CredentialTweakAnalyzer` | Delta (V3 - V2) |\n");
        sb.append("| :--- | ---: | ---: | ---: |\n");
        sb.append(String.format(Locale.ROOT,
                "| Overall 3-Class Accuracy | %.2f%% (%d/%d) | %.2f%% (%d/%d) | %s |\n",
                v2.accuracyPct(), v2.correct(), v2.total(),
                v3.accuracyPct(), v3.correct(), v3.total(),
                signedDeltaPct(v3.accuracyPct() - v2.accuracyPct())));
        sb.append(String.format(Locale.ROOT,
                "| Exact `AUTOMATED_CRACKER` Recall | %.2f%% | %.2f%% | %s |\n",
                v2.exactCrackerRecallPct(),
                v3.exactCrackerRecallPct(),
                signedDeltaPct(v3.exactCrackerRecallPct() - v2.exactCrackerRecallPct())));
        sb.append(String.format(Locale.ROOT,
                "| Cracker Threat-Flagged Rate (`PROBING`/`TWEAKING` or `CRACKER`) | %.2f%% | %.2f%% | %s |\n",
                v2.threatFlaggedPct(),
                v3.threatFlaggedPct(),
                signedDeltaPct(v3.threatFlaggedPct() - v2.threatFlaggedPct())));
        sb.append(String.format(Locale.ROOT,
                "| Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`) | %.2f%% | %.2f%% | %s |\n",
                v2.humanFalseRatchetPct(),
                v3.humanFalseRatchetPct(),
                signedDeltaPct(v3.humanFalseRatchetPct() - v2.humanFalseRatchetPct())));
        sb.append(String.format(Locale.ROOT,
                "| Average Scoring Latency | %.2f us/seq | %.2f us/seq | %+.2f us |\n\n",
                v2.avgMicros(),
                v3.avgMicros(),
                v3.avgMicros() - v2.avgMicros()));

        sb.append("### V3 Behavioral Classifier Confusion Matrix (`CredentialTweakAnalyzer`)\n\n");
        sb.append("| Actual \\ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` (`CREDENTIAL_TWEAKING`) | `AUTOMATED_CRACKER` |\n");
        sb.append("| :--- | ---: | ---: | ---: |\n");
        for (int r = 0; r < 3; r++) {
            sb.append(String.format(Locale.ROOT,
                    "| `%s` | %d | %d | %d |\n",
                    LABELS[r],
                    v3.matrix()[r][0],
                    v3.matrix()[r][1],
                    v3.matrix()[r][2]));
        }
        sb.append("\n");
        sb.append(String.format(Locale.ROOT, "- **Total Sequences Evaluated:** %d%n", v3.total()));
        sb.append(String.format(Locale.ROOT, "- **Overall Accuracy:** %.2f%% (%d/%d)%n",
                v3.accuracyPct(), v3.correct(), v3.total()));
        sb.append(String.format(Locale.ROOT,
                "- **Cracker Detection Rate (Exact `AUTOMATED_CRACKER`):** %.2f%% (%d/%d)%n",
                v3.exactCrackerRecallPct(), v3.matrix()[2][2],
                v3.matrix()[2][0] + v3.matrix()[2][1] + v3.matrix()[2][2]));
        sb.append(String.format(Locale.ROOT,
                "- **Cracker Threat-Flagged Rate (`CREDENTIAL_TWEAKING` or `CRACKER`):** %.2f%% (%d/%d)%n",
                v3.threatFlaggedPct(), v3.matrix()[2][1] + v3.matrix()[2][2],
                v3.matrix()[2][0] + v3.matrix()[2][1] + v3.matrix()[2][2]));
        sb.append(String.format(Locale.ROOT,
                "- **Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`):** %.2f%% (%d/%d)%n",
                v3.humanFalseRatchetPct(), v3.matrix()[0][1] + v3.matrix()[0][2],
                v3.matrix()[0][0] + v3.matrix()[0][1] + v3.matrix()[0][2]));
        sb.append(String.format(Locale.ROOT, "- **Average Scoring Latency:** %.2f us/sequence%n", v3.avgMicros()));
        return sb.toString();
    }

    private static String signedDeltaPct(double delta) {
        return String.format(Locale.ROOT, "%+.2f pp", delta);
    }

    private static int labelIndex(String label) {
        for (int i = 0; i < LABELS.length; i++) {
            if (LABELS[i].equals(label)) {
                return i;
            }
        }
        return -1;
    }

    private static int mapV3LabelIndex(String label) {
        if ("CREDENTIAL_TWEAKING".equals(label) || "PROBING_PATTERN".equals(label)) {
            return 1;
        }
        return labelIndex(label);
    }
}
