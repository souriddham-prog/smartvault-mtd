import com.smartvault.v2.MarkovSequenceAnalyzer;

import java.io.BufferedReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/**
 * Evaluates {@link MarkovSequenceAnalyzer} against the 300 C++-generated traces in
 * {@code benchmarks/output/attack_traces.tsv} and outputs a Markdown confusion matrix.
 */
public final class ClassifierBenchmark {

    private static final String[] LABELS = {
            "HUMAN_MISTYPE",
            "PROBING_PATTERN",
            "AUTOMATED_CRACKER"
    };

    public static void main(String[] args) throws Exception {
        Path tsvPath = (args.length > 0)
                ? Path.of(args[0])
                : Path.of("benchmarks", "output", "attack_traces.tsv");

        if (!Files.exists(tsvPath)) {
            System.err.println("Trace file not found: " + tsvPath.toAbsolutePath());
            System.exit(1);
        }

        String envDatasets = System.getenv("SMARTVAULT_DATASETS");
        String envHome = System.getenv("SMARTVAULT_HOME");
        MarkovSequenceAnalyzer analyzer = ((envDatasets != null && !envDatasets.isBlank())
                || (envHome != null && !envHome.isBlank()))
                ? new MarkovSequenceAnalyzer()
                : new MarkovSequenceAnalyzer(tsvPath.toAbsolutePath().getParent().resolve("datasets"));
        analyzer.loadOrTrain();

        int[][] matrix = new int[3][3];
        int total = 0;
        int correct = 0;
        long totalNanos = 0L;

        try (BufferedReader br = Files.newBufferedReader(tsvPath, StandardCharsets.UTF_8)) {
            String header = br.readLine();
            if (header == null) {
                throw new IllegalStateException("Empty trace file: " + tsvPath);
            }

            // JVM warm-up on first pass
            String line;
            while ((line = br.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                String[] parts = line.split("\t", 3);
                if (parts.length < 3) {
                    continue;
                }
                String expectedLabel = parts[1].trim();
                List<String> guesses = Arrays.asList(parts[2].split("\\|"));

                long t0 = System.nanoTime();
                MarkovSequenceAnalyzer.SequenceReport report = analyzer.evaluateSequence(guesses);
                long dt = System.nanoTime() - t0;

                int expectedIdx = labelIndex(expectedLabel);
                int predictedIdx = labelIndex(report.behaviorLabel());
                if (expectedIdx < 0 || predictedIdx < 0) {
                    continue;
                }

                matrix[expectedIdx][predictedIdx]++;
                total++;
                if (expectedIdx == predictedIdx) {
                    correct++;
                }
                totalNanos += dt;
            }
        }

        int humanTotal = matrix[0][0] + matrix[0][1] + matrix[0][2];
        int humanMisclassified = matrix[0][1] + matrix[0][2];
        int crackerTotal = matrix[2][0] + matrix[2][1] + matrix[2][2];
        int crackerDetectedExact = matrix[2][2];
        int crackerFlaggedThreat = matrix[2][1] + matrix[2][2];

        double accuracy = (total > 0) ? (100.0 * correct / total) : 0.0;
        double crackerRate = (crackerTotal > 0) ? (100.0 * crackerDetectedExact / crackerTotal) : 0.0;
        double crackerThreatRate = (crackerTotal > 0) ? (100.0 * crackerFlaggedThreat / crackerTotal) : 0.0;
        double humanFalseRatchetRate = (humanTotal > 0) ? (100.0 * humanMisclassified / humanTotal) : 0.0;
        double avgMicros = (total > 0) ? (totalNanos / 1_000.0 / total) : 0.0;

        System.out.println("### Behavioral Classifier Confusion Matrix (`MarkovSequenceAnalyzer`)");
        System.out.println();
        System.out.println("| Actual \\ Predicted | `HUMAN_MISTYPE` | `PROBING_PATTERN` | `AUTOMATED_CRACKER` |");
        System.out.println("| :--- | ---: | ---: | ---: |");
        for (int r = 0; r < 3; r++) {
            System.out.printf("| `%s` | %d | %d | %d |%n",
                    LABELS[r], matrix[r][0], matrix[r][1], matrix[r][2]);
        }
        System.out.println();
        System.out.printf("- **Total Sequences Evaluated:** %d%n", total);
        System.out.printf("- **Overall Accuracy:** %.2f%% (%d/%d)%n", accuracy, correct, total);
        System.out.printf("- **Cracker Detection Rate (Exact `AUTOMATED_CRACKER`):** %.2f%% (%d/%d)%n",
                crackerRate, crackerDetectedExact, crackerTotal);
        System.out.printf("- **Cracker Threat-Flagged Rate (`PROBING` or `CRACKER`):** %.2f%% (%d/%d)%n",
                crackerThreatRate, crackerFlaggedThreat, crackerTotal);
        System.out.printf("- **Human False-Ratchet Rate (Non-`HUMAN_MISTYPE`):** %.2f%% (%d/%d)%n",
                humanFalseRatchetRate, humanMisclassified, humanTotal);
        System.out.printf("- **Average Scoring Latency:** %.2f us/sequence%n", avgMicros);
    }

    private static int labelIndex(String label) {
        for (int i = 0; i < LABELS.length; i++) {
            if (LABELS[i].equals(label)) {
                return i;
            }
        }
        return -1;
    }
}
