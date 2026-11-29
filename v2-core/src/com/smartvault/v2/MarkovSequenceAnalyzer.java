package com.smartvault.v2;
 
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

public class MarkovSequenceAnalyzer {

    private static final double FLOOR_LOG_PROB = -9.5;

    private final Path datasetDir;
    private final Path wordlistFile;
    private final Path modelCache;

    private final Map<String, Map<Character, Double>> logProbs = new HashMap<>();
    private final Map<String, char[]> topTransitions = new HashMap<>();
    private final List<String> topSuffixes = new ArrayList<>();

    public record SequenceReport(
            String behaviorLabel,    // HUMAN_MISTYPE, PROBING_PATTERN, or AUTOMATED_CRACKER
            double avgLogLikelihood, // Higher (closer to -2.0) = common dictionary/Markov structure
            double monotonicityRate, // % of consecutive guesses following descending probability order
            int stemJumps,           // Count of large root jumps (Levenshtein >= 4)
            List<String> predictedNext
    ) {}

    public MarkovSequenceAnalyzer() {
        this(resolveDefaultDatasetDir());
    }

    public MarkovSequenceAnalyzer(Path datasetDir) {
        this.datasetDir = datasetDir;
        this.wordlistFile = datasetDir.resolve("passwords.txt");
        this.modelCache = datasetDir.resolve("markov_v2.bin");
    }

    public static Path resolveDefaultDatasetDir() {
        String envDatasets = System.getenv("SMARTVAULT_DATASETS");
        if (envDatasets != null && !envDatasets.isBlank()) {
            return Path.of(envDatasets);
        }
        String envHome = System.getenv("SMARTVAULT_HOME");
        Path base = (envHome != null && !envHome.isBlank())
                ? Path.of(envHome)
                : Path.of(System.getProperty("user.home"), ".smartvault");
        return base.resolve("datasets");
    }

    public void loadOrTrain() throws IOException {
        Files.createDirectories(datasetDir);
        if (!Files.exists(wordlistFile)) {
            Files.write(wordlistFile, List.of(
                    "password123", "password1", "admin123", "welcome1", "qwerty123",
                    "falcon123", "falcon12", "falcon1", "falcon#1", "falcon#42",
                    "dragon#1", "shadow#42", "tiger@2026", "sunshine1", "princess12"
            ), StandardCharsets.UTF_8);
        }

        if (Files.exists(modelCache) &&
                Files.getLastModifiedTime(modelCache).compareTo(Files.getLastModifiedTime(wordlistFile)) >= 0) {
            loadCache();
            return;
        }
        trainFromWordlist();
        saveCache();
    }

    private void trainFromWordlist() throws IOException {
        Map<String, int[]> counts = new HashMap<>();
        Map<String, Integer> suffixCounts = new HashMap<>();

        try (BufferedReader br = Files.newBufferedReader(wordlistFile, StandardCharsets.ISO_8859_1)) {
            String line;
            int linesRead = 0;
            while ((line = br.readLine()) != null && linesRead < 2_000_000) {
                line = line.trim();
                if (line.length() < 4 || line.length() > 24) continue;
                linesRead++;

                int split = line.length();
                while (split > 0 && !Character.isLetter(line.charAt(split - 1))) split--;
                if (split > 0 && split < line.length() && (line.length() - split) <= 5) {
                    suffixCounts.merge(line.substring(split), 1, Integer::sum);
                }

                String padded = "^^" + line + "$";
                for (int i = 0; i < padded.length() - 2; i++) {
                    char next = padded.charAt(i + 2);
                    if (next < 32 || next > 126) continue;
                    String state = padded.substring(i, i + 2);
                    int[] asciiFreq = counts.computeIfAbsent(state, k -> new int[128]);
                    asciiFreq[next]++;
                }
            }
        }

        logProbs.clear();
        topTransitions.clear();
        for (Map.Entry<String, int[]> entry : counts.entrySet()) {
            int[] freq = entry.getValue();
            long total = 0;
            List<Integer> active = new ArrayList<>();
            for (int c = 32; c <= 126; c++) {
                if (freq[c] > 0) {
                    total += freq[c];
                    active.add(c);
                }
            }
            active.sort((a, b) -> Integer.compare(freq[b], freq[a]));

            Map<Character, Double> probs = new HashMap<>();
            double denom = total + 95.0; // Add-1 Laplace smoothing over 95 printable ASCII chars
            for (int c : active) {
                probs.put((char) c, Math.log((freq[c] + 1.0) / denom));
            }
            logProbs.put(entry.getKey(), probs);

            char[] top = new char[Math.min(5, active.size())];
            for (int i = 0; i < top.length; i++) {
                top[i] = (char) active.get(i).intValue();
            }
            topTransitions.put(entry.getKey(), top);
        }

        topSuffixes.clear();
        suffixCounts.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                .limit(15)
                .forEach(e -> topSuffixes.add(e.getKey()));

        System.out.println("[V2 Markov] Trained " + logProbs.size() + " states from " + wordlistFile);
    }

    public double scoreLogLikelihood(String candidate) {
        String padded = "^^" + candidate + "$";
        double sum = 0.0;
        int steps = 0;
        for (int i = 0; i < padded.length() - 2; i++) {
            String state = padded.substring(i, i + 2);
            char next = padded.charAt(i + 2);
            Map<Character, Double> dist = logProbs.get(state);
            sum += (dist != null) ? dist.getOrDefault(next, FLOOR_LOG_PROB) : FLOOR_LOG_PROB;
            steps++;
        }
        return (steps == 0) ? FLOOR_LOG_PROB : (sum / steps);
    }

    public SequenceReport evaluateSequence(List<String> history) {
        if (history.isEmpty()) {
            return new SequenceReport("HUMAN_MISTYPE", FLOOR_LOG_PROB, 0.0, 0, List.of());
        }

        List<Double> scores = new ArrayList<>();
        double sum = 0.0;
        for (String g : history) {
            double s = scoreLogLikelihood(g);
            scores.add(s);
            sum += s;
        }
        double avgLogP = sum / scores.size();

        int orderedSteps = 0;
        int singleCharSteps = 0;
        int stemJumps = 0;

        for (int i = 1; i < history.size(); i++) {
            // Tolerance of +0.12 nats accommodates minor bucket ties in Markov/PCFG generators
            if (scores.get(i) <= scores.get(i - 1) + 0.12) orderedSteps++;
            int dist = levenshtein(history.get(i - 1), history.get(i));
            if (dist == 1) singleCharSteps++;
            if (dist >= 4) stemJumps++;
        }

        double monotonicity = (history.size() > 1) ? (double) orderedSteps / (history.size() - 1) : 0.0;
        List<String> nextPreds = predictNext(history);

        String label;
        if (history.size() >= 2 && monotonicity >= 0.75 && (avgLogP > -4.7 || stemJumps >= 1)) {
            label = "AUTOMATED_CRACKER";
        } else if (history.size() >= 2 && singleCharSteps == history.size() - 1 && avgLogP > -5.4) {
            label = "PROBING_PATTERN";
        } else {
            label = "HUMAN_MISTYPE";
        }

        return new SequenceReport(label, avgLogP, monotonicity, stemJumps, nextPreds);
    }

    private List<String> predictNext(List<String> history) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        String last = history.get(history.size() - 1);

        if (history.size() >= 2) {
            String prev = history.get(history.size() - 2);
            if (prev.length() == last.length() && last.length() > 1 &&
                    prev.substring(0, prev.length() - 1).equals(last.substring(0, last.length() - 1))) {
                int step = last.charAt(last.length() - 1) - prev.charAt(prev.length() - 1);
                if (Math.abs(step) == 1) {
                    String prefix = last.substring(0, last.length() - 1);
                    out.add(prefix + (char) (last.charAt(last.length() - 1) + step));
                    out.add(prefix + (char) (last.charAt(last.length() - 1) + 2 * step));
                }
            }
        }

        String padded = "^^" + last;
        String state = padded.substring(padded.length() - 2);
        char[] opts = topTransitions.getOrDefault(state, new char[]{'1', '2', '!', '#'});
        for (int i = 0; i < Math.min(3, opts.length); i++) {
            String r1 = last + opts[i];
            out.add(r1);
            char[] step2 = topTransitions.get("" + state.charAt(1) + opts[i]);
            if (step2 != null && step2.length > 0) out.add(r1 + step2[0]);
        }

        int split = last.length();
        while (split > 0 && !Character.isLetter(last.charAt(split - 1))) split--;
        String stem = (split > 0) ? last.substring(0, split) : last;
        for (String suf : topSuffixes) {
            if (out.size() >= 6) break;
            if (!(stem + suf).equals(last)) out.add(stem + suf);
        }

        List<String> result = new ArrayList<>(out);
        return result.subList(0, Math.min(5, result.size()));
    }

    private static int levenshtein(String a, String b) {
        int[][] dp = new int[a.length() + 1][b.length() + 1];
        for (int i = 0; i <= a.length(); i++) dp[i][0] = i;
        for (int j = 0; j <= b.length(); j++) dp[0][j] = j;
        for (int i = 1; i <= a.length(); i++) {
            for (int j = 1; j <= b.length(); j++) {
                int cost = (a.charAt(i - 1) == b.charAt(j - 1)) ? 0 : 1;
                dp[i][j] = Math.min(Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1), dp[i - 1][j - 1] + cost);
            }
        }
        return dp[a.length()][b.length()];
    }

    private void saveCache() throws IOException {
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(modelCache)))) {
            out.writeInt(logProbs.size());
            for (Map.Entry<String, Map<Character, Double>> e : logProbs.entrySet()) {
                out.writeUTF(e.getKey());
                out.writeInt(e.getValue().size());
                for (Map.Entry<Character, Double> inEntry : e.getValue().entrySet()) {
                    out.writeChar(inEntry.getKey());
                    out.writeDouble(inEntry.getValue());
                }
            }
            out.writeInt(topTransitions.size());
            for (Map.Entry<String, char[]> e : topTransitions.entrySet()) {
                out.writeUTF(e.getKey());
                out.writeInt(e.getValue().length);
                for (char c : e.getValue()) out.writeChar(c);
            }
            out.writeInt(topSuffixes.size());
            for (String s : topSuffixes) out.writeUTF(s);
        }
    }

    private void loadCache() throws IOException {
        logProbs.clear();
        topTransitions.clear();
        topSuffixes.clear();
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(modelCache)))) {
            int lpSize = in.readInt();
            for (int i = 0; i < lpSize; i++) {
                String k = in.readUTF();
                int inner = in.readInt();
                Map<Character, Double> m = new HashMap<>();
                for (int j = 0; j < inner; j++) m.put(in.readChar(), in.readDouble());
                logProbs.put(k, m);
            }
            int tSize = in.readInt();
            for (int i = 0; i < tSize; i++) {
                String k = in.readUTF();
                char[] arr = new char[in.readInt()];
                for (int j = 0; j < arr.length; j++) arr[j] = in.readChar();
                topTransitions.put(k, arr);
            }
            int sSize = in.readInt();
            for (int i = 0; i < sSize; i++) topSuffixes.add(in.readUTF());
        }
    }
}
