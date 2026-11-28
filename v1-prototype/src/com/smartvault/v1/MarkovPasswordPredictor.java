package com.smartvault.v1;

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

public class MarkovPasswordPredictor {

    private final Path datasetDir;
    private final Path wordlistFile;
    private final Path modelCache;

    // Order-2 Markov table: 2-char state -> top 5 most probable next characters
    private final Map<String, char[]> topTransitions = new HashMap<>();
    // Most frequent trailing symbol/digit suffixes learned from dataset (e.g., "123", "#1", "2026")
    private final List<String> topSuffixes = new ArrayList<>();

    public MarkovPasswordPredictor() {
        this(resolveDefaultDatasetDir());
    }

    public MarkovPasswordPredictor(Path datasetDir) {
        this.datasetDir = datasetDir;
        this.wordlistFile = datasetDir.resolve("passwords.txt");
        this.modelCache = datasetDir.resolve("markov_model_v1.bin");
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
            List<String> starter = List.of(
                    "password123", "password1", "password!", "admin123", "admin@123",
                    "welcome1", "qwerty123", "dragon#1", "shadow#42", "tiger@2026",
                    "falcon1", "falcon12", "falcon#1", "falcon#42", "letmein!",
                    "monkey123", "master#99", "sunshine1", "princess12", "football23"
            );
            Files.write(wordlistFile, starter, StandardCharsets.UTF_8);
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

        // ISO_8859_1 ensures arbitrary raw bytes in leaked wordlists like rockyou.txt never throw decoding errors
        try (BufferedReader br = Files.newBufferedReader(wordlistFile, StandardCharsets.ISO_8859_1)) {
            String line;
            int linesRead = 0;
            while ((line = br.readLine()) != null && linesRead < 2_000_000) {
                line = line.trim();
                if (line.length() < 4 || line.length() > 24) continue;
                linesRead++;

                int split = line.length();
                while (split > 0 && !Character.isLetter(line.charAt(split - 1))) {
                    split--;
                }
                if (split > 0 && split < line.length()) {
                    String suffix = line.substring(split);
                    if (suffix.length() <= 5) {
                        suffixCounts.merge(suffix, 1, Integer::sum);
                    }
                }

                String padded = "^^" + line;
                for (int i = 0; i < padded.length() - 2; i++) {
                    char next = padded.charAt(i + 2);
                    if (next < 32 || next > 126) continue;
                    String state = padded.substring(i, i + 2);
                    int[] freq = counts.computeIfAbsent(state, k -> new int[128]);
                    freq[next]++;
                }
            }
        }

        topTransitions.clear();
        for (Map.Entry<String, int[]> entry : counts.entrySet()) {
            int[] freq = entry.getValue();
            List<Integer> chars = new ArrayList<>();
            for (int c = 32; c <= 126; c++) {
                if (freq[c] > 0) chars.add(c);
            }
            chars.sort((a, b) -> Integer.compare(freq[b], freq[a]));
            int limit = Math.min(5, chars.size());
            char[] best = new char[limit];
            for (int i = 0; i < limit; i++) {
                best[i] = (char) chars.get(i).intValue();
            }
            topTransitions.put(entry.getKey(), best);
        }

        topSuffixes.clear();
        suffixCounts.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                .limit(15)
                .forEach(e -> topSuffixes.add(e.getKey()));
    }

    public List<String> predictNextGuesses(List<String> history) {
        LinkedHashSet<String> predictions = new LinkedHashSet<>();
        if (history.isEmpty()) return List.of();

        String last = history.get(history.size() - 1);

        // 1. Sequence Trajectory (e.g., "Falcon#40" -> "Falcon#41" predicts "Falcon#42", "Falcon#43")
        if (history.size() >= 2) {
            String prev = history.get(history.size() - 2);
            if (prev.length() == last.length() && last.length() > 1 &&
                    prev.substring(0, prev.length() - 1).equals(last.substring(0, last.length() - 1))) {
                int step = last.charAt(last.length() - 1) - prev.charAt(prev.length() - 1);
                if (Math.abs(step) == 1) {
                    String prefix = last.substring(0, last.length() - 1);
                    predictions.add(prefix + (char) (last.charAt(last.length() - 1) + step));
                    predictions.add(prefix + (char) (last.charAt(last.length() - 1) + 2 * step));
                }
            }
        }

        // 2. Order-2 Markov Chain Rollouts
        String padded = "^^" + last;
        String state = padded.substring(padded.length() - 2);
        char[] nextOptions = topTransitions.getOrDefault(state, new char[]{'1', '2', '!', '#'});
        for (int b = 0; b < Math.min(3, nextOptions.length); b++) {
            StringBuilder rollout = new StringBuilder(last).append(nextOptions[b]);
            predictions.add(rollout.toString());

            String nextState = "" + state.charAt(1) + nextOptions[b];
            char[] step2 = topTransitions.get(nextState);
            if (step2 != null && step2.length > 0) {
                predictions.add(rollout.toString() + step2[0]);
            }
        }

        // 3. Stem + Learned Dataset Suffix Mangling
        int split = last.length();
        while (split > 0 && !Character.isLetter(last.charAt(split - 1))) split--;
        String stem = (split > 0) ? last.substring(0, split) : last;
        for (String suffix : topSuffixes) {
            if (predictions.size() >= 6) break;
            String candidate = stem + suffix;
            if (!candidate.equals(last)) predictions.add(candidate);
        }

        List<String> result = new ArrayList<>(predictions);
        return result.subList(0, Math.min(5, result.size()));
    }

    private void saveCache() throws IOException {
        try (DataOutputStream out = new DataOutputStream(new BufferedOutputStream(Files.newOutputStream(modelCache)))) {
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
        topTransitions.clear();
        topSuffixes.clear();
        try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(modelCache)))) {
            int mapSize = in.readInt();
            for (int i = 0; i < mapSize; i++) {
                String k = in.readUTF();
                char[] arr = new char[in.readInt()];
                for (int j = 0; j < arr.length; j++) arr[j] = in.readChar();
                topTransitions.put(k, arr);
            }
            int sufSize = in.readInt();
            for (int i = 0; i < sufSize; i++) topSuffixes.add(in.readUTF());
        }
    }
}
