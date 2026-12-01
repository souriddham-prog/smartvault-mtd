package com.smartvault.v3;

import com.smartvault.v2.MarkovSequenceAnalyzer;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * 5-Gram + Structural Credential-Tweaking Detector for SmartVault v3.0.0.
 * <p>
 * Combines:
 * <ul>
 *   <li>A fixed-memory (&lt; 10 MiB total RAM) Order-5 character n-gram language model with
 *       backoff smoothing to Order-3 and Order-2.</li>
 *   <li>A lightweight Sliding-Window Bloom Filter (SW-Bloom) tracking recent raw and
 *       normalized guess skeletons to defeat duplicate/oscillating probes.</li>
 *   <li>A structural edit-script classifier detecting leet substitutions, case flips,
 *       year/numeric increments, semantic token swaps (seasons, months, roles), and
 *       prefix/suffix symbol mutations while forgiving ordinary QWERTY typos.</li>
 * </ul>
 */
public final class CredentialTweakAnalyzer {

    private static final double FLOOR_LOG_PROB = -9.5;
    private static final int SKETCH_ROWS = 4;
    private static final int ORDER5_COLS = 131_072; // 4 * 131072 * 4B * 2 = 4.0 MiB
    private static final int ORDER3_COLS = 65_536;  // 4 * 65536  * 4B * 2 = 2.0 MiB
    private static final int ORDER2_COLS = 32_768;  // 4 * 32768  * 4B * 2 = 1.0 MiB
    private static final int SW_BLOOM_BITS = 4096;
    private static final int SW_WINDOW_SIZE = 64;

    private final Path datasetDir;
    private final Path wordlistFile;

    // Fixed-size Count-Min Sketch tables (~7.0 MiB total, strictly < 15 MiB even on rockyou.txt)
    private final int[][] o5CharSketch = new int[SKETCH_ROWS][ORDER5_COLS];
    private final int[][] o5CtxSketch = new int[SKETCH_ROWS][ORDER5_COLS];
    private final int[][] o3CharSketch = new int[SKETCH_ROWS][ORDER3_COLS];
    private final int[][] o3CtxSketch = new int[SKETCH_ROWS][ORDER3_COLS];
    private final int[][] o2CharSketch = new int[SKETCH_ROWS][ORDER2_COLS];
    private final int[][] o2CtxSketch = new int[SKETCH_ROWS][ORDER2_COLS];

    private final List<String> topSuffixes = new ArrayList<>();
    private final SlidingWindowBloom swBloom = new SlidingWindowBloom();
    private boolean trained = false;

    public record TweakReport(
            String behaviorLabel,     // HUMAN_MISTYPE, CREDENTIAL_TWEAKING, or AUTOMATED_CRACKER
            double avgLogLikelihood,
            double monotonicityRate,
            int stemJumps,
            int structuralTweaks,
            int swDuplicateHits,
            List<String> predictedNext
    ) {}

    public CredentialTweakAnalyzer() {
        this(MarkovSequenceAnalyzer.resolveDefaultDatasetDir());
    }

    public CredentialTweakAnalyzer(Path datasetDir) {
        this.datasetDir = datasetDir;
        this.wordlistFile = datasetDir.resolve("passwords.txt");
    }

    public synchronized void loadOrTrain() throws IOException {
        if (trained) {
            return;
        }
        List<String> starter = List.of(
                "password123", "password1", "admin123", "welcome1", "qwerty123",
                "falcon123", "falcon12", "falcon1", "falcon#1", "falcon#42",
                "dragon#1", "shadow#42", "tiger@2026", "sunshine1", "princess12"
        );
        try {
            Files.createDirectories(datasetDir);
            if (!Files.exists(wordlistFile)) {
                Files.write(wordlistFile, starter, StandardCharsets.UTF_8);
            }
            trainFromWordlist();
        } catch (IOException ex) {
            // Fall back to in-memory training if dataset directory is read-only
            for (String line : starter) {
                ingestWord(line);
            }
        }
        trained = true;
    }

    private void trainFromWordlist() throws IOException {
        Map<String, Integer> suffixCounts = new HashMap<>();
        try (BufferedReader br = Files.newBufferedReader(wordlistFile, StandardCharsets.ISO_8859_1)) {
            String line;
            int linesRead = 0;
            while ((line = br.readLine()) != null && linesRead < 2_000_000) {
                line = line.trim();
                if (line.length() < 4 || line.length() > 32) {
                    continue;
                }
                linesRead++;

                int split = line.length();
                while (split > 0 && !Character.isLetter(line.charAt(split - 1))) {
                    split--;
                }
                if (split > 0 && split < line.length() && (line.length() - split) <= 6) {
                    suffixCounts.merge(line.substring(split), 1, Integer::sum);
                }

                ingestWord(line);
            }
        }
        topSuffixes.clear();
        suffixCounts.entrySet().stream()
                .sorted((a, b) -> Integer.compare(b.getValue(), a.getValue()))
                .limit(15)
                .forEach(e -> topSuffixes.add(e.getKey()));
    }

    private void ingestWord(String word) {
        String padded = "^^^^^" + word + "$";
        for (int i = 5; i < padded.length(); i++) {
            char next = padded.charAt(i);
            if ((next < 32 || next > 126) && next != '$') {
                continue;
            }
            String ctx5 = padded.substring(i - 5, i);
            String ctx3 = padded.substring(i - 3, i);
            String ctx2 = padded.substring(i - 2, i);

            incrementSketch(o5CtxSketch, ORDER5_COLS, hashContext(ctx5, '\0'));
            incrementSketch(o5CharSketch, ORDER5_COLS, hashContext(ctx5, next));

            incrementSketch(o3CtxSketch, ORDER3_COLS, hashContext(ctx3, '\0'));
            incrementSketch(o3CharSketch, ORDER3_COLS, hashContext(ctx3, next));

            incrementSketch(o2CtxSketch, ORDER2_COLS, hashContext(ctx2, '\0'));
            incrementSketch(o2CharSketch, ORDER2_COLS, hashContext(ctx2, next));
        }
    }

    /**
     * Computes Order-5 character log-likelihood with backoff smoothing to Order-3 and Order-2.
     */
    public double scoreLogLikelihood(String candidate) {
        String padded = "^^^^^" + candidate + "$";
        double sum = 0.0;
        int steps = 0;
        for (int i = 5; i < padded.length(); i++) {
            char next = padded.charAt(i);
            String ctx5 = padded.substring(i - 5, i);
            int c5Ctx = querySketch(o5CtxSketch, ORDER5_COLS, hashContext(ctx5, '\0'));
            double prob;
            if (c5Ctx >= 3) {
                int c5Hit = querySketch(o5CharSketch, ORDER5_COLS, hashContext(ctx5, next));
                prob = (c5Hit + 0.5) / (c5Ctx + 95.0);
            } else {
                String ctx3 = padded.substring(i - 3, i);
                int c3Ctx = querySketch(o3CtxSketch, ORDER3_COLS, hashContext(ctx3, '\0'));
                if (c3Ctx >= 2) {
                    int c3Hit = querySketch(o3CharSketch, ORDER3_COLS, hashContext(ctx3, next));
                    prob = 0.4 * ((c3Hit + 0.5) / (c3Ctx + 95.0));
                } else {
                    String ctx2 = padded.substring(i - 2, i);
                    int c2Ctx = querySketch(o2CtxSketch, ORDER2_COLS, hashContext(ctx2, '\0'));
                    if (c2Ctx > 0) {
                        int c2Hit = querySketch(o2CharSketch, ORDER2_COLS, hashContext(ctx2, next));
                        prob = 0.16 * ((c2Hit + 1.0) / (c2Ctx + 95.0));
                    } else {
                        prob = Math.exp(FLOOR_LOG_PROB);
                    }
                }
            }
            sum += Math.max(FLOOR_LOG_PROB, Math.log(prob));
            steps++;
        }
        return (steps == 0) ? FLOOR_LOG_PROB : (sum / steps);
    }

    /**
     * Evaluates a failed attempt history and classifies into {@code HUMAN_MISTYPE},
     * {@code CREDENTIAL_TWEAKING}, or {@code AUTOMATED_CRACKER}.
     */
    public synchronized TweakReport evaluateSequence(List<String> history) {
        if (history == null || history.isEmpty()) {
            return new TweakReport("HUMAN_MISTYPE", FLOOR_LOG_PROB, 0.0, 0, 0, 0, List.of());
        }

        List<Double> scores = new ArrayList<>(history.size());
        double sum = 0.0;
        for (String g : history) {
            double s = scoreLogLikelihood(g);
            scores.add(s);
            sum += s;
        }
        double avgLogP = sum / scores.size();

        int orderedSteps = 0;
        int stemJumps = 0;
        int singleCharSteps = 0;

        int leetTweaks = 0;
        int caseFlips = 0;
        int numericIncrements = 0;
        int semanticSwaps = 0;
        int symbolMutations = 0;
        boolean allBenignKeyboardTypos = history.size() >= 2;

        for (int i = 1; i < history.size(); i++) {
            String prev = history.get(i - 1);
            String curr = history.get(i);

            if (scores.get(i) <= scores.get(i - 1) + 0.12) {
                orderedSteps++;
            }
            int dist = levenshtein(prev, curr);
            if (dist == 1) {
                singleCharSteps++;
            }
            if (dist >= 4) {
                stemJumps++;
            }

            PairAnalysis diff = analyzePair(prev, curr);
            leetTweaks += diff.leetSubs;
            caseFlips += diff.caseFlip ? 1 : 0;
            numericIncrements += diff.numericIncrement ? 1 : 0;
            semanticSwaps += diff.semanticSwap ? 1 : 0;
            symbolMutations += diff.symbolMutation ? 1 : 0;
            if (!diff.benignKeyboardTypo) {
                allBenignKeyboardTypos = false;
            }
        }

        // Update SW-Bloom with latest attempt and count duplicate/skeleton hits across history
        String latest = history.get(history.size() - 1);
        swBloom.observe(latest, canonicalSkeleton(latest));
        int swDupHits = 0;
        for (int i = 0; i < history.size() - 1; i++) {
            String prev = history.get(i);
            if (prev.equals(latest) || canonicalSkeleton(prev).equals(canonicalSkeleton(latest))) {
                swDupHits++;
            }
        }

        double monotonicity = (history.size() > 1)
                ? (double) orderedSteps / (history.size() - 1)
                : 0.0;

        int distinctCategories = (leetTweaks > 0 ? 1 : 0)
                + (caseFlips > 0 ? 1 : 0)
                + (numericIncrements > 0 ? 1 : 0)
                + (semanticSwaps > 0 ? 1 : 0)
                + (symbolMutations > 0 ? 1 : 0);
        int totalStructuralTweaks = leetTweaks + caseFlips + numericIncrements + semanticSwaps + symbolMutations;

        List<String> predictedNext = predictNext(history);
        String label;

        if (history.size() < 2) {
            label = "HUMAN_MISTYPE";
        } else if (history.size() >= 3
                && monotonicity >= 0.75
                && (avgLogP > -5.5 || stemJumps >= 1)
                && !allBenignKeyboardTypos) {
            label = "AUTOMATED_CRACKER";
        } else if (distinctCategories >= 2
                || (semanticSwaps >= 1 && !allBenignKeyboardTypos)
                || (leetTweaks >= 2 && !allBenignKeyboardTypos)
                || (history.size() >= 3 && (totalStructuralTweaks >= 2 || singleCharSteps >= 2 || swDupHits >= 2)
                && !allBenignKeyboardTypos)) {
            label = "CREDENTIAL_TWEAKING";
        } else {
            label = "HUMAN_MISTYPE";
        }

        return new TweakReport(
                label,
                avgLogP,
                monotonicity,
                stemJumps,
                totalStructuralTweaks,
                swDupHits,
                predictedNext
        );
    }

    // --- STRUCTURAL EDIT-SCRIPT DETECTION ---

    private record PairAnalysis(
            int leetSubs,
            boolean caseFlip,
            boolean numericIncrement,
            boolean semanticSwap,
            boolean symbolMutation,
            boolean benignKeyboardTypo
    ) {}

    private static PairAnalysis analyzePair(String prev, String curr) {
        Parts p1 = splitParts(prev);
        Parts p2 = splitParts(curr);

        boolean symMut = !p1.leadSym.equals(p2.leadSym) || !p1.trailSym.equals(p2.trailSym);
        boolean numInc = detectNumericIncrement(p1.digits, p2.digits);
        boolean semSwap = detectSemanticSwap(p1.alphaCore, p2.alphaCore);

        String deLeet1 = deLeetLower(p1.alphaCore);
        String deLeet2 = deLeetLower(p2.alphaCore);
        int leetSubs = 0;
        if (deLeet1.equals(deLeet2) || levenshtein(deLeet1, deLeet2) <= 1) {
            int l1 = countLeetChars(p1.alphaCore);
            int l2 = countLeetChars(p2.alphaCore);
            if (l1 != l2 || !onlyAlphaLower(p1.alphaCore).equals(onlyAlphaLower(p2.alphaCore))) {
                leetSubs = Math.abs(l2 - l1);
                if (leetSubs == 0 && !p1.alphaCore.equalsIgnoreCase(p2.alphaCore) && deLeet1.equals(deLeet2)) {
                    leetSubs = 1;
                }
            }
        }

        boolean caseFlip = false;
        if ((deLeet1.equals(deLeet2) || semSwap) && !prev.equals(curr)) {
            String mask1 = casePattern(p1.alphaCore);
            String mask2 = casePattern(p2.alphaCore);
            if (!mask1.equals(mask2)) {
                caseFlip = true;
            }
        }

        boolean benignTypo = isBenignKeyboardTypo(prev, curr)
                && leetSubs == 0
                && !semSwap
                && !numInc
                && !symMut
                && !caseFlip;

        return new PairAnalysis(leetSubs, caseFlip, numInc, semSwap, symMut, benignTypo);
    }

    private record Parts(String leadSym, String alphaCore, String digits, String trailSym) {}

    private static Parts splitParts(String s) {
        int start = 0;
        while (start < s.length() && !Character.isLetterOrDigit(s.charAt(start))) {
            start++;
        }
        int end = s.length();
        while (end > start && !Character.isLetterOrDigit(s.charAt(end - 1))) {
            end--;
        }
        String lead = s.substring(0, start);
        String trail = s.substring(end);
        String mid = s.substring(start, end);

        int dEnd = mid.length();
        int dStart = dEnd;
        while (dStart > 0 && Character.isDigit(mid.charAt(dStart - 1))) {
            dStart--;
        }
        String alphaCore = mid.substring(0, dStart);
        String digits = mid.substring(dStart, dEnd);
        return new Parts(lead, alphaCore, digits, trail);
    }

    private static boolean detectNumericIncrement(String d1, String d2) {
        if (d1.isEmpty() && d2.isEmpty()) {
            return false;
        }
        if (d1.equals(d2)) {
            return false;
        }
        if (!d1.isEmpty() && !d2.isEmpty()) {
            try {
                long n1 = Long.parseLong(d1);
                long n2 = Long.parseLong(d2);
                if (Math.abs(n2 - n1) >= 1 && Math.abs(n2 - n1) <= 5) {
                    return true;
                }
            } catch (NumberFormatException ignored) {
                // Ignore oversized integers
            }
            if (d2.startsWith(d1) || d1.startsWith(d2)) {
                return true;
            }
        }
        return (d1.isEmpty() && !d2.isEmpty()) || (!d1.isEmpty() && d2.isEmpty());
    }

    private static final List<Set<String>> SEMANTIC_FAMILIES = List.of(
            Set.of("spring", "summer", "autumn", "fall", "winter"),
            Set.of("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "sept", "oct", "nov", "dec"),
            Set.of("january", "february", "march", "april", "june", "july",
                    "august", "september", "october", "november", "december"),
            Set.of("mon", "tue", "wed", "thu", "fri", "sat", "sun"),
            Set.of("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"),
            Set.of("admin", "root", "user", "guest", "dev", "stage", "prod", "test"),
            Set.of("north", "south", "east", "west"),
            Set.of("first", "second", "third", "fourth", "one", "two", "three", "four")
    );

    private static boolean detectSemanticSwap(String a, String b) {
        String la = deLeetLower(a);
        String lb = deLeetLower(b);
        if (la.equals(lb)) {
            return false;
        }
        for (Set<String> family : SEMANTIC_FAMILIES) {
            String hitA = findFamilyToken(la, family);
            String hitB = findFamilyToken(lb, family);
            if (hitA != null && hitB != null && !hitA.equals(hitB)) {
                return true;
            }
        }
        return false;
    }

    private static String findFamilyToken(String text, Set<String> family) {
        for (String token : family) {
            if (text.contains(token)) {
                return token;
            }
        }
        return null;
    }

    private static String deLeetLower(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = Character.toLowerCase(s.charAt(i));
            sb.append(switch (c) {
                case '4', '@' -> 'a';
                case '8' -> 'b';
                case '3' -> 'e';
                case '6', '9' -> 'g';
                case '1', '!' -> 'i';
                case '|' -> 'l';
                case '0' -> 'o';
                case '5', '$' -> 's';
                case '7', '+' -> 't';
                case '2' -> 'z';
                default -> c;
            });
        }
        return sb.toString();
    }

    private static int countLeetChars(String s) {
        int count = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ("0123456789@$!+|".indexOf(c) >= 0) {
                count++;
            }
        }
        return count;
    }

    private static String onlyAlphaLower(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = Character.toLowerCase(s.charAt(i));
            if (Character.isLetter(c)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String casePattern(String s) {
        int upper = 0;
        int lower = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (Character.isUpperCase(c)) upper++;
            else if (Character.isLowerCase(c)) lower++;
        }
        if (upper > 0 && lower == 0) return "ALL_UPPER";
        if (upper == 0 && lower > 0) return "ALL_LOWER";
        if (upper == 1 && !s.isEmpty() && Character.isUpperCase(s.charAt(0))) return "TITLE";
        return "MIXED_" + upper + "_" + lower;
    }

    private static String canonicalSkeleton(String s) {
        Parts p = splitParts(s);
        return deLeetLower(p.alphaCore);
    }

    // --- QWERTY TYPO HEURISTIC ---

    private static final String[] QWERTY_ROWS = {
            "1234567890",
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm"
    };

    private static boolean isBenignKeyboardTypo(String a, String b) {
        if (a.equals(b)) {
            return false;
        }
        if (Math.abs(a.length() - b.length()) == 1) {
            return levenshtein(a, b) == 1;
        }
        if (a.length() != b.length()) {
            return false;
        }
        List<Integer> diffs = new ArrayList<>();
        for (int i = 0; i < a.length(); i++) {
            if (a.charAt(i) != b.charAt(i)) {
                diffs.add(i);
            }
        }
        if (diffs.size() == 1) {
            int pos = diffs.get(0);
            char c1 = Character.toLowerCase(a.charAt(pos));
            char c2 = Character.toLowerCase(b.charAt(pos));
            return isAdjacentQwerty(c1, c2);
        }
        if (diffs.size() == 2) {
            int p1 = diffs.get(0);
            int p2 = diffs.get(1);
            return (p2 == p1 + 1)
                    && (a.charAt(p1) == b.charAt(p2))
                    && (a.charAt(p2) == b.charAt(p1));
        }
        return false;
    }

    private static boolean isAdjacentQwerty(char c1, char c2) {
        if (c1 == c2) {
            return true;
        }
        int r1 = -1, x1 = -1, r2 = -1, x2 = -1;
        for (int r = 0; r < QWERTY_ROWS.length; r++) {
            int idx1 = QWERTY_ROWS[r].indexOf(c1);
            if (idx1 >= 0) { r1 = r; x1 = idx1; }
            int idx2 = QWERTY_ROWS[r].indexOf(c2);
            if (idx2 >= 0) { r2 = r; x2 = idx2; }
        }
        if (r1 < 0 || r2 < 0) {
            return false;
        }
        return Math.abs(r1 - r2) <= 1 && Math.abs(x1 - x2) <= 1;
    }

    // --- PREDICTIONS FOR BLOOM TRAJECTORY CHECK ---

    private List<String> predictNext(List<String> history) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        String last = history.get(history.size() - 1);

        if (history.size() >= 2) {
            String prev = history.get(history.size() - 2);
            if (prev.length() == last.length() && last.length() > 1
                    && prev.substring(0, prev.length() - 1).equals(last.substring(0, last.length() - 1))) {
                int step = last.charAt(last.length() - 1) - prev.charAt(prev.length() - 1);
                if (Math.abs(step) == 1) {
                    String prefix = last.substring(0, last.length() - 1);
                    out.add(prefix + (char) (last.charAt(last.length() - 1) + step));
                    out.add(prefix + (char) (last.charAt(last.length() - 1) + 2 * step));
                }
            }
        }

        Parts parts = splitParts(last);
        if (!parts.digits.isEmpty()) {
            try {
                long n = Long.parseLong(parts.digits);
                out.add(parts.leadSym + parts.alphaCore + (n + 1) + parts.trailSym);
            } catch (NumberFormatException ignored) {
                // Ignore oversized digits
            }
        }

        for (String suf : topSuffixes) {
            if (out.size() >= 5) {
                break;
            }
            String cand = parts.alphaCore + suf;
            if (!cand.equals(last)) {
                out.add(cand);
            }
        }

        List<String> result = new ArrayList<>(out);
        return result.subList(0, Math.min(5, result.size()));
    }

    // --- COUNT-MIN SKETCH & SLIDING-WINDOW BLOOM HELPERS ---

    private static long hashContext(String ctx, char next) {
        long h = 0xcbf29ce484222325L;
        for (int i = 0; i < ctx.length(); i++) {
            h ^= ctx.charAt(i);
            h *= 0x100000001b3L;
        }
        h ^= next;
        h *= 0x100000001b3L;
        return h;
    }

    private static void incrementSketch(int[][] sketch, int cols, long keyHash) {
        int mask = cols - 1;
        for (int r = 0; r < SKETCH_ROWS; r++) {
            long mixed = mix64(keyHash ^ (0x9e3779b97f4a7c15L * (r + 1)));
            int col = (int) (mixed & mask);
            if (sketch[r][col] < Integer.MAX_VALUE) {
                sketch[r][col]++;
            }
        }
    }

    private static int querySketch(int[][] sketch, int cols, long keyHash) {
        int mask = cols - 1;
        int min = Integer.MAX_VALUE;
        for (int r = 0; r < SKETCH_ROWS; r++) {
            long mixed = mix64(keyHash ^ (0x9e3779b97f4a7c15L * (r + 1)));
            int col = (int) (mixed & mask);
            if (sketch[r][col] < min) {
                min = sketch[r][col];
            }
        }
        return min;
    }

    private static long mix64(long z) {
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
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

    private static final class SlidingWindowBloom {
        private final short[] counters = new short[SW_BLOOM_BITS];
        private final Deque<int[]> window = new ArrayDeque<>(SW_WINDOW_SIZE);

        void observe(String raw, String skeleton) {
            int[] bits = new int[4];
            long h1 = hashStr(raw);
            long h2 = hashStr(skeleton);
            bits[0] = (int) (mix64(h1) & (SW_BLOOM_BITS - 1));
            bits[1] = (int) (mix64(h1 ^ 0x517cc1b727220a95L) & (SW_BLOOM_BITS - 1));
            bits[2] = (int) (mix64(h2) & (SW_BLOOM_BITS - 1));
            bits[3] = (int) (mix64(h2 ^ 0x94d049bb133111ebL) & (SW_BLOOM_BITS - 1));

            for (int idx : bits) {
                if (counters[idx] < Short.MAX_VALUE) {
                    counters[idx]++;
                }
            }
            window.addLast(bits);
            if (window.size() > SW_WINDOW_SIZE) {
                int[] oldest = window.removeFirst();
                for (int idx : oldest) {
                    if (counters[idx] > 0) {
                        counters[idx]--;
                    }
                }
            }
        }

        private static long hashStr(String s) {
            long h = 0xcbf29ce484222325L;
            for (int i = 0; i < s.length(); i++) {
                h ^= s.charAt(i);
                h *= 0x100000001b3L;
            }
            return h;
        }
    }
}
