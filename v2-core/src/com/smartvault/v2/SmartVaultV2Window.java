package com.smartvault.v2;
 
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.List;

public class SmartVaultV2Window extends JFrame {

    // --- CROSS-PLATFORM V2 PATHS ---
    private static final Path BASE_DIR = resolveBaseDir();
    private static final Path VAULT_DIR = BASE_DIR.resolve("v2");
    private static final Path HEADER_FILE = VAULT_DIR.resolve("vault_v2.header");
    private static final Path OWNER_KEY_BACKUP = BASE_DIR.resolve("keys").resolve("owner_private_key_v2.txt");
    // Pepper stored separately from VAULT_DIR (or supplied via SMARTVAULT_PEPPER env var)
    private static final Path EXTERNAL_PEPPER_FILE = Path.of(System.getProperty("user.home"), ".smartvault_v2.pepper");

    // --- OWASP CRYPTO CONSTANTS ---
    private static final int OWASP_PBKDF2_ITERATIONS = 600_000;
    private static final int MAX_ATTEMPTS = 5;
    private static final int GCM_TAG_BITS = 128;
    private static final String SHIFT_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";

    // --- VAULT STATE ---
    private final List<Path> targetPlainFiles = new ArrayList<>();
    private byte[] vaultSalt = new byte[16];
    private byte[] wrappedDek;
    private byte[] ownerPublicKeyBytes;
    private byte[] bloomHmacKey = new byte[32];
    private BitSet passwordBloomFilter = new BitSet(256);
    private final List<byte[]> challengePubKeys = new ArrayList<>();

    private int shieldLevel = 0;
    private int failedAttempts = 0;
    private boolean hardLocked = false;
    private SecretKey unlockedDek = null;

    private final List<String> hackerGuesses = new ArrayList<>();
    private final MarkovSequenceAnalyzer analyzer = new MarkovSequenceAnalyzer();
    private byte[] appPepper;

    // --- UI ---
    private final JLabel statusLabel = new JLabel("V2 Status: Shield 0 | Attempts: 0/" + MAX_ATTEMPTS);
    private final JPasswordField guessField = new JPasswordField(16);
    private final JButton unlockBtn = new JButton("Unlock V2");
    private final JButton reLockBtn = new JButton("Re-Lock V2");
    private final JTextArea logArea = new JTextArea(15, 62);

    public SmartVaultV2Window() {
        super("SmartVault V2 (OWASP 600k + Pepper + HKDF + Sequence AI)");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT));
        top.add(statusLabel);
        add(top, BorderLayout.NORTH);

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bottom.add(new JLabel("Password:"));
        bottom.add(guessField);
        bottom.add(unlockBtn);
        reLockBtn.setEnabled(false);
        bottom.add(reLockBtn);
        add(bottom, BorderLayout.SOUTH);

        unlockBtn.addActionListener(e -> handleAttempt());
        guessField.addActionListener(e -> handleAttempt());
        reLockBtn.addActionListener(e -> handleReLock());

        pack();
        setLocationRelativeTo(null);
    }

    public static Path resolveBaseDir() {
        String envHome = System.getenv("SMARTVAULT_HOME");
        if (envHome != null && !envHome.isBlank()) {
            return Path.of(envHome);
        }
        return Path.of(System.getProperty("user.home"), ".smartvault");
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default Swing L&F
        }

        SwingUtilities.invokeLater(() -> {
            try {
                Files.createDirectories(VAULT_DIR);
                Files.createDirectories(OWNER_KEY_BACKUP.getParent());

                SmartVaultV2Window window = new SmartVaultV2Window();
                window.appPepper = window.loadOrInitExternalPepper();
                window.analyzer.loadOrTrain();

                if (Files.exists(HEADER_FILE)) {
                    window.loadHeaderFromDisk();
                    window.refreshStatusBanner();
                    window.unlockBtn.setEnabled(!window.hardLocked);
                    window.log("Loaded existing V2 Vault from " + HEADER_FILE);
                    window.log("Guarding " + window.targetPlainFiles.size() + " file(s).\n");
                } else {
                    JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
                    chooser.setMultiSelectionEnabled(true);
                    chooser.setDialogTitle("Select File(s) to Protect in V2 Vault");
                    if (chooser.showOpenDialog(null) != JFileChooser.APPROVE_OPTION) {
                        System.exit(0);
                    }
                    for (File f : chooser.getSelectedFiles()) {
                        window.targetPlainFiles.add(f.toPath());
                    }

                    String basePass = JOptionPane.showInputDialog(null,
                            "Set V2 Base Password (min 4 chars):", "V2 Setup", JOptionPane.PLAIN_MESSAGE);
                    if (basePass == null || basePass.trim().length() < 4) {
                        System.exit(0);
                    }

                    window.initializeVault(basePass.trim());
                }
                window.setVisible(true);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(null, "V2 Startup Error: " + ex.getMessage());
            }
        });
    }

    // Loads Pepper from OS Env Var SMARTVAULT_PEPPER, or user home secret file
    private byte[] loadOrInitExternalPepper() throws IOException {
        String envPepper = System.getenv("SMARTVAULT_PEPPER");
        if (envPepper != null && !envPepper.isBlank()) {
            log("[PEPPER] Loaded from SMARTVAULT_PEPPER environment variable.");
            return envPepper.getBytes(StandardCharsets.UTF_8);
        }
        if (Files.exists(EXTERNAL_PEPPER_FILE)) {
            log("[PEPPER] Loaded external secret from " + EXTERNAL_PEPPER_FILE);
            return Base64.getDecoder().decode(Files.readString(EXTERNAL_PEPPER_FILE).trim());
        }
        byte[] freshPepper = new byte[32];
        new SecureRandom().nextBytes(freshPepper);
        Files.writeString(EXTERNAL_PEPPER_FILE, Base64.getEncoder().encodeToString(freshPepper), StandardCharsets.UTF_8);
        restrictFilePermissions(EXTERNAL_PEPPER_FILE);
        log("[PEPPER] Generated new external secret at " + EXTERNAL_PEPPER_FILE);
        return freshPepper;
    }

    private void initializeVault(String basePass) throws Exception {
        SecureRandom rng = new SecureRandom();
        rng.nextBytes(this.vaultSalt);
        rng.nextBytes(this.bloomHmacKey);

        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(256);
        SecretKey dek = kg.generateKey();

        for (int i = 0; i < targetPlainFiles.size(); i++) {
            Path p = targetPlainFiles.get(i);
            Files.write(getSlotPath(i), aesGcmEncrypt(Files.readAllBytes(p), dek));
            Files.deleteIfExists(p);
        }

        long t0 = System.currentTimeMillis();
        SecretKey baseKek = deriveCoreKekWithPepper(basePass);
        long kdfMs = System.currentTimeMillis() - t0;

        this.wrappedDek = aesGcmEncrypt(dek.getEncoded(), baseKek);
        this.passwordBloomFilter = computeBloomFilter(basePass);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        KeyPair ownerKp = kpg.generateKeyPair();
        this.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();

        String privBase64 = Base64.getEncoder().encodeToString(ownerKp.getPrivate().getEncoded());
        Files.writeString(OWNER_KEY_BACKUP, privBase64, StandardCharsets.UTF_8);
        restrictFilePermissions(OWNER_KEY_BACKUP);

        saveHeaderToDisk();
        log("V2 Vault armed! Core PBKDF2-600k + Pepper took " + kdfMs + " ms.");
        log("Saved Owner V2 Private Key to: " + OWNER_KEY_BACKUP);
        log("TIP: Move the private key to an offline/air-gapped device for production threat models.\n");
    }

    private void handleAttempt() {
        if (hardLocked) {
            log("[LOCKED] V2 Vault is shredded. Delete " + HEADER_FILE + " to reset.");
            return;
        }
        char[] raw = guessField.getPassword();
        String guess = new String(raw).trim();
        Arrays.fill(raw, '\0');
        guessField.setText("");
        if (guess.isEmpty()) return;

        unlockBtn.setEnabled(false);
        new Thread(() -> {
            try {
                processGuess(guess);
            } catch (Throwable t) {
                log("Engine Error: " + t.getMessage());
            } finally {
                SwingUtilities.invokeLater(() -> {
                    refreshStatusBanner();
                    if (!hardLocked && unlockedDek == null) unlockBtn.setEnabled(true);
                    guessField.requestFocusInWindow();
                });
            }
        }).start();
    }

    private void processGuess(String guess) throws Exception {
        long tStart = System.currentTimeMillis();
        boolean ranSlowKdf = false;

        // 1. Peel Fast HKDF Outer Layers + Core 600k PBKDF2+Pepper Layer
        if (guess.length() > shieldLevel) {
            try {
                String basePart = guess.substring(0, guess.length() - shieldLevel);
                String shiftChars = guess.substring(guess.length() - shieldLevel);

                byte[] blob = Arrays.copyOf(wrappedDek, wrappedDek.length);
                for (int i = shieldLevel - 1; i >= 0; i--) {
                    SecretKey fastLayerKey = deriveFastHkdfLayerKey(i, shiftChars.charAt(i));
                    blob = aesGcmDecrypt(blob, fastLayerKey);
                }

                ranSlowKdf = true;
                SecretKey coreKek = deriveCoreKekWithPepper(basePart);
                SecretKey dek = new SecretKeySpec(aesGcmDecrypt(blob, coreKek), "AES");

                for (int i = 0; i < targetPlainFiles.size(); i++) {
                    byte[] plain = aesGcmDecrypt(Files.readAllBytes(getSlotPath(i)), dek);
                    Files.write(targetPlainFiles.get(i), plain);
                }

                long elapsed = System.currentTimeMillis() - tStart;
                this.unlockedDek = dek;
                this.failedAttempts = 0;
                this.hackerGuesses.clear();
                this.wrappedDek = aesGcmEncrypt(dek.getEncoded(), coreKek);
                this.shieldLevel = 0;
                this.challengePubKeys.clear();
                saveHeaderToDisk();

                SwingUtilities.invokeLater(() -> {
                    unlockBtn.setEnabled(false);
                    reLockBtn.setEnabled(true);
                });
                log("[ACCESS GRANTED in " + elapsed + " ms] Restored " + targetPlainFiles.size()
                        + " file(s) & reset Shield to 0.\n");
                return;
            } catch (Exception ignored) {
                // Equalize timing if outer HKDF layer failed before reaching PBKDF2
                if (!ranSlowKdf) {
                    deriveCoreKekWithPepper(guess);
                }
            }
        } else {
            // Equalize timing on too-short guesses to prevent length/layer timing side-channels
            deriveCoreKekWithPepper(guess);
        }

        long kdfTime = System.currentTimeMillis() - tStart;
        failedAttempts++;
        hackerGuesses.add(guess);
        log("[WRONG - " + kdfTime + " ms KDF] Attempt " + failedAttempts + "/" + MAX_ATTEMPTS);

        if (failedAttempts >= MAX_ATTEMPTS) {
            hardLocked = true;
            Arrays.fill(wrappedDek, (byte) 0);
            wrappedDek = new byte[0];
            saveHeaderToDisk();
            log("[HARD LOCKOUT] Wrapped DEK cryptographically shredded!\n");
            return;
        }

        // 2. Evaluate Sequence Behavior (Human Mistype vs Probability-Ordered Cracker)
        double directSim = bloomSimilarity(guess);
        MarkovSequenceAnalyzer.SequenceReport report = analyzer.evaluateSequence(hackerGuesses);

        double maxPredSim = 0.0;
        String closestPred = "";
        for (String pred : report.predictedNext()) {
            double pSim = bloomSimilarity(pred);
            if (pSim > maxPredSim) {
                maxPredSim = pSim;
                closestPred = pred;
            }
        }

        log(String.format("  Classifier: [%s] | AvgLogP: %.2f | ProbOrder: %.0f%% | StemJumps: %d",
                report.behaviorLabel(), report.avgLogLikelihood(), report.monotonicityRate() * 100, report.stemJumps()));
        log(String.format("  Direct Bloom: %.0f%% | Markov Next: %s (Max Sim: %.0f%%)",
                directSim * 100, report.predictedNext(), maxPredSim * 100));

        // 3. Risk Decision Matrix
        boolean crackerThreat = report.behaviorLabel().equals("AUTOMATED_CRACKER")
                && (directSim >= 0.45 || maxPredSim >= 0.60 || report.stemJumps() >= 1);
        boolean probingThreat = report.behaviorLabel().equals("PROBING_PATTERN")
                && (directSim >= 0.55 || maxPredSim >= 0.65);
        boolean dangerousHumanSlip = (directSim >= 0.72); // Tolerate <72% human typos

        if (crackerThreat || probingThreat || dangerousHumanSlip) {
            log("  >> ACTION: Evasive HKDF+ECDH Ratchet triggered (" + report.behaviorLabel() + ")!");
            if (!closestPred.isEmpty() && maxPredSim >= 0.60) {
                log("  >> Blocked predicted trajectory toward: '" + closestPred + "'");
            }
            mutateViaFastHkdfAndEcdh();
        } else {
            saveHeaderToDisk();
            log("  >> ACTION: Classified as tolerable mistype / low risk. Password unchanged.\n");
        }
    }

    private void mutateViaFastHkdfAndEcdh() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        KeyPair ephKp = kpg.generateKeyPair();
        PublicKey ownerPub = KeyFactory.getInstance("X25519")
                .generatePublic(new X509EncodedKeySpec(ownerPublicKeyBytes));

        KeyAgreement ka = KeyAgreement.getInstance("X25519");
        ka.init(ephKp.getPrivate());
        ka.doPhase(ownerPub, true);
        byte[] sharedSecret = ka.generateSecret();

        byte[] digest = MessageDigest.getInstance("SHA-256").digest(sharedSecret);
        char shiftChar = SHIFT_ALPHABET.charAt(Byte.toUnsignedInt(digest[0]) % SHIFT_ALPHABET.length());

        SecretKey fastLayerKey = deriveFastHkdfLayerKey(shieldLevel, shiftChar);
        wrappedDek = aesGcmEncrypt(wrappedDek, fastLayerKey);

        challengePubKeys.add(ephKp.getPublic().getEncoded());
        shieldLevel++;

        Arrays.fill(sharedSecret, (byte) 0);
        Arrays.fill(digest, (byte) 0);

        saveHeaderToDisk();
        log("  >> Shifted to Shield Level " + shieldLevel + " via RFC 5869 HKDF-SHA256.\n");
    }

    private void handleReLock() {
        if (unlockedDek == null) return;
        try {
            for (int i = 0; i < targetPlainFiles.size(); i++) {
                Path p = targetPlainFiles.get(i);
                if (Files.exists(p)) {
                    Files.write(getSlotPath(i), aesGcmEncrypt(Files.readAllBytes(p), unlockedDek));
                    Files.deleteIfExists(p);
                }
            }
            unlockedDek = null;
            reLockBtn.setEnabled(false);
            unlockBtn.setEnabled(true);
            log("[RE-LOCKED] Files re-encrypted into " + VAULT_DIR + "\n");
        } catch (Exception ex) {
            log("Re-Lock Error: " + ex.getMessage());
        }
    }

    // --- CORE OWASP KDF (Pre-HMAC Pepper + 600,000 PBKDF2-HMAC-SHA256) ---
    private SecretKey deriveCoreKekWithPepper(String password) throws Exception {
        Mac preMac = Mac.getInstance("HmacSHA256");
        preMac.init(new SecretKeySpec(appPepper, "HmacSHA256"));
        char[] pepperedChars = Base64.getEncoder()
                .encodeToString(preMac.doFinal(password.getBytes(StandardCharsets.UTF_8)))
                .toCharArray();
        PBEKeySpec spec = new PBEKeySpec(pepperedChars, vaultSalt, OWASP_PBKDF2_ITERATIONS, 256);
        Arrays.fill(pepperedChars, '\0');
        SecretKeyFactory skf = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return new SecretKeySpec(skf.generateSecret(spec).getEncoded(), "AES");
    }

    // --- RFC 5869 HKDF-SHA256 (Extract-then-Expand) FOR FAST OUTER SHIELD LAYERS ---
    private SecretKey deriveFastHkdfLayerKey(int layerIndex, char shiftChar) throws Exception {
        // 1. Extract: PRK = HMAC-SHA256(salt = vaultSalt, IKM = appPepper)
        Mac extract = Mac.getInstance("HmacSHA256");
        extract.init(new SecretKeySpec(vaultSalt, "HmacSHA256"));
        byte[] prk = extract.doFinal(appPepper);

        // 2. Expand (32-byte T(1)): OKM = HMAC-SHA256(PRK, info || 0x01)
        Mac expand = Mac.getInstance("HmacSHA256");
        expand.init(new SecretKeySpec(prk, "HmacSHA256"));
        byte[] info = ("SMARTVAULT_V2_HKDF_LAYER_" + layerIndex + "_" + shiftChar).getBytes(StandardCharsets.UTF_8);
        expand.update(info);
        expand.update((byte) 0x01);
        byte[] okm = expand.doFinal();

        Arrays.fill(prk, (byte) 0);
        return new SecretKeySpec(okm, "AES");
    }

    private BitSet computeBloomFilter(String input) throws Exception {
        BitSet bits = new BitSet(256);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(bloomHmacKey, "HmacSHA256"));
        String padded = "^" + input + "$";
        for (int i = 0; i < padded.length() - 1; i++) {
            byte[] h = mac.doFinal((padded.substring(i, i + 2) + "@" + (i / 2)).getBytes(StandardCharsets.UTF_8));
            bits.set(h[0] & 0xFF);
            bits.set(h[1] & 0xFF);
        }
        return bits;
    }

    private double bloomSimilarity(String guess) throws Exception {
        BitSet g = computeBloomFilter(guess);
        BitSet inter = (BitSet) passwordBloomFilter.clone();
        inter.and(g);
        int total = passwordBloomFilter.cardinality() + g.cardinality();
        return (total == 0) ? 0.0 : (2.0 * inter.cardinality()) / total;
    }

    private static byte[] aesGcmEncrypt(byte[] data, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ct = c.doFinal(data);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    private static byte[] aesGcmDecrypt(byte[] ivAndCt, SecretKey key) throws Exception {
        byte[] iv = Arrays.copyOfRange(ivAndCt, 0, 12);
        byte[] ct = Arrays.copyOfRange(ivAndCt, 12, ivAndCt.length);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return c.doFinal(ct);
    }

    private void saveHeaderToDisk() throws IOException {
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(HEADER_FILE))) {
            out.writeInt(targetPlainFiles.size());
            for (Path p : targetPlainFiles) out.writeUTF(p.toAbsolutePath().toString());
            out.writeInt(shieldLevel);
            out.writeInt(failedAttempts);
            out.writeBoolean(hardLocked);
            writeBytes(out, vaultSalt);
            writeBytes(out, wrappedDek);
            writeBytes(out, ownerPublicKeyBytes);
            writeBytes(out, bloomHmacKey);
            writeBytes(out, passwordBloomFilter.toByteArray());
            out.writeInt(challengePubKeys.size());
            for (byte[] pub : challengePubKeys) writeBytes(out, pub);
        }
    }

    private void loadHeaderFromDisk() throws IOException {
        try (DataInputStream in = new DataInputStream(Files.newInputStream(HEADER_FILE))) {
            targetPlainFiles.clear();
            int fc = in.readInt();
            for (int i = 0; i < fc; i++) targetPlainFiles.add(Path.of(in.readUTF()));
            shieldLevel = in.readInt();
            failedAttempts = in.readInt();
            hardLocked = in.readBoolean();
            vaultSalt = readBytes(in);
            wrappedDek = readBytes(in);
            ownerPublicKeyBytes = readBytes(in);
            bloomHmacKey = readBytes(in);
            passwordBloomFilter = BitSet.valueOf(readBytes(in));
            challengePubKeys.clear();
            int cc = in.readInt();
            for (int i = 0; i < cc; i++) challengePubKeys.add(readBytes(in));
        }
    }

    private static Path getSlotPath(int idx) {
        return VAULT_DIR.resolve("v2_item_" + idx + ".vault");
    }

    private static void writeBytes(DataOutputStream out, byte[] b) throws IOException {
        out.writeInt(b.length);
        out.write(b);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        byte[] b = new byte[in.readInt()];
        in.readFully(b);
        return b;
    }

    private void refreshStatusBanner() {
        statusLabel.setText("V2 Status: Shield " + shieldLevel +
                " | Attempts: " + failedAttempts + "/" + MAX_ATTEMPTS +
                (hardLocked ? " [HARD LOCKED]" : ""));
    }

    private void log(String msg) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    private static void restrictFilePermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows / non-POSIX filesystem
        }
    }
}
