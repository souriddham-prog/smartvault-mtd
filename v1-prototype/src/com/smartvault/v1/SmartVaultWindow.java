package com.smartvault.v1;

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
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.DataInputStream;
import java.io.DataOutputStream;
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

public class SmartVaultWindow extends JFrame {

    // --- CROSS-PLATFORM VAULT PATHS ---
    private static final Path BASE_DIR = resolveBaseDir();
    private static final Path VAULT_DIR = BASE_DIR.resolve("v1");
    private static final Path ENCRYPTED_FILE = VAULT_DIR.resolve("secret.vault");
    private static final Path HEADER_FILE = VAULT_DIR.resolve("vault.header");
    private static final Path OWNER_KEY_BACKUP = BASE_DIR.resolve("keys").resolve("owner_private_key_v1.txt");

    // --- V1 PROTOTYPE SECURITY CONSTANTS ---
    private static final int MAX_ATTEMPTS = 5;
    private static final int GCM_TAG_BITS = 128;
    private static final byte[] SALT = "SmartVaultStaticSalt2026".getBytes(StandardCharsets.UTF_8);
    private static final String SHIFT_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";

    // --- VAULT STATE ---
    private Path targetPlainFile = VAULT_DIR.resolve("secret.txt");
    private SecretKey unlockedDek = null;
    private byte[] wrappedDek;
    private byte[] ownerPublicKeyBytes;
    private byte[] bloomHmacKey;
    private BitSet passwordBloomFilter = new BitSet(256);
    private final List<byte[]> challengePubKeys = new ArrayList<>();

    private int shieldLevel = 0;
    private int failedAttempts = 0;
    private boolean hardLocked = false;

    // --- SWING UI ---
    private final JLabel statusLabel = new JLabel("Status: Shield Level 0 | Attempts: 0/" + MAX_ATTEMPTS);
    private final JPasswordField guessField = new JPasswordField(18);
    private final JButton unlockBtn = new JButton("Unlock File");
    private final JButton reLockBtn = new JButton("Re-Lock File");
    private final JTextArea logArea = new JTextArea(12, 48);
    private final List<String> hackerGuesses = new ArrayList<>();
    private final MarkovPasswordPredictor markov = new MarkovPasswordPredictor();

    public SmartVaultWindow() {
        super("SmartVault V1 - Moving Target Prototype");
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));

        JPanel topPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        topPanel.add(statusLabel);
        add(topPanel, BorderLayout.NORTH);

        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        add(new JScrollPane(logArea), BorderLayout.CENTER);

        JPanel bottomPanel = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bottomPanel.add(new JLabel("Password:"));
        bottomPanel.add(guessField);
        bottomPanel.add(unlockBtn);
        reLockBtn.setEnabled(false);
        bottomPanel.add(reLockBtn);
        add(bottomPanel, BorderLayout.SOUTH);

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

                SmartVaultWindow window = new SmartVaultWindow();
                window.markov.loadOrTrain();

                if (Files.exists(HEADER_FILE) && Files.exists(ENCRYPTED_FILE)) {
                    window.loadHeaderFromDisk();
                    window.statusLabel.setText("Status: Shield Level " + window.shieldLevel +
                            " | Attempts: " + window.failedAttempts + "/" + MAX_ATTEMPTS +
                            (window.hardLocked ? " [LOCKED]" : ""));
                    window.unlockBtn.setEnabled(!window.hardLocked);
                    window.log("Loaded existing V1 vault from " + HEADER_FILE);
                    window.log("Current Shield Level: " + window.shieldLevel + "\n");
                } else {
                    JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
                    chooser.setDialogTitle("Select a File to Protect (V1 Prototype)");
                    if (chooser.showOpenDialog(null) != JFileChooser.APPROVE_OPTION) {
                        System.exit(0);
                    }
                    window.targetPlainFile = chooser.getSelectedFile().toPath();

                    String basePass = JOptionPane.showInputDialog(null,
                            "Set Base Password (min 4 chars, e.g., Falcon#42):",
                            "Vault Setup", JOptionPane.PLAIN_MESSAGE);
                    if (basePass == null || basePass.trim().length() < 4) {
                        System.exit(0);
                    }

                    window.initializeVault(basePass.trim());
                }

                window.setVisible(true);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(null, "Setup Error: " + ex.getMessage());
            }
        });
    }

    private void handleReLock() {
        if (unlockedDek == null || !Files.exists(targetPlainFile)) {
            log("[WARN] Nothing to re-lock or plaintext file missing.");
            return;
        }
        try {
            byte[] updatedPlainBytes = Files.readAllBytes(targetPlainFile);
            Files.write(ENCRYPTED_FILE, aesGcmEncrypt(updatedPlainBytes, unlockedDek));
            Files.deleteIfExists(targetPlainFile);

            unlockedDek = null;
            reLockBtn.setEnabled(false);
            unlockBtn.setEnabled(true);
            log("[RE-LOCKED] Saved changes & encrypted " + targetPlainFile.getFileName() + " back to vault.\n");
        } catch (Exception ex) {
            log("Re-Lock Error: " + ex.getMessage());
        }
    }

    private void initializeVault(String basePass) throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256);
        SecretKey dek = keyGen.generateKey();

        byte[] fileBytes = Files.readAllBytes(targetPlainFile);
        Files.write(ENCRYPTED_FILE, aesGcmEncrypt(fileBytes, dek));
        Files.deleteIfExists(targetPlainFile);

        SecretKey baseKek = deriveKeyFromPassword(basePass);
        this.wrappedDek = aesGcmEncrypt(dek.getEncoded(), baseKek);

        this.bloomHmacKey = new byte[32];
        new SecureRandom().nextBytes(this.bloomHmacKey);
        this.passwordBloomFilter = computeBloomFilter(basePass);

        KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
        KeyPair ownerKp = kpg.generateKeyPair();
        this.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();

        String privBase64 = Base64.getEncoder().encodeToString(ownerKp.getPrivate().getEncoded());
        Files.writeString(OWNER_KEY_BACKUP, privBase64, StandardCharsets.UTF_8);
        restrictFilePermissions(OWNER_KEY_BACKUP);
        saveHeaderToDisk();

        try {
            StringSelection clip = new StringSelection(privBase64);
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(clip, null);
        } catch (Exception ignored) {
            // Clipboard unavailable in some headless or restricted desktop environments
        }

        JTextField keyField = new JTextField(privBase64, 66);
        keyField.setEditable(false);
        JOptionPane.showMessageDialog(this, new Object[]{
                "Your Offline Private Key was copied to clipboard and saved to:",
                OWNER_KEY_BACKUP.toAbsolutePath().toString(),
                "Move this key to an air-gapped device for real-world use:",
                keyField
        }, "Offline Key Generated", JOptionPane.WARNING_MESSAGE);

        log("V1 Vault armed for: " + targetPlainFile.getFileName() + "\n");
    }

    private void saveHeaderToDisk() throws IOException {
        try (DataOutputStream out = new DataOutputStream(Files.newOutputStream(HEADER_FILE))) {
            out.writeUTF(targetPlainFile.toAbsolutePath().toString());
            out.writeInt(shieldLevel);
            out.writeInt(failedAttempts);
            out.writeBoolean(hardLocked);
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
            targetPlainFile = Path.of(in.readUTF());
            shieldLevel = in.readInt();
            failedAttempts = in.readInt();
            hardLocked = in.readBoolean();
            wrappedDek = readBytes(in);
            ownerPublicKeyBytes = readBytes(in);
            bloomHmacKey = readBytes(in);
            passwordBloomFilter = BitSet.valueOf(readBytes(in));
            challengePubKeys.clear();
            int count = in.readInt();
            for (int i = 0; i < count; i++) challengePubKeys.add(readBytes(in));
        }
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

    private void handleAttempt() {
        if (hardLocked) {
            log("[LOCKED] Vault is hard-locked on disk. Delete " + HEADER_FILE + " to reset.");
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
                log("ERROR: " + t.getMessage());
            } finally {
                SwingUtilities.invokeLater(() -> {
                    statusLabel.setText("Status: Shield Level " + shieldLevel +
                            " | Attempts: " + failedAttempts + "/" + MAX_ATTEMPTS +
                            (hardLocked ? " [LOCKED]" : ""));
                    if (!hardLocked && unlockedDek == null) unlockBtn.setEnabled(true);
                    guessField.requestFocusInWindow();
                });
            }
        }).start();
    }

    private void processGuess(String guess) {
        if (guess.length() > shieldLevel) {
            try {
                String basePart = guess.substring(0, guess.length() - shieldLevel);
                String shiftChars = guess.substring(guess.length() - shieldLevel);

                byte[] currentBlob = Arrays.copyOf(wrappedDek, wrappedDek.length);
                for (int i = shieldLevel - 1; i >= 0; i--) {
                    SecretKey layerKek = deriveKeyFromPassword("LAYER_" + i + "_" + shiftChars.charAt(i));
                    currentBlob = aesGcmDecrypt(currentBlob, layerKek);
                }
                SecretKey baseKek = deriveKeyFromPassword(basePart);
                SecretKey dek = new SecretKeySpec(aesGcmDecrypt(currentBlob, baseKek), "AES");

                byte[] plain = aesGcmDecrypt(Files.readAllBytes(ENCRYPTED_FILE), dek);
                Files.write(targetPlainFile, plain);

                this.unlockedDek = dek;
                SwingUtilities.invokeLater(() -> {
                    unlockBtn.setEnabled(false);
                    reLockBtn.setEnabled(true);
                });

                failedAttempts = 0;
                hackerGuesses.clear();
                wrappedDek = aesGcmEncrypt(dek.getEncoded(), baseKek);
                shieldLevel = 0;
                challengePubKeys.clear();
                saveHeaderToDisk();
                log("[ACCESS GRANTED] Restored file to " + targetPlainFile + "\n");
                return;
            } catch (Exception ignored) {
                // Wrong password or layer mismatch
            }
        }

        failedAttempts++;
        hackerGuesses.add(guess);
        log("[WRONG] Attempt " + failedAttempts + "/" + MAX_ATTEMPTS + " failed.");

        try {
            if (failedAttempts >= MAX_ATTEMPTS) {
                hardLocked = true;
                Arrays.fill(wrappedDek, (byte) 0);
                wrappedDek = new byte[0];
                saveHeaderToDisk();
                log("[HARD LOCKOUT] Wrapped DEK shredded on disk and RAM!");
                return;
            }

            double currentSim = bloomSimilarity(guess);
            List<String> predictedNext = markov.predictNextGuesses(hackerGuesses);

            double maxPredictedSim = 0.0;
            String closestPrediction = "";
            for (String pred : predictedNext) {
                double pSim = bloomSimilarity(pred);
                if (pSim > maxPredictedSim) {
                    maxPredictedSim = pSim;
                    closestPrediction = pred;
                }
            }

            log(String.format("Direct Bloom Sim: %.0f%% | Markov Next: %s (Max Sim: %.0f%%)",
                    currentSim * 100, predictedNext, maxPredictedSim * 100));

            if (currentSim >= 0.65 || maxPredictedSim >= 0.70) {
                if (currentSim < 0.65) {
                    log(">> PREEMPTIVE HIT! Attacker heading toward '" + closestPrediction + "'");
                }
                mutateViaAsymmetricEcdh();
            } else {
                saveHeaderToDisk();
                log(">> Guess & trajectory far off. Password kept unchanged.\n");
            }
        } catch (Exception ex) {
            log("Security Engine Error: " + ex.getMessage());
        }
    }

    private void mutateViaAsymmetricEcdh() throws Exception {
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

        SecretKey layerKek = deriveKeyFromPassword("LAYER_" + shieldLevel + "_" + shiftChar);
        wrappedDek = aesGcmEncrypt(wrappedDek, layerKek);

        byte[] ephPubBytes = ephKp.getPublic().getEncoded();
        challengePubKeys.add(ephPubBytes);
        shieldLevel++;

        Arrays.fill(sharedSecret, (byte) 0);
        Arrays.fill(digest, (byte) 0);

        saveHeaderToDisk();

        String challengeCode = Base64.getEncoder().encodeToString(ephPubBytes);
        log(">> THREAT CLOSE! Added Onion Layer -> Shield Level " + shieldLevel);
        log("   Offline Challenge " + shieldLevel + ": " + challengeCode + "\n");
    }

    private void log(String msg) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }

    private static SecretKey deriveKeyFromPassword(String password) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(password.toCharArray(), SALT, 65536, 256);
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        return new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
    }

    private static byte[] aesGcmEncrypt(byte[] data, SecretKey key) throws Exception {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] cipherText = cipher.doFinal(data);
        byte[] out = new byte[iv.length + cipherText.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(cipherText, 0, out, iv.length, cipherText.length);
        return out;
    }

    private static byte[] aesGcmDecrypt(byte[] ivAndCipherText, SecretKey key) throws Exception {
        byte[] iv = Arrays.copyOfRange(ivAndCipherText, 0, 12);
        byte[] cipherText = Arrays.copyOfRange(ivAndCipherText, 12, ivAndCipherText.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(cipherText);
    }

    private BitSet computeBloomFilter(String input) throws Exception {
        BitSet bits = new BitSet(256);
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(bloomHmacKey, "HmacSHA256"));

        String padded = "^" + input + "$";
        for (int i = 0; i < padded.length() - 1; i++) {
            String token = padded.substring(i, i + 2) + "@" + (i / 2);
            byte[] hash = mac.doFinal(token.getBytes(StandardCharsets.UTF_8));
            bits.set(hash[0] & 0xFF);
            bits.set(hash[1] & 0xFF);
        }
        return bits;
    }

    private double bloomSimilarity(String guess) throws Exception {
        BitSet guessBits = computeBloomFilter(guess);
        BitSet intersection = (BitSet) passwordBloomFilter.clone();
        intersection.and(guessBits);

        int totalBits = passwordBloomFilter.cardinality() + guessBits.cardinality();
        if (totalBits == 0) return 0.0;
        return (2.0 * intersection.cardinality()) / totalBits;
    }

    private static void restrictFilePermissions(Path path) {
        try {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException | IOException ignored) {
            // Windows / non-POSIX filesystem
        }
    }
}
