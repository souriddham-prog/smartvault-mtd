package com.smartvault.v2;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.border.TitledBorder;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * SmartVault v2.2.0 Desktop GUI.
 * <p>
 * Upgrades core KDF to Pre-HMAC External Pepper + RFC 9106 Argon2id (64 MiB, t=3)
 * while retaining all v2.1.0 vault management features, RFC 5869 HKDF-SHA256 + X25519
 * ratcheting, constant-work KDF timing mitigation, and {@link MarkovSequenceAnalyzer}
 * 3-class behavioral classification.
 */
public class SmartVaultV22Window extends JFrame {

    private final VaultStorageV22 storage = new VaultStorageV22();
    private final MarkovSequenceAnalyzer analyzer = new MarkovSequenceAnalyzer();

    private VaultStorage.VaultHeader header = new VaultStorage.VaultHeader();
    private boolean headerInitialized = false;
    private SecretKey unlockedDek = null;
    private byte[] appPepper = new byte[0];
    private final List<String> hackerGuesses = new ArrayList<>();
    private volatile boolean busy = false;

    // --- UI COMPONENTS ---
    private final JLabel stateBadgeLabel = new JLabel("LOCKED");
    private final JLabel statusLabel = new JLabel("Shield 0 | Attempts: 0/" + VaultStorageV22.MAX_ATTEMPTS);

    private final DefaultListModel<String> guardedFilesModel = new DefaultListModel<>();
    private final JList<String> guardedFilesList = new JList<>(guardedFilesModel);
    private final TitledBorder guardedBorder = BorderFactory.createTitledBorder("Guarded Files (LOCKED)");

    private final JButton addFilesBtn = new JButton("Add Files...");
    private final JButton removeFilesBtn = new JButton("Remove Selected");

    private final JTextArea logArea = new JTextArea(16, 60);

    private final JPasswordField guessField = new JPasswordField(18);
    private final JButton unlockBtn = new JButton("Unlock");
    private final JButton reLockBtn = new JButton("Re-Lock");
    private final JButton changePassBtn = new JButton("Change Password...");
    private final JButton recoveryBtn = new JButton("Recover Suffix...");
    private final JButton resetHardLockBtn = new JButton("Reset Hard-Locked Vault");
    private final JButton initVaultBtn = new JButton("Initialize Vault...");

    public SmartVaultV22Window() {
        super("SmartVault v2.2.0 (Argon2id 64 MiB + Pepper + HKDF + X25519 + Sequence AI)");
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);

        buildUi();
        wireEvents();
        refreshUiState();

        pack();
        setMinimumSize(new Dimension(880, 560));
        setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default Swing L&F
        }

        SwingUtilities.invokeLater(() -> {
            SmartVaultV22Window window = new SmartVaultV22Window();
            try {
                window.storage.ensureDirectories();
                window.appPepper = window.storage.loadOrInitExternalPepper(window::log);
                window.analyzer.loadOrTrain();

                if (window.storage.headerExists()) {
                    window.header = window.storage.loadHeader();
                    window.headerInitialized = true;
                    window.syncGuardedFilesList();
                    window.refreshUiState();
                    window.log("Loaded existing V2.2 Vault from " + window.storage.getHeaderFile());
                    window.log("Guarding " + window.header.targetPlainFiles.size() + " file(s).\n");
                    window.setVisible(true);
                } else {
                    window.setVisible(true);
                    if (!window.runInitialSetup(true)) {
                        window.dispose();
                        System.exit(0);
                    }
                }
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(null,
                        "SmartVault v2.2.0 Startup Error: " + ex.getMessage(),
                        "Startup Error", JOptionPane.ERROR_MESSAGE);
                window.dispose();
            }
        });
    }

    private void buildUi() {
        setLayout(new BorderLayout(8, 8));
        ((JPanel) getContentPane()).setBorder(BorderFactory.createEmptyBorder(8, 10, 8, 10));

        JPanel topBar = new JPanel(new BorderLayout(10, 0));
        JPanel statusLeft = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 4));
        stateBadgeLabel.setOpaque(true);
        stateBadgeLabel.setBorder(BorderFactory.createEmptyBorder(3, 8, 3, 8));
        stateBadgeLabel.setFont(stateBadgeLabel.getFont().deriveFont(Font.BOLD));
        statusLeft.add(stateBadgeLabel);
        statusLeft.add(statusLabel);
        topBar.add(statusLeft, BorderLayout.WEST);
        add(topBar, BorderLayout.NORTH);

        JPanel filesPanel = new JPanel(new BorderLayout(6, 6));
        filesPanel.setBorder(guardedBorder);
        guardedFilesList.setSelectionMode(ListSelectionModel.MULTIPLE_INTERVAL_SELECTION);
        guardedFilesList.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane filesScroll = new JScrollPane(guardedFilesList);
        filesScroll.setPreferredSize(new Dimension(320, 320));
        filesPanel.add(filesScroll, BorderLayout.CENTER);

        JPanel filesButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        filesButtons.add(addFilesBtn);
        filesButtons.add(removeFilesBtn);
        filesPanel.add(filesButtons, BorderLayout.SOUTH);

        JPanel logPanel = new JPanel(new BorderLayout(6, 6));
        logPanel.setBorder(BorderFactory.createTitledBorder("Security & Engine Log"));
        logArea.setEditable(false);
        logArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        logPanel.add(new JScrollPane(logArea), BorderLayout.CENTER);

        JSplitPane splitPane = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, filesPanel, logPanel);
        splitPane.setResizeWeight(0.38);
        add(splitPane, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new GridLayout(2, 1, 4, 4));

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        row1.add(new JLabel("Password:"));
        row1.add(guessField);
        row1.add(unlockBtn);
        row1.add(reLockBtn);
        row1.add(changePassBtn);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        row2.add(recoveryBtn);
        row2.add(resetHardLockBtn);
        row2.add(initVaultBtn);

        bottom.add(row1);
        bottom.add(row2);
        add(bottom, BorderLayout.SOUTH);
    }

    private void wireEvents() {
        unlockBtn.addActionListener(e -> handleAttempt());
        guessField.addActionListener(e -> handleAttempt());
        reLockBtn.addActionListener(e -> handleReLock());
        addFilesBtn.addActionListener(e -> handleAddFiles());
        removeFilesBtn.addActionListener(e -> handleRemoveSelected());
        changePassBtn.addActionListener(e -> handleChangePassword());
        recoveryBtn.addActionListener(e -> handleRecovery());
        resetHardLockBtn.addActionListener(e -> handleResetHardLockedVault());
        initVaultBtn.addActionListener(e -> runInitialSetup(false));
        guardedFilesList.addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                refreshUiState();
            }
        });

        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                handleWindowClosing();
            }
        });
    }

    private boolean isUnlocked() {
        return headerInitialized && !header.hardLocked && unlockedDek != null;
    }

    private String getVaultStateText() {
        if (!headerInitialized) {
            return "NOT INITIALIZED";
        }
        if (header.hardLocked) {
            return "HARD LOCKED";
        }
        return (unlockedDek != null) ? "UNLOCKED" : "LOCKED";
    }

    private void syncGuardedFilesList() {
        guardedFilesModel.clear();
        for (int i = 0; i < header.targetPlainFiles.size(); i++) {
            Path p = header.targetPlainFiles.get(i);
            guardedFilesModel.addElement("[" + i + "] " + p.toAbsolutePath());
        }
    }

    private void refreshUiState() {
        String stateText = getVaultStateText();
        stateBadgeLabel.setText(stateText);
        if ("UNLOCKED".equals(stateText)) {
            stateBadgeLabel.setBackground(new Color(212, 237, 218));
            stateBadgeLabel.setForeground(new Color(21, 87, 36));
        } else if ("HARD LOCKED".equals(stateText)) {
            stateBadgeLabel.setBackground(new Color(248, 215, 218));
            stateBadgeLabel.setForeground(new Color(114, 28, 36));
        } else if ("LOCKED".equals(stateText)) {
            stateBadgeLabel.setBackground(new Color(255, 243, 205));
            stateBadgeLabel.setForeground(new Color(133, 100, 4));
        } else {
            stateBadgeLabel.setBackground(new Color(226, 227, 229));
            stateBadgeLabel.setForeground(new Color(56, 61, 65));
        }

        guardedBorder.setTitle("Guarded Files (" + stateText + ")");
        repaint();

        statusLabel.setText(String.format(
                "Shield %d | Attempts: %d/%d | Files: %d | Argon2id 64 MiB%s",
                header.shieldLevel,
                header.failedAttempts,
                VaultStorageV22.MAX_ATTEMPTS,
                header.targetPlainFiles.size(),
                busy ? " | Working..." : ""));

        boolean unlocked = isUnlocked();
        boolean locked = headerInitialized && !header.hardLocked && !unlocked;

        guessField.setEnabled(!busy && locked);
        unlockBtn.setEnabled(!busy && locked);
        reLockBtn.setEnabled(!busy && unlocked);
        changePassBtn.setEnabled(!busy && unlocked);
        addFilesBtn.setEnabled(!busy && unlocked);
        removeFilesBtn.setEnabled(!busy && unlocked && !guardedFilesList.isSelectionEmpty());
        recoveryBtn.setEnabled(!busy && locked && header.shieldLevel > 0);
        resetHardLockBtn.setEnabled(!busy && headerInitialized && header.hardLocked);
        initVaultBtn.setEnabled(!busy && !headerInitialized);
    }

    private boolean runInitialSetup(boolean exitingIfCanceled) {
        if (busy) {
            return false;
        }
        JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
        chooser.setMultiSelectionEnabled(true);
        chooser.setDialogTitle("Select File(s) to Protect in SmartVault v2.2.0");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            if (!exitingIfCanceled) {
                log("[SETUP] Vault initialization canceled.");
            }
            return false;
        }

        List<Path> selectedPaths = new ArrayList<>();
        Set<Path> seen = new HashSet<>();
        for (File f : chooser.getSelectedFiles()) {
            Path p = f.toPath().toAbsolutePath().normalize();
            if (Files.isRegularFile(p) && seen.add(p)) {
                selectedPaths.add(p);
            }
        }
        if (selectedPaths.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Please select at least one valid regular file.",
                    "No Files Selected", JOptionPane.WARNING_MESSAGE);
            return false;
        }

        char[] basePass = promptNewBasePassword("V2.2.0 Vault Setup", "Set Base Password (min 4 chars):");
        if (basePass == null) {
            return false;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            try {
                initializeVault(selectedPaths, basePass);
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Vault Initialization Error: " + ex.getMessage(),
                        "Error", JOptionPane.ERROR_MESSAGE));
                log("Vault Initialization Error: " + ex.getMessage());
            } finally {
                VaultStorage.wipe(basePass);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    syncGuardedFilesList();
                    refreshUiState();
                });
            }
        }, "SmartVaultV22-Init").start();
        return true;
    }

    private void initializeVault(List<Path> selectedFiles, char[] basePass) throws Exception {
        VaultStorage.VaultHeader freshHeader = new VaultStorage.VaultHeader();
        VaultStorage.fillRandomBytes(freshHeader.vaultSalt);
        VaultStorage.fillRandomBytes(freshHeader.bloomHmacKey);
        freshHeader.targetPlainFiles.addAll(selectedFiles);

        SecretKey dek = VaultStorage.generateAes256Key();
        byte[] dekBytes = dek.getEncoded();
        SecretKey baseKek = null;
        KeyPair ownerKp = null;
        byte[] ownerPrivBytes = null;
        try {
            for (int i = 0; i < selectedFiles.size(); i++) {
                Path p = selectedFiles.get(i);
                byte[] plain = Files.readAllBytes(p);
                byte[] enc;
                try {
                    enc = VaultStorage.aesGcmEncrypt(plain, dek);
                } finally {
                    VaultStorage.wipe(plain);
                }
                storage.writeSlot(i, enc);
                Files.deleteIfExists(p);
            }

            long t0 = System.currentTimeMillis();
            baseKek = VaultStorageV22.deriveCoreKekWithPepper(basePass, freshHeader.vaultSalt, appPepper);
            long kdfMs = System.currentTimeMillis() - t0;

            freshHeader.wrappedDek = VaultStorage.aesGcmEncrypt(dekBytes, baseKek);
            freshHeader.passwordBloomFilter =
                    VaultStorage.computeBloomFilter(basePass, freshHeader.bloomHmacKey);

            ownerKp = VaultStorage.generateX25519KeyPair();
            freshHeader.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();
            ownerPrivBytes = ownerKp.getPrivate().getEncoded();
            storage.saveOwnerPrivateKey(ownerPrivBytes);

            storage.saveHeader(freshHeader);

            this.header = freshHeader;
            this.headerInitialized = true;
            this.unlockedDek = null;
            this.hackerGuesses.clear();

            log(String.format("V2.2.0 Vault armed! Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                    Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfMs));
            log("Header stored at: " + storage.getHeaderFile());
            log("Guarding " + selectedFiles.size() + " file(s).");
            log("Saved Owner V2.2 Private Key to: " + storage.getOwnerKeyBackup());
            log("TIP: Move the private key to an offline/air-gapped device for production threat models.\n");
        } finally {
            VaultStorage.wipe(dekBytes);
            VaultStorage.wipe(ownerPrivBytes);
            VaultStorage.tryDestroy(baseKek);
            VaultStorage.tryDestroy(dek);
            if (ownerKp != null) {
                VaultStorage.tryDestroy(ownerKp.getPrivate());
            }
        }
    }

    private void handleAttempt() {
        if (busy || !headerInitialized || isUnlocked()) {
            return;
        }
        if (header.hardLocked) {
            log("[LOCKED] V2.2 Vault is shredded. Click 'Reset Hard-Locked Vault' to start over.");
            return;
        }

        char[] raw = guessField.getPassword();
        char[] guess = VaultStorage.trimChars(raw);
        VaultStorage.wipe(raw);
        guessField.setText("");
        if (guess.length == 0) {
            VaultStorage.wipe(guess);
            return;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            try {
                processGuess(guess);
            } catch (Throwable t) {
                log("Engine Error: " + t.getMessage());
            } finally {
                VaultStorage.wipe(guess);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    refreshUiState();
                    if (headerInitialized && !header.hardLocked && unlockedDek == null) {
                        guessField.requestFocusInWindow();
                    }
                });
            }
        }, "SmartVaultV22-Unlock").start();
    }

    private void processGuess(char[] guess) throws Exception {
        long tStart = System.currentTimeMillis();
        boolean ranSlowKdf = false;
        int currentShield = header.shieldLevel;

        if (guess.length > currentShield) {
            char[] basePart = Arrays.copyOfRange(guess, 0, guess.length - currentShield);
            char[] shiftChars = Arrays.copyOfRange(guess, guess.length - currentShield, guess.length);
            SecretKey coreKek = null;
            byte[] dekBytes = null;
            byte[] reWrappedDekBytes = null;
            try {
                byte[] blob = Arrays.copyOf(header.wrappedDek, header.wrappedDek.length);
                for (int i = currentShield - 1; i >= 0; i--) {
                    SecretKey fastLayerKey = VaultStorage.deriveFastHkdfLayerKey(
                            header.vaultSalt, appPepper, i, shiftChars[i]);
                    byte[] nextBlob;
                    try {
                        nextBlob = VaultStorage.aesGcmDecrypt(blob, fastLayerKey);
                    } finally {
                        VaultStorage.wipe(blob);
                        VaultStorage.tryDestroy(fastLayerKey);
                    }
                    blob = nextBlob;
                }

                ranSlowKdf = true;
                long kdfStart = System.currentTimeMillis();
                coreKek = VaultStorageV22.deriveCoreKekWithPepper(basePart, header.vaultSalt, appPepper);
                long kdfElapsed = System.currentTimeMillis() - kdfStart;

                try {
                    dekBytes = VaultStorage.aesGcmDecrypt(blob, coreKek);
                } finally {
                    VaultStorage.wipe(blob);
                }
                SecretKey dek = new SecretKeySpec(dekBytes, "AES");

                for (int i = 0; i < header.targetPlainFiles.size(); i++) {
                    Path target = header.targetPlainFiles.get(i);
                    Path parent = target.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] enc = storage.readSlot(i);
                    byte[] plain = VaultStorage.aesGcmDecrypt(enc, dek);
                    try {
                        Files.write(target, plain);
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                }

                long elapsed = System.currentTimeMillis() - tStart;
                this.unlockedDek = dek;
                this.hackerGuesses.clear();
                header.failedAttempts = 0;
                header.shieldLevel = 0;
                header.challengePubKeys.clear();
                reWrappedDekBytes = dek.getEncoded();
                byte[] newWrapped = VaultStorage.aesGcmEncrypt(reWrappedDekBytes, coreKek);
                VaultStorage.wipe(header.wrappedDek);
                header.wrappedDek = newWrapped;
                storage.saveHeader(header);

                log(String.format("Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfElapsed));
                log("[ACCESS GRANTED in " + elapsed + " ms] Restored "
                        + header.targetPlainFiles.size() + " file(s) & reset Shield to 0.\n");
                return;
            } catch (Exception ignored) {
                if (!ranSlowKdf) {
                    SecretKey dummy = VaultStorageV22.deriveCoreKekWithPepper(
                            guess, header.vaultSalt, appPepper);
                    VaultStorage.tryDestroy(dummy);
                }
            } finally {
                VaultStorage.wipe(basePart);
                VaultStorage.wipe(shiftChars);
                VaultStorage.wipe(dekBytes);
                VaultStorage.wipe(reWrappedDekBytes);
                VaultStorage.tryDestroy(coreKek);
            }
        } else {
            SecretKey dummy = VaultStorageV22.deriveCoreKekWithPepper(guess, header.vaultSalt, appPepper);
            VaultStorage.tryDestroy(dummy);
        }

        long kdfTime = System.currentTimeMillis() - tStart;
        header.failedAttempts++;
        hackerGuesses.add(new String(guess));
        log(String.format("[WRONG - Core Argon2id (%d MiB, t=%d) + Pepper took %d ms] Attempt %d/%d",
                Argon2idKdf.DEFAULT_MEMORY_KIB / 1024,
                Argon2idKdf.DEFAULT_ITERATIONS,
                kdfTime,
                header.failedAttempts,
                VaultStorageV22.MAX_ATTEMPTS));

        if (header.failedAttempts >= VaultStorageV22.MAX_ATTEMPTS) {
            header.hardLocked = true;
            VaultStorage.wipe(header.wrappedDek);
            header.wrappedDek = new byte[0];
            storage.saveHeader(header);
            log("[HARD LOCKOUT] Wrapped DEK cryptographically shredded!\n");
            return;
        }

        double directSim = VaultStorage.bloomSimilarity(
                header.passwordBloomFilter, guess, header.bloomHmacKey);
        MarkovSequenceAnalyzer.SequenceReport report = analyzer.evaluateSequence(hackerGuesses);

        double maxPredSim = 0.0;
        String closestPred = "";
        for (String pred : report.predictedNext()) {
            double pSim = VaultStorage.bloomSimilarity(
                    header.passwordBloomFilter, pred, header.bloomHmacKey);
            if (pSim > maxPredSim) {
                maxPredSim = pSim;
                closestPred = pred;
            }
        }

        log(String.format("  Classifier: [%s] | AvgLogP: %.2f | ProbOrder: %.0f%% | StemJumps: %d",
                report.behaviorLabel(), report.avgLogLikelihood(),
                report.monotonicityRate() * 100, report.stemJumps()));
        log(String.format("  Direct Bloom: %.0f%% | Markov Next: %s (Max Sim: %.0f%%)",
                directSim * 100, report.predictedNext(), maxPredSim * 100));

        boolean crackerThreat = report.behaviorLabel().equals("AUTOMATED_CRACKER")
                && (directSim >= 0.45 || maxPredSim >= 0.60 || report.stemJumps() >= 1);
        boolean probingThreat = report.behaviorLabel().equals("PROBING_PATTERN")
                && (directSim >= 0.55 || maxPredSim >= 0.65);
        boolean dangerousHumanSlip = (directSim >= 0.72);

        if (crackerThreat || probingThreat || dangerousHumanSlip) {
            log("  >> ACTION: Evasive HKDF+ECDH Ratchet triggered (" + report.behaviorLabel() + ")!");
            if (!closestPred.isEmpty() && maxPredSim >= 0.60) {
                log("  >> Blocked predicted trajectory toward: '" + closestPred + "'");
            }
            VaultStorage.ratchetShieldLayer(header, appPepper);
            storage.saveHeader(header);
            log("  >> Shifted to Shield Level " + header.shieldLevel + " via RFC 5869 HKDF-SHA256.\n");
        } else {
            storage.saveHeader(header);
            log("  >> ACTION: Classified as tolerable mistype / low risk. Password unchanged.\n");
        }
    }

    private void handleReLock() {
        if (!isUnlocked() || busy) {
            return;
        }
        try {
            reLockVault();
            refreshUiState();
            log("[RE-LOCKED] Files re-encrypted into " + storage.getVaultDir() + "\n");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Re-Lock Error: " + ex.getMessage(),
                    "Re-Lock Error", JOptionPane.ERROR_MESSAGE);
            log("Re-Lock Error: " + ex.getMessage());
        }
    }

    private void reLockVault() throws Exception {
        if (unlockedDek == null) {
            return;
        }
        for (int i = 0; i < header.targetPlainFiles.size(); i++) {
            Path p = header.targetPlainFiles.get(i);
            if (Files.exists(p)) {
                byte[] plain = Files.readAllBytes(p);
                byte[] enc;
                try {
                    enc = VaultStorage.aesGcmEncrypt(plain, unlockedDek);
                } finally {
                    VaultStorage.wipe(plain);
                }
                storage.writeSlot(i, enc);
                Files.deleteIfExists(p);
            } else if (!Files.exists(storage.getSlotPath(i))) {
                throw new IllegalStateException("Plaintext and encrypted slot missing for: " + p);
            }
        }
        storage.saveHeader(header);
        VaultStorage.tryDestroy(unlockedDek);
        unlockedDek = null;
    }

    private void handleAddFiles() {
        if (!isUnlocked() || busy) {
            return;
        }
        JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
        chooser.setMultiSelectionEnabled(true);
        chooser.setDialogTitle("Add File(s) to Guarded Vault");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        Set<Path> existing = new HashSet<>();
        for (Path p : header.targetPlainFiles) {
            existing.add(p.toAbsolutePath().normalize());
        }

        int addedCount = 0;
        try {
            for (File f : chooser.getSelectedFiles()) {
                Path p = f.toPath().toAbsolutePath().normalize();
                if (!Files.isRegularFile(p)) {
                    log("[ADD SKIPPED] Not a regular file: " + p);
                    continue;
                }
                if (!existing.add(p)) {
                    log("[ADD SKIPPED] Already guarded: " + p);
                    continue;
                }
                int newSlotIdx = header.targetPlainFiles.size();
                byte[] plain = Files.readAllBytes(p);
                byte[] enc;
                try {
                    enc = VaultStorage.aesGcmEncrypt(plain, unlockedDek);
                } finally {
                    VaultStorage.wipe(plain);
                }
                storage.writeSlot(newSlotIdx, enc);
                header.targetPlainFiles.add(p);
                addedCount++;
                log("[ADDED] Slot " + newSlotIdx + ": " + p);
            }
            if (addedCount > 0) {
                storage.saveHeader(header);
                syncGuardedFilesList();
                refreshUiState();
                log("[ADD COMPLETE] Added " + addedCount + " file(s); plaintext remains on disk until Re-Lock.\n");
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to add file(s): " + ex.getMessage(),
                    "Add Files Error", JOptionPane.ERROR_MESSAGE);
            log("Add Files Error: " + ex.getMessage());
        }
    }

    private void handleRemoveSelected() {
        if (!isUnlocked() || busy) {
            return;
        }
        int[] selectedIndices = guardedFilesList.getSelectedIndices();
        if (selectedIndices.length == 0) {
            return;
        }

        Set<Integer> removeSet = new HashSet<>();
        for (int idx : selectedIndices) {
            removeSet.add(idx);
        }

        int oldCount = header.targetPlainFiles.size();
        List<Path> remaining = new ArrayList<>();
        List<Integer> oldIndices = new ArrayList<>();
        for (int i = 0; i < oldCount; i++) {
            if (!removeSet.contains(i)) {
                remaining.add(header.targetPlainFiles.get(i));
                oldIndices.add(i);
            }
        }

        try {
            for (int idx : selectedIndices) {
                Path removedPath = header.targetPlainFiles.get(idx);
                if (!Files.exists(removedPath) && Files.exists(storage.getSlotPath(idx))) {
                    Path parent = removedPath.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] plain = VaultStorage.aesGcmDecrypt(storage.readSlot(idx), unlockedDek);
                    try {
                        Files.write(removedPath, plain);
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                }
                log("[REMOVED] Left plaintext on disk: " + removedPath);
            }

            for (int newIdx = 0; newIdx < remaining.size(); newIdx++) {
                Path p = remaining.get(newIdx);
                int oldIdx = oldIndices.get(newIdx);
                if (Files.exists(p)) {
                    byte[] plain = Files.readAllBytes(p);
                    byte[] enc;
                    try {
                        enc = VaultStorage.aesGcmEncrypt(plain, unlockedDek);
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                    storage.writeSlot(newIdx, enc);
                } else if (oldIdx != newIdx && Files.exists(storage.getSlotPath(oldIdx))) {
                    byte[] rawSlot = storage.readSlot(oldIdx);
                    storage.writeSlot(newIdx, rawSlot);
                }
            }

            for (int k = remaining.size(); k < oldCount; k++) {
                storage.deleteSlot(k);
            }

            header.targetPlainFiles.clear();
            header.targetPlainFiles.addAll(remaining);
            storage.saveHeader(header);
            syncGuardedFilesList();
            refreshUiState();
            log("[COMPACTED] Vault now guards " + remaining.size() + " file(s).\n");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to remove selected file(s): " + ex.getMessage(),
                    "Remove Files Error", JOptionPane.ERROR_MESSAGE);
            log("Remove Files Error: " + ex.getMessage());
        }
    }

    private void handleChangePassword() {
        if (!isUnlocked() || busy) {
            return;
        }
        char[] newPass = promptNewBasePassword("Change Base Password", "New Base Password (min 4 chars):");
        if (newPass == null) {
            return;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            SecretKey newKek = null;
            byte[] dekBytes = null;
            try {
                long t0 = System.currentTimeMillis();
                newKek = VaultStorageV22.deriveCoreKekWithPepper(newPass, header.vaultSalt, appPepper);
                dekBytes = unlockedDek.getEncoded();
                byte[] newWrapped = VaultStorage.aesGcmEncrypt(dekBytes, newKek);

                VaultStorage.wipe(header.wrappedDek);
                header.wrappedDek = newWrapped;
                header.passwordBloomFilter =
                        VaultStorage.computeBloomFilter(newPass, header.bloomHmacKey);
                header.shieldLevel = 0;
                header.failedAttempts = 0;
                header.challengePubKeys.clear();
                hackerGuesses.clear();

                storage.saveHeader(header);
                long elapsed = System.currentTimeMillis() - t0;
                log(String.format("Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, elapsed));
                log("[PASSWORD CHANGED] Re-wrapped DEK, updated Bloom filter, and reset Shield to 0.\n");
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Failed to change password: " + ex.getMessage(),
                        "Change Password Error", JOptionPane.ERROR_MESSAGE));
                log("Change Password Error: " + ex.getMessage());
            } finally {
                VaultStorage.wipe(newPass);
                VaultStorage.wipe(dekBytes);
                VaultStorage.tryDestroy(newKek);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    refreshUiState();
                });
            }
        }, "SmartVaultV22-ChangePass").start();
    }

    private void handleRecovery() {
        if (!headerInitialized || header.hardLocked || isUnlocked() || header.shieldLevel <= 0) {
            return;
        }
        Path compatDir = null;
        try {
            compatDir = storage.prepareCompatRecoveryDir();
            VaultStorage compatView = new VaultStorage(compatDir, storage.getExternalPepperFile());
            RecoveryDialog dialog = new RecoveryDialog(this, compatView);
            dialog.setVisible(true);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to open Recovery Dialog: " + ex.getMessage(),
                    "Recovery Error", JOptionPane.ERROR_MESSAGE);
            log("Recovery Dialog Error: " + ex.getMessage());
        } finally {
            VaultStorageV22.cleanupCompatRecoveryDir(compatDir);
        }
    }

    private void handleResetHardLockedVault() {
        if (!headerInitialized || !header.hardLocked || busy) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(this,
                "This vault is HARD LOCKED and its wrapped DEK has been cryptographically shredded.\n"
                        + "Deleting vault_v22.header and all encrypted .vault slots cannot be undone.\n\n"
                        + "Delete the hard-locked vault so you can initialize a fresh one?",
                "Confirm Hard-Locked Vault Reset",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }

        try {
            storage.deleteAllVaultFiles();
            header.clearSensitiveState();
            hackerGuesses.clear();
            VaultStorage.tryDestroy(unlockedDek);
            unlockedDek = null;
            headerInitialized = false;
            syncGuardedFilesList();
            refreshUiState();
            log("[RESET] Deleted hard-locked V2.2 vault header and encrypted slots.\n");

            int initNow = JOptionPane.showConfirmDialog(this,
                    "Hard-locked vault reset complete. Initialize a new vault now?",
                    "Initialize New Vault",
                    JOptionPane.YES_NO_OPTION,
                    JOptionPane.QUESTION_MESSAGE);
            if (initNow == JOptionPane.YES_OPTION) {
                runInitialSetup(false);
            }
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to reset vault: " + ex.getMessage(),
                    "Reset Error", JOptionPane.ERROR_MESSAGE);
            log("Reset Error: " + ex.getMessage());
        }
    }

    private void handleWindowClosing() {
        if (busy) {
            JOptionPane.showMessageDialog(this,
                    "An operation is currently in progress. Please wait for it to finish.",
                    "Operation In Progress", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        if (isUnlocked()) {
            try {
                reLockVault();
            } catch (Exception ex) {
                int choice = JOptionPane.showConfirmDialog(this,
                        "Auto Re-Lock failed: " + ex.getMessage()
                                + "\nPlaintext files may still remain on disk. Exit anyway?",
                        "Auto Re-Lock Error",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.ERROR_MESSAGE);
                if (choice != JOptionPane.YES_OPTION) {
                    return;
                }
            }
        }

        VaultStorage.wipe(appPepper);
        header.clearSensitiveState();
        VaultStorage.tryDestroy(unlockedDek);
        unlockedDek = null;
        dispose();
        System.exit(0);
    }

    private char[] promptNewBasePassword(String title, String promptText) {
        while (true) {
            JPasswordField p1 = new JPasswordField(20);
            JPasswordField p2 = new JPasswordField(20);
            char echo = p1.getEchoChar();
            JCheckBox show = new JCheckBox("Show passwords");
            show.addActionListener(e -> {
                char c = show.isSelected() ? (char) 0 : echo;
                p1.setEchoChar(c);
                p2.setEchoChar(c);
            });

            JPanel panel = new JPanel(new GridLayout(0, 1, 4, 4));
            panel.add(new JLabel(promptText));
            panel.add(p1);
            panel.add(new JLabel("Confirm Password:"));
            panel.add(p2);
            panel.add(show);

            int result = JOptionPane.showConfirmDialog(
                    this, panel, title, JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);

            char[] raw1 = p1.getPassword();
            char[] raw2 = p2.getPassword();
            p1.setText("");
            p2.setText("");

            char[] trimmed1 = VaultStorage.trimChars(raw1);
            char[] trimmed2 = VaultStorage.trimChars(raw2);
            VaultStorage.wipe(raw1);
            VaultStorage.wipe(raw2);

            if (result != JOptionPane.OK_OPTION) {
                VaultStorage.wipe(trimmed1);
                VaultStorage.wipe(trimmed2);
                return null;
            }

            if (trimmed1.length < 4) {
                VaultStorage.wipe(trimmed1);
                VaultStorage.wipe(trimmed2);
                JOptionPane.showMessageDialog(this,
                        "Base password must be at least 4 characters.",
                        "Password Too Short", JOptionPane.WARNING_MESSAGE);
                continue;
            }

            if (!Arrays.equals(trimmed1, trimmed2)) {
                VaultStorage.wipe(trimmed1);
                VaultStorage.wipe(trimmed2);
                JOptionPane.showMessageDialog(this,
                        "Passwords do not match. Please try again.",
                        "Mismatch", JOptionPane.WARNING_MESSAGE);
                continue;
            }

            VaultStorage.wipe(trimmed2);
            return trimmed1;
        }
    }

    private void log(String msg) {
        SwingUtilities.invokeLater(() -> {
            logArea.append(msg + "\n");
            logArea.setCaretPosition(logArea.getDocument().getLength());
        });
    }
}
