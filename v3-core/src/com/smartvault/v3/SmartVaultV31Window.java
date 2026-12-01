package com.smartvault.v3;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.SecretKey;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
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
import javax.swing.KeyStroke;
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
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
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
 * SmartVault v3.1.0 Desktop GUI.
 * <p>
 * Combines Pre-HMAC External Pepper + Argon2id (64 MiB, t=3), CMT-4 style key-committing
 * slot AEAD ({@link KeyCommittingAead}), encrypted fixed-size metadata manifest
 * ({@link VaultStorageV31}), forward-secure hash-chained audit logging
 * ({@link ForwardSecureAuditLog}, verifiable via hidden {@code Ctrl+Shift+V} shortcut),
 * and stealth arithmetic DTE sessions with zero visible deception indicators.
 */
public class SmartVaultV31Window extends JFrame {

    private final VaultStorageV31 storage = new VaultStorageV31();
    private final CredentialTweakAnalyzer analyzer = new CredentialTweakAnalyzer();
    private final boolean stealthModeEnabled;

    private VaultStorageV31.VaultHeaderV31 header = new VaultStorageV31.VaultHeaderV31();
    private boolean headerInitialized = false;
    private byte[] unlockedMasterSeed = null;
    private SecretKey unlockedCoreKek = null;
    private VaultStorageV31.VaultManifest unlockedManifest = null;

    private boolean simulatedSessionActive = false;
    private List<Path> sessionDisplayFiles = new ArrayList<>();
    private byte[] appPepper = new byte[0];
    private final List<String> attemptHistory = new ArrayList<>();
    private volatile boolean busy = false;

    // --- UI COMPONENTS (Strictly stealth: zero deception keywords anywhere in GUI) ---
    private final JLabel stateBadgeLabel = new JLabel("LOCKED");
    private final JLabel statusLabel = new JLabel("Shield 0 | Attempts: 0/" + VaultStorageV31.MAX_ATTEMPTS);

    private final DefaultListModel<String> guardedFilesModel = new DefaultListModel<>();
    private final JList<String> guardedFilesList = new JList<>(guardedFilesModel);
    private final TitledBorder guardedBorder = BorderFactory.createTitledBorder("Guarded Files (LOCKED)");

    private final JButton addFilesBtn = new JButton("Add Files...");
    private final JButton removeFilesBtn = new JButton("Remove Selected");

    private final JTextArea logArea = new JTextArea(16, 62);

    private final JPasswordField guessField = new JPasswordField(18);
    private final JButton unlockBtn = new JButton("Unlock");
    private final JButton reLockBtn = new JButton("Re-Lock");
    private final JButton changePassBtn = new JButton("Change Password...");
    private final JButton recoveryBtn = new JButton("Recover Suffix...");
    private final JButton resetHardLockBtn = new JButton("Reset Hard-Locked Vault");
    private final JButton initVaultBtn = new JButton("Initialize Vault...");

    public SmartVaultV31Window() {
        super("SmartVault v3.1 (Argon2id + CMT-4 AEAD + Encrypted Manifest)");
        String envMode = System.getenv("SMARTVAULT_STEALTH_MODE");
        this.stealthModeEnabled = (envMode == null || !envMode.equalsIgnoreCase("false"));
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);

        buildUi();
        wireEvents();
        registerHiddenAuditShortcut();
        refreshUiState();

        pack();
        setMinimumSize(new Dimension(920, 570));
        setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default Swing L&F
        }

        SwingUtilities.invokeLater(() -> {
            SmartVaultV31Window window = new SmartVaultV31Window();
            try {
                window.storage.ensureDirectories();
                window.appPepper = window.storage.loadOrInitExternalPepper(window::log);
                window.analyzer.loadOrTrain();

                if (window.storage.headerExists()) {
                    window.header = window.storage.loadHeader();
                    window.headerInitialized = true;
                    window.syncGuardedFilesList();
                    window.refreshUiState();
                    window.log("Loaded existing V3.1 Vault from " + window.storage.getHeaderFile());
                    window.log("Protecting " + window.header.slotCount + " encrypted slot(s).\n");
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
                        "SmartVault v3.1.0 Startup Error: " + ex.getMessage(),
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
        filesScroll.setPreferredSize(new Dimension(340, 320));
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

    private void registerHiddenAuditShortcut() {
        KeyStroke ctrlShiftV = KeyStroke.getKeyStroke(
                KeyEvent.VK_V, InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK);
        getRootPane().getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW).put(ctrlShiftV, "verifyAuditChain");
        getRootPane().getActionMap().put("verifyAuditChain", new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent e) {
                handleVerifyAuditChain();
            }
        });
    }

    private void handleVerifyAuditChain() {
        if (!headerInitialized || header.auditGenesisHash == null || header.auditGenesisHash.length != 32) {
            JOptionPane.showMessageDialog(this,
                    "No initialized V3.1 vault audit anchor found.",
                    "Audit Log Verification",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        ForwardSecureAuditLog.VerificationResult result = ForwardSecureAuditLog.verifyChain(
                storage.getAuditLogFile(), header.auditGenesisHash);

        String message = String.format(
                "Chain Status: %s%nEntries Verified: %d%nLatest Entry Hash: %s%n%nDetails: %s",
                result.status(),
                result.entriesVerified(),
                result.latestHashHex(),
                result.detail());

        JOptionPane.showMessageDialog(
                this,
                message,
                "Audit Log Integrity Verification",
                result.intact() ? JOptionPane.INFORMATION_MESSAGE : JOptionPane.ERROR_MESSAGE);
    }

    private boolean isRealUnlocked() {
        return headerInitialized
                && !header.hardLocked
                && unlockedMasterSeed != null
                && unlockedCoreKek != null
                && unlockedManifest != null
                && !simulatedSessionActive;
    }

    private boolean isUiUnlocked() {
        return isRealUnlocked() || simulatedSessionActive;
    }

    private String getVaultStateText() {
        if (!headerInitialized) {
            return "NOT INITIALIZED";
        }
        if (simulatedSessionActive) {
            return "UNLOCKED";
        }
        if (header.hardLocked) {
            return "HARD LOCKED";
        }
        return (unlockedManifest != null) ? "UNLOCKED" : "LOCKED";
    }

    private void syncGuardedFilesList() {
        guardedFilesModel.clear();
        if (simulatedSessionActive) {
            for (int i = 0; i < sessionDisplayFiles.size(); i++) {
                guardedFilesModel.addElement("[" + i + "] " + sessionDisplayFiles.get(i).toAbsolutePath());
            }
        } else if (unlockedManifest != null) {
            List<Path> files = unlockedManifest.targetPlainFiles();
            for (int i = 0; i < files.size(); i++) {
                guardedFilesModel.addElement("[" + i + "] " + files.get(i).toAbsolutePath());
            }
        } else if (headerInitialized) {
            // Encrypted manifest stays concealed while vault is locked
            for (int i = 0; i < header.slotCount; i++) {
                guardedFilesModel.addElement("[" + i + "] Protected Vault Slot #" + i);
            }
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

        int shownShield = simulatedSessionActive ? 0 : header.shieldLevel;
        int shownAttempts = simulatedSessionActive ? 0 : header.failedAttempts;
        int shownCount = simulatedSessionActive
                ? sessionDisplayFiles.size()
                : (unlockedManifest != null ? unlockedManifest.targetPlainFiles().size() : header.slotCount);

        statusLabel.setText(String.format(
                "Shield %d | Attempts: %d/%d | Slots: %d | Argon2id 64 MiB%s",
                shownShield,
                shownAttempts,
                VaultStorageV31.MAX_ATTEMPTS,
                shownCount,
                busy ? " | Working..." : ""));

        boolean uiUnlocked = isUiUnlocked();
        boolean locked = headerInitialized && !header.hardLocked && !uiUnlocked;

        guessField.setEnabled(!busy && locked);
        unlockBtn.setEnabled(!busy && locked);
        reLockBtn.setEnabled(!busy && uiUnlocked);
        changePassBtn.setEnabled(!busy && uiUnlocked);
        addFilesBtn.setEnabled(!busy && uiUnlocked);
        removeFilesBtn.setEnabled(!busy && uiUnlocked && !guardedFilesList.isSelectionEmpty());
        recoveryBtn.setEnabled(!busy && locked && header.shieldLevel > 0);
        resetHardLockBtn.setEnabled(!busy && !simulatedSessionActive && headerInitialized && header.hardLocked);
        initVaultBtn.setEnabled(!busy && !headerInitialized);
    }

    private boolean runInitialSetup(boolean exitingIfCanceled) {
        if (busy) {
            return false;
        }
        JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
        chooser.setMultiSelectionEnabled(true);
        chooser.setDialogTitle("Select File(s) to Protect in SmartVault v3.1");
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

        char[] basePass = promptConfirmedPassword(
                "V3.1 Setup (Step 1/2: Vault Password)",
                "Set Vault Base Password (min 4 chars):",
                4);
        if (basePass == null) {
            return false;
        }

        char[] recoveryPass;
        while (true) {
            recoveryPass = promptConfirmedPassword(
                    "V3.1 Setup (Step 2/2: Recovery Passphrase)",
                    "Set Recovery Passphrase for owner_private_key_v31.svkey (min 8 chars):",
                    EncryptedKeyStore.MIN_RECOVERY_PASSPHRASE_LEN);
            if (recoveryPass == null) {
                VaultStorage.wipe(basePass);
                return false;
            }
            if (Arrays.equals(basePass, recoveryPass)) {
                int reuse = JOptionPane.showConfirmDialog(this,
                        "Your Recovery Passphrase is identical to your Vault Base Password.\n"
                                + "Using a distinct Recovery Passphrase is strongly recommended.\n\n"
                                + "Choose a different Recovery Passphrase?",
                        "Identical Passphrase Warning",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.WARNING_MESSAGE);
                if (reuse == JOptionPane.YES_OPTION) {
                    VaultStorage.wipe(recoveryPass);
                    continue;
                }
            }
            break;
        }

        final char[] finalRecoveryPass = recoveryPass;
        busy = true;
        refreshUiState();
        new Thread(() -> {
            try {
                initializeVault(selectedPaths, basePass, finalRecoveryPass);
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Vault Initialization Error: " + ex.getMessage(),
                        "Error", JOptionPane.ERROR_MESSAGE));
                log("Vault Initialization Error: " + ex.getMessage());
            } finally {
                VaultStorage.wipe(basePass);
                VaultStorage.wipe(finalRecoveryPass);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    syncGuardedFilesList();
                    refreshUiState();
                });
            }
        }, "SmartVaultV31-Init").start();
        return true;
    }

    private void initializeVault(
            List<Path> selectedFiles,
            char[] basePass,
            char[] recoveryPass
    ) throws Exception {
        VaultStorageV31.VaultHeaderV31 freshHeader = new VaultStorageV31.VaultHeaderV31();
        VaultStorage.fillRandomBytes(freshHeader.vaultSalt);
        VaultStorage.fillRandomBytes(freshHeader.bloomHmacKey);
        freshHeader.slotCount = selectedFiles.size();
        freshHeader.auditGenesisHash = ForwardSecureAuditLog.computeGenesisHash(freshHeader.vaultSalt);

        byte[] masterSeed = new byte[VaultStorageV31.SEED_BYTES];
        VaultStorage.fillRandomBytes(masterSeed);
        SecretKey baseKek = null;
        KeyPair ownerKp = null;
        byte[] ownerPrivBytes = null;

        try {
            List<Long> plainSizes = new ArrayList<>(selectedFiles.size());
            List<byte[]> slotCommitments = new ArrayList<>(selectedFiles.size());
            for (int i = 0; i < selectedFiles.size(); i++) {
                Path p = selectedFiles.get(i);
                byte[] plain = Files.readAllBytes(p);
                plainSizes.add((long) plain.length);
                try {
                    slotCommitments.add(
                            storage.sealAndWriteSlot(masterSeed, i, p, plain, this::log));
                } finally {
                    VaultStorage.wipe(plain);
                }
                Files.deleteIfExists(p);
            }

            byte[] batchCmt = KeyCommittingAead.computeBatchCommitment(slotCommitments);
            for (byte[] c : slotCommitments) {
                VaultStorage.wipe(c);
            }
            VaultStorageV31.VaultManifest manifest =
                    new VaultStorageV31.VaultManifest(selectedFiles, plainSizes, batchCmt);

            long t0 = System.currentTimeMillis();
            baseKek = VaultStorageV3.deriveCoreKekWithPepper(basePass, freshHeader.vaultSalt, appPepper);
            long kdfMs = System.currentTimeMillis() - t0;

            freshHeader.ctrHoneyEnvelope = VaultStorageV3.wrapCtrEnvelope(masterSeed, baseKek);
            freshHeader.encryptedManifest = VaultStorageV31.wrapManifest(manifest, baseKek);
            freshHeader.dekCommitment = VaultStorageV3.computeSeedCommitment(masterSeed, appPepper);
            freshHeader.passwordBloomFilter =
                    VaultStorage.computeBloomFilter(basePass, freshHeader.bloomHmacKey);

            ownerKp = VaultStorage.generateX25519KeyPair();
            freshHeader.ownerPublicKeyBytes = ownerKp.getPublic().getEncoded();
            ownerPrivBytes = ownerKp.getPrivate().getEncoded();
            storage.saveOwnerEncryptedKey(ownerPrivBytes, recoveryPass, this::log);

            ForwardSecureAuditLog.initChainKey(storage.getAuditKeyFile(), this::log);
            storage.saveHeader(freshHeader, this::log);

            this.header = freshHeader;
            this.headerInitialized = true;
            VaultStorage.wipe(this.unlockedMasterSeed);
            this.unlockedMasterSeed = null;
            VaultStorage.tryDestroy(this.unlockedCoreKek);
            this.unlockedCoreKek = null;
            this.unlockedManifest = null;
            this.simulatedSessionActive = false;
            this.sessionDisplayFiles.clear();
            this.attemptHistory.clear();

            log(String.format("V3.1 Vault armed! Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                    Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfMs));
            log("Header stored at: " + storage.getHeaderFile());
            log("Guarding " + selectedFiles.size() + " key-committed slot(s).");
            log("Encrypted Owner X25519 Key stored at: " + storage.getOwnerKeyFile() + "\n");
        } finally {
            VaultStorage.wipe(masterSeed);
            VaultStorage.wipe(ownerPrivBytes);
            VaultStorage.tryDestroy(baseKek);
            if (ownerKp != null) {
                VaultStorage.tryDestroy(ownerKp.getPrivate());
            }
        }
    }

    private void handleAttempt() {
        if (busy || !headerInitialized || isUiUnlocked()) {
            return;
        }
        if (header.hardLocked) {
            log("[LOCKED] V3.1 Vault is shredded. Click 'Reset Hard-Locked Vault' to start over.");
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
                    syncGuardedFilesList();
                    refreshUiState();
                    if (headerInitialized && !header.hardLocked && !isUiUnlocked()) {
                        guessField.requestFocusInWindow();
                    }
                });
            }
        }, "SmartVaultV31-Unlock").start();
    }

    private void processGuess(char[] guess) throws Exception {
        long tStart = System.currentTimeMillis();
        VaultStorageV31.UnwrappedState unwrapped =
                VaultStorageV31.unwrapVault(header, guess, appPepper);
        long kdfTime = System.currentTimeMillis() - tStart;

        try {
            if (VaultStorageV31.verifyMasterSeed(unwrapped.candidateSeed(), header, appPepper)) {
                VaultStorageV31.VaultManifest manifest =
                        VaultStorageV31.parseManifest(unwrapped.candidateManifestBytes());
                storage.verifyBatchCommitments(manifest);
                storage.cleanupSessionFiles();

                for (int i = 0; i < manifest.targetPlainFiles().size(); i++) {
                    Path target = manifest.targetPlainFiles().get(i);
                    Path parent = target.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] plain = storage.readAndVerifySlot(
                            unwrapped.candidateSeed(), i, target);
                    try {
                        Files.write(target, plain);
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                }

                char[] basePart = (header.shieldLevel > 0 && guess.length > header.shieldLevel)
                        ? Arrays.copyOfRange(guess, 0, guess.length - header.shieldLevel)
                        : Arrays.copyOf(guess, guess.length);
                SecretKey freshCoreKek = null;
                try {
                    freshCoreKek = VaultStorageV3.deriveCoreKekWithPepper(
                            basePart, header.vaultSalt, appPepper);
                    byte[] newEnvelope = VaultStorageV3.wrapCtrEnvelope(
                            unwrapped.candidateSeed(), freshCoreKek);
                    byte[] newManifestBlob = VaultStorageV31.wrapManifest(manifest, freshCoreKek);
                    VaultStorage.wipe(header.ctrHoneyEnvelope);
                    VaultStorage.wipe(header.encryptedManifest);
                    header.ctrHoneyEnvelope = newEnvelope;
                    header.encryptedManifest = newManifestBlob;
                } finally {
                    VaultStorage.wipe(basePart);
                }

                header.failedAttempts = 0;
                header.shieldLevel = 0;
                header.challengePubKeys.clear();
                storage.saveHeader(header, this::log);

                long totalMs = System.currentTimeMillis() - tStart;
                VaultStorage.wipe(this.unlockedMasterSeed);
                VaultStorage.tryDestroy(this.unlockedCoreKek);
                this.unlockedMasterSeed = Arrays.copyOf(
                        unwrapped.candidateSeed(), unwrapped.candidateSeed().length);
                this.unlockedCoreKek = freshCoreKek;
                this.unlockedManifest = manifest;
                this.simulatedSessionActive = false;
                this.sessionDisplayFiles.clear();
                this.attemptHistory.clear();

                log(String.format("Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfTime));
                log("[ACCESS GRANTED in " + totalMs + " ms] Restored "
                        + manifest.targetPlainFiles().size() + " file(s) & reset Shield to 0.\n");
                return;
            }

            // Wrong password path
            header.failedAttempts++;
            attemptHistory.add(new String(guess));

            double directSim = VaultStorage.bloomSimilarity(
                    header.passwordBloomFilter, guess, header.bloomHmacKey);
            CredentialTweakAnalyzer.TweakReport report = analyzer.evaluateSequence(attemptHistory);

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

            boolean crackerBehavior = report.behaviorLabel().equals("AUTOMATED_CRACKER");
            boolean tweakingBehavior = report.behaviorLabel().equals("CREDENTIAL_TWEAKING");
            boolean triggerStealthSession = stealthModeEnabled
                    && (crackerBehavior || (header.failedAttempts >= 3 && tweakingBehavior))
                    && header.failedAttempts < VaultStorageV31.MAX_ATTEMPTS
                    && storage.areAllRealSlotsIntact(header);

            if (triggerStealthSession) {
                VaultStorageV31.ratchetCtrShieldLayer(header, appPepper);
                storage.saveHeader(header, null);

                List<Path> sessionPaths = storage.materializeHoneySession(
                        header,
                        unwrapped,
                        report.behaviorLabel(),
                        guess,
                        true
                );

                this.simulatedSessionActive = true;
                this.sessionDisplayFiles = sessionPaths;
                VaultStorage.wipe(this.unlockedMasterSeed);
                this.unlockedMasterSeed = null;
                VaultStorage.tryDestroy(this.unlockedCoreKek);
                this.unlockedCoreKek = null;
                this.unlockedManifest = null;

                // Identical UI output format to a genuine unlock
                log(String.format("Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfTime));
                log("[ACCESS GRANTED in " + kdfTime + " ms] Restored "
                        + sessionPaths.size() + " file(s) & reset Shield to 0.\n");
                return;
            }

            log(String.format("[WRONG - Core Argon2id (%d MiB, t=%d) + Pepper took %d ms] Attempt %d/%d",
                    Argon2idKdf.DEFAULT_MEMORY_KIB / 1024,
                    Argon2idKdf.DEFAULT_ITERATIONS,
                    kdfTime,
                    header.failedAttempts,
                    VaultStorageV31.MAX_ATTEMPTS));

            if (header.failedAttempts >= VaultStorageV31.MAX_ATTEMPTS) {
                header.hardLocked = true;
                VaultStorage.wipe(header.ctrHoneyEnvelope);
                VaultStorage.wipe(header.encryptedManifest);
                VaultStorage.wipe(header.dekCommitment);
                header.ctrHoneyEnvelope = new byte[0];
                header.encryptedManifest = new byte[0];
                header.dekCommitment = new byte[0];
                storage.saveHeader(header, this::log);
                log("[HARD LOCKOUT] Master key material cryptographically shredded!\n");
                return;
            }

            log(String.format("  Classifier: [%s] | 5-GramLogP: %.2f | ProbOrder: %.0f%% | Tweaks: %d | SW-Dups: %d",
                    report.behaviorLabel(), report.avgLogLikelihood(),
                    report.monotonicityRate() * 100, report.structuralTweaks(), report.swDuplicateHits()));
            log(String.format("  Direct Bloom: %.0f%% | Predicted Next: %s (Max Sim: %.0f%%)",
                    directSim * 100, report.predictedNext(), maxPredSim * 100));

            boolean ratchetThreat = crackerBehavior
                    || (tweakingBehavior && (directSim >= 0.45 || maxPredSim >= 0.55 || report.structuralTweaks() >= 2))
                    || (directSim >= 0.72);

            if (ratchetThreat) {
                log("  >> ACTION: Evasive HKDF+ECDH Ratchet triggered (" + report.behaviorLabel() + ")!");
                if (!closestPred.isEmpty() && maxPredSim >= 0.60) {
                    log("  >> Blocked predicted trajectory toward: '" + closestPred + "'");
                }
                VaultStorageV31.ratchetCtrShieldLayer(header, appPepper);
                storage.saveHeader(header, this::log);
                log("  >> Shifted to Shield Level " + header.shieldLevel + " via RFC 5869 HKDF-SHA256.\n");
            } else {
                storage.saveHeader(header, this::log);
                log("  >> ACTION: Classified as tolerable mistype / low risk. Password unchanged.\n");
            }
        } finally {
            unwrapped.wipe();
        }
    }

    private void handleReLock() {
        if (!isUiUnlocked() || busy) {
            return;
        }
        try {
            if (simulatedSessionActive) {
                storage.cleanupSessionFiles();
                simulatedSessionActive = false;
                sessionDisplayFiles.clear();
                attemptHistory.clear();
                syncGuardedFilesList();
                refreshUiState();
                log("[RE-LOCKED] Files re-encrypted into " + storage.getVaultDir() + "\n");
                return;
            }
            reLockVault();
            syncGuardedFilesList();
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
        if (!isRealUnlocked()) {
            return;
        }
        List<Path> files = unlockedManifest.targetPlainFiles();
        List<Long> updatedSizes = new ArrayList<>(files.size());
        List<byte[]> commitments = new ArrayList<>(files.size());

        for (int i = 0; i < files.size(); i++) {
            Path p = files.get(i);
            if (Files.exists(p)) {
                byte[] plain = Files.readAllBytes(p);
                updatedSizes.add((long) plain.length);
                try {
                    commitments.add(
                            storage.sealAndWriteSlot(unlockedMasterSeed, i, p, plain, this::log));
                } finally {
                    VaultStorage.wipe(plain);
                }
                Files.deleteIfExists(p);
            } else if (Files.exists(storage.getSlotPath(i))) {
                long existingSize = (i < unlockedManifest.targetPlainSizes().size())
                        ? unlockedManifest.targetPlainSizes().get(i)
                        : KeyCommittingAead.plaintextSizeFromSlotSize(Files.size(storage.getSlotPath(i)));
                updatedSizes.add(existingSize);
                commitments.add(KeyCommittingAead.extractSlotCommitment(
                        Files.readAllBytes(storage.getSlotPath(i))));
            } else {
                throw new IllegalStateException("Plaintext and encrypted slot missing for: " + p);
            }
        }

        byte[] batchCmt = KeyCommittingAead.computeBatchCommitment(commitments);
        for (byte[] c : commitments) {
            VaultStorage.wipe(c);
        }
        VaultStorageV31.VaultManifest refreshedManifest =
                new VaultStorageV31.VaultManifest(new ArrayList<>(files), updatedSizes, batchCmt);
        byte[] wrappedMan = VaultStorageV31.wrapManifest(refreshedManifest, unlockedCoreKek);
        VaultStorage.wipe(header.encryptedManifest);
        header.encryptedManifest = wrappedMan;
        header.slotCount = files.size();

        storage.saveHeader(header, this::log);

        VaultStorage.wipe(unlockedMasterSeed);
        unlockedMasterSeed = null;
        VaultStorage.tryDestroy(unlockedCoreKek);
        unlockedCoreKek = null;
        unlockedManifest = null;
    }

    private void handleAddFiles() {
        if (!isUiUnlocked() || busy) {
            return;
        }
        if (simulatedSessionActive) {
            JOptionPane.showMessageDialog(this,
                    "Session is read-only. Re-lock and re-authenticate to modify vault entries.",
                    "Read-Only Session", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser(System.getProperty("user.home"));
        chooser.setMultiSelectionEnabled(true);
        chooser.setDialogTitle("Add File(s) to Guarded Vault");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        List<Path> files = new ArrayList<>(unlockedManifest.targetPlainFiles());
        List<Long> sizes = new ArrayList<>(unlockedManifest.targetPlainSizes());
        Set<Path> existing = new HashSet<>();
        for (Path p : files) {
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
                int newSlotIdx = files.size();
                byte[] plain = Files.readAllBytes(p);
                long plainLen = plain.length;
                try {
                    storage.sealAndWriteSlot(unlockedMasterSeed, newSlotIdx, p, plain, this::log);
                } finally {
                    VaultStorage.wipe(plain);
                }
                files.add(p);
                sizes.add(plainLen);
                addedCount++;
                log("[ADDED] Slot " + newSlotIdx + ": " + p);
            }

            if (addedCount > 0) {
                persistManifestAfterEdit(files, sizes);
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
        if (!isUiUnlocked() || busy) {
            return;
        }
        if (simulatedSessionActive) {
            JOptionPane.showMessageDialog(this,
                    "Session is read-only. Re-lock and re-authenticate to remove vault entries.",
                    "Read-Only Session", JOptionPane.INFORMATION_MESSAGE);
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

        List<Path> currentFiles = unlockedManifest.targetPlainFiles();
        List<Long> currentSizes = unlockedManifest.targetPlainSizes();
        int oldCount = currentFiles.size();
        List<Path> remainingFiles = new ArrayList<>();
        List<Long> remainingSizes = new ArrayList<>();
        List<Integer> oldIndices = new ArrayList<>();

        for (int i = 0; i < oldCount; i++) {
            if (!removeSet.contains(i)) {
                remainingFiles.add(currentFiles.get(i));
                long sz = (i < currentSizes.size()) ? currentSizes.get(i) : 0L;
                remainingSizes.add(sz);
                oldIndices.add(i);
            }
        }

        try {
            for (int idx : selectedIndices) {
                Path removedPath = currentFiles.get(idx);
                if (!Files.exists(removedPath) && Files.exists(storage.getSlotPath(idx))) {
                    Path parent = removedPath.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] plain = storage.readAndVerifySlot(unlockedMasterSeed, idx, removedPath);
                    try {
                        Files.write(removedPath, plain);
                    } finally {
                        VaultStorage.wipe(plain);
                    }
                }
                log("[REMOVED] Left plaintext on disk: " + removedPath);
            }

            // Re-seal surviving slots at compacted indices (required since slotIndex is AAD-bound)
            for (int newIdx = 0; newIdx < remainingFiles.size(); newIdx++) {
                Path p = remainingFiles.get(newIdx);
                int oldIdx = oldIndices.get(newIdx);
                byte[] plain;
                if (Files.exists(p)) {
                    plain = Files.readAllBytes(p);
                    remainingSizes.set(newIdx, (long) plain.length);
                } else {
                    plain = storage.readAndVerifySlot(unlockedMasterSeed, oldIdx, p);
                }
                try {
                    storage.sealAndWriteSlot(unlockedMasterSeed, newIdx, p, plain, this::log);
                } finally {
                    VaultStorage.wipe(plain);
                }
            }

            for (int k = remainingFiles.size(); k < oldCount; k++) {
                storage.deleteSlot(k);
            }

            persistManifestAfterEdit(remainingFiles, remainingSizes);
            syncGuardedFilesList();
            refreshUiState();
            log("[COMPACTED] Vault now guards " + remainingFiles.size() + " slot(s).\n");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to remove selected file(s): " + ex.getMessage(),
                    "Remove Files Error", JOptionPane.ERROR_MESSAGE);
            log("Remove Files Error: " + ex.getMessage());
        }
    }

    private void persistManifestAfterEdit(List<Path> files, List<Long> sizes) throws Exception {
        List<byte[]> commitments = new ArrayList<>(files.size());
        for (int i = 0; i < files.size(); i++) {
            byte[] env = Files.readAllBytes(storage.getSlotPath(i));
            try {
                commitments.add(KeyCommittingAead.extractSlotCommitment(env));
            } finally {
                VaultStorage.wipe(env);
            }
        }
        byte[] batchCmt = KeyCommittingAead.computeBatchCommitment(commitments);
        for (byte[] c : commitments) {
            VaultStorage.wipe(c);
        }

        VaultStorageV31.VaultManifest nextManifest =
                new VaultStorageV31.VaultManifest(files, sizes, batchCmt);
        byte[] newManBlob = VaultStorageV31.wrapManifest(nextManifest, unlockedCoreKek);
        VaultStorage.wipe(header.encryptedManifest);
        header.encryptedManifest = newManBlob;
        header.slotCount = files.size();
        storage.saveHeader(header, this::log);
        this.unlockedManifest = nextManifest;
    }

    private void handleChangePassword() {
        if (!isUiUnlocked() || busy) {
            return;
        }
        if (simulatedSessionActive) {
            JOptionPane.showMessageDialog(this,
                    "Master key rotation requires fresh authentication. Please Re-Lock and unlock again.",
                    "Authentication Required", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        char[] newPass = promptConfirmedPassword(
                "Change Base Password",
                "New Base Password (min 4 chars):",
                4);
        if (newPass == null) {
            return;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            SecretKey newKek = null;
            try {
                long t0 = System.currentTimeMillis();
                newKek = VaultStorageV3.deriveCoreKekWithPepper(newPass, header.vaultSalt, appPepper);
                byte[] newEnvelope = VaultStorageV3.wrapCtrEnvelope(unlockedMasterSeed, newKek);
                byte[] newManBlob = VaultStorageV31.wrapManifest(unlockedManifest, newKek);

                VaultStorage.wipe(header.ctrHoneyEnvelope);
                VaultStorage.wipe(header.encryptedManifest);
                header.ctrHoneyEnvelope = newEnvelope;
                header.encryptedManifest = newManBlob;
                header.passwordBloomFilter =
                        VaultStorage.computeBloomFilter(newPass, header.bloomHmacKey);
                header.shieldLevel = 0;
                header.failedAttempts = 0;
                header.challengePubKeys.clear();
                attemptHistory.clear();

                storage.saveHeader(header, this::log);
                VaultStorage.tryDestroy(this.unlockedCoreKek);
                this.unlockedCoreKek = newKek;
                newKek = null;

                long elapsed = System.currentTimeMillis() - t0;
                log(String.format("Core Argon2id (%d MiB, t=%d) + Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, elapsed));
                log("[PASSWORD CHANGED] Re-wrapped key & manifest envelopes, updated Bloom filter, and reset Shield to 0.\n");
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Failed to change password: " + ex.getMessage(),
                        "Change Password Error", JOptionPane.ERROR_MESSAGE));
                log("Change Password Error: " + ex.getMessage());
            } finally {
                VaultStorage.wipe(newPass);
                VaultStorage.tryDestroy(newKek);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    refreshUiState();
                });
            }
        }, "SmartVaultV31-ChangePass").start();
    }

    private void handleRecovery() {
        if (!headerInitialized || header.hardLocked || isUiUnlocked() || header.shieldLevel <= 0) {
            return;
        }
        VaultStorageV31.CompatRecoveryContext compat = null;
        try {
            compat = storage.prepareCompatRecovery(header);
            RecoveryDialogV3 dialog = new RecoveryDialogV3(this, compat.compatStorage());
            dialog.setVisible(true);
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to open Recovery Dialog: " + ex.getMessage(),
                    "Recovery Error", JOptionPane.ERROR_MESSAGE);
            log("Recovery Dialog Error: " + ex.getMessage());
        } finally {
            if (compat != null) {
                compat.cleanup();
            }
        }
    }

    private void handleResetHardLockedVault() {
        if (!headerInitialized || !header.hardLocked || simulatedSessionActive || busy) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(this,
                "This vault is HARD LOCKED and its key material has been cryptographically shredded.\n"
                        + "Deleting vault_v31.header and all encrypted .vault slots cannot be undone.\n\n"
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
            attemptHistory.clear();
            VaultStorage.wipe(unlockedMasterSeed);
            unlockedMasterSeed = null;
            VaultStorage.tryDestroy(unlockedCoreKek);
            unlockedCoreKek = null;
            unlockedManifest = null;
            headerInitialized = false;
            syncGuardedFilesList();
            refreshUiState();
            log("[RESET] Deleted hard-locked V3.1 vault header and encrypted slots.\n");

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

        if (simulatedSessionActive) {
            try {
                storage.cleanupSessionFiles();
            } catch (Exception ignored) {
                // Best-effort cleanup of session artifacts
            }
            simulatedSessionActive = false;
            sessionDisplayFiles.clear();
        } else if (isRealUnlocked()) {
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
        VaultStorage.wipe(unlockedMasterSeed);
        unlockedMasterSeed = null;
        VaultStorage.tryDestroy(unlockedCoreKek);
        unlockedCoreKek = null;
        unlockedManifest = null;
        header.clearSensitiveState();
        dispose();
        System.exit(0);
    }

    private char[] promptConfirmedPassword(String title, String promptText, int minLen) {
        while (true) {
            JPasswordField p1 = new JPasswordField(22);
            JPasswordField p2 = new JPasswordField(22);
            char echo = p1.getEchoChar();
            JCheckBox show = new JCheckBox("Show input");
            show.addActionListener(e -> {
                char c = show.isSelected() ? (char) 0 : echo;
                p1.setEchoChar(c);
                p2.setEchoChar(c);
            });

            JPanel panel = new JPanel(new GridLayout(0, 1, 4, 4));
            panel.add(new JLabel(promptText));
            panel.add(p1);
            panel.add(new JLabel("Confirm:"));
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

            if (trimmed1.length < minLen) {
                VaultStorage.wipe(trimmed1);
                VaultStorage.wipe(trimmed2);
                JOptionPane.showMessageDialog(this,
                        "Must be at least " + minLen + " characters.",
                        "Too Short", JOptionPane.WARNING_MESSAGE);
                continue;
            }

            if (!Arrays.equals(trimmed1, trimmed2)) {
                VaultStorage.wipe(trimmed1);
                VaultStorage.wipe(trimmed2);
                JOptionPane.showMessageDialog(this,
                        "Entries do not match. Please try again.",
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
