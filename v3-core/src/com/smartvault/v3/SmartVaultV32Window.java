package com.smartvault.v3;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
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
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.border.TitledBorder;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * SmartVault v3.2.0 Desktop GUI.
 * <p>
 * Combines Shamir (2, 3) threshold pepper sharing ({@link ShamirThresholdPepper}),
 * dual fixed-size CTR workspaces ({@link DuressVaultStorageV32}), CMT-4 key-committing
 * {@code SV31SLOT} encryption ({@link KeyCommittingAead}), encrypted {@code .svkey}
 * recovery ({@link RecoveryDialogV32}), forward-secure audit logging
 * ({@link ForwardSecureAuditLog}, verifiable via {@code Ctrl+Shift+V}), and stealth UI.
 */
public class SmartVaultV32Window extends JFrame {

    private final DuressVaultStorageV32 storage = new DuressVaultStorageV32();
    private final CredentialTweakAnalyzer analyzer = new CredentialTweakAnalyzer();
    private final boolean stealthModeEnabled;

    private DuressVaultStorageV32.VaultHeaderV32 header = new DuressVaultStorageV32.VaultHeaderV32();
    private boolean headerInitialized = false;

    private DuressVaultStorageV32.UnlockResult activeSession = null;
    private DuressVaultStorageV32.WorkspaceManifest unlockedManifest = null;
    private boolean simulatedSessionActive = false;
    private List<Path> sessionDisplayFiles = new ArrayList<>();
    private final List<String> attemptHistory = new ArrayList<>();
    private volatile boolean busy = false;

    // --- UI COMPONENTS (Strictly stealth: zero forbidden terms anywhere in visible text) ---
    private final JLabel stateBadgeLabel = new JLabel("LOCKED");
    private final JLabel statusLabel = new JLabel("Shield 0 | Attempts: 0/" + DuressVaultStorageV32.MAX_ATTEMPTS);

    private final DefaultListModel<String> guardedFilesModel = new DefaultListModel<>();
    private final JList<String> guardedFilesList = new JList<>(guardedFilesModel);
    private final TitledBorder guardedBorder = BorderFactory.createTitledBorder("Guarded Files (LOCKED)");

    private final JButton addFilesBtn = new JButton("Add Files...");
    private final JButton removeFilesBtn = new JButton("Remove Selected");

    private final JTextArea logArea = new JTextArea(16, 62);

    private final JPasswordField guessField = new JPasswordField(16);
    private final JTextField shareTokenField = new JTextField(26);
    private final JButton browseShareBtn = new JButton("Browse Share 2...");

    private final JButton unlockBtn = new JButton("Unlock");
    private final JButton reLockBtn = new JButton("Re-Lock");
    private final JButton changePassBtn = new JButton("Change Password...");
    private final JButton recoveryBtn = new JButton("Recover Suffix...");
    private final JButton resetHardLockBtn = new JButton("Reset Hard-Locked Vault");
    private final JButton initVaultBtn = new JButton("Initialize Vault...");

    public SmartVaultV32Window() {
        super("SmartVault v3.2 (Threshold Pepper + Dual Workspace + CMT-4 AEAD)");
        String envMode = System.getenv("SMARTVAULT_STEALTH_MODE");
        this.stealthModeEnabled = (envMode == null || !envMode.equalsIgnoreCase("false"));
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);

        buildUi();
        wireEvents();
        registerHiddenAuditShortcut();
        refreshUiState();

        pack();
        setMinimumSize(new Dimension(960, 590));
        setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default Swing L&F
        }

        SwingUtilities.invokeLater(() -> {
            SmartVaultV32Window window = new SmartVaultV32Window();
            try {
                window.storage.ensureDirectories();
                window.analyzer.loadOrTrain();

                if (window.storage.headerExists()) {
                    window.header = window.storage.loadHeader();
                    window.headerInitialized = true;
                    window.shareTokenField.setText(
                            window.storage.loadShare2PathConfig().toAbsolutePath().toString());
                    window.syncGuardedFilesList();
                    window.refreshUiState();
                    window.log("Loaded existing V3.2 Vault from " + window.storage.getHeaderFile());
                    window.log("Share 1 loaded locally; provide Share 2 (.svp) or Share 3 (SV32-S3-...) to unlock.\n");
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
                        "SmartVault v3.2.0 Startup Error: " + ex.getMessage(),
                        "Startup Error", JOptionPane.ERROR_MESSAGE);
                window.dispose();
            }
        });
    }

    private static JFileChooser createFileChooser(File startDir) {
        JFileChooser chooser = new JFileChooser(startDir);
        chooser.setFileHidingEnabled(false);
        return chooser;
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

        JPanel row1 = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        row1.add(new JLabel("Password:"));
        row1.add(guessField);
        row1.add(new JLabel("Share 2 / Share 3:"));
        shareTokenField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        shareTokenField.setToolTipText("Path to Share 2 (.svp) file or paste Recovery Share 3 (SV32-S3-...)");
        row1.add(shareTokenField);
        row1.add(browseShareBtn);
        row1.add(unlockBtn);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        row2.add(reLockBtn);
        row2.add(changePassBtn);
        row2.add(recoveryBtn);
        row2.add(resetHardLockBtn);
        row2.add(initVaultBtn);

        bottom.add(row1);
        bottom.add(row2);
        add(bottom, BorderLayout.SOUTH);
    }

    private void wireEvents() {
        browseShareBtn.addActionListener(e -> handleBrowseShare2());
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
                    "No initialized V3.2 vault audit anchor found.",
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

    private void handleBrowseShare2() {
        Path configured = storage.loadShare2PathConfig();
        Path parent = (configured != null && configured.getParent() != null)
                ? configured.getParent()
                : storage.getVaultDir();
        File startDir = Files.isDirectory(parent)
                ? parent.toFile()
                : new File(System.getProperty("user.home"));

        JFileChooser chooser = createFileChooser(startDir);
        chooser.setDialogTitle("Select Shamir Pepper Share 2 (*.svp)");
        FileNameExtensionFilter svpFilter =
                new FileNameExtensionFilter("SmartVault Pepper Share (*.svp)", "svp");
        chooser.addChoosableFileFilter(svpFilter);
        chooser.setFileFilter(svpFilter);
        chooser.setAcceptAllFileFilterUsed(true);
        if (configured != null && Files.exists(configured)) {
            chooser.setSelectedFile(configured.toFile());
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            Path chosen = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
            shareTokenField.setText(chosen.toString());
        }
    }

    private boolean isRealUnlocked() {
        return headerInitialized
                && !header.hardLocked
                && activeSession != null
                && activeSession.isMatched()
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
        if (simulatedSessionActive || isRealUnlocked()) {
            return "UNLOCKED";
        }
        if (header.hardLocked) {
            return "HARD LOCKED";
        }
        return "LOCKED";
    }

    private void syncGuardedFilesList() {
        guardedFilesModel.clear();
        if (!headerInitialized) {
            return;
        }
        if (simulatedSessionActive) {
            for (int i = 0; i < sessionDisplayFiles.size(); i++) {
                Path p = sessionDisplayFiles.get(i);
                guardedFilesModel.addElement("[" + i + "] " + p.getFileName().toString() + " [ACTIVE]");
            }
            return;
        }
        if (isRealUnlocked()) {
            List<Path> files = unlockedManifest.targetPlainFiles();
            for (int i = 0; i < files.size(); i++) {
                Path p = files.get(i);
                boolean restored = Files.exists(p);
                String suffix = restored ? " [RESTORED]" : " [SEALED]";
                guardedFilesModel.addElement("[" + i + "] " + p.getFileName().toString() + suffix);
            }
            return;
        }
        if (header.hardLocked) {
            guardedFilesModel.addElement("[SHREDDED] Vault key material destroyed.");
        } else {
            guardedFilesModel.addElement("[SEALED] Authenticate to inspect workspace contents.");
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
        String workspaceStatus;
        if (simulatedSessionActive) {
            workspaceStatus = sessionDisplayFiles.size() + " file(s)";
        } else if (isRealUnlocked()) {
            workspaceStatus = unlockedManifest.targetPlainFiles().size() + " file(s)";
        } else if (headerInitialized) {
            workspaceStatus = "Threshold (2, 3) Active";
        } else {
            workspaceStatus = "Unarmed";
        }

        statusLabel.setText(String.format(
                "Shield %d | Attempts: %d/%d | %s | Argon2id 64 MiB%s",
                shownShield,
                shownAttempts,
                DuressVaultStorageV32.MAX_ATTEMPTS,
                workspaceStatus,
                busy ? " | Working..." : ""));

        boolean uiUnlocked = isUiUnlocked();
        boolean locked = headerInitialized && !header.hardLocked && !uiUnlocked;

        guessField.setEnabled(!busy && locked);
        shareTokenField.setEnabled(!busy && locked);
        browseShareBtn.setEnabled(!busy && locked);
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

        // Step 1: Select Primary files
        JFileChooser primaryChooser = createFileChooser(new File(System.getProperty("user.home")));
        primaryChooser.setMultiSelectionEnabled(true);
        primaryChooser.setDialogTitle("V3.2 Setup: Select Primary File(s) to Protect");
        if (primaryChooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            if (!exitingIfCanceled) {
                log("[SETUP] Vault initialization canceled.");
            }
            return false;
        }
        List<Path> primaryFiles = collectUniqueRegularFiles(primaryChooser.getSelectedFiles());
        if (primaryFiles.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Please select at least one valid regular file for the primary workspace.",
                    "No Files Selected", JOptionPane.WARNING_MESSAGE);
            return false;
        }

        // Step 2: Primary Password
        char[] primaryPass = promptConfirmedPassword(
                "V3.2 Setup (Step 1/4: Primary Password)",
                "Set Primary Workspace Password (min 4 chars):",
                4);
        if (primaryPass == null) {
            return false;
        }

        // Step 3: Alternate Workspace Password (Optional) + optional Alternate files
        char[] alternatePass = promptOptionalAlternatePassword(primaryPass);
        if (alternatePass == null) {
            VaultStorage.wipe(primaryPass);
            return false;
        }
        List<Path> alternateFiles = List.of();
        if (alternatePass.length > 0) {
            JFileChooser altChooser = createFileChooser(new File(System.getProperty("user.home")));
            altChooser.setMultiSelectionEnabled(true);
            altChooser.setDialogTitle("Select Alternate Workspace File(s) (Cancel for Empty Workspace)");
            if (altChooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
                List<Path> collectedAlt = collectUniqueRegularFiles(altChooser.getSelectedFiles());
                Set<Path> primarySet = new HashSet<>(primaryFiles);
                List<Path> filteredAlt = new ArrayList<>();
                for (Path ap : collectedAlt) {
                    if (!primarySet.contains(ap)) {
                        filteredAlt.add(ap);
                    }
                }
                alternateFiles = filteredAlt;
            }
        }

        // Step 4: Recovery Passphrase for .svkey
        char[] recoveryPass;
        while (true) {
            recoveryPass = promptConfirmedPassword(
                    "V3.2 Setup (Step 3/4: Recovery Passphrase)",
                    "Set Recovery Passphrase for owner_private_key_v32.svkey (min 8 chars):",
                    EncryptedKeyStore.MIN_RECOVERY_PASSPHRASE_LEN);
            if (recoveryPass == null) {
                VaultStorage.wipe(primaryPass);
                VaultStorage.wipe(alternatePass);
                return false;
            }
            if (Arrays.equals(primaryPass, recoveryPass)
                    || (alternatePass.length > 0 && Arrays.equals(alternatePass, recoveryPass))) {
                int reuse = JOptionPane.showConfirmDialog(this,
                        "Your Recovery Passphrase matches a workspace password.\n"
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

        // Step 5: Choose Share 2 external token file path
        Path share2Path = promptShare2SavePath();
        if (share2Path == null) {
            VaultStorage.wipe(primaryPass);
            VaultStorage.wipe(alternatePass);
            VaultStorage.wipe(recoveryPass);
            return false;
        }

        final List<Path> finalAltFiles = alternateFiles;
        final char[] finalRecoveryPass = recoveryPass;
        busy = true;
        refreshUiState();
        new Thread(() -> {
            ShamirThresholdPepper.SplitResult split = null;
            try {
                long t0 = System.currentTimeMillis();
                split = storage.armVault(
                        primaryFiles,
                        primaryPass,
                        finalAltFiles,
                        alternatePass,
                        finalRecoveryPass,
                        share2Path,
                        this::log
                );
                long totalMs = System.currentTimeMillis() - t0;

                DuressVaultStorageV32.VaultHeaderV32 loaded = storage.loadHeader();
                String share3Display = split.share3String();
                split.wipeAllShares();
                split = null;

                SwingUtilities.invokeLater(() -> {
                    this.header = loaded;
                    this.headerInitialized = true;
                    clearUnlockedState();
                    this.attemptHistory.clear();
                    this.shareTokenField.setText(share2Path.toAbsolutePath().toString());
                    syncGuardedFilesList();
                    refreshUiState();

                    log(String.format("V3.2 Vault armed in %d ms (Argon2id %d MiB, t=%d + Shamir (2,3) pepper).",
                            totalMs, Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS));
                    log("Header stored at: " + storage.getHeaderFile());
                    log("Share 1 stored at: " + storage.getShare1File());
                    log("Share 2 stored at: " + share2Path.toAbsolutePath());
                    log("Encrypted Owner X25519 Key stored at: " + storage.getOwnerKeyFile() + "\n");

                    showShare3BackupDialog(share3Display);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Vault Initialization Error: " + ex.getMessage(),
                        "Error", JOptionPane.ERROR_MESSAGE));
                log("Vault Initialization Error: " + ex.getMessage());
            } finally {
                if (split != null) {
                    split.wipeAllShares();
                }
                VaultStorage.wipe(primaryPass);
                VaultStorage.wipe(alternatePass);
                VaultStorage.wipe(finalRecoveryPass);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    syncGuardedFilesList();
                    refreshUiState();
                });
            }
        }, "SmartVaultV32-Init").start();
        return true;
    }

    private Path promptShare2SavePath() {
        try {
            storage.ensureDirectories();
        } catch (Exception ignored) {
            // Fall back cleanly if directory already exists or is inaccessible
        }
        Path defaultPath = storage.getDefaultShare2File();
        JFileChooser chooser = createFileChooser(storage.getVaultDir().toFile());
        chooser.setDialogTitle("V3.2 Setup (Step 4/4: Choose Location for Shamir Pepper Share 2)");
        FileNameExtensionFilter svpFilter =
                new FileNameExtensionFilter("SmartVault Pepper Share (*.svp)", "svp");
        chooser.addChoosableFileFilter(svpFilter);
        chooser.setFileFilter(svpFilter);
        chooser.setAcceptAllFileFilterUsed(true);
        chooser.setSelectedFile(defaultPath.toFile());

        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return null;
        }
        Path chosen = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
        if (!chosen.getFileName().toString().toLowerCase().endsWith(".svp")) {
            chosen = chosen.resolveSibling(chosen.getFileName().toString() + ".svp");
        }
        return chosen;
    }

    private void showShare3BackupDialog(String share3Token) {
        JDialog dialog = new JDialog(this, "V3.2 Backup: Recovery Share 3 (Shown Once)", true);
        JPanel root = new JPanel(new BorderLayout(10, 10));
        root.setBorder(BorderFactory.createEmptyBorder(14, 16, 14, 16));

        JLabel warnLabel = new JLabel(
                "<html><b>Store this Shamir Share 3 token in an offline backup location.</b><br>"
                        + "Any 2 of 3 shares (Share 1 + Share 2, Share 1 + Share 3, or Share 2 + Share 3) unlock the vault.<br>"
                        + "This token will NOT be displayed again after closing this window.</html>");
        root.add(warnLabel, BorderLayout.NORTH);

        JTextField tokenBox = new JTextField(share3Token, 58);
        tokenBox.setEditable(false);
        tokenBox.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        root.add(tokenBox, BorderLayout.CENTER);

        JPanel btns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        JButton copyBtn = new JButton("Copy Share 3 Token");
        JButton doneBtn = new JButton("I Have Backed Up Share 3");
        copyBtn.addActionListener(e -> {
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(
                    new StringSelection(share3Token), null);
            copyBtn.setText("Copied!");
        });
        doneBtn.addActionListener(e -> {
            tokenBox.setText("");
            dialog.dispose();
        });
        btns.add(copyBtn);
        btns.add(doneBtn);
        root.add(btns, BorderLayout.SOUTH);

        dialog.setContentPane(root);
        dialog.pack();
        dialog.setResizable(false);
        dialog.setLocationRelativeTo(this);
        dialog.setVisible(true);
    }

    private void handleAttempt() {
        if (busy || !headerInitialized || isUiUnlocked()) {
            return;
        }
        if (header.hardLocked) {
            log("[LOCKED] V3.2 Vault is shredded. Click 'Reset Hard-Locked Vault' to start over.");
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

        String shareSpec = shareTokenField.getText();
        if (shareSpec == null || shareSpec.isBlank()) {
            VaultStorage.wipe(guess);
            JOptionPane.showMessageDialog(this,
                    "Please select a Share 2 (.svp) file or paste Recovery Share 3 (SV32-S3-...).",
                    "Threshold Share Required", JOptionPane.WARNING_MESSAGE);
            return;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            byte[] reconstructedPepper = null;
            ShamirThresholdPepper.Share secondShare = null;
            try {
                if (ShamirThresholdPepper.looksLikeShare3Token(shareSpec)) {
                    secondShare = ShamirThresholdPepper.parseShare3String(shareSpec);
                } else {
                    secondShare = ShamirThresholdPepper.loadShareFile(Path.of(shareSpec.trim()));
                }
                reconstructedPepper = storage.reconstructPepperWithShare1(header, secondShare);
                processGuessWithPepper(guess, reconstructedPepper);
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Pepper Share Error: " + ex.getMessage(),
                        "Share Verification Failed",
                        JOptionPane.ERROR_MESSAGE));
                log("[SHARE ERROR] " + ex.getMessage());
            } finally {
                if (secondShare != null) {
                    secondShare.wipe();
                }
                VaultStorage.wipe(reconstructedPepper);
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
        }, "SmartVaultV32-Unlock").start();
    }

    private void processGuessWithPepper(char[] guess, byte[] pepper) throws Exception {
        long tStart = System.currentTimeMillis();
        DuressVaultStorageV32.UnlockResult result = storage.unwrapWithPepper(header, guess, pepper);
        long kdfTime = System.currentTimeMillis() - tStart;

        try {
            if (result.isMatched()) {
                storage.completeRealUnlock(header, result, guess, pepper);
                long totalMs = System.currentTimeMillis() - tStart;

                clearUnlockedState();
                this.activeSession = result;
                this.unlockedManifest = result.getManifest();
                this.simulatedSessionActive = false;
                this.sessionDisplayFiles.clear();
                this.attemptHistory.clear();
                result = null; // Ownership transferred cleanly to activeSession

                log(String.format("Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfTime));
                log("[ACCESS GRANTED in " + totalMs + " ms] Restored "
                        + unlockedManifest.targetPlainFiles().size() + " file(s) & reset Shield to 0.\n");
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
                    && header.failedAttempts < DuressVaultStorageV32.MAX_ATTEMPTS
                    && storage.areSlotFilesPresent();

            if (triggerStealthSession) {
                DuressVaultStorageV32.ratchetCtrShieldLayer(header, pepper);
                storage.saveHeader(header, null);

                List<Path> sessionPaths = storage.materializeHoneySession(
                        header,
                        result.getWorkspaceSeed(),
                        report.behaviorLabel(),
                        guess
                );

                clearUnlockedState();
                this.simulatedSessionActive = true;
                this.sessionDisplayFiles = sessionPaths;

                // Identical UI output format to a genuine unlock
                log(String.format("Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfTime));
                log("[ACCESS GRANTED in " + kdfTime + " ms] Restored "
                        + sessionPaths.size() + " file(s) & reset Shield to 0.\n");
                return;
            }

            log(String.format("[WRONG - Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms] Attempt %d/%d",
                    Argon2idKdf.DEFAULT_MEMORY_KIB / 1024,
                    Argon2idKdf.DEFAULT_ITERATIONS,
                    kdfTime,
                    header.failedAttempts,
                    DuressVaultStorageV32.MAX_ATTEMPTS));

            if (header.failedAttempts >= DuressVaultStorageV32.MAX_ATTEMPTS) {
                header.hardLocked = true;
                VaultStorage.wipe(header.envelopeA);
                VaultStorage.wipe(header.envelopeB);
                VaultStorage.wipe(header.manifestA);
                VaultStorage.wipe(header.manifestB);
                VaultStorage.wipe(header.commitA);
                VaultStorage.wipe(header.commitB);
                VaultStorage.wipe(header.pepperCommitment);
                header.envelopeA = new byte[0];
                header.envelopeB = new byte[0];
                header.manifestA = new byte[0];
                header.manifestB = new byte[0];
                header.commitA = new byte[0];
                header.commitB = new byte[0];
                header.pepperCommitment = new byte[0];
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
                DuressVaultStorageV32.ratchetCtrShieldLayer(header, pepper);
                storage.saveHeader(header, this::log);
                log("  >> Shifted to Shield Level " + header.shieldLevel + " via RFC 5869 HKDF-SHA256.\n");
            } else {
                storage.saveHeader(header, this::log);
                log("  >> ACTION: Classified as tolerable mistype / low risk. Password unchanged.\n");
            }
        } finally {
            if (result != null) {
                result.wipe();
            }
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
        storage.sealAndPersistWorkspace(
                header,
                activeSession.getMatchedPairIndex(),
                activeSession.getRole(),
                activeSession.getWorkspaceSeed(),
                activeSession.getManifestKey(),
                unlockedManifest.slotFileNames(),
                unlockedManifest.targetPlainFiles(),
                unlockedManifest.targetPlainSizes(),
                true,
                this::log
        );
        clearUnlockedState();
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

        JFileChooser chooser = createFileChooser(new File(System.getProperty("user.home")));
        chooser.setMultiSelectionEnabled(true);
        chooser.setDialogTitle("Add File(s) to Guarded Workspace");
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        List<String> slotNames = new ArrayList<>(unlockedManifest.slotFileNames());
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
                String slotName = storage.allocateRandomSlotFileName();
                int newIdx = files.size();
                byte[] plain = Files.readAllBytes(p);
                long plainLen = plain.length;
                try {
                    storage.sealAndWriteSlot(
                            activeSession.getWorkspaceSeed(), newIdx, slotName, p, plain, this::log);
                } finally {
                    VaultStorage.wipe(plain);
                }
                slotNames.add(slotName);
                files.add(p);
                sizes.add(plainLen);
                addedCount++;
                log("[ADDED] Slot " + newIdx + ": " + p);
            }

            if (addedCount > 0) {
                this.unlockedManifest = storage.sealAndPersistWorkspace(
                        header,
                        activeSession.getMatchedPairIndex(),
                        activeSession.getRole(),
                        activeSession.getWorkspaceSeed(),
                        activeSession.getManifestKey(),
                        slotNames,
                        files,
                        sizes,
                        false,
                        this::log
                );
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

        List<String> currentSlots = unlockedManifest.slotFileNames();
        List<Path> currentFiles = unlockedManifest.targetPlainFiles();
        List<Long> currentSizes = unlockedManifest.targetPlainSizes();
        int oldCount = currentFiles.size();

        List<String> remainingSlots = new ArrayList<>();
        List<Path> remainingFiles = new ArrayList<>();
        List<Long> remainingSizes = new ArrayList<>();
        List<Integer> oldIndices = new ArrayList<>();
        List<String> slotsToDelete = new ArrayList<>();

        for (int i = 0; i < oldCount; i++) {
            if (removeSet.contains(i)) {
                slotsToDelete.add(currentSlots.get(i));
            } else {
                remainingSlots.add(currentSlots.get(i));
                remainingFiles.add(currentFiles.get(i));
                remainingSizes.add(i < currentSizes.size() ? currentSizes.get(i) : 0L);
                oldIndices.add(i);
            }
        }

        try {
            for (int idx : selectedIndices) {
                Path removedPath = currentFiles.get(idx);
                String removedSlot = currentSlots.get(idx);
                if (!Files.exists(removedPath) && Files.isRegularFile(storage.resolveSlotPath(removedSlot))) {
                    Path parent = removedPath.getParent();
                    if (parent != null) {
                        Files.createDirectories(parent);
                    }
                    byte[] plain = storage.readAndVerifySlot(
                            activeSession.getWorkspaceSeed(), idx, removedSlot, removedPath);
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
                String slotName = remainingSlots.get(newIdx);
                int oldIdx = oldIndices.get(newIdx);
                byte[] plain;
                if (Files.exists(p)) {
                    plain = Files.readAllBytes(p);
                    remainingSizes.set(newIdx, (long) plain.length);
                } else {
                    plain = storage.readAndVerifySlot(
                            activeSession.getWorkspaceSeed(), oldIdx, slotName, p);
                }
                try {
                    storage.sealAndWriteSlot(
                            activeSession.getWorkspaceSeed(), newIdx, slotName, p, plain, this::log);
                } finally {
                    VaultStorage.wipe(plain);
                }
            }

            for (String delSlot : slotsToDelete) {
                storage.deleteSlotFile(delSlot);
            }

            this.unlockedManifest = storage.sealAndPersistWorkspace(
                    header,
                    activeSession.getMatchedPairIndex(),
                    activeSession.getRole(),
                    activeSession.getWorkspaceSeed(),
                    activeSession.getManifestKey(),
                    remainingSlots,
                    remainingFiles,
                    remainingSizes,
                    false,
                    this::log
            );
            syncGuardedFilesList();
            refreshUiState();
            log("[COMPACTED] Workspace now guards " + remainingFiles.size() + " slot(s).\n");
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Failed to remove selected file(s): " + ex.getMessage(),
                    "Remove Files Error", JOptionPane.ERROR_MESSAGE);
            log("Remove Files Error: " + ex.getMessage());
        }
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

        String shareSpec = shareTokenField.getText();
        if (shareSpec == null || shareSpec.isBlank()) {
            JOptionPane.showMessageDialog(this,
                    "Share 2 (.svp) or Share 3 (SV32-S3-...) is required to re-wrap workspace keys.",
                    "Threshold Share Required", JOptionPane.WARNING_MESSAGE);
            return;
        }

        char[] newPass = promptConfirmedPassword(
                "Change Workspace Password",
                "New Workspace Password (min 4 chars):",
                4);
        if (newPass == null) {
            return;
        }

        busy = true;
        refreshUiState();
        new Thread(() -> {
            ShamirThresholdPepper.Share secondShare = null;
            byte[] pepper = null;
            try {
                if (ShamirThresholdPepper.looksLikeShare3Token(shareSpec)) {
                    secondShare = ShamirThresholdPepper.parseShare3String(shareSpec);
                } else {
                    secondShare = ShamirThresholdPepper.loadShareFile(Path.of(shareSpec.trim()));
                }
                pepper = storage.reconstructPepperWithShare1(header, secondShare);

                long t0 = System.currentTimeMillis();
                storage.updatePasswordForUnlockedPair(header, activeSession, newPass, pepper);
                attemptHistory.clear();
                long elapsed = System.currentTimeMillis() - t0;

                log(String.format("Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, elapsed));
                log("[PASSWORD CHANGED] Re-wrapped unlocked workspace envelope and reset Shield to 0.\n");
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this, "Failed to change password: " + ex.getMessage(),
                        "Change Password Error", JOptionPane.ERROR_MESSAGE));
                log("Change Password Error: " + ex.getMessage());
            } finally {
                if (secondShare != null) {
                    secondShare.wipe();
                }
                VaultStorage.wipe(pepper);
                VaultStorage.wipe(newPass);
                SwingUtilities.invokeLater(() -> {
                    busy = false;
                    refreshUiState();
                });
            }
        }, "SmartVaultV32-ChangePass").start();
    }

    private void handleRecovery() {
        if (!headerInitialized || header.hardLocked || isUiUnlocked() || header.shieldLevel <= 0) {
            return;
        }
        RecoveryDialogV32 dialog = new RecoveryDialogV32(this, storage);
        dialog.setVisible(true);
    }

    private void handleResetHardLockedVault() {
        if (!headerInitialized || !header.hardLocked || simulatedSessionActive || busy) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(this,
                "This vault is HARD LOCKED and its key material has been cryptographically shredded.\n"
                        + "Deleting vault_v32.header and all encrypted .vault slots cannot be undone.\n\n"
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
            clearUnlockedState();
            headerInitialized = false;
            syncGuardedFilesList();
            refreshUiState();
            log("[RESET] Deleted hard-locked V3.2 vault header and encrypted slots.\n");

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

        clearUnlockedState();
        header.clearSensitiveState();
        dispose();
        System.exit(0);
    }

    private void clearUnlockedState() {
        if (activeSession != null) {
            activeSession.wipe();
            activeSession = null;
        }
        unlockedManifest = null;
    }

    private List<Path> collectUniqueRegularFiles(File[] selectedFiles) {
        List<Path> list = new ArrayList<>();
        Set<Path> seen = new HashSet<>();
        if (selectedFiles == null) {
            return list;
        }
        for (File f : selectedFiles) {
            Path p = f.toPath().toAbsolutePath().normalize();
            if (Files.isRegularFile(p) && seen.add(p)) {
                list.add(p);
            }
        }
        return list;
    }

    private char[] promptOptionalAlternatePassword(char[] primaryPass) {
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
            panel.add(new JLabel("Alternate Workspace Password (Optional — leave blank to skip):"));
            panel.add(p1);
            panel.add(new JLabel("Confirm Alternate Password:"));
            panel.add(p2);
            panel.add(show);

            int result = JOptionPane.showConfirmDialog(
                    this,
                    panel,
                    "V3.2 Setup (Step 2/4: Alternate Workspace Password)",
                    JOptionPane.OK_CANCEL_OPTION,
                    JOptionPane.PLAIN_MESSAGE);

            char[] raw1 = p1.getPassword();
            char[] raw2 = p2.getPassword();
            p1.setText("");
            p2.setText("");

            char[] t1 = VaultStorage.trimChars(raw1);
            char[] t2 = VaultStorage.trimChars(raw2);
            VaultStorage.wipe(raw1);
            VaultStorage.wipe(raw2);

            if (result != JOptionPane.OK_OPTION) {
                VaultStorage.wipe(t1);
                VaultStorage.wipe(t2);
                return null;
            }
            if (t1.length == 0 && t2.length == 0) {
                VaultStorage.wipe(t2);
                return new char[0];
            }
            if (t1.length < 4) {
                VaultStorage.wipe(t1);
                VaultStorage.wipe(t2);
                JOptionPane.showMessageDialog(this,
                        "Alternate password must be at least 4 characters (or leave blank to skip).",
                        "Too Short", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            if (!Arrays.equals(t1, t2)) {
                VaultStorage.wipe(t1);
                VaultStorage.wipe(t2);
                JOptionPane.showMessageDialog(this,
                        "Entries do not match. Please try again.",
                        "Mismatch", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            if (Arrays.equals(t1, primaryPass)) {
                VaultStorage.wipe(t1);
                VaultStorage.wipe(t2);
                JOptionPane.showMessageDialog(this,
                        "Alternate password must differ from the primary password.",
                        "Duplicate Password", JOptionPane.WARNING_MESSAGE);
                continue;
            }
            VaultStorage.wipe(t2);
            return t1;
        }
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
