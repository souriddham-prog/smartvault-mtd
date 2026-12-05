package com.smartvault.v3;

import com.smartvault.v2.Argon2idKdf;
import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.crypto.AEADBadTagException;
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
import javax.swing.JTabbedPane;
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
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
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
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * SmartVault v3.3.1 Hardened Desktop GUI.
 * <p>
 * Enforces external Share 2 destination selection, crash-safe atomic initialization with
 * explicit reset before overwrite, persistent attempt/hard-lockout state, X25519 ratcheting
 * and {@code .svkey} recovery, owner-verifiable audit verification ({@code Ctrl+Shift+V}),
 * and strict stealth output with zero similarity leakage.
 */
public final class SmartVaultV331Window extends JFrame {

    private final VaultStorageV331 storage = new VaultStorageV331();
    private final CredentialTweakAnalyzer analyzer = new CredentialTweakAnalyzer();
    private final boolean stealthModeEnabled;

    private VaultStorageV331.Header header = new VaultStorageV331.Header();
    private boolean headerInitialized = false;

    private VaultStorageV331.Workspace activeSession = null;
    private byte[] activePepper = null;
    private boolean simulatedSessionActive = false;
    private List<Path> sessionDisplayFiles = new ArrayList<>();
    private final List<String> attemptHistory = new ArrayList<>();
    private volatile boolean busy = false;

    private final JLabel stateBadgeLabel = new JLabel("LOCKED");
    private final JLabel statusLabel = new JLabel("Shield 0 | Attempts: 0/" + VaultStorageV331.MAX_ATTEMPTS);

    private final DefaultListModel<String> guardedFilesModel = new DefaultListModel<>();
    private final JList<String> guardedFilesList = new JList<>(guardedFilesModel);
    private final TitledBorder guardedBorder = BorderFactory.createTitledBorder("Guarded Files (LOCKED)");

    private final JTextArea logArea = new JTextArea(16, 62);

    private final JPasswordField guessField = new JPasswordField(16);
    private final JTextField shareTokenField = new JTextField(26);
    private final JButton browseShareBtn = new JButton("Browse Share 2...");

    private final JButton unlockBtn = new JButton("Unlock");
    private final JButton reLockBtn = new JButton("Re-Lock");
    private final JButton changePassBtn = new JButton("Change Password...");
    private final JButton recoveryBtn = new JButton("Recover Suffix...");
    private final JButton resetVaultBtn = new JButton("Reset Vault...");
    private final JButton initVaultBtn = new JButton("Initialize Vault...");

    public SmartVaultV331Window() {
        super("SmartVault v3.3.1 (Hardened Threshold + Dual Workspace + CMT-4 AEAD)");
        String envMode = System.getenv("SMARTVAULT_STEALTH_MODE");
        this.stealthModeEnabled = (envMode == null || !envMode.equalsIgnoreCase("false"));
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);

        buildUi();
        wireEvents();
        registerHiddenAuditShortcut();
        refreshUiState();

        pack();
        setMinimumSize(new Dimension(960, 580));
        setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        try {
            UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
        } catch (Exception ignored) {
            // Fall back to default Swing L&F
        }

        SwingUtilities.invokeLater(() -> {
            SmartVaultV331Window window = new SmartVaultV331Window();
            try {
                window.storage.ensureDirectories();
                window.analyzer.loadOrTrain();

                if (window.storage.headerExists()) {
                    window.header = window.storage.loadHeader();
                    window.headerInitialized = true;
                    Path cfgShare2 = window.storage.loadShare2PathConfig();
                    if (cfgShare2 != null) {
                        window.shareTokenField.setText(cfgShare2.toAbsolutePath().toString());
                    }
                    window.syncGuardedFilesList();
                    window.refreshUiState();
                    window.log("Loaded existing V3.3.1 Vault from " + window.storage.getHeaderFile());
                    window.log("Share 1 loaded locally; provide external Share 2 (.svp) or Share 3 token to unlock.\n");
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
                        "SmartVault v3.3.1 Startup Error: " + ex.getMessage(),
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
        guardedFilesList.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        guardedFilesList.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        JScrollPane filesScroll = new JScrollPane(guardedFilesList);
        filesScroll.setPreferredSize(new Dimension(340, 320));
        filesPanel.add(filesScroll, BorderLayout.CENTER);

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
        row1.add(new JLabel("External Share 2 / Share 3:"));
        shareTokenField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        shareTokenField.setToolTipText("Path to external Share 2 (.svp) file or paste Recovery Share 3 (SV32-S3-...)");
        row1.add(shareTokenField);
        row1.add(browseShareBtn);
        row1.add(unlockBtn);

        JPanel row2 = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
        row2.add(reLockBtn);
        row2.add(changePassBtn);
        row2.add(recoveryBtn);
        row2.add(resetVaultBtn);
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
        changePassBtn.addActionListener(e -> handleChangePassword());
        recoveryBtn.addActionListener(e -> handleRecovery());
        resetVaultBtn.addActionListener(e -> handleResetVault());
        initVaultBtn.addActionListener(e -> runInitialSetup(false));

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
                    "No initialized V3.3.1 vault audit anchor found.",
                    "Audit Log Verification",
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        int mode = JOptionPane.showConfirmDialog(this,
                "Verify full ratcheted HMAC chain and tail anchor with your encrypted Owner Key (.svkey)?\n"
                        + "(Select 'No' to run public hash-chain verification only.)",
                "Owner-Key Audit Verification",
                JOptionPane.YES_NO_CANCEL_OPTION,
                JOptionPane.QUESTION_MESSAGE);
        if (mode == JOptionPane.CANCEL_OPTION || mode == JOptionPane.CLOSED_OPTION) {
            return;
        }

        ForwardSecureAuditLogV331 audit = storage.openAuditLog(header);
        ForwardSecureAuditLogV331.VerificationResult result;
        if (mode == JOptionPane.YES_OPTION) {
            JFileChooser chooser = createFileChooser(storage.getKeysDir().toFile());
            chooser.setDialogTitle("Select Encrypted Owner Key (*.svkey)");
            FileNameExtensionFilter svkeyFilter =
                    new FileNameExtensionFilter("SmartVault Encrypted Key (*.svkey)", "svkey");
            chooser.addChoosableFileFilter(svkeyFilter);
            chooser.setFileFilter(svkeyFilter);
            if (Files.exists(storage.getOwnerKeyFile())) {
                chooser.setSelectedFile(storage.getOwnerKeyFile().toFile());
            }
            if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
                return;
            }
            char[] recPass = promptSinglePassword("Enter Recovery Passphrase to unseal audit root key:");
            if (recPass == null) {
                return;
            }
            byte[] privBytes = null;
            PrivateKey ownerSk = null;
            try {
                privBytes = EncryptedKeyStore.loadDecryptedKey(chooser.getSelectedFile().toPath(), recPass);
                ownerSk = KeyFactory.getInstance("X25519").generatePrivate(new PKCS8EncodedKeySpec(privBytes));
                result = audit.verifyChainWithOwnerKey(ownerSk);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this,
                        "Owner-key audit verification failed: " + ex.getMessage(),
                        "Audit Verification Error", JOptionPane.ERROR_MESSAGE);
                return;
            } finally {
                VaultStorage.wipe(recPass);
                VaultStorage.wipe(privBytes);
                VaultStorage.tryDestroy(ownerSk);
            }
        } else {
            result = audit.verifyChain();
        }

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
                : Path.of(System.getProperty("user.home"));
        File startDir = Files.isDirectory(parent)
                ? parent.toFile()
                : new File(System.getProperty("user.home"));

        JFileChooser chooser = createFileChooser(startDir);
        chooser.setDialogTitle("Select External Shamir Pepper Share 2 (*.svp)");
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
                && activeSession.matched()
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
            List<String> files = activeSession.paths();
            for (int i = 0; i < files.size(); i++) {
                Path p = Path.of(files.get(i));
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
            workspaceStatus = activeSession.paths().size() + " file(s)";
        } else if (headerInitialized) {
            workspaceStatus = "Threshold (2, 3) Active";
        } else {
            workspaceStatus = "Unarmed";
        }

        statusLabel.setText(String.format(
                "Shield %d | Attempts: %d/%d | %s | Argon2id 64 MiB%s",
                shownShield,
                shownAttempts,
                VaultStorageV331.MAX_ATTEMPTS,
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
        recoveryBtn.setEnabled(!busy && locked && header.shieldLevel > 0);
        resetVaultBtn.setEnabled(!busy && !simulatedSessionActive && headerInitialized && !isRealUnlocked());
        initVaultBtn.setEnabled(!busy && !headerInitialized);
    }

    private boolean runInitialSetup(boolean exitingIfCanceled) {
        if (busy) {
            return false;
        }
        if (storage.headerExists()) {
            JOptionPane.showMessageDialog(this,
                    "A vault already exists at " + storage.getHeaderFile() + ".\n"
                            + "Use 'Reset Vault...' explicitly before initializing a new vault.",
                    "Vault Already Exists", JOptionPane.WARNING_MESSAGE);
            return false;
        }

        JFileChooser primaryChooser = createFileChooser(new File(System.getProperty("user.home")));
        primaryChooser.setMultiSelectionEnabled(true);
        primaryChooser.setDialogTitle("V3.3.1 Setup: Select Primary File(s) to Protect");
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

        char[] primaryPass = promptConfirmedPassword(
                "V3.3.1 Setup (Step 1/4: Primary Password)",
                "Set Primary Workspace Password (min 4 chars):",
                4);
        if (primaryPass == null) {
            return false;
        }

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

        char[] recoveryPass;
        while (true) {
            recoveryPass = promptConfirmedPassword(
                    "V3.3.1 Setup (Step 3/4: Recovery Passphrase)",
                    "Set Recovery Passphrase for owner_private_key_v331.svkey (min 8 chars):",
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

        Share2Selection share2Sel = promptRequiredExternalShare2();
        if (share2Sel == null) {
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
                split = storage.initializeVault(
                        primaryFiles,
                        primaryPass,
                        finalAltFiles,
                        alternatePass,
                        finalRecoveryPass,
                        share2Sel.path(),
                        share2Sel.allowSameFs(),
                        this::log
                );
                long totalMs = System.currentTimeMillis() - t0;

                VaultStorageV331.Header loaded = storage.loadHeader();
                String share3Display = split.share3String();
                split.wipeAllShares();
                split = null;

                SwingUtilities.invokeLater(() -> {
                    this.header = loaded;
                    this.headerInitialized = true;
                    clearUnlockedState();
                    this.attemptHistory.clear();
                    this.shareTokenField.setText(share2Sel.path().toAbsolutePath().toString());
                    syncGuardedFilesList();
                    refreshUiState();

                    log(String.format("V3.3.1 Vault armed in %d ms (Argon2id %d MiB, t=%d + Shamir (2,3) pepper).",
                            totalMs, Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS));
                    log("Header stored at: " + storage.getHeaderFile());
                    log("Share 1 stored at: " + storage.getShare1File());
                    log("External Share 2 stored at: " + share2Sel.path().toAbsolutePath());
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
        }, "SmartVaultV331-Init").start();
        return true;
    }

    private record Share2Selection(Path path, boolean allowSameFs) {}

    private Share2Selection promptRequiredExternalShare2() {
        File startDir = new File(System.getProperty("user.home"));
        while (true) {
            JFileChooser chooser = createFileChooser(startDir);
            chooser.setDialogTitle("V3.3.1 Setup (Step 4/4: Choose External Destination for Share 2)");
            FileNameExtensionFilter svpFilter =
                    new FileNameExtensionFilter("SmartVault Pepper Share (*.svp)", "svp");
            chooser.addChoosableFileFilter(svpFilter);
            chooser.setFileFilter(svpFilter);
            chooser.setAcceptAllFileFilterUsed(true);
            chooser.setSelectedFile(startDir.toPath().resolve("external_token_share_2.svp").toFile());

            if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
                return null;
            }
            Path chosen = chooser.getSelectedFile().toPath().toAbsolutePath().normalize();
            if (!chosen.getFileName().toString().toLowerCase().endsWith(".svp")) {
                chosen = chosen.resolveSibling(chosen.getFileName().toString() + ".svp");
            }
            try {
                storage.validateExternalShare2Path(chosen, true);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this,
                        ex.getMessage() + "\nPlease choose a directory outside " + storage.getVaultDir(),
                        "Invalid Share 2 Destination", JOptionPane.ERROR_MESSAGE);
                continue;
            }

            try {
                if (storage.isSameFilesystemAsShare1(chosen)) {
                    int choice = JOptionPane.showConfirmDialog(this,
                            "The selected Share 2 destination is on the same filesystem/volume as Share 1.\n"
                                    + "For physical key separation, a removable drive or separate volume is recommended.\n\n"
                                    + "Use this destination anyway? (Select 'No' to pick another drive.)",
                            "Same-Volume Share 2 Warning",
                            JOptionPane.YES_NO_CANCEL_OPTION,
                            JOptionPane.WARNING_MESSAGE);
                    if (choice == JOptionPane.NO_OPTION) {
                        continue;
                    }
                    if (choice != JOptionPane.YES_OPTION) {
                        return null;
                    }
                    return new Share2Selection(chosen, true);
                }
            } catch (Exception ignored) {
                // Fall back to strict check inside initializeVault
            }
            return new Share2Selection(chosen, false);
        }
    }

    private void showShare3BackupDialog(String share3Token) {
        JDialog dialog = new JDialog(this, "V3.3.1 Backup: Recovery Share 3 (Shown Once)", true);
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
            log("[LOCKED] Vault is shredded. Click 'Reset Vault...' to initialize a fresh vault.");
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
                    "Please select an external Share 2 (.svp) file or paste Recovery Share 3 (SV32-S3-...).",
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
                reconstructedPepper = storage.reconstructPepper(header, secondShare);
                processGuessWithPepper(guess, reconstructedPepper);
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(
                        this,
                        "Unlock Error: " + ex.getMessage(),
                        "Authentication Failed",
                        JOptionPane.ERROR_MESSAGE));
                log("[AUTH ERROR] " + ex.getMessage());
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
        }, "SmartVaultV331-Unlock").start();
    }

    private void processGuessWithPepper(char[] guess, byte[] pepper) throws Exception {
        long tStart = System.currentTimeMillis();
        VaultStorageV331.Workspace result = storage.unlock(header, guess, pepper);
        long kdfTime = System.currentTimeMillis() - tStart;

        try {
            if (result.matched()) {
                storage.completeUnlock(header, result, guess, pepper);
                long totalMs = System.currentTimeMillis() - tStart;

                clearUnlockedState();
                this.activeSession = result;
                this.activePepper = Arrays.copyOf(pepper, pepper.length);
                this.simulatedSessionActive = false;
                this.sessionDisplayFiles.clear();
                this.attemptHistory.clear();
                result = null;

                log(String.format("Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms.",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024, Argon2idKdf.DEFAULT_ITERATIONS, kdfTime));
                log("[ACCESS GRANTED in " + totalMs + " ms] Restored "
                        + activeSession.paths().size() + " file(s) & reset Shield to 0.\n");
                return;
            }

            // Failed authentication path: evaluate silently without exposing similarity scores
            attemptHistory.add(new String(guess));
            byte[] storedBloom = storage.decryptBloom(header, pepper);
            byte[] candidateBloom = PepperedBloomFilter.encode(guess, pepper, header.salt);
            double directSim;
            double maxPredSim = 0.0;
            CredentialTweakAnalyzer.TweakReport report;
            try {
                directSim = PepperedBloomFilter.similarity(storedBloom, candidateBloom);
                report = analyzer.evaluateSequence(attemptHistory);
                for (String pred : report.predictedNext()) {
                    char[] predChars = pred.toCharArray();
                    byte[] predBloom = null;
                    try {
                        predBloom = PepperedBloomFilter.encode(predChars, pepper, header.salt);
                        maxPredSim = Math.max(maxPredSim, PepperedBloomFilter.similarity(storedBloom, predBloom));
                    } finally {
                        VaultStorage.wipe(predChars);
                        VaultStorage.wipe(predBloom);
                    }
                }
            } finally {
                VaultStorage.wipe(storedBloom);
                VaultStorage.wipe(candidateBloom);
            }

            boolean crackerBehavior = report.behaviorLabel().equals("AUTOMATED_CRACKER");
            boolean tweakingBehavior = report.behaviorLabel().equals("CREDENTIAL_TWEAKING");
            boolean ratchetThreat = crackerBehavior
                    || (tweakingBehavior && (directSim >= 0.45 || maxPredSim >= 0.55 || report.structuralTweaks() >= 2))
                    || (directSim >= 0.72);

            boolean triggerSession = stealthModeEnabled
                    && (header.failedAttempts + 1) < VaultStorageV331.MAX_ATTEMPTS
                    && (crackerBehavior || (header.failedAttempts + 1 >= 3 && tweakingBehavior))
                    && storage.areSlotFilesPresent();

            storage.recordFailedAttempt(header, pepper, triggerSession || ratchetThreat, this::log);

            if (header.hardLocked) {
                log(String.format("[WRONG - Core Argon2id (%d MiB, t=%d) + Threshold Pepper took %d ms] Attempt %d/%d",
                        Argon2idKdf.DEFAULT_MEMORY_KIB / 1024,
                        Argon2idKdf.DEFAULT_ITERATIONS,
                        kdfTime,
                        header.failedAttempts,
                        VaultStorageV331.MAX_ATTEMPTS));
                log("[HARD LOCKOUT] Maximum failed attempts reached. Key material cryptographically shredded.\n");
                return;
            }

            if (triggerSession) {
                List<Path> sessionPaths = storage.materializeFallbackSession(
                        header, result.seed(), report.behaviorLabel(), guess);
                clearUnlockedState();
                this.simulatedSessionActive = true;
                this.sessionDisplayFiles = sessionPaths;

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
                    VaultStorageV331.MAX_ATTEMPTS));
            if (ratchetThreat) {
                log("  >> Shield ratcheted to Level " + header.shieldLevel + " via X25519 + HKDF-SHA256.\n");
            } else {
                log("  >> Verification failed. Shield Level remains " + header.shieldLevel + ".\n");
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
                log("[RE-LOCKED] Session closed.\n");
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
        VaultStorageV331.Workspace updated = storage.sealWorkspace(
                header, activeSession, activePepper, true, this::log);
        updated.wipe();
        clearUnlockedState();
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
                    "External Share 2 (.svp) or Share 3 (SV32-S3-...) is required to re-wrap workspace keys.",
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
                pepper = storage.reconstructPepper(header, secondShare);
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
        }, "SmartVaultV331-ChangePass").start();
    }

    private void handleRecovery() {
        if (!headerInitialized || header.hardLocked || isUiUnlocked() || header.shieldLevel <= 0) {
            return;
        }
        RecoveryDialogV331 dialog = new RecoveryDialogV331(this, storage);
        dialog.setVisible(true);
    }

    private void handleResetVault() {
        if (!headerInitialized || simulatedSessionActive || busy || isRealUnlocked()) {
            return;
        }
        int choice = JOptionPane.showConfirmDialog(this,
                "Resetting the vault will permanently delete vault_v331.header, encrypted slots, and Share 1.\n"
                        + "This action cannot be undone.\n\nProceed with explicit vault reset?",
                "Confirm Vault Reset",
                JOptionPane.YES_NO_OPTION,
                JOptionPane.WARNING_MESSAGE);
        if (choice != JOptionPane.YES_OPTION) {
            return;
        }

        try {
            storage.resetVault();
            header.wipe();
            header = new VaultStorageV331.Header();
            attemptHistory.clear();
            clearUnlockedState();
            headerInitialized = false;
            syncGuardedFilesList();
            refreshUiState();
            log("[RESET] Deleted V3.3.1 vault header and encrypted slots.\n");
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
                // Best-effort cleanup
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
        header.wipe();
        dispose();
        System.exit(0);
    }

    private void clearUnlockedState() {
        if (activeSession != null) {
            activeSession.wipe();
            activeSession = null;
        }
        VaultStorage.wipe(activePepper);
        activePepper = null;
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

    private char[] promptSinglePassword(String promptText) {
        JPasswordField f = new JPasswordField(24);
        int r = JOptionPane.showConfirmDialog(this, f, promptText,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
        char[] raw = f.getPassword();
        f.setText("");
        if (r != JOptionPane.OK_OPTION) {
            VaultStorage.wipe(raw);
            return null;
        }
        return raw;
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
                    this, panel, "V3.3.1 Setup (Step 2/4: Alternate Workspace Password)",
                    JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);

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

    /**
     * Modal Swing recovery dialog for SmartVault v3.3.1 (.svkey / X25519 ECDH suffix computation).
     */
    private static final class RecoveryDialogV331 extends JDialog {
        private final VaultStorageV331 storage;
        private final JLabel headerInfoLabel = new JLabel("Reading vault_v331.header...");
        private final JTextField keyPathField = new JTextField(32);
        private final JButton loadFileBtn = new JButton("Load Key File...");
        private final JButton decryptComputeBtn = new JButton("Decrypt & Compute Suffix");
        private final JLabel statusInfoLabel = new JLabel("Select an encrypted .svkey file.");
        private final JPasswordField pasteKeyField = new JPasswordField(34);
        private final char defaultEchoChar;
        private final JCheckBox showPasteKeyCheck = new JCheckBox("Show key");
        private final JButton computeRawBtn = new JButton("Compute Suffix");
        private final JTextField suffixField = new JTextField(24);
        private final JButton copyBtn = new JButton("Copy Suffix");
        private final JButton closeBtn = new JButton("Close");

        RecoveryDialogV331(Frame owner, VaultStorageV331 storage) {
            super(owner, "V3.3.1 Owner Key Recovery (Encrypted .svkey / X25519)", true);
            this.storage = storage;
            this.defaultEchoChar = pasteKeyField.getEchoChar();

            setDefaultCloseOperation(JDialog.DO_NOTHING_ON_CLOSE);
            addWindowListener(new WindowAdapter() {
                @Override
                public void windowClosing(WindowEvent e) {
                    wipeAndClose();
                }
            });

            buildUi();
            wireEvents();
            refreshHeaderSummary();

            pack();
            setResizable(false);
            setLocationRelativeTo(owner);
        }

        private void buildUi() {
            JPanel root = new JPanel(new BorderLayout(10, 10));
            root.setBorder(BorderFactory.createEmptyBorder(12, 14, 12, 14));
            headerInfoLabel.setFont(headerInfoLabel.getFont().deriveFont(Font.BOLD));
            root.add(headerInfoLabel, BorderLayout.NORTH);

            JPanel svkeyPanel = new JPanel(new GridBagLayout());
            svkeyPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
            GridBagConstraints g1 = new GridBagConstraints();
            g1.insets = new Insets(4, 4, 4, 4);
            g1.anchor = GridBagConstraints.WEST;
            g1.fill = GridBagConstraints.HORIZONTAL;
            g1.gridx = 0; g1.gridy = 0;
            svkeyPanel.add(new JLabel("Encrypted Key File (.svkey):"), g1);

            g1.gridx = 1; g1.weightx = 1.0;
            keyPathField.setEditable(false);
            keyPathField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            if (Files.exists(storage.getOwnerKeyFile())) {
                keyPathField.setText(storage.getOwnerKeyFile().toAbsolutePath().toString());
            }
            svkeyPanel.add(keyPathField, g1);

            g1.gridx = 2; g1.weightx = 0.0;
            svkeyPanel.add(loadFileBtn, g1);

            g1.gridx = 1; g1.gridy = 1; g1.gridwidth = 2;
            statusInfoLabel.setFont(statusInfoLabel.getFont().deriveFont(Font.ITALIC, 11f));
            svkeyPanel.add(statusInfoLabel, g1);

            g1.gridx = 1; g1.gridy = 2; g1.gridwidth = 2;
            g1.fill = GridBagConstraints.NONE; g1.anchor = GridBagConstraints.EAST;
            svkeyPanel.add(decryptComputeBtn, g1);

            JPanel rawPanel = new JPanel(new GridBagLayout());
            rawPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
            GridBagConstraints g2 = new GridBagConstraints();
            g2.insets = new Insets(4, 4, 4, 4);
            g2.anchor = GridBagConstraints.WEST;
            g2.fill = GridBagConstraints.HORIZONTAL;
            g2.gridx = 0; g2.gridy = 0;
            rawPanel.add(new JLabel("Raw X25519 Private Key (Base64):"), g2);
            g2.gridx = 1; g2.weightx = 1.0;
            pasteKeyField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
            rawPanel.add(pasteKeyField, g2);
            g2.gridx = 2; g2.weightx = 0.0;
            rawPanel.add(showPasteKeyCheck, g2);
            g2.gridx = 1; g2.gridy = 1; g2.gridwidth = 2;
            g2.fill = GridBagConstraints.NONE; g2.anchor = GridBagConstraints.EAST;
            rawPanel.add(computeRawBtn, g2);

            JTabbedPane tabs = new JTabbedPane();
            tabs.addTab("Encrypted Key (.svkey)", svkeyPanel);
            tabs.addTab("Paste Raw Base64 Key", rawPanel);
            root.add(tabs, BorderLayout.CENTER);

            JPanel south = new JPanel(new BorderLayout(8, 8));
            JPanel resultRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
            resultRow.add(new JLabel("Computed Shift Suffix:"));
            suffixField.setEditable(false);
            suffixField.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
            resultRow.add(suffixField);
            copyBtn.setEnabled(false);
            resultRow.add(copyBtn);

            JPanel hintAndClose = new JPanel(new BorderLayout());
            JLabel hint = new JLabel("Unlock password = <Workspace Password><Shift Suffix>");
            hint.setFont(hint.getFont().deriveFont(11f));
            hintAndClose.add(hint, BorderLayout.WEST);
            JPanel closeWrap = new JPanel(new FlowLayout(FlowLayout.RIGHT, 0, 0));
            closeWrap.add(closeBtn);
            hintAndClose.add(closeWrap, BorderLayout.EAST);

            south.add(resultRow, BorderLayout.NORTH);
            south.add(hintAndClose, BorderLayout.SOUTH);
            root.add(south, BorderLayout.SOUTH);
            setContentPane(root);
        }

        private void wireEvents() {
            showPasteKeyCheck.addActionListener(e -> pasteKeyField.setEchoChar(
                    showPasteKeyCheck.isSelected() ? (char) 0 : defaultEchoChar));
            loadFileBtn.addActionListener(e -> handleLoadKeyFile());
            decryptComputeBtn.addActionListener(e -> decryptSelectedKeyFile());
            computeRawBtn.addActionListener(e -> computeFromPastedBase64());
            copyBtn.addActionListener(e -> handleCopySuffix());
            closeBtn.addActionListener(e -> wipeAndClose());
        }

        private void refreshHeaderSummary() {
            if (!storage.headerExists()) {
                headerInfoLabel.setText("No vault header found.");
                decryptComputeBtn.setEnabled(false);
                computeRawBtn.setEnabled(false);
                return;
            }
            try {
                VaultStorageV331.Header header = storage.loadHeader();
                if (header.hardLocked) {
                    headerInfoLabel.setText("Vault is HARD LOCKED — recovery unavailable.");
                    decryptComputeBtn.setEnabled(false);
                    computeRawBtn.setEnabled(false);
                } else if (header.shieldLevel <= 0 || header.challengePubKeys.isEmpty()) {
                    headerInfoLabel.setText("Shield Level is 0 — no shift suffix required.");
                    decryptComputeBtn.setEnabled(false);
                    computeRawBtn.setEnabled(false);
                } else {
                    headerInfoLabel.setText(String.format(
                            "Shield Level: %d | Challenges: %d | Failed Attempts: %d/%d",
                            header.shieldLevel,
                            header.challengePubKeys.size(),
                            header.failedAttempts,
                            VaultStorageV331.MAX_ATTEMPTS));
                    decryptComputeBtn.setEnabled(true);
                    computeRawBtn.setEnabled(true);
                }
                header.wipe();
            } catch (Exception ex) {
                headerInfoLabel.setText("Failed to read vault header: " + ex.getMessage());
                decryptComputeBtn.setEnabled(false);
                computeRawBtn.setEnabled(false);
            }
        }

        private void handleLoadKeyFile() {
            Path keysDir = storage.getKeysDir();
            File startDir = Files.isDirectory(keysDir)
                    ? keysDir.toFile()
                    : new File(System.getProperty("user.home"));
            JFileChooser chooser = new JFileChooser(startDir);
            chooser.setFileHidingEnabled(false);
            chooser.setDialogTitle("Select Encrypted Owner Key (*.svkey)");
            FileNameExtensionFilter svkeyFilter =
                    new FileNameExtensionFilter("SmartVault Encrypted Key (*.svkey)", "svkey");
            chooser.addChoosableFileFilter(svkeyFilter);
            chooser.setFileFilter(svkeyFilter);
            chooser.setAcceptAllFileFilterUsed(true);
            if (Files.exists(storage.getOwnerKeyFile())) {
                chooser.setSelectedFile(storage.getOwnerKeyFile().toFile());
            }
            if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
                return;
            }
            keyPathField.setText(chooser.getSelectedFile().toPath().toAbsolutePath().toString());
            decryptSelectedKeyFile();
        }

        private void decryptSelectedKeyFile() {
            String pathText = keyPathField.getText();
            if (pathText == null || pathText.isBlank()) {
                JOptionPane.showMessageDialog(this, "Please choose an owner key file first.",
                        "Key File Required", JOptionPane.WARNING_MESSAGE);
                return;
            }
            Path selected = Path.of(pathText.trim());
            if (!Files.isRegularFile(selected)) {
                JOptionPane.showMessageDialog(this, "Key file not found: " + selected,
                        "Missing Key File", JOptionPane.ERROR_MESSAGE);
                return;
            }
            char[] passphrase = promptRecoveryPassphrase();
            if (passphrase == null) {
                return;
            }
            setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
            byte[] privBytes = null;
            try {
                privBytes = EncryptedKeyStore.loadDecryptedKey(selected, passphrase);
                VaultStorageV331.Header h = storage.loadHeader();
                try {
                    String suffix = VaultStorageV331.computeShiftSuffix(h, privBytes);
                    suffixField.setText(suffix);
                    copyBtn.setEnabled(!suffix.isEmpty());
                    statusInfoLabel.setText("Decrypted in RAM, computed suffix, and wiped private key bytes.");
                } finally {
                    h.wipe();
                }
            } catch (AEADBadTagException ex) {
                suffixField.setText("");
                copyBtn.setEnabled(false);
                JOptionPane.showMessageDialog(this,
                        "Wrong Recovery Passphrase or tampered .svkey file.",
                        "Decryption Failed", JOptionPane.ERROR_MESSAGE);
            } catch (Exception ex) {
                suffixField.setText("");
                copyBtn.setEnabled(false);
                JOptionPane.showMessageDialog(this,
                        "Failed to recover suffix: " + ex.getMessage(),
                        "Recovery Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                setCursor(Cursor.getDefaultCursor());
                VaultStorage.wipe(passphrase);
                VaultStorage.wipe(privBytes);
            }
        }

        private void computeFromPastedBase64() {
            char[] rawChars = pasteKeyField.getPassword();
            char[] trimmed = VaultStorage.trimChars(rawChars);
            byte[] privBytes = null;
            try {
                if (trimmed.length == 0) {
                    JOptionPane.showMessageDialog(this, "Please paste a Base64 X25519 private key.",
                            "Key Required", JOptionPane.WARNING_MESSAGE);
                    return;
                }
                privBytes = VaultStorage.decodeBase64Chars(trimmed);
                VaultStorageV331.Header h = storage.loadHeader();
                try {
                    String suffix = VaultStorageV331.computeShiftSuffix(h, privBytes);
                    suffixField.setText(suffix);
                    copyBtn.setEnabled(!suffix.isEmpty());
                } finally {
                    h.wipe();
                }
            } catch (Exception ex) {
                suffixField.setText("");
                copyBtn.setEnabled(false);
                JOptionPane.showMessageDialog(this,
                        "Failed to compute suffix: " + ex.getMessage(),
                        "Recovery Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                VaultStorage.wipe(rawChars);
                VaultStorage.wipe(trimmed);
                VaultStorage.wipe(privBytes);
            }
        }

        private char[] promptRecoveryPassphrase() {
            JPasswordField passField = new JPasswordField(24);
            char echo = passField.getEchoChar();
            JCheckBox show = new JCheckBox("Show passphrase");
            show.addActionListener(e -> passField.setEchoChar(show.isSelected() ? (char) 0 : echo));
            JPanel panel = new JPanel(new GridLayout(0, 1, 4, 4));
            panel.add(new JLabel("Enter Recovery Passphrase to decrypt .svkey in RAM:"));
            panel.add(passField);
            panel.add(show);
            int choice = JOptionPane.showConfirmDialog(this, panel,
                    "Unlock Encrypted Owner Key", JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE);
            char[] raw = passField.getPassword();
            passField.setText("");
            if (choice != JOptionPane.OK_OPTION) {
                VaultStorage.wipe(raw);
                return null;
            }
            return raw;
        }

        private void handleCopySuffix() {
            String suffix = suffixField.getText();
            if (suffix == null || suffix.isEmpty()) {
                return;
            }
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(suffix), null);
            statusInfoLabel.setText("Shift suffix copied to clipboard.");
        }

        private void wipeAndClose() {
            pasteKeyField.setText("");
            suffixField.setText("");
            dispose();
        }
    }
}
