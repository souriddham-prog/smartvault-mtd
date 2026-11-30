package com.smartvault.v2;

import javax.crypto.AEADBadTagException;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTabbedPane;
import javax.swing.JTextField;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.BorderLayout;
import java.awt.Cursor;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Modal Swing recovery dialog for SmartVault v2.3.0.
 * <p>
 * Opens {@code ~/.smartvault/keys/} directly with a {@code *.svkey} filter, prompts for the
 * Recovery Passphrase, decrypts the X25519 private key strictly in RAM via
 * {@link EncryptedKeyStore}, computes the shift suffix from {@code vault_v23.header},
 * and wipes decrypted key bytes immediately. Also retains a fallback tab for pasting
 * a raw Base64 X25519 private key for air-gapped workflows.
 */
public class RecoveryDialogV23 extends JDialog {

    private final VaultStorageV23 storage;

    private final JLabel headerInfoLabel = new JLabel("Reading vault_v23.header...");
    private final JTabbedPane tabs = new JTabbedPane();

    // Tab 1: Encrypted .svkey
    private final JTextField keyPathField = new JTextField(32);
    private final JButton loadFileBtn = new JButton("Load Key File...");
    private final JButton decryptComputeBtn = new JButton("Decrypt & Compute Suffix");
    private final JLabel encryptedStatusLabel =
            new JLabel("Select an encrypted .svkey file from ~/.smartvault/keys/.");

    // Tab 2: Fallback Raw Base64 Key
    private final JPasswordField pasteKeyField = new JPasswordField(34);
    private final char defaultEchoChar;
    private final JCheckBox showPasteKeyCheck = new JCheckBox("Show key");
    private final JButton computeRawBtn = new JButton("Compute Suffix");

    // Shared output
    private final JTextField suffixField = new JTextField(24);
    private final JButton copyBtn = new JButton("Copy Suffix");
    private final JButton closeBtn = new JButton("Close");

    public RecoveryDialogV23(Frame owner, VaultStorageV23 storage) {
        super(owner, "V2.3 Owner Shield Recovery (Encrypted .svkey / X25519)", true);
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

        // Tab 1: Encrypted .svkey
        JPanel svkeyPanel = new JPanel(new GridBagLayout());
        svkeyPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        GridBagConstraints g1 = new GridBagConstraints();
        g1.insets = new Insets(4, 4, 4, 4);
        g1.anchor = GridBagConstraints.WEST;
        g1.fill = GridBagConstraints.HORIZONTAL;

        g1.gridx = 0;
        g1.gridy = 0;
        svkeyPanel.add(new JLabel("Encrypted Key File (.svkey):"), g1);

        g1.gridx = 1;
        g1.weightx = 1.0;
        keyPathField.setEditable(false);
        keyPathField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        if (Files.exists(storage.getOwnerKeyFile())) {
            keyPathField.setText(storage.getOwnerKeyFile().toAbsolutePath().toString());
        }
        svkeyPanel.add(keyPathField, g1);

        g1.gridx = 2;
        g1.weightx = 0.0;
        svkeyPanel.add(loadFileBtn, g1);

        g1.gridx = 1;
        g1.gridy = 1;
        g1.gridwidth = 2;
        encryptedStatusLabel.setFont(encryptedStatusLabel.getFont().deriveFont(Font.ITALIC, 11f));
        svkeyPanel.add(encryptedStatusLabel, g1);

        g1.gridx = 1;
        g1.gridy = 2;
        g1.gridwidth = 2;
        g1.fill = GridBagConstraints.NONE;
        g1.anchor = GridBagConstraints.EAST;
        svkeyPanel.add(decryptComputeBtn, g1);

        // Tab 2: Fallback Raw Base64
        JPanel rawPanel = new JPanel(new GridBagLayout());
        rawPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        GridBagConstraints g2 = new GridBagConstraints();
        g2.insets = new Insets(4, 4, 4, 4);
        g2.anchor = GridBagConstraints.WEST;
        g2.fill = GridBagConstraints.HORIZONTAL;

        g2.gridx = 0;
        g2.gridy = 0;
        rawPanel.add(new JLabel("Raw X25519 Private Key (Base64):"), g2);

        g2.gridx = 1;
        g2.weightx = 1.0;
        pasteKeyField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        rawPanel.add(pasteKeyField, g2);

        g2.gridx = 2;
        g2.weightx = 0.0;
        rawPanel.add(showPasteKeyCheck, g2);

        g2.gridx = 1;
        g2.gridy = 1;
        g2.gridwidth = 2;
        g2.fill = GridBagConstraints.NONE;
        g2.anchor = GridBagConstraints.EAST;
        rawPanel.add(computeRawBtn, g2);

        tabs.addTab("Encrypted Key (.svkey)", svkeyPanel);
        tabs.addTab("Paste Raw Base64 Key (Legacy)", rawPanel);
        root.add(tabs, BorderLayout.CENTER);

        // Bottom result panel
        JPanel south = new JPanel(new BorderLayout(8, 8));
        JPanel resultRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        resultRow.add(new JLabel("Computed Shift Suffix:"));
        suffixField.setEditable(false);
        suffixField.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        resultRow.add(suffixField);
        copyBtn.setEnabled(false);
        resultRow.add(copyBtn);

        JPanel hintAndClose = new JPanel(new BorderLayout());
        JLabel hint = new JLabel("Unlock password = <Base Password><Shift Suffix>");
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
            headerInfoLabel.setText("No vault header found at: " + storage.getHeaderFile());
            decryptComputeBtn.setEnabled(false);
            computeRawBtn.setEnabled(false);
            return;
        }
        try {
            VaultStorage.VaultHeader header = storage.loadHeader();
            if (header.hardLocked) {
                headerInfoLabel.setText("Vault is HARD LOCKED — DEK shredded; recovery impossible.");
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
                        VaultStorageV23.MAX_ATTEMPTS));
                decryptComputeBtn.setEnabled(true);
                computeRawBtn.setEnabled(true);
            }
        } catch (Exception ex) {
            headerInfoLabel.setText("Failed to read vault header: " + ex.getMessage());
            decryptComputeBtn.setEnabled(false);
            computeRawBtn.setEnabled(false);
        }
    }

    private void handleLoadKeyFile() {
        Path keysDir = storage.getKeysDir();
        try {
            Files.createDirectories(keysDir);
        } catch (Exception ignored) {
            // Fall back to user.home if directory creation fails
        }

        File startDir = Files.isDirectory(keysDir)
                ? keysDir.toFile()
                : new File(System.getProperty("user.home"));

        JFileChooser chooser = new JFileChooser(startDir);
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

        Path selected = chooser.getSelectedFile().toPath();
        keyPathField.setText(selected.toAbsolutePath().toString());
        decryptSelectedKeyFile();
    }

    private void decryptSelectedKeyFile() {
        String pathText = keyPathField.getText();
        if (pathText == null || pathText.isBlank()) {
            JOptionPane.showMessageDialog(this,
                    "Please choose an owner key file first.",
                    "Key File Required", JOptionPane.WARNING_MESSAGE);
            return;
        }

        Path selected = Path.of(pathText.trim());
        if (!Files.isRegularFile(selected)) {
            JOptionPane.showMessageDialog(this,
                    "Key file not found: " + selected,
                    "Missing Key File", JOptionPane.ERROR_MESSAGE);
            return;
        }

        boolean encrypted = EncryptedKeyStore.isEncryptedKeyFile(selected)
                || selected.getFileName().toString().toLowerCase().endsWith(".svkey");

        if (encrypted) {
            char[] passphrase = promptRecoveryPassphrase();
            if (passphrase == null) {
                return;
            }
            setCursor(Cursor.getPredefinedCursor(Cursor.WAIT_CURSOR));
            byte[] privBytes = null;
            try {
                privBytes = EncryptedKeyStore.loadDecryptedKey(selected, passphrase);
                String suffix = computeSuffixFromPrivBytes(privBytes);
                suffixField.setText(suffix);
                copyBtn.setEnabled(!suffix.isEmpty());
                encryptedStatusLabel.setText(
                        "Decrypted in RAM, computed suffix, and wiped private key bytes.");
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
        } else {
            // Optional compatibility for raw Base64 key files selected under "All Files"
            byte[] raw = null;
            char[] rawChars = null;
            byte[] privBytes = null;
            try {
                raw = Files.readAllBytes(selected);
                rawChars = new char[raw.length];
                for (int i = 0; i < raw.length; i++) {
                    rawChars[i] = (char) (raw[i] & 0xFF);
                }
                privBytes = VaultStorage.decodeBase64Chars(rawChars);
                String suffix = computeSuffixFromPrivBytes(privBytes);
                suffixField.setText(suffix);
                copyBtn.setEnabled(!suffix.isEmpty());
                encryptedStatusLabel.setText("Loaded raw Base64 key file and wiped key bytes from RAM.");
            } catch (Exception ex) {
                suffixField.setText("");
                copyBtn.setEnabled(false);
                JOptionPane.showMessageDialog(this,
                        "Invalid key file: " + ex.getMessage(),
                        "Recovery Error", JOptionPane.ERROR_MESSAGE);
            } finally {
                VaultStorage.wipe(raw);
                VaultStorage.wipe(rawChars);
                VaultStorage.wipe(privBytes);
            }
        }
    }

    private void computeFromPastedBase64() {
        char[] rawChars = pasteKeyField.getPassword();
        char[] trimmed = VaultStorage.trimChars(rawChars);
        byte[] privBytes = null;
        try {
            if (trimmed.length == 0) {
                JOptionPane.showMessageDialog(this,
                        "Please paste a Base64 X25519 private key.",
                        "Key Required", JOptionPane.WARNING_MESSAGE);
                return;
            }
            privBytes = VaultStorage.decodeBase64Chars(trimmed);
            String suffix = computeSuffixFromPrivBytes(privBytes);
            suffixField.setText(suffix);
            copyBtn.setEnabled(!suffix.isEmpty());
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

    private String computeSuffixFromPrivBytes(byte[] privBytes) throws Exception {
        VaultStorage.VaultHeader header = storage.loadHeader();
        if (header.hardLocked) {
            throw new IllegalStateException("Vault is HARD LOCKED — DEK has been shredded.");
        }
        if (header.challengePubKeys.isEmpty()) {
            return "";
        }
        return VaultStorage.computeShiftSuffix(privBytes, header.challengePubKeys);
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

        int choice = JOptionPane.showConfirmDialog(
                this,
                panel,
                "Unlock Encrypted Owner Key",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE);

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
        encryptedStatusLabel.setText("Shift suffix copied to clipboard.");
    }

    private void wipeAndClose() {
        pasteKeyField.setText("");
        suffixField.setText("");
        dispose();
    }
}
