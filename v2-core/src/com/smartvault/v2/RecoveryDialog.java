package com.smartvault.v2;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JTextField;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Frame;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;

/**
 * Modal Swing dialog allowing the vault owner to compute the X25519 ECDH
 * shift suffix when {@code shieldLevel > 0}, without leaving the GUI.
 */
public class RecoveryDialog extends JDialog {

    private final VaultStorage storage;
    private final JLabel headerInfoLabel = new JLabel("Reading vault_v2.header...");
    private final JPasswordField keyField = new JPasswordField(36);
    private final char defaultEchoChar;
    private final JCheckBox showKeyCheck = new JCheckBox("Show key");
    private final JLabel keySourceLabel = new JLabel("Paste Base64 private key above or load a key file.");
    private final JButton loadFileBtn = new JButton("Load Key File...");
    private final JButton computeBtn = new JButton("Compute Suffix");
    private final JTextField suffixField = new JTextField(24);
    private final JButton copyBtn = new JButton("Copy Suffix");
    private final JButton closeBtn = new JButton("Close");

    private byte[] loadedPrivKeyBytes = null;

    public RecoveryDialog(Frame owner, VaultStorage storage) {
        super(owner, "Owner Shield Recovery (X25519)", true);
        this.storage = storage;
        this.defaultEchoChar = keyField.getEchoChar();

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

        JPanel form = new JPanel(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(4, 4, 4, 4);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;

        gbc.gridx = 0;
        gbc.gridy = 0;
        gbc.gridwidth = 3;
        headerInfoLabel.setFont(headerInfoLabel.getFont().deriveFont(Font.BOLD));
        form.add(headerInfoLabel, gbc);

        gbc.gridy = 1;
        gbc.gridwidth = 1;
        gbc.weightx = 0.0;
        form.add(new JLabel("Owner X25519 Private Key (Base64):"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        keyField.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        form.add(keyField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0.0;
        form.add(showKeyCheck, gbc);

        gbc.gridx = 1;
        gbc.gridy = 2;
        gbc.gridwidth = 2;
        keySourceLabel.setFont(keySourceLabel.getFont().deriveFont(Font.ITALIC, 11f));
        form.add(keySourceLabel, gbc);

        gbc.gridx = 0;
        gbc.gridy = 3;
        gbc.gridwidth = 1;
        gbc.weightx = 0.0;
        form.add(new JLabel("Computed Shift Suffix:"), gbc);

        gbc.gridx = 1;
        gbc.weightx = 1.0;
        suffixField.setEditable(false);
        suffixField.setFont(new Font(Font.MONOSPACED, Font.BOLD, 13));
        form.add(suffixField, gbc);

        gbc.gridx = 2;
        gbc.weightx = 0.0;
        copyBtn.setEnabled(false);
        form.add(copyBtn, gbc);

        gbc.gridx = 1;
        gbc.gridy = 4;
        gbc.gridwidth = 2;
        JLabel hint = new JLabel("Unlock password = <Base Password><Shift Suffix>");
        hint.setFont(hint.getFont().deriveFont(11f));
        form.add(hint, gbc);

        root.add(form, BorderLayout.CENTER);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.RIGHT, 8, 0));
        actions.add(loadFileBtn);
        actions.add(computeBtn);
        actions.add(closeBtn);
        root.add(actions, BorderLayout.SOUTH);

        setContentPane(root);
    }

    private void wireEvents() {
        showKeyCheck.addActionListener(e ->
                keyField.setEchoChar(showKeyCheck.isSelected() ? (char) 0 : defaultEchoChar));

        keyField.getDocument().addDocumentListener(new DocumentListener() {
            private void clearLoadedFileKey() {
                if (loadedPrivKeyBytes != null) {
                    VaultStorage.wipe(loadedPrivKeyBytes);
                    loadedPrivKeyBytes = null;
                    keySourceLabel.setText("Using pasted Base64 key.");
                }
            }

            @Override
            public void insertUpdate(DocumentEvent e) {
                clearLoadedFileKey();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                clearLoadedFileKey();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                clearLoadedFileKey();
            }
        });

        loadFileBtn.addActionListener(e -> handleLoadKeyFile());
        computeBtn.addActionListener(e -> handleCompute());
        copyBtn.addActionListener(e -> handleCopySuffix());
        closeBtn.addActionListener(e -> wipeAndClose());
    }

    private void refreshHeaderSummary() {
        if (!storage.headerExists()) {
            headerInfoLabel.setText("No vault header found at: " + storage.getHeaderFile());
            computeBtn.setEnabled(false);
            return;
        }
        try {
            VaultStorage.VaultHeader header = storage.loadHeader();
            if (header.hardLocked) {
                headerInfoLabel.setText("Vault is HARD LOCKED — DEK shredded; recovery impossible.");
                computeBtn.setEnabled(false);
            } else if (header.shieldLevel <= 0 || header.challengePubKeys.isEmpty()) {
                headerInfoLabel.setText("Shield Level is 0 — no shift suffix required.");
                computeBtn.setEnabled(false);
            } else {
                headerInfoLabel.setText(String.format(
                        "Shield Level: %d | Challenges: %d | Failed Attempts: %d/%d",
                        header.shieldLevel, header.challengePubKeys.size(),
                        header.failedAttempts, VaultStorage.MAX_ATTEMPTS));
                computeBtn.setEnabled(true);
            }
        } catch (Exception ex) {
            headerInfoLabel.setText("Failed to read vault header: " + ex.getMessage());
            computeBtn.setEnabled(false);
        }
    }

    private void handleLoadKeyFile() {
        Path defaultDir = storage.getOwnerKeyBackup().getParent();
        File startDir = (defaultDir != null && Files.isDirectory(defaultDir))
                ? defaultDir.toFile()
                : new File(System.getProperty("user.home"));

        JFileChooser chooser = new JFileChooser(startDir);
        chooser.setDialogTitle("Select owner_private_key_v2.txt");
        if (Files.exists(storage.getOwnerKeyBackup())) {
            chooser.setSelectedFile(storage.getOwnerKeyBackup().toFile());
        }
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }

        File selected = chooser.getSelectedFile();
        byte[] raw = null;
        char[] rawChars = null;
        try {
            raw = Files.readAllBytes(selected.toPath());
            rawChars = new char[raw.length];
            for (int i = 0; i < raw.length; i++) {
                rawChars[i] = (char) (raw[i] & 0xFF);
            }
            byte[] decoded = VaultStorage.decodeBase64Chars(rawChars);

            VaultStorage.wipe(loadedPrivKeyBytes);
            loadedPrivKeyBytes = decoded;
            keyField.setText("");
            keySourceLabel.setText("Loaded key file: " + selected.getName() + " (stored in memory until close)");
            handleCompute();
        } catch (Exception ex) {
            JOptionPane.showMessageDialog(this,
                    "Could not load Base64 X25519 private key: " + ex.getMessage(),
                    "Invalid Key File", JOptionPane.ERROR_MESSAGE);
        } finally {
            VaultStorage.wipe(raw);
            VaultStorage.wipe(rawChars);
        }
    }

    private void handleCompute() {
        byte[] privBytes = null;
        boolean shouldWipeLocalCopy = false;
        char[] pastedChars = null;
        try {
            if (loadedPrivKeyBytes != null) {
                privBytes = Arrays.copyOf(loadedPrivKeyBytes, loadedPrivKeyBytes.length);
                shouldWipeLocalCopy = true;
            } else {
                pastedChars = keyField.getPassword();
                char[] trimmed = VaultStorage.trimChars(pastedChars);
                try {
                    if (trimmed.length == 0) {
                        JOptionPane.showMessageDialog(this,
                                "Please paste your Base64 X25519 private key or load a key file.",
                                "Key Required", JOptionPane.WARNING_MESSAGE);
                        return;
                    }
                    privBytes = VaultStorage.decodeBase64Chars(trimmed);
                    shouldWipeLocalCopy = true;
                } finally {
                    VaultStorage.wipe(trimmed);
                }
            }

            if (!storage.headerExists()) {
                JOptionPane.showMessageDialog(this,
                        "Vault header not found at " + storage.getHeaderFile(),
                        "Missing Vault", JOptionPane.ERROR_MESSAGE);
                return;
            }

            VaultStorage.VaultHeader header = storage.loadHeader();
            if (header.hardLocked) {
                JOptionPane.showMessageDialog(this,
                        "Vault is HARD LOCKED — DEK has been shredded.",
                        "Hard Locked", JOptionPane.ERROR_MESSAGE);
                return;
            }
            if (header.challengePubKeys.isEmpty()) {
                suffixField.setText("");
                copyBtn.setEnabled(false);
                return;
            }

            String suffix = VaultStorage.computeShiftSuffix(privBytes, header.challengePubKeys);
            suffixField.setText(suffix);
            copyBtn.setEnabled(!suffix.isEmpty());
        } catch (Exception ex) {
            suffixField.setText("");
            copyBtn.setEnabled(false);
            JOptionPane.showMessageDialog(this,
                    "Failed to compute shift suffix: " + ex.getMessage(),
                    "Recovery Error", JOptionPane.ERROR_MESSAGE);
        } finally {
            VaultStorage.wipe(pastedChars);
            if (shouldWipeLocalCopy) {
                VaultStorage.wipe(privBytes);
            }
        }
    }

    private void handleCopySuffix() {
        String suffix = suffixField.getText();
        if (suffix == null || suffix.isEmpty()) {
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(suffix), null);
        keySourceLabel.setText("Shift suffix copied to clipboard.");
    }

    private void wipeAndClose() {
        VaultStorage.wipe(loadedPrivKeyBytes);
        loadedPrivKeyBytes = null;
        keyField.setText("");
        suffixField.setText("");
        dispose();
    }
}
