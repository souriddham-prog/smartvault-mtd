package com.smartvault.v3;

import com.smartvault.v2.EncryptedKeyStore;
import com.smartvault.v2.VaultStorage;

import javax.swing.*;
import javax.swing.filechooser.FileNameExtensionFilter;
import java.awt.*;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;

/** Minimal v3.3 desktop front end. Sensitive values are cleared after each action. */
public final class SmartVaultV33Window extends JFrame {
    private final VaultStorageV33 storage = new VaultStorageV33();
    private final JTextArea log = new JTextArea(14, 60);
    private final JPasswordField password = new JPasswordField(20);
    private final JTextField share = new JTextField(28);
    private VaultStorageV33.Header header;
    private byte[] activePepper;
    private VaultStorageV33.Workspace active;

    public SmartVaultV33Window() {
        super("SmartVault v3.3");
        setDefaultCloseOperation(DO_NOTHING_ON_CLOSE);
        setLayout(new BorderLayout(8, 8));
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT));
        row.add(new JLabel("Password:")); row.add(password); row.add(new JLabel("Share 2 path / Share 3 token:")); row.add(share);
        JButton browse = new JButton("Browse Share...");
        JButton setup = new JButton("Initialize...");
        JButton unlock = new JButton("Unlock");
        JButton relock = new JButton("Re-Lock");
        row.add(browse); row.add(setup); row.add(unlock); row.add(relock);
        add(row, BorderLayout.NORTH); log.setEditable(false); add(new JScrollPane(log), BorderLayout.CENTER);
        browse.addActionListener(e -> browseShare()); setup.addActionListener(e -> initialize());
        unlock.addActionListener(e -> unlock()); relock.addActionListener(e -> relock());
        addWindowListener(new java.awt.event.WindowAdapter() { @Override public void windowClosing(java.awt.event.WindowEvent e) { relock(); dispose(); } });
        try { storage.ensureDirectories(); if (storage.headerExists()) { header=storage.loadHeader(); status("Vault loaded."); } else status("Select Initialize to create a vault."); }
        catch(Exception ex){status("Startup failed: "+ex.getMessage());}
        pack(); setLocationRelativeTo(null);
    }

    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> { try { UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName()); } catch(Exception ignored){} new SmartVaultV33Window().setVisible(true); });
    }

    private static JFileChooser chooser(File start) { JFileChooser c=new JFileChooser(start); c.setFileHidingEnabled(false); return c; }
    private void browseShare(){JFileChooser c=chooser(storage.getVaultDir().toFile());c.setFileFilter(new FileNameExtensionFilter("SmartVault Share (*.svp)","svp"));if(c.showOpenDialog(this)==JFileChooser.APPROVE_OPTION)share.setText(c.getSelectedFile().getAbsolutePath());}
    private void initialize(){
        JFileChooser c=chooser(new java.io.File(System.getProperty("user.home")));c.setMultiSelectionEnabled(true);
        if(c.showOpenDialog(this)!=JFileChooser.APPROVE_OPTION)return;
        List<Path> files=Arrays.stream(c.getSelectedFiles()).map(java.io.File::toPath).filter(Files::isRegularFile).toList();if(files.isEmpty())return;
        char[] pw=ask("Primary password");if(pw==null)return;char[] alt=JOptionPane.showConfirmDialog(this,"Create a second workspace?","Workspace",JOptionPane.YES_NO_OPTION)==JOptionPane.YES_OPTION?ask("Second password"):new char[0];
        if(alt==null){VaultStorage.wipe(pw);return;}List<Path> altFiles=List.of();if(alt.length>0){JFileChooser a=chooser(new java.io.File(System.getProperty("user.home")));a.setMultiSelectionEnabled(true);if(a.showOpenDialog(this)==JFileChooser.APPROVE_OPTION)altFiles=Arrays.stream(a.getSelectedFiles()).map(java.io.File::toPath).filter(Files::isRegularFile).toList();}
        char[] rec=ask("Recovery passphrase (minimum 8 characters)");if(rec==null){VaultStorage.wipe(pw);VaultStorage.wipe(alt);return;}
        try{ShamirThresholdPepper.SplitResult split=storage.armVault(files,pw,altFiles,alt,rec,null,null);String token=split.share3String();split.wipeAllShares();header=storage.loadHeader();share.setText(storage.getDefaultShare2File().toString());JOptionPane.showMessageDialog(this,"Store this recovery share separately:\n"+token,"Recovery Share",JOptionPane.INFORMATION_MESSAGE);status("Vault initialized. Share 1 is stored locally; provide Share 2 or the recovery token to unlock.");}
        catch(Exception ex){status("Initialization failed: "+ex.getMessage());}
        finally{VaultStorage.wipe(pw);VaultStorage.wipe(alt);VaultStorage.wipe(rec);}
    }
    private void unlock(){if(header==null){status("No vault is loaded.");return;}char[] pw=password.getPassword();ShamirThresholdPepper.Share other=null;byte[] pepper=null,bloom=null;VaultStorageV33.Workspace result=null;
        try{String input=share.getText().trim();if(ShamirThresholdPepper.looksLikeShare3Token(input))other=ShamirThresholdPepper.parseShare3String(input);else other=ShamirThresholdPepper.loadShareFile(Path.of(input));pepper=storage.reconstructPepper(header,other);bloom=storage.decryptBloom(header,pepper);byte[] candidate=PepperedBloomFilter.encode(pw,pepper,header.salt);double similarity=PepperedBloomFilter.similarity(bloom,candidate);VaultStorage.wipe(candidate);result=storage.unlock(header,pw,pepper);if(result.matched()){active=result;activePepper=Arrays.copyOf(pepper,pepper.length);storage.restoreWorkspace(active);if(active.role()==VaultStorageV33.Role.ALTERNATE)storage.logAlternate(header,active.seed());status("Workspace unlocked (similarity "+String.format(java.util.Locale.ROOT,"%.3f",similarity)+").");}else{storage.materializeHoney(header,result.seed(),"AUTOMATED_CRACKER",pw);status("Authentication did not match; session prepared.");}}
        catch(Exception ex){status("Unlock failed: "+ex.getMessage());}
        finally{password.setText("");VaultStorage.wipe(pw);VaultStorage.wipe(pepper);VaultStorage.wipe(bloom);if(other!=null)other.wipe();if(result!=null&&result!=active)result.wipe();}}
    private void relock(){if(active==null)return;try{storage.sealWorkspace(active,true,null);status("Workspace locked.");}catch(Exception ex){status("Lock failed: "+ex.getMessage());}finally{active.wipe();active=null;VaultStorage.wipe(activePepper);activePepper=null;}}
    private char[] ask(String prompt){JPasswordField f=new JPasswordField(24);int r=JOptionPane.showConfirmDialog(this,f,prompt,JOptionPane.OK_CANCEL_OPTION,JOptionPane.PLAIN_MESSAGE);return r==JOptionPane.OK_OPTION?f.getPassword():null;}
    private void status(String s){log.append(s+System.lineSeparator());}
}