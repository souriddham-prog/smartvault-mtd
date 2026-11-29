package com.smartvault.v2;
 
import javax.crypto.KeyAgreement;
import java.io.DataInputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Base64;
import java.util.Scanner;

public class OwnerResolverV2 {

    private static final Path BASE_DIR = SmartVaultV2Window.resolveBaseDir();
    private static final Path DEFAULT_HEADER_FILE = BASE_DIR.resolve("v2").resolve("vault_v2.header");
    private static final Path DEFAULT_KEY_FILE = BASE_DIR.resolve("keys").resolve("owner_private_key_v2.txt");
    private static final String SHIFT_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*";

    public static void main(String[] args) throws Exception {
        Path headerFile = (args.length > 0) ? Path.of(args[0]) : DEFAULT_HEADER_FILE;
        if (!Files.exists(headerFile)) {
            System.err.println("V2 vault header not found at: " + headerFile.toAbsolutePath());
            return;
        }

        String keyStr;
        if (Files.exists(DEFAULT_KEY_FILE)) {
            keyStr = Files.readString(DEFAULT_KEY_FILE).trim();
            System.out.println("Loaded V2 Owner Key from: " + DEFAULT_KEY_FILE.toAbsolutePath());
        } else {
            Scanner sc = new Scanner(System.in);
            System.out.print("Paste V2 Owner Private Key (Base64): ");
            keyStr = sc.nextLine().trim();
            sc.close();
        }

        byte[] privBytes = Base64.getDecoder().decode(keyStr);
        PrivateKey ownerPriv = KeyFactory.getInstance("X25519")
                .generatePrivate(new PKCS8EncodedKeySpec(privBytes));
        Arrays.fill(privBytes, (byte) 0);

        try (DataInputStream in = new DataInputStream(Files.newInputStream(headerFile))) {
            int fileCount = in.readInt();
            for (int i = 0; i < fileCount; i++) {
                System.out.println("Guarded V2 File " + (i + 1) + ": " + in.readUTF());
            }

            int shieldLevel = in.readInt();
            int attempts = in.readInt();
            boolean locked = in.readBoolean();

            if (locked) {
                System.out.println("V2 Vault is HARD LOCKED - DEK shredded!");
                return;
            }

            // Skip 5 byte arrays: vaultSalt, wrappedDek, ownerPub, bloomKey, bloomBits
            for (int skip = 0; skip < 5; skip++) {
                byte[] ignore = new byte[in.readInt()];
                in.readFully(ignore);
            }

            int count = in.readInt();
            StringBuilder suffix = new StringBuilder();
            for (int i = 0; i < count; i++) {
                byte[] ephPubBytes = new byte[in.readInt()];
                in.readFully(ephPubBytes);
                PublicKey ephPub = KeyFactory.getInstance("X25519")
                        .generatePublic(new X509EncodedKeySpec(ephPubBytes));

                KeyAgreement ka = KeyAgreement.getInstance("X25519");
                ka.init(ownerPriv);
                ka.doPhase(ephPub, true);
                byte[] sharedSecret = ka.generateSecret();
                byte[] digest = MessageDigest.getInstance("SHA-256").digest(sharedSecret);
                suffix.append(SHIFT_ALPHABET.charAt(Byte.toUnsignedInt(digest[0]) % SHIFT_ALPHABET.length()));

                Arrays.fill(sharedSecret, (byte) 0);
                Arrays.fill(digest, (byte) 0);
            }

            System.out.println("Current Shield: " + shieldLevel + " (Failed Attempts: " + attempts + ")");
            System.out.println("Append this suffix to your V2 Base Password: " + suffix);
        }
    }
}
