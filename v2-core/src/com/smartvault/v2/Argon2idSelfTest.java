package com.smartvault.v2;

import java.util.Arrays;

/**
 * Self-test verifying {@link Argon2idKdf} against the official RFC 9106 Section 5.3
 * Argon2id test vector.
 */
public final class Argon2idSelfTest {

    private static final String EXPECTED_HEX =
            "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659";

    public static void main(String[] args) {
        byte[] password = filledBytes(32, 0x01);
        byte[] salt = filledBytes(16, 0x02);
        byte[] secret = filledBytes(8, 0x03);
        byte[] ad = filledBytes(12, 0x04);

        byte[] actual = Argon2idKdf.derive(
                password,
                salt,
                secret,
                ad,
                4,   // parallelism p=4
                32,  // tag length T=32
                32,  // memoryKiB m=32
                3    // iterations t=3
        );

        String actualHex = toHex(actual);
        byte[] expected = fromHex(EXPECTED_HEX);

        System.out.println("RFC 9106 Section 5.3 Argon2id Test Vector");
        System.out.println("Expected: " + EXPECTED_HEX);
        System.out.println("Actual:   " + actualHex);

        if (!Arrays.equals(expected, actual)) {
            System.err.println("FAIL: Argon2id output did not match RFC 9106 Section 5.3!");
            System.exit(1);
        }
        System.out.println("PASS");
    }

    private static byte[] filledBytes(int len, int value) {
        byte[] out = new byte[len];
        Arrays.fill(out, (byte) value);
        return out;
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(Character.forDigit((b >>> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String hex) {
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
