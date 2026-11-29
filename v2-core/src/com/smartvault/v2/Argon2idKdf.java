package com.smartvault.v2;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Pure-Java implementation of RFC 9106 Argon2id (version 0x13) using an internal
 * RFC 7693 BLAKE2b-512 compression engine and variable-length H' hash.
 * <p>
 * Default OWASP-aligned parameters for SmartVault v2.2.0:
 * {@code memoryKiB = 65536} (64 MiB), {@code iterations = 3}, {@code parallelism = 1},
 * {@code outputLength = 32} bytes.
 */
public final class Argon2idKdf {

    public static final int VERSION_13 = 0x13;
    public static final int TYPE_ARGON2ID = 2;

    public static final int DEFAULT_MEMORY_KIB = 65_536; // 64 MiB
    public static final int DEFAULT_ITERATIONS = 3;
    public static final int DEFAULT_PARALLELISM = 1;
    public static final int DEFAULT_OUTPUT_LENGTH = 32;

    private static final int BLOCK_LONGS = 128; // 1024 bytes
    private static final int SYNC_POINTS = 4;

    private Argon2idKdf() {
    }

    /**
     * Derives a 256-bit AES {@link SecretKey} using default OWASP parameters
     * (64 MiB, t=3, p=1) and wipes the input {@code password} copy and derived bytes.
     */
    public static SecretKey deriveAes256Key(char[] password, byte[] salt, byte[] secret, byte[] ad) {
        byte[] pwBytes = charsToUtf8Bytes(password);
        byte[] raw = null;
        try {
            raw = derive(
                    pwBytes,
                    salt,
                    secret,
                    ad,
                    DEFAULT_PARALLELISM,
                    DEFAULT_OUTPUT_LENGTH,
                    DEFAULT_MEMORY_KIB,
                    DEFAULT_ITERATIONS
            );
            return new SecretKeySpec(raw, "AES");
        } finally {
            wipe(pwBytes);
            wipe(raw);
        }
    }

    /**
     * Computes RFC 9106 Argon2id (v=0x13) tag bytes and wipes all internal memory blocks
     * and temporary buffers before returning.
     */
    public static byte[] derive(
            byte[] password,
            byte[] salt,
            byte[] secret,
            byte[] associatedData,
            int parallelism,
            int outputLength,
            int memoryKiB,
            int iterations
    ) {
        if (parallelism < 1) {
            throw new IllegalArgumentException("parallelism must be >= 1");
        }
        if (outputLength < 4) {
            throw new IllegalArgumentException("outputLength must be >= 4");
        }
        if (iterations < 1) {
            throw new IllegalArgumentException("iterations must be >= 1");
        }
        if (memoryKiB < 8 * parallelism) {
            throw new IllegalArgumentException("memoryKiB must be >= 8 * parallelism");
        }

        byte[] pwd = (password != null) ? password : new byte[0];
        byte[] slt = (salt != null) ? salt : new byte[0];
        byte[] sec = (secret != null) ? secret : new byte[0];
        byte[] ad = (associatedData != null) ? associatedData : new byte[0];

        int segmentLength = memoryKiB / (SYNC_POINTS * parallelism);
        int laneLength = segmentLength * SYNC_POINTS;
        int memoryBlocks = laneLength * parallelism;

        long[][][] memory = new long[parallelism][laneLength][BLOCK_LONGS];
        byte[] h0 = null;
        byte[] h0Plus = null;
        byte[] blockBytes = null;
        long[] tempBlock = new long[BLOCK_LONGS];
        long[] addressBlock = new long[BLOCK_LONGS];
        long[] inputBlock = new long[BLOCK_LONGS];
        long[] zeroBlock = new long[BLOCK_LONGS];
        long[] finalBlock = new long[BLOCK_LONGS];
        byte[] finalBytes = null;

        try {
            h0 = computeH0(pwd, slt, sec, ad, parallelism, outputLength, memoryKiB, iterations);
            h0Plus = new byte[h0.length + 8];
            System.arraycopy(h0, 0, h0Plus, 0, h0.length);

            for (int lane = 0; lane < parallelism; lane++) {
                putLe32(h0Plus, h0.length + 4, lane);

                putLe32(h0Plus, h0.length, 0);
                blockBytes = blake2bLong(h0Plus, 1024);
                bytesToLongsLe(blockBytes, memory[lane][0]);
                wipe(blockBytes);
                blockBytes = null;

                putLe32(h0Plus, h0.length, 1);
                blockBytes = blake2bLong(h0Plus, 1024);
                bytesToLongsLe(blockBytes, memory[lane][1]);
                wipe(blockBytes);
                blockBytes = null;
            }

            for (int pass = 0; pass < iterations; pass++) {
                for (int slice = 0; slice < SYNC_POINTS; slice++) {
                    for (int lane = 0; lane < parallelism; lane++) {
                        fillSegment(
                                memory,
                                pass,
                                lane,
                                slice,
                                laneLength,
                                segmentLength,
                                memoryBlocks,
                                iterations,
                                parallelism,
                                tempBlock,
                                addressBlock,
                                inputBlock,
                                zeroBlock
                        );
                    }
                }
            }

            for (int lane = 0; lane < parallelism; lane++) {
                long[] lastInLane = memory[lane][laneLength - 1];
                for (int k = 0; k < BLOCK_LONGS; k++) {
                    finalBlock[k] ^= lastInLane[k];
                }
            }

            finalBytes = new byte[BLOCK_LONGS * 8];
            longsToBytesLe(finalBlock, finalBytes);
            return blake2bLong(finalBytes, outputLength);
        } finally {
            wipe(h0);
            wipe(h0Plus);
            wipe(blockBytes);
            wipe(finalBytes);
            wipe(tempBlock);
            wipe(addressBlock);
            wipe(inputBlock);
            wipe(zeroBlock);
            wipe(finalBlock);
            for (int lane = 0; lane < parallelism; lane++) {
                for (int b = 0; b < laneLength; b++) {
                    wipe(memory[lane][b]);
                }
            }
        }
    }

    private static void fillSegment(
            long[][][] memory,
            int pass,
            int lane,
            int slice,
            int laneLength,
            int segmentLength,
            int memoryBlocks,
            int iterations,
            int parallelism,
            long[] tempBlock,
            long[] addressBlock,
            long[] inputBlock,
            long[] zeroBlock
    ) {
        boolean dataIndependent = (pass == 0 && slice < 2);
        int startIdx = (pass == 0 && slice == 0) ? 2 : 0;

        if (dataIndependent) {
            Arrays.fill(inputBlock, 0L);
            inputBlock[0] = Integer.toUnsignedLong(pass);
            inputBlock[1] = Integer.toUnsignedLong(lane);
            inputBlock[2] = Integer.toUnsignedLong(slice);
            inputBlock[3] = Integer.toUnsignedLong(memoryBlocks);
            inputBlock[4] = Integer.toUnsignedLong(iterations);
            inputBlock[5] = Integer.toUnsignedLong(TYPE_ARGON2ID);
            inputBlock[6] = 0L;
        }

        for (int index = startIdx; index < segmentLength; index++) {
            int currOffset = slice * segmentLength + index;
            int prevOffset = (currOffset == 0) ? (laneLength - 1) : (currOffset - 1);

            long pseudoRand;
            if (dataIndependent) {
                if (index % BLOCK_LONGS == 0 || index == startIdx) {
                    // Advance counter for each 128-address block needed in this segment
                    long counter = (index / BLOCK_LONGS) + 1L;
                    inputBlock[6] = counter;
                    compressBlock(zeroBlock, inputBlock, tempBlock, false);
                    compressBlock(zeroBlock, tempBlock, addressBlock, false);
                }
                pseudoRand = addressBlock[index % BLOCK_LONGS];
            } else {
                pseudoRand = memory[lane][prevOffset][0];
            }

            int j1 = (int) pseudoRand;
            int j2 = (int) (pseudoRand >>> 32);

            int refLane = (pass == 0 && slice == 0)
                    ? lane
                    : Integer.remainderUnsigned(j2, parallelism);

            int refAreaSize;
            if (pass == 0) {
                if (slice == 0) {
                    refAreaSize = index - 1;
                } else if (refLane == lane) {
                    refAreaSize = slice * segmentLength + index - 1;
                } else {
                    refAreaSize = slice * segmentLength - ((index == 0) ? 1 : 0);
                }
            } else {
                if (refLane == lane) {
                    refAreaSize = laneLength - segmentLength + index - 1;
                } else {
                    refAreaSize = laneLength - segmentLength - ((index == 0) ? 1 : 0);
                }
            }

            long j1Unsigned = Integer.toUnsignedLong(j1);
            long x = (j1Unsigned * j1Unsigned) >>> 32;
            long y = (Integer.toUnsignedLong(refAreaSize) * x) >>> 32;
            long z = Integer.toUnsignedLong(refAreaSize) - 1L - y;

            int startPos = (pass == 0 || slice == SYNC_POINTS - 1)
                    ? 0
                    : (slice + 1) * segmentLength;
            int refIndex = (int) ((Integer.toUnsignedLong(startPos) + z) % Integer.toUnsignedLong(laneLength));

            compressBlock(
                    memory[lane][prevOffset],
                    memory[refLane][refIndex],
                    memory[lane][currOffset],
                    pass != 0
            );
        }
    }

    private static void compressBlock(long[] x, long[] y, long[] out, boolean xorIntoOut) {
        long[] r = new long[BLOCK_LONGS];
        long[] z = new long[BLOCK_LONGS];
        try {
            for (int i = 0; i < BLOCK_LONGS; i++) {
                long v = x[i] ^ y[i];
                r[i] = v;
                z[i] = v;
            }

            // Apply Blake2b permutation P across 8 rows of 16 longs
            for (int row = 0; row < 8; row++) {
                int base = row * 16;
                permute16(
                        z,
                        base, base + 1, base + 2, base + 3,
                        base + 4, base + 5, base + 6, base + 7,
                        base + 8, base + 9, base + 10, base + 11,
                        base + 12, base + 13, base + 14, base + 15
                );
            }

            // Apply Blake2b permutation P across 8 columns (pairs of longs per row)
            for (int col = 0; col < 8; col++) {
                int c = col * 2;
                permute16(
                        z,
                        c, c + 1, 16 + c, 17 + c,
                        32 + c, 33 + c, 48 + c, 49 + c,
                        64 + c, 65 + c, 80 + c, 81 + c,
                        96 + c, 97 + c, 112 + c, 113 + c
                );
            }

            if (xorIntoOut) {
                for (int i = 0; i < BLOCK_LONGS; i++) {
                    out[i] ^= z[i] ^ r[i];
                }
            } else {
                for (int i = 0; i < BLOCK_LONGS; i++) {
                    out[i] = z[i] ^ r[i];
                }
            }
        } finally {
            wipe(r);
            wipe(z);
        }
    }

    private static void permute16(
            long[] v,
            int i0, int i1, int i2, int i3,
            int i4, int i5, int i6, int i7,
            int i8, int i9, int i10, int i11,
            int i12, int i13, int i14, int i15
    ) {
        gb(v, i0, i4, i8, i12);
        gb(v, i1, i5, i9, i13);
        gb(v, i2, i6, i10, i14);
        gb(v, i3, i7, i11, i15);

        gb(v, i0, i5, i10, i15);
        gb(v, i1, i6, i11, i12);
        gb(v, i2, i7, i8, i13);
        gb(v, i3, i4, i9, i14);
    }

    private static void gb(long[] v, int ia, int ib, int ic, int id) {
        long a = v[ia];
        long b = v[ib];
        long c = v[ic];
        long d = v[id];

        a = a + b + 2L * (a & 0xFFFFFFFFL) * (b & 0xFFFFFFFFL);
        d = Long.rotateRight(d ^ a, 32);
        c = c + d + 2L * (c & 0xFFFFFFFFL) * (d & 0xFFFFFFFFL);
        b = Long.rotateRight(b ^ c, 24);

        a = a + b + 2L * (a & 0xFFFFFFFFL) * (b & 0xFFFFFFFFL);
        d = Long.rotateRight(d ^ a, 16);
        c = c + d + 2L * (c & 0xFFFFFFFFL) * (d & 0xFFFFFFFFL);
        b = Long.rotateRight(b ^ c, 63);

        v[ia] = a;
        v[ib] = b;
        v[ic] = c;
        v[id] = d;
    }

    private static byte[] computeH0(
            byte[] pwd, byte[] slt, byte[] sec, byte[] ad,
            int p, int outLen, int memKiB, int t
    ) {
        int totalLen = 24 + 4 + pwd.length + 4 + slt.length + 4 + sec.length + 4 + ad.length;
        byte[] buf = new byte[totalLen];
        try {
            int pos = 0;
            putLe32(buf, pos, p); pos += 4;
            putLe32(buf, pos, outLen); pos += 4;
            putLe32(buf, pos, memKiB); pos += 4;
            putLe32(buf, pos, t); pos += 4;
            putLe32(buf, pos, VERSION_13); pos += 4;
            putLe32(buf, pos, TYPE_ARGON2ID); pos += 4;

            putLe32(buf, pos, pwd.length); pos += 4;
            System.arraycopy(pwd, 0, buf, pos, pwd.length); pos += pwd.length;

            putLe32(buf, pos, slt.length); pos += 4;
            System.arraycopy(slt, 0, buf, pos, slt.length); pos += slt.length;

            putLe32(buf, pos, sec.length); pos += 4;
            System.arraycopy(sec, 0, buf, pos, sec.length); pos += sec.length;

            putLe32(buf, pos, ad.length); pos += 4;
            System.arraycopy(ad, 0, buf, pos, ad.length);

            return blake2b(buf, 64);
        } finally {
            wipe(buf);
        }
    }

    /**
     * RFC 9106 variable-length hash function H'.
     */
    private static byte[] blake2bLong(byte[] input, int outLen) {
        byte[] prefixed = new byte[4 + input.length];
        putLe32(prefixed, 0, outLen);
        System.arraycopy(input, 0, prefixed, 4, input.length);

        if (outLen <= 64) {
            try {
                return blake2b(prefixed, outLen);
            } finally {
                wipe(prefixed);
            }
        }

        byte[] out = new byte[outLen];
        byte[] v = null;
        try {
            int r = ((outLen + 31) / 32) - 2;
            v = blake2b(prefixed, 64);
            System.arraycopy(v, 0, out, 0, 32);

            int outPos = 32;
            for (int i = 2; i <= r; i++) {
                byte[] next = blake2b(v, 64);
                wipe(v);
                v = next;
                System.arraycopy(v, 0, out, outPos, 32);
                outPos += 32;
            }

            int remaining = outLen - 32 * r;
            byte[] last = blake2b(v, remaining);
            try {
                System.arraycopy(last, 0, out, outPos, remaining);
            } finally {
                wipe(last);
            }
            return out;
        } finally {
            wipe(prefixed);
            wipe(v);
        }
    }

    // --- RFC 7693 BLAKE2b-512 ---

    private static final long[] BLAKE2B_IV = {
            0x6a09e667f3bcc908L, 0xbb67ae8584caa73bL,
            0x3c6ef372fe94f82bL, 0xa54ff53a5f1d36f1L,
            0x510e527fade682d1L, 0x9b05688c2b3e6c1fL,
            0x1f83d9abfb41bd6bL, 0x5be0cd19137e2179L
    };

    private static final byte[][] BLAKE2B_SIGMA = {
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
            {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
            {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
            {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
            {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
            {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
            {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
            {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
            {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
            {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
            {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}
    };

    static byte[] blake2b(byte[] input, int outLen) {
        if (outLen < 1 || outLen > 64) {
            throw new IllegalArgumentException("BLAKE2b outLen must be in 1..64");
        }
        long[] h = Arrays.copyOf(BLAKE2B_IV, 8);
        h[0] ^= 0x01010000L | (outLen & 0xFFL);

        byte[] block = new byte[128];
        long[] m = new long[16];
        long[] v = new long[16];
        byte[] digest = new byte[64];

        try {
            if (input.length == 0) {
                blake2bCompress(h, block, m, v, 0L, true);
            } else {
                int pos = 0;
                while (pos < input.length) {
                    int remaining = input.length - pos;
                    int take = Math.min(128, remaining);
                    boolean last = (pos + 128 >= input.length);
                    Arrays.fill(block, (byte) 0);
                    System.arraycopy(input, pos, block, 0, take);
                    pos += take;
                    blake2bCompress(h, block, m, v, pos, last);
                }
            }
            longsToBytesLe(h, digest);
            return Arrays.copyOf(digest, outLen);
        } finally {
            wipe(h);
            wipe(block);
            wipe(m);
            wipe(v);
            wipe(digest);
        }
    }

    private static void blake2bCompress(long[] h, byte[] block, long[] m, long[] v, long t0, boolean last) {
        bytesToLongsLe(block, m);
        System.arraycopy(h, 0, v, 0, 8);
        System.arraycopy(BLAKE2B_IV, 0, v, 8, 8);
        v[12] ^= t0;
        if (last) {
            v[14] ^= -1L;
        }

        for (int r = 0; r < 12; r++) {
            byte[] s = BLAKE2B_SIGMA[r];
            blake2bG(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            blake2bG(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            blake2bG(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            blake2bG(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            blake2bG(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            blake2bG(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            blake2bG(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            blake2bG(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }

        for (int i = 0; i < 8; i++) {
            h[i] ^= v[i] ^ v[i + 8];
        }
    }

    private static void blake2bG(long[] v, int a, int b, int c, int d, long x, long y) {
        v[a] = v[a] + v[b] + x;
        v[d] = Long.rotateRight(v[d] ^ v[a], 32);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 24);
        v[a] = v[a] + v[b] + y;
        v[d] = Long.rotateRight(v[d] ^ v[a], 16);
        v[c] = v[c] + v[d];
        v[b] = Long.rotateRight(v[b] ^ v[c], 63);
    }

    // --- LITTLE-ENDIAN & MEMORY WIPE HELPERS ---

    private static void putLe32(byte[] dst, int offset, int val) {
        dst[offset] = (byte) val;
        dst[offset + 1] = (byte) (val >>> 8);
        dst[offset + 2] = (byte) (val >>> 16);
        dst[offset + 3] = (byte) (val >>> 24);
    }

    private static void bytesToLongsLe(byte[] src, long[] dst) {
        for (int i = 0; i < dst.length; i++) {
            int off = i * 8;
            dst[i] = ((long) src[off] & 0xFFL)
                    | (((long) src[off + 1] & 0xFFL) << 8)
                    | (((long) src[off + 2] & 0xFFL) << 16)
                    | (((long) src[off + 3] & 0xFFL) << 24)
                    | (((long) src[off + 4] & 0xFFL) << 32)
                    | (((long) src[off + 5] & 0xFFL) << 40)
                    | (((long) src[off + 6] & 0xFFL) << 48)
                    | (((long) src[off + 7] & 0xFFL) << 56);
        }
    }

    private static void longsToBytesLe(long[] src, byte[] dst) {
        for (int i = 0; i < src.length; i++) {
            long v = src[i];
            int off = i * 8;
            dst[off] = (byte) v;
            dst[off + 1] = (byte) (v >>> 8);
            dst[off + 2] = (byte) (v >>> 16);
            dst[off + 3] = (byte) (v >>> 24);
            dst[off + 4] = (byte) (v >>> 32);
            dst[off + 5] = (byte) (v >>> 40);
            dst[off + 6] = (byte) (v >>> 48);
            dst[off + 7] = (byte) (v >>> 56);
        }
    }

    private static byte[] charsToUtf8Bytes(char[] chars) {
        if (chars == null) {
            return new byte[0];
        }
        ByteBuffer bb = StandardCharsets.UTF_8.encode(CharBuffer.wrap(chars));
        byte[] out = new byte[bb.remaining()];
        bb.get(out);
        if (bb.hasArray()) {
            wipe(bb.array());
        }
        return out;
    }

    private static void wipe(byte[] buf) {
        if (buf != null) {
            Arrays.fill(buf, (byte) 0);
        }
    }

    private static void wipe(long[] buf) {
        if (buf != null) {
            Arrays.fill(buf, 0L);
        }
    }
}
