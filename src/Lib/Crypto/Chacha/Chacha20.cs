using System;

namespace CSharpAgent
{
    internal sealed class Poly1305
    {
        internal const int KEYLEN = 32;
        internal const int TAGLEN = 16;
        private const int BLOCK_SIZE = 16;

        private readonly uint[] r = new uint[5];   // Clamped r (5 x 26-bit limbs)
        private readonly uint[] h = new uint[5];   // Accumulator
        private readonly uint[] pad = new uint[4]; // Pad value s
        private int leftover;                      // Bytes remaining in buffer
        private readonly byte[] buffer = new byte[BLOCK_SIZE]; // Partial block buffer
        private byte finished;                     // Final block flag

        private static uint U8To32(byte[] p, int o)
        {
            return ((uint)p[o]) | ((uint)p[o + 1] << 8) | ((uint)p[o + 2] << 16) | ((uint)p[o + 3] << 24);
        }

        private static void U32To8(byte[] p, int o, uint v)
        {
            p[o] = (byte)(v & 0xff);
            p[o + 1] = (byte)((v >> 8) & 0xff);
            p[o + 2] = (byte)((v >> 16) & 0xff);
            p[o + 3] = (byte)((v >> 24) & 0xff);
        }

        internal Poly1305(byte[] key, int keyOffset)
        {
            // r &= 0xffffffc0ffffffc0ffffffc0fffffff (RFC 8439 section 2.5)
            r[0] = U8To32(key, keyOffset + 0) & 0x3ffffff;
            r[1] = (U8To32(key, keyOffset + 3) >> 2) & 0x3ffff03;
            r[2] = (U8To32(key, keyOffset + 6) >> 4) & 0x3ffc0ff;
            r[3] = (U8To32(key, keyOffset + 9) >> 6) & 0x3f03fff;
            r[4] = (U8To32(key, keyOffset + 12) >> 8) & 0x00fffff;

            // h = 0
            // pad saved for later
            pad[0] = U8To32(key, keyOffset + 16);
            pad[1] = U8To32(key, keyOffset + 20);
            pad[2] = U8To32(key, keyOffset + 24);
            pad[3] = U8To32(key, keyOffset + 28);

            leftover = 0;
            finished = 0;
        }

        // Processes complete 16-byte blocks (count must be a multiple of 16)
        private void ProcessBlocks(byte[] data, int offset, int count)
        {
            uint hibit = finished != 0 ? 0 : (1u << 24);
            uint r0, r1, r2, r3, r4;
            uint s1, s2, s3, s4;
            uint h0, h1, h2, h3, h4;
            ulong d0, d1, d2, d3, d4;
            uint c;

            int p = offset;
            int bytes = count;

            r0 = r[0]; r1 = r[1]; r2 = r[2]; r3 = r[3]; r4 = r[4];

            s1 = r1 * 5;
            s2 = r2 * 5;
            s3 = r3 * 5;
            s4 = r4 * 5;

            h0 = h[0]; h1 = h[1]; h2 = h[2]; h3 = h[3]; h4 = h[4];

            while (bytes >= BLOCK_SIZE)
            {
                // h += m[i]
                h0 += U8To32(data, p + 0) & 0x3ffffff;
                h1 += (U8To32(data, p + 3) >> 2) & 0x3ffffff;
                h2 += (U8To32(data, p + 6) >> 4) & 0x3ffffff;
                h3 += (U8To32(data, p + 9) >> 6) & 0x3ffffff;
                h4 += (U8To32(data, p + 12) >> 8) | hibit;

                // h *= r
                d0 = ((ulong)h0 * r0) + ((ulong)h1 * s4) + ((ulong)h2 * s3) + ((ulong)h3 * s2) + ((ulong)h4 * s1);
                d1 = ((ulong)h0 * r1) + ((ulong)h1 * r0) + ((ulong)h2 * s4) + ((ulong)h3 * s3) + ((ulong)h4 * s2);
                d2 = ((ulong)h0 * r2) + ((ulong)h1 * r1) + ((ulong)h2 * r0) + ((ulong)h3 * s4) + ((ulong)h4 * s3);
                d3 = ((ulong)h0 * r3) + ((ulong)h1 * r2) + ((ulong)h2 * r1) + ((ulong)h3 * r0) + ((ulong)h4 * s4);
                d4 = ((ulong)h0 * r4) + ((ulong)h1 * r3) + ((ulong)h2 * r2) + ((ulong)h3 * r1) + ((ulong)h4 * r0);

                // (partial) h %= p
                c = (uint)(d0 >> 26);
                h0 = (uint)d0 & 0x3ffffff;
                d1 += c;
                c = (uint)(d1 >> 26);
                h1 = (uint)d1 & 0x3ffffff;
                d2 += c;
                c = (uint)(d2 >> 26);
                h2 = (uint)d2 & 0x3ffffff;
                d3 += c;
                c = (uint)(d3 >> 26);
                h3 = (uint)d3 & 0x3ffffff;
                d4 += c;
                c = (uint)(d4 >> 26);
                h4 = (uint)d4 & 0x3ffffff;
                h0 += c * 5;
                c = (h0 >> 26);
                h0 = h0 & 0x3ffffff;
                h1 += c;

                p += BLOCK_SIZE;
                bytes -= BLOCK_SIZE;
            }

            h[0] = h0;
            h[1] = h1;
            h[2] = h2;
            h[3] = h3;
            h[4] = h4;
        }

        internal void Update(byte[] data, int offset, int count)
        {
            int p = offset;
            int bytes = count;

            // Handle leftover
            if (leftover != 0)
            {
                int want = BLOCK_SIZE - leftover;
                if (want > bytes)
                    want = bytes;
                Array.Copy(data, p, buffer, leftover, want);
                bytes -= want;
                p += want;
                leftover += want;
                if (leftover < BLOCK_SIZE)
                    return;
                ProcessBlocks(buffer, 0, BLOCK_SIZE);
                leftover = 0;
            }

            // Process full blocks
            if (bytes >= BLOCK_SIZE)
            {
                int want = bytes & ~(BLOCK_SIZE - 1);
                ProcessBlocks(data, p, want);
                p += want;
                bytes -= want;
            }

            // Store leftover
            if (bytes > 0)
            {
                Array.Copy(data, p, buffer, leftover, bytes);
                leftover += bytes;
            }
        }

        internal void Finish(byte[] mac, int macOffset)
        {
            uint h0, h1, h2, h3, h4, c;
            uint g0, g1, g2, g3, g4;
            ulong f;
            uint mask;

            // Process the remaining block
            if (leftover != 0)
            {
                int i = leftover;
                buffer[i++] = 1;
                for (; i < BLOCK_SIZE; i++)
                    buffer[i] = 0;
                finished = 1;
                ProcessBlocks(buffer, 0, BLOCK_SIZE);
            }

            // Fully carry h
            h0 = h[0]; h1 = h[1]; h2 = h[2]; h3 = h[3]; h4 = h[4];

            c = h1 >> 26;
            h1 &= 0x3ffffff;
            h2 += c;
            c = h2 >> 26;
            h2 &= 0x3ffffff;
            h3 += c;
            c = h3 >> 26;
            h3 &= 0x3ffffff;
            h4 += c;
            c = h4 >> 26;
            h4 &= 0x3ffffff;
            h0 += c * 5;
            c = h0 >> 26;
            h0 &= 0x3ffffff;
            h1 += c;

            // Compute h + -p
            g0 = h0 + 5;
            c = g0 >> 26;
            g0 &= 0x3ffffff;
            g1 = h1 + c;
            c = g1 >> 26;
            g1 &= 0x3ffffff;
            g2 = h2 + c;
            c = g2 >> 26;
            g2 &= 0x3ffffff;
            g3 = h3 + c;
            c = g3 >> 26;
            g3 &= 0x3ffffff;
            g4 = h4 + c - (1u << 26);

            // Select h if h < p, or h + -p if h >= p
            mask = (g4 >> 31) - 1;
            g0 &= mask;
            g1 &= mask;
            g2 &= mask;
            g3 &= mask;
            g4 &= mask;
            mask = ~mask;
            h0 = (h0 & mask) | g0;
            h1 = (h1 & mask) | g1;
            h2 = (h2 & mask) | g2;
            h3 = (h3 & mask) | g3;
            h4 = (h4 & mask) | g4;

            // h = h % (2^128)
            h0 = (h0 | (h1 << 26)) & 0xffffffff;
            h1 = ((h1 >> 6) | (h2 << 20)) & 0xffffffff;
            h2 = ((h2 >> 12) | (h3 << 14)) & 0xffffffff;
            h3 = ((h3 >> 18) | (h4 << 8)) & 0xffffffff;

            // mac = (h + pad) % (2^128)
            f = (ulong)h0 + pad[0];
            h0 = (uint)f;
            f = (ulong)h1 + pad[1] + (f >> 32);
            h1 = (uint)f;
            f = (ulong)h2 + pad[2] + (f >> 32);
            h2 = (uint)f;
            f = (ulong)h3 + pad[3] + (f >> 32);
            h3 = (uint)f;

            U32To8(mac, macOffset + 0, h0);
            U32To8(mac, macOffset + 4, h1);
            U32To8(mac, macOffset + 8, h2);
            U32To8(mac, macOffset + 12, h3);

            // Zero out the state
            Array.Clear(h, 0, h.Length);
            Array.Clear(r, 0, r.Length);
            Array.Clear(pad, 0, pad.Length);
        }
    }

    internal sealed class ChaCha20Poly1305
    {
        internal const int BLOCKLEN = 64;  // ChaCha20 block size
        internal const int IV_LENGTH = 12;  // TLS 1.3 nonce size (96 bits)

        private static readonly byte[] Expand32 = Ascii("expand 32-byte k");
        private static readonly byte[] Expand16 = Ascii("expand 16-byte k");

        private static byte[] Ascii(string s)
        {
            var b = new byte[s.Length];
            for (var i = 0; i < s.Length; i++)
                b[i] = (byte)s[i];
            return b;
        }

        private static uint U8To32Little(byte[] p, int o)
        {
            return ((uint)p[o]) | ((uint)p[o + 1] << 8) | ((uint)p[o + 2] << 16) | ((uint)p[o + 3] << 24);
        }

        private static void U32To8Little(byte[] p, int o, uint v)
        {
            p[o] = (byte)(v & 0xFF);
            p[o + 1] = (byte)((v >> 8) & 0xFF);
            p[o + 2] = (byte)((v >> 16) & 0xFF);
            p[o + 3] = (byte)((v >> 24) & 0xFF);
        }

        private static uint Plus(uint v, uint w)
        {
            return unchecked(v + w);
        }

        private static void QuarterRound(ref uint a, ref uint b, ref uint c, ref uint d)
        {
            a = Plus(a, b); d = Rotl32(d ^ a, 16);
            c = Plus(c, d); b = Rotl32(b ^ c, 12);
            a = Plus(a, b); d = Rotl32(d ^ a, 8);
            c = Plus(c, d); b = Rotl32(b ^ c, 7);
        }

        private static uint Rotl32(uint x, int n)
        {
            return (x << n) | (x >> (32 - n));
        }

        private readonly uint[] state = new uint[16];
        private readonly byte[] ks = new byte[BLOCKLEN]; // Keystream buffer for partial blocks
        private byte unused;                             // Unused bytes remaining in keystream buffer

        // Sets up the encryption key (16 or 32 bytes)
        internal bool KeySetup(byte[] key, int offset, int count)
        {
            uint keyBits = (uint)count * 8;
            if (keyBits != 128 && keyBits != 256)
                return false;

            int k = offset;

            state[4] = U8To32Little(key, k + 0);
            state[5] = U8To32Little(key, k + 4);
            state[6] = U8To32Little(key, k + 8);
            state[7] = U8To32Little(key, k + 12);
            byte[] constants = keyBits == 256 ? Expand32 : Expand16;
            if (keyBits == 256)
            {
                // 256-bit key recommended (RFC 8439 section 2.3)
                k += 16;
            }
            state[8] = U8To32Little(key, k + 0);
            state[9] = U8To32Little(key, k + 4);
            state[10] = U8To32Little(key, k + 8);
            state[11] = U8To32Little(key, k + 12);
            state[0] = U8To32Little(constants, 0);
            state[1] = U8To32Little(constants, 4);
            state[2] = U8To32Little(constants, 8);
            state[3] = U8To32Little(constants, 12);
            return true;
        }

        // Extracts current key from state
        internal void Key(byte[] k, int offset)
        {
            U32To8Little(k, offset + 0, state[4]);
            U32To8Little(k, offset + 4, state[5]);
            U32To8Little(k, offset + 8, state[6]);
            U32To8Little(k, offset + 12, state[7]);

            U32To8Little(k, offset + 16, state[8]);
            U32To8Little(k, offset + 20, state[9]);
            U32To8Little(k, offset + 24, state[10]);
            U32To8Little(k, offset + 28, state[11]);
        }

        // Extracts current nonce from state
        internal void Nonce(byte[] nonce, int offset)
        {
            U32To8Little(nonce, offset + 0, state[13]);
            U32To8Little(nonce, offset + 4, state[14]);
            U32To8Little(nonce, offset + 8, state[15]);
        }

        // Sets up IV/nonce (64-bit nonce variant). Either argument may be null.
        internal void IVSetup(byte[] iv, int ivOffset, byte[] counter, int counterOffset)
        {
            state[12] = counter == null ? 0 : U8To32Little(counter, counterOffset + 0);
            state[13] = counter == null ? 0 : U8To32Little(counter, counterOffset + 4);
            if (iv != null)
            {
                state[14] = U8To32Little(iv, ivOffset + 0);
                state[15] = U8To32Little(iv, ivOffset + 4);
            }
        }

        internal void IVSetup96BitNonce(byte[] iv, int ivOffset, byte[] counter, int counterOffset)
        {
            state[12] = counter == null ? 0 : U8To32Little(counter, counterOffset + 0);
            if (iv != null)
            {
                state[13] = U8To32Little(iv, ivOffset + 0);
                state[14] = U8To32Little(iv, ivOffset + 4);
                state[15] = U8To32Little(iv, ivOffset + 8);
            }
        }

        internal void IVUpdate(byte[] iv, int ivOffset, byte[] aad, int aadOffset, byte[] counter, int counterOffset)
        {
            state[12] = counter == null ? 0 : U8To32Little(counter, counterOffset + 0);
            state[13] = U8To32Little(iv, ivOffset + 0);
            state[14] = U8To32Little(iv, ivOffset + 4) ^ U8To32Little(aad, aadOffset + 0);
            state[15] = U8To32Little(iv, ivOffset + 8) ^ U8To32Little(aad, aadOffset + 4);
        }

        internal void EncryptBytes(byte[] plaintext, int ptOffset, byte[] output, int outOffset, int count)
        {
            uint bytes = (uint)count;

            uint x0, x1, x2, x3, x4, x5, x6, x7;
            uint x8, x9, x10, x11, x12, x13, x14, x15;
            uint j0, j1, j2, j3, j4, j5, j6, j7;
            uint j8, j9, j10, j11, j12, j13, j14, j15;

            if (bytes == 0)
                return;

            byte[] srcArr = plaintext;
            int srcIdx = ptOffset;
            byte[] dstArr = output;
            int dstIdx = outOffset;
            byte[] ctargetArr = null;
            int ctargetIdx = 0;
            var tmp = new byte[BLOCKLEN];

            j0 = state[0];
            j1 = state[1];
            j2 = state[2];
            j3 = state[3];
            j4 = state[4];
            j5 = state[5];
            j6 = state[6];
            j7 = state[7];
            j8 = state[8];
            j9 = state[9];
            j10 = state[10];
            j11 = state[11];
            j12 = state[12];
            j13 = state[13];
            j14 = state[14];
            j15 = state[15];

            for (; ; )
            {
                if (bytes < BLOCKLEN)
                {
                    Array.Copy(srcArr, srcIdx, tmp, 0, bytes);
                    srcArr = tmp;
                    srcIdx = 0;
                    ctargetArr = dstArr;
                    ctargetIdx = dstIdx;
                    dstArr = tmp;
                    dstIdx = 0;
                }
                x0 = j0;
                x1 = j1;
                x2 = j2;
                x3 = j3;
                x4 = j4;
                x5 = j5;
                x6 = j6;
                x7 = j7;
                x8 = j8;
                x9 = j9;
                x10 = j10;
                x11 = j11;
                x12 = j12;
                x13 = j13;
                x14 = j14;
                x15 = j15;
                for (int i = 20; i > 0; i -= 2)
                {
                    QuarterRound(ref x0, ref x4, ref x8, ref x12);
                    QuarterRound(ref x1, ref x5, ref x9, ref x13);
                    QuarterRound(ref x2, ref x6, ref x10, ref x14);
                    QuarterRound(ref x3, ref x7, ref x11, ref x15);
                    QuarterRound(ref x0, ref x5, ref x10, ref x15);
                    QuarterRound(ref x1, ref x6, ref x11, ref x12);
                    QuarterRound(ref x2, ref x7, ref x8, ref x13);
                    QuarterRound(ref x3, ref x4, ref x9, ref x14);
                }
                x0 = Plus(x0, j0);
                x1 = Plus(x1, j1);
                x2 = Plus(x2, j2);
                x3 = Plus(x3, j3);
                x4 = Plus(x4, j4);
                x5 = Plus(x5, j5);
                x6 = Plus(x6, j6);
                x7 = Plus(x7, j7);
                x8 = Plus(x8, j8);
                x9 = Plus(x9, j9);
                x10 = Plus(x10, j10);
                x11 = Plus(x11, j11);
                x12 = Plus(x12, j12);
                x13 = Plus(x13, j13);
                x14 = Plus(x14, j14);
                x15 = Plus(x15, j15);

                if (bytes < BLOCKLEN)
                {
                    U32To8Little(ks, 0, x0);
                    U32To8Little(ks, 4, x1);
                    U32To8Little(ks, 8, x2);
                    U32To8Little(ks, 12, x3);
                    U32To8Little(ks, 16, x4);
                    U32To8Little(ks, 20, x5);
                    U32To8Little(ks, 24, x6);
                    U32To8Little(ks, 28, x7);
                    U32To8Little(ks, 32, x8);
                    U32To8Little(ks, 36, x9);
                    U32To8Little(ks, 40, x10);
                    U32To8Little(ks, 44, x11);
                    U32To8Little(ks, 48, x12);
                    U32To8Little(ks, 52, x13);
                    U32To8Little(ks, 56, x14);
                    U32To8Little(ks, 60, x15);
                }

                x0 ^= U8To32Little(srcArr, srcIdx + 0);
                x1 ^= U8To32Little(srcArr, srcIdx + 4);
                x2 ^= U8To32Little(srcArr, srcIdx + 8);
                x3 ^= U8To32Little(srcArr, srcIdx + 12);
                x4 ^= U8To32Little(srcArr, srcIdx + 16);
                x5 ^= U8To32Little(srcArr, srcIdx + 20);
                x6 ^= U8To32Little(srcArr, srcIdx + 24);
                x7 ^= U8To32Little(srcArr, srcIdx + 28);
                x8 ^= U8To32Little(srcArr, srcIdx + 32);
                x9 ^= U8To32Little(srcArr, srcIdx + 36);
                x10 ^= U8To32Little(srcArr, srcIdx + 40);
                x11 ^= U8To32Little(srcArr, srcIdx + 44);
                x12 ^= U8To32Little(srcArr, srcIdx + 48);
                x13 ^= U8To32Little(srcArr, srcIdx + 52);
                x14 ^= U8To32Little(srcArr, srcIdx + 56);
                x15 ^= U8To32Little(srcArr, srcIdx + 60);

                j12 = Plus(j12, 1);
                if (j12 == 0)
                {
                    j13 = Plus(j13, 1);
                    // Stopping at 2^70 bytes per nonce is the user's responsibility
                }

                U32To8Little(dstArr, dstIdx + 0, x0);
                U32To8Little(dstArr, dstIdx + 4, x1);
                U32To8Little(dstArr, dstIdx + 8, x2);
                U32To8Little(dstArr, dstIdx + 12, x3);
                U32To8Little(dstArr, dstIdx + 16, x4);
                U32To8Little(dstArr, dstIdx + 20, x5);
                U32To8Little(dstArr, dstIdx + 24, x6);
                U32To8Little(dstArr, dstIdx + 28, x7);
                U32To8Little(dstArr, dstIdx + 32, x8);
                U32To8Little(dstArr, dstIdx + 36, x9);
                U32To8Little(dstArr, dstIdx + 40, x10);
                U32To8Little(dstArr, dstIdx + 44, x11);
                U32To8Little(dstArr, dstIdx + 48, x12);
                U32To8Little(dstArr, dstIdx + 52, x13);
                U32To8Little(dstArr, dstIdx + 56, x14);
                U32To8Little(dstArr, dstIdx + 60, x15);

                if (bytes <= BLOCKLEN)
                {
                    if (bytes < BLOCKLEN)
                    {
                        Array.Copy(dstArr, dstIdx, ctargetArr, ctargetIdx, bytes);
                    }
                    state[12] = j12;
                    state[13] = j13;
                    unused = (byte)(BLOCKLEN - bytes);
                    return;
                }
                bytes -= BLOCKLEN;
                dstIdx += BLOCKLEN;
                srcIdx += BLOCKLEN;
            }
        }

        // Generates raw keystream block (up to 64 bytes, count rounded down to words)
        internal void Block(byte[] output, int offset, int count)
        {
            var blkState = new uint[16];
            for (int i = 0; i < 16; i++)
                blkState[i] = state[i];
            for (int i = 20; i > 0; i -= 2)
            {
                QuarterRound(ref blkState[0], ref blkState[4], ref blkState[8], ref blkState[12]);
                QuarterRound(ref blkState[1], ref blkState[5], ref blkState[9], ref blkState[13]);
                QuarterRound(ref blkState[2], ref blkState[6], ref blkState[10], ref blkState[14]);
                QuarterRound(ref blkState[3], ref blkState[7], ref blkState[11], ref blkState[15]);
                QuarterRound(ref blkState[0], ref blkState[5], ref blkState[10], ref blkState[15]);
                QuarterRound(ref blkState[1], ref blkState[6], ref blkState[11], ref blkState[12]);
                QuarterRound(ref blkState[2], ref blkState[7], ref blkState[8], ref blkState[13]);
                QuarterRound(ref blkState[3], ref blkState[4], ref blkState[9], ref blkState[14]);
            }

            for (int i = 0; i < 16; i++)
                blkState[i] = Plus(blkState[i], state[i]);

            for (int i = 0; i < count; i += 4)
            {
                U32To8Little(output, offset + i, blkState[i / 4]);
            }
            state[12] = Plus(state[12], 1);
        }

        // Feeds AAD and ciphertext into Poly1305 with RFC 8439 padding and length trailer
        private static void Poly1305PadAndTrail(Poly1305 poly, byte[] aad, int aadOffset, int aadLength, byte[] ciphertext, int ctOffset, int ctLength)
        {
            var zeropad = new byte[15];

            poly.Update(aad, aadOffset, aadLength);
            int rem = aadLength % 16;
            if (rem != 0)
                poly.Update(zeropad, 0, 16 - rem);
            poly.Update(ciphertext, ctOffset, ctLength);
            rem = ctLength % 16;
            if (rem != 0)
                poly.Update(zeropad, 0, 16 - rem);

            var trail = new byte[16];
            StoreU32LE(trail, 0, (uint)aadLength);
            StoreU32LE(trail, 4, 0);
            StoreU32LE(trail, 8, (uint)ctLength);
            StoreU32LE(trail, 12, 0);
            poly.Update(trail, 0, 16);
        }

        private static void StoreU32LE(byte[] p, int o, uint v)
        {
            p[o] = (byte)(v & 0xff);
            p[o + 1] = (byte)((v >> 8) & 0xff);
            p[o + 2] = (byte)((v >> 16) & 0xff);
            p[o + 3] = (byte)((v >> 24) & 0xff);
        }

        // Performs AEAD encryption: out receives ciphertext || 16-byte tag
        internal void Poly1305Aead(byte[] pt, int ptOffset, int ptLength, byte[] aad, int aadOffset, int aadLength, byte[] polyKey, int polyKeyOffset, byte[] outBuf, int outOffset)
        {
            var counter = new byte[4] { 1, 0, 0, 0 };
            IVSetup96BitNonce(null, 0, counter, 0);
            EncryptBytes(pt, ptOffset, outBuf, outOffset, ptLength);

            var poly = new Poly1305(polyKey, polyKeyOffset);
            Poly1305PadAndTrail(poly, aad, aadOffset, aadLength, outBuf, outOffset, ptLength);
            poly.Finish(outBuf, outOffset + ptLength);
        }

        internal int Poly1305Decode(byte[] pt, int ptOffset, int ptLength, byte[] aad, int aadOffset, int aadLength, byte[] polyKey, int polyKeyOffset, byte[] outBuf, int outOffset)
        {
            if (ptLength < Poly1305.TAGLEN)
                return -1;

            int len = ptLength - Poly1305.TAGLEN;

            // Authenticate BEFORE decrypting (AEAD requirement)
            var poly = new Poly1305(polyKey, polyKeyOffset);
            Poly1305PadAndTrail(poly, aad, aadOffset, aadLength, pt, ptOffset, len);

            var macTag = new byte[Poly1305.TAGLEN];
            poly.Finish(macTag, 0);

            // Constant-time comparison to prevent timing oracle
            byte diff = 0;
            for (int i = 0; i < Poly1305.TAGLEN; i++)
                diff |= (byte)(macTag[i] ^ pt[ptOffset + len + i]);

            if (diff != 0)
            {
#if DEBUG
                Logger.Error("ChaCha20Poly1305::Poly1305Decode: Authentication tag mismatch");
#endif
                return -1;
            }

            // Only decrypt after authentication succeeds
            EncryptBytes(pt, ptOffset, outBuf, outOffset, len);
            return len;
        }

        internal void Poly1305Key(byte[] polyKey, int polyKeyOffset)
        {
            var key = new byte[Poly1305.KEYLEN];
            var nonce = new byte[IV_LENGTH];
            Key(key, 0);
            Nonce(nonce, 0);

            var ctx = new ChaCha20Poly1305();
            if (!ctx.KeySetup(key, 0, Poly1305.KEYLEN))
                return;
            // Nonce is always 12 bytes, so the IV setup cannot fail
            ctx.IVSetup96BitNonce(nonce, 0, null, 0);
            ctx.Block(polyKey, polyKeyOffset, Poly1305.KEYLEN);
        }
    }
}
