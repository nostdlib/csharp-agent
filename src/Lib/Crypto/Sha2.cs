using System;

namespace CSharpAgent
{
    internal static class SHA256Traits
    {
        internal const int DigestSize = 256 / 8;   
        internal const int BlockSize = 512 / 8; 
        internal const int RoundCount = 64;
        internal const int OutputWords = 8;
        internal const int BlockShift = 6;
        internal const int WordShift = 2;
        internal const int PaddingOffset = 9;

        internal static void FillH0(uint[] h)
        {
            var embedded = new uint[]
            {
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
            };
            for (var i = 0; i < 8; i++)
                h[i] = embedded[i];
        }

        internal static void FillK(uint[] k)
        {
            var embedded = new uint[]
            {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
                0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
                0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
                0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
                0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
                0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
                0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
                0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
                0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
            };
            for (var i = 0; i < RoundCount; i++)
                k[i] = embedded[i];
        }

        internal static uint Rotr(uint x, int n)
        {
            return (x >> n) | (x << (32 - n));
        }

        // Sigma0: ROTR(x,2) ^ ROTR(x,13) ^ ROTR(x,22)
        internal static uint F1(uint x) { return Rotr(x, 2) ^ Rotr(x, 13) ^ Rotr(x, 22); }

        // Sigma1: ROTR(x,6) ^ ROTR(x,11) ^ ROTR(x,25)
        internal static uint F2(uint x) { return Rotr(x, 6) ^ Rotr(x, 11) ^ Rotr(x, 25); }

        // sigma0: ROTR(x,7) ^ ROTR(x,18) ^ SHR(x,3)
        internal static uint F3(uint x) { return Rotr(x, 7) ^ Rotr(x, 18) ^ (x >> 3); }

        // sigma1: ROTR(x,17) ^ ROTR(x,19) ^ SHR(x,10)
        internal static uint F4(uint x) { return Rotr(x, 17) ^ Rotr(x, 19) ^ (x >> 10); }
    }

    internal class SHA256
    {
        private ulong _totLen;                                
        private ulong _len;
        private readonly byte[] _block = new byte[2 * SHA256Traits.BlockSize];
        private readonly uint[] _h = new uint[8];

        public SHA256()
        {
            SHA256Traits.FillH0(_h);
            _totLen = 0;
            _len = 0;
        }

        private static uint Ch(uint x, uint y, uint z) { return (x & y) ^ (~x & z); }
        private static uint Maj(uint x, uint y, uint z) { return (x & y) ^ (x & z) ^ (y & z); }

        private static void Transform(SHA256 ctx, byte[] message, int offset, int count, uint[] k)
        {
            var w = new uint[SHA256Traits.RoundCount];
            var wv = new uint[8];
            uint t1, t2;

            for (var i = 0; i < (count >> SHA256Traits.BlockShift); i++)
            {
                var sub = offset + (i << SHA256Traits.BlockShift);

                for (var j = 0; j < 16; j++)
                {
                    // Pack — big-endian word load
                    var p = sub + (j << SHA256Traits.WordShift);
                    w[j] = ((uint)message[p + 3])
                         | ((uint)message[p + 2] << 8)
                         | ((uint)message[p + 1] << 16)
                         | ((uint)message[p] << 24);
                }

                for (var j = 16; j < SHA256Traits.RoundCount; j++)
                    w[j] = SHA256Traits.F4(w[j - 2]) + w[j - 7] + SHA256Traits.F3(w[j - 15]) + w[j - 16];

                for (var j = 0; j < 8; j++)
                    wv[j] = ctx._h[j];

                for (var j = 0; j < SHA256Traits.RoundCount; j++)
                {
                    t1 = wv[7] + SHA256Traits.F2(wv[4]) + Ch(wv[4], wv[5], wv[6]) + k[j] + w[j];
                    t2 = SHA256Traits.F1(wv[0]) + Maj(wv[0], wv[1], wv[2]);
                    wv[7] = wv[6];
                    wv[6] = wv[5];
                    wv[5] = wv[4];
                    wv[4] = wv[3] + t1;
                    wv[3] = wv[2];
                    wv[2] = wv[1];
                    wv[1] = wv[0];
                    wv[0] = t1 + t2;
                }

                for (var j = 0; j < 8; j++)
                    ctx._h[j] += wv[j];
            }
        }

        public void Update(byte[] message, int offset, int count)
        {
            var tmpLen = SHA256Traits.BlockSize - (int)_len;
            var remLen = count < tmpLen ? count : tmpLen;

            for (var i = 0; i < remLen; i++)
                _block[(int)_len + i] = message[offset + i];

            if ((ulong)_len + (ulong)count < (ulong)SHA256Traits.BlockSize)
            {
                _len += (ulong)count;
                return;
            }

            var newLen = count - remLen;
            var blockNb = newLen / SHA256Traits.BlockSize;
            var shifted = offset + remLen;

            var k = new uint[SHA256Traits.RoundCount];
            SHA256Traits.FillK(k);

            Transform(this, _block, 0, SHA256Traits.BlockSize, k);
            Transform(this, message, shifted, blockNb << SHA256Traits.BlockShift, k);

            remLen = newLen % SHA256Traits.BlockSize;

            var tail = shifted + (blockNb << SHA256Traits.BlockShift);
            for (var i = 0; i < remLen; i++)
                _block[i] = message[tail + i];

            _len = (ulong)remLen;
            _totLen += (ulong)((blockNb + 1) << SHA256Traits.BlockShift);
        }

        public void Final(byte[] digest, int digestOffset)
        {
            var blockNb = 1 + ((SHA256Traits.BlockSize - SHA256Traits.PaddingOffset) < (int)(_len % SHA256Traits.BlockSize) ? 1 : 0);

            var totalLen = _totLen + _len;
            _totLen = totalLen;

            var lenB = totalLen << 3;
            var pmLen = blockNb << SHA256Traits.BlockShift;

            for (var i = (int)_len; i < pmLen; i++)
                _block[i] = 0;
            _block[(int)_len] = 0x80;

            var lenPtr = pmLen - 8;
            _block[lenPtr + 7] = (byte)(lenB);
            _block[lenPtr + 6] = (byte)(lenB >> 8);
            _block[lenPtr + 5] = (byte)(lenB >> 16);
            _block[lenPtr + 4] = (byte)(lenB >> 24);
            _block[lenPtr + 3] = (byte)(lenB >> 32);
            _block[lenPtr + 2] = (byte)(lenB >> 40);
            _block[lenPtr + 1] = (byte)(lenB >> 48);
            _block[lenPtr] = (byte)(lenB >> 56);

            var k = new uint[SHA256Traits.RoundCount];
            SHA256Traits.FillK(k);

            Transform(this, _block, 0, blockNb << SHA256Traits.BlockShift, k);

            for (var i = 0; i < SHA256Traits.OutputWords; i++)
            {
                // Unpack — big-endian word store
                var x = _h[i];
                var d = digestOffset + (i << SHA256Traits.WordShift);
                digest[d + 3] = (byte)(x);
                digest[d + 2] = (byte)(x >> 8);
                digest[d + 1] = (byte)(x >> 16);
                digest[d] = (byte)(x >> 24);
            }
        }

        public static void Hash(byte[] message, int offset, int count, byte[] digest, int digestOffset)
        {
            var ctx = new SHA256();
            ctx.Update(message, offset, count);
            ctx.Final(digest, digestOffset);
        }
    }

    internal class HmacSha256
    {
        private readonly SHA256 _ctxInside = new SHA256();
        private readonly SHA256 _ctxOutside = new SHA256();
        private readonly byte[] _blockIpad = new byte[SHA256Traits.BlockSize];
        private readonly byte[] _blockOpad = new byte[SHA256Traits.BlockSize];

        public void Init(byte[] key, int keyOffset, int keyCount)
        {
            byte[] used;
            if (keyCount > SHA256Traits.BlockSize)
            {
                used = new byte[SHA256Traits.DigestSize];
                SHA256.Hash(key, keyOffset, keyCount, used, 0);
            }
            else
            {
                used = new byte[keyCount];
                for (var i = 0; i < keyCount; i++)
                    used[i] = key[keyOffset + i];
            }

            var num = used.Length;
            var fill = SHA256Traits.BlockSize - num;
            for (var i = 0; i < fill; i++)
            {
                _blockIpad[num + i] = 0x36;
                _blockOpad[num + i] = 0x5c;
            }
            for (var i = 0; i < num; i++)
            {
                _blockIpad[i] = (byte)(used[i] ^ 0x36);
                _blockOpad[i] = (byte)(used[i] ^ 0x5c);
            }

            _ctxInside.Update(_blockIpad, 0, _blockIpad.Length);
            _ctxOutside.Update(_blockOpad, 0, _blockOpad.Length);
        }

        public void Update(byte[] message, int offset, int count)
        {
            _ctxInside.Update(message, offset, count);
        }

        // The mac may be shorter than the digest (truncation per RFC 2104).
        public void Final(byte[] mac, int macOffset, int macCount)
        {
            var digestInside = new byte[SHA256Traits.DigestSize];
            var macTemp = new byte[SHA256Traits.DigestSize];

            _ctxInside.Final(digestInside, 0);
            _ctxOutside.Update(digestInside, 0, SHA256Traits.DigestSize);
            _ctxOutside.Final(macTemp, 0);

            var count = macCount < SHA256Traits.DigestSize ? macCount : SHA256Traits.DigestSize;
            for (var i = 0; i < count; i++)
                mac[macOffset + i] = macTemp[i];
        }
    }
}
