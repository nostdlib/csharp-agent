using System;

namespace CSharpAgent
{
    internal static class SHA1
    {
        internal static byte[] Hash(byte[] input)
        {
            int total = (input.Length + 9 + 63) / 64 * 64;
            byte[] block = new byte[total];
            Buffer.BlockCopy(input, 0, block, 0, input.Length);
            block[input.Length] = 0x80;
            long bits = (long)input.Length << 3;
            for (int i = 0; i < 8; i++) block[total - 1 - i] = (byte)(bits >> (8 * i));
            uint a = 0x67452301;
            uint b = 0xEFCDAB89;
            uint c = 0x98BADCFE;
            uint d = 0x10325476;
            uint e = 0xC3D2E1F0;
            uint[] words = new uint[80];
            unchecked
            {
                for (int offset = 0; offset < total; offset += 64)
                {
                    for (int i = 0; i < 16; i++)
                    {
                        words[i] = NetPrimitives.ReadUInt32(block, offset + 4 * i);
                    }
                    for (int i = 16; i < 80; i++)
                    {
                        uint x = words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16];
                        words[i] = (x << 1) | (x >> 31);
                    }
                    uint h0 = a;
                    uint h1 = b;
                    uint h2 = c;
                    uint h3 = d;
                    uint h4 = e;
                    for (int i = 0; i < 80; i++)
                    {
                        uint f;
                        uint k;
                        if (i < 20)
                        {
                            f = (h1 & h2) | (~h1 & h3);
                            k = 0x5A827999;
                        }
                        else if (i < 40)
                        {
                            f = h1 ^ h2 ^ h3;
                            k = 0x6ED9EBA1;
                        }
                        else if (i < 60)
                        {
                            f = (h1 & h2) | (h1 & h3) | (h2 & h3);
                            k = 0x8F1BBCDC;
                        }
                        else
                        {
                            f = h1 ^ h2 ^ h3;
                            k = 0xCA62C1D6;
                        }
                        uint temp = ((h0 << 5) | (h0 >> 27)) + f + h4 + k + words[i];
                        h4 = h3;
                        h3 = h2;
                        h2 = (h1 << 30) | (h1 >> 2);
                        h1 = h0;
                        h0 = temp;
                    }
                    a += h0;
                    b += h1;
                    c += h2;
                    d += h3;
                    e += h4;
                }
            }
            byte[] digest = new byte[20];
            NetPrimitives.WriteUInt32(digest, 0, a);
            NetPrimitives.WriteUInt32(digest, 4, b);
            NetPrimitives.WriteUInt32(digest, 8, c);
            NetPrimitives.WriteUInt32(digest, 12, d);
            NetPrimitives.WriteUInt32(digest, 16, e);
            return digest;
        }
    }
}
