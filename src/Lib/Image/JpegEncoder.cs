using System;

namespace CSharpAgent
{
    internal delegate void JpegWriteFunc(byte[] chunk, int offset, int count);

    internal static class JpegEncoder
    {
        private const int BufferSize = 1024;

        // AAN DCT butterfly factors (cos multiples; scaling absorbed into quantization)
        private const float DctC4 = 0.707106781f;   // cos(4*pi/16) * sqrt(2)
        private const float DctC6 = 0.382683432f;   // cos(6*pi/16) * sqrt(2)
        private const float DctC2C6 = 0.541196100f; // cos(2*pi/16) - cos(6*pi/16)
        private const float DctC2P6 = 1.306562965f; // cos(2*pi/16) + cos(6*pi/16)

        // Huffman table class indices
        private const int LumaDc = 0;
        private const int LumaAc = 1;
        private const int ChromaDc = 2;
        private const int ChromaAc = 3;

        private const float YccR = 0.299f;
        private const float YccG = 0.587f;
        private const float YccB = 0.114f;
        private const float YccCbR = -0.1687f;
        private const float YccCbG = 0.3313f; // negative in the formula
        private const float YccCbB = 0.5f;
        private const float YccCrR = 0.5f;
        private const float YccCrG = 0.4187f; // negative in the formula
        private const float YccCrB = 0.0813f; // negative in the formula

        // Internal encoder state for a single encode operation
        private sealed class EncoderState
        {
            internal readonly byte[][] EhuffSize = new byte[4][];
            internal readonly ushort[][] EhuffCode = new ushort[4][];
            internal readonly byte[][] HtBits = new byte[4][];
            internal readonly byte[][] HtVals = new byte[4][];
            internal readonly byte[] QtLuma = new byte[64];
            internal readonly byte[] QtChroma = new byte[64];
            internal JpegWriteFunc Write;
            internal int OutputCount;
            internal readonly byte[] Output = new byte[BufferSize];
            internal readonly byte[] BitsOut = new byte[8];

            internal EncoderState()
            {
                for (var i = 0; i < 4; i++)
                {
                    EhuffSize[i] = new byte[257];
                    EhuffCode[i] = new ushort[256];
                }
            }
        }

        private struct BitStream
        {
            internal ulong Buffer;
            internal uint Location;
        }

        private static void WriteOutput(EncoderState state, byte[] data, int offset, int count)
        {
            var capped = count;
            var room = BufferSize - 1 - state.OutputCount;
            if (capped > room)
                capped = room;

            Array.Copy(data, offset, state.Output, state.OutputCount, capped);
            state.OutputCount += capped;

            if (state.OutputCount == BufferSize - 1)
            {
                state.Write(state.Output, 0, state.OutputCount);
                state.OutputCount = 0;
            }

            if (capped < count)
                WriteOutput(state, data, offset + capped, count - capped);
        }


        private static void PutU16(byte[] segment, int offset, ushort value)
        {
            segment[offset] = (byte)(value >> 8); // big-endian on the JPEG wire
            segment[offset + 1] = (byte)value;
        }

        private static void WriteDQT(EncoderState state, byte[] matrix, byte id)
        {
            var segment = new byte[5 + 64];
            PutU16(segment, 0, 0xFFDB);
            PutU16(segment, 2, 0x0043); // 2 + 1 + 64 = 67
            segment[4] = id;
            Array.Copy(matrix, 0, segment, 5, 64);
            WriteOutput(state, segment, 0, segment.Length);
        }

        private static void WriteDHT(EncoderState state, byte[] bits, byte[] vals, int tableClass, byte id)
        {
            var numValues = 0;
            for (var i = 0; i < 16; i++)
                numValues += bits[i];

            var segment = new byte[5 + 16 + numValues];
            PutU16(segment, 0, 0xFFC4);
            PutU16(segment, 2, (ushort)(2 + 1 + 16 + numValues));
            segment[4] = (byte)((tableClass << 4) | id);
            Array.Copy(bits, 0, segment, 5, 16);
            Array.Copy(vals, 0, segment, 5 + 16, numValues);
            WriteOutput(state, segment, 0, segment.Length);
        }

        private static void GenerateCodeLengths(byte[] huffsize, byte[] bits)
        {
            var k = 0;
            for (var i = 0; i < 16; i++)
            {
                for (var j = 0; j < bits[i]; j++)
                    huffsize[k++] = (byte)(i + 1);
                huffsize[k] = 0;
            }
        }

        private static void GenerateCodes(ushort[] codes, byte[] huffsize)
        {
            ushort code = 0;
            var k = 0;
            byte sz = huffsize[0];
            for (;;)
            {
                do
                {
                    codes[k++] = code++;
                } while (huffsize[k] == sz);

                if (huffsize[k] == 0)
                    return;

                do
                {
                    code = (ushort)(code << 1);
                    sz++;
                } while (huffsize[k] != sz);
            }
        }

        private static void BuildExtendedTable(byte[] outEhuffsize, ushort[] outEhuffcode,
            byte[] huffval, byte[] huffsize, ushort[] huffcode, int count)
        {
            for (var k = 0; k < count; k++)
            {
                var val = huffval[k];
                outEhuffcode[val] = huffcode[k];
                outEhuffsize[val] = huffsize[k];
            }
        }

        private static void CalculateVLI(int value, out ushort bits, out ushort n)
        {
            var absVal = value;
            if (value < 0)
            {
                absVal = -absVal;
                --value;
            }
            ushort nn = 1;
            if (absVal > 0xFFFF)
            {
                absVal >>= 16;
                nn += 16;
            }
            if (absVal > 0xFF)
            {
                absVal >>= 8;
                nn += 8;
            }
            if (absVal > 0xF)
            {
                absVal >>= 4;
                nn += 4;
            }
            if (absVal > 0x3)
            {
                absVal >>= 2;
                nn += 2;
            }
            if (absVal > 0x1)
                nn++;
            n = nn;
            bits = (ushort)(value & ((1 << nn) - 1));
        }

        private static void WriteBits(EncoderState state, ref BitStream stream, ushort numBits, uint bits)
        {
            stream.Buffer |= (ulong)bits << (int)(64 - (stream.Location + numBits));
            stream.Location += numBits;
            if (stream.Location < 32)
                return;

            var n = 0;
            var buf = stream.Buffer;
            for (var i = 0; i < 4; i++)
            {
                var c = (byte)(buf >> 56);
                buf <<= 8;
                state.BitsOut[n++] = c;
                if (c == 0xFF)
                    state.BitsOut[n++] = 0;
            }
            WriteOutput(state, state.BitsOut, 0, n);
            stream.Buffer = buf;
            stream.Location -= 32;
        }

        private static void FlushBitBuffer(EncoderState state, ref BitStream stream)
        {
            var n = 0;
            var bytes = (int)(stream.Location >> 3);
            var buf = stream.Buffer;
            for (var i = 0; i < bytes; i++)
            {
                var c = (byte)(buf >> 56);
                buf <<= 8;
                state.BitsOut[n++] = c;
                if (c == 0xFF)
                    state.BitsOut[n++] = 0;
            }
            if (n > 0)
                WriteOutput(state, state.BitsOut, 0, n);
            stream.Location &= 7;
        }

        private static void ForwardDct(float[] data, int offset)
        {
            float tmp0, tmp1, tmp2, tmp3, tmp4, tmp5, tmp6, tmp7;
            float tmp10, tmp11, tmp12, tmp13;
            float z1, z2, z3, z4, z5, z11, z13;

            // Pass 1: process rows
            var dataptr = offset;
            for (var ctr = 7; ctr >= 0; ctr--)
            {
                tmp0 = data[dataptr + 0] + data[dataptr + 7];
                tmp7 = data[dataptr + 0] - data[dataptr + 7];
                tmp1 = data[dataptr + 1] + data[dataptr + 6];
                tmp6 = data[dataptr + 1] - data[dataptr + 6];
                tmp2 = data[dataptr + 2] + data[dataptr + 5];
                tmp5 = data[dataptr + 2] - data[dataptr + 5];
                tmp3 = data[dataptr + 3] + data[dataptr + 4];
                tmp4 = data[dataptr + 3] - data[dataptr + 4];

                tmp10 = tmp0 + tmp3;
                tmp13 = tmp0 - tmp3;
                tmp11 = tmp1 + tmp2;
                tmp12 = tmp1 - tmp2;

                data[dataptr + 0] = tmp10 + tmp11;
                data[dataptr + 4] = tmp10 - tmp11;

                z1 = (tmp12 + tmp13) * DctC4;
                data[dataptr + 2] = tmp13 + z1;
                data[dataptr + 6] = tmp13 - z1;

                tmp10 = tmp4 + tmp5;
                tmp11 = tmp5 + tmp6;
                tmp12 = tmp6 + tmp7;

                z5 = (tmp10 - tmp12) * DctC6;
                z2 = DctC2C6 * tmp10 + z5;
                z4 = DctC2P6 * tmp12 + z5;
                z3 = tmp11 * DctC4;

                z11 = tmp7 + z3;
                z13 = tmp7 - z3;

                data[dataptr + 5] = z13 + z2;
                data[dataptr + 3] = z13 - z2;
                data[dataptr + 1] = z11 + z4;
                data[dataptr + 7] = z11 - z4;

                dataptr += 8;
            }


            dataptr = offset;
            for (var ctr = 7; ctr >= 0; ctr--)
            {
                tmp0 = data[dataptr + 8 * 0] + data[dataptr + 8 * 7];
                tmp7 = data[dataptr + 8 * 0] - data[dataptr + 8 * 7];
                tmp1 = data[dataptr + 8 * 1] + data[dataptr + 8 * 6];
                tmp6 = data[dataptr + 8 * 1] - data[dataptr + 8 * 6];
                tmp2 = data[dataptr + 8 * 2] + data[dataptr + 8 * 5];
                tmp5 = data[dataptr + 8 * 2] - data[dataptr + 8 * 5];
                tmp3 = data[dataptr + 8 * 3] + data[dataptr + 8 * 4];
                tmp4 = data[dataptr + 8 * 3] - data[dataptr + 8 * 4];

                tmp10 = tmp0 + tmp3;
                tmp13 = tmp0 - tmp3;
                tmp11 = tmp1 + tmp2;
                tmp12 = tmp1 - tmp2;

                data[dataptr + 8 * 0] = tmp10 + tmp11;
                data[dataptr + 8 * 4] = tmp10 - tmp11;

                z1 = (tmp12 + tmp13) * DctC4;
                data[dataptr + 8 * 2] = tmp13 + z1;
                data[dataptr + 8 * 6] = tmp13 - z1;

                tmp10 = tmp4 + tmp5;
                tmp11 = tmp5 + tmp6;
                tmp12 = tmp6 + tmp7;

                z5 = (tmp10 - tmp12) * DctC6;
                z2 = DctC2C6 * tmp10 + z5;
                z4 = DctC2P6 * tmp12 + z5;
                z3 = tmp11 * DctC4;

                z11 = tmp7 + z3;
                z13 = tmp7 - z3;

                data[dataptr + 8 * 5] = z13 + z2;
                data[dataptr + 8 * 3] = z13 - z2;
                data[dataptr + 8 * 1] = z11 + z4;
                data[dataptr + 8 * 7] = z11 - z4;

                dataptr++;
            }
        }

        private static void EncodeEntropy(EncoderState state, int[] du,
            byte[] huffDcLen, ushort[] huffDcCode, byte[] huffAcLen, ushort[] huffAcCode,
            ref int pred, ref BitStream stream)
        {
            ushort vliBits;
            ushort vliCat;

            var diff = du[0] - pred;
            pred = du[0];
            if (diff != 0)
            {
                CalculateVLI(diff, out vliBits, out vliCat);

                WriteBits(state, ref stream, (ushort)(huffDcLen[vliCat] + vliCat),
                    ((uint)huffDcCode[vliCat] << vliCat) | vliBits);
            }
            else
            {
                WriteBits(state, ref stream, huffDcLen[0], huffDcCode[0]);
            }

            // AC coefficients (run-length encoding)
            var lastNonZero = 0;
            for (var i = 63; i > 0; i--)
            {
                if (du[i] != 0)
                {
                    lastNonZero = i;
                    break;
                }
            }

            for (var i = 1; i <= lastNonZero; i++)
            {
                var zeroCount = 0;
                while (du[i] == 0)
                {
                    zeroCount++;
                    i++;
                    if (zeroCount == 16)
                    {
                        // ZRL: 16 consecutive zeros
                        WriteBits(state, ref stream, huffAcLen[0xF0], huffAcCode[0xF0]);
                        zeroCount = 0;
                    }
                }
                CalculateVLI(du[i], out vliBits, out vliCat);

                var sym = (ushort)((zeroCount << 4) | vliCat);
                WriteBits(state, ref stream, (ushort)(huffAcLen[sym] + vliCat),
                    ((uint)huffAcCode[sym] << vliCat) | vliBits);
            }

            if (lastNonZero != 63)
            {
                // EOB marker
                WriteBits(state, ref stream, huffAcLen[0], huffAcCode[0]);
            }
        }

        private static void EncodeMcu(EncoderState state, float[] mcu, int mcuOffset, float[] qt,
            byte[] huffDcLen, ushort[] huffDcCode, byte[] huffAcLen, ushort[] huffAcCode,
            int[] zigZag, int[] du, ref int pred, ref BitStream stream)
        {
            ForwardDct(mcu, mcuOffset);

            for (var i = 0; i < 64; i++)
            {
                var ival = (int)(mcu[mcuOffset + i] * qt[i] + 1024.5f);
                du[zigZag[i]] = ival - 1024;
            }

            EncodeEntropy(state, du, huffDcLen, huffDcCode, huffAcLen, huffAcCode, ref pred, ref stream);
        }

        private static void EncodeBlock(EncoderState state, float[] block, int blockOffset, float[] qt, bool luma,
            int[] zigZag, int[] du, ref int pred, ref BitStream stream)
        {
            var dc = luma ? LumaDc : ChromaDc;
            var ac = luma ? LumaAc : ChromaAc;
            EncodeMcu(state, block, blockOffset, qt,
                state.EhuffSize[dc], state.EhuffCode[dc],
                state.EhuffSize[ac], state.EhuffCode[ac],
                zigZag, du, ref pred, ref stream);
        }

        private static float ConvertLuma420(byte r, byte g, byte b)
        {
            return (19595 * r + 38470 * g + 7471 * b) * (1f / 65536f) - 128f;
        }

        private static void ConvertChroma420(byte r, byte g, byte b, out int cb, out int cr)
        {
            cb = (-11059 * r - 21712 * g + 32768 * b + 32768) >> 16;
            cr = (32768 * r - 27441 * g - 5328 * b + 32768) >> 16;
        }

        private static void LoadFullBlock(byte[] srcData, int srcOffset, int width, int height, int stride,
            int srcNumComponents, int blockX, int blockY, float[] duY, float[] duCb, float[] duCr)
        {
            for (var offY = 0; offY < 8; offY++)
            {
                var row = blockY + offY;
                if (row >= height)
                    row = height - 1;
                for (var offX = 0; offX < 8; offX++)
                {
                    var col = blockX + offX;
                    if (col >= width)
                        col = width - 1;
                    var px = srcOffset + (row * stride + col) * srcNumComponents;
                    var b = srcData[px + 2];
                    var g = srcData[px + 1];
                    var r = srcData[px + 0];

                    var rf = (float)r;
                    var gf = (float)g;
                    var bf = (float)b;

                    var blockIndex = offY * 8 + offX;
                    duY[blockIndex] = YccR * rf + YccG * gf + YccB * bf - 128f;
                    duCb[blockIndex] = YccCbR * rf - YccCbG * gf + YccCbB * bf;
                    duCr[blockIndex] = YccCrR * rf - YccCrG * gf - YccCrB * bf;
                }
            }
        }

        private static void LoadMcu(byte[] srcData, int srcOffset, int width, int height, int stride,
            int srcNumComponents, int mcuX, int mcuY, float[] luma, float[] duCb, float[] duCr)
        {
            var rAcc = new uint[64];
            var gAcc = new uint[64];
            var bAcc = new uint[64];

            for (var offY = 0; offY < 16; offY++)
            {
                var row = mcuY + offY;
                if (row >= height)
                    row = height - 1;
                for (var offX = 0; offX < 16; offX++)
                {
                    var col = mcuX + offX;
                    if (col >= width)
                        col = width - 1;
                    var px = srcOffset + (row * stride + col) * srcNumComponents;

                    var accIdx = (offY >> 1) * 8 + (offX >> 1);
                    rAcc[accIdx] += srcData[px + 0];
                    gAcc[accIdx] += srcData[px + 1];
                    bAcc[accIdx] += srcData[px + 2];

                    var quadrant = (offY >= 8 ? 2 : 0) + (offX >= 8 ? 1 : 0);
                    var blockIndex = (offY & 7) * 8 + (offX & 7);
                    luma[quadrant * 64 + blockIndex] = ConvertLuma420(srcData[px + 0], srcData[px + 1], srcData[px + 2]);
                }
            }

            for (var i = 0; i < 64; i++)
            {
                var r = (byte)((rAcc[i] + 2) >> 2);
                var g = (byte)((gAcc[i] + 2) >> 2);
                var b = (byte)((bAcc[i] + 2) >> 2);
                int cb;
                int cr;
                ConvertChroma420(r, g, b, out cb, out cr);
                duCb[i] = cb;
                duCr[i] = cr;
            }
        }


        private static void EncodeImageData(EncoderState state, byte[] srcData, int srcOffset,
            int width, int height, int srcNumComponents, int stride, bool subsampleChroma)
        {
            // Zig-zag reordering table (ITU-T T.81 Figure A.6)
            var zigZag = new int[64]
            {
                0, 1, 5, 6, 14, 15, 27, 28,
                2, 4, 7, 13, 16, 26, 29, 42,
                3, 8, 12, 17, 25, 30, 41, 43,
                9, 11, 18, 24, 31, 40, 44, 53,
                10, 19, 23, 32, 39, 45, 52, 54,
                20, 22, 33, 38, 46, 51, 55, 60,
                21, 34, 37, 47, 50, 56, 59, 61,
                35, 36, 48, 49, 57, 58, 62, 63
            };

            var aanScales = new float[8]
            {
                1.0f, 1.387039845f, 1.306562965f, 1.175875602f,
                1.0f, 0.785694958f, 0.541196100f, 0.275899379f
            };

            var pqtLuma = new float[64];
            var pqtChroma = new float[64];
            for (var y = 0; y < 8; y++)
            {
                for (var x = 0; x < 8; x++)
                {
                    var i = y * 8 + x;
                    pqtLuma[i] = 1f / (8f * aanScales[x] * aanScales[y] * state.QtLuma[zigZag[i]]);
                    pqtChroma[i] = 1f / (8f * aanScales[x] * aanScales[y] * state.QtChroma[zigZag[i]]);
                }
            }

            var jfif = new byte[20];
            PutU16(jfif, 0, 0xFFD8);
            PutU16(jfif, 2, 0xFFE0);
            PutU16(jfif, 4, 0x0010);
            jfif[6] = (byte)'J';
            jfif[7] = (byte)'F';
            jfif[8] = (byte)'I';
            jfif[9] = (byte)'F';
            jfif[10] = 0;
            PutU16(jfif, 11, 0x0102);
            jfif[13] = 0x01;
            PutU16(jfif, 14, 0x0060);
            PutU16(jfif, 16, 0x0060);
            jfif[18] = 0;
            jfif[19] = 0;
            WriteOutput(state, jfif, 0, jfif.Length);

            // Quantization tables
            WriteDQT(state, state.QtLuma, 0x00);
            WriteDQT(state, state.QtChroma, 0x01);

            // SOF0 frame header (luma sampling 0x22 selects 4:2:0 MCUs)
            var sof = new byte[19];
            PutU16(sof, 0, 0xFFC0);
            PutU16(sof, 2, (ushort)(8 + 3 * 3));
            sof[4] = 8; // precision
            PutU16(sof, 5, (ushort)height);
            PutU16(sof, 7, (ushort)width);
            sof[9] = 3; // numComponents
            sof[10] = 1;
            sof[11] = (byte)((subsampleChroma) ? 0x22 : 0x11);
            sof[12] = 0x00; // luma -> QT 0
            sof[13] = 2;
            sof[14] = 0x11;
            sof[15] = 0x01; // chroma -> QT 1
            sof[16] = 3;
            sof[17] = 0x11;
            sof[18] = 0x01;
            WriteOutput(state, sof, 0, sof.Length);

            // Huffman tables
            WriteDHT(state, state.HtBits[LumaDc], state.HtVals[LumaDc], 0, 0);
            WriteDHT(state, state.HtBits[LumaAc], state.HtVals[LumaAc], 1, 0);
            WriteDHT(state, state.HtBits[ChromaDc], state.HtVals[ChromaDc], 0, 1);
            WriteDHT(state, state.HtBits[ChromaAc], state.HtVals[ChromaAc], 1, 1);

            // SOS scan header
            var sos = new byte[14];
            PutU16(sos, 0, 0xFFDA);
            PutU16(sos, 2, (ushort)(6 + 2 * 3));
            sos[4] = 3;
            sos[5] = 1;
            sos[6] = 0x00; // luma: DC 0 / AC 0
            sos[7] = 2;
            sos[8] = 0x11; // Cb: DC 1 / AC 1
            sos[9] = 3;
            sos[10] = 0x11; // Cr: DC 1 / AC 1
            sos[11] = 0;
            sos[12] = 63;
            sos[13] = 0;
            WriteOutput(state, sos, 0, sos.Length);

            // Encode scan data
            var duY = new float[64];
            var luma = new float[4 * 64];
            var duCb = new float[64];
            var duCr = new float[64];
            var du = new int[64];

            var predY = 0;
            var predCb = 0;
            var predCr = 0;

            var stream = new BitStream();

            if (subsampleChroma)
            {
                for (var y = 0; y < height; y += 16)
                {
                    for (var x = 0; x < width; x += 16)
                    {
                        LoadMcu(srcData, srcOffset, width, height, stride, srcNumComponents, x, y, luma, duCb, duCr);

                        for (var q = 0; q < 4; q++)
                            EncodeBlock(state, luma, q * 64, pqtLuma, true, zigZag, du, ref predY, ref stream);
                        EncodeBlock(state, duCb, 0, pqtChroma, false, zigZag, du, ref predCb, ref stream);
                        EncodeBlock(state, duCr, 0, pqtChroma, false, zigZag, du, ref predCr, ref stream);
                    }
                }
            }
            else
            {
                // 4:4:4: 8x8 MCUs, one block per component
                for (var y = 0; y < height; y += 8)
                {
                    for (var x = 0; x < width; x += 8)
                    {
                        LoadFullBlock(srcData, srcOffset, width, height, stride, srcNumComponents, x, y, duY, duCb, duCr);

                        EncodeBlock(state, duY, 0, pqtLuma, true, zigZag, du, ref predY, ref stream);
                        EncodeBlock(state, duCb, 0, pqtChroma, false, zigZag, du, ref predCb, ref stream);
                        EncodeBlock(state, duCr, 0, pqtChroma, false, zigZag, du, ref predCr, ref stream);
                    }
                }
            }

            var partial = (int)(stream.Location & 7);
            if (partial != 0)
                WriteBits(state, ref stream, (ushort)(8 - partial), 0);
            FlushBitBuffer(state, ref stream);

            // EOI marker
            var eoi = new byte[2];
            PutU16(eoi, 0, 0xFFD9);
            WriteOutput(state, eoi, 0, eoi.Length);

            // Flush remaining output buffer
            if (state.OutputCount > 0)
            {
                state.Write(state.Output, 0, state.OutputCount);
                state.OutputCount = 0;
            }
        }

        internal static bool Encode(JpegWriteFunc write, int quality, int width, int height,
            int numComponents, byte[] srcData, int srcOffset, int stride)
        {
            // Size math in 64-bit: a 32-bit product wraps and would pass an undersized buffer
            var neededBytes = ((long)stride * (height - 1) + width) * numComponents;
            if ((numComponents != 3 && numComponents != 4) || width <= 0 || height <= 0 ||
                width > 0xFFFF || height > 0xFFFF || stride < width ||
                srcData == null || neededBytes > srcData.Length - srcOffset)
            {
                return false;
            }

            if (quality < 1)
                quality = 1;
            if (quality > 100)
                quality = 100;

            // Standard luminance quantization table (ITU-T T.81 Annex K.1, zig-zag order)
            var defaultQtLuma = new byte[64]
            {
                16, 11, 10, 16, 24, 40, 51, 61,
                12, 12, 14, 19, 26, 58, 60, 55,
                14, 13, 16, 24, 40, 57, 69, 56,
                14, 17, 22, 29, 51, 87, 80, 62,
                18, 22, 37, 56, 68, 109, 103, 77,
                24, 35, 55, 64, 81, 104, 113, 92,
                49, 64, 78, 87, 103, 121, 120, 101,
                72, 92, 95, 98, 112, 100, 103, 99
            };

            // Standard chrominance quantization table (ITU-T T.81 Annex K.1, zig-zag order)
            var defaultQtChroma = new byte[64]
            {
                16, 18, 24, 47, 99, 99, 99, 99,
                18, 21, 26, 66, 99, 99, 99, 99,
                24, 26, 56, 99, 99, 99, 99, 99,
                47, 66, 99, 99, 99, 99, 99, 99,
                99, 99, 99, 99, 99, 99, 99, 99,
                99, 99, 99, 99, 99, 99, 99, 99,
                99, 99, 99, 99, 99, 99, 99, 99,
                99, 99, 99, 99, 99, 99, 99, 99
            };

            var state = new EncoderState();
            state.Write = write;

            var qtFactor = quality < 50 ? 5000 / quality : 200 - quality * 2;
            for (var i = 0; i < 64; i++)
            {
                var temp = (defaultQtLuma[i] * qtFactor + 50) / 100;
                if (temp <= 0) temp = 1;
                if (temp > 255) temp = 255;
                state.QtLuma[i] = (byte)temp;
            }
            for (var i = 0; i < 64; i++)
            {
                var temp = (defaultQtChroma[i] * qtFactor + 50) / 100;
                if (temp <= 0) temp = 1;
                if (temp > 255) temp = 255;
                state.QtChroma[i] = (byte)temp;
            }

            var lumaDcBits = new byte[16] { 0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0 };
            var lumaAcBits = new byte[16] { 0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 0x7D };
            var chromaDcBits = new byte[16] { 0, 3, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0 };
            var chromaAcBits = new byte[16] { 0, 2, 1, 2, 4, 4, 3, 4, 7, 5, 4, 4, 0, 1, 2, 0x77 };

            state.HtBits[LumaDc] = lumaDcBits;
            state.HtBits[LumaAc] = lumaAcBits;
            state.HtBits[ChromaDc] = chromaDcBits;
            state.HtBits[ChromaAc] = chromaAcBits;

            var dcVals = new byte[12] { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

            var lumaAcVals = new byte[162]
            {
                0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
                0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
                0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
                0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
                0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
                0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
                0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
                0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
                0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
                0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
                0xF9, 0xFA
            };

            var chromaAcVals = new byte[162]
            {
                0x00, 0x01, 0x02, 0x03, 0x11, 0x04, 0x05, 0x21, 0x31, 0x06, 0x12, 0x41, 0x51, 0x07, 0x61, 0x71,
                0x13, 0x22, 0x32, 0x81, 0x08, 0x14, 0x42, 0x91, 0xA1, 0xB1, 0xC1, 0x09, 0x23, 0x33, 0x52, 0xF0,
                0x15, 0x62, 0x72, 0xD1, 0x0A, 0x16, 0x24, 0x34, 0xE1, 0x25, 0xF1, 0x17, 0x18, 0x19, 0x1A, 0x26,
                0x27, 0x28, 0x29, 0x2A, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
                0x49, 0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
                0x69, 0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7A, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87,
                0x88, 0x89, 0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5,
                0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3,
                0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA,
                0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
                0xF9, 0xFA
            };

            state.HtVals[LumaDc] = dcVals;
            state.HtVals[LumaAc] = lumaAcVals;
            state.HtVals[ChromaDc] = dcVals;
            state.HtVals[ChromaAc] = chromaAcVals;

            // Build extended Huffman tables
            var huffsize = new byte[4][];
            var huffcode = new ushort[4][];
            for (var i = 0; i < 4; i++)
            {
                huffsize[i] = new byte[257];
                huffcode[i] = new ushort[256];
                GenerateCodeLengths(huffsize[i], state.HtBits[i]);
                GenerateCodes(huffcode[i], huffsize[i]);

                var count = 0;
                for (var k = 0; k < 16; k++)
                    count += state.HtBits[i][k];
                BuildExtendedTable(state.EhuffSize[i], state.EhuffCode[i],
                    state.HtVals[i], huffsize[i], huffcode[i], count);
            }

            var subsampleChroma = quality < 90;
            EncodeImageData(state, srcData, srcOffset, width, height, numComponents, stride, subsampleChroma);

            return true;
        }
    }
}
