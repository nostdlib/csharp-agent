namespace CSharpAgent
{
    internal static class WebSocketFrame
    {
        internal const byte OpcodeContinuation = 0x0;
        internal const byte OpcodeText = 0x1;
        internal const byte OpcodeBinary = 0x2;
        internal const byte OpcodeClose = 0x8;
        internal const byte OpcodePing = 0x9;
        internal const byte OpcodePong = 0xA;

        internal static int HeaderLength(long length)
        {
            if (length < 126) return 2;
            return length < 65536 ? 4 : 10;
        }

        internal static void WriteHeader(byte[] frame, byte opcode, long length)
        {
            int header = HeaderLength(length);
            frame[0] = (byte)(0x80 | opcode);
            frame[1] = header == 2 ? (byte)(0x80 | length) : header == 4 ? (byte)0xFE : (byte)0xFF;
            if (header == 4) NetPrimitives.WriteUInt16(frame, 2, (ushort)length);
            else if (header == 10) NetPrimitives.WriteUInt64(frame, 2, (ulong)length);
        }

        internal static void Mask(byte[] data, int offset, int count, byte[] key)
        {
            for (int i = 0; i < count; i++) data[offset + i] ^= key[i & 3];
        }
    }
}
