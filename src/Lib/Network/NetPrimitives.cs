using System;
using System.Security.Cryptography;

namespace CSharpAgent
{
    internal static class NetPrimitives
    {
        internal static ushort ReadUInt16(byte[] buffer, int offset)
        {
            return (ushort)((buffer[offset] << 8) | buffer[offset + 1]);
        }

        internal static uint ReadUInt32(byte[] buffer, int offset)
        {
            return ((uint)buffer[offset] << 24) | ((uint)buffer[offset + 1] << 16)
                | ((uint)buffer[offset + 2] << 8) | buffer[offset + 3];
        }

        internal static ulong ReadUInt64(byte[] buffer, int offset)
        {
            return ((ulong)ReadUInt32(buffer, offset) << 32) | ReadUInt32(buffer, offset + 4);
        }

        internal static void WriteUInt16(byte[] buffer, int offset, ushort value)
        {
            buffer[offset] = (byte)(value >> 8);
            buffer[offset + 1] = (byte)value;
        }

        internal static void WriteUInt32(byte[] buffer, int offset, uint value)
        {
            buffer[offset] = (byte)(value >> 24);
            buffer[offset + 1] = (byte)(value >> 16);
            buffer[offset + 2] = (byte)(value >> 8);
            buffer[offset + 3] = (byte)value;
        }

        internal static void WriteUInt64(byte[] buffer, int offset, ulong value)
        {
            WriteUInt32(buffer, offset, (uint)(value >> 32));
            WriteUInt32(buffer, offset + 4, (uint)value);
        }

        internal static NetError ReadFilled(IByteChannel channel, byte[] buffer, int offset, int count, int timeoutMs, out int read)
        {
            read = 0;
            if (count == 0) return NetError.Ok;
            int deadline = unchecked(Environment.TickCount + timeoutMs);
            while (read < count)
            {
                int left = unchecked(deadline - Environment.TickCount);
                if (left < 0) left = 0;
                int got;
                NetError code = channel.Read(buffer, offset + read, count - read, left, out got);
                read += got;
                if (code != NetError.Ok) return code;
                if (got == 0) return NetError.Truncated;
            }
            return NetError.Ok;
        }

        internal static bool TryRandomBytes(byte[] buffer)
        {
            if (buffer.Length == 0) return true;
            try
            {
                RandomNumberGenerator generator = RandomNumberGenerator.Create();
                if (generator == null) return false;
                generator.GetBytes(buffer);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        internal static bool IsIPv4Text(string text)
        {
            if (text == null) return false;
            string[] parts = text.Split('.');
            if (parts.Length != 4) return false;
            for (int i = 0; i < parts.Length; i++)
            {
                string part = parts[i];
                if (part.Length == 0 || part.Length > 3) return false;
                if (part.Length > 1 && part[0] == '0') return false;
                int value = 0;
                for (int j = 0; j < part.Length; j++)
                {
                    char digit = part[j];
                    if (digit < '0' || digit > '9') return false;
                    value = value * 10 + (digit - '0');
                }
                if (value > 255) return false;
            }
            return true;
        }
    }

    internal struct Deadline
    {
        private int _end;

        internal static Deadline FromNow(int timeoutMs)
        {
            Deadline deadline = new Deadline();
            deadline._end = unchecked(Environment.TickCount + timeoutMs);
            if (deadline._end == 0) deadline._end = -1;
            return deadline;
        }

        internal int RemainingMs()
        {
            if (_end == 0) return 0;
            int left = unchecked(_end - Environment.TickCount);
            return left < 0 ? 0 : left;
        }
    }
}
