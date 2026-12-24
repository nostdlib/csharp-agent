using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal static class Console
    {
        private static readonly int ProcessParametersOffset = IntPtr.Size == 8 ? 0x20 : 0x10;
        private static readonly int StandardOutputOffset = IntPtr.Size == 8 ? 0x28 : 0x1C;

        internal static uint Write(byte[] message, uint length)
        {
            if (message == null || length == 0)
                return 0;

            var peb = PebWalker.GetPebAddress();
            if (peb == IntPtr.Zero)
                return 0;

            var parameters = Marshal.ReadIntPtr(peb, ProcessParametersOffset);
            if (parameters == IntPtr.Zero)
                return 0;

            var standardOutput = Marshal.ReadIntPtr(parameters, StandardOutputOffset);

            IntPtr pMessage = Marshal.AllocHGlobal(message.Length);
            Marshal.Copy(message, 0, pMessage, message.Length);

            UIntPtr written;
            bool success = NtdllApi.WriteFile(standardOutput, pMessage, length, out written, IntPtr.Zero);

            Marshal.FreeHGlobal(pMessage);

            if (!success)
                return 0;
            return (uint)written.ToUInt64();
        }

        internal static uint Write(string text)
        {
            if (string.IsNullOrEmpty(text))
                return 0;

            const int BufferSize = 256;
            var buffer = new byte[BufferSize];

            uint totalWritten = 0;
            int inputIndex = 0, bufIndex = 0;

            while (inputIndex < text.Length)
            {
                var bytes = new byte[4];
                var n = StringUtility.CodepointToUtf8(text, ref inputIndex, bytes, 0);

                if (n == 0)
                {
                    continue;
                }

                if (bufIndex + n > BufferSize)
                {
                    totalWritten += Write(buffer, (uint)bufIndex);
                    bufIndex = 0;
                }

                for (int i = 0; i < n; i++)
                    buffer[bufIndex++] = bytes[i];
            }

            if (bufIndex > 0)
                totalWritten += Write(buffer, (uint)bufIndex);

            return totalWritten;
        }
    }
}
