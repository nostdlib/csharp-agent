using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal sealed class ShellProcess
    {
        internal const char EndOfLineChar = '>';
        private const uint PipeBufferSize = 32u * 1024 * 1024;

        private readonly IntPtr _process;
        private readonly IntPtr _stdinWrite;
        private readonly IntPtr _stdoutRead;

        private ShellProcess(IntPtr process, IntPtr stdinWrite, IntPtr stdoutRead)
        {
            _process = process;
            _stdinWrite = stdinWrite;
            _stdoutRead = stdoutRead;
        }

        internal static ShellProcess Create()
        {
            Kernel32Api k32;
            if (!Kernel32Api.TryCreateKernel32(out k32))
                return null;
            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return null;

            IntPtr stdinRead, stdinWrite;
            if (!k32.CreatePipe(out stdinRead, out stdinWrite, IntPtr.Zero, PipeBufferSize))
                return null;
            IntPtr stdoutRead, stdoutWrite;
            if (!k32.CreatePipe(out stdoutRead, out stdoutWrite, IntPtr.Zero, PipeBufferSize))
            {
                nt.ZwClose(stdinRead);
                nt.ZwClose(stdinWrite);
                return null;
            }

            k32.SetHandleInformation(stdinRead, Kernel32Api.HandleFlagInherit, Kernel32Api.HandleFlagInherit);
            k32.SetHandleInformation(stdoutWrite, Kernel32Api.HandleFlagInherit, Kernel32Api.HandleFlagInherit);
            k32.SetHandleInformation(stdoutRead, Kernel32Api.HandleFlagInherit, 0);

            var startupInfo = new STARTUPINFOW();
            startupInfo.cb = (uint)Marshal.SizeOf(typeof(STARTUPINFOW));
            startupInfo.dwFlags = Kernel32Api.StartfUseStdHandles;
            startupInfo.hStdInput = stdinRead;
            startupInfo.hStdOutput = stdoutWrite;
            startupInfo.hStdError = stdoutWrite; // stderr merged into the stdout pipe

            var commandLine = Marshal.StringToHGlobalUni("cmd.exe");
            try
            {
                var processInfo = new PROCESS_INFORMATION();
                if (!k32.CreateProcessW(IntPtr.Zero, commandLine, IntPtr.Zero, IntPtr.Zero,
                        true, Kernel32Api.CreateNoWindow, IntPtr.Zero, IntPtr.Zero,
                        ref startupInfo, ref processInfo))
                {
                    nt.ZwClose(stdinRead);
                    nt.ZwClose(stdinWrite);
                    nt.ZwClose(stdoutRead);
                    nt.ZwClose(stdoutWrite);
                    return null;
                }

                nt.ZwClose(processInfo.hThread);
                nt.ZwClose(stdinRead);
                nt.ZwClose(stdoutWrite);

                return new ShellProcess(processInfo.hProcess, stdinWrite, stdoutRead);
            }
            finally
            {
                Marshal.FreeHGlobal(commandLine);
            }
        }

        internal int Write(byte[] data, int offset, int count)
        {
            if (data == null)
                return -1;
            IntPtr buffer = Marshal.AllocHGlobal(count > 0 ? count : 1);
            try
            {
                if (count > 0)
                    Marshal.Copy(data, offset, buffer, count);
                UIntPtr written;
                if (!NtdllApi.WriteFile(_stdinWrite, buffer, (uint)count, out written, IntPtr.Zero))
                    return -1;
                return (int)written.ToUInt64();
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        internal int Read(byte[] buffer, int count)
        {
            if (buffer == null || count < 0 || count > buffer.Length)
                return -1;

            Kernel32Api k32;
            if (!Kernel32Api.TryCreateKernel32(out k32))
                return -1;
            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return -1;

            uint available;
            if (k32.PeekNamedPipe(_stdoutRead, IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero) &&
                available == 0)
                return 0;

            var ioStatusBlock = new IO_STATUS_BLOCK();
            var status = nt.ZwReadFile(_stdoutRead, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                ref ioStatusBlock, buffer, (uint)count, IntPtr.Zero, IntPtr.Zero);
            if (status != 0)
                return -1;
            return (int)ioStatusBlock.Information.ToInt64();
        }

        internal int Poll(int timeoutMs)
        {
            Kernel32Api k32;
            if (!Kernel32Api.TryCreateKernel32(out k32))
                return -1;

            uint available;
            if (k32.PeekNamedPipe(_stdoutRead, IntPtr.Zero, 0, IntPtr.Zero, out available, IntPtr.Zero) &&
                available > 0)
                return 1;
            return 0;
        }

        internal void Close()
        {
            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return;
            nt.ZwClose(_stdinWrite);
            nt.ZwClose(_stdoutRead);
            nt.ZwClose(_process);
        }
    }
}
