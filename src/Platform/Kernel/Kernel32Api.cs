using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct STARTUPINFOW
    {
        internal uint cb;
        internal IntPtr Reserved;
        internal IntPtr Desktop;
        internal IntPtr Title;
        internal uint dwX;
        internal uint dwY;
        internal uint dwXSize;
        internal uint dwYSize;
        internal uint dwXCountChars;
        internal uint dwYCountChars;
        internal uint dwFillAttribute;
        internal uint dwFlags;
        internal ushort wShowWindow;
        internal ushort cbReserved2;
        internal IntPtr lpReserved2;
        internal IntPtr hStdInput;
        internal IntPtr hStdOutput;
        internal IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct PROCESS_INFORMATION
    {
        internal IntPtr hProcess;
        internal IntPtr hThread;
        internal uint dwProcessId;
        internal uint dwThreadId;
    }

    internal class Kernel32Api
    {
        internal const uint HandleFlagInherit = 0x00000001;
        internal const uint StartfUseStdHandles = 0x00000100;
        internal const uint CreateNoWindow = 0x08000000;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate bool CreatePipeDelegate(out IntPtr readHandle, out IntPtr writeHandle, IntPtr securityAttributes, uint bufferSize);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate bool SetHandleInformationDelegate(IntPtr handle, uint flagsToChange, uint flags);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate bool CreateProcessWDelegate(IntPtr applicationName, IntPtr commandLine, IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags, IntPtr environment, IntPtr currentDirectory, ref STARTUPINFOW startupInfo, ref PROCESS_INFORMATION processInformation);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate bool PeekNamedPipeDelegate(IntPtr handle, IntPtr buffer, uint bufferSize, IntPtr bytesRead, out uint bytesAvailable, IntPtr bytesLeftThisMessage);

        public CreatePipeDelegate CreatePipe;
        public SetHandleInformationDelegate SetHandleInformation;
        public CreateProcessWDelegate CreateProcessW;
        public PeekNamedPipeDelegate PeekNamedPipe;
        public IntPtr ModuleHandle;

        private static Kernel32Api _cachedInstance;

        private Kernel32Api(IntPtr moduleHandle, CreatePipeDelegate createPipe, SetHandleInformationDelegate setHandleInformation, CreateProcessWDelegate createProcessW, PeekNamedPipeDelegate peekNamedPipe)
        {
            ModuleHandle = moduleHandle;
            CreatePipe = createPipe;
            SetHandleInformation = setHandleInformation;
            CreateProcessW = createProcessW;
            PeekNamedPipe = peekNamedPipe;
        }

        public static bool TryCreateKernel32(out Kernel32Api instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            const string module = "kernel32.dll";
            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb(module);
            if (moduleHandle == IntPtr.Zero)
            {
                NtdllApi ntdll;
                if (NtdllApi.TryCreateNtdll(out ntdll) && ntdll != null)
                    moduleHandle = ntdll.LoadDll(module);
                if (moduleHandle == IntPtr.Zero)
                    return false;
            }

            var createPipe = PebWalker.ResolveDelegate<CreatePipeDelegate>(module, "CreatePipe");
            var setHandleInformation = PebWalker.ResolveDelegate<SetHandleInformationDelegate>(module, "SetHandleInformation");
            var createProcessW = PebWalker.ResolveDelegate<CreateProcessWDelegate>(module, "CreateProcessW");
            var peekNamedPipe = PebWalker.ResolveDelegate<PeekNamedPipeDelegate>(module, "PeekNamedPipe");
            if (createPipe == null || setHandleInformation == null || createProcessW == null || peekNamedPipe == null)
                return false;

            _cachedInstance = new Kernel32Api(moduleHandle, createPipe, setHandleInformation, createProcessW, peekNamedPipe);
            instance = _cachedInstance;
            return true;
        }
    }
}
