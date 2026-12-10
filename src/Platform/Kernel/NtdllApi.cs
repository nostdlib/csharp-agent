using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class NtdllApi
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int RtlGetVersionDelegate(ref OSVERSIONINFOW versionInfo);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtQuerySystemInformationDelegate(int systemInformationClass, IntPtr systemInformation, uint systemInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int NtAllocateVirtualMemoryDelegate(IntPtr processHandle, ref IntPtr baseAddress, IntPtr zeroBits, ref UIntPtr regionSize, uint allocationType, uint protect);

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate byte RtlDosPathNameToNtPathName_UDelegate(string dosName, ref UNICODE_STRING ntName, IntPtr filePart, IntPtr relativeName);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void RtlFreeUnicodeStringDelegate(ref UNICODE_STRING unicodeString);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCreateFileDelegate(out IntPtr fileHandle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, ref IO_STATUS_BLOCK ioStatusBlock, ref long allocationSize, uint fileAttributes, uint shareAccess, uint createDisposition, uint createOptions, IntPtr eaBuffer, uint eaLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCloseDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryDirectoryFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr fileInformation, uint length, int fileInformationClass, byte returnSingleEntry, IntPtr fileName, byte restartScan);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwReadFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, ref IO_STATUS_BLOCK ioStatusBlock, byte[] buffer, uint length, IntPtr byteOffset, IntPtr key);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwSetInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, ref long fileInformation, uint length, int fileInformationClass);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryVolumeInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr volumeInformation, uint length, int volumeInformationClass);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryInformationProcessDelegate(IntPtr processHandle, int processInformationClass, IntPtr processInformation, uint processInformationLength, out uint returnLength);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwOpenFileDelegate(out IntPtr fileHandle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, ref IO_STATUS_BLOCK ioStatusBlock, uint shareAccess, uint openOptions);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryInformationFileDelegate(IntPtr fileHandle, ref IO_STATUS_BLOCK ioStatusBlock, IntPtr fileInformation, uint length, int fileInformationClass);

        // File::Write.
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwWriteFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, ref IO_STATUS_BLOCK ioStatusBlock, byte[] buffer, uint length, IntPtr byteOffset, IntPtr key);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwQueryAttributesFileDelegate(ref OBJECT_ATTRIBUTES objectAttributes, IntPtr fileInformation);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwDeviceIoControlFileDelegate(IntPtr fileHandle, IntPtr eventHandle, IntPtr apcRoutine, IntPtr apcContext, IntPtr ioStatusBlock, uint ioControlCode, IntPtr inputBuffer, uint inputBufferLength, IntPtr outputBuffer, uint outputBufferLength);
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwCreateEventDelegate(out IntPtr eventHandle, uint desiredAccess, IntPtr objectAttributes, int eventType, bool initialState);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ZwWaitForSingleObjectDelegate(IntPtr handle, bool alertable, IntPtr timeout);

        public RtlGetVersionDelegate RtlGetVersion;
        public NtQuerySystemInformationDelegate NtQuerySystemInformation;
        public NtAllocateVirtualMemoryDelegate NtAllocateVirtualMemory;
        public RtlDosPathNameToNtPathName_UDelegate RtlDosPathNameToNtPathName_U;
        public RtlFreeUnicodeStringDelegate RtlFreeUnicodeString;
        public ZwCreateFileDelegate ZwCreateFile;
        public ZwCloseDelegate ZwClose;
        public ZwQueryDirectoryFileDelegate ZwQueryDirectoryFile;
        public ZwReadFileDelegate ZwReadFile;
        public ZwSetInformationFileDelegate ZwSetInformationFile;
        public ZwQueryVolumeInformationFileDelegate ZwQueryVolumeInformationFile;
        public ZwQueryInformationProcessDelegate ZwQueryInformationProcess;
        public ZwOpenFileDelegate ZwOpenFile;
        public ZwQueryInformationFileDelegate ZwQueryInformationFile;
        public ZwWriteFileDelegate ZwWriteFile;
        public ZwQueryAttributesFileDelegate ZwQueryAttributesFile;
        public ZwDeviceIoControlFileDelegate ZwDeviceIoControlFile;
        public ZwCreateEventDelegate ZwCreateEvent;
        public ZwWaitForSingleObjectDelegate ZwWaitForSingleObject;

        public IntPtr ModuleHandle;
        private static NtdllApi _cached;

        private NtdllApi(
            IntPtr moduleHandle,
            RtlGetVersionDelegate rtlGetVersion,
            NtQuerySystemInformationDelegate ntQuerySystemInformation,
            NtAllocateVirtualMemoryDelegate ntAllocateVirtualMemory,
            RtlDosPathNameToNtPathName_UDelegate rtlDosPathNameToNtPathName_U,
            RtlFreeUnicodeStringDelegate rtlFreeUnicodeString,
            ZwCreateFileDelegate zwCreateFile,
            ZwCloseDelegate zwClose,
            ZwQueryDirectoryFileDelegate zwQueryDirectoryFile,
            ZwReadFileDelegate zwReadFile,
            ZwSetInformationFileDelegate zwSetInformationFile,
            ZwQueryVolumeInformationFileDelegate zwQueryVolumeInformationFile,
            ZwQueryInformationProcessDelegate zwQueryInformationProcess,
            ZwOpenFileDelegate zwOpenFile,
            ZwQueryInformationFileDelegate zwQueryInformationFile,
            ZwWriteFileDelegate zwWriteFile,
            ZwQueryAttributesFileDelegate zwQueryAttributesFile,
            ZwDeviceIoControlFileDelegate zwDeviceIoControlFile,
            ZwCreateEventDelegate zwCreateEvent,
            ZwWaitForSingleObjectDelegate zwWaitForSingleObject)
        {
            ModuleHandle = moduleHandle;
            RtlGetVersion = rtlGetVersion;
            NtQuerySystemInformation = ntQuerySystemInformation;
            NtAllocateVirtualMemory = ntAllocateVirtualMemory;
            RtlDosPathNameToNtPathName_U = rtlDosPathNameToNtPathName_U;
            RtlFreeUnicodeString = rtlFreeUnicodeString;
            ZwCreateFile = zwCreateFile;
            ZwClose = zwClose;
            ZwQueryDirectoryFile = zwQueryDirectoryFile;
            ZwReadFile = zwReadFile;
            ZwSetInformationFile = zwSetInformationFile;
            ZwQueryVolumeInformationFile = zwQueryVolumeInformationFile;
            ZwQueryInformationProcess = zwQueryInformationProcess;
            ZwOpenFile = zwOpenFile;
            ZwQueryInformationFile = zwQueryInformationFile;
            ZwWriteFile = zwWriteFile;
            ZwQueryAttributesFile = zwQueryAttributesFile;
            ZwDeviceIoControlFile = zwDeviceIoControlFile;
            ZwCreateEvent = zwCreateEvent;
            ZwWaitForSingleObject = zwWaitForSingleObject;
        }

        public static bool TryCreateNtdll(out NtdllApi instance)
        {
            if (_cached != null)
            {
                instance = _cached;
                return true;
            }
            instance = null;

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("ntdll.dll");
            if (moduleHandle == IntPtr.Zero)
                return false;

            var rtlGetVersion = PebWalker.ResolveDelegate<RtlGetVersionDelegate>("ntdll.dll", "RtlGetVersion");
            var ntQuerySystemInformation = PebWalker.ResolveDelegate<NtQuerySystemInformationDelegate>("ntdll.dll", "NtQuerySystemInformation");
            var ntAllocateVirtualMemory = PebWalker.ResolveDelegate<NtAllocateVirtualMemoryDelegate>("ntdll.dll", "NtAllocateVirtualMemory");
            var rtlDosPathNameToNtPathName_U = PebWalker.ResolveDelegate<RtlDosPathNameToNtPathName_UDelegate>("ntdll.dll", "RtlDosPathNameToNtPathName_U");
            var rtlFreeUnicodeString = PebWalker.ResolveDelegate<RtlFreeUnicodeStringDelegate>("ntdll.dll", "RtlFreeUnicodeString");
            var zwCreateFile = PebWalker.ResolveDelegate<ZwCreateFileDelegate>("ntdll.dll", "ZwCreateFile");
            var zwClose = PebWalker.ResolveDelegate<ZwCloseDelegate>("ntdll.dll", "ZwClose");
            var zwQueryDirectoryFile = PebWalker.ResolveDelegate<ZwQueryDirectoryFileDelegate>("ntdll.dll", "ZwQueryDirectoryFile");
            var zwReadFile = PebWalker.ResolveDelegate<ZwReadFileDelegate>("ntdll.dll", "ZwReadFile");
            var zwSetInformationFile = PebWalker.ResolveDelegate<ZwSetInformationFileDelegate>("ntdll.dll", "ZwSetInformationFile");
            var zwQueryVolumeInformationFile = PebWalker.ResolveDelegate<ZwQueryVolumeInformationFileDelegate>("ntdll.dll", "ZwQueryVolumeInformationFile");
            var zwQueryInformationProcess = PebWalker.ResolveDelegate<ZwQueryInformationProcessDelegate>("ntdll.dll", "ZwQueryInformationProcess");
            var zwOpenFile = PebWalker.ResolveDelegate<ZwOpenFileDelegate>("ntdll.dll", "ZwOpenFile");
            var zwQueryInformationFile = PebWalker.ResolveDelegate<ZwQueryInformationFileDelegate>("ntdll.dll", "ZwQueryInformationFile");
            var zwWriteFile = PebWalker.ResolveDelegate<ZwWriteFileDelegate>("ntdll.dll", "ZwWriteFile");
            var zwQueryAttributesFile = PebWalker.ResolveDelegate<ZwQueryAttributesFileDelegate>("ntdll.dll", "ZwQueryAttributesFile");
            var zwDeviceIoControlFile = PebWalker.ResolveDelegate<ZwDeviceIoControlFileDelegate>("ntdll.dll", "ZwDeviceIoControlFile");
            var zwCreateEvent = PebWalker.ResolveDelegate<ZwCreateEventDelegate>("ntdll.dll", "ZwCreateEvent");
            var zwWaitForSingleObject = PebWalker.ResolveDelegate<ZwWaitForSingleObjectDelegate>("ntdll.dll", "ZwWaitForSingleObject");

            if (rtlGetVersion == null || ntQuerySystemInformation == null || ntAllocateVirtualMemory == null ||
                rtlDosPathNameToNtPathName_U == null || rtlFreeUnicodeString == null ||
                zwCreateFile == null || zwClose == null || zwQueryDirectoryFile == null || zwReadFile == null ||
                zwSetInformationFile == null || zwQueryVolumeInformationFile == null || zwQueryInformationProcess == null ||
                zwOpenFile == null || zwQueryInformationFile == null || zwWriteFile == null || zwQueryAttributesFile == null ||
                zwDeviceIoControlFile == null || zwCreateEvent == null || zwWaitForSingleObject == null)
                return false;

            _cached = new NtdllApi(
                moduleHandle,
                rtlGetVersion,
                ntQuerySystemInformation,
                ntAllocateVirtualMemory,
                rtlDosPathNameToNtPathName_U,
                rtlFreeUnicodeString,
                zwCreateFile,
                zwClose,
                zwQueryDirectoryFile,
                zwReadFile,
                zwSetInformationFile,
                zwQueryVolumeInformationFile,
                zwQueryInformationProcess,
                zwOpenFile,
                zwQueryInformationFile,
                zwWriteFile,
                zwQueryAttributesFile,
                zwDeviceIoControlFile,
                zwCreateEvent,
                zwWaitForSingleObject
            );

            instance = _cached;
            return true;
        }
    }
}
