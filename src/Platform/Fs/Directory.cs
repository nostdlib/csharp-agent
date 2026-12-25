using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal static class Directory
    {
        // Creates the one directory named; a parent that is missing stays missing. A directory
        // that is already there is a success. status is the NTSTATUS behind a failure.
        internal static bool Create(string path, out uint status)
        {
            status = 0;
            IntPtr handle;

            if (path == null || path.Length == 0 || path.Length >= 32768)
                return false;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;

            var uniName = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(path, ref uniName, IntPtr.Zero, IntPtr.Zero) == 0)
                return false;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(uniName, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = 0;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    var allocationSize = 0L;

                    var createStatus = nt.ZwCreateFile(out handle, FileInformation.FILE_LIST_DIRECTORY | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, ref allocationSize, FileInformation.FILE_ATTRIBUTE_DIRECTORY,
                        FileInformation.FILE_SHARE_READ | FileInformation.FILE_SHARE_WRITE | FileInformation.FILE_SHARE_DELETE, FileInformation.FILE_OPEN_IF,
                        FileInformation.FILE_DIRECTORY_FILE | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT, IntPtr.Zero, 0);

                    if (createStatus != 0)
                    {
                        status = (uint)createStatus;
                        return false;
                    }

                    nt.ZwClose(handle);
                    return true;
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniName); }
        }

        // Removes an empty directory, or the link itself when the path names one (a junction's
        // target is never followed). A directory with entries in it is refused with
        // STATUS_DIRECTORY_NOT_EMPTY. status is the NTSTATUS behind a failure.
        internal static bool Delete(string path, out uint status)
        {
            status = 0;
            IntPtr handle;
            NtdllApi nt;

            if (path == null || path.Length == 0 || path.Length >= 32768)
                return false;

            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;

            var uniName = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(path, ref uniName, IntPtr.Zero, IntPtr.Zero) == 0)
                return false;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(uniName, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();

                    var openStatus = nt.ZwOpenFile(out handle, FileInformation.DELETE | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, FileInformation.FILE_SHARE_READ | FileInformation.FILE_SHARE_WRITE | FileInformation.FILE_SHARE_DELETE,
                        FileInformation.FILE_DIRECTORY_FILE | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT | FileInformation.FILE_OPEN_REPARSE_POINT);

                    if (openStatus != 0)
                    {
                        status = (uint)openStatus;
                        return false;
                    }

                    var disposition = 1L;
                    var setStatus = nt.ZwSetInformationFile(handle, ref ioStatusBlock,
                        ref disposition, 1, FileInformation.FileDispositionInformation);

                    nt.ZwClose(handle);
                    status = (uint)setStatus;
                    return setStatus == 0;
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniName); }
        }

        // True when the path itself is a link (a reparse point), whatever it points at.
        internal static bool IsLink(string path)
        {
            uint attributes;
            if (!File.TryGetAttributes(path, out attributes))
                return false;
            return (attributes & FileInformation.FileAttributeReparsePoint) != 0;
        }
    }
}
