using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal enum OffsetOrigin
    {
        Start = 0,
        Current = 1,
        End = 2
    }

    internal sealed class File
    {
        public const int ModeRead = 0x0001;
        public const int ModeWrite = 0x0002;
        public const int ModeAppend = 0x0004;
        public const int ModeCreate = 0x0008;
        public const int ModeTruncate = 0x0010;
        public const int ModeBinary = 0x0020;


        private IntPtr _handle;
        private ulong _fileSize;
        private Wpd.StreamState _wpd;
        private bool _isWpd;

        // The NTSTATUS (0 when none was had) behind the Open that just answered null.
        internal static uint LastOpenStatus;

        private File(IntPtr handle, ulong fileSize)
        {
            _handle = handle;
            _fileSize = fileSize;
            _isWpd = false;
            _wpd = null;
        }
        private File(IntPtr handle, ulong fileSize, bool isWpd, Wpd.StreamState wpd)
        {
            _handle = handle;
            _fileSize = fileSize;
            _isWpd = isWpd;
            _wpd = wpd;
        }


        internal static File Open(string path, int flags)
        {
            LastOpenStatus = 0;
            if (path == null || path.Length == 0 || path.Length >= 32768)
                return null;

            ulong wpdToken;
            string wpdSubpath;
            if (Wpd.TryParsePath(path, out wpdToken, out wpdSubpath))
            {
                // a portable device holds no file to write: refused as an open failure
                uint writeModeFlags = ModeWrite | ModeAppend | ModeCreate | ModeTruncate;
                if ((flags & writeModeFlags) != 0)
                    return null;

                ulong streamSize;
                var stream = Wpd.OpenStream(path, out streamSize);
                if (stream == null)
                    return null;
                return new File(IntPtr.Zero, streamSize, true, stream);
            }

            if ((flags & ~(ModeRead | ModeWrite | ModeAppend | ModeCreate | ModeTruncate | ModeBinary)) != 0)
                return null;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return null;

            var desiredAccess = 0u;
            if ((flags & ModeRead) != 0)
                desiredAccess |= FileInformation.GENERIC_READ;
            // NT appends only while the handle holds FILE_APPEND_DATA without FILE_WRITE_DATA:
            // with both, a write lands at the file pointer - 0 after open - and an "append"
            // overwrites the file's head. So append is not a write, it is the alternative.
            if ((flags & ModeAppend) != 0)
                desiredAccess |= FileInformation.FILE_APPEND_DATA;
            else if ((flags & ModeWrite) != 0)
                desiredAccess |= FileInformation.GENERIC_WRITE;

            var creationDisposition = FileInformation.FILE_OPEN;
            if ((flags & ModeCreate) != 0)
                creationDisposition = (flags & ModeTruncate) != 0 ? FileInformation.FILE_OVERWRITE_IF : FileInformation.FILE_OPEN_IF;
            else if ((flags & ModeTruncate) != 0)
                creationDisposition = FileInformation.FILE_OVERWRITE;

            var ntFlags = FileInformation.FILE_SYNCHRONOUS_IO_NONALERT | FileInformation.FILE_NON_DIRECTORY_FILE;
            desiredAccess |= FileInformation.SYNCHRONIZE | FileInformation.FILE_READ_ATTRIBUTES;

            var ntPathU = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(path, ref ntPathU, IntPtr.Zero, IntPtr.Zero) == 0)
                return null;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(ntPathU, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    // the listing resolves names case-insensitively; an open must too, or a
                    // path that arrived in another case lists but never opens
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    var allocationSize = 0L;

                    IntPtr handle;

                    var status = nt.ZwCreateFile(out handle, desiredAccess, ref objAttr,
                        ref ioStatusBlock, ref allocationSize, FileInformation.FILE_ATTRIBUTE_NORMAL,
                        FileInformation.FILE_SHARE_READ, creationDisposition, ntFlags, IntPtr.Zero, 0);

                    if (status != 0 || handle == IntPtr.Zero)
                    {
                        LastOpenStatus = (uint)status;
                        return null;
                    }

                    var size = 0ul;
                    var standard = Marshal.AllocHGlobal(24);   // FILE_STANDARD_INFORMATION
                    try
                    {
                        var sizeIoBlock = new IO_STATUS_BLOCK();
                        if (nt.ZwQueryInformationFile(handle, ref sizeIoBlock, standard, 24,
                                FileInformation.FileStandardInformation) == 0)
                            size = (ulong)Marshal.ReadInt64(standard, 8);
                    }
                    finally { Marshal.FreeHGlobal(standard); }
                    return new File(handle, size);
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref ntPathU); }
        }

        // Removes the file, or the link itself when the path names one (the reparse point is
        // opened, never followed); the close carries the deletion. status is the NTSTATUS.
        internal static bool Delete(string path, out uint status)
        {
            status = 0;
            if (path == null || path.Length == 0 || path.Length >= 32768)
                return false;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;

            var ntName = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(path, ref ntName, IntPtr.Zero, IntPtr.Zero) == 0)
                return false;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(ntName, namePtr, false);
                    var attr = new OBJECT_ATTRIBUTES();
                    attr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    attr.ObjectName = namePtr;
                    attr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var io = new IO_STATUS_BLOCK();
                    var allocationSize = 0L;

                    IntPtr handle;
                    var openStatus = nt.ZwCreateFile(out handle, FileInformation.SYNCHRONIZE | FileInformation.DELETE,
                        ref attr, ref io, ref allocationSize, 0, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_OPEN,
                        FileInformation.FILE_DELETE_ON_CLOSE | FileInformation.FILE_NON_DIRECTORY_FILE |
                        FileInformation.FILE_OPEN_REPARSE_POINT,
                        IntPtr.Zero, 0);
                    if (openStatus != 0)
                    {
                        status = (uint)openStatus;
                        return false;
                    }

                    nt.ZwClose(handle);
                    return true;
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref ntName); }
        }

        // The file attributes of the path itself, a link included (never its target): the path
        // is opened as the reparse point it may be, with neither the directory nor the
        // non-directory option, and asked by handle.
        internal static bool TryGetAttributes(string path, out uint attributes)
        {
            attributes = 0;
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
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    var allocationSize = 0L;

                    IntPtr handle;
                    var status = nt.ZwCreateFile(out handle, FileInformation.FILE_READ_ATTRIBUTES | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, ref allocationSize, 0, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_OPEN, FileInformation.FILE_OPEN_REPARSE_POINT | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT,
                        IntPtr.Zero, 0);
                    if (status != 0)
                        return false;

                    var tagInfo = Marshal.AllocHGlobal(8);   // FILE_ATTRIBUTE_TAG_INFORMATION
                    try
                    {
                        var queryIo = new IO_STATUS_BLOCK();
                        if (nt.ZwQueryInformationFile(handle, ref queryIo, tagInfo, 8,
                                FileInformation.FileAttributeTagInformation) != 0)
                            return false;
                        attributes = (uint)Marshal.ReadInt32(tagInfo, 0);
                        return true;
                    }
                    finally
                    {
                        Marshal.FreeHGlobal(tagInfo);
                        nt.ZwClose(handle);
                    }
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniName); }
        }

        internal static bool Exists(string path)
        {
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

                    var fileBasicInfo = Marshal.AllocHGlobal(40);
                    try
                    {
                        if (nt.ZwQueryAttributesFile(ref objAttr, fileBasicInfo) != 0)
                            return false;  
                        var attributes = (uint)Marshal.ReadInt32(fileBasicInfo, 32);
                        if (attributes == 0xFFFFFFFF)
                            return false;
                        return true;
                    }
                    finally { Marshal.FreeHGlobal(fileBasicInfo); }
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniName); }
        }

        internal ulong GetSize()
        {
            return _fileSize;
        }

        internal bool IsValid()
        {
            if (_isWpd)
                return _wpd != null;
            return _handle != IntPtr.Zero;
        }

        internal void Close()
        {
            if (_isWpd)
            {
                if(_wpd != null)
                {
                    Wpd.CloseStream(_wpd);
                    _wpd = null;
                }
                _isWpd = false;
                return;
            }

            if (IsValid()) {
                NtdllApi nt;
                if (!NtdllApi.TryCreateNtdll(out nt))
                    return;
                    
                nt.ZwClose(_handle);
                _handle = IntPtr.Zero;
                _fileSize = 0;
            }
        }

        private const int StatusEndOfFile = unchecked((int)0xC0000011);

        public int Read(byte[] buffer)
        {
            if (!IsValid() || buffer == null || buffer.Length == 0)
                return -1;

            if (_isWpd)
            {
                var streamRead = Wpd.StreamRead(_wpd, buffer);
                return streamRead;
            }

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return -1;

            var ioStatusBlock = new IO_STATUS_BLOCK();
            var status = nt.ZwReadFile(_handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                ref ioStatusBlock, buffer, (uint)buffer.Length, IntPtr.Zero, IntPtr.Zero);

            if (status == StatusEndOfFile)
                return 0;
            if (status != 0)
                return -1;
            return (int)ioStatusBlock.Information.ToInt64();
        }

        // Writes count bytes of buffer from index at the file's current position; the count
        // written, or -1 with the NTSTATUS in status. The buffer is pinned for the call, not
        // copied - a chunk is up to 16 MiB. The file is opened synchronously, so the call
        // returns complete.
        public int Write(byte[] buffer, int index, int count, out uint status)
        {
            status = 0;
            if (!IsValid() || _wpd != null || buffer == null || count < 0 || index < 0 || index + count > buffer.Length)
                return -1;

            var ioStatusBlock = new IO_STATUS_BLOCK();
            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return -1;

            IntPtr pIosb = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(IO_STATUS_BLOCK)));
            var pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            int writeStatus;
            try
            {
                Marshal.StructureToPtr(ioStatusBlock, pIosb, false);
                IntPtr pBuffer = PebWalker.IntPtrAdd(pin.AddrOfPinnedObject(), index);

                writeStatus = nt.ZwWriteFile(_handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, pIosb, pBuffer, (uint)count, IntPtr.Zero, IntPtr.Zero);

                ioStatusBlock = (IO_STATUS_BLOCK)Marshal.PtrToStructure(pIosb, typeof(IO_STATUS_BLOCK));
            }
            finally
            {
                pin.Free();
                Marshal.FreeHGlobal(pIosb);
            }

            if (writeStatus != 0)
            {
                status = (uint)writeStatus;
                return -1;
            }
            return (int)ioStatusBlock.Information.ToInt64();
        }

        
        internal bool GetOffset(out ulong offset)
        {
            offset = 0;
            if (!IsValid())
                return false;

            if (_isWpd)
            {
                offset = Wpd.StreamTell(_wpd);
                return true;
            }

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;
            var posFile = Marshal.AllocHGlobal(8); 
            try
            {
                var ioStatusBlock = new IO_STATUS_BLOCK();
                if (nt.ZwQueryInformationFile(_handle, ref ioStatusBlock, posFile, 8,
                        FileInformation.FilePositionInformation) != 0)
                    return false;
                offset = (ulong)Marshal.ReadInt64(posFile, 0);
                return true;
            }
            finally { Marshal.FreeHGlobal(posFile); }
        }

        internal bool SetOffset(ulong absoluteOffset)
        {
            uint status;
            return SetOffset(absoluteOffset, out status);
        }

        internal bool SetOffset(ulong absoluteOffset, out uint status)
        {
            status = 0;
            if (!IsValid())
                return false;
            if (_wpd != null)
                return Wpd.StreamSeek(_wpd, absoluteOffset);

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;
            var position = (long)absoluteOffset;
            var ioStatusBlock = new IO_STATUS_BLOCK();
            status = (uint)nt.ZwSetInformationFile(_handle, ref ioStatusBlock, ref position, 8,
                FileInformation.FilePositionInformation);
            return status == 0;
        }

        internal bool MoveOffset(long relativeAmount, OffsetOrigin origin)
        {
            if (!IsValid())
                return false;  

            if (_isWpd)
            {
                ulong baseOffset;
                if (origin == OffsetOrigin.Start)
                    baseOffset = 0;
                else if (origin == OffsetOrigin.Current)
                    baseOffset = Wpd.StreamTell(_wpd);
                else if (origin == OffsetOrigin.End)
                    baseOffset = _fileSize; 
                else
                    return false; 

                var target = (long)baseOffset + relativeAmount;
                if (target < 0)
                    return false;
                return Wpd.StreamSeek(_wpd, (ulong)target);
            }

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return false;

            var ioStatusBlock = new IO_STATUS_BLOCK();
            var posFile = Marshal.AllocHGlobal(8);   
            try
            {
                if (nt.ZwQueryInformationFile(_handle, ref ioStatusBlock, posFile, 8,
                        FileInformation.FilePositionInformation) != 0)
                    return false;  
                var current = Marshal.ReadInt64(posFile, 0);

                long distance;
                if (origin == OffsetOrigin.Start)
                {
                    distance = relativeAmount;
                }
                else if (origin == OffsetOrigin.Current)
                {
                    distance = current + relativeAmount;
                }
                else if (origin == OffsetOrigin.End)
                {
                    var standard = Marshal.AllocHGlobal(24);
                    try
                    {
                        if (nt.ZwQueryInformationFile(_handle, ref ioStatusBlock, standard, 24,
                                FileInformation.FileStandardInformation) != 0)
                            return false;
                        distance = Marshal.ReadInt64(standard, 8) + relativeAmount;
                    }
                    finally { Marshal.FreeHGlobal(standard); }
                }
                else
                {
                    return false;
                }

                var absolute = distance;
                return nt.ZwSetInformationFile(_handle, ref ioStatusBlock, ref absolute, 8,
                    FileInformation.FilePositionInformation) == 0;
            }
            finally { Marshal.FreeHGlobal(posFile); }
        }
    }
}
