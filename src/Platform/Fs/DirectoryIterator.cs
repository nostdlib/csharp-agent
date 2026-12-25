using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class DirectoryIterator
    {
        private const uint STATUS_NO_MORE_FILES = 0x80000006;
        private const uint STATUS_NO_MORE_ENTRIES =0x8000001A;
        private const uint STATUS_NO_SUCH_FILE = 0xC000000F;
        private const uint STATUS_BUFFER_OVERFLOW = 0x80000005;
        private const uint STATUS_INFO_LENGTH_MISMATCH = 0xC0000004;

        private const int MAX_QUERY_BUFFER_SIZE = 64 * 1024;
        private const int InitialQueryBufferSize = 4096;   
        private const int ProcessDeviceMapClass = 23;
        private const byte DRIVE_REMOTE = 4;  
        private const int FileFsVolumeInformationClass = 1;  
        private static readonly IntPtr InvalidHandle = new IntPtr(-1);

        
        private const int OffsetCreation = 8;     
        private const int OffsetLastWrite = 24;   
        private const int OffsetEndOfFile = 40;   
        private const int OffsetAttributes = 56;  
        private const int OffsetNameLength = 60;  
        private const int OffsetName = 94;        

        private IntPtr _handle;                 
        private DirectoryEntry _currentEntry;   
        private bool _isFirst;                 
        private bool _isBitMaskMode;           
        private bool _isWpdMode;                
        private Wpd.IteratorState _wpdState;   
        private bool _wpdUnavailable;           
        private bool _hasError;                 

        // Why the last step failed, for the cause a refused listing answers with (0 = the
        // step carried no NTSTATUS, or none failed). Create reports through the static: it
        // hands back no iterator to read it from.
        internal static uint LastCreateStatus;
        internal uint LastStatus;

        private DirectoryIterator()
        {
            _handle = InvalidHandle;
            _isFirst = true;
        }

        private static bool IsEndOfEnumeration(uint status)
        {
            return status == STATUS_NO_MORE_FILES || status == STATUS_NO_MORE_ENTRIES || status == STATUS_NO_SUCH_FILE;
        }

    
        internal static DirectoryIterator Create(string path)
        {
            var iter = new DirectoryIterator();
            NtdllApi nt;

            LastCreateStatus = 0;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return null;

            if (string.IsNullOrEmpty(path))
            {
                uint driveMap;
                byte[] driveTypes;
                if (!QueryDriveMap(nt, out driveMap, out driveTypes))
                    return null; 
                    
                iter._handle = (IntPtr)(long)driveMap;
                iter._isFirst = true;
                iter._isBitMaskMode = true;
                return iter;
            }

            ulong wpdToken;
            string wpdSubpath;
            if (Wpd.TryParsePath(path, out wpdToken, out wpdSubpath))
            {
                var state = Wpd.BeginObjectEnumeration(path);
                if (state == null)
                    return null;
                iter._isWpdMode = true;
                iter._wpdState = state;
                return iter;
            }

            
            var uniPath = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(path, ref uniPath, IntPtr.Zero, IntPtr.Zero) == 0)
                return null;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(uniPath, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();

                    IntPtr handle;

                    var status = nt.ZwOpenFile(out handle,
                        FileInformation.FILE_LIST_DIRECTORY | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_DIRECTORY_FILE | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT);

                    if (status != 0)
                    {
                        LastCreateStatus = (uint)status;
                        return null;
                    }
                    iter._handle = handle;
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniPath); }

            var buffer = Marshal.AllocHGlobal(InitialQueryBufferSize);
            IntPtr heapBuffer = IntPtr.Zero;
            IntPtr entryData;
            try
            {
                var entryStatus = QuerySingleEntry(nt, iter._handle, 1, buffer,
                    (uint)InitialQueryBufferSize, out entryData, ref heapBuffer);
                if (entryStatus == 0)
                {
                    FillEntry(ref iter._currentEntry, entryData);
                    return iter;
                }
                if (IsEndOfEnumeration((uint)entryStatus))
                {
                    iter._isFirst = false;
                    return iter;
                }
                LastCreateStatus = (uint)entryStatus;
                nt.ZwClose(iter._handle);
                iter._handle = InvalidHandle;
                return null;
            }
            finally
            {
                if (heapBuffer != IntPtr.Zero) Marshal.FreeHGlobal(heapBuffer);
                Marshal.FreeHGlobal(buffer);
            }
        }

        internal bool Next()
        {
            _hasError = false;
            LastStatus = 0;
            if (!IsValid())
            {
                _hasError = true;
                return false;
            }

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
            {
                _hasError = true;
                return false;
            }

            if (_isWpdMode)
            {
                var entryResult = Wpd.NextEntry(_wpdState, ref _currentEntry);
                if (entryResult == 1)
                    return true;
                if (entryResult == 0)
                    return false;  
                _hasError = true;
                return false;
            }

            if (_isBitMaskMode)
            {
                var mask = (uint)_handle.ToInt64();

                if (mask == 0)
                {
                    if (_wpdState == null && !_wpdUnavailable)
                    {
                        var rootState = Wpd.BeginRootEnumeration();
                        if (rootState != null)
                            _wpdState = rootState;
                        else
                            _wpdUnavailable = true;
                    }
                    if (_wpdUnavailable)
                        return false;

                    var entryResult = Wpd.NextEntry(_wpdState, ref _currentEntry);
                    if (entryResult == 1)
                        return true;
                    if (entryResult == 0)
                        return false;
                    
                    Wpd.EndEnumeration(_wpdState);
                    _wpdState = null;
                    _wpdUnavailable = true;
                    return false;
                }

                
                uint driveMap;
                byte[] driveTypes;
                if (!QueryDriveMap(nt, out driveMap, out driveTypes))
                    driveTypes = null;

                for (var i = 0; i < 26; i++)
                {
                    if ((mask & (1u << i)) == 0) continue;

                    _currentEntry = new DirectoryEntry();
                    _currentEntry.Name = ((char)('A' + i)) + ":\\";
                    _currentEntry.IsDirectory = true;
                    _currentEntry.IsDrive = true;
                    _currentEntry.Type = driveTypes != null ? (uint)driveTypes[i] : 0;   

                    if (driveTypes != null && driveTypes[i] == DRIVE_REMOTE)
                        _currentEntry.VolumeSerial = 0;
                    else
                        _currentEntry.VolumeSerial = QueryVolumeSerial(nt, _currentEntry.Name);

                    mask &= ~(1u << i); 
                    _handle = (IntPtr)(long)mask;
                    _isFirst = false;
                    return true;
                }
                return false;
            }

          
            if (_isFirst)
            {
                _isFirst = false;
                return true;
            }

            var buffer = Marshal.AllocHGlobal(InitialQueryBufferSize);
            IntPtr heapBuffer = IntPtr.Zero;
            IntPtr entryData;
            try
            {
                var entryStatus = QuerySingleEntry(nt, _handle, 0, buffer,
                    (uint)InitialQueryBufferSize, out entryData, ref heapBuffer);
                if (entryStatus == 0)
                {
                    FillEntry(ref _currentEntry, entryData);
                    return true;
                }
                if (IsEndOfEnumeration((uint)entryStatus))
                    return false;   
                _hasError = true;
                LastStatus = (uint)entryStatus;
                return false;
            }
            finally
            {
                if (heapBuffer != IntPtr.Zero) Marshal.FreeHGlobal(heapBuffer);
                Marshal.FreeHGlobal(buffer);
            }
        }

        internal DirectoryEntry Get()
        {
            return _currentEntry;
        }

        internal bool HasError
        {
            get { return _hasError; }
        }

        internal bool IsValid()
        {
           
            if (_isWpdMode)
                return _wpdState != null;
           
            if (_isBitMaskMode)
                return _handle != InvalidHandle;
          
            return _handle != IntPtr.Zero && _handle != InvalidHandle;
        }

        public void Close()
        {
            if (_wpdState != null)
            {
                Wpd.EndEnumeration(_wpdState);
                _wpdState = null;
                _isWpdMode = false;
            }
            if (IsValid())
            {
                NtdllApi nt;
                if (NtdllApi.TryCreateNtdll(out nt) && !_isBitMaskMode)
                    nt.ZwClose(_handle);
                _handle = InvalidHandle;
            }
        }
        private static bool _driveMapCached;
        private static uint _cachedDriveMap;
        private static byte[] _cachedDriveTypes;

        internal static bool QueryDriveMap(NtdllApi nt, out uint driveMap, out byte[] driveTypes)
        {
            driveMap = 0;
            driveTypes = null;
            if (_driveMapCached)
            {
                driveMap = _cachedDriveMap;
                driveTypes = _cachedDriveTypes;
                return true;
            }
            var nativeSize = IntPtr.Size == 8;
            var sizes = nativeSize ? new[] { 48, 40 } : new[] { 40, 36 };
            foreach (var size in sizes)
            {
                var deviceMap = Marshal.AllocHGlobal(size);
                for (var i = 0; i < size; i++)
                    Marshal.WriteByte(deviceMap, i, 0);
                uint returned;
                var status = nt.ZwQueryInformationProcess(new IntPtr(-1), ProcessDeviceMapClass,
                    deviceMap, (uint)size, out returned);
                if (status != 0)
                {
                   Marshal.FreeHGlobal(deviceMap);
                   continue;
                }
                try
                {
                    driveMap = (uint)Marshal.ReadInt32(deviceMap, 0);
                    driveTypes = new byte[32];
                    Marshal.Copy(PebWalker.IntPtrAdd(deviceMap, 4), driveTypes, 0, 32);
                    _driveMapCached = true;
                    _cachedDriveMap = driveMap;
                    _cachedDriveTypes = driveTypes;
                    return true;
                }
                finally { Marshal.FreeHGlobal(deviceMap); }
            }
            return false;
        }

        private static int QuerySingleEntry(NtdllApi nt, IntPtr dirHandle, byte restartScan,
            IntPtr buffer, uint bufferSize, out IntPtr entryData, ref IntPtr heapBuffer)
        {
            entryData = IntPtr.Zero;
            var current = buffer;
            var currentSize = bufferSize;
            while (true)
            {
                var ioStatusBlock = new IO_STATUS_BLOCK();
                var status = nt.ZwQueryDirectoryFile(dirHandle, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, ref ioStatusBlock, current, currentSize,
                    FileInformation.FileBothDirectoryInformation, 1, IntPtr.Zero, restartScan);
                if (status == 0)
                {
                    entryData = current;
                    return 0;
                }
                if (((uint)status == STATUS_BUFFER_OVERFLOW || (uint)status == STATUS_INFO_LENGTH_MISMATCH)
                    && currentSize < MAX_QUERY_BUFFER_SIZE)
                {
                    var nextSize = currentSize * 2;
                    if (nextSize > MAX_QUERY_BUFFER_SIZE)
                        nextSize = MAX_QUERY_BUFFER_SIZE;
                    if (heapBuffer != IntPtr.Zero)
                        Marshal.FreeHGlobal(heapBuffer);   
                    heapBuffer = Marshal.AllocHGlobal((int)nextSize);
                    current = heapBuffer;
                    currentSize = nextSize;
                    continue;
                }
                return status;
            }
        }

        internal static ulong QueryVolumeSerial(NtdllApi nt, string driveRoot)
        {
            var uniPath = new UNICODE_STRING();
            if (nt.RtlDosPathNameToNtPathName_U(driveRoot, ref uniPath, IntPtr.Zero, IntPtr.Zero) == 0)
                return 0;
            try
            {
                var namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
                try
                {
                    Marshal.StructureToPtr(uniPath, namePtr, false);
                    var objAttr = new OBJECT_ATTRIBUTES();
                    objAttr.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                    objAttr.ObjectName = namePtr;
                    objAttr.Attributes = FileInformation.OBJ_CASE_INSENSITIVE;
                    var ioStatusBlock = new IO_STATUS_BLOCK();
                    IntPtr volumeHandle;
                   
                    var openStatus = nt.ZwOpenFile(out volumeHandle,
                        FileInformation.FILE_READ_ATTRIBUTES | FileInformation.SYNCHRONIZE,
                        ref objAttr, ref ioStatusBlock, FileInformation.FILE_SHARE_ALL,
                        FileInformation.FILE_DIRECTORY_FILE | FileInformation.FILE_SYNCHRONOUS_IO_NONALERT);
                    if (openStatus != 0)
                        return 0;
                    try
                    {
                        var buffer = Marshal.AllocHGlobal(128);
                        try
                        {
                            var queryStatus = nt.ZwQueryVolumeInformationFile(volumeHandle,
                                ref ioStatusBlock, buffer, 128, FileFsVolumeInformationClass);
                            if (queryStatus != 0 && (uint)queryStatus != STATUS_BUFFER_OVERFLOW)
                                return 0;
                    
                            return (ulong)(uint)Marshal.ReadInt32(buffer, 8);
                        }
                        finally { Marshal.FreeHGlobal(buffer); }
                    }
                    finally { nt.ZwClose(volumeHandle); }
                }
                finally { Marshal.FreeHGlobal(namePtr); }
            }
            finally { nt.RtlFreeUnicodeString(ref uniPath); }
        }

        private static void FillEntry(ref DirectoryEntry entry, IntPtr data)
        {
            var nameLen = (uint)Marshal.ReadInt32(data, OffsetNameLength) / 2;
            if (nameLen > 255)
                nameLen = 255;
            var name = nameLen > 0
                ? Marshal.PtrToStringUni(PebWalker.IntPtrAdd(data, OffsetName), (int)nameLen)
                : "";

            var size = (ulong)Marshal.ReadInt64(data, OffsetEndOfFile);
            var attr = (uint)Marshal.ReadInt32(data, OffsetAttributes);
            var creation = (ulong)Marshal.ReadInt64(data, OffsetCreation);
            var lastWrite = (ulong)Marshal.ReadInt64(data, OffsetLastWrite);

            entry = new DirectoryEntry();
            entry.Name = name;
            entry.Size = size;
            entry.IsDirectory = (attr & FileInformation.FileAttributeDirectory) != 0;
            entry.IsHidden = (attr & FileInformation.FileAttributeHidden) != 0;
            entry.IsSystem = (attr & FileInformation.FileAttributeSystem) != 0;
            entry.IsReadOnly = (attr & FileInformation.FileAttributeReadOnly) != 0;
            entry.IsLink = (attr & FileInformation.FileAttributeReparsePoint) != 0;
            entry.CreationTime = creation;
            entry.LastModifiedTime = lastWrite;
            entry.IsDrive = name.Length == 3 && name[1] == ':' && name[2] == '\\';
            entry.VolumeSerial = 0;
            entry.Type = 3;
        }
    }
}
