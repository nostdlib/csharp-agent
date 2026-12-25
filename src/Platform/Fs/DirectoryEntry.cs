using System;

namespace CSharpAgent
{
    internal struct DirectoryEntry
    {
        internal string Name;          
        internal ulong CreationTime;
        internal ulong LastModifiedTime;
        internal ulong Size;
        internal uint Type;        
        internal bool IsDirectory;
        internal bool IsDrive;
        internal bool IsHidden;
        internal bool IsSystem;
        internal bool IsReadOnly;
        internal bool IsLink;      // a reparse point: the entry is a link, not what it names
        internal ulong VolumeSerial;
    }
}
