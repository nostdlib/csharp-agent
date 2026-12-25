namespace CSharpAgent
{
    internal static class FileInformation
    {
        internal const uint GENERIC_READ = 0x80000000;
        internal const uint GENERIC_WRITE = 0x40000000;
        internal const uint FILE_APPEND_DATA = 0x00000004;
        internal const uint FILE_LIST_DIRECTORY = 0x00000001;
        internal const uint FILE_READ_ATTRIBUTES = 0x00000080;
        internal const uint DELETE = 0x00010000;
        internal const uint SYNCHRONIZE = 0x00100000;

        internal const uint FILE_SHARE_READ = 0x00000001;
        internal const uint FILE_SHARE_WRITE = 0x00000002;
        internal const uint FILE_SHARE_DELETE = 0x00000004;
        internal const uint FILE_SHARE_ALL = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

        internal const uint FILE_OPEN = 1;
        internal const uint FILE_OPEN_IF = 3;
        internal const uint FILE_OVERWRITE = 4;
        internal const uint FILE_OVERWRITE_IF = 5;

        internal const uint FILE_DIRECTORY_FILE = 0x00000001;
        internal const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020;
        internal const uint FILE_NON_DIRECTORY_FILE = 0x00000040;
        internal const uint FILE_DELETE_ON_CLOSE = 0x00001000;
        internal const uint FILE_OPEN_REPARSE_POINT = 0x00200000;
        internal const uint FILE_ATTRIBUTE_NORMAL = 0x00000080;
        internal const uint FILE_ATTRIBUTE_DIRECTORY = 0x00000010;

        internal const uint OBJ_CASE_INSENSITIVE = 0x00000040;

        internal const int FileDirectoryInformation = 1;
        internal const int FileFullDirectoryInformation = 2;
        internal const int FileBothDirectoryInformation = 3;
        internal const int FileBasicInformation = 4;
        internal const int FileStandardInformation = 5;
        internal const int FileNamesInformation = 12;
        internal const int FileDispositionInformation = 13;
        internal const int FilePositionInformation = 14;
        internal const int FileAttributeTagInformation = 35;

        internal const uint FileAttributeReadOnly = 0x00000001;
        internal const uint FileAttributeHidden = 0x00000002;
        internal const uint FileAttributeSystem = 0x00000004;
        internal const uint FileAttributeDirectory = 0x00000010;
        internal const uint FileAttributeReparsePoint = 0x00000400;
    }
}
