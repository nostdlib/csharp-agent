namespace CSharpAgent
{
    // The cause a refused file operation answers with, in the error-detail tail [status 1][cause u32]:
    // the C2's platform-independent vocabulary (the PIC agent's ErrorCodes). The agent classifies its
    // own NTSTATUS here, so the panel never keeps per-OS code tables.
    internal static class FsErrorCode
    {
        internal const uint OpenFailed = 50;        // the file could not be opened, for no reason below
        internal const uint DeleteFailed = 51;      // the file could not be deleted, for no reason below
        internal const uint ReadFailed = 52;        // the enumeration failed inside a page, for no reason below
        internal const uint WriteFailed = 53;       // the write failed, for no reason below
        internal const uint CreateDirFailed = 54;   // the directory could not be created, for no reason below
        internal const uint DeleteDirFailed = 55;   // the directory could not be removed, for no reason below
        internal const uint SeekFailed = 57;        // the write offset could not be set
        internal const uint PathTooLong = 59;       // the request's path is longer than the agent opens
        internal const uint MalformedCommand = 66;  // no block after the path, or too few bytes for the one it names
        internal const uint AccessDenied = 67;
        internal const uint PathNotFound = 68;
        internal const uint DeviceGone = 69;
        internal const uint DirectoryNotEmpty = 88;
        internal const uint IsDirectory = 89;

        // The cause an NTSTATUS names, or the failure site's own code when it names none.
        internal static uint CauseOf(uint status, uint site)
        {
            switch (status)
            {
                case 0xC0000022:  // STATUS_ACCESS_DENIED
                    return AccessDenied;
                case 0xC0000034:  // STATUS_OBJECT_NAME_NOT_FOUND
                case 0xC000003A:  // STATUS_OBJECT_PATH_NOT_FOUND
                    return PathNotFound;
                // The drive is gone: STATUS_NO_SUCH_DEVICE, STATUS_DEVICE_DOES_NOT_EXIST,
                // STATUS_DEVICE_REMOVED, STATUS_VOLUME_DISMOUNTED, STATUS_NO_MEDIA_IN_DEVICE,
                // STATUS_DEVICE_NOT_CONNECTED
                case 0xC000000E:
                case 0xC00000C0:
                case 0xC00002B6:
                case 0xC000026E:
                case 0xC0000013:
                case 0xC000009D:
                    return DeviceGone;
                // STATUS_NAME_TOO_LONG, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_PATH_INVALID,
                // STATUS_OBJECT_PATH_SYNTAX_BAD
                case 0xC0000106:
                case 0xC0000033:
                case 0xC0000039:
                case 0xC000003B:
                    return PathTooLong;
                case 0xC0000101:  // STATUS_DIRECTORY_NOT_EMPTY
                    return DirectoryNotEmpty;
                case 0xC00000BA:  // STATUS_FILE_IS_A_DIRECTORY
                    return IsDirectory;
                default:
                    return site;
            }
        }
    }
}
