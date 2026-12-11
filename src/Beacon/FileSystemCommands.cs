using System;
using System.Text;

namespace CSharpAgent
{
    internal static class FileSystemCommands
    {
        private const ulong MaxFileChunkSize = 16UL * 1024 * 1024;
        private const ulong HashPassCeiling = 0xffff;
        private const int MaxPathUnits = 2048;

        // ListDirectory. The request is [path][block]: OPEN starts a listing and answers its
        // first page, NEXT continues one by its cursor, CLOSE releases one (PagedListing). A
        // directory that ends inside its own OPEN page IS the whole listing.
        // Returns the reply's status and its body: a whole directory or a page, the cause tail
        // of a refusal ([cause u32] under status 1), or nothing at all for a CLOSE's
        // acknowledgment. A REAL enumeration failure (volume removed, access revoked
        // mid-read) is a refusal - never a truncated page.
        internal static uint ListDirectory(byte[] command, out byte[] body)
        {
            // The block is validated first: a request without a terminator, without a block,
            // or with too few bytes for the one it names is malformed - never a path error.
            ListingRequest request;
            if (!PagedListing.ParseRequest(command, 5, command.Length - 5, out request))
                return Refuse(FsErrorCode.MalformedCommand, out body);

            // The C2 left a listing before its end: release it and acknowledge.
            if (request.Block == ListingBlock.Close)
            {
                ListingCursors.Default.Close(request.Cursor);
                body = new byte[0];
                return 0;
            }

            string path = DecodePath(command, 5);
            if (path == null)
                return Refuse(FsErrorCode.PathTooLong, out body);

            // Block 0 = no block
            if (request.Block == (ListingBlock)0)
            {
                ListingCursors.Listing wholeListing = ListingCursors.Default.Open(path, uint.MaxValue);
                if (wholeListing == null)
                    return Refuse(FsErrorCode.CauseOf(ListingCursors.Default.LastOpenStatus, FsErrorCode.OpenFailed), out body);
                ListingPage wholePage;
                uint wholeStatus;
                byte[] wholeFrame = PagedListing.WritePage(wholeListing, PagedListing.NoPageLimits, out wholePage, out wholeStatus);
                ListingCursors.Default.Close(wholeListing.Cursor);
                if (wholeFrame == null)
                    return Refuse(FsErrorCode.CauseOf(wholeStatus, FsErrorCode.ReadFailed), out body);
                if (wholePage.HasMore)
                    return Refuse(FsErrorCode.ReadFailed, out body);
                body = PagedListing.CompactToWholeListing(wholeFrame);
                return 0;
            }

            ListingCursors cursors = ListingCursors.Default;
            ListingCursors.Listing listing;
            if (request.Block == ListingBlock.Open)
            {
                listing = cursors.Open(path, PagedListing.ClampMaxEntries(request.MaxEntries));
                if (listing == null)
                    return Refuse(FsErrorCode.CauseOf(cursors.LastOpenStatus, FsErrorCode.OpenFailed), out body);
            }
            else
            {
                listing = cursors.Find(request.Cursor);
                if (listing == null)
                    return Refuse(FsErrorCode.MalformedCommand, out body);
            }

            ListingPage page;
            uint errorStatus;
            byte[] frame = PagedListing.WritePage(listing, new ListingLimits(listing.MaxEntries), out page, out errorStatus);
            if (frame == null)
            {
                // Its iterator may sit on a volume that is gone: the listing is closed.
                cursors.Close(listing.Cursor);
                return Refuse(FsErrorCode.CauseOf(errorStatus, FsErrorCode.ReadFailed), out body);
            }
            if (!page.HasMore)
                cursors.Close(listing.Cursor); // the directory ended inside this page: the listing is done
            // A directory that ended inside its own OPEN page answers the ordinary frame, so
            // nothing streams for an ordinary folder and every reader of a complete listing
            // parses it unchanged.
            if (!page.HasMore && request.Block == ListingBlock.Open)
                frame = PagedListing.CompactToWholeListing(frame);
            body = frame;
            return 0;
        }

        // A refused command's reply: status 1, and a body carrying the cause the C2 reads.
        private static uint Refuse(uint cause, out byte[] body)
        {
            Logger.Error("[fs] 0x05 ListDirectory refused - replying status 1 with cause {0}", cause);
            body = new byte[4];
            WireListing.StoreU32(body, 0, cause);
            return 1;
        }

        // Get file content
        internal static byte[] GetFileContent(string path, ulong offset, ulong count)
        {
            if (count > MaxFileChunkSize)
                count = MaxFileChunkSize;

            var file = File.Open(path, File.ModeRead);
            if (file == null)
            {
                return null;
            }
            try
            {
                if (!file.SetOffset(offset))
                    return null;
                
                var data = new byte[(int)count];
                ulong bytesRead = 0;
                if (count > 0)
                {
                    int read = file.Read(data);
                    if (read < 0)
                    {
                        return null;
                    }
                    bytesRead = (ulong)read;
                }
                var body = new byte[8 + (int)bytesRead];
                WireListing.StoreU64(body, 0, bytesRead);
                for (ulong i = 0; i < bytesRead; i++)
                    body[8 + (int)i] = data[i];
                return body;
            }
            finally { file.Close(); }
        }

        // Get file chunk hash
        internal static byte[] GetFileChunkHash(string path, ulong offset, ulong chunkSize)
        {
            if (chunkSize == 0)
                chunkSize = ulong.MaxValue;

            var file = File.Open(path, File.ModeRead);
            if (file == null)
                return null;
            
            try
            {
                var passSize = chunkSize < HashPassCeiling ? chunkSize : HashPassCeiling;
                var buffer = new byte[(int)passSize];
                ulong totalRead = 0;

                var sha = new SHA256();
                while (totalRead < chunkSize)
                {
                    var remaining = chunkSize - totalRead;
                    var toRead = remaining < passSize ? remaining : passSize;
                    if (!file.SetOffset(offset + totalRead))
                        return null;
                    int read = file.Read(buffer);
                    if (read < 0)
                        return null;
                    if (read == 0)
                        break;
                    if (read > (int)toRead)
                        read = (int)toRead;
                    sha.Update(buffer, 0, read);
                    totalRead += (ulong)read;
                }

                var digest = new byte[SHA256Traits.DigestSize];
                sha.Final(digest, 0);
                
                var body = new byte[SHA256Traits.DigestSize];
                for (var i = 0; i < SHA256Traits.DigestSize; i++)
                    body[i] = digest[i];

                return body;
            }
            finally { file.Close(); }
        }

        internal static string DecodePath(byte[] command, int offset)
        {
            char[] path = new char[MaxPathUnits];
            int length = 0;

            for (var i = offset; i + 1 < command.Length; i += 2)
            {
                var c = (char)(command[i] | (command[i + 1] << 8));
                if (c == '\0') break;
                path[length++] = c == '/' ? '\\' : c;
                if (length >= MaxPathUnits) return null;
            }
            return new string(path, 0, length);
        }
    }
}
