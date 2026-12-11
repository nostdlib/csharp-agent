using System;
using System.IO;

namespace CSharpAgent
{
    // What a ListDirectory request asks for: the one-byte block after its path's terminator.
    internal enum ListingBlock : byte
    {
        None = 0,  // the request carries no readable block
        Open = 1,  // start a listing: [1][maxEntries:u32 LE]
        Next = 2,  // continue a listing: [2][cursor:u64 LE]
        Close = 3  // release a listing: [3][cursor:u64 LE]
    }

    // One parsed ListDirectory request.
    internal struct ListingRequest
    {
        internal ListingBlock Block;  // what the request asks for
        internal uint MaxEntries;     // Open: the page size the C2 asks for (0 for the others)
        internal ulong Cursor;        // Next / Close: the listing's id (0 for Open)
    }

    // Where one page stops growing.
    internal struct ListingLimits
    {
        internal uint MaxEntries;    // entries one page holds at most (already clamped)
        internal int MaxPageBytes;   // entry bytes one page holds at most (the header excluded)
        internal uint TimeBudgetMs;  // how long one page may keep reading the directory

        internal ListingLimits(uint maxEntries)
        {
            MaxEntries = maxEntries;
            MaxPageBytes = PagedListing.DefaultMaxPageBytes;
            TimeBudgetMs = PagedListing.DefaultTimeBudgetMs;
        }
    }

    // What WritePage produced.
    internal struct ListingPage
    {
        internal uint Count;   // entries written into the page
        internal bool HasMore; // the directory did NOT end inside the page
    }

    // A directory too big for one reply is listed PAGE by PAGE. The request carries a
    // one-byte block after its path - OPEN a listing and answer its first page, NEXT
    // continue a listing by its cursor, CLOSE release one - and a page is
    // [count:u32][formatWord:u32 = 4][cursor:u64][flags:u32][entry...]: the cursor names the
    // listing on the next request and flags bit 0 says more entries follow. A page stops at
    // the entry count the C2 asked for, its byte ceiling, or a time budget - whichever comes
    // first after at least one entry, so a slow medium never outruns the reply and a listing
    // always advances. A page cut at its entry limit cannot know whether the directory ended:
    // a listing that fills its last page exactly is ended by one more, empty, page. A
    // directory that ENDS inside the OPEN's own page answers as the whole listing instead
    // (format word 3, WireListing's frame), so nothing streams for an ordinary folder.
    internal static class PagedListing
    {
        internal const uint PageFormatWord = 4;
        // flags bit 0 of a page: the directory did NOT end inside it.
        internal const uint PageHasMore = 1;
        // [count:u32][formatWord:u32][cursor:u64][flags:u32] - the dispatch prepends the status word.
        internal const int HeaderSize = 20;

        // An OPEN's entry count is clamped into 1..this, so a page always advances and a
        // hostile request cannot demand an unbounded page.
        internal const uint MaxEntriesCeiling = 65536;
        internal const int DefaultMaxPageBytes = 1024 * 1024;
        internal const uint DefaultTimeBudgetMs = 5000;

        // The block that follows a ListDirectory request's path. True when the request names
        // a block it fully carries; false when it carries none, too few bytes for the one it
        // names, or an unknown tag - the command is malformed (request.Block says which).
        internal static bool ParseRequest(byte[] bytes, int offset, int length, out ListingRequest request)
        {
            request.Block = ListingBlock.None;
            request.MaxEntries = 0;
            request.Cursor = 0;
            if (offset < 0 || length < 0)
                return false;

            // The path is UTF-16LE up to its NUL; the block is whatever follows the terminator.
            int units = 0;
            while ((units + 1) * 2 <= length && (bytes[offset + units * 2] | bytes[offset + units * 2 + 1]) != 0)
                units++;
            int pathBytes = (units + 1) * 2;
            if (pathBytes > length || length - pathBytes < 1)
                return false;

            int block = offset + pathBytes;
            int blockLength = length - pathBytes;
            switch (bytes[block])
            {
                case (byte)ListingBlock.Open:
                    if (blockLength < 5)
                        return false;
                    request.Block = ListingBlock.Open;
                    request.MaxEntries = BitConverter.ToUInt32(bytes, block + 1);
                    return true;
                case (byte)ListingBlock.Next:
                case (byte)ListingBlock.Close:
                    if (blockLength < 9)
                        return false;
                    request.Block = (ListingBlock)bytes[block];
                    request.Cursor = BitConverter.ToUInt64(bytes, block + 1);
                    return true;
                default:
                    request.Block = (ListingBlock)bytes[block];
                    return false;
            }
        }

        // The page size actually honored for an OPEN: never 0, never above the ceiling.
        internal static uint ClampMaxEntries(uint requested)
        {
            return requested == 0 || requested > MaxEntriesCeiling ? MaxEntriesCeiling : requested;
        }

        // "." and ".." are never listed.
        internal static bool IsDotEntry(DirectoryEntry entry)
        {
            return entry.Name == "." || entry.Name == "..";
        }

        // Reads the next page of a listing straight from its iterator: the page frame
        // (header + entries), or null with errorStatus when the read failed - nothing is
        // answered from a page that failed, a listing is never a truncated success. The
        // caller closes the listing then: its iterator may sit on a volume that is gone.
        internal static byte[] WritePage(ListingCursors.Listing listing, ListingLimits limits, out ListingPage page, out uint errorStatus)
        {
            page = new ListingPage();
            errorStatus = 0;
            var stream = new MemoryStream(HeaderSize + 4096);
            stream.Write(new byte[HeaderSize], 0, HeaderSize); // written once the page's shape is known
            var scratch = new byte[WireListing.MaxEntryWireSize];
            DirectoryIterator iter = listing.Iterator;
            uint count = 0;
            int entryBytes = 0;
            bool complete = false;
            int started = Environment.TickCount;

            while (true)
            {
                if (!iter.Next())
                {
                    // The clean end is not a failure. Anything else (volume removed, access
                    // revoked mid-read) is a REAL error.
                    if (iter.HasError)
                    {
                        errorStatus = iter.LastStatus;
                        return null;
                    }
                    complete = true;
                    break;
                }
                DirectoryEntry entry = iter.Get();
                if (IsDotEntry(entry))
                    continue;
                int written = 0;
                if (!WireListing.AppendEntry(scratch, ref written, scratch.Length, entry, ListingTimeEncoding.FileTime))
                    return null; // an entry that does not fit its own ceiling - no status names it
                stream.Write(scratch, 0, written);
                entryBytes += written;
                count++;
                // A page always holds at least one entry, however slow the directory or long
                // the name - only then do the limits cut it.
                if (count >= limits.MaxEntries || entryBytes >= limits.MaxPageBytes
                    || (uint)(Environment.TickCount - started) >= limits.TimeBudgetMs)
                    break;
            }

            page.Count = count;
            page.HasMore = !complete;
            byte[] frame = stream.ToArray();
            WireListing.StoreU32(frame, 0, count);
            WireListing.StoreU32(frame, 4, PageFormatWord);
            WireListing.StoreU64(frame, 8, listing.Cursor);
            WireListing.StoreU32(frame, 16, complete ? 0 : PageHasMore);
            return frame;
        }

        // A page that ended the directory IS the whole listing: [count][format 3][entries] -
        // the frame every reader of a complete listing parses (the entries are already that
        // frame's). The cursor and flags drop out.
        internal static byte[] CompactToWholeListing(byte[] page)
        {
            int entries = page.Length - HeaderSize;
            byte[] whole = new byte[WireListing.HeaderSize + entries];
            WireListing.StoreU32(whole, 0, BitConverter.ToUInt32(page, 0));
            WireListing.StoreU32(whole, 4, WireListing.LISTING_FORMAT_WORD);
            Buffer.BlockCopy(page, HeaderSize, whole, WireListing.HeaderSize, entries);
            return whole;
        }
    }
}
