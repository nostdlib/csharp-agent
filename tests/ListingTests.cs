using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Reflection;
using System.Text;

namespace CSharpAgentTests
{
    // ListDirectory, page by page: the request block, the frames, the cursor table and the
    // page limits - against directories the tests build, read back through the panel's own
    // reader (PanelListing), through the agent's own dispatch.
    internal static class ListingTests
    {
        private const uint Corr = 0x11223344;
        private static readonly DateTime Epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        // ── the request block ──

        /// <summary>Parsed the way the agent parses a command: the payload after [opcode].</summary>
        private static bool Parse(byte[] command, out CSharpAgent.ListingRequest request)
        {
            return CSharpAgent.PagedListing.ParseRequest(command, 1, command.Length - 1, out request);
        }

        internal static void RequestBlockParses()
        {
            CSharpAgent.ListingRequest request;
            byte[] payload = PanelWire.ListPayload("C:/Windows", 0, 32768);
            TestProgram.Check(Parse(payload, out request), "an OPEN block parses");
            TestProgram.Eq(CSharpAgent.ListingBlock.Open, request.Block, "OPEN: the block");
            TestProgram.Eq(32768u, request.MaxEntries, "OPEN: the entry count the panel asks for");
            TestProgram.Eq(0UL, request.Cursor, "OPEN: no cursor");

            payload = PanelWire.ListPayload("C:/Windows", 0x1122334455667788UL, 0);
            TestProgram.Check(Parse(payload, out request), "a NEXT block parses");
            TestProgram.Eq(CSharpAgent.ListingBlock.Next, request.Block, "NEXT: the block");
            TestProgram.Eq(0u, request.MaxEntries, "NEXT: no entry count");
            TestProgram.Eq(0x1122334455667788UL, request.Cursor, "NEXT: the cursor, little-endian");

            payload = PanelWire.ListPayload("", 0, 16384);
            TestProgram.Check(Parse(payload, out request), "an OPEN of the roots parses (the empty path is the bare terminator)");
            TestProgram.BytesEq(new byte[] { 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x40, 0x00, 0x00 },
                PanelWire.ListCommand("", 0, 16384, 0), "the roots' OPEN on the wire: opcode, NUL, block, 16384");

            payload = Slice(PanelWire.ListCloseCommand("C:/wide", 0x0102030405060708UL, 0), 5);
            TestProgram.Check(CSharpAgent.PagedListing.ParseRequest(payload, 0, payload.Length, out request), "a CLOSE block parses");
            TestProgram.Eq(CSharpAgent.ListingBlock.Close, request.Block, "CLOSE: the block");
            TestProgram.Eq(0x0102030405060708UL, request.Cursor, "CLOSE: the cursor");
        }

        internal static void RequestBlockRefusesWhatItCannotRead()
        {
            CSharpAgent.ListingRequest request;
            byte[] bare = Encoding.Unicode.GetBytes("C:\\Windows\0");
            TestProgram.Check(CSharpAgent.PagedListing.ParseRequest(bare, 0, bare.Length, out request), "a bare path parses - the legacy whole-directory request (no block)");
            TestProgram.Eq((CSharpAgent.ListingBlock)0, request.Block, "...and names no block");

            byte[] shortOpen = Concat(bare, new byte[] { 0x01, 0x00, 0x00 });
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(shortOpen, 0, shortOpen.Length, out request), "an OPEN block shorter than its entry count is malformed");

            byte[] shortNext = Concat(bare, new byte[] { 0x02, 1, 2, 3, 4, 5, 6, 7 });
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(shortNext, 0, shortNext.Length, out request), "a NEXT block shorter than its cursor is malformed");

            byte[] shortClose = Concat(bare, new byte[] { 0x03, 1, 2, 3, 4, 5, 6, 7 });
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(shortClose, 0, shortClose.Length, out request), "a CLOSE block shorter than its cursor is malformed");

            byte[] unknown = Concat(bare, new byte[] { 0x07, 0, 0, 0, 0 });
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(unknown, 0, unknown.Length, out request), "an unknown tag is malformed");
            TestProgram.Eq((CSharpAgent.ListingBlock)7, request.Block, "...and names the tag it carried");

            byte[] unterminated = Concat(Encoding.Unicode.GetBytes("C:\\Windows"), new byte[] { 0x01, 0, 0, 0, 0 });
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(unterminated, 0, unterminated.Length, out request), "a path that never terminates is malformed");

            byte[] half = { 0x41, 0x00, 0x42 };
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(half, 0, half.Length, out request), "half a UTF-16 unit after the path is malformed");

            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(bare, 0, -1, out request), "a payload of negative length (a command shorter than its header) is malformed");
            TestProgram.Check(!CSharpAgent.PagedListing.ParseRequest(bare, 0, 0, out request), "an empty payload is malformed");
        }

        internal static void OpenEntryCountIsClamped()
        {
            TestProgram.Eq(65536u, CSharpAgent.PagedListing.ClampMaxEntries(0), "0 asks for the ceiling");
            TestProgram.Eq(1u, CSharpAgent.PagedListing.ClampMaxEntries(1), "1 stays 1");
            TestProgram.Eq(32768u, CSharpAgent.PagedListing.ClampMaxEntries(32768), "the panel's own page size stays");
            TestProgram.Eq(65536u, CSharpAgent.PagedListing.ClampMaxEntries(65536), "the ceiling stays");
            TestProgram.Eq(65536u, CSharpAgent.PagedListing.ClampMaxEntries(65537), "above the ceiling is the ceiling");
            TestProgram.Eq(65536u, CSharpAgent.PagedListing.ClampMaxEntries(0xFFFFFFFF), "uint.MaxValue is the ceiling");
        }

        // ── causes ──

        internal static void CauseCodes()
        {
            TestProgram.Eq(67u, CSharpAgent.FsErrorCode.CauseOf(0xC0000022, 50), "STATUS_ACCESS_DENIED is access denied");
            TestProgram.Eq(68u, CSharpAgent.FsErrorCode.CauseOf(0xC0000034, 50), "STATUS_OBJECT_NAME_NOT_FOUND is path not found");
            TestProgram.Eq(68u, CSharpAgent.FsErrorCode.CauseOf(0xC000003A, 50), "STATUS_OBJECT_PATH_NOT_FOUND is path not found");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC000000E, 50), "STATUS_NO_SUCH_DEVICE is device gone");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC00000C0, 50), "STATUS_DEVICE_DOES_NOT_EXIST is device gone");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC00002B6, 50), "STATUS_DEVICE_REMOVED is device gone");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC000026E, 50), "STATUS_VOLUME_DISMOUNTED is device gone");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC0000013, 50), "STATUS_NO_MEDIA_IN_DEVICE is device gone");
            TestProgram.Eq(69u, CSharpAgent.FsErrorCode.CauseOf(0xC000009D, 50), "STATUS_DEVICE_NOT_CONNECTED is device gone");
            TestProgram.Eq(59u, CSharpAgent.FsErrorCode.CauseOf(0xC0000106, 50), "STATUS_NAME_TOO_LONG is path too long");
            TestProgram.Eq(59u, CSharpAgent.FsErrorCode.CauseOf(0xC0000033, 50), "STATUS_OBJECT_NAME_INVALID is path too long");
            TestProgram.Eq(59u, CSharpAgent.FsErrorCode.CauseOf(0xC0000039, 50), "STATUS_OBJECT_PATH_INVALID is path too long");
            TestProgram.Eq(59u, CSharpAgent.FsErrorCode.CauseOf(0xC000003B, 50), "STATUS_OBJECT_PATH_SYNTAX_BAD is path too long");
            TestProgram.Eq(50u, CSharpAgent.FsErrorCode.CauseOf(0xC0000103, 50), "a status that names no cause answers the failure site's (open failed)");
            TestProgram.Eq(52u, CSharpAgent.FsErrorCode.CauseOf(0, 52), "no status at all answers the failure site's (read failed)");
        }

        // ── the entry on the wire ──

        private static ulong FileTimeOf(uint unixSeconds)
        {
            return ((ulong)unixSeconds + 11644473600UL) * 10000000UL;
        }

        private static void AppendCheck(CSharpAgent.DirectoryEntry entry, byte[] expected, string what)
        {
            byte[] buffer = new byte[CSharpAgent.WireListing.MaxEntryWireSize];
            int offset = 0;
            TestProgram.Check(CSharpAgent.WireListing.AppendEntry(buffer, ref offset, buffer.Length, entry,
                CSharpAgent.ListingTimeEncoding.FileTime), what + ": the entry fits its ceiling");
            TestProgram.BytesEq(expected, Slice(buffer, 0, offset), what);
        }

        private static CSharpAgent.DirectoryEntry EntryOf(string name, ulong size)
        {
            CSharpAgent.DirectoryEntry entry = new CSharpAgent.DirectoryEntry();
            entry.Name = name;
            entry.Size = size;
            entry.CreationTime = FileTimeOf(1614831967);   // 2021-03-04T05:06:07Z
            entry.LastModifiedTime = FileTimeOf(1614835567);  // an hour later
            return entry;
        }

        internal static void EntryWireBytes()
        {
            // the fixed tail every entry below shares: unix-second times, then nameLen + name
            byte[] fileTail = Concat(U32(1614831967), U32(1614835567), new byte[] { 0x05, 0x00 }, Ascii("a.txt"));
            AppendCheck(EntryOf("a.txt", 300), Concat(new byte[] { 0x00, 0xAC, 0x02 }, fileTail),
                "a file: attrs 0, size 300 as LEB128, unix-second times, nameLen, name");

            CSharpAgent.DirectoryEntry dir = EntryOf("d", 0);
            dir.IsDirectory = true;
            AppendCheck(dir, Concat(new byte[] { 0x01, 0x00 }, U32(1614831967), U32(1614835567), new byte[] { 0x01, 0x00 }, Ascii("d")),
                "a directory: attrs 1, its size on the wire too");

            CSharpAgent.DirectoryEntry flagged = EntryOf("a.txt", 0);
            flagged.IsReadOnly = true;
            flagged.IsHidden = true;
            flagged.IsSystem = true;
            AppendCheck(flagged, Concat(new byte[] { 0x1C, 0x00 }, U32(1614831967), U32(1614835567), new byte[] { 0x05, 0x00 }, Ascii("a.txt")),
                "read-only (16) + hidden (4) + system (8): attrs 0x1C");

            CSharpAgent.DirectoryEntry drive = EntryOf("E:\\", 0);
            drive.IsDirectory = true;
            drive.IsDrive = true;
            drive.Type = 2;
            drive.VolumeSerial = 0xF44159A2;
            AppendCheck(drive, Concat(new byte[] { 0x43, 0x00 }, U32(1614831967), U32(1614835567), U32(0xF44159A2), new byte[] { 0x03, 0x00 }, Ascii("E:\\")),
                "a removable drive: dir (1) + drive (2) + type 2 in bits 5-7 = 0x43, its serial after the times");

            CSharpAgent.DirectoryEntry remote = EntryOf("Z:\\", 0);
            remote.IsDirectory = true;
            remote.IsDrive = true;
            remote.Type = 4;
            AppendCheck(remote, Concat(new byte[] { 0x83, 0x00 }, U32(1614831967), U32(1614835567), U32(0), new byte[] { 0x03, 0x00 }, Ascii("Z:\\")),
                "a remote drive: type 4 in bits 5-7, serial 0");

            AppendCheck(EntryOf("s", 127), Concat(new byte[] { 0x00, 0x7F }, U32(1614831967), U32(1614835567), new byte[] { 0x01, 0x00 }, Ascii("s")),
                "size 127 is a one-byte LEB128");
            AppendCheck(EntryOf("s", 128), Concat(new byte[] { 0x00, 0x80, 0x01 }, U32(1614831967), U32(1614835567), new byte[] { 0x01, 0x00 }, Ascii("s")),
                "size 128 is two bytes");
            AppendCheck(EntryOf("s", 4294967296UL), Concat(new byte[] { 0x00, 0x80, 0x80, 0x80, 0x80, 0x10 }, U32(1614831967), U32(1614835567), new byte[] { 0x01, 0x00 }, Ascii("s")),
                "size 2^32 is five bytes - 64-bit sizes need no second thought");

            AppendCheck(EntryOf("odd" + (char)0xD83D, 0), Concat(new byte[] { 0x00, 0x00 }, U32(1614831967), U32(1614835567), new byte[] { 0x06, 0x00 },
                new byte[] { 0x6F, 0x64, 0x64, 0xED, 0xA0, 0xBD }), "a lone surrogate rides as its own 3-byte sequence (WTF-8)");
            AppendCheck(EntryOf("smile" + (char)0xD83D + (char)0xDE00, 0), Concat(new byte[] { 0x00, 0x00 }, U32(1614831967), U32(1614835567), new byte[] { 0x09, 0x00 },
                new byte[] { 0x73, 0x6D, 0x69, 0x6C, 0x65, 0xF0, 0x9F, 0x98, 0x80 }), "an astral pair is its 4-byte code point");

            CSharpAgent.DirectoryEntry capped = EntryOf(new string('x', 300), 0);
            byte[] wantName = new byte[257];
            wantName[0] = 0xFF;
            wantName[1] = 0x00;
            for (var i = 2; i < wantName.Length; i++)
                wantName[i] = (byte)'x';
            AppendCheck(capped, Concat(new byte[] { 0x00, 0x00 }, U32(1614831967), U32(1614835567), wantName),
                "a name past 255 UTF-16 units is capped there (nameLen 255)");
        }

        // ── whole listings ──

        internal static void WholeDirectoryIsOneFrame()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 5; i++)
                    fx.FileOf("f" + i + ".txt", 10 + i);
                fx.Dir("sub");
                string path = fx.Root.Replace('\\', '/');   // the panel sends forward slashes

                byte[] frame = Dispatch(PanelWire.ListCommand(path, 0, 32768, Corr));
                PanelListing.Reply reply = Read(frame);
                TestProgram.Eq(0u, reply.Status, "a directory that fits one page: status 0");
                TestProgram.Check(reply.IsWhole && !reply.IsPage, "...and it answers as the whole listing (format word 3) - nothing streams");
                TestProgram.Eq(6u, reply.Count, "count: five files and the directory");
                TestProgram.Eq(Names(fx.TruthNames(fx.Root)), Names(reply.Entries), "the entries are the operating system's, \".\" and \"..\" aside");
                TestProgram.BytesEq(U32(6), Slice(Body(frame), 0, 4), "the frame carries the count");
                TestProgram.BytesEq(U32(3), Slice(Body(frame), 4, 4), "and format word 3");

                // the legacy bare path (no block) answers the same whole listing
                PanelListing.Reply legacy = Read(Dispatch(PanelWire.ListCommandRaw(path, new byte[0], Corr)));
                TestProgram.Eq(0u, legacy.Status, "a request without a block: status 0 - the legacy whole-directory listing");
                TestProgram.Check(legacy.IsWhole && !legacy.IsPage, "...as the whole listing (format word 3)");
                TestProgram.Eq(6u, legacy.Count, "...with the same entries");
                TestProgram.Eq(Names(reply.Entries), Names(legacy.Entries), "...exactly the OPEN's entries");
            }
        }

        internal static void EntryFields()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                DateTime created = new DateTime(2021, 3, 4, 5, 6, 7, DateTimeKind.Utc);
                string big = fx.FileOf("big.bin", 12345);
                File.SetCreationTimeUtc(big, created);
                File.SetLastWriteTimeUtc(big, created.AddHours(1));
                string ro = fx.FileOf("readonly.txt", 1);
                File.SetAttributes(ro, FileAttributes.ReadOnly);
                string hidden = fx.FileOf("hidden.txt", 1);
                File.SetAttributes(hidden, FileAttributes.Hidden);
                string system = fx.FileOf("system.txt", 1);
                File.SetAttributes(system, FileAttributes.System);
                fx.Dir("empty");

                PanelListing.Reply reply = Read(Dispatch(PanelWire.ListCommand(fx.Root, 0, 32768, Corr)));
                PanelListing.Entry b = Find(reply, "big.bin");
                TestProgram.Eq(12345UL, b.Size, "big.bin: size");
                TestProgram.Check(!b.IsDirectory, "big.bin: a file");
                TestProgram.Eq((uint)(created - Epoch).TotalSeconds, b.Creation, "big.bin: creation time in unix seconds");
                TestProgram.Eq((uint)(created.AddHours(1) - Epoch).TotalSeconds, b.Modified, "big.bin: modification time in unix seconds");
                PanelListing.Entry empty = Find(reply, "empty");
                TestProgram.Check(empty.IsDirectory, "empty: a directory");
                TestProgram.Eq(0UL, empty.Size, "empty: size 0");
                TestProgram.Check(Find(reply, "readonly.txt").IsReadOnly, "readonly.txt carries the read-only flag");
                TestProgram.Check(Find(reply, "hidden.txt").IsHidden, "hidden.txt carries the hidden flag");
                TestProgram.Check(Find(reply, "system.txt").IsSystem, "system.txt carries the system flag");
                foreach (PanelListing.Entry e in reply.Entries)
                {
                    TestProgram.Check(!e.IsDrive && e.Serial == 0 && e.Type == 0, e.Name + ": a plain entry - no drive flag, no serial, no drive type");
                }
            }
        }

        internal static void NamesSurviveTheWire()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string[] names =
                {
                    "caf" + (char)0x00E9 + " " + (char)0x4E2D + (char)0x6587 + ".txt",
                    "odd" + (char)0xD83D,
                    "space name (1).txt",
                    "Cyrillic " + (char)0x0410 + (char)0x044F,
                    new string('n', 120),
                    ".dotfile",
                };
                foreach (string name in names)
                    fx.FileOf(name, 0);

                PanelListing.Reply reply = Read(Dispatch(PanelWire.ListCommand(fx.Root, 0, 32768, Corr)));
                TestProgram.Eq((uint)names.Length, reply.Count, "every name was listed");
                foreach (string name in names)
                    TestProgram.Eq(name, Find(reply, name).Name, "the name arrives as its exact characters: " + Short(name));
            }
        }

        internal static void EmptyDirectoryIsAnEmptyWholeListing()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string empty = fx.Dir("empty");
                byte[] frame = Dispatch(PanelWire.ListCommand(empty, 0, 32768, Corr));
                PanelListing.Reply reply = Read(frame);
                TestProgram.Eq(0u, reply.Status, "an empty directory: status 0");
                TestProgram.Check(reply.IsWhole, "...as the whole listing");
                TestProgram.Eq(0u, reply.Count, "...of zero entries");
                TestProgram.Eq(8, Body(frame).Length, "the body is the two header words alone");
            }
        }

        internal static void RootsAreDrives()
        {
            byte[] frame = Dispatch(PanelWire.ListCommand("", 0, 32768, Corr));
            PanelListing.Reply reply = Read(frame);
            TestProgram.Eq(0u, reply.Status, "the roots: status 0");
            TestProgram.Check(reply.IsWhole, "...as the whole listing - they always fit one page");
            List<string> truth = new List<string>();
            foreach (string root in Directory.GetLogicalDrives())
                truth.Add(root.Substring(0, 2));
            List<string> listed = new List<string>();
            foreach (PanelListing.Entry e in reply.Entries)
            {
                TestProgram.Check(e.IsDrive && e.IsDirectory, e.Name + ": a root is flagged drive + directory");
                // a remote drive carries no serial by design, and an empty card slot none
                TestProgram.Check(e.Type != 3 || e.Serial != 0, e.Name + ": a fixed drive carries its volume serial");
                if (e.Name.Length == 2)
                    listed.Add(e.Name);
            }
            TestProgram.Eq(Names(truth.ToArray()), Names(listed.ToArray()), "the drive letters are the operating system's logical drives");
            PanelListing.Entry c = Find(reply, "C:");
            TestProgram.Check(c != null && c.Type == 3 && c.Serial != 0, "C: is a fixed drive with its volume serial");
        }

        // ── pages ──

        internal static void PagesWalkTheDirectory()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 9; i++)
                    fx.FileOf("f" + i.ToString("D2", CultureInfo.InvariantCulture) + ".txt", i);
                string path = fx.Root;

                PanelListing.Reply first = Read(Dispatch(PanelWire.ListCommand(path, 0, 4, Corr)));
                TestProgram.Eq(0u, first.Status, "OPEN: status 0");
                TestProgram.Check(first.IsPage && !first.IsWhole, "...as a page (format word 4) - nine entries do not fit four");
                TestProgram.Eq(4u, first.Count, "page 1: four entries, the count the panel asked for");
                TestProgram.Check(first.HasMore, "page 1: more pages follow");
                TestProgram.Check(first.Cursor != 0, "page 1: carries the listing's cursor");

                PanelListing.Reply second = Read(Dispatch(PanelWire.ListCommand(path, first.Cursor, 0, Corr)));
                TestProgram.Eq(0u, second.Status, "NEXT: status 0");
                TestProgram.Check(second.IsPage, "...as a page");
                TestProgram.Eq(4u, second.Count, "page 2: four entries");
                TestProgram.Check(second.HasMore, "page 2: more pages follow");
                TestProgram.Eq(first.Cursor, second.Cursor, "page 2 carries the same cursor - it names the listing");

                PanelListing.Reply third = Read(Dispatch(PanelWire.ListCommand(path, first.Cursor, 0, Corr)));
                TestProgram.Eq(0u, third.Status, "NEXT: status 0");
                TestProgram.Eq(1u, third.Count, "page 3: the last entry");
                TestProgram.Check(!third.HasMore, "page 3: nothing follows - the directory ended inside it");

                List<PanelListing.Entry> walked = new List<PanelListing.Entry>();
                walked.AddRange(first.Entries);
                walked.AddRange(second.Entries);
                walked.AddRange(third.Entries);
                PanelListing.Reply whole = Read(Dispatch(PanelWire.ListCommand(path, 0, 32768, Corr)));
                TestProgram.Eq(Names(whole.Entries), Names(walked), "the pages, in order, are the whole listing");

                PanelListing.Reply late = Read(Dispatch(PanelWire.ListCommand(path, first.Cursor, 0, Corr)));
                Refused(late, 66, "a NEXT after the listing's last page");
                TestProgram.Eq(Names(fx.TruthNames(fx.Root)), Names(whole.Entries), "and the whole listing is the operating system's");
            }
        }

        internal static void FullLastPageEndsWithAnEmptyOne()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 8; i++)
                    fx.FileOf("f" + i + ".txt", i);
                PanelListing.Reply first = Read(Dispatch(PanelWire.ListCommand(fx.Root, 0, 4, Corr)));
                TestProgram.Eq(4u, first.Count, "page 1: four entries");
                TestProgram.Check(first.HasMore, "page 1: cut at its entry limit, it cannot see the end - more pages follow");
                PanelListing.Reply second = Read(Dispatch(PanelWire.ListCommand(fx.Root, first.Cursor, 0, Corr)));
                TestProgram.Eq(4u, second.Count, "page 2: four entries - the directory is exhausted");
                TestProgram.Check(second.HasMore, "page 2: still cut at its entry limit - more pages follow");
                PanelListing.Reply third = Read(Dispatch(PanelWire.ListCommand(fx.Root, first.Cursor, 0, Corr)));
                TestProgram.Eq(0u, third.Status, "page 3: status 0");
                TestProgram.Check(third.IsPage, "...as a page");
                TestProgram.Eq(0u, third.Count, "...with no entry");
                TestProgram.Check(!third.HasMore, "...and nothing following: the empty page ends the listing");
                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, first.Cursor, 0, Corr))), 66, "a NEXT after the empty page");
            }
        }

        internal static void NextForAnUnknownCursorIsRefused()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                fx.FileOf("f.txt", 0);
                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, 0xDEADBEEFCAFEBABEUL, 0, Corr))), 66, "a NEXT for a cursor this process never issued");
            }
        }

        internal static void CloseReleasesTheListing()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 3; i++)
                    fx.FileOf("f" + i + ".txt", i);
                CSharpAgent.ListingCursors cursors = CSharpAgent.ListingCursors.Default;
                PanelListing.Reply open = Read(Dispatch(PanelWire.ListCommand(fx.Root, 0, 1, Corr)));
                TestProgram.Check(open.IsPage && open.HasMore, "a listing the panel will leave before its end is open");
                TestProgram.Eq(1, cursors.OpenCount, "one listing is open");

                byte[] close = Dispatch(PanelWire.ListCloseCommand(fx.Root, open.Cursor, Corr));
                TestProgram.Eq(8, close.Length, "CLOSE answers the bare status word: [status][corrId], nothing after");
                TestProgram.BytesEq(U32(0), Slice(close, 0, 4), "...status 0");
                TestProgram.BytesEq(U32(Corr), Slice(close, 4, 4), "...and the echoed correlation id");
                TestProgram.Eq(0, cursors.OpenCount, "the listing is closed");

                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, open.Cursor, 0, Corr))), 66, "a NEXT for the closed listing");

                TestProgram.Eq(0u, Read(Dispatch(PanelWire.ListCloseCommand(fx.Root, open.Cursor, Corr))).Status, "a CLOSE for a listing already closed is acknowledged");
                TestProgram.Eq(0, cursors.OpenCount, "...and opens nothing");

                // a CLOSE named by a cursor nobody issued changes nothing either
                Read(Dispatch(PanelWire.ListCloseCommand(fx.Root, 0x7439127439127439UL, Corr)));
                TestProgram.Eq(0, cursors.OpenCount, "a CLOSE for an unknown cursor is ignored");
            }
        }

        internal static void MalformedRequestsAreRefused()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                fx.FileOf("f.txt", 0);
                Refused(Read(Dispatch(PanelWire.ListCommandRaw(fx.Root, new byte[] { 0x01, 0x00, 0x00, 0x00 }, Corr))), 66, "an OPEN block a byte short");
                Refused(Read(Dispatch(PanelWire.ListCommandRaw(fx.Root, new byte[] { 0x02, 1, 2, 3, 4, 5, 6, 7 }, Corr))), 66, "a NEXT block a byte short");
                Refused(Read(Dispatch(PanelWire.ListCommandRaw(fx.Root, new byte[] { 0x09, 0, 0, 0, 0 }, Corr))), 66, "an unknown block tag");
                Refused(Read(Dispatch(new byte[] { 0x05, 0, 0, 0, 0 })), 66, "a ListDirectory that is the bare opcode");
            }
        }

        internal static void UnlistablePathsCarryTheirCause()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                fx.FileOf("plain.txt", 3);
                Refused(Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "no-such-dir"), 0, 32768, Corr))), 68, "a directory that is not there");
                Refused(Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "plain.txt"), 0, 32768, Corr))), 50, "a FILE named where a directory belongs - the open failed for no listed reason");
                Refused(Read(Dispatch(PanelWire.ListCommand(new string('a', 3000), 0, 32768, Corr))), 59, "a path longer than the agent opens");
                PanelListing.Reply absent = Read(Dispatch(PanelWire.ListCommand("Q:\\no\\such", 0, 32768, Corr)));
                TestProgram.Eq(1u, absent.Status, "a path on a drive that does not exist: status 1");
                TestProgram.Check(absent.Cause == 68 || absent.Cause == 69, "...path not found or device gone (" + absent.Cause + ")");
            }
        }

        internal static void EveryReplyEchoesItsCorrelationId()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 3; i++)
                    fx.FileOf("f" + i + ".txt", i);
                foreach (uint corr in new uint[] { 1u, 0x7FFFFFFFu, 0xFFFFFFFFu })
                {
                    byte[] open = Dispatch(PanelWire.ListCommand(fx.Root, 0, 1, corr));
                    TestProgram.BytesEq(U32(corr), Slice(open, 4, 4), "an OPEN reply echoes corrId " + corr);
                    ulong cursor = Read(open).Cursor;
                    TestProgram.BytesEq(U32(corr), Slice(Dispatch(PanelWire.ListCommand(fx.Root, cursor, 0, corr)), 4, 4), "a NEXT reply echoes it");
                    TestProgram.BytesEq(U32(corr), Slice(Dispatch(PanelWire.ListCloseCommand(fx.Root, cursor, corr)), 4, 4), "a CLOSE reply echoes it");
                }
                TestProgram.BytesEq(U32(Corr), Slice(Dispatch(PanelWire.ListCommand(fx.Root, 0xDEADBEEFDEADBEEFUL, 0, Corr)), 4, 4), "a refusal echoes it");
            }
        }

        // ── the cursor table ──

        internal static void FifthListingEvictsTheLeastRecentlyUsed()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var d = 0; d < 5; d++)
                {
                    string dir = fx.Dir("d" + d);
                    // three files, one a page: a listing stays open across two reads
                    fx.FileOf("d" + d + "\\a.txt", 0);
                    fx.FileOf("d" + d + "\\b.txt", 0);
                    fx.FileOf("d" + d + "\\c.txt", 0);
                }
                CSharpAgent.ListingCursors cursors = CSharpAgent.ListingCursors.Default;
                ulong[] cursorsOf = new ulong[5];
                for (var d = 0; d < 4; d++)
                {
                    PanelListing.Reply page = Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "d" + d), 0, 1, Corr)));
                    TestProgram.Check(page.IsPage && page.HasMore, "listing " + d + " is open after its first page");
                    cursorsOf[d] = page.Cursor;
                }
                TestProgram.Eq(4, cursors.OpenCount, "four listings are open - the table's size");

                // reading a page of the oldest makes it the most recently used
                TestProgram.Eq(0u, Read(Dispatch(PanelWire.ListCommand(fx.Root, cursorsOf[0], 0, Corr))).Status, "listing 0 is read again");
                PanelListing.Reply fifth = Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "d4"), 0, 1, Corr)));
                TestProgram.Check(fifth.IsPage && fifth.HasMore, "a fifth listing opens");
                cursorsOf[4] = fifth.Cursor;
                TestProgram.Eq(4, cursors.OpenCount, "...and the table still holds four");

                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, cursorsOf[1], 0, Corr))), 66, "the listing read longest ago gave up its slot");
                TestProgram.Eq(4, cursors.OpenCount, "the other four are still open");
                for (var d = 0; d < 5; d++)
                {
                    if (d == 1)
                        continue;
                    PanelListing.Reply next = Read(Dispatch(PanelWire.ListCommand(fx.Root, cursorsOf[d], 0, Corr)));
                    TestProgram.Check(next.Status == 0 && next.HasMore, "listing " + d + " answers its next page, and stays open");
                }
                for (var i = 0; i < 5; i++)
                    for (var j = 0; j < 5; j++)
                        TestProgram.Check(i == j || cursorsOf[i] != cursorsOf[j], "cursors " + i + " and " + j + " differ");
            }
        }

        internal static void CloseAllReleasesEveryListing()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var d = 0; d < 2; d++)
                {
                    fx.Dir("d" + d);
                    fx.FileOf("d" + d + "\\a.txt", 0);
                    fx.FileOf("d" + d + "\\b.txt", 0);
                }
                ulong a = Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "d0"), 0, 1, Corr))).Cursor;
                ulong b = Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "d1"), 0, 1, Corr))).Cursor;
                TestProgram.Eq(2, CSharpAgent.ListingCursors.Default.OpenCount, "two listings are open");

                CSharpAgent.ListingCursors.Default.CloseAll();
                TestProgram.Eq(0, CSharpAgent.ListingCursors.Default.OpenCount, "the beacon loop ended: every listing is closed");
                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, a, 0, Corr))), 66, "a NEXT for the first");
                Refused(Read(Dispatch(PanelWire.ListCommand(fx.Root, b, 0, Corr))), 66, "a NEXT for the second");
                TestProgram.Eq(0u, Read(Dispatch(PanelWire.ListCommand(Path.Combine(fx.Root, "d0"), 0, 1, Corr))).Status, "and the directory opens again as a new listing");
            }
        }

        // ── the page limits ──

        internal static void PageStopsAtItsByteCeiling()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 6; i++)
                    fx.FileOf("file-number-" + i + ".txt", i);
                CSharpAgent.ListingCursors cursors = CSharpAgent.ListingCursors.Default;
                CSharpAgent.ListingCursors.Listing listing = cursors.Open(fx.Root, 10);
                TestProgram.Check(listing != null, "the listing opens");
                CSharpAgent.ListingPage page;
                uint errorStatus;

                CSharpAgent.ListingLimits tight = new CSharpAgent.ListingLimits(10);
                tight.MaxPageBytes = 1;
                byte[] frame = CSharpAgent.PagedListing.WritePage(listing, tight, out page, out errorStatus);
                TestProgram.Eq(1u, page.Count, "a ceiling of one byte still yields a page - of exactly one entry: a listing always advances");
                TestProgram.Check(page.HasMore, "...and more follow");
                TestProgram.Eq(0u, errorStatus, "no error");
                TestProgram.BytesEq(Concat(U32(1), U32(4), BitConverter.GetBytes(listing.Cursor), U32(1)), Slice(frame, 0, CSharpAgent.PagedListing.HeaderSize),
                    "the page header: count 1, format word 4, the listing's cursor, bit 0 set (more follow)");

                frame = CSharpAgent.PagedListing.WritePage(listing, tight, out page, out errorStatus);
                TestProgram.Eq(1u, page.Count, "the next page is one entry again");

                CSharpAgent.ListingLimits roomy = new CSharpAgent.ListingLimits(10);
                frame = CSharpAgent.PagedListing.WritePage(listing, roomy, out page, out errorStatus);
                TestProgram.Eq(4u, page.Count, "with the default ceiling the rest of the directory follows");
                TestProgram.Check(!page.HasMore, "...to its end");
                TestProgram.Check(frame.Length <= CSharpAgent.PagedListing.HeaderSize + 1024 * 1024, "and the frame stays under the ceiling");
                cursors.Close(listing.Cursor);

                // the entry count is a ceiling of its own
                listing = cursors.Open(fx.Root, 2);
                CSharpAgent.PagedListing.WritePage(listing, new CSharpAgent.ListingLimits(2), out page, out errorStatus);
                TestProgram.Eq(2u, page.Count, "the entry count the OPEN asked for cuts the page too");
                cursors.Close(listing.Cursor);
            }
        }

        internal static void PageStopsAtItsTimeBudget()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 5; i++)
                    fx.FileOf("f" + i + ".txt", i);
                CSharpAgent.ListingCursors cursors = CSharpAgent.ListingCursors.Default;
                CSharpAgent.ListingCursors.Listing listing = cursors.Open(fx.Root, 32768);
                CSharpAgent.ListingLimits spent = new CSharpAgent.ListingLimits(32768);
                spent.TimeBudgetMs = 0;   // spent before the first entry
                CSharpAgent.ListingPage page;
                uint errorStatus;
                CSharpAgent.PagedListing.WritePage(listing, spent, out page, out errorStatus);
                TestProgram.Eq(1u, page.Count, "an exhausted time budget still yields one entry: a slow directory never starves the page");
                TestProgram.Check(page.HasMore, "...and more follow");
                cursors.Close(listing.Cursor);
            }
        }

        internal static void WideDirectoryArrivesInBoundedPages()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                for (var i = 0; i < 3000; i++)
                    fx.FileOf("f" + i.ToString("D5", CultureInfo.InvariantCulture) + ".bin", i % 97);
                ulong cursor = 0;
                uint pages = 0;
                uint entries = 0;
                List<uint> counts = new List<uint>();
                int started = Environment.TickCount;
                bool more = true;
                while (more)
                {
                    // a bounded walk: an agent whose pages never end fails here instead of
                    // spinning (a NEXT carrying cursor 0 is an OPEN again, as on the panel)
                    TestProgram.Check(pages < 16, "the listing ends: page " + (pages + 1) + " is past what 3000 entries can take");
                    if (pages >= 16)
                        break;
                    byte[] frame = Dispatch(PanelWire.ListCommand(fx.Root, cursor, 1024, Corr));
                    PanelListing.Reply page = Read(frame);
                    TestProgram.Eq(0u, page.Status, "page " + (pages + 1) + ": status 0");
                    TestProgram.Check(page.IsPage, "page " + (pages + 1) + ": a page");
                    TestProgram.Check(page.Count <= 1024, "page " + (pages + 1) + ": at most the entry count asked for (" + page.Count + ")");
                    TestProgram.Check(frame.Length <= 1024 * 1024, "page " + (pages + 1) + ": under the panel's message ceiling (" + frame.Length + " bytes)");
                    cursor = page.Cursor;
                    entries += page.Count;
                    counts.Add(page.Count);
                    pages++;
                    more = page.HasMore;
                }
                int elapsed = Environment.TickCount - started;
                TestProgram.Eq("1024|1024|952", string.Join("|", counts.ConvertAll(delegate(uint c) { return c.ToString(); }).ToArray()),
                    "3000 entries at 1024 a page: two full pages, then the remaining 952 (" + elapsed + " ms)");
                TestProgram.Eq(3u, pages, "...in three pages");
                TestProgram.Eq(3000u, entries, "...every entry once");
                TestProgram.Eq(0, CSharpAgent.ListingCursors.Default.OpenCount, "the listing closed itself with its last page");
                TestProgram.Eq(Names(fx.TruthNames(fx.Root)), Names(Read(Dispatch(PanelWire.ListCommand(fx.Root, 0, 65536, Corr))).Entries),
                    "a single page large enough to hold all 3000 still answers the whole listing (" + elapsed + " ms for the walk)");
            }
        }

        // ── helpers ──

        private static byte[] Dispatch(byte[] command)
        {
            MethodInfo dispatch = typeof(CSharpAgent.Beacon).GetMethod("Dispatch", BindingFlags.NonPublic | BindingFlags.Static);
            return (byte[])dispatch.Invoke(null, new object[] { command });
        }

        private static byte[] Body(byte[] frame)
        {
            return Slice(frame, 8);
        }

        /// <summary>The panel's view of a reply frame: [status][corrId][body] with the id stripped.</summary>
        private static PanelListing.Reply Read(byte[] frame)
        {
            TestProgram.Check(frame.Length >= 8, "a reply carries [status][corrId] (" + frame.Length + " bytes)");
            // the pool's StripWireCorrId: [status][corrId][body] -> [status][body]
            return PanelListing.Parse(Concat(Slice(frame, 0, 4), Slice(frame, 8)));
        }

        private static void Refused(PanelListing.Reply reply, uint cause, string what)
        {
            TestProgram.Eq(1u, reply.Status, what + ": status 1");
            TestProgram.Eq(cause, reply.Cause, what + ": cause " + cause);
        }

        private static PanelListing.Entry Find(PanelListing.Reply reply, string name)
        {
            foreach (PanelListing.Entry e in reply.Entries)
                if (e.Name == name)
                    return e;
            throw new Exception("not listed: " + name);
        }

        private static string Names(List<PanelListing.Entry> entries)
        {
            List<string> names = new List<string>();
            foreach (PanelListing.Entry e in entries)
                names.Add(e.Name);
            return Names(names.ToArray());
        }

        private static string Names(string[] names)
        {
            Array.Sort(names, StringComparer.Ordinal);
            return string.Join("|", names);
        }

        private static string Short(string name)
        {
            return name.Length <= 24 ? name : name.Substring(0, 24) + "... (" + name.Length + " chars)";
        }

        private static byte[] U32(uint value)
        {
            return BitConverter.GetBytes(value);
        }

        private static byte[] Ascii(string text)
        {
            return Encoding.ASCII.GetBytes(text);
        }

        private static byte[] Slice(byte[] bytes, int offset)
        {
            return Slice(bytes, offset, bytes.Length - offset);
        }

        private static byte[] Slice(byte[] bytes, int offset, int length)
        {
            byte[] slice = new byte[length];
            Buffer.BlockCopy(bytes, offset, slice, 0, length);
            return slice;
        }

        private static byte[] Concat(params byte[][] parts)
        {
            int total = 0;
            foreach (byte[] part in parts)
                total += part.Length;
            byte[] all = new byte[total];
            int at = 0;
            foreach (byte[] part in parts)
            {
                Buffer.BlockCopy(part, 0, all, at, part.Length);
                at += part.Length;
            }
            return all;
        }
    }
}
