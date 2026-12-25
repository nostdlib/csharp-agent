using System;
using System.Diagnostics;
using System.Reflection;
using System.Text;

namespace CSharpAgentTests
{
    // The write-side file commands (0x0D WriteFile, 0x0E CreateDirectory, 0x0F DeleteDirectory,
    // 0x10 DeleteFile): the request shapes the agent refuses, the roots it will not remove, and
    // against directories the tests build, the bytes each command leaves behind - through the
    // agent's own dispatch. The pure tests run anywhere; the native ones need ntdll (Windows CI).
    internal static class FsWriteTests
    {
        private const uint Corr = 0x11223344;
        private const byte First = 0x08 | 0x02 | 0x10;   // the panel's chunk 0: create, write, truncate
        private const byte Next = 0x08 | 0x02;           // the panel's later chunks: create, write

        // ── 0x0D WriteFile: the request ──

        internal static void WriteRequestRejections()
        {
            Refused(Dispatch(Concat(new byte[] { 13 }, U32(Corr), new byte[] { 0, 0, 0, 0 })), 66, "a request shorter than its 17-byte prefix");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, First, new byte[] { 1, 2, 3 }, Corr, 2)), 66, "a size that differs from the data present");
            Refused(Dispatch(PanelWrite.WriteCommandRaw(Encoding.Unicode.GetBytes("C:\\file.bin"), 0, 0, First, new byte[0], Corr)), 66, "an unterminated path");
            Refused(Dispatch(PanelWrite.WriteCommandRaw(Encoding.Unicode.GetBytes("C:\\fil"), 0, 0, First, new byte[0], Corr)), 66, "a path of odd length");
            Refused(Dispatch(PanelWrite.WriteCommand("", 0, First, new byte[0], Corr)), 66, "an empty path");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, 0x00, new byte[0], Corr)), 66, "mode 0");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, 0x01, new byte[0], Corr)), 66, "a read-only mode");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, 0x08, new byte[0], Corr)), 66, "create without write or append");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, 0x10, new byte[0], Corr)), 66, "truncate without write");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 8, 0x12, new byte[0], Corr)), 66, "truncate at a non-zero offset");
            Refused(Dispatch(PanelWrite.WriteCommand("C:/file.bin", 0, 0x14, new byte[0], Corr)), 66, "append with truncate");

            // the ceiling: exactly 16 MiB is a request, one byte more is refused (never clamped);
            // a request that is read goes on to the open, so these land in a directory of the test's own
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string probe = System.IO.Path.Combine(fx.Root, "probe.bin");
                TestProgram.Check(Cause(Dispatch(PanelWrite.WriteCommand(probe, 0, First, new byte[16 * 1024 * 1024], Corr))) != 66,
                    "a 16 MiB chunk is within the ceiling");
                Refused(Dispatch(PanelWrite.WriteCommand(probe, 0, First, new byte[16 * 1024 * 1024 + 1], Corr)), 66, "a chunk past the 16 MiB ceiling");

                // bits the mode does not carry are dropped, not refused
                TestProgram.Check(Cause(Dispatch(PanelWrite.WriteCommand(probe, 0, 0x23, new byte[] { 1 }, Corr))) != 66,
                    "a mode carrying the read bit is taken as a write");
                TestProgram.Check(Cause(Dispatch(PanelWrite.WriteCommand(probe, 0, 0x22, new byte[] { 1 }, Corr))) != 66,
                    "a mode carrying the binary bit is taken as a write");
                Refused(Dispatch(PanelWrite.WriteCommand(probe, 0, 0x20, new byte[] { 1 }, Corr)), 66, "a mode of dropped bits alone");
            }
        }

        internal static void WritePathLimits()
        {
            // short components, so the limit that answers is the agent's own, not the filesystem's
            string full = "C:\\";
            while (full.Length + 4 <= 2047) full += "aaa\\";
            full = full.Substring(0, full.Length - 1);
            string over = full + "aa";
            TestProgram.Check(full.Length <= 2047 && over.Length >= 2048, "the two paths straddle the 2048-unit limit (" + full.Length + ", " + over.Length + ")");
            TestProgram.Check(Cause(Dispatch(PanelWrite.WriteCommand(full, 0, First, new byte[] { 1 }, Corr))) != 66, "a path within the limit is read");
            TestProgram.Check(Cause(Dispatch(PanelWrite.WriteCommand(over, 0, First, new byte[] { 1 }, Corr))) == 59, "a 2048-unit path is too long");
            TestProgram.Check(Cause(Dispatch(PanelWrite.CreateDirectoryCommand(over, Corr))) == 59, "CreateDirectory: a 2048-unit path is too long");
            TestProgram.Check(Cause(Dispatch(PanelWrite.DeleteDirectoryCommand(over, 0, Corr))) == 59, "DeleteDirectory: a 2048-unit path is too long");
            TestProgram.Check(Cause(Dispatch(PanelWrite.DeleteFileCommand(over, Corr))) == 59, "DeleteFile: a 2048-unit path is too long");
        }

        // ── 0x0E / 0x10: a path and nothing after it ──

        internal static void PathRequestRejections()
        {
            byte[] path = Encoding.Unicode.GetBytes("C:\\dir");
            foreach (byte op in new byte[] { 14, 16 })
            {
                Refused(Dispatch(PanelWrite.PathCommandRaw(op, path, new byte[0], Corr)), 66, "0x0" + op.ToString("X") + ": an unterminated path");
                Refused(Dispatch(PanelWrite.PathCommandRaw(op, Concat(path, new byte[] { 0, 0 }), new byte[] { 1 }, Corr)), 66, "0x0" + op.ToString("X") + ": a byte after the path");
                Refused(Dispatch(PanelWrite.PathCommandRaw(op, Concat(path, new byte[] { 0 }), new byte[0], Corr)), 66, "0x0" + op.ToString("X") + ": a path of odd length");
                Refused(Dispatch(PanelWrite.PathCommandRaw(op, new byte[] { 0, 0 }, new byte[0], Corr)), 66, "0x0" + op.ToString("X") + ": an empty path");
            }
        }

        // ── 0x0F DeleteDirectory: the request ──

        internal static void DeleteDirectoryRequest()
        {
            byte[] path = Encoding.Unicode.GetBytes("C:\\dir");
            Refused(Dispatch(PanelWrite.PathCommandRaw(15, path, new byte[] { 0, 0 }, Corr)), 66, "no flags byte after the path");
            Refused(Dispatch(PanelWrite.PathCommandRaw(15, Concat(path, new byte[] { 0, 0 }), new byte[] { 1, 0 }, Corr)), 66, "two bytes after the path");
            Refused(Dispatch(PanelWrite.PathCommandRaw(15, path, new byte[] { 1 }, Corr)), 66, "an unterminated path");
        }

        // ── the roots a recursive remove refuses ──

        internal static void DeleteDirectoryRefusesRoots()
        {
            string[] roots = { "C:\\", "C:", "C:dir", "\\", "/", "\\\\", "\\\\server\\share", "\\\\server\\share\\",
                                 "\\\\?\\C:", "\\\\?\\C:\\", "\\\\.\\C:\\", "\\\\?\\Volume{12345678-1234-1234-1234-123456789abc}\\",
                                 "\\\\?\\UNC\\server\\share", "\\\\?\\UNC\\server\\share\\",
                                 "C:\\dir\\..", "C:\\dir\\..\\other", "C:\\.\\dir" };
            foreach (string root in roots)
            {
                TestProgram.Check(CSharpAgent.TreeDelete.IsRefusedRoot(root.Replace('/', '\\')), "refused as a root: " + root);
                byte[] frame = Dispatch(PanelWrite.DeleteDirectoryCommand(root, 1, Corr));
                TestProgram.Eq(1u, Status(frame), root + ": status 1");
                TestProgram.Eq(66u, Cause(frame), root + ": cause 66");
                TestProgram.Eq(20, frame.Length, root + ": [status][corrId][cause][0][0]");
                TestProgram.Eq(0u, Binary(frame, 12), root + ": nothing deleted");
                TestProgram.Eq(0u, Binary(frame, 16), root + ": nothing failed");
            }
            // a server without a share is no root: it names nothing, and the open says so
            string[] notRoots = { "C:\\dir", "C:\\dir\\", "\\\\server", "\\\\server\\", "\\\\server\\share\\dir", "\\\\?\\C:\\dir", "\\\\?\\UNC\\server\\share\\dir", "dir", "\\dir" };
            foreach (string path in notRoots)
                TestProgram.Check(!CSharpAgent.TreeDelete.IsRefusedRoot(path), "taken as a directory: " + path);
        }

        internal static void UnknownOpcodeStillAnswers2()
        {
            byte[] frame = Dispatch(Concat(new byte[] { 17 }, U32(Corr)));
            TestProgram.Eq(2u, Status(frame), "opcode 0x11: status 2");
            TestProgram.Eq(Corr, Binary(frame, 4), "...with the correlation id echoed");
        }

        // ── native: against directories the tests build ──

        internal static void WriteFileCreatesAndExtends()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string file = System.IO.Path.Combine(fx.Root, "upload.bin");
                Written(Dispatch(PanelWrite.WriteCommand(file, 0, First, Encoding.ASCII.GetBytes("hello "), Corr)), 6, "chunk 0 at offset 0 creates the file");
                Written(Dispatch(PanelWrite.WriteCommand(file, 6, Next, Encoding.ASCII.GetBytes("world"), Corr)), 5, "chunk 1 lands at its offset");
                TestProgram.Eq("hello world", System.IO.File.ReadAllText(file), "...so the file holds both chunks in order");
            }
        }

        internal static void EmptyChunkMakesAnEmptyFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string file = System.IO.Path.Combine(fx.Root, "empty.bin");
                Written(Dispatch(PanelWrite.WriteCommand(file, 0, First, new byte[0], Corr)), 0, "a chunk of no data is a success");
                TestProgram.Eq(0L, new System.IO.FileInfo(file).Length, "...that made an empty file");
            }
        }

        internal static void FirstChunkTruncatesAppendExtends()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string file = fx.FileOf("seed.bin", 6);
                Written(Dispatch(PanelWrite.WriteCommand(file, 0, First, Encoding.ASCII.GetBytes("xy"), Corr)), 2, "a first chunk over an existing file");
                TestProgram.Eq("xy", System.IO.File.ReadAllText(file), "...replaces it");

                Written(Dispatch(PanelWrite.WriteCommand(file, 0, 0x08 | 0x04, Encoding.ASCII.GetBytes("ab"), Corr)), 2, "an append chunk");
                TestProgram.Eq("xyab", System.IO.File.ReadAllText(file), "...goes to the end, whatever its offset");

                // append wins over write: with both bits the handle appends, it does not write the head
                Written(Dispatch(PanelWrite.WriteCommand(file, 0, 0x02 | 0x04, Encoding.ASCII.GetBytes("cd"), Corr)), 2, "a chunk with write and append both set");
                TestProgram.Eq("xyabcd", System.IO.File.ReadAllText(file), "...appends");

                Written(Dispatch(PanelWrite.WriteCommand(file, 1, Next, Encoding.ASCII.GetBytes("Z"), Corr)), 1, "a chunk over one byte in the middle");
                TestProgram.Eq("xZabcd", System.IO.File.ReadAllText(file), "...rewrites that byte alone");
            }
        }

        internal static void WriteRefusalsCarryTheirCause()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string missing = System.IO.Path.Combine(fx.Root, "no-such-dir");
                Refused(Dispatch(PanelWrite.WriteCommand(System.IO.Path.Combine(missing, "file.bin"), 0, First, new byte[] { 1 }, Corr)),
                    68, "a write into a missing directory");
                Refused(Dispatch(PanelWrite.WriteCommand(fx.Root, 0, First, new byte[] { 1 }, Corr)), 89, "a write onto a directory");
                Refused(Dispatch(PanelWrite.CreateDirectoryCommand(System.IO.Path.Combine(missing, "child"), Corr)), 68, "CreateDirectory under a missing parent");
                Refused(Dispatch(PanelWrite.DeleteFileCommand(System.IO.Path.Combine(fx.Root, "gone.bin"), Corr)), 68, "DeleteFile of a missing file");
                Refused(Dispatch(PanelWrite.DeleteFileCommand(fx.Root, Corr)), 89, "DeleteFile of a directory");
            }
        }

        internal static void CreateDirectoryIsSingleLevel()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string dir = System.IO.Path.Combine(fx.Root, "made");
                TestProgram.Eq(0u, Status(Dispatch(PanelWrite.CreateDirectoryCommand(dir, Corr))), "CreateDirectory: status 0");
                TestProgram.Check(System.IO.Directory.Exists(dir), "...the directory is there");
                TestProgram.Eq(0u, Status(Dispatch(PanelWrite.CreateDirectoryCommand(dir, Corr))), "a directory that is already there is a success");
                TestProgram.Eq(0u, Status(Dispatch(PanelWrite.CreateDirectoryCommand(dir + "\\", Corr))), "...trailing separator included");
            }
        }

        internal static void DeleteDirectoryEmptyOnly()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string dir = fx.Dir("full");
                fx.FileOf(System.IO.Path.Combine("full", "kept.bin"), 3);
                byte[] frame = Dispatch(PanelWrite.DeleteDirectoryCommand(dir, 0, Corr));
                TestProgram.Eq(1u, Status(frame), "a non-recursive remove of a directory with a file: status 1");
                TestProgram.Eq(88u, Cause(frame), "...cause 88, not empty");
                TestProgram.Check(System.IO.File.Exists(System.IO.Path.Combine(dir, "kept.bin")), "...nothing inside was touched");

                string empty = fx.Dir("empty");
                // the counts are the entries beneath the root; the root itself is not one
                Counts(Dispatch(PanelWrite.DeleteDirectoryCommand(empty, 0, Corr)), 0u, 0u, 0u, "a non-recursive remove of an empty directory");
                TestProgram.Check(!System.IO.Directory.Exists(empty), "...and it is gone");

                string flagged = fx.Dir("flagged");
                Counts(Dispatch(PanelWrite.PathCommandRaw(15, Encoding.Unicode.GetBytes(flagged + "\0"), new byte[] { 0x01 }, Corr)), 0u, 0u, 0u,
                    "a recursive remove asked with the raw flag byte 0x01");
                TestProgram.Check(!System.IO.Directory.Exists(flagged), "...and it is gone");
            }
        }

        internal static void DeleteDirectoryWalksTheTree()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string root = fx.Dir("tree");
                string a = System.IO.Path.Combine(root, "a");
                System.IO.Directory.CreateDirectory(System.IO.Path.Combine(a, "b"));
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(System.IO.Path.Combine(a, "b"), "deep.bin"), new byte[3]);
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(a, "mid.bin"), new byte[3]);
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(root, "top.bin"), new byte[3]);
                System.IO.Directory.CreateDirectory(System.IO.Path.Combine(root, "c"));
                // deep.bin, b, mid.bin, a, top.bin, c - six entries, the root not counted
                Counts(Dispatch(PanelWrite.DeleteDirectoryCommand(root, 1, Corr)), 0u, 6u, 0u, "a recursive remove of a two-level tree");
                TestProgram.Check(!System.IO.Directory.Exists(root), "...and the root is gone");
            }
        }

        // The walk recurses while the parent's level is under 16: a tree 16 levels deep goes
        // whole, one 17 deep keeps everything from the seventeenth level up.
        internal static void DeleteDirectoryStopsAtTheDepthCap()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string root = fx.Dir("sixteen");
                string deep = root;
                for (var i = 1; i <= 16; i++)
                {
                    deep = System.IO.Path.Combine(deep, "d" + i);
                    System.IO.Directory.CreateDirectory(deep);
                }
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(deep, "leaf.bin"), new byte[1]);
                // the leaf, then d16 back up to d1
                Counts(Dispatch(PanelWrite.DeleteDirectoryCommand(root, 1, Corr)), 0u, 17u, 0u, "a tree sixteen levels deep is taken whole");

                root = fx.Dir("seventeen");
                deep = root;
                for (var i = 1; i <= 17; i++)
                {
                    deep = System.IO.Path.Combine(deep, "d" + i);
                    System.IO.Directory.CreateDirectory(deep);
                }
                System.IO.File.WriteAllBytes(System.IO.Path.Combine(deep, "leaf.bin"), new byte[1]);
                // d17 holds its leaf and stays, and so does every level above it
                byte[] frame = Dispatch(PanelWrite.DeleteDirectoryCommand(root, 1, Corr));
                TestProgram.Eq(1u, Status(frame), "a tree seventeen levels deep: status 1");
                TestProgram.Eq(88u, Cause(frame), "...cause 88, the root still has its entries");
                TestProgram.Eq(0u, Binary(frame, 12), "...nothing taken");
                TestProgram.Eq(17u, Binary(frame, 16), "...seventeen directories left standing");
                TestProgram.Check(System.IO.File.Exists(System.IO.Path.Combine(deep, "leaf.bin")), "...the leaf among them");
            }
        }

        internal static void DeleteDirectoryRemovesALinkAsTheLink()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string target = fx.Dir("target");
                string keep = fx.FileOf(System.IO.Path.Combine("target", "keep.bin"), 3);
                string link = System.IO.Path.Combine(fx.Root, "junction");
                if (!MakeLink("mklink /J", link, target))
                {
                    TestProgram.Check(true, "mklink unavailable here - the junction case not exercised");
                    return;
                }
                byte[] frame = Dispatch(PanelWrite.DeleteDirectoryCommand(link, 1, Corr));
                TestProgram.Eq(0u, Status(frame), "a recursive remove of a junction: status 0");
                TestProgram.Eq(1u, Binary(frame, 8), "...one entry taken, the link");
                TestProgram.Eq(0u, Binary(frame, 12), "...nothing else touched");
                TestProgram.Check(!System.IO.Directory.Exists(link), "...the junction is gone");
                TestProgram.Check(System.IO.File.Exists(keep), "...its target's content is not");
            }
        }

        internal static void DeleteFileRemovesTheFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string file = fx.FileOf("gone.bin", 4);
                byte[] frame = Dispatch(PanelWrite.DeleteFileCommand(file, Corr));
                TestProgram.Eq(0u, Status(frame), "DeleteFile: status 0");
                TestProgram.Eq(8, frame.Length, "...with no body");
                TestProgram.Check(!System.IO.File.Exists(file), "...and the file is gone");

                // a read-only file is refused with STATUS_CANNOT_DELETE, a status no cause names:
                // the delete's own site code answers, as on the PIC agent
                string locked = fx.FileOf("locked.bin", 4);
                System.IO.File.SetAttributes(locked, System.IO.File.GetAttributes(locked) | System.IO.FileAttributes.ReadOnly);
                Refused(Dispatch(PanelWrite.DeleteFileCommand(locked, Corr)), 51, "a read-only file is refused, its attribute untouched");
                TestProgram.Check(System.IO.File.Exists(locked), "...and still there");

                // a directory symlink: the file form is refused as a directory, the link is taken
                // in the directory's shape - still as the link
                string target = fx.Dir("dirlink-target");
                string keep = fx.FileOf(System.IO.Path.Combine("dirlink-target", "keep.bin"), 2);
                string link = System.IO.Path.Combine(fx.Root, "dirlink");
                if (MakeLink("mklink /D", link, target))
                {
                    byte[] taken = Dispatch(PanelWrite.DeleteFileCommand(link, Corr));
                    TestProgram.Eq(0u, Status(taken), "DeleteFile of a directory symlink: status 0, the link taken as a link");
                    TestProgram.Check(!System.IO.Directory.Exists(link), "...the link is gone");
                    TestProgram.Check(System.IO.File.Exists(keep), "...its target's content is not");
                }
                else
                    TestProgram.Check(true, "mklink /D unavailable here - the directory-symlink case not exercised");
            }
        }

        // ── helpers ──

        // A link of the kind $mklink names ("mklink /J", "mklink /D") from $link to $target;
        // false when the box cannot make it (the symlink privilege, a missing cmd).
        private static bool MakeLink(string mklink, string link, string target)
        {
            try
            {
                ProcessStartInfo start = new ProcessStartInfo("cmd.exe", "/c " + mklink + " \"" + link + "\" \"" + target + "\"");
                start.UseShellExecute = false;
                start.CreateNoWindow = true;
                using (Process process = Process.Start(start))
                {
                    process.WaitForExit();
                    return process.ExitCode == 0;
                }
            }
            catch { return false; }
        }

        private static byte[] Dispatch(byte[] command)
        {
            MethodInfo dispatch = typeof(CSharpAgent.Commands).GetMethod("Dispatch", BindingFlags.NonPublic | BindingFlags.Static);
            return (byte[])dispatch.Invoke(null, new object[] { command });
        }

        // the panel's view: [status][corrId][body]
        private static uint Status(byte[] frame)
        {
            return frame != null && frame.Length >= 4 ? Binary(frame, 0) : 0xFFFFFFFFu;
        }

        private static uint Cause(byte[] frame)
        {
            return frame != null && frame.Length >= 12 ? Binary(frame, 8) : 0xFFFFFFFFu;
        }

        private static uint Binary(byte[] frame, int at)
        {
            if (frame == null || at < 0 || at + 4 > frame.Length)
                return 0xFFFFFFFFu;   // a reply without that field reads as absent, never throws
            return (uint)(frame[at] | (frame[at + 1] << 8) | (frame[at + 2] << 16) | (frame[at + 3] << 24));
        }

        private static void Refused(byte[] frame, uint cause, string what)
        {
            TestProgram.Eq(1u, Status(frame), what + ": status 1");
            TestProgram.Eq(cause, Cause(frame), what + ": cause " + cause);
            TestProgram.Eq(12, frame.Length, what + ": [status][corrId][cause]");
        }

        private static void Written(byte[] frame, uint count, string what)
        {
            TestProgram.Eq(0u, Status(frame), what + ": status 0");
            TestProgram.Eq(count, Binary(frame, 8), what + ": the count written");
            TestProgram.Eq(0u, Binary(frame, 12), "...in the low word of a u64");
            TestProgram.Eq(16, frame.Length, "...and nothing else in the reply");
            TestProgram.Eq(Corr, Binary(frame, 4), "...the correlation id came back");
        }

        private static void Counts(byte[] frame, uint status, uint deleted, uint failed, string what)
        {
            TestProgram.Eq(status, Status(frame), what + ": status " + status);
            TestProgram.Eq(deleted, Binary(frame, status == 0 ? 8 : 12), what + ": " + deleted + " taken");
            TestProgram.Eq(failed, Binary(frame, status == 0 ? 12 : 16), what + ": " + failed + " left");
        }

        private static byte[] U32(uint value) { return BitConverter.GetBytes(value); }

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

    // The panel's write-side commands - the C2's AgentWire.BuildWriteFileCommand and friends the
    // way the pool hands them to the hub: [opcode][corrId u32le][payload]; paths UTF-16LE, wide NUL.
    internal static class PanelWrite
    {
        /// <summary>The size field says data.Length unless declaredSize names another.</summary>
        internal static byte[] WriteCommand(string path, ulong offset, byte mode, byte[] data, uint corrId, ulong? declaredSize = null)
        {
            return WriteCommandRaw(Encoding.Unicode.GetBytes(PanelWire.NormalizePath(path) + "\0"),
                declaredSize ?? (ulong)data.Length, offset, mode, data, corrId);
        }

        internal static byte[] WriteCommandRaw(byte[] pathBytes, ulong size, ulong offset, byte mode, byte[] data, uint corrId)
        {
            byte[] payload = new byte[18 + pathBytes.Length + data.Length];
            payload[0] = 0x0D;
            Buffer.BlockCopy(BitConverter.GetBytes(size), 0, payload, 1, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(offset), 0, payload, 9, 8);
            payload[17] = mode;
            Buffer.BlockCopy(pathBytes, 0, payload, 18, pathBytes.Length);
            Buffer.BlockCopy(data, 0, payload, 18 + pathBytes.Length, data.Length);
            return Splice(payload, corrId);
        }

        internal static byte[] CreateDirectoryCommand(string path, uint corrId)
        {
            return PathCommandRaw(0x0E, PathBytes(path), new byte[0], corrId);
        }

        internal static byte[] DeleteDirectoryCommand(string path, byte flags, uint corrId)
        {
            return PathCommandRaw(0x0F, PathBytes(path), new byte[] { flags }, corrId);
        }

        internal static byte[] DeleteFileCommand(string path, uint corrId)
        {
            return PathCommandRaw(0x10, PathBytes(path), new byte[0], corrId);
        }

        /// <summary>An opcode, whatever path bytes the caller wants, then whatever follows them.</summary>
        internal static byte[] PathCommandRaw(byte opcode, byte[] pathBytes, byte[] afterPath, uint corrId)
        {
            byte[] payload = new byte[1 + pathBytes.Length + afterPath.Length];
            payload[0] = opcode;
            Buffer.BlockCopy(pathBytes, 0, payload, 1, pathBytes.Length);
            Buffer.BlockCopy(afterPath, 0, payload, 1 + pathBytes.Length, afterPath.Length);
            return Splice(payload, corrId);
        }

        private static byte[] PathBytes(string path)
        {
            return Encoding.Unicode.GetBytes(PanelWire.NormalizePath(path) + "\0");
        }

        private static byte[] Splice(byte[] payload, uint corrId)
        {
            byte[] wire = new byte[payload.Length + 4];
            wire[0] = payload[0];
            Buffer.BlockCopy(BitConverter.GetBytes(corrId), 0, wire, 1, 4);
            Buffer.BlockCopy(payload, 1, wire, 5, payload.Length - 1);
            return wire;
        }
    }
}
