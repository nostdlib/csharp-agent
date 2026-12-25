using System;
using System.IO;
using System.Reflection;
using System.Text;

namespace CSharpAgentTests
{
    // PutFileContent (0x0D): the payload's parse and the writes it lands, chunk by chunk -
    // against files the tests build and read back from disk, through the agent's own dispatch.
    internal static class WriteFileTests
    {
        private const uint Corr = 0x2A;
        private const byte NewChunk = 0x1A;    // Create | Write | Truncate - what chunk 0 carries
        private const byte LaterChunk = 0x0A;  // Create | Write - what every chunk after it carries

        internal static void TheFirstChunkCreatesTheFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "out.txt"), 0, NewChunk, Ascii("hello"), Corr)), 5,
                    "chunk 0 of a file that is not there yet");
                TestProgram.Eq("hello", Text(Path.Combine(fx.Root, "out.txt")), "...and the file holds exactly the chunk");
                // The handle is gone once the reply is built: a write-open of our own would
                // meet a sharing violation if the agent's were still open.
                using (FileStream own = File.OpenWrite(Path.Combine(fx.Root, "out.txt")))
                    TestProgram.Check(own.CanWrite, "...and the agent no longer holds the file");
            }
        }

        internal static void ALaterChunkLandsAtItsOffset()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Dispatch(PanelWire.WriteCommand(Target(fx, "out.txt"), 0, NewChunk, Ascii("hello"), Corr));
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "out.txt"), 5, LaterChunk, Ascii("world"), Corr)), 5,
                    "chunk 1 of the same upload, at the running offset");
                TestProgram.Eq("helloworld", Text(Path.Combine(fx.Root, "out.txt")),
                    "...and the file holds both chunks in order");
            }
        }

        internal static void ATruncatingChunkReplacesTheFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                fx.FileOf("long.bin", 4096);
                string path = Path.Combine(fx.Root, "long.bin");
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "long.bin"), 0, NewChunk, Ascii("short"), Corr)), 5,
                    "chunk 0 over a file that is longer than it");
                TestProgram.Eq(5L, Size(path), "...nothing of the old content is left");
                TestProgram.BytesEq(Ascii("short"), Head(path, 5), "...and what is left is the chunk");
            }
        }

        internal static void AChunkWithoutTruncateKeepsTheTail()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                fx.FileOf("long.bin", 4096);
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "long.bin"), 0, LaterChunk, Ascii("head"), Corr)), 4,
                    "chunk 0 of a file that is longer than it, sent without Truncate");
                byte[] all = File.ReadAllBytes(Path.Combine(fx.Root, "long.bin"));
                TestProgram.Eq(4096, all.Length, "...the file keeps its length");
                TestProgram.BytesEq(Ascii("head"), Slice(all, 0, 4), "...its head is the chunk");
                TestProgram.Eq((byte)(4 * 7), all[4], "...and its tail is the file's own");
            }
        }

        internal static void AWriteWithoutCreateRefusesAMissingFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Refused(Dispatch(PanelWire.WriteCommand(Target(fx, "no-such.txt"), 0, 0x02, Ascii("data"), Corr)), 68,
                    "Write without Create names a file that is not there");
                TestProgram.Check(!File.Exists(Path.Combine(fx.Root, "no-such.txt")), "...and nothing was created");
            }
        }

        internal static void AnAppendLandsAtTheEnd()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Dispatch(PanelWire.WriteCommand(Target(fx, "log.txt"), 0, NewChunk, Ascii("one"), Corr));
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "log.txt"), 99, 0x0C, Ascii("two"), Corr)), 3,
                    "Create | Append, with an offset that names the middle of nowhere");
                TestProgram.Eq("onetwo", Text(Path.Combine(fx.Root, "log.txt")),
                    "...the offset was ignored: an append lands at the end");
            }
        }

        internal static void AWriteWithAppendLandsAtTheEnd()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Dispatch(PanelWire.WriteCommand(Target(fx, "log.txt"), 0, NewChunk, Ascii("one"), Corr));
                // Write | Append together: the handle must still be append-only, or NT would
                // write at the file pointer - 0 - and the "append" would overwrite the head.
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "log.txt"), 0, 0x06, Ascii("two"), Corr)), 3,
                    "Write | Append at offset 0");
                TestProgram.Eq("onetwo", Text(Path.Combine(fx.Root, "log.txt")), "...and the head is intact");
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "log.txt"), 0, 0x0E, Ascii("three"), Corr)), 5,
                    "Create | Write | Append at offset 0");
                TestProgram.Eq("onetwothree", Text(Path.Combine(fx.Root, "log.txt")), "...and so is the rest");
            }
        }

        internal static void AnEmptyChunkCreatesOrEmptiesTheFile()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "empty.txt"), 0, NewChunk, new byte[0], Corr)), 0,
                    "a chunk that carries no data, for a file that is not there yet");
                TestProgram.Eq(0L, Size(Path.Combine(fx.Root, "empty.txt")), "...the file is there and it is empty");

                fx.FileOf("full.bin", 64);
                Wrote(Dispatch(PanelWire.WriteCommand(Target(fx, "full.bin"), 0, NewChunk, new byte[0], Corr)), 0,
                    "a chunk that carries no data, over a file that has content");
                TestProgram.Eq(0L, Size(Path.Combine(fx.Root, "full.bin")), "...the truncate emptied it");
            }
        }

        internal static void MalformedWritesAreRefused()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                byte[] path = Encoding.Unicode.GetBytes(Target(fx, "out.txt") + "\0");
                Refused(Dispatch(Command(4, 0, NewChunk, Concat(path, new byte[] { 1, 2 }))), 66,
                    "a size that names more data bytes than the frame carries");
                Refused(Dispatch(Command(1, 0, NewChunk, Concat(new byte[] { 0, 0 }, new byte[] { 1 }))), 66, "an empty path");
                Refused(Dispatch(Command(0, 0, NewChunk, Encoding.Unicode.GetBytes("unterminated"))), 66, "a path that never terminates");
                Refused(Dispatch(Command(4, 0, 0x08, Concat(path, new byte[] { 1, 2, 3, 4 }))), 66, "Create alone: nothing would be written");
                Refused(Dispatch(Command(4, 0, 0x01, Concat(path, new byte[] { 1, 2, 3, 4 }))), 66, "a mode outside the four a write carries");
                Refused(Dispatch(Command(4, 0, 0x00, Concat(path, new byte[] { 1, 2, 3, 4 }))), 66, "no mode at all");
                Refused(Dispatch(Command(4, 0x1000, NewChunk, Concat(path, new byte[] { 1, 2, 3, 4 }))), 66,
                    "a truncate at an offset but the first");
                Refused(Dispatch(Command(4, 0, 0x14, Concat(path, new byte[] { 1, 2, 3, 4 }))), 66,
                    "Append together with Truncate");

                byte[] shortPayload = new byte[19];
                shortPayload[0] = 0x0D;
                Refused(Dispatch(PanelWire.Splice(shortPayload, Corr)), 66, "a frame whose payload is 18 bytes");
                TestProgram.Check(!File.Exists(Path.Combine(fx.Root, "out.txt")), "no refused request reached the disk");
            }
        }

        internal static void AWritePathTooLongIsRefused()
        {
            Refused(Dispatch(PanelWire.WriteCommand(new string('a', 2049), 0, NewChunk, Ascii("data"), Corr)), 59,
                "a path of 2049 UTF-16 units");
            Refused(Dispatch(PanelWire.WriteCommand(new string('a', 2048), 0, NewChunk, Ascii("data"), Corr)), 59,
                "a path of exactly 2048 units - the buffer's own size, terminator included");
        }

        internal static void AWriteToADirectoryIsRefused()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                string dir = fx.Dir("d");
                Refused(Dispatch(PanelWire.WriteCommand(PanelWire.NormalizePath(dir), 0, LaterChunk, Ascii("data"), Corr)), 50,
                    "a directory named where a file belongs - the open failed for no listed reason");
                TestProgram.Check(Directory.Exists(dir) && !File.Exists(dir), "...and it is still a directory, not a file");
            }
        }

        internal static void EveryWriteReplyEchoesItsCorrelationId()
        {
            using (TestProgram.Fixture fx = TestProgram.Fixture.Create())
            {
                TestProgram.BytesEq(Concat(U32(0), U32(0x2A), BitConverter.GetBytes(5UL)),
                    Dispatch(PanelWire.WriteCommand(Target(fx, "out.txt"), 0, NewChunk, Ascii("hello"), 0x2A)),
                    "the reply on the wire: [status 0][corrId][bytesWritten u64]");
                TestProgram.BytesEq(U32(0xFFFFFFFF), Slice(Dispatch(PanelWire.WriteCommand(Target(fx, "out.txt"), 5, LaterChunk,
                    Ascii("world"), 0xFFFFFFFF)), 4, 4), "a later chunk's reply echoes its correlation id");
                TestProgram.BytesEq(U32(1), Slice(Dispatch(PanelWire.WriteCommand(Target(fx, "no-such.txt"), 0, 0x02, Ascii("data"), 1)), 4, 4),
                    "a refusal echoes it");
                TestProgram.BytesEq(Concat(U32(1), U32(1), U32(68)),
                    Dispatch(PanelWire.WriteCommand(Target(fx, "no-such.txt"), 0, 0x02, Ascii("data"), 1)),
                    "a refusal on the wire: [status 1][corrId][cause u32]");
            }
        }

        // ── helpers ──

        private static byte[] Dispatch(byte[] command)
        {
            MethodInfo dispatch = typeof(CSharpAgent.Commands).GetMethod("Dispatch", BindingFlags.NonPublic | BindingFlags.Static);
            return (byte[])dispatch.Invoke(null, new object[] { command });
        }

        /// <summary>A command with exactly the bytes the caller wants after [opcode].</summary>
        private static byte[] Command(ulong size, ulong offset, byte mode, byte[] pathAndData)
        {
            byte[] payload = new byte[1 + 17 + pathAndData.Length];
            payload[0] = 0x0D;
            Buffer.BlockCopy(BitConverter.GetBytes(size), 0, payload, 1, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(offset), 0, payload, 9, 8);
            payload[17] = mode;
            Buffer.BlockCopy(pathAndData, 0, payload, 18, pathAndData.Length);
            return PanelWire.Splice(payload, Corr);
        }

        // The path a write names, the way the panel sends it: separators as slashes.
        private static string Target(TestProgram.Fixture fx, string name)
        {
            return PanelWire.NormalizePath(Path.Combine(fx.Root, name));
        }

        // What a write left on disk: its length, -1 when the file is not there at all.
        private static long Size(string path)
        {
            return File.Exists(path) ? new FileInfo(path).Length : -1;
        }

        // Its text, or "<missing>" - a write that landed nowhere fails the check, not the run.
        private static string Text(string path)
        {
            return File.Exists(path) ? File.ReadAllText(path) : "<missing>";
        }

        // The first count bytes of a file, fewer when it holds fewer.
        private static byte[] Head(string path, int count)
        {
            byte[] all = File.ReadAllBytes(path);
            return Slice(all, 0, Math.Min(count, all.Length));
        }

        // A reply as Dispatch builds it: [status][corrId][bytesWritten u64] - 12 bytes of body
        // and status once the pool strips the correlation id.
        private static void Wrote(byte[] reply, ulong bytes, string what)
        {
            TestProgram.Eq(0u, BitConverter.ToUInt32(reply, 0), what + ": status 0");
            TestProgram.Eq(16, reply.Length, what + ": the reply is [status][corrId][bytesWritten]");
            if (reply.Length >= 16)
                TestProgram.Eq(bytes, BitConverter.ToUInt64(reply, 8), what + ": bytesWritten");
        }

        private static void Refused(byte[] reply, uint cause, string what)
        {
            TestProgram.Eq(1u, BitConverter.ToUInt32(reply, 0), what + ": status 1");
            if (reply.Length >= 12)
                TestProgram.Eq(cause, BitConverter.ToUInt32(reply, 8), what + ": cause " + cause);
            else
                TestProgram.Check(false, what + ": the reply carries no cause (" + reply.Length + " bytes)");
        }

        private static byte[] U32(uint value)
        {
            return BitConverter.GetBytes(value);
        }

        private static byte[] Ascii(string text)
        {
            return Encoding.ASCII.GetBytes(text);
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
