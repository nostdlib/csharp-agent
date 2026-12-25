using System;
using System.Collections.Generic;
using System.Text;

namespace CSharpAgentTests
{
    // The panel's listing reader - the C2's DirEntry.ParseDirectoryResponse, ParseListingPage,
    // IsListingPage and DecodeWtf8Name, transliterated. It takes a reply the way the pool
    // hands it to the panel: [status][body], the correlation id stripped. What the panel
    // refuses is refused here, with the panel's reason.
    internal static class PanelListing
    {
        // [status:u32][count:u32][format:u32 = 4][cursor:u64][flags:u32][entries...]
        internal const int PageHeaderSize = 24;

        internal sealed class Entry
        {
            internal string Name;
            internal ulong Size;
            internal uint Creation;   // unix seconds
            internal uint Modified;    // unix seconds
            internal uint Type;
            internal bool IsDirectory;
            internal bool IsDrive;
            internal bool IsHidden;
            internal bool IsSystem;
            internal bool IsReadOnly;
            internal ulong Serial;
        }

        internal sealed class Reply
        {
            internal uint Status;
            internal uint Cause;         // the error-detail tail of a refusal (0 = none)
            internal bool IsBareStatus;  // the status word alone
            internal bool IsWhole;       // format word 3
            internal bool IsPage;        // format word 4
            internal uint Count;
            internal ulong Cursor;
            internal bool HasMore;
            internal List<Entry> Entries;
        }

        internal static Reply Parse(byte[] reply)
        {
            Reply r = new Reply();
            if (reply.Length < 4)
                throw new FormatException("Invalid response");
            r.Status = BitConverter.ToUInt32(reply, 0);
            if (r.Status != 0)
            {
                // ReadCauseCode: the tail is read only under a non-zero status
                if (reply.Length >= 8)
                    r.Cause = BitConverter.ToUInt32(reply, 4);
                return r;
            }
            r.Entries = new List<Entry>();
            if (reply.Length == 4)
            {
                r.IsBareStatus = true;
                return r;
            }
            if (reply.Length < 12)
                throw new FormatException("Invalid response");
            uint format = BitConverter.ToUInt32(reply, 8);
            int offset;
            if (format == 4)
            {
                if (reply.Length < PageHeaderSize)
                    throw new FormatException("Invalid response");
                r.IsPage = true;
                r.Cursor = BitConverter.ToUInt64(reply, 12);
                r.HasMore = (BitConverter.ToUInt32(reply, 20) & 1) != 0;   // bit 0 = more pages follow
                offset = PageHeaderSize;
            }
            else if (format == 3)
            {
                r.IsWhole = true;
                offset = 12;
            }
            else
                throw new FormatException("Unsupported listing format (" + format + ")");
            r.Count = BitConverter.ToUInt32(reply, 4);
            r.Entries = ParseEntries(reply, offset, r.Count);
            return r;
        }

        // The compact-format walker: variable-length entries under a u32 count, every claimed
        // entry fully decoded, the walk landing exactly on the frame end.
        private static List<Entry> ParseEntries(byte[] data, int offset, uint count)
        {
            List<Entry> list = new List<Entry>();
            for (uint i = 0; i < count; i++)
            {
                if (offset + 1 > data.Length)
                    throw new FormatException(Cut(i, "attrs"));
                byte attrs = data[offset++];
                bool isDirectory = (attrs & 0x01) != 0;
                bool isDrive = (attrs & 0x02) != 0;
                bool isHidden = (attrs & 0x04) != 0;
                bool isSystem = (attrs & 0x08) != 0;
                bool isReadOnly = (attrs & 0x10) != 0;
                uint type = isDrive ? (uint)((attrs >> 5) & 0x07) : 0;

                ulong size = 0;
                int shift = 0;
                bool varintDone = false;
                for (var v = 0; v < 10; v++)
                {
                    if (offset >= data.Length)
                        break;
                    byte b = data[offset++];
                    size |= (ulong)(b & 0x7F) << shift;
                    if ((b & 0x80) == 0)
                    {
                        varintDone = true;
                        break;
                    }
                    shift += 7;
                }
                if (!varintDone)
                    throw new FormatException("Corrupt listing response (entry " + i + ": size varint)");

                if (offset + 8 > data.Length)
                    throw new FormatException(Cut(i, "timestamps"));
                uint creation = BitConverter.ToUInt32(data, offset);
                uint modified = BitConverter.ToUInt32(data, offset + 4);
                offset += 8;

                ulong serial = 0;
                if (isDrive)
                {
                    if (offset + 4 > data.Length)
                        throw new FormatException(Cut(i, "volume serial"));
                    serial = BitConverter.ToUInt32(data, offset);
                    offset += 4;
                }

                if (offset + 2 > data.Length)
                    throw new FormatException(Cut(i, "name length"));
                int nameLen = BitConverter.ToUInt16(data, offset);
                offset += 2;
                if (offset + nameLen > data.Length)
                    throw new FormatException(Cut(i, "name"));
                string name = DecodeWtf8(data, offset, nameLen);
                if (name == null)
                    throw new FormatException("Corrupt listing response (entry " + i + ": malformed UTF-8 name)");
                if (name.IndexOf('\0') >= 0)
                    throw new FormatException("Corrupt listing response (entry " + i + ": NUL byte in name)");
                offset += nameLen;

                // drive names may arrive as "X:\" - the panel trims them to the bare letter spec
                if (isDrive)
                    name = name.TrimEnd('\\', '/');
                if (name.Length > 0)
                {
                    Entry e = new Entry();
                    e.Name = name;
                    e.Size = size;
                    e.Creation = creation;
                    e.Modified = modified;
                    e.Type = type;
                    e.IsDirectory = isDirectory;
                    e.IsDrive = isDrive;
                    e.IsHidden = isHidden;
                    e.IsSystem = isSystem;
                    e.IsReadOnly = isReadOnly;
                    e.Serial = serial;
                    list.Add(e);
                }
            }
            if (offset != data.Length)
                throw new FormatException("Corrupt listing response (" + (data.Length - offset) + " trailing bytes)");
            return list;
        }

        private static string Cut(uint entry, string where)
        {
            return "Truncated listing response (entry " + entry + " cut at " + where + ")";
        }

        // Strict WTF-8: RFC 3629 UTF-8, plus 3-byte sequences in the surrogate range decoding
        // as LONE chars. Null on any malformed input.
        internal static string DecodeWtf8(byte[] data, int offset, int length)
        {
            char[] chars = new char[length];
            int c = 0;
            int pos = 0;
            while (pos < length)
            {
                byte b = data[offset + pos];
                if (b < 0x80)
                {
                    chars[c++] = (char)b;
                    pos += 1;
                }
                else if (b >= 0xC2 && b <= 0xDF)
                {
                    if (pos + 1 >= length || !IsCont(data[offset + pos + 1]))
                        return null;
                    chars[c++] = (char)(((b & 0x1F) << 6) | (data[offset + pos + 1] & 0x3F));
                    pos += 2;
                }
                else if (b >= 0xE0 && b <= 0xEF)
                {
                    if (pos + 2 >= length || !IsCont(data[offset + pos + 1]) || !IsCont(data[offset + pos + 2]))
                        return null;
                    int codePoint = ((b & 0x0F) << 12) | ((data[offset + pos + 1] & 0x3F) << 6) | (data[offset + pos + 2] & 0x3F);
                    if (codePoint < 0x800)
                        return null;               // overlong
                    chars[c++] = (char)codePoint;  // surrogate range passes as a lone char
                    pos += 3;
                }
                else if (b >= 0xF0 && b <= 0xF4)
                {
                    if (pos + 3 >= length || !IsCont(data[offset + pos + 1]) || !IsCont(data[offset + pos + 2]) || !IsCont(data[offset + pos + 3]))
                        return null;
                    int codePoint = ((b & 0x07) << 18) | ((data[offset + pos + 1] & 0x3F) << 12)
                        | ((data[offset + pos + 2] & 0x3F) << 6) | (data[offset + pos + 3] & 0x3F);
                    if (codePoint < 0x10000 || codePoint > 0x10FFFF)
                        return null;
                    codePoint -= 0x10000;
                    chars[c++] = (char)(0xD800 | (codePoint >> 10));
                    chars[c++] = (char)(0xDC00 | (codePoint & 0x3FF));
                    pos += 4;
                }
                else
                    return null;                    // C0/C1 overlong, stray continuation, F5+
            }
            return new string(chars, 0, c);
        }

        private static bool IsCont(byte b)
        {
            return (b & 0xC0) == 0x80;
        }
    }

    // The panel's listing commands - the C2's AgentWire.BuildListCommand / BuildListCloseCommand
    // and its PutFileContent - the way the pool hands them to the hub: [opcode][corrId u32le][payload].
    internal static class PanelWire
    {
        internal static byte[] ListCommand(string path, ulong cursor, uint maxEntries, uint corrId)
        {
            byte[] payload = ListPayload(NormalizePath(path), cursor, maxEntries);
            return Splice(payload, corrId);
        }

        internal static byte[] ListCloseCommand(string path, ulong cursor, uint corrId)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(NormalizePath(path) + "\0");
            byte[] payload = new byte[1 + pathBytes.Length + 9];
            payload[0] = 0x05;
            Buffer.BlockCopy(pathBytes, 0, payload, 1, pathBytes.Length);
            int at = 1 + pathBytes.Length;
            payload[at] = 0x03;
            Buffer.BlockCopy(BitConverter.GetBytes(cursor), 0, payload, at + 1, 8);
            return Splice(payload, corrId);
        }

        /// <summary>The payload of an OPEN (cursor 0) or a NEXT: [path + NUL][block].</summary>
        internal static byte[] ListPayload(string normalizedPath, ulong cursor, uint maxEntries)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(normalizedPath + "\0");
            bool open = cursor == 0;
            byte[] payload = new byte[1 + pathBytes.Length + (open ? 5 : 9)];
            payload[0] = 0x05;
            Buffer.BlockCopy(pathBytes, 0, payload, 1, pathBytes.Length);
            int at = 1 + pathBytes.Length;
            payload[at] = open ? (byte)0x01 : (byte)0x02;
            if (open)
                Buffer.BlockCopy(BitConverter.GetBytes(maxEntries), 0, payload, at + 1, 4);
            else
                Buffer.BlockCopy(BitConverter.GetBytes(cursor), 0, payload, at + 1, 8);
            return payload;
        }

        /// <summary>A listing command with whatever follows the path the caller wants - the
        /// shapes a malformed request takes.</summary>
        internal static byte[] ListCommandRaw(string path, byte[] afterPath, uint corrId)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(NormalizePath(path) + "\0");
            byte[] payload = new byte[1 + pathBytes.Length + afterPath.Length];
            payload[0] = 0x05;
            Buffer.BlockCopy(pathBytes, 0, payload, 1, pathBytes.Length);
            Buffer.BlockCopy(afterPath, 0, payload, 1 + pathBytes.Length, afterPath.Length);
            return Splice(payload, corrId);
        }

        internal static string NormalizePath(string path)
        {
            if (string.IsNullOrEmpty(path))
                return path;
            string p = path.Replace('\\', '/');
            if (p.Length > 0 && p.IndexOf(':') < 0 && p[0] != '/')
                p = "/" + p;
            return p;
        }

        /// <summary>The panel's PutFileContent (0x0D), one chunk of an upload:
        /// [size u64][offset u64][mode u8][path + NUL][data].</summary>
        internal static byte[] WriteCommand(string path, ulong offset, byte mode, byte[] data, uint corrId)
        {
            byte[] pathBytes = Encoding.Unicode.GetBytes(path + "\0");
            byte[] payload = new byte[1 + 17 + pathBytes.Length + data.Length];
            payload[0] = 0x0D;
            Buffer.BlockCopy(BitConverter.GetBytes((ulong)data.Length), 0, payload, 1, 8);
            Buffer.BlockCopy(BitConverter.GetBytes(offset), 0, payload, 9, 8);
            payload[17] = mode;
            Buffer.BlockCopy(pathBytes, 0, payload, 18, pathBytes.Length);
            Buffer.BlockCopy(data, 0, payload, 18 + pathBytes.Length, data.Length);
            return Splice(payload, corrId);
        }

        /// <summary>A command with the correlation id spliced in after its opcode.</summary>
        internal static byte[] Splice(byte[] payload, uint corrId)
        {
            byte[] wire = new byte[payload.Length + 4];
            wire[0] = payload[0];
            Buffer.BlockCopy(BitConverter.GetBytes(corrId), 0, wire, 1, 4);
            Buffer.BlockCopy(payload, 1, wire, 5, payload.Length - 1);
            return wire;
        }
    }
}
