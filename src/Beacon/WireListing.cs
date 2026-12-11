using System;

namespace CSharpAgent
{
    internal enum ListingTimeEncoding : byte
    {
        FileTime = 0,
        UnixSeconds = 1
    }

    // The compact directory-listing wire encoder: [count:u32][formatWord:u32 = 3], then per
    // entry [attrs:u8][size: LEB128 u64][creationTime:u32 unix-seconds][lastModifiedTime:u32
    // unix-seconds](+ [volumeSerial:u32] for drive entries only)[nameLen:u16][name: WTF-8] - the
    // fixed-shape metadata first, the variable-length name last. The dispatch prepends the
    // status word. A directory too big for one reply goes out page by page instead
    // (PagedListing), through the same AppendEntry - a page's entry bytes are this frame's.
    internal static class WireListing
    {
        internal const uint LISTING_FORMAT_WORD = 3;
        internal const int HeaderSize = 8;
        internal const int MaxNameUnits = 255;
        internal const int MaxNameBytes = MaxNameUnits * 4;
        // Every entry fits this many bytes: the widest name plus the fixed-shape fields.
        internal const int MaxEntryWireSize = MaxNameBytes + 32;
        internal static uint ToUnixSeconds(ulong raw, ListingTimeEncoding enc)
        {
            if (raw == 0)
                return 0;

            ulong seconds;
            if (enc == ListingTimeEncoding.UnixSeconds)
            {
                if ((long)raw < 0)
                    return 0;
                seconds = raw;
            }
            else
            {
                const ulong unixEpochFileTime = 11644473600UL * 10000000UL;   // 1601→1970 in FILETIME ticks
                if (raw < unixEpochFileTime)
                    return 0;
                seconds = (raw - unixEpochFileTime) / 10000000UL;
            }
            return seconds > 0xFFFFFFFFUL ? 0xFFFFFFFFu : (uint)seconds;
        }

        private static string CapName(string s)
        {
            var end = s.IndexOf('\0');
            if (end < 0)
                end = s.Length;
            if (end > MaxNameUnits)
                end = MaxNameUnits;
            return end == s.Length ? s : s.Substring(0, end);
        }

        private static byte EncodeAttrs(DirectoryEntry entry)
        {
            return (byte)((entry.IsDirectory ? 1 : 0)
                | (entry.IsDrive ? 2 : 0)
                | (entry.IsHidden ? 4 : 0)
                | (entry.IsSystem ? 8 : 0)
                | (entry.IsReadOnly ? 16 : 0)
                | ((int)(entry.Type & 7) << 5));
        }

        private static int VarintLength(ulong value)
        {
            var length = 1;
            while ((value >>= 7) != 0) length++;
            return length;
        }

        private static void EncodeVarint(ulong value, byte[] buffer, ref int offset)
        {
            do
            {
                var b = (byte)(value & 0x7F);
                value >>= 7;
                if (value != 0) b |= 0x80;
                buffer[offset++] = b;
            } while (value != 0);
        }

        public static void StoreU16(byte[] target, int offset, ushort value)
        {
            target[offset] = (byte)value;
            target[offset + 1] = (byte)(value >> 8);
        }

        public static void StoreU32(byte[] target, int offset, uint value)
        {
            target[offset] = (byte)value;
            target[offset + 1] = (byte)(value >> 8);
            target[offset + 2] = (byte)(value >> 16);
            target[offset + 3] = (byte)(value >> 24);
        }
        public static void StoreU64(byte[] target, int offset, ulong value)
        {
            for (var i = 0; i < 8; i++)
                target[offset + i] = (byte)(value >> (8 * i));
        }
        private static int EntryWireSize(DirectoryEntry entry, int nameBytes)
        {
            return 1 + VarintLength(entry.Size) + 4 + 4 + (entry.IsDrive ? 4 : 0) + 2 + nameBytes;
        }

        // Writes nothing unless the WHOLE entry fits [offset, limit).
        internal static bool AppendEntry(byte[] buffer, ref int offset, int limit, DirectoryEntry entry, ListingTimeEncoding enc)
        {
            var staged = new byte[MaxNameBytes];
            var nameBytes = ToWtf8(CapName(entry.Name), staged, 0);

            var need = EntryWireSize(entry, nameBytes);
            if (offset + need > limit)
                return false;

            buffer[offset++] = EncodeAttrs(entry);
            EncodeVarint(entry.Size, buffer, ref offset);
            WireListing.StoreU32(buffer, offset, ToUnixSeconds(entry.CreationTime, enc));
            offset += 4;
            WireListing.StoreU32(buffer, offset, ToUnixSeconds(entry.LastModifiedTime, enc));
            offset += 4;
            if (entry.IsDrive)
            {
                WireListing.StoreU32(buffer, offset, (uint)(entry.VolumeSerial ^ (entry.VolumeSerial >> 32)));
                offset += 4;
            }
            WireListing.StoreU16(buffer, offset, (ushort)nameBytes);
            offset += 2;

            for (int i = 0; i < nameBytes; i++)
                buffer[offset + i] = staged[i];
            offset += nameBytes;
            return true;
        }

        public static int ToWtf8(string input, byte[] output, int outputIndex)
        {
            var inputIndex = 0;

            while (inputIndex < input.Length && outputIndex + 4 <= output.Length)
            {
                var unit = input[inputIndex];

                var isPair = unit >= 0xD800 && unit <= 0xDBFF
                             && inputIndex + 1 < input.Length
                             && input[inputIndex + 1] >= 0xDC00 && input[inputIndex + 1] <= 0xDFFF;

                if (!isPair && unit >= 0xD800 && unit <= 0xDFFF)
                {
                    output[outputIndex++] = (byte)(0xE0 | (unit >> 12));
                    output[outputIndex++] = (byte)(0x80 | ((unit >> 6) & 0x3F));
                    output[outputIndex++] = (byte)(0x80 | (unit & 0x3F));
                    inputIndex++;
                    continue;
                }

                outputIndex += CodepointToUtf8(input, ref inputIndex, output, outputIndex);
            }

            return outputIndex;
        }
            
        public static int CodepointToUtf8(string input, ref int inputIndex, byte[] output, int outputIndex)
        {
            long codepoint = input[inputIndex++];
            if (codepoint >= 0xD800 && codepoint <= 0xDBFF && inputIndex < input.Length)
            {
                var low = input[inputIndex];
                if (low >= 0xDC00 && low <= 0xDFFF)
                {
                    codepoint = 0x10000 + ((codepoint & 0x3FF) << 10) + (low & 0x3FF);
                    inputIndex++;
                }
            }
            if (codepoint < 0x80)
            {
                // 1-byte sequence (ASCII)
                if (outputIndex + 1 > output.Length)
                    return 0;
                output[outputIndex] = (byte)codepoint;
                return 1;
            }
            else if (codepoint < 0x800)
            {
                if (outputIndex + 2 > output.Length)
                    return 0;
                output[outputIndex] = (byte)(0xC0 | (codepoint >> 6));
                output[outputIndex + 1] = (byte)(0x80 | (codepoint & 0x3F));
                return 2;
            }
            else if (codepoint < 0x10000)
            {
                // Reject surrogates (U+D800 to U+DFFF) per RFC 3629 Section 3
                if (codepoint >= 0xD800 && codepoint <= 0xDFFF)
                    return 0;
                
                if (outputIndex + 3 > output.Length)
                    return 0;
                output[outputIndex] = (byte)(0xE0 | (codepoint >> 12));
                output[outputIndex + 1] = (byte)(0x80 | ((codepoint >> 6) & 0x3F));
                output[outputIndex + 2] = (byte)(0x80 | (codepoint & 0x3F));
                return 3;
            }
            else if (codepoint < 0x110000)
            {
                if (outputIndex + 4 > output.Length)
                    return 0;
                output[outputIndex] = (byte)(0xF0 | (codepoint >> 18));
                output[outputIndex + 1] = (byte)(0x80 | ((codepoint >> 12) & 0x3F));
                output[outputIndex + 2] = (byte)(0x80 | ((codepoint >> 6) & 0x3F));
                output[outputIndex + 3] = (byte)(0x80 | (codepoint & 0x3F));
                return 4;
            }

            return 0;
        }
    }
}
