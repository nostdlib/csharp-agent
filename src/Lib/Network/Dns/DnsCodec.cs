using System;
using System.Collections.Generic;
using System.Text;

namespace CSharpAgent
{
    internal static class DnsCodec
    {
        internal const int MaxMessageBytes = 4096;
        internal const int MaxNameBytes = 255;

        private const int HeaderBytes = 12;
        private const int MaxLabels = 128;
        private const ushort TypeAddress = 1;
        private const ushort TypeAlias = 5;
        private const ushort ClassIn = 1;

        internal static NetError BuildQuery(string name, out byte[] query)
        {
            query = null;
            string host;
            if (Normalize(name, out host) != NetError.Ok) return NetError.Malformed;
            byte[] labels = new byte[host.Length * 2 + 2];
            int at = 0;
            int start = 0;
            for (int i = 0; i <= host.Length; i++)
            {
                if (i < host.Length && host[i] != '.') continue;
                int length = i - start;
                labels[at++] = (byte)length;
                for (int j = 0; j < length; j++) labels[at++] = (byte)char.ToLowerInvariant(host[start + j]);
                start = i + 1;
            }
            labels[at++] = 0;
            query = new byte[HeaderBytes + at + 4];
            query[2] = 0x01;
            NetPrimitives.WriteUInt16(query, 4, 1);
            Buffer.BlockCopy(labels, 0, query, HeaderBytes, at);
            NetPrimitives.WriteUInt16(query, HeaderBytes + at, TypeAddress);
            NetPrimitives.WriteUInt16(query, HeaderBytes + at + 2, ClassIn);
            return NetError.Ok;
        }

        internal static NetError ParseResponse(byte[] message, string name, out IPAddress address)
        {
            address = null;
            string host;
            if (Normalize(name, out host) != NetError.Ok) return NetError.Malformed;
            if (message == null || message.Length < HeaderBytes) return NetError.Malformed;
            if (message.Length > MaxMessageBytes) return NetError.TooLarge;
            int flags = NetPrimitives.ReadUInt16(message, 2);
            if ((flags & 0x8000) == 0 || (flags & 0x7800) != 0) return NetError.Malformed;
            if ((flags & 0x0200) != 0) return NetError.Truncated;
            if ((flags & 0x000F) != 0) return NetError.Refused;
            int questions = NetPrimitives.ReadUInt16(message, 4);
            int answers = NetPrimitives.ReadUInt16(message, 6);
            if (questions == 0) return NetError.Malformed;
            string asked = host.ToLowerInvariant() + ".";
            int at = HeaderBytes;
            for (int i = 0; i < questions; i++)
            {
                string question;
                NetError code = ReadName(message, at, out at, out question);
                if (code != NetError.Ok) return code;
                if (at + 4 > message.Length) return NetError.Malformed;
                if (i == 0)
                {
                    if (!string.Equals(question, asked, StringComparison.Ordinal)) return NetError.Malformed;
                    if (NetPrimitives.ReadUInt16(message, at) != TypeAddress || NetPrimitives.ReadUInt16(message, at + 2) != ClassIn) return NetError.Malformed;
                }
                at += 4;
            }
            List<string> owners = new List<string>();
            List<string> aliasOwners = new List<string>();
            List<string> aliasTargets = new List<string>();
            List<string> addressOwners = new List<string>();
            List<int> addresses = new List<int>();
            owners.Add(asked);
            for (int i = 0; i < answers; i++)
            {
                string owner;
                NetError code = ReadName(message, at, out at, out owner);
                if (code != NetError.Ok) return code;
                if (at + 10 > message.Length) return NetError.Malformed;
                int type = NetPrimitives.ReadUInt16(message, at);
                int length = NetPrimitives.ReadUInt16(message, at + 8);
                at += 10;
                if (at + length > message.Length) return NetError.Malformed;
                bool ours = NetPrimitives.ReadUInt16(message, at - 8) == ClassIn;
                if (ours && type == TypeAddress && length == 4)
                {
                    addressOwners.Add(owner);
                    addresses.Add(at);
                }
                else if (ours && type == TypeAlias)
                {
                    int after;
                    string target;
                    code = ReadName(message, at, out after, out target);
                    if (code != NetError.Ok) return code;
                    if (after != at + length) return NetError.Malformed;
                    aliasOwners.Add(owner);
                    aliasTargets.Add(target);
                }
                at += length;
            }
            for (int i = 0; i < owners.Count; i++)
            {
                for (int j = 0; j < aliasOwners.Count; j++)
                {
                    if (owners[i] != aliasOwners[j] || owners.Contains(aliasTargets[j])) continue;
                    owners.Add(aliasTargets[j]);
                }
            }
            for (int i = 0; i < addressOwners.Count; i++)
            {
                if (!owners.Contains(addressOwners[i])) continue;
                int where = addresses[i];
                uint value = NetPrimitives.ReadUInt32(message, where);
                if (!IsCallable(value)) continue;
                address = IPAddress.FromIPv4(value);
                return NetError.Ok;
            }
            return NetError.Refused;
        }

        private static bool IsCallable(uint value)
        {
            uint first = value >> 24;
            uint second = (value >> 16) & 0xFF;
            return first != 0 && first != 127 && first < 224 && (first != 169 || second != 254);
        }

        internal static NetError Normalize(string name, out string host)
        {
            host = "";
            if (name == null) return NetError.Malformed;
            if (name.Length > 0 && name[name.Length - 1] == '.') name = name.Substring(0, name.Length - 1);
            if (name.Length == 0 || name[name.Length - 1] == '.' || !HttpUrl.IsHostAcceptable(name)) return NetError.Malformed;
            host = name;
            return NetError.Ok;
        }

        private static NetError ReadName(byte[] message, int at, out int next, out string text)
        {
            next = at;
            text = null;
            StringBuilder builder = new StringBuilder();
            int cursor = at;
            int jumps = 0;
            int labels = 0;
            int length = 0;
            while (true)
            {
                if (cursor >= message.Length) return NetError.Malformed;
                int label = message[cursor];
                if (label == 0)
                {
                    cursor++;
                    break;
                }
                if ((label & 0xC0) == 0xC0)
                {
                    if (cursor + 1 >= message.Length) return NetError.Malformed;
                    int target = ((label & 0x3F) << 8) | message[cursor + 1];
                    if (jumps++ == 0) next = cursor + 2;
                    if (target >= cursor || jumps > MaxLabels) return NetError.Malformed;
                    cursor = target;
                    continue;
                }
                if (label > 63) return NetError.Malformed;
                cursor++;
                if (cursor + label > message.Length) return NetError.Malformed;
                for (int i = 0; i < label; i++) builder.Append(char.ToLowerInvariant((char)message[cursor + i]));
                builder.Append('.');
                length += label + 1;
                labels++;
                if (length >= MaxNameBytes || labels > MaxLabels) return NetError.Malformed;
                cursor += label;
            }
            if (jumps == 0) next = cursor;
            text = builder.ToString();
            return NetError.Ok;
        }
    }
}
