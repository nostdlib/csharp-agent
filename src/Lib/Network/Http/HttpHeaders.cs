using System;
using System.Collections.Generic;
using System.Text;

namespace CSharpAgent
{
    internal sealed class HttpHeaders
    {
        internal const int MaxBlockBytes = 16384;
        internal const int MaxLineCount = 100;

        private const string Separators = "()<>@,;:\\\"/[]?={}";
        private static readonly string[] Managed = { "Host", "Connection", "Content-Length", "Expect", "Transfer-Encoding" };

        private List<string[]> _lines = new List<string[]>();

        internal int Count()
        {
            return _lines.Count;
        }

        internal string[] At(int index)
        {
            return _lines[index];
        }

        internal void Add(string name, string value)
        {
            _lines.Add(new string[] { name, value });
        }

        internal string Get(string name)
        {
            for (int i = 0; i < _lines.Count; i++)
            {
                if (string.Equals(_lines[i][0], name, StringComparison.OrdinalIgnoreCase)) return _lines[i][1];
            }
            return null;
        }

        internal string Joined(string name)
        {
            string joined = null;
            for (int i = 0; i < _lines.Count; i++)
            {
                if (!string.Equals(_lines[i][0], name, StringComparison.OrdinalIgnoreCase)) continue;
                joined = joined == null ? _lines[i][1] : joined + ", " + _lines[i][1];
            }
            return joined;
        }

        internal void AppendTo(StringBuilder builder)
        {
            for (int i = 0; i < _lines.Count; i++)
            {
                builder.Append(_lines[i][0]);
                builder.Append(": ");
                builder.Append(_lines[i][1]);
                builder.Append("\r\n");
            }
        }

        internal static bool IsToken(string text)
        {
            if (text == null || text.Length == 0) return false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c <= 0x20 || c >= 0x7F) return false;
                if (Separators.IndexOf(c) >= 0) return false;
            }
            return true;
        }

        internal static bool IsValue(string text)
        {
            if (text == null) return false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c == 9) continue;
                if (c < 0x20 || c == 0x7F) return false;
            }
            return true;
        }

        internal static bool IsRequestValue(string text)
        {
            if (!IsValue(text)) return false;
            for (int i = 0; i < text.Length; i++)
            {
                if (text[i] >= 0x7F) return false;
            }
            return true;
        }

        internal static bool IsManaged(string name)
        {
            for (int i = 0; i < Managed.Length; i++)
            {
                if (string.Equals(Managed[i], name, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        internal static bool TryParseLine(string line, out string name, out string value)
        {
            name = null;
            value = null;
            int colon = line.IndexOf(':');
            if (colon <= 0) return false;
            name = line.Substring(0, colon);
            if (!IsToken(name)) return false;
            value = line.Substring(colon + 1).Trim(' ', '\t');
            if (!IsValue(value)) return false;
            return true;
        }
    }
}
