namespace CSharpAgent
{
    internal static class StringUtility
    {
        internal static byte[] Ascii(string s)
        {
            var b = new byte[s.Length];
            for (var i = 0; i < s.Length; i++)
                b[i] = (byte)s[i];
            return b;
        }

        internal static int CodepointToUtf8(string input, ref int inputIndex, byte[] output, int outputIndex)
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
                if (outputIndex + 1 > output.Length)
                    return 0;
                output[outputIndex] = (byte)codepoint;
                return 1;
            }
            if (codepoint < 0x800)
            {
                if (outputIndex + 2 > output.Length)
                    return 0;
                output[outputIndex] = (byte)(0xC0 | (codepoint >> 6));
                output[outputIndex + 1] = (byte)(0x80 | (codepoint & 0x3F));
                return 2;
            }
            if (codepoint < 0x10000)
            {
                if (codepoint >= 0xD800 && codepoint <= 0xDFFF)
                    return 0; // lone surrogate - rejected per RFC 3629 section 3

                if (outputIndex + 3 > output.Length)
                    return 0;
                output[outputIndex] = (byte)(0xE0 | (codepoint >> 12));
                output[outputIndex + 1] = (byte)(0x80 | ((codepoint >> 6) & 0x3F));
                output[outputIndex + 2] = (byte)(0x80 | (codepoint & 0x3F));
                return 3;
            }
            if (codepoint < 0x110000)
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
