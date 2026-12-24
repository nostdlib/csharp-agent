using System;

namespace CSharpAgent
{
    //   {0}        plain — string args print verbatim, numerics print decimal
    //   {0:D}      decimal
    //   {0:D5}     decimal, zero-padded to 5 digits (42 -> 00042)
    //   {0:x}      hex, lowercase
    //   {0:X}      hex, uppercase
    //   {0:X8}     hex, uppercase, zero-padded to 8 digits (255 -> 000000FF)
    //   {{ / }}    literal braces

    internal static class Formatter
    {

        private static string FormatInteger(int value, string formatSpecifier)
        {
            if (IsHexSpecifier(formatSpecifier))
                return FormatUnsignedNumber((uint)value, false, formatSpecifier);

            bool isNegative = value < 0;
            uint number = isNegative ? (uint)(-(long)value) : (uint)value;

            return FormatUnsignedNumber(number, isNegative, formatSpecifier);
        }

        private static string FormatLong(long value, string formatSpecifier)
        {
            if (IsHexSpecifier(formatSpecifier))
                return FormatUnsignedNumber((ulong)value, false, formatSpecifier);

            bool isNegative = value < 0;

            ulong number = isNegative ? (ulong)(-(value + 1)) + 1 : (ulong)value;
            return FormatUnsignedNumber(number, isNegative, formatSpecifier);
        }

        private static string FormatUnsignedNumber(ulong value, bool isNegative, string formatSpecifier)
        {
            bool isHexadecimal = IsHexSpecifier(formatSpecifier);

            bool uppercase = formatSpecifier.Length == 0 ||  formatSpecifier[0] != 'x';
            int minimumDigits = 0;

            for (int i = 1; i < formatSpecifier.Length; i++)
                minimumDigits = minimumDigits * 10 + formatSpecifier[i] - '0';

            char[] buffer = new char[65];
            int position = buffer.Length;

            ulong number = value;
            uint numberBase = isHexadecimal ? 16u : 10u;

            do
            {
                uint digit = (uint)(number % numberBase);

                char digitChar;

                if (digit < 10)
                    digitChar = (char)('0' + digit);
                else
                    digitChar = (char)((uppercase ? 'A' : 'a') + digit - 10);

                buffer[--position] = digitChar;

                number /= numberBase;
            }
            while (number > 0);

            while (buffer.Length - position < minimumDigits)
                buffer[--position] = '0';

            if (isNegative && !isHexadecimal)
                buffer[--position] = '-';

            return new string(buffer, position, buffer.Length - position);
        }

        internal static string Format(string format, params object[] args)
        {
            if (format == null || format.Length == 0) return "";
            if (format.IndexOf('{') < 0 && format.IndexOf('}') < 0) return format;

            char[] outputBuffer = new char[format.Length + 32];
            var sbIndex = 0;
            var i = 0;

            while (i < format.Length)
            {
                var c = format[i];
                if (c == '{')
                {
                    if (i + 1 < format.Length && format[i + 1] == '{')
                    {
                        outputBuffer = EnsureBufferCapacity(outputBuffer, sbIndex, 1);
                        outputBuffer[sbIndex++] = '{'; i += 2; continue;
                    }
                    var close = format.IndexOf('}', i + 1);
                    if (close < 0)
                    {
                        outputBuffer = EnsureBufferCapacity(outputBuffer, sbIndex, format.Length - i);
                        for (var j = i; j < format.Length; j++) outputBuffer[sbIndex++] = format[j];
                        break;
                    }
                    var formattedValue = FormatItem(format.Substring(i + 1, close - i - 1), args);
                    outputBuffer = EnsureBufferCapacity(outputBuffer, sbIndex, formattedValue.Length);
                    for (var j = 0; j < formattedValue.Length; j++) outputBuffer[sbIndex++] = formattedValue[j];
                    i = close + 1;
                }
                else if (c == '}')
                {
                    outputBuffer = EnsureBufferCapacity(outputBuffer, sbIndex, 1);
                    if (i + 1 < format.Length && format[i + 1] == '}') { outputBuffer[sbIndex++] = '}'; i += 2; continue; }
                    outputBuffer[sbIndex++] = '}'; i++;
                }
                else
                {
                    outputBuffer = EnsureBufferCapacity(outputBuffer, sbIndex, 1);
                    outputBuffer[sbIndex++] = c; i++;
                }
            }
            return new string(outputBuffer, 0, sbIndex);
        }

        private static char[] EnsureBufferCapacity(char[] buffer, int used, int extra)
        {
            if (used + extra <= buffer.Length) return buffer;
            var size = buffer.Length * 2;
            while (size < used + extra) size *= 2;
            var newBuffer = new char[size];
            Array.Copy(buffer, newBuffer, used);
            return newBuffer;
        }

        private static string FormatItem(string item, object[] args)
        {
            int separatorPosition = item.IndexOf(':');

            string argumentIndexText = separatorPosition >= 0 ? item.Substring(0, separatorPosition) : item;
            string formatSpecifier = separatorPosition >= 0 ? item.Substring(separatorPosition + 1) : "";

            int argumentIndex;

            if (!TryParseIndex(argumentIndexText, out argumentIndex) ||
                args == null ||
                argumentIndex >= args.Length)
                return "{" + item + "}";

            object value = args[argumentIndex];

            if (value == null)
                return "";

            if (value is string)
                return (string)value;

            if (value is char)
                return new string((char)value, 1);

            if (value is bool)
                return (bool)value ? "True" : "False";

            string spec = formatSpecifier.Length > 0 && IsSupportedFormatSpecifier(formatSpecifier)
                ? formatSpecifier
                : "D";

            if (value is byte) return FormatInteger((byte)value, spec);
            if (value is sbyte) return FormatInteger((sbyte)value, spec);
            if (value is short) return FormatInteger((short)value, spec);
            if (value is ushort) return FormatInteger((ushort)value, spec);
            if (value is int) return FormatInteger((int)value, spec);
            if (value is uint) return FormatUnsignedNumber((uint)value, false, spec);
            if (value is long) return FormatLong((long)value, spec);
            if (value is ulong) return FormatUnsignedNumber((ulong)value, false, spec);

            return "";
        }

        private static bool IsHexSpecifier(string spec)
        {
            return spec.Length > 0 && (spec[0] == 'X' || spec[0] == 'x');
        }

        private static bool IsSupportedFormatSpecifier(string spec)
        {
            var c = spec[0];
            if (c != 'D' && c != 'd' && c != 'X' && c != 'x') return false;
            for (var i = 1; i < spec.Length; i++)
                if (spec[i] < '0' || spec[i] > '9') return false;
            return true;
        }

        private static bool TryParseIndex(string text, out int index)
        {
            index = 0;
            if (text.Length == 0 || text.Length > 9) return false;
            var value = 0;
            for (var i = 0; i < text.Length; i++)
            {
                var d = text[i] - '0';
                if (d < 0 || d > 9) return false;
                value = value * 10 + d;
            }
            index = value;
            return true;
        }
    }
}
