using System;

namespace CSharpAgent
{
    internal static class Logger
    {
        private static void Write(char colorDigit, string tag, string format, params object[] args)
        {
            var now = DateTime.Now;
            var prefix = "\u001b[0;3" + colorDigit + "m[" + tag + "] ["
                + now.Hour / 10 + now.Hour % 10 + ':'
                + now.Minute / 10 + now.Minute % 10 + ':'
                + now.Second / 10 + now.Second % 10 + "] ";
            var prefixBytes = StringUtility.Ascii(prefix);
            Console.Write(prefixBytes, (uint)prefixBytes.Length);

            Console.Write(Formatter.Format(format, args));

            var reset = StringUtility.Ascii("\u001b[0m");
            Console.Write(reset, (uint)reset.Length);
            Console.Write("\r\n");
        }

        internal static void Info(string format, params object[] args)
        {
            Write('2', "INF", format, args);
        }

        internal static void Debug(string format, params object[] args)
        {
            Write('6', "DBG", format, args);
        }

        internal static void Warning(string format, params object[] args)
        {
            Write('3', "WAR", format, args);
        }

        internal static void Error(string format, params object[] args)
        {
            Write('1', "ERR", format, args);
        }
    }
}
