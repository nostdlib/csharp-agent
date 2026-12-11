using System;

namespace CSharpAgent
{
    public static class Logger
    {
#if DEBUG
        private static int ENABLE_LOGGING = 1;
#else
        private static int ENABLE_LOGGING = 0;
#endif

        public static void FormatBody(string format, params object[] args)
        {
            Console.Write(Formatter.Format(format, args));
        }

        public static void WritePrefixAndTimestamp(char colorDigit, char l1, char l2, char l3)
        {
            char[] prefix = new char[13];
            prefix[0]  = (char)0x1b;
            prefix[1]  = '[';
            prefix[2]  = '0';
            prefix[3]  = ';';
            prefix[4]  = '3';
            prefix[5]  = colorDigit;
            prefix[6]  = 'm';
            prefix[7]  = '[';
            prefix[8]  = l1;
            prefix[9]  = l2;
            prefix[10] = l3;
            prefix[11] = ']';
            prefix[12] = ' ';

            byte[] toWriteMessage = new byte[prefix.Length];
            for (int i = 0; i < prefix.Length; i++)
            {
                toWriteMessage[i] = (byte)prefix[i];
            }

            Console.Write(toWriteMessage, (uint)toWriteMessage.Length);

            DateTime now = DateTime.Now;
            char[] timestamp = new char[10];
            timestamp[0] ='[';
            timestamp[1] = (char)('0' + (now.Hour / 10) % 10);
            timestamp[2] = (char)('0' + now.Hour % 10);
            timestamp[3] = ':';
            timestamp[4] = (char)('0' + (now.Minute / 10) % 10);
            timestamp[5] = (char)('0' + now.Minute % 10);
            timestamp[6] = ':';
            timestamp[7] = (char)('0' + (now.Second / 10) % 10);
            timestamp[8] = (char)('0' + now.Second % 10);
            timestamp[9] = ']';

            byte[] toWriteTimestamp = new byte[timestamp.Length];
            for (int i = 0; i < timestamp.Length; i++)
            {
                toWriteTimestamp[i] = (byte)timestamp[i];
            }

            Console.Write(toWriteTimestamp, (uint)toWriteTimestamp.Length);
            Console.Write(" ");
        }

        public static void WriteReset()
        {
            Console.Write(new byte[] { 0x1b, (byte)'[', (byte)'0', (byte)'m' }, 4);
        }

        public static void Info(string format, params object[] args)
        {
            if (ENABLE_LOGGING != 1) return;
            WritePrefixAndTimestamp('2', 'I', 'N', 'F');
            FormatBody(format, args);
            WriteReset();
            Console.Write("\r\n");
        }

        public static void Debug(string format, params object[] args)
        {
            if (ENABLE_LOGGING != 1) return;
            WritePrefixAndTimestamp('6', 'D', 'B', 'G');
            FormatBody(format, args);
            WriteReset();
            Console.Write("\r\n");
        }

        public static void Warning(string format, params object[] args)
        {
            if (ENABLE_LOGGING != 1) return;
            WritePrefixAndTimestamp('3', 'W', 'A', 'R');
            FormatBody(format, args);
            WriteReset();
            Console.Write("\r\n");
        }

        public static void Error(string format, params object[] args)
        {
            if (ENABLE_LOGGING != 1) return;
            WritePrefixAndTimestamp('1', 'E', 'R', 'R');
            FormatBody(format, args);
            WriteReset();
            Console.Write("\r\n");
        }
    }
}
