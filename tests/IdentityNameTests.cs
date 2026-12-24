using System;
using System.IO;
using System.Text;
using CSharpAgent;

namespace CSharpAgentTests
{
    // The operator-named identity values on the wire. A Cyrillic user or computer name used to
    // be refused by the request-head check and, when it slipped through, written as ASCII -
    // every such char became '?'. It rides as UTF-8 now, and the C2 reads it back verbatim.
    internal static class IdentityNameTests
    {
        private sealed class CapturingChannel : IByteChannel
        {
            private int _at;
            internal MemoryStream Sent = new MemoryStream();
            private static readonly byte[] Answer = Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");

            NetError IByteChannel.Read(byte[] buffer, int offset, int count, int timeoutMs, out int read)
            {
                read = 0;
                if (_at >= Answer.Length) return NetError.Timeout;
                read = Answer.Length - _at;
                if (read > count) read = count;
                Array.Copy(Answer, _at, buffer, offset, read);
                _at += read;
                return NetError.Ok;
            }

            NetError IByteChannel.Write(byte[] buffer, int offset, int count, int timeoutMs)
            {
                Sent.Write(buffer, offset, count);
                return NetError.Ok;
            }

            void IByteChannel.Close() { }
        }

        internal static void CyrillicNamesRideAsUtf8()
        {
            string name = "\u044532";   // the Russian username a target reported as "?32"
            HttpHeaders headers = new HttpHeaders();
            headers.Add("X-User-Id", name);
            headers.Add("X-Device-Name", "8-1-" + name);
            TestProgram.Check(HttpClient.AreHeaders(headers), "a Cyrillic identity value is a legal request header");

            CapturingChannel channel = new CapturingChannel();
            HttpClient client;
            NetError made = HttpClient.FromChannel(channel, "127.0.0.1", out client);
            TestProgram.Check(made == NetError.Ok, "the client stands up over the capturing channel");
            client.SendRequest("POST", "/", new byte[0], headers, 500);

            byte[] wire = channel.Sent.ToArray();
            bool utf8 = false, mangled = false;
            string text = Encoding.UTF8.GetString(wire);
            for (int i = 0; i + 1 < wire.Length; i++) if (wire[i] == 0xD1 && wire[i + 1] == 0x85) utf8 = true;
            for (int i = 0; i < wire.Length; i++) if (wire[i] == 0x3F) mangled = true;
            TestProgram.Check(utf8 && !mangled, "the name reaches the wire as its UTF-8 bytes (D1 85), never as '?'");
            TestProgram.Check(text.IndexOf("X-User-Id: \u044532\r\n", StringComparison.Ordinal) >= 0
                && text.IndexOf("X-Device-Name: 8-1-\u044532\r\n", StringComparison.Ordinal) >= 0,
                "the request head carries both names verbatim");

            TestProgram.Check(!HttpHeaders.IsValue("a\rb") && !HttpHeaders.IsValue("a\nb") && !HttpHeaders.IsValue("a\u007Fb"),
                "control chars and DEL are still refused");
        }
    }
}
