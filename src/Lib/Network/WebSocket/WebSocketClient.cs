using System;
using System.Text;

namespace CSharpAgent
{
    internal sealed class WebSocketClient
    {
        internal const int MaxMessageBytes = 4 * 1024 * 1024;
        internal const int CloseWriteTimeoutMs = 2000;

        private const string HandshakeGuid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

        private IByteChannel _channel;
        private byte[] _unread;
        private int _unreadAt;
        internal int CloseStatus = -1;
        internal string CloseReason;

        private WebSocketClient()
        {
        }

        internal static NetError Connect(string url, IConnector connector, INameResolver resolver, HttpHeaders headers, int timeoutMs, out WebSocketClient client)
        {
            client = null;
            if (url == null) return NetError.Malformed;
            if (url.StartsWith("ws://", StringComparison.OrdinalIgnoreCase)) url = "http://" + url.Substring(5);
            else if (url.StartsWith("wss://", StringComparison.OrdinalIgnoreCase)) url = "https://" + url.Substring(6);
            else return NetError.Malformed;
            HttpUrl parsed;
            if (HttpUrl.Parse(url, out parsed) != NetError.Ok) return NetError.Malformed;
            if (!HttpClient.AreHeaders(headers)) return NetError.Malformed;
            HttpHeaders request = new HttpHeaders();
            if (headers != null)
            {
                for (int i = 0; i < headers.Count(); i++)
                {
                    string name = headers.At(i)[0];
                    if (IsHandshakeHeader(name)) return NetError.Malformed;
                    request.Add(name, headers.At(i)[1]);
                }
            }
            byte[] nonce = new byte[16];
            if (!NetPrimitives.TryRandomBytes(nonce)) return NetError.TransportFailed;
            string key = Convert.ToBase64String(nonce);
            request.Add("Upgrade", "websocket");
            request.Add("Sec-WebSocket-Key", key);
            request.Add("Sec-WebSocket-Version", "13");
            Deadline budget = Deadline.FromNow(timeoutMs);
            HttpClient http;
            NetError code = HttpClient.Open(url, connector, resolver, budget.RemainingMs(), out http);
            if (code != NetError.Ok) return code;
            code = http.SendUpgrade(parsed.PathAndQuery, request, budget.RemainingMs());
            if (code != NetError.Ok)
            {
                http.Close();
                return code;
            }
            HttpResponse response;
            code = http.ReadResponse(budget.RemainingMs(), out response);
            if (code != NetError.Ok)
            {
                http.Close();
                return code;
            }
            string accept = Convert.ToBase64String(SHA1.Hash(Encoding.ASCII.GetBytes(key + HandshakeGuid)));
            if (response.StatusCode != 101 || response.Version[7] < '1'
                || !string.Equals(response.Headers.Joined("Upgrade"), "websocket", StringComparison.OrdinalIgnoreCase)
                || !HasToken(response.Headers.Joined("Connection"), "Upgrade")
                || !string.Equals(response.Headers.Get("Sec-WebSocket-Accept"), accept, StringComparison.Ordinal)
                || response.Headers.Get("Sec-WebSocket-Protocol") != null
                || response.Headers.Get("Sec-WebSocket-Extensions") != null)
            {
                http.Close();
                return NetError.Refused;
            }
            WebSocketClient created = new WebSocketClient();
            created._channel = http.TakeChannel(out created._unread);
            client = created;
            return NetError.Ok;
        }

        internal NetError Send(byte[] message, int timeoutMs)
        {
            if (_channel == null) return NetError.Closed;
            if (message == null) return NetError.Malformed;
            if (message.Length > MaxMessageBytes) return NetError.TooLarge;
            NetError code = WriteFrame(WebSocketFrame.OpcodeBinary, message, message.Length, timeoutMs);
            if (code != NetError.Ok) return Fail(code);
            return NetError.Ok;
        }

        internal NetError Receive(int timeoutMs, out byte[] message)
        {
            message = null;
            if (_channel == null) return NetError.Closed;
            Deadline budget = Deadline.FromNow(timeoutMs);
            byte[] header = new byte[10];
            byte[] data = new byte[0];
            int filled = 0;
            bool started = false;
            bool binary = false;
            bool first = true;
            while (true)
            {
                if (!first && budget.RemainingMs() == 0 && _unreadAt >= _unread.Length)
                {
                    return started ? Fail(NetError.Timeout) : NetError.Timeout;
                }
                first = false;
                bool final;
                byte opcode;
                long length;
                int read;
                NetError code = ReadHeader(header, budget, out read, out final, out opcode, out length);
                if (code != NetError.Ok) return code == NetError.Timeout && read == 0 && !started ? code : Fail(code);
                if (opcode >= 0x8)
                {
                    if (opcode > 0xA || length > 125 || !final) return Fail(NetError.Malformed);
                    byte[] control = new byte[length];
                    code = Take(control, 0, control.Length, budget, out read);
                    if (code != NetError.Ok) return Fail(code);
                    if (opcode == WebSocketFrame.OpcodeClose)
                    {
                        if (length == 1) return Fail(NetError.Malformed);
                        NoteClose(control);
                        WriteFrame(WebSocketFrame.OpcodeClose, control, IsCloseCode(control) ? control.Length : 0, budget.RemainingMs());
                        return Fail(NetError.Closed);
                    }
                    if (opcode == WebSocketFrame.OpcodePing)
                    {
                        code = WriteFrame(WebSocketFrame.OpcodePong, control, control.Length, budget.RemainingMs());
                        if (code != NetError.Ok) return Fail(code);
                    }
                    continue;
                }
                if (opcode == WebSocketFrame.OpcodeText || opcode == WebSocketFrame.OpcodeBinary)
                {
                    if (started) return Fail(NetError.Malformed);
                    started = true;
                    binary = opcode == WebSocketFrame.OpcodeBinary;
                }
                else if (opcode != WebSocketFrame.OpcodeContinuation || !started) return Fail(NetError.Malformed);
                if (length > MaxMessageBytes - filled) return Fail(NetError.TooLarge);
                if (filled + (int)length > data.Length) data = Grow(data, filled, (int)length);
                code = Take(data, filled, (int)length, budget, out read);
                if (code != NetError.Ok) return Fail(code);
                filled += (int)length;
                if (!final) continue;
                if (!binary)
                {
                    started = false;
                    filled = 0;
                    continue;
                }
                message = new byte[filled];
                Buffer.BlockCopy(data, 0, message, 0, filled);
                return NetError.Ok;
            }
        }

        internal void Close()
        {
            if (_channel == null) return;
            WriteFrame(WebSocketFrame.OpcodeClose, new byte[] { 0x03, 0xE8 }, 2, CloseWriteTimeoutMs);
            _channel.Close();
            _channel = null;
        }

        private NetError ReadHeader(byte[] header, Deadline budget, out int read, out bool final, out byte opcode, out long length)
        {
            final = false;
            opcode = 0;
            length = 0;
            NetError code = Take(header, 0, 2, budget, out read);
            if (code != NetError.Ok) return code;
            if ((header[0] & 0x70) != 0 || (header[1] & 0x80) != 0) return NetError.Malformed;
            final = (header[0] & 0x80) != 0;
            opcode = (byte)(header[0] & 0x0F);
            int extra = header[1] == 126 ? 2 : header[1] == 127 ? 8 : 0;
            if (extra == 0)
            {
                length = header[1];
                return NetError.Ok;
            }
            int taken;
            code = Take(header, 2, extra, budget, out taken);
            if (code != NetError.Ok) return code;
            if (extra == 8 && (header[2] & 0x80) != 0) return NetError.Malformed;
            length = extra == 2 ? NetPrimitives.ReadUInt16(header, 2) : (long)NetPrimitives.ReadUInt64(header, 2);
            if ((extra == 8 && length < 65536) || (extra == 2 && length < 126)) return NetError.Malformed;
            return NetError.Ok;
        }

        private NetError Take(byte[] buffer, int offset, int count, Deadline budget, out int read)
        {
            read = 0;
            int held = _unread.Length - _unreadAt;
            if (held > 0)
            {
                if (held >= count)
                {
                    Buffer.BlockCopy(_unread, _unreadAt, buffer, offset, count);
                    _unreadAt += count;
                    read = count;
                    return NetError.Ok;
                }
                Buffer.BlockCopy(_unread, _unreadAt, buffer, offset, held);
                _unreadAt += held;
                read = held;
            }
            int got;
            NetError code = NetPrimitives.ReadFilled(_channel, buffer, offset + read, count - read, budget.RemainingMs(), out got);
            read += got;
            return code;
        }

        private NetError WriteFrame(byte opcode, byte[] payload, int count, int timeoutMs)
        {
            int header = WebSocketFrame.HeaderLength(count);
            byte[] frame = new byte[header + 4 + count];
            WebSocketFrame.WriteHeader(frame, opcode, count);
            byte[] key = new byte[4];
            if (!NetPrimitives.TryRandomBytes(key)) return NetError.TransportFailed;
            Buffer.BlockCopy(key, 0, frame, header, 4);
            Buffer.BlockCopy(payload, 0, frame, header + 4, count);
            WebSocketFrame.Mask(frame, header + 4, count, key);
            return _channel.Write(frame, 0, frame.Length, timeoutMs);
        }

        private NetError Fail(NetError code)
        {
            _channel.Close();
            _channel = null;
            return code;
        }

        private static byte[] Grow(byte[] data, int filled, int more)
        {
            int size = data.Length == 0 ? 4096 : data.Length;
            while (size < filled + more) size *= 2;
            byte[] bigger = new byte[size];
            Buffer.BlockCopy(data, 0, bigger, 0, filled);
            return bigger;
        }

        private void NoteClose(byte[] payload)
        {
            if (payload.Length < 2) return;
            CloseStatus = NetPrimitives.ReadUInt16(payload, 0);
            char[] reason = new char[payload.Length - 2];
            for (int i = 0; i < reason.Length; i++)
            {
                byte b = payload[2 + i];
                reason[i] = b >= 0x20 && b <= 0x7E ? (char)b : '?';
            }
            CloseReason = new string(reason);
        }

        private static bool IsCloseCode(byte[] payload)
        {
            if (payload.Length < 2) return false;
            int code = NetPrimitives.ReadUInt16(payload, 0);
            return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999);
        }

        private static bool IsHandshakeHeader(string name)
        {
            return string.Equals(name, "Upgrade", StringComparison.OrdinalIgnoreCase) || name.StartsWith("Sec-WebSocket-", StringComparison.OrdinalIgnoreCase);
        }

        private static bool HasToken(string value, string token)
        {
            if (value == null) return false;
            foreach (string part in value.Split(','))
            {
                if (string.Equals(part.Trim(), token, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }
    }
}
