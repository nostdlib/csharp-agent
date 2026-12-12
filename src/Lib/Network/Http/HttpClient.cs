using System;
using System.IO;
using System.Text;

namespace CSharpAgent
{
    internal sealed class HttpClient
    {
        private const int MaxInformational = 10;

        private string _host;
        private IByteChannel _channel;
        private HttpReader _reader;
        private HttpBody _body;
        private byte[] _collected;
        private string _method;
        private int _stage;

        internal static NetError Open(string url, IConnector connector, INameResolver resolver, int timeoutMs, out HttpClient client)
        {
            client = null;
            HttpUrl parsed;
            NetError code = HttpUrl.Parse(url, out parsed);
            if (code != NetError.Ok) return code;
            if (connector == null) return NetError.Malformed;

            Deadline budget = Deadline.FromNow(timeoutMs);
            IPAddress address;
            if (NetPrimitives.IsIPv4Text(parsed.Host))
            {
                address = IPAddress.FromString(parsed.Host);
            }
            else if (resolver == null || !resolver.TryResolve(parsed.Host, budget.RemainingMs(), out address))
            {
                return NetError.ResolveFailed;
            }

            IByteChannel channel;
            code = connector.Connect(address, parsed.Port, parsed.TlsServerName(), budget.RemainingMs(), out channel);
            if (code != NetError.Ok) return code;
            if (channel == null) return NetError.TransportFailed;
            HttpClient created = new HttpClient();
            created._host = parsed.HostHeaderValue();
            created._channel = channel;
            created._reader = new HttpReader(channel);
            created._stage = 1;
            client = created;
            return NetError.Ok;
        }

        internal static NetError FromChannel(IByteChannel channel, string authority, out HttpClient client)
        {
            client = null;
            if (channel == null) return NetError.Malformed;
            if (!HttpUrl.IsHostHeaderValue(authority)) return NetError.Malformed;
            HttpClient created = new HttpClient();
            created._host = authority;
            created._channel = channel;
            created._reader = new HttpReader(channel);
            created._stage = 1;
            client = created;
            return NetError.Ok;
        }

        internal NetError SendRequest(string method, string path, byte[] body, HttpHeaders headers, int timeoutMs)
        {
            if (_stage != 1) return NetError.Closed;
            if (!HttpHeaders.IsToken(method) || !IsPath(path) || !AreHeaders(headers)) return NetError.Malformed;

            StringBuilder head = new StringBuilder();
            head.Append(method);
            head.Append(' ');
            head.Append(path);
            head.Append(" HTTP/1.1\r\nHost: ");
            head.Append(_host);
            head.Append("\r\n");
            if (headers != null) headers.AppendTo(head);
            if (body != null)
            {
                head.Append("Content-Length: ");
                head.Append(body.Length);
                head.Append("\r\n");
            }
            head.Append("Connection: close\r\n\r\n");

            Deadline budget = Deadline.FromNow(timeoutMs);
            byte[] bytes = Encoding.ASCII.GetBytes(head.ToString());
            _method = method;
            NetError code = _channel.Write(bytes, 0, bytes.Length, budget.RemainingMs());
            if (code != NetError.Ok) return Fail(code);
            if (body != null && body.Length > 0)
            {
                code = _channel.Write(body, 0, body.Length, budget.RemainingMs());
                if (code != NetError.Ok) return Fail(code);
            }
            _stage = 2;
            return NetError.Ok;
        }

        internal NetError SendUpgrade(string path, HttpHeaders headers, int timeoutMs)
        {
            if (_stage != 1) return NetError.Closed;
            int upgrades = 0;
            if (headers != null)
            {
                for (int i = 0; i < headers.Count(); i++)
                {
                    if (string.Equals(headers.At(i)[0], "Upgrade", StringComparison.OrdinalIgnoreCase)) upgrades++;
                }
            }
            if (upgrades != 1 || !IsPath(path) || !AreHeaders(headers)) return NetError.Malformed;

            StringBuilder head = new StringBuilder();
            head.Append("GET ");
            head.Append(path);
            head.Append(" HTTP/1.1\r\nHost: ");
            head.Append(_host);
            head.Append("\r\n");
            headers.AppendTo(head);
            head.Append("Connection: Upgrade\r\n\r\n");

            Deadline budget = Deadline.FromNow(timeoutMs);
            byte[] bytes = Encoding.ASCII.GetBytes(head.ToString());
            _method = "GET";
            NetError code = _channel.Write(bytes, 0, bytes.Length, budget.RemainingMs());
            if (code != NetError.Ok) return Fail(code);
            _stage = 2;
            return NetError.Ok;
        }

        internal NetError ReadResponse(int timeoutMs, out HttpResponse response)
        {
            response = null;
            if (_stage != 2) return NetError.Closed;
            Deadline budget = Deadline.FromNow(timeoutMs);
            for (int i = 0; i < MaxInformational; i++)
            {
                HttpResponse parsed;
                NetError code = ReadHead(budget, out parsed);
                if (code != NetError.Ok) return Fail(code);
                if (parsed.StatusCode >= 200 || parsed.StatusCode == 101)
                {
                    HttpBody body;
                    code = CreateBody(parsed, out body);
                    if (code != NetError.Ok) return Fail(code);
                    _body = body;
                    _stage = 3;
                    response = parsed;
                    return NetError.Ok;
                }
            }
            return Fail(NetError.Malformed);
        }

        internal NetError ReadBody(byte[] buffer, int offset, int count, int timeoutMs, out int read)
        {
            read = 0;
            if (_stage != 3) return NetError.Closed;
            return _body.Read(buffer, offset, count, timeoutMs, out read);
        }

        internal NetError ReadAll(int maxBytes, int timeoutMs, out byte[] body)
        {
            body = null;
            if (_stage != 3) return NetError.Closed;
            if (_collected != null)
            {
                body = _collected;
                return NetError.Ok;
            }
            if (_body.DeclaredLength() > maxBytes) return Fail(NetError.TooLarge);
            MemoryStream collected = new MemoryStream();
            byte[] buffer = new byte[8192];
            Deadline budget = Deadline.FromNow(timeoutMs);
            while (!_body.IsDone())
            {
                int read;
                NetError code = _body.Read(buffer, 0, buffer.Length, budget.RemainingMs(), out read);
                if (code != NetError.Ok) return Fail(code);
                if (read == 0) break;
                if (collected.Length + read > maxBytes) return Fail(NetError.TooLarge);
                collected.Write(buffer, 0, read);
            }
            body = collected.ToArray();
            _collected = body;
            return NetError.Ok;
        }

        internal IByteChannel TakeChannel(out byte[] leftover)
        {
            if (_stage != 3)
            {
                leftover = new byte[0];
                return null;
            }
            leftover = _reader.TakeUnread();
            IByteChannel channel = _channel;
            _channel = null;
            _reader = null;
            _body = null;
            _stage = 0;
            return channel;
        }

        internal void Close()
        {
            if (_channel != null)
            {
                _channel.Close();
                _channel = null;
            }
            _reader = null;
            _body = null;
            _stage = 0;
        }

        internal static bool TryParseLength(string text, out long length)
        {
            length = 0;
            if (text == null || text.Length == 0) return false;
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c < '0' || c > '9') return false;
                if (length > 922337203685477579L) return false;
                length = length * 10 + (c - '0');
            }
            return true;
        }

        private static bool IsPath(string path)
        {
            return path != null && path.Length > 0 && path[0] == '/' && path.Length <= HttpUrl.MaxPathLength && HttpUrl.IsPathText(path);
        }

        internal static bool AreHeaders(HttpHeaders headers)
        {
            if (headers == null) return true;
            for (int i = 0; i < headers.Count(); i++)
            {
                string[] line = headers.At(i);
                if (!HttpHeaders.IsToken(line[0]) || HttpHeaders.IsManaged(line[0]) || !HttpHeaders.IsRequestValue(line[1])) return false;
            }
            return true;
        }

        private NetError ReadHead(Deadline budget, out HttpResponse response)
        {
            response = null;
            HttpResponse parsed = new HttpResponse();
            string line;
            NetError code = _reader.ReadLine(HttpHeaders.MaxBlockBytes, budget, out line);
            if (code != NetError.Ok) return code;
            if (!TryParseStatusLine(line, parsed)) return NetError.Malformed;
            int used = line.Length + 2;
            while (true)
            {
                code = _reader.ReadLine(HttpHeaders.MaxBlockBytes - used, budget, out line);
                if (code != NetError.Ok) return code;
                used += line.Length + 2;
                if (line.Length == 0) break;
                if (parsed.Headers.Count() >= HttpHeaders.MaxLineCount) return NetError.TooLarge;
                string name;
                string value;
                if (!HttpHeaders.TryParseLine(line, out name, out value)) return NetError.Malformed;
                parsed.Headers.Add(name, value);
            }
            code = CheckFramingHeaders(parsed.Headers);
            if (code != NetError.Ok) return code;
            response = parsed;
            return NetError.Ok;
        }

        private static NetError CheckFramingHeaders(HttpHeaders headers)
        {
            string length = null;
            int transfers = 0;
            for (int i = 0; i < headers.Count(); i++)
            {
                string[] line = headers.At(i);
                if (string.Equals(line[0], "Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    long size;
                    if (!TryParseLength(line[1], out size)) return NetError.Malformed;
                    if (length != null && !string.Equals(length, line[1], StringComparison.Ordinal)) return NetError.Malformed;
                    length = line[1];
                }
                else if (string.Equals(line[0], "Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                {
                    transfers++;
                }
            }
            if (transfers > 1) return NetError.Malformed;
            return NetError.Ok;
        }

        private NetError CreateBody(HttpResponse response, out HttpBody body)
        {
            body = null;
            if (response.StatusCode < 200 || response.StatusCode == 204 || response.StatusCode == 304 || string.Equals(_method, "HEAD", StringComparison.OrdinalIgnoreCase))
            {
                body = HttpBody.None(_reader);
                return NetError.Ok;
            }
            string transfer = response.Headers.Get("Transfer-Encoding");
            string length = response.Headers.Get("Content-Length");
            if (transfer != null)
            {
                if (length != null || !string.Equals(transfer, "chunked", StringComparison.OrdinalIgnoreCase)) return NetError.Malformed;
                body = HttpBody.Chunked(_reader);
                return NetError.Ok;
            }
            if (length != null)
            {
                long size;
                if (!TryParseLength(length, out size)) return NetError.Malformed;
                body = HttpBody.OfLength(_reader, size);
                return NetError.Ok;
            }
            body = HttpBody.UntilClose(_reader);
            return NetError.Ok;
        }

        private static bool TryParseStatusLine(string line, HttpResponse response)
        {
            if (!line.StartsWith("HTTP/1.", StringComparison.Ordinal)) return false;
            if (line.Length < 12 || line[7] < '0' || line[7] > '9' || line[8] != ' ') return false;
            int status = 0;
            for (int i = 0; i < 3; i++)
            {
                char c = line[9 + i];
                if (c < '0' || c > '9') return false;
                status = status * 10 + (c - '0');
            }
            if (status < 100) return false;
            response.Version = line.Substring(0, 8);
            response.StatusCode = status;
            if (line.Length == 12)
            {
                response.ReasonPhrase = "";
            }
            else
            {
                if (line[12] != ' ') return false;
                response.ReasonPhrase = line.Substring(13).Trim();
                if (!HttpHeaders.IsValue(response.ReasonPhrase)) return false;
            }
            return true;
        }

        private NetError Fail(NetError code)
        {
            Close();
            return code;
        }
    }
}
