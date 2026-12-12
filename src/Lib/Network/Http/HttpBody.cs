using System;

namespace CSharpAgent
{
    internal sealed class HttpBody
    {
        internal const int MaxChunkLineBytes = 128;
        internal const long MaxChunkSize = 0x7FFFFFFFFFFFFFFFL;

        private const int ModeLength = 1;
        private const int ModeChunked = 2;
        private const int ModeUntilClose = 3;

        private const int ChunkSize = 0;
        private const int ChunkData = 1;
        private const int ChunkEnd = 2;
        private const int ChunkTrailers = 3;

        private HttpReader _reader;
        private int _mode;
        private long _remaining;
        private long _chunkRemaining;
        private int _chunkState;
        private bool _done;
        private NetError _failure;
        private int _trailerBytes;

        private HttpBody(HttpReader reader)
        {
            _reader = reader;
        }

        internal static HttpBody None(HttpReader reader)
        {
            HttpBody body = new HttpBody(reader);
            body._done = true;
            return body;
        }

        internal static HttpBody OfLength(HttpReader reader, long length)
        {
            HttpBody body = new HttpBody(reader);
            body._mode = ModeLength;
            body._remaining = length;
            body._done = length == 0;
            return body;
        }

        internal static HttpBody Chunked(HttpReader reader)
        {
            HttpBody body = new HttpBody(reader);
            body._mode = ModeChunked;
            body._chunkState = ChunkSize;
            return body;
        }

        internal static HttpBody UntilClose(HttpReader reader)
        {
            HttpBody body = new HttpBody(reader);
            body._mode = ModeUntilClose;
            return body;
        }

        internal bool IsDone()
        {
            return _done;
        }

        internal long DeclaredLength()
        {
            return _mode == ModeLength ? _remaining : -1;
        }

        internal static bool TryParseChunkSize(string line, out long size)
        {
            size = 0;
            int i = 0;
            while (i < line.Length && IsHex(line[i]))
            {
                if (size > MaxChunkSize / 16) return false;
                int digit = line[i] <= '9' ? line[i] - '0' : (line[i] | 0x20) - 'a' + 10;
                size = size * 16 + digit;
                i++;
            }
            if (i == 0) return false;
            return i == line.Length || line[i] == ';';
        }

        private static bool IsHex(char c)
        {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
        }

        internal NetError Read(byte[] buffer, int offset, int count, int timeoutMs, out int read)
        {
            read = 0;
            if (_failure != NetError.Ok) return _failure;
            if (_done || count == 0) return NetError.Ok;
            Deadline budget = Deadline.FromNow(timeoutMs);
            NetError code = ReadLoop(buffer, offset, count, budget, ref read);
            if (code != NetError.Ok && code != NetError.Timeout) _failure = code;
            if (code == NetError.Ok || read == 0) return code;
            return NetError.Ok;
        }

        private NetError ReadLoop(byte[] buffer, int offset, int count, Deadline budget, ref int read)
        {
            while (read < count && !_done)
            {
                if (_mode == ModeChunked && _chunkState != ChunkData)
                {
                    if (read > 0 && !_reader.HasLineEnd()) return NetError.Ok;
                    NetError step = ParseStep(budget);
                    if (step != NetError.Ok) return step;
                    continue;
                }

                if (read > 0 && _reader.Available() == 0) return NetError.Ok;
                int wanted = count - read;
                if (_mode == ModeLength && wanted > _remaining) wanted = (int)_remaining;
                if (_mode == ModeChunked && wanted > _chunkRemaining) wanted = (int)_chunkRemaining;
                bool buffered = _reader.Available() > 0;
                int got;
                NetError code = _reader.Read(buffer, offset + read, wanted, budget.RemainingMs(), out got);
                read += got;
                if (_mode == ModeLength) _remaining -= got;
                if (_mode == ModeChunked) _chunkRemaining -= got;
                if (code != NetError.Ok) return code;
                if (got == 0)
                {
                    if (_mode != ModeUntilClose) return NetError.Truncated;
                    _done = true;
                }
                else if (_mode == ModeLength && _remaining == 0) _done = true;
                else if (_mode == ModeChunked && _chunkRemaining == 0) _chunkState = ChunkEnd;
                if (!buffered) return NetError.Ok;
            }
            return NetError.Ok;
        }

        private NetError ParseStep(Deadline budget)
        {
            if (_chunkState == ChunkEnd)
            {
                string end;
                NetError code = _reader.ReadLine(MaxChunkLineBytes, budget, out end);
                if (code != NetError.Ok) return code;
                if (end.Length != 0) return NetError.Malformed;
                _chunkState = ChunkSize;
                return NetError.Ok;
            }

            int allowed = _chunkState == ChunkSize ? MaxChunkLineBytes : HttpHeaders.MaxBlockBytes - _trailerBytes;
            string line;
            NetError result = _reader.ReadLine(allowed, budget, out line);
            if (result != NetError.Ok) return result;
            if (_chunkState == ChunkSize)
            {
                long size;
                if (!TryParseChunkSize(line, out size)) return NetError.Malformed;
                if (size == 0)
                {
                    _chunkState = ChunkTrailers;
                    _trailerBytes = 0;
                }
                else
                {
                    _chunkRemaining = size;
                    _chunkState = ChunkData;
                }
                return NetError.Ok;
            }

            _trailerBytes += line.Length + 2;
            if (line.Length == 0)
            {
                _done = true;
                return NetError.Ok;
            }
            string name;
            string value;
            if (!HttpHeaders.TryParseLine(line, out name, out value)) return NetError.Malformed;
            return NetError.Ok;
        }
    }
}
