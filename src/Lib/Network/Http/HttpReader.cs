using System;
using System.Text;

namespace CSharpAgent
{
    internal sealed class HttpReader
    {
        private const int BufferSize = 8192;

        private IByteChannel _channel;
        private byte[] _buffer = new byte[BufferSize];
        private int _start;
        private int _end;
        private bool _ended;
        private StringBuilder _line = new StringBuilder();
        private int _lineBytes;

        internal HttpReader(IByteChannel channel)
        {
            _channel = channel;
        }

        internal int Available()
        {
            return _end - _start;
        }

        internal bool HasLineEnd()
        {
            for (int i = _start; i < _end; i++)
            {
                if (_buffer[i] == 10) return true;
            }
            return false;
        }

        private NetError Fill(int timeoutMs)
        {
            if (_start < _end || _ended) return NetError.Ok;
            int got;
            NetError code = _channel.Read(_buffer, 0, _buffer.Length, timeoutMs, out got);
            if (code != NetError.Ok) return code;
            _start = 0;
            _end = got;
            if (got == 0) _ended = true;
            return NetError.Ok;
        }

        internal NetError ReadLine(int maxBytes, Deadline budget, out string line)
        {
            line = null;
            while (true)
            {
                while (_start < _end)
                {
                    byte b = _buffer[_start];
                    _start++;
                    if (b == 10)
                    {
                        if (_line.Length > 0 && _line[_line.Length - 1] == '\r') _line.Length--;
                        if (_line.Length > maxBytes)
                        {
                            _line.Length = 0;
                            _lineBytes = 0;
                            return NetError.TooLarge;
                        }
                        line = _line.ToString();
                        _line.Length = 0;
                        _lineBytes = 0;
                        return NetError.Ok;
                    }
                    _line.Append((char)b);
                    _lineBytes++;
                    if (_lineBytes > maxBytes + 1)
                    {
                        _line.Length = 0;
                        _lineBytes = 0;
                        return NetError.TooLarge;
                    }
                }
                NetError code = Fill(budget.RemainingMs());
                if (code != NetError.Ok) return code;
                if (_start == _end)
                {
                    _line.Length = 0;
                    _lineBytes = 0;
                    return NetError.Truncated;
                }
            }
        }

        internal NetError Read(byte[] buffer, int offset, int count, int timeoutMs, out int got)
        {
            got = 0;
            if (_start < _end)
            {
                got = _end - _start;
                if (got > count) got = count;
                Buffer.BlockCopy(_buffer, _start, buffer, offset, got);
                _start += got;
                return NetError.Ok;
            }
            if (_ended) return NetError.Ok;
            NetError code = _channel.Read(buffer, offset, count, timeoutMs, out got);
            if (code == NetError.Ok && got == 0) _ended = true;
            return code;
        }

        internal byte[] TakeUnread()
        {
            byte[] leftover = new byte[_end - _start];
            Buffer.BlockCopy(_buffer, _start, leftover, 0, leftover.Length);
            _start = 0;
            _end = 0;
            return leftover;
        }
    }
}
