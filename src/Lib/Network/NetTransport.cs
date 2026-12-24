using System;

namespace CSharpAgent
{
    internal interface IByteChannel
    {
        NetError Read(byte[] buffer, int offset, int count, int timeoutMs, out int read);

        NetError Write(byte[] buffer, int offset, int count, int timeoutMs);

        void Close();
    }

    /// <summary>Opens a channel to one address. The two waits bound the connect and every
    /// read of a TLS handshake (0 = the socket layer's defaults); a wait that runs out fails
    /// the attempt.</summary>
    internal interface IConnector
    {
        NetError Connect(IPAddress address, int port, string tlsServerName, int connectMs, int readMs, out IByteChannel channel);
    }

    internal interface INameResolver
    {
        bool TryResolve(string host, int timeoutMs, out IPAddress address);
    }

    internal struct Deadline
    {
        private int _end;

        internal static Deadline FromNow(int timeoutMs)
        {
            Deadline deadline = new Deadline();
            deadline._end = unchecked(Environment.TickCount + timeoutMs);
            if (deadline._end == 0) deadline._end = -1;
            return deadline;
        }

        internal int RemainingMs()
        {
            if (_end == 0) return 0;
            int left = unchecked(_end - Environment.TickCount);
            return left < 0 ? 0 : left;
        }

        internal int Bound(int wishMs)
        {
            int left = RemainingMs();
            return left < wishMs ? left : wishMs;
        }

        internal static int Bound(int wishMs, Deadline? deadline)
        {
            return deadline == null ? wishMs : deadline.Value.Bound(wishMs);
        }
    }
}
