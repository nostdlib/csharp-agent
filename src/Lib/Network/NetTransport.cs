using System.Net;

namespace CSharpAgent
{
    internal interface IByteChannel
    {
        NetError Read(byte[] buffer, int offset, int count, int timeoutMs, out int read);

        NetError Write(byte[] buffer, int offset, int count, int timeoutMs);

        void Close();
    }

    internal interface IConnector
    {
        NetError Connect(IPAddress address, int port, string tlsServerName, int timeoutMs, out IByteChannel channel);
    }

    internal interface INameResolver
    {
        bool TryResolve(string host, int timeoutMs, out IPAddress address);
    }
}
