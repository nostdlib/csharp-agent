namespace CSharpAgent
{
    internal static class SocketAddressHelper
    {
        internal const ushort AF_INET = 2;
        internal const ushort AF_INET6 = 23;
        internal const int SockAddrSize = 16;
        internal const int SockAddr6Size = 28;

        internal static int GetAddressFamily(IPAddress ip)
        {
            return ip != null && ip.IsIPv6() ? AF_INET6 : AF_INET;
        }

        internal static SockAddr PrepareAddress4(IPAddress ip, ushort port)
        {
            var addr = new SockAddr();
            addr.SinZero = new byte[8];
            addr.SinFamily = AF_INET;
            addr.SinPort = ByteOrder.Swap16(port);
            addr.SinAddr = ByteOrder.Swap32(ip.ToIPv4());
            return addr;
        }

        internal static SockAddr6 PrepareAddress6(IPAddress ip, ushort port)
        {
            var addr = new SockAddr6();
            addr.Sin6Family = AF_INET6;
            addr.Sin6Port = ByteOrder.Swap16(port);
            addr.Sin6Flowinfo = 0;
            addr.Sin6ScopeId = 0;
            var ipv6Addr = ip.ToIPv6();
            if (ipv6Addr != null)
                addr.Sin6Addr = ipv6Addr;
            else
                addr.Sin6Addr = new byte[16];
            return addr;
        }

        internal static SockAddr PrepareBindAddress4(ushort port)
        {
            var addr = new SockAddr();
            addr.SinZero = new byte[8];
            addr.SinFamily = AF_INET;
            addr.SinPort = ByteOrder.Swap16(port);
            addr.SinAddr = 0;
            return addr;
        }

        internal static SockAddr6 PrepareBindAddress6(ushort port)
        {
            var addr = new SockAddr6();
            addr.Sin6Family = AF_INET6;
            addr.Sin6Port = ByteOrder.Swap16(port);
            addr.Sin6Flowinfo = 0;
            addr.Sin6ScopeId = 0;
            addr.Sin6Addr = new byte[16];
            return addr;
        }
    }
}
