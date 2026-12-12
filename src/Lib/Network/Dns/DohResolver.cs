using System;

namespace CSharpAgent
{
    internal sealed class DohServer
    {
        internal const string QueryPath = "/dns-query";
        internal const string MessageContentType = "application/dns-message";

        internal IPAddress Address;
        internal int Port;
        internal string TlsName;
        internal string HostHeader;

        internal DohServer(IPAddress address, int port, string tlsName, string hostHeader)
        {
            Address = address;
            Port = port;
            TlsName = tlsName;
            HostHeader = hostHeader;
        }

        internal static DohServer[] PublicServers()
        {
            return new DohServer[]
            {
                new DohServer(IPAddress.FromString("1.1.1.1"), 443, "one.one.one.one", "one.one.one.one"),
                new DohServer(IPAddress.FromString("1.0.0.1"), 443, "one.one.one.one", "one.one.one.one"),
                new DohServer(IPAddress.FromString("8.8.8.8"), 443, "dns.google", "dns.google"),
                new DohServer(IPAddress.FromString("8.8.4.4"), 443, "dns.google", "dns.google")
            };
        }
    }

    internal sealed class DohResolver : INameResolver
    {
        private IConnector _connector;
        private DohServer[] _servers;

        internal DohResolver(IConnector connector)
            : this(connector, DohServer.PublicServers())
        {
        }

        internal DohResolver(IConnector connector, DohServer[] servers)
        {
            _connector = connector;
            _servers = servers;
        }

        public bool TryResolve(string host, int timeoutMs, out IPAddress address)
        {
            address = null;
            if (host == null) return false;
            if (NetPrimitives.IsIPv4Text(host))
            {
                address = IPAddress.FromString(host);
                return address != null;
            }
            string name;
            if (DnsCodec.Normalize(host, out name) != NetError.Ok) return false;
            if (string.Equals(name, "localhost", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase))
            {
                address = IPAddress.LocalHost(false);
                return true;
            }
            if (_connector == null || _servers == null || _servers.Length == 0) return false;
            Deadline budget = Deadline.FromNow(timeoutMs);
            byte[] query;
            if (DnsCodec.BuildQuery(name, out query) != NetError.Ok) return false;
            for (int i = 0; i < _servers.Length; i++)
            {
                IPAddress found;
                if (Ask(_servers[i], query, name, budget.RemainingMs() / (_servers.Length - i), out found))
                {
                    address = found;
                    return true;
                }
            }
            return false;
        }

        private bool Ask(DohServer server, byte[] query, string name, int timeoutMs, out IPAddress address)
        {
            address = null;
            if (!HttpUrl.IsHostHeaderValue(server.HostHeader)) return false;
            Deadline budget = Deadline.FromNow(timeoutMs);
            IByteChannel channel;
            if (_connector.Connect(server.Address, server.Port, server.TlsName, budget.RemainingMs(), out channel) != NetError.Ok) return false;
            HttpClient client;
            if (HttpClient.FromChannel(channel, server.HostHeader, out client) != NetError.Ok)
            {
                if (channel != null) channel.Close();
                return false;
            }
            bool found = Exchange(client, query, name, budget, out address);
            client.Close();
            return found;
        }

        private bool Exchange(HttpClient client, byte[] query, string name, Deadline budget, out IPAddress address)
        {
            address = null;
            HttpHeaders headers = new HttpHeaders();
            headers.Add("Content-Type", DohServer.MessageContentType);
            headers.Add("Accept", DohServer.MessageContentType);
            if (client.SendRequest("POST", DohServer.QueryPath, query, headers, budget.RemainingMs()) != NetError.Ok) return false;
            HttpResponse response;
            if (client.ReadResponse(budget.RemainingMs(), out response) != NetError.Ok) return false;
            if (response.StatusCode < 200 || response.StatusCode >= 300) return false;
            byte[] body;
            if (client.ReadAll(DnsCodec.MaxMessageBytes, budget.RemainingMs(), out body) != NetError.Ok) return false;
            return DnsCodec.ParseResponse(body, name, out address) == NetError.Ok;
        }
    }
}
