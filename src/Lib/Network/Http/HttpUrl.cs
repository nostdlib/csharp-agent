using System;

namespace CSharpAgent
{
    internal sealed class HttpUrl
    {
        internal const int MaxHostLength = 253;
        internal const int MaxPathLength = 2047;

        internal string Scheme;
        internal string Host;
        internal int Port;
        internal string PathAndQuery;

        internal bool IsSecure()
        {
            return Scheme == "https";
        }

        internal string TlsServerName()
        {
            if (!IsSecure()) return null;
            return NetPrimitives.IsIPv4Text(Host) ? "" : Host.ToLowerInvariant();
        }

        internal string HostHeaderValue()
        {
            int defaultPort = IsSecure() ? 443 : 80;
            return Port == defaultPort ? Host : Host + ":" + Port;
        }

        internal static NetError Parse(string url, out HttpUrl parsed)
        {
            parsed = null;
            if (url == null) return NetError.Malformed;
            int separator = url.IndexOf("://", StringComparison.Ordinal);
            if (separator <= 0) return NetError.Malformed;
            string scheme = url.Substring(0, separator).ToLowerInvariant();
            if (scheme != "http" && scheme != "https") return NetError.Malformed;

            int authorityStart = separator + 3;
            int authorityEnd = authorityStart;
            while (authorityEnd < url.Length && url[authorityEnd] != '/' && url[authorityEnd] != '?' && url[authorityEnd] != '#')
                authorityEnd++;

            HttpUrl result = new HttpUrl();
            result.Scheme = scheme;
            NetError code = SplitAuthority(url.Substring(authorityStart, authorityEnd - authorityStart), result);
            if (code != NetError.Ok) return code;

            int fragment = url.IndexOf('#', authorityEnd);
            int pathEnd = fragment < 0 ? url.Length : fragment;
            string path = url.Substring(authorityEnd, pathEnd - authorityEnd);
            if (path.Length == 0) path = "/";
            else if (path[0] == '?') path = "/" + path;
            if (path.Length > MaxPathLength || !IsPathText(path)) return NetError.Malformed;
            result.PathAndQuery = path;

            parsed = result;
            return NetError.Ok;
        }

        private static NetError SplitAuthority(string authority, HttpUrl result)
        {
            if (authority.Length == 0 || !IsPrintableAsciiExceptSpace(authority)) return NetError.Malformed;

            string host = authority;
            int port = result.IsSecure() ? 443 : 80;
            int colon = authority.LastIndexOf(':');
            if (colon >= 0)
            {
                host = authority.Substring(0, colon);
                NetError code = ParsePort(authority.Substring(colon + 1), out port);
                if (code != NetError.Ok) return code;
            }
            if (!IsHostAcceptable(host)) return NetError.Malformed;
            if (host[host.Length - 1] == '.') host = host.Substring(0, host.Length - 1);
            result.Host = host;
            result.Port = port;
            return NetError.Ok;
        }

        private static NetError ParsePort(string text, out int port)
        {
            port = 0;
            if (text.Length == 0 || text.Length > 5) return NetError.Malformed;
            for (int i = 0; i < text.Length; i++)
            {
                char digit = text[i];
                if (digit < '0' || digit > '9') return NetError.Malformed;
                port = port * 10 + (digit - '0');
            }
            if (port < 1 || port > 65535) return NetError.Malformed;
            return NetError.Ok;
        }

        internal static bool IsHostHeaderValue(string text)
        {
            if (text == null || !IsPrintableAsciiExceptSpace(text)) return false;
            int colon = text.LastIndexOf(':');
            string host = colon >= 0 ? text.Substring(0, colon) : text;
            int port;
            if (colon >= 0 && ParsePort(text.Substring(colon + 1), out port) != NetError.Ok) return false;
            return IsHostAcceptable(host);
        }

        internal static bool IsHostAcceptable(string host)
        {
            if (host.Length == 0) return false;
            if (host[host.Length - 1] == '.') host = host.Substring(0, host.Length - 1);
            if (host.Length == 0 || host.Length > MaxHostLength) return false;
            int labelLength = 0;
            for (int i = 0; i < host.Length; i++)
            {
                char c = host[i];
                if (c == '.')
                {
                    if (labelLength == 0 || labelLength > 63) return false;
                    labelLength = 0;
                }
                else
                {
                    if (!IsHostChar(c)) return false;
                    labelLength++;
                }
            }
            return labelLength != 0 && labelLength <= 63;
        }

        private static bool IsHostChar(char c)
        {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
        }

        private static bool IsPrintableAsciiExceptSpace(string text)
        {
            for (int i = 0; i < text.Length; i++)
            {
                char c = text[i];
                if (c <= 0x20 || c > 0x7E) return false;
            }
            return true;
        }

        internal static bool IsPathText(string text)
        {
            return IsPrintableAsciiExceptSpace(text) && text.IndexOf('\\') < 0;
        }
    }
}
