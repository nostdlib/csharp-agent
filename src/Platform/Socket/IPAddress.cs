using System;

namespace CSharpAgent
{
    internal sealed class IPAddress
    {
        internal enum IPVersion : byte
        {
            Invalid = 0,
            IPv4 = 4,
            IPv6 = 6
        }

        private readonly IPVersion _version;
        private readonly uint _ipv4;
        private readonly byte[] _ipv6;

        private IPAddress(uint ipv4Address)
        {
            _version = IPVersion.IPv4;
            _ipv4 = ipv4Address;
            _ipv6 = null;
        }

        private IPAddress(byte[] ipv6Address)
        {
            _version = IPVersion.IPv6;
            _ipv4 = 0;
            _ipv6 = (byte[])ipv6Address.Clone();
        }

        internal static IPAddress FromIPv4(uint ipv4Address)
        {
            return new IPAddress(ipv4Address);
        }

        internal static IPAddress FromIPv6(byte[] ipv6Address)
        {
            if (ipv6Address == null || ipv6Address.Length != 16)
                return null;
            return new IPAddress(ipv6Address);
        }

        internal static IPAddress LocalHost(bool ipv6)
        {
            if (ipv6)
            {
                var loopbackV6 = new byte[16];
                loopbackV6[15] = 1;
                return new IPAddress(loopbackV6);
            }
            return new IPAddress(0x7F000001U); // 127.0.0.1 in network order
        }

        internal static IPAddress FromString(string ipString)
        {
            if (string.IsNullOrEmpty(ipString))
                return null;

            if (ipString.IndexOf(':') >= 0)
            {
                // Parse IPv6 address
                int last = ipString.Length - 1;

                if (ipString[last] == ':' &&
                    (last == 0 || ipString[last - 1] != ':'))
                {
                    return null;
                }

                byte[] ipv6 = new byte[16];

                int groupIndex = 0;
                int doubleColonPos = -1;
                bool foundDoubleColon = false;

                int pos = 0;
                char[] hexBuffer = new char[4];
                int hexIndex = 0;

                while (pos < ipString.Length && groupIndex < 8)
                {
                    char c = ipString[pos];

                    if (c == ':')
                    {
                        if (pos + 1 < ipString.Length &&
                            ipString[pos + 1] == ':')
                        {
                            if (foundDoubleColon)
                                return null;

                            if (hexIndex > 0 && groupIndex < 8)
                            {
                                int value = ParseHex(hexBuffer, hexIndex);

                                ipv6[groupIndex * 2] = (byte)(value >> 8);
                                ipv6[groupIndex * 2 + 1] = (byte)value;

                                groupIndex++;
                                hexIndex = 0;
                            }

                            foundDoubleColon = true;
                            doubleColonPos = groupIndex;

                            pos += 2;

                            if (pos >= ipString.Length)
                                break;

                            continue;
                        }
                        else if (hexIndex > 0)
                        {
                            int value = ParseHex(hexBuffer, hexIndex);

                            ipv6[groupIndex * 2] = (byte)(value >> 8);
                            ipv6[groupIndex * 2 + 1] = (byte)value;

                            groupIndex++;
                            hexIndex = 0;
                            pos++;
                        }
                        else
                        {
                            return null;
                        }
                    }
                    else if (IsHexDigit(c))
                    {
                        if (hexIndex >= 4)
                            return null;

                        hexBuffer[hexIndex++] = c;
                        pos++;
                    }
                    else
                    {
                        return null;
                    }
                }

                if (hexIndex > 0 && groupIndex < 8)
                {
                    int value = ParseHex(hexBuffer, hexIndex);

                    ipv6[groupIndex * 2] = (byte)(value >> 8);
                    ipv6[groupIndex * 2 + 1] = (byte)value;

                    groupIndex++;
                }

                if (pos < ipString.Length ||
                    (foundDoubleColon
                        ? groupIndex >= 8
                        : groupIndex != 8))
                {
                    return null;
                }

                if (foundDoubleColon && groupIndex < 8)
                {
                    int tailGroups = groupIndex - doubleColonPos;

                    if (tailGroups > 0)
                    {
                        for (int i = tailGroups; i > 0; i--)
                        {
                            int srcIdx =
                                (groupIndex - tailGroups + (i - 1)) * 2;

                            int dstIdx =
                                (8 - tailGroups + (i - 1)) * 2;

                            ipv6[dstIdx] = ipv6[srcIdx];
                            ipv6[dstIdx + 1] = ipv6[srcIdx + 1];

                            if (srcIdx != dstIdx)
                            {
                                ipv6[srcIdx] = 0;
                                ipv6[srcIdx + 1] = 0;
                            }
                        }
                    }
                }

                return new IPAddress(ipv6);
            }
            else
            {
                char[] currentOctet = new char[3];

                int currentOctetIndex = 0;
                int completedOctetCount = 0;

                byte[] octets = new byte[4];

                for (int pos = 0; pos <= ipString.Length; pos++)
                {
                    bool endOfOctet = false;
                    bool endOfString = pos == ipString.Length;

                    if (endOfString)
                    {
                        endOfOctet = true;
                    }
                    else if (ipString[pos] == '.')
                    {
                        endOfOctet = true;
                    }
                    else
                    {
                        char c = ipString[pos];

                        if (c >= '0' && c <= '9')
                        {
                            if (currentOctetIndex > 2)
                                return null;

                            currentOctet[currentOctetIndex++] = c;
                        }
                        else
                        {
                            return null;
                        }
                    }

                    if (endOfOctet)
                    {
                        if (currentOctetIndex == 0)
                            return null;

                        int octet = ParseDecimal(
                            currentOctet,
                            currentOctetIndex);

                        if (octet > 255)
                            return null;

                        if (completedOctetCount >= 4)
                            return null;

                        octets[completedOctetCount++] = (byte)octet;

                        if (endOfString)
                            break;

                        currentOctetIndex = 0;
                    }
                }

                if (completedOctetCount != 4)
                    return null;

                uint packed =
                    ((uint)octets[0] << 24) |
                    ((uint)octets[1] << 16) |
                    ((uint)octets[2] << 8) |
                    octets[3];

                return new IPAddress(packed);
            }
        }

        private static bool IsHexDigit(char c)
        {
            return (c >= '0' && c <= '9') ||
                (c >= 'a' && c <= 'f') ||
                (c >= 'A' && c <= 'F');
        }

        private static int ParseHex(char[] buffer, int length)
        {
            int value = 0;

            for (int i = 0; i < length; i++)
            {
                char c = buffer[i];
                int digit;

                if (c >= '0' && c <= '9')
                    digit = c - '0';
                else if (c >= 'a' && c <= 'f')
                    digit = c - 'a' + 10;
                else
                    digit = c - 'A' + 10;

                value = (value << 4) | digit;
            }

            return value;
        }

        private static int ParseDecimal(char[] buffer, int length)
        {
            int value = 0;

            for (int i = 0; i < length; i++)
                value = value * 10 + (buffer[i] - '0');

            return value;
        }

        internal bool IsValid()
        {
            return _version == IPVersion.IPv4 || _version == IPVersion.IPv6;
        }

        internal bool IsIPv4()
        {
            return _version == IPVersion.IPv4;
        }

        internal bool IsIPv6()
        {
            return _version == IPVersion.IPv6;
        }

        internal IPVersion GetVersion()
        {
            return _version;
        }

        internal uint ToIPv4()
        {
            return _version == IPVersion.IPv4 ? _ipv4 : 0xFFFFFFFFU;
        }

        internal byte[] ToIPv6()
        {
            byte[] result = new byte[16];
            if (_version == IPVersion.IPv6)
                Array.Copy(_ipv6, result, 16);
            return result;
        }

        // String form for logging
        public override string ToString()
        {
            var buffer = new char[46];
            if (!ToString(buffer))
                return "?";
            int length = 0;
            while (length < buffer.Length && buffer[length] != '\0')
                length++;
            if (length == 0)
                length = 1;
            return new string(buffer, 0, length);
        }

        public bool ToString(char[] buffer)
        {
            if (buffer == null || buffer.Length == 0)
                return false;

            if (_version == IPVersion.IPv4)
            {
                if (buffer.Length < 16)
                    return false;

                byte[] octets = new byte[4];
                octets[0] = (byte)((_ipv4 >> 24) & 0xFF);
                octets[1] = (byte)((_ipv4 >> 16) & 0xFF);
                octets[2] = (byte)((_ipv4 >> 8) & 0xFF);
                octets[3] = (byte)(_ipv4 & 0xFF);

                int offset = 0;

                for (int i = 0; i < 4; i++)
                {
                    if (i > 0)
                        buffer[offset++] = '.';

                    byte value = octets[i];

                    if (value >= 100)
                    {
                        buffer[offset++] = (char)('0' + value / 100);
                        value %= 100;
                        buffer[offset++] = (char)('0' + value / 10);
                        buffer[offset++] = (char)('0' + value % 10);
                    }
                    else if (value >= 10)
                    {
                        buffer[offset++] = (char)('0' + value / 10);
                        buffer[offset++] = (char)('0' + value % 10);
                    }
                    else
                    {
                        buffer[offset++] = (char)('0' + value);
                    }
                }

                buffer[offset] = '\0';
                return true;
            }
            else if (_version == IPVersion.IPv6)
            {
                // Convert IPv6 to string
                if (buffer.Length < 40)
                    return false;

                int offset = 0;

                for (int i = 0; i < 8; i++)
                {
                    if (i > 0)
                        buffer[offset++] = ':';

                    ushort group = (ushort)(
                        (_ipv6[i * 2] << 8) |
                        _ipv6[i * 2 + 1]
                    );

                    char[] hex = new char[4];
                    int hexLength = 0;

                    do
                    {
                        int digit = group & 0xF;

                        hex[hexLength++] = (char)(
                            digit < 10
                                ? '0' + digit
                                : 'a' + digit - 10
                        );

                        group >>= 4;

                    } while (group != 0);

                    for (int j = hexLength - 1; j >= 0; j--)
                        buffer[offset++] = hex[j];
                }

                buffer[offset] = '\0';
                return true;
            }

            return false;
        }
    }
}
