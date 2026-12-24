using System;

namespace CSharpAgent
{
    internal static class TlsHkdf
    {
        private static readonly byte[] LabelPrefix = StringUtility.Ascii("tls13 ");

        private static int Label(byte[] label, byte[] data, int dataOffset, int dataLength, byte[] hkdfLabel, int hkdfLabelOffset, ushort length)
        {
            byte labelLen = (byte)label.Length;
            byte dataLen = (byte)dataLength;
            int prefixLen = LabelPrefix.Length;

#if DEBUG
            Logger.Debug("Creating HKDF label with label_len: {0}, data_len: {1}, length: {2}", labelLen, dataLen, length);
#endif

            int offset = hkdfLabelOffset;

           
            hkdfLabel[offset++] = (byte)(length >> 8);
            hkdfLabel[offset++] = (byte)(length & 0xff);

           
            hkdfLabel[offset++] = (byte)(prefixLen + labelLen);
            Array.Copy(LabelPrefix, 0, hkdfLabel, offset, prefixLen);
            offset += prefixLen;
            Array.Copy(label, 0, hkdfLabel, offset, label.Length);
            offset += label.Length;

            
            hkdfLabel[offset++] = dataLen;
            if (dataLen != 0)
            {
#if DEBUG
                Logger.Debug("Copying data to HKDF label, data_len: {0}", dataLen);
#endif
                Array.Copy(data, dataOffset, hkdfLabel, offset, dataLen);
                offset += dataLen;
            }

#if DEBUG
            Logger.Debug("HKDF label created with total length: {0} bytes", offset - hkdfLabelOffset);
#endif
            return offset - hkdfLabelOffset;
        }

        internal static void Extract(byte[] output, int outputOffset, int outputLength, byte[] salt, int saltOffset, int saltLength, byte[] ikm, int ikmOffset, int ikmLength)
        {
            var hmac = new HmacSha256();
            hmac.Init(salt, saltOffset, saltLength);

#if DEBUG
            Logger.Debug("Extracting HKDF with output length: {0}, salt length: {1}, ikm length: {2}", outputLength, saltLength, ikmLength);
#endif
            hmac.Update(ikm, ikmOffset, ikmLength);
            hmac.Final(output, outputOffset, outputLength);
        }

        internal static void Expand(byte[] output, int outputOffset, int outputLength, byte[] secret, int secretOffset, int secretLength, byte[] info, int infoOffset, int infoLength)
        {
            var digestOut = new byte[SHA256Traits.DigestSize];
            var counter = new byte[1];
            int idx = 0;
            byte i2 = 0;
            int outlen = outputLength;
            const int hashLen = SHA256Traits.DigestSize;

#if DEBUG
            Logger.Debug("Expanding HKDF with output length: {0}, secret length: {1}, info length: {2}", outlen, secretLength, infoLength);
#endif
            while (outlen > 0)
            {
                var hmac = new HmacSha256();
                hmac.Init(secret, secretOffset, secretLength);
                if (i2 != 0)
                {
#if DEBUG
                    Logger.Debug("Using previous digest for HKDF expansion, i2: {0}", i2);
#endif
                    hmac.Update(digestOut, 0, hashLen);
                }

                if (info != null && infoLength > 0)
                {
#if DEBUG
                    Logger.Debug("Updating HMAC with info, info length: {0}", infoLength);
#endif
                    hmac.Update(info, infoOffset, infoLength);
                }
                i2++;
                counter[0] = i2;
                hmac.Update(counter, 0, 1);
                hmac.Final(digestOut, 0, hashLen);

                int copylen = outlen;
                if (copylen > hashLen)
                {
#if DEBUG
                    Logger.Debug("Copying {0} bytes from digestOut to output", hashLen);
#endif
                    copylen = hashLen;
                }

                for (var i = 0; i < copylen; i++)
                {
                    output[outputOffset + idx++] = digestOut[i];
                    outlen--;
                }

                if (outlen == 0)
                {
#if DEBUG
                    Logger.Debug("Finished HKDF expansion, no more output needed");
#endif
                    break;
                }
            }
        }
        
        internal static void ExpandLabel(byte[] output, int outputOffset, int outputLength, byte[] secret, int secretOffset, int secretLength, byte[] label, byte[] data, int dataOffset, int dataLength)
        {
            var hkdfLabel = new byte[512];
            int len = Label(label, data, dataOffset, dataLength, hkdfLabel, 0, (ushort)outputLength);
#if DEBUG
            Logger.Debug("Expanding HKDF label with output length: {0}, secret length: {1}, label length: {2}, data length: {3}", outputLength, secretLength, label.Length, dataLength);
#endif
            Expand(output, outputOffset, outputLength, secret, secretOffset, secretLength, hkdfLabel, 0, len);
        }
    }
}
