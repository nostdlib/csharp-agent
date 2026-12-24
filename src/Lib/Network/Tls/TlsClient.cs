using System;

namespace CSharpAgent
{
    internal struct TlsState
    {
        internal int ContentType;   // TLS content type
        internal int HandshakeType; // TLS handshake type
    }

    public sealed class TlsClient : IByteChannel
    {
        private const int TLS_CHACHA20_POLY1305_SHA256 = 0x1303;
        private const int CONTENT_CHANGECIPHERSPEC = 0x14;
        private const int CONTENT_ALERT = 0x15;
        private const int CONTENT_HANDSHAKE = 0x16;
        private const int MSG_CLIENT_HELLO = 0x01;
        private const int MSG_SERVER_HELLO = 0x02;
        private const int MSG_ENCRYPTED_EXTENSIONS = 0x08;
        private const int MSG_CERTIFICATE = 0x0B;
        private const int MSG_CERTIFICATE_VERIFY = 0x0F;
        private const int MSG_FINISHED = 0x14;

        private const int MSG_CHANGE_CIPHER_SPEC = 0x01; 
        private const int EXT_SERVER_NAME = 0x0000;
        private const int EXT_SUPPORTED_GROUPS = 0x000A;
        private const int EXT_SIGNATURE_ALGORITHMS = 0x000D;
        private const int EXT_SUPPORTED_VERSION = 0x002B;
        private const int EXT_KEY_SHARE = 0x0033;

        private const int RAND_SIZE = 32;
        private const int MAX_HASH_LEN = 64;
        private const int CIPHER_HASH_SIZE = 32;
        private const int ECC_COUNT = TlsCipher.ECC_COUNT;
        private const int TLS1_3 = 0x0304;

        private static readonly TlsState[] HandshakeSequence = new TlsState[]
        {
            NewState(CONTENT_HANDSHAKE, MSG_SERVER_HELLO),
            NewState(CONTENT_CHANGECIPHERSPEC, MSG_CHANGE_CIPHER_SPEC),
            NewState(CONTENT_HANDSHAKE, MSG_ENCRYPTED_EXTENSIONS),
            NewState(CONTENT_HANDSHAKE, MSG_CERTIFICATE),
            NewState(CONTENT_HANDSHAKE, MSG_CERTIFICATE_VERIFY),
            NewState(CONTENT_HANDSHAKE, MSG_FINISHED)
        };

        private static TlsState NewState(int contentType, int handshakeType)
        {
            TlsState state = new TlsState();
            state.ContentType = contentType;
            state.HandshakeType = handshakeType;
            return state;
        }

        private static void AppendU16BE(TlsBuffer buf, int val)
        {
            buf.Append<short>(unchecked((short)ByteOrder.Swap16((ushort)val)));
        }

        private readonly string host;
        private readonly Socket context;
        private int connectTimeoutMs;              // Connect wait for Open(); 0 = the socket layer's default
        private int readTimeoutMs;                 // Read wait for the handshake and the channel; 0 = the default
        private readonly TlsCipher crypto = new TlsCipher();
        private int stateIndex;                    // Current state index
        private readonly TlsBuffer sendBuffer = new TlsBuffer();    // Send buffer
        private readonly TlsBuffer recvBuffer = new TlsBuffer();    // Receive buffer
        private readonly TlsBuffer channelBuffer = new TlsBuffer(); // Channel buffer for received data
        private int channelBytesRead;              // Number of bytes read from channel buffer
        private readonly byte[] readStaging = new byte[4096 * 4];   // Socket read staging (Socket.Read takes a whole array)

        private TlsClient(string host, Socket socket, int connectMs, int readMs)
        {
            this.host = host;
            this.context = socket;
            connectTimeoutMs = connectMs;
            readTimeoutMs = readMs;
        }

        /// <summary>An unopened client for a TLS connection to <paramref name="ipAddress"/>:
        /// <paramref name="host"/> rides the handshake as the server name. The two waits (0 =
        /// the socket layer's defaults) bound the connect and every read — the handshake's
        /// and the channel's — until <see cref="UseDefaultTimeouts"/> is called.</summary>
        public static TlsClient Create(string host, IPAddress ipAddress, ushort port, int connectMs, int readMs)
        {
            Socket socket = Socket.Create(ipAddress, port);
            if (socket == null)
                return null;
            return new TlsClient(host, socket, connectMs, readMs);
        }

        /// <summary>A connection that was established: from here every read waits the
        /// socket layer's default instead of the dial's bound. An established session sits
        /// idle until the peer speaks, and a read that ran out would end it.</summary>
        internal void UseDefaultTimeouts()
        {
            connectTimeoutMs = 0;
            readTimeoutMs = 0;
        }

        // Send packet data over TLS connection
        private bool SendPacket(int packetType, int ver, TlsBuffer buf)
        {
            if (packetType == CONTENT_HANDSHAKE && buf.GetSize() > 0)
            {
#if DEBUG
                Logger.Debug("Sending handshake packet with type: {0}, version: {1}, size: {2} bytes", packetType, ver, buf.GetSize());
#endif
                crypto.UpdateHash(buf.GetBuffer(), 0, buf.GetSize());
            }

            // Initialize a temporary buffer to construct the TLS record
            var tempBuffer = new TlsBuffer();
            tempBuffer.Append((byte)packetType);
            tempBuffer.Append<short>((short)ver);
            int bodySizeIndex = tempBuffer.AppendSize(2); // tls body size

            bool keepOriginal = packetType == CONTENT_CHANGECIPHERSPEC || packetType == CONTENT_ALERT;
            if (!keepOriginal && crypto.GetEncoding())
            {
                buf.Append((byte)packetType);
                tempBuffer.GetBuffer()[0] = TlsCipher.CONTENT_APPLICATION_DATA;
            }
            crypto.Encode(tempBuffer, buf.GetBuffer(), 0, buf.GetSize(), keepOriginal);

            ushort bodySize = ByteOrder.Swap16((ushort)(tempBuffer.GetSize() - bodySizeIndex - 2));
            tempBuffer.GetBuffer()[bodySizeIndex] = (byte)(bodySize & 0xff);
            tempBuffer.GetBuffer()[bodySizeIndex + 1] = (byte)(bodySize >> 8);

            // Write it to the socket (exact-size copy: Socket.Write sends the whole array)
            int total = tempBuffer.GetSize();
            var outBytes = new byte[total];
            Array.Copy(tempBuffer.GetBuffer(), 0, outBytes, 0, total);
            uint written = context.Write(outBytes);
            if (written != (uint)total)
            {
#if DEBUG
                Logger.Debug("Failed to write packet to socket");
#endif
                return false;
            }
#if DEBUG
            Logger.Debug("Packet sent successfully, type: {0}, bytesWritten: {1}", packetType, (uint)written);
#endif
            return true;
        }

        // Send a ClientHello message to initiate the TLS handshake with the server
        private bool SendClientHello(string host)
        {
#if DEBUG
            Logger.Debug("Sending ClientHello for host: {0}", host);
#endif

            sendBuffer.Clear();

            sendBuffer.Append((byte)MSG_CLIENT_HELLO);
            int handshakeSizeIndex = sendBuffer.AppendSize(3); // tls handshake body size

            sendBuffer.Append<short>(0x0303);
            sendBuffer.Append(crypto.CreateClientRand(), 0, RAND_SIZE);
            sendBuffer.Append((byte)0);
            int cipherCountIndex = sendBuffer.AppendSize(2);
            for (int i = 0; i < crypto.GetCipherCount(); i++)
                AppendU16BE(sendBuffer, TLS_CHACHA20_POLY1305_SHA256);
            ushort cipherSize = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - cipherCountIndex - 2));
            sendBuffer.GetBuffer()[cipherCountIndex] = (byte)(cipherSize & 0xff);
            sendBuffer.GetBuffer()[cipherCountIndex + 1] = (byte)(cipherSize >> 8);
            sendBuffer.Append((byte)1);
            sendBuffer.Append((byte)0);

            int extSizeIndex = sendBuffer.AppendSize(2);
            AppendU16BE(sendBuffer, EXT_SERVER_NAME);
            var hostBytes = StringUtility.Ascii(host);
            int hostLen = hostBytes.Length;
            AppendU16BE(sendBuffer, hostLen + 5);
            AppendU16BE(sendBuffer, hostLen + 3);
            sendBuffer.Append((byte)0);
            AppendU16BE(sendBuffer, hostLen);
            sendBuffer.Append(hostBytes, 0, hostLen);

            AppendU16BE(sendBuffer, EXT_SUPPORTED_GROUPS);
            AppendU16BE(sendBuffer, ECC_COUNT * 2 + 2);
            AppendU16BE(sendBuffer, ECC_COUNT * 2);
            AppendU16BE(sendBuffer, (int)TlsCipher.EccGroup.Secp256R1);
            AppendU16BE(sendBuffer, (int)TlsCipher.EccGroup.Secp384R1);

            // TLS 1.3 extensions (the only kind of client this is)
            AppendU16BE(sendBuffer, EXT_SUPPORTED_VERSION);
            AppendU16BE(sendBuffer, 3);
            sendBuffer.Append((byte)2);
            AppendU16BE(sendBuffer, TLS1_3);

            AppendU16BE(sendBuffer, EXT_SIGNATURE_ALGORITHMS);
            AppendU16BE(sendBuffer, 24);
            AppendU16BE(sendBuffer, 22);
            AppendU16BE(sendBuffer, 0x0403);
            AppendU16BE(sendBuffer, 0x0503);
            AppendU16BE(sendBuffer, 0x0603);
            AppendU16BE(sendBuffer, 0x0804);
            AppendU16BE(sendBuffer, 0x0805);
            AppendU16BE(sendBuffer, 0x0806);
            AppendU16BE(sendBuffer, 0x0401);
            AppendU16BE(sendBuffer, 0x0501);
            AppendU16BE(sendBuffer, 0x0601);
            AppendU16BE(sendBuffer, 0x0203);
            AppendU16BE(sendBuffer, 0x0201);

            AppendU16BE(sendBuffer, EXT_KEY_SHARE); // ext type
            int shareSize = sendBuffer.AppendSize(2);
            sendBuffer.AppendSize(2);
            var eccIanaList = new int[] { (int)TlsCipher.EccGroup.Secp256R1, (int)TlsCipher.EccGroup.Secp384R1 };

            for (int i = 0; i < ECC_COUNT; i++)
            {
                int eccIana = eccIanaList[i];
                AppendU16BE(sendBuffer, eccIana);
                int shareSizeSub = sendBuffer.AppendSize(2);
                if (!crypto.ComputePublicKey(i, sendBuffer))
                {
#if DEBUG
                    Logger.Debug("Failed to compute public key for ECC group {0}", i);
#endif
                    return false;
                }
                ushort shareSizeVal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSizeSub - 2));
                sendBuffer.GetBuffer()[shareSizeSub] = (byte)(shareSizeVal & 0xff);
                sendBuffer.GetBuffer()[shareSizeSub + 1] = (byte)(shareSizeVal >> 8);
            }
            ushort shareTotal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSize - 2));
            sendBuffer.GetBuffer()[shareSize] = (byte)(shareTotal & 0xff);
            sendBuffer.GetBuffer()[shareSize + 1] = (byte)(shareTotal >> 8);
            ushort shareInner = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - shareSize - 4));
            sendBuffer.GetBuffer()[shareSize + 2] = (byte)(shareInner & 0xff);
            sendBuffer.GetBuffer()[shareSize + 3] = (byte)(shareInner >> 8);

            ushort extSizeVal = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - extSizeIndex - 2));
            sendBuffer.GetBuffer()[extSizeIndex] = (byte)(extSizeVal & 0xff);
            sendBuffer.GetBuffer()[extSizeIndex + 1] = (byte)(extSizeVal >> 8);
            sendBuffer.GetBuffer()[handshakeSizeIndex] = 0;
            ushort handshakeSize = ByteOrder.Swap16((ushort)(sendBuffer.GetSize() - handshakeSizeIndex - 3));
            sendBuffer.GetBuffer()[handshakeSizeIndex + 1] = (byte)(handshakeSize & 0xff);
            sendBuffer.GetBuffer()[handshakeSizeIndex + 2] = (byte)(handshakeSize >> 8);

            return SendPacket(CONTENT_HANDSHAKE, 0x303, sendBuffer);
        }

        // Send a Client Finished message to complete the TLS handshake
        private bool SendClientFinished()
        {
            var verify = new TlsBuffer();
            sendBuffer.Clear();
#if DEBUG
            Logger.Debug("Sending Client Finished");
#endif
            if (!crypto.ComputeVerify(verify, CIPHER_HASH_SIZE, 0))
                return false;

            sendBuffer.Append((byte)MSG_FINISHED);
            sendBuffer.Append((byte)0);
            sendBuffer.Append<short>(unchecked((short)ByteOrder.Swap16((ushort)verify.GetSize())));
            sendBuffer.Append(verify.GetBuffer(), 0, verify.GetSize());

            return SendPacket(CONTENT_HANDSHAKE, 0x303, sendBuffer);
        }

        private bool SendChangeCipherSpec()
        {
            sendBuffer.Clear();
            sendBuffer.Append((byte)1);
            return SendPacket(CONTENT_CHANGECIPHERSPEC, 0x303, sendBuffer);
        }

        // Process the ServerHello message and advance the TLS handshake state
        private bool OnServerHello(TlsBuffer reader)
        {
            var serverRand = new byte[RAND_SIZE];

#if DEBUG
            Logger.Debug("Processing ServerHello");
#endif
            reader.ReadU24BE();          // handshake body size (already bounded by TLS record)
            reader.Read<short>();        // version (skip)
            reader.Read(serverRand);
            int sessionLen = reader.Read<sbyte>();
            reader.AdvanceReadPosition(sessionLen);
            reader.Read<short>(); // cur_cipher
            reader.Read<sbyte>();
            if (!crypto.UpdateServerInfo())
            {
#if DEBUG
                Logger.Debug("Failed to update server info");
#endif
                return false;
            }

            if (reader.GetReadPosition() >= reader.GetSize())
            {
#if DEBUG
                Logger.Debug("ServerHello has no extensions - not TLS 1.3 (supported_versions is mandatory there)");
#endif
                return false;
            }

            int extSize = ByteOrder.Swap16((ushort)reader.Read<short>());
            int extStart = reader.GetReadPosition();
            int tlsVer = 0;
            var pubkey = new TlsBuffer();
            var eccgroup = TlsCipher.EccGroup.None;
            while (reader.GetReadPosition() < extStart + extSize)
            {
                int type = ByteOrder.Swap16((ushort)reader.Read<short>());
                if (type == EXT_SUPPORTED_VERSION)
                {
                    reader.Read<short>();
                    tlsVer = ByteOrder.Swap16((ushort)reader.Read<short>());
                }
                else if (type == EXT_KEY_SHARE)
                {
                    int size = ByteOrder.Swap16((ushort)reader.Read<short>());
                    eccgroup = (TlsCipher.EccGroup)ByteOrder.Swap16((ushort)reader.Read<short>());
                    if (size > 4)
                    {
                        pubkey.SetSize(ByteOrder.Swap16((ushort)reader.Read<short>()));
                        reader.Read(pubkey.GetBuffer(), 0, pubkey.GetSize());
                    }
                }
                else
                {
                    // Skip unknown extensions
                    int extLen = ByteOrder.Swap16((ushort)reader.Read<short>());
                    reader.AdvanceReadPosition(extLen);
                }
            }

            if (tlsVer != TLS1_3 || pubkey.GetSize() <= 0 || eccgroup == TlsCipher.EccGroup.None)
            {
#if DEBUG
                Logger.Debug("Server did not negotiate TLS 1.3 with a key share, tlsVer: {0}, pubkey.size: {1}, eccgroup: {2}",
                    tlsVer, pubkey.GetSize(), (int)eccgroup);
#endif
                return false;
            }

            if (!crypto.ComputeKey(eccgroup, pubkey.GetBuffer(), 0, pubkey.GetSize(), null))
            {
#if DEBUG
                Logger.Debug("Failed to compute TLS 1.3 key, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
#endif
                return false;
            }
            crypto.SetEncoding(true);
#if DEBUG
            Logger.Debug("ServerHello processed successfully, ECC group: {0}, public key size: {1} bytes", (int)eccgroup, pubkey.GetSize());
#endif
            return true;
        }

        private bool VerifyFinished(TlsBuffer reader)
        {
            int serverFinishedSize = (int)reader.ReadU24BE();
            if (serverFinishedSize < 0 || serverFinishedSize > reader.GetSize() - reader.GetReadPosition())
                return false;
#if DEBUG
            Logger.Debug("Verifying Finished, size: {0} bytes", serverFinishedSize);
#endif
            var verify = new TlsBuffer();
            if (!crypto.ComputeVerify(verify, serverFinishedSize, 1))
                return false;

            var expected = verify.GetBuffer();
            byte[] actual = reader.GetBuffer();
            int actualOffset = reader.GetStartPos() + reader.GetReadPosition();
            for (int i = 0; i < serverFinishedSize; i++)
            {
                if (expected[i] != actual[actualOffset + i])
                {
#if DEBUG
                    Logger.Debug("Finished verification failed, expected size: {0}, actual size: {1}", verify.GetSize(), serverFinishedSize);
#endif
                    return false;
                }
            }
#if DEBUG
            Logger.Debug("Finished verification succeeded");
#endif
            return true;
        }

        private bool OnServerFinished()
        {
#if DEBUG
            Logger.Debug("Processing Server Finished");
#endif
            var finishedHash = new byte[MAX_HASH_LEN];
            crypto.GetHash(finishedHash, 0, CIPHER_HASH_SIZE);
            if (!SendChangeCipherSpec())
            {
#if DEBUG
                Logger.Debug("Failed to send Change Cipher Spec");
#endif
                return false;
            }
            if (!SendClientFinished())
            {
#if DEBUG
                Logger.Debug("Failed to send Client Finished");
#endif
                return false;
            }
            crypto.ResetSequenceNumber();
            if (!crypto.ComputeKey(TlsCipher.EccGroup.None, null, 0, 0, finishedHash))
            {
#if DEBUG
                Logger.Debug("Failed to compute TLS 1.3 application key");
#endif
                return false;
            }

#if DEBUG
            Logger.Debug("Server Finished processed successfully");
#endif
            return true;
        }

        private bool OnPacket(int packetType, int version, TlsBuffer TlsReader)
        {
            if (packetType != CONTENT_CHANGECIPHERSPEC && packetType != CONTENT_ALERT)
            {
                if (!crypto.Decode(TlsReader, version))
                {
#if DEBUG
                    Logger.Debug("Failed to Decode packet, type: {0}, version: {1}", packetType, version);
#endif
                    return false;
                }
                if (crypto.GetEncoding() && TlsReader.GetSize() > 0)
                {
                    // The encrypted record's last byte is the real content type
                    packetType = TlsReader.GetBuffer()[TlsReader.GetStartPos() + TlsReader.GetSize() - 1];
                    TlsReader.SetSize(TlsReader.GetSize() - 1);
                }
            }

            while (TlsReader.GetReadPosition() < TlsReader.GetSize())
            {
                int segSize;
                if (packetType == CONTENT_HANDSHAKE)
                {
                    int remaining = TlsReader.GetSize() - TlsReader.GetReadPosition();
                    if (remaining < 4)
                        return false;
                    byte[] seg = TlsReader.GetBuffer();
                    int segOff = TlsReader.GetStartPos() + TlsReader.GetReadPosition();
                    segSize = 4 + (((int)seg[segOff + 1] << 16) | ((int)seg[segOff + 2] << 8) | (int)seg[segOff + 3]);
                    if (segSize > remaining)
                        return false;
                }
                else
                {
                    segSize = TlsReader.GetSize();
                }
                var readerSig = new TlsBuffer(TlsReader.GetBuffer(), TlsReader.GetStartPos() + TlsReader.GetReadPosition(), segSize);

                if (stateIndex < HandshakeSequence.Length && packetType != CONTENT_ALERT)
                {
                    if (HandshakeSequence[stateIndex].ContentType != packetType || HandshakeSequence[stateIndex].HandshakeType != readerSig.GetBuffer()[0])
                    {
#if DEBUG
                        Logger.Debug("State sequence mismatch, expected type: {0}, expected handshake type: {1}, actual type: {2}, actual handshake type: {3}",
                          HandshakeSequence[stateIndex].ContentType, HandshakeSequence[stateIndex].HandshakeType, packetType, readerSig.GetBuffer()[0]);
#endif
                        return false;
                    }
                    stateIndex++;
                }

                if (packetType == CONTENT_HANDSHAKE)
                {
                    if (readerSig.GetSize() > 0 && readerSig.GetBuffer()[0] != MSG_FINISHED)
                        crypto.UpdateHash(readerSig.GetBuffer(), 0, readerSig.GetSize());
                    int handshakeType = readerSig.Read<sbyte>();
                    if (handshakeType == MSG_SERVER_HELLO)
                    {
                        if (!OnServerHello(readerSig))
                        {
#if DEBUG
                            Logger.Debug("Failed to process ServerHello");
#endif
                            Close();
                            return false;
                        }
                    }
                    else if (handshakeType == MSG_CERTIFICATE || handshakeType == MSG_CERTIFICATE_VERIFY
                        || handshakeType == MSG_ENCRYPTED_EXTENSIONS)
                    {
                        // Verified by the state sequence; contents not inspected
                    }
                    else if (handshakeType == MSG_FINISHED)
                    {
                        if (!VerifyFinished(readerSig))
                        {
#if DEBUG
                            Logger.Debug("Failed to verify Finished");
#endif
                            return false;
                        }
                        crypto.UpdateHash(readerSig.GetBuffer(), 0, readerSig.GetSize());
                        if (!OnServerFinished())
                        {
#if DEBUG
                            Logger.Debug("Failed to process Server Finished");
#endif
                            return false;
                        }
                    }
                }
                else if (packetType == CONTENT_ALERT)
                {
                    if (readerSig.GetSize() >= 2)
                    {
                        int level = readerSig.Read<sbyte>();
                        int code = readerSig.Read<sbyte>();
#if DEBUG
                        Logger.Error("TLS Alert received, level: {0}, code: {1}", level, code);
#endif
                        return false;
                    }
                }
                else if (packetType == TlsCipher.CONTENT_APPLICATION_DATA)
                {
                    channelBuffer.Append(readerSig.GetBuffer(), 0, readerSig.GetSize());
                }
                TlsReader.AdvanceReadPosition(segSize);
            }

            return true;
        }

        private bool ProcessReceive()
        {
            if (!recvBuffer.CheckSize(4096 * 4))
                return false;

            int n = context.Read(readStaging, readTimeoutMs);
            if (n <= 0)
            {
#if DEBUG
                Logger.Debug("Socket read failed or closed, n: {0}", n);
#endif
                Close();
                return false;
            }
            recvBuffer.Append(readStaging, 0, n);

            int baseOff = recvBuffer.GetStartPos();
            int total = recvBuffer.GetSize();
            byte[] raw = recvBuffer.GetBuffer();
            int cur = 0; // cursor relative to the live region

            while (total - cur >= 5)
            {
                int headerStart = cur;

                int contentType = raw[baseOff + cur];
                // Native (little-endian) byte order — matches OnPacket's version handling
                int version = raw[baseOff + cur + 1] | (raw[baseOff + cur + 2] << 8);
                int packetSize = (raw[baseOff + cur + 3] << 8) | raw[baseOff + cur + 4];
                cur += 5;

                if (total - cur < packetSize)
                {
                    cur = headerStart;
                    break;
                }

                var packet = new TlsBuffer(raw, baseOff + cur, packetSize);

                if (!OnPacket(contentType, version, packet))
                {
#if DEBUG
                    Logger.Debug("Failed to process packet, current index: {0}, packet size: {1}", headerStart, packetSize);
#endif
                    Stop();
                    return false;
                }

                cur += packetSize;
            }

            recvBuffer.Consume(cur);
            return true;
        }

        // Read data from the channel buffer into output. Returns bytes read, or -1.
        private int ReadChannel(byte[] output, int offset, int count)
        {
            int movesize = Math.Min(count, channelBuffer.GetSize() - channelBytesRead);
            Array.Copy(channelBuffer.GetBuffer(), channelBuffer.GetStartPos() + channelBytesRead, output, offset, movesize);
            channelBytesRead += movesize;

            channelBuffer.Consume(channelBytesRead);
            channelBytesRead = 0;
            if (movesize == 0)
            {
#if DEBUG
                Logger.Error("recv channel size is 0, maybe error");
#endif
                return -1;
            }
            return movesize;
        }

        // Connect the socket and run the TLS 1.3 handshake to completion, each step waiting
        // no longer than this client's two timeouts. A wait that ran out has already
        // abandoned the socket; every failure closes what is left.
        public bool Open()
        {
#if DEBUG
            Logger.Debug("Opening TLS connection to host: {0}", host);
#endif

            crypto.Reset();

            if (context.Open(connectTimeoutMs) < 0)
            {
                Close();
                return false;
            }

            if (!SendClientHello(host))
            {
#if DEBUG
                Logger.Error("Failed to send TLS ClientHello to host {0}", host);
#endif
                Close();
                return false;
            }

            while (stateIndex < HandshakeSequence.Length)
            {
                if (!ProcessReceive())
                {
#if DEBUG
                    Logger.Error("TLS 1.3 handshake with host {0} failed", host);
#endif
                    return false;
                }
            }

            return true;
        }

        /// <summary>End the session but keep what it already delivered to the channel, for a
        /// read that went down after decrypting records: the caller takes those first. The
        /// owner's <see cref="Close"/> drops the rest.</summary>
        private void Stop()
        {
            stateIndex = 0;
            recvBuffer.Clear();
            sendBuffer.Clear();
            crypto.Destroy();
            context.Close();
        }

        public bool Close()
        {
            stateIndex = 0;
            channelBytesRead = 0;

            recvBuffer.Clear();
            channelBuffer.Clear();
            sendBuffer.Clear();
            crypto.Destroy();

            context.Close();
            return true;
        }

        public int Write(byte[] buffer, int offset, int count)
        {
            if (stateIndex < HandshakeSequence.Length)
            {
#if DEBUG
                Logger.Debug("send error, state index is {0}", stateIndex);
#endif
                return -1;
            }

            for (int i = 0; i < count; )
            {
                int sendSize = Math.Min(count - i, 1024 * 16);
                sendBuffer.SetSize(sendSize);
                Array.Copy(buffer, offset + i, sendBuffer.GetBuffer(), 0, sendSize);
                if (!SendPacket(TlsCipher.CONTENT_APPLICATION_DATA, 0x303, sendBuffer))
                {
#if DEBUG
                    Logger.Debug("Failed to send packet, size: {0} bytes", sendSize);
#endif
                    return -1;
                }

                i += sendSize;
            }

            return count;
        }

        public int Read(byte[] buffer, int offset, int count)
        {
            if (channelBuffer.GetSize() <= channelBytesRead)
            {
                if (stateIndex < HandshakeSequence.Length)
                {
#if DEBUG
                    Logger.Debug("recv error, state index is {0}", stateIndex);
#endif
                    return -1;
                }
                while (channelBuffer.GetSize() <= channelBytesRead)
                {
                    if (!ProcessReceive())
                    {
                        // Down - the peer's alert, its end of the stream, a wait that ran out.
                        // One read can carry the records before that ending together with it:
                        // what they decrypted to still belongs to the caller.
                        if (channelBuffer.GetSize() <= channelBytesRead)
                        {
#if DEBUG
                            Logger.Debug("recv error, maybe close socket");
#endif
                            return -1;
                        }
                        break;
                    }
                }
            }

            return ReadChannel(buffer, offset, count);
        }

        // --- IByteChannel bridge: the blocking int contract mapped onto NetError.
        // The caller's timeoutMs is not the bound here: every read waits this client's
        // own read timeout (the dial's, until UseDefaultTimeouts, then the socket layer's
        // default - an established session parks in Read until the peer speaks). A read
        // that ran out has abandoned the socket and answers TransportFailed. ---

        NetError IByteChannel.Read(byte[] buffer, int offset, int count, int timeoutMs, out int read)
        {
            read = 0;
            int got = Read(buffer, offset, count);
            if (got < 0) return NetError.TransportFailed;
            read = got;
            return NetError.Ok;
        }

        NetError IByteChannel.Write(byte[] buffer, int offset, int count, int timeoutMs)
        {
            int sent = Write(buffer, offset, count);
            return sent == count ? NetError.Ok : NetError.TransportFailed;
        }

        void IByteChannel.Close()
        {
            Close();
        }
    }
}
