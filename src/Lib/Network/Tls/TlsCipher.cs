using System;

namespace CSharpAgent
{
    public class TlsCipher
    {
        public const int ECC_COUNT = 2;
        private const int RAND_SIZE = 32;
        private const int MAX_HASH_LEN = 64;
        private const int MAX_PUBKEY_SIZE = 2048;
        private const int MAX_KEY_SIZE = 32;
        private const int MAX_IV_SIZE = 12;
        private const int CIPHER_KEY_SIZE = 32;
        private const int CIPHER_HASH_SIZE = 32;
        public const byte CONTENT_APPLICATION_DATA = 0x17;

        public enum EccGroup
        {
            None = 0,      
            Secp256R1 = 0x0017,
            Secp384R1 = 0x0018 
        }

        // TLS 1.3 HKDF labels (RFC 8446 section 7.1)
        private static readonly byte[] ServerKeyApp = StringUtility.Ascii("s ap traffic");
        private static readonly byte[] ServerKeyHs = StringUtility.Ascii("s hs traffic");
        private static readonly byte[] ClientKeyApp = StringUtility.Ascii("c ap traffic");
        private static readonly byte[] ClientKeyHs = StringUtility.Ascii("c hs traffic");
        private static readonly byte[] DerivedLabel = StringUtility.Ascii("derived");
        private static readonly byte[] KeyLabel = StringUtility.Ascii("key");
        private static readonly byte[] IvLabel = StringUtility.Ascii("iv");
        private static readonly byte[] FinishedLabel = StringUtility.Ascii("finished");

        private int cipherCount;              // Number of supported ciphers
        private ulong clientSeqNum;            // Client sequence number
        private ulong serverSeqNum;            // Server sequence number
        private readonly Ecc[] privateEccKeys = new Ecc[ECC_COUNT]; // Private ECC keys
        private readonly TlsBuffer publicKey = new TlsBuffer();    // Public key buffer
        private readonly TlsBuffer decodeBuffer = new TlsBuffer(); // Buffer for decoded data
        private readonly TlsHash handshakeHash = new TlsHash();    // Hash for handshake
        private readonly byte[] clientRandom = new byte[RAND_SIZE];    // data12.clientRandom
        private readonly byte[] mainSecret = new byte[MAX_HASH_LEN];      // data13.mainSecret
        private readonly byte[] handshakeSecret = new byte[MAX_HASH_LEN]; // data13.handshakeSecret
        private readonly byte[] pseudoRandomKey = new byte[MAX_HASH_LEN]; // data13.pseudoRandomKey
        private int cipherIndex;               // Current cipher index
        private readonly Chacha20Encoder chacha20Context = new Chacha20Encoder(); // ChaCha20 encoder context
        private bool isEncoding;               // Encoding status

        // Constructor — trivial, call Reset() before use
        public TlsCipher()
        {
            cipherCount = 0;
            clientSeqNum = 0;
            serverSeqNum = 0;
            cipherIndex = -1;
            isEncoding = false;
        }

        public void Destroy()
        {
            Reset();
        }

        // Reset function
        public void Reset()
        {
            for (var i = 0; i < ECC_COUNT; i++)
            {
                if (privateEccKeys[i] != null)
                {
#if DEBUG
                    Logger.Debug("Dropping ECC key at index {0}", i);
#endif
                    privateEccKeys[i] = null;
                }
            }
            publicKey.Clear();
            decodeBuffer.Clear();
#if DEBUG
            Logger.Debug("Resetting tls_cipher structure");
#endif
            Array.Clear(clientRandom, 0, clientRandom.Length);
            Array.Clear(mainSecret, 0, mainSecret.Length);
            Array.Clear(handshakeSecret, 0, handshakeSecret.Length);
            Array.Clear(pseudoRandomKey, 0, pseudoRandomKey.Length);
            SetCipherCount(1);
            clientSeqNum = 0;
            serverSeqNum = 0;
            handshakeHash.Reset();
            cipherIndex = -1;
            isEncoding = false;
        }

        public byte[] CreateClientRand()
        {
            var random = new Random();

#if DEBUG
            Logger.Debug("Creating client random data for cipher");
#endif
            for (var i = 0; i < clientRandom.Length; i++)
                clientRandom[i] = (byte)(random.Get() & 0xff);
#if DEBUG
            Logger.Debug("Client random data created");
#endif
            return clientRandom;
        }

        // Function to update server information (PIA returns Result Ok unconditionally)
        public bool UpdateServerInfo()
        {
            cipherIndex = 0;
            return true;
        }

        // Function to get and update the current handshake hash
        public void GetHash(byte[] output, int offset, int count)
        {
            handshakeHash.GetHash(output, offset, count);
        }

        public void UpdateHash(byte[] input, int offset, int count)
        {
            handshakeHash.Append(input, offset, count);
        }

        // Compute the public key for the specified ECC index and store it in the
        // provided output buffer
        public bool ComputePublicKey(int eccIndex, TlsBuffer outBuffer)
        {
            if (eccIndex < 0 || eccIndex >= ECC_COUNT)
                return false;

            // Allocate ECC key if it doesn't exist
            if (privateEccKeys[eccIndex] == null)
            {
#if DEBUG
                Logger.Debug("Allocating private ECC key at index {0}", eccIndex);
#endif
                var key = new Ecc();
                var eccSizeList = new int[] { 32, 48 };
                // Initialize the ECC key and validate initialization
                if (!key.Initialize(eccSizeList[eccIndex]))
                {
#if DEBUG
                    Logger.Debug("Failed to initialize ECC key at index {0}", eccIndex);
#endif
                    return false;
                }
                privateEccKeys[eccIndex] = key;
            }

            if (!outBuffer.CheckSize(MAX_PUBKEY_SIZE))
                return false;

            // Export the public key and validate export
            int written = privateEccKeys[eccIndex].ExportPublicKey(outBuffer.GetBuffer(), outBuffer.GetSize(), MAX_PUBKEY_SIZE);
            if (written < 0)
                return false;
            outBuffer.SetSize(outBuffer.GetSize() + written);

            return true;
        }

        // Compute the pre-master key using the specified ECC group and server key,
        // and store it in the provided output buffer
        public bool ComputePreKey(EccGroup ecc, byte[] serverKey, int serverKeyOffset, int serverKeyLength, TlsBuffer premasterKey)
        {
            int eccIndex;
            int eccSize;

            // Replace loop with two if statements
            if (ecc == EccGroup.Secp256R1)
            {
                eccSize = 32;
                eccIndex = 0;
            }
            else if (ecc == EccGroup.Secp384R1)
            {
                eccSize = 48;
                eccIndex = 1;
            }
            else
            {
                return false;
            }

            // Compute the public key for the specified ECC group and validate computation
            if (!ComputePublicKey(eccIndex, publicKey))
            {
#if DEBUG
                Logger.Debug("Failed to compute public key for ECC group {0}", (int)ecc);
#endif
                return false;
            }

            premasterKey.SetSize(eccSize);

            // Compute shared secret using the server's public key and validate computation
            if (privateEccKeys[eccIndex].ComputeSharedSecret(serverKey, serverKeyOffset, serverKeyLength, premasterKey.GetBuffer(), 0) < 0)
            {
#if DEBUG
                Logger.Debug("Failed to compute shared secret for ECC group {0}", (int)ecc);
#endif
                return false;
            }

            return true;
        }

        // Compute the TLS key using the specified ECC group and server key
        public bool ComputeKey(EccGroup ecc, byte[] serverKey, int serverKeyOffset, int serverKeyLength, byte[] finishedHash)
        {
            if (cipherIndex == -1)
            {
#if DEBUG
                Logger.Debug("Cipher index is -1, cannot compute TLS key");
#endif
                return false;
            }
#if DEBUG
            Logger.Debug("Computing TLS key for ECC group: {0}", (int)ecc);
#endif

            int keyLen = CIPHER_KEY_SIZE;
            int hashLen = CIPHER_HASH_SIZE;

            var hash = new byte[MAX_HASH_LEN];
            var earlysecret = new byte[MAX_HASH_LEN];
            var salt = new byte[MAX_HASH_LEN];
            var localKeyBuffer = new byte[MAX_KEY_SIZE];
            var remoteKeyBuffer = new byte[MAX_KEY_SIZE];
            var localIvBuffer = new byte[MAX_IV_SIZE];
            var remoteIvBuffer = new byte[MAX_IV_SIZE];
            byte[] serverKeyLabel = ecc == EccGroup.None ? ServerKeyApp : ServerKeyHs;
            byte[] clientKeyLabel = ecc == EccGroup.None ? ClientKeyApp : ClientKeyHs;

            var hash2 = new TlsHash();
            hash2.GetHash(hash, 0, hashLen); // hash of the empty message
            Array.Clear(earlysecret, 0, earlysecret.Length);

            // For ECC_NONE, the pre-master key is all zeros and the client/server
            // random values are not used in key computation
            if (ecc == EccGroup.None)
            {
#if DEBUG
                Logger.Debug("Using ECC_NONE for TLS key computation");
#endif

                TlsHkdf.ExpandLabel(salt, 0, hashLen, pseudoRandomKey, 0, hashLen, DerivedLabel, hash, 0, hashLen);
                TlsHkdf.Extract(pseudoRandomKey, 0, hashLen, salt, 0, hashLen, earlysecret, 0, hashLen);

                if (finishedHash != null)
                {
#if DEBUG
                    Logger.Debug("Using finished hash for TLS key computation with size: {0} bytes", finishedHash.Length);
#endif
                    Array.Copy(finishedHash, 0, hash, 0, hashLen);
                }
            }
            else
            {
                var premasterKey = new TlsBuffer();
                if (!ComputePreKey(ecc, serverKey, serverKeyOffset, serverKeyLength, premasterKey))
                {
#if DEBUG
                    Logger.Debug("Failed to compute pre-master key for ECC group {0}", (int)ecc);
#endif
                    Array.Clear(hash, 0, hash.Length);
                    Array.Clear(earlysecret, 0, earlysecret.Length);
                    return false;
                }
#if DEBUG
                Logger.Debug("Computed pre-master key for ECC group {0}, size: {1} bytes", (int)ecc, premasterKey.GetSize());
#endif

                // RFC 8446 7.1: the initial Extract uses a salt of HashLen zero bytes
                var zeroSalt = new byte[MAX_HASH_LEN];

                TlsHkdf.Extract(pseudoRandomKey, 0, hashLen, zeroSalt, 0, hashLen, earlysecret, 0, hashLen);
                TlsHkdf.ExpandLabel(salt, 0, hashLen, pseudoRandomKey, 0, hashLen, DerivedLabel, hash, 0, hashLen);
                TlsHkdf.Extract(pseudoRandomKey, 0, hashLen, salt, 0, hashLen, premasterKey.GetBuffer(), 0, premasterKey.GetSize());

                GetHash(hash, 0, CIPHER_HASH_SIZE);
            }

            TlsHkdf.ExpandLabel(handshakeSecret, 0, hashLen, pseudoRandomKey, 0, hashLen, clientKeyLabel, hash, 0, hashLen);

            TlsHkdf.ExpandLabel(localKeyBuffer, 0, keyLen, handshakeSecret, 0, hashLen, KeyLabel, null, 0, 0);
            TlsHkdf.ExpandLabel(localIvBuffer, 0, chacha20Context.GetIvLength(), handshakeSecret, 0, hashLen, IvLabel, null, 0, 0);

            TlsHkdf.ExpandLabel(mainSecret, 0, hashLen, pseudoRandomKey, 0, hashLen, serverKeyLabel, hash, 0, hashLen);

            TlsHkdf.ExpandLabel(remoteKeyBuffer, 0, keyLen, mainSecret, 0, hashLen, KeyLabel, null, 0, 0);
            TlsHkdf.ExpandLabel(remoteIvBuffer, 0, chacha20Context.GetIvLength(), mainSecret, 0, hashLen, IvLabel, null, 0, 0);

            var initResult = chacha20Context.Initialize(localKeyBuffer, remoteKeyBuffer, localIvBuffer, remoteIvBuffer);

            Array.Clear(hash, 0, hash.Length);
            Array.Clear(earlysecret, 0, earlysecret.Length);
            Array.Clear(salt, 0, salt.Length);
            Array.Clear(localKeyBuffer, 0, localKeyBuffer.Length);
            Array.Clear(remoteKeyBuffer, 0, remoteKeyBuffer.Length);
            Array.Clear(localIvBuffer, 0, localIvBuffer.Length);
            Array.Clear(remoteIvBuffer, 0, remoteIvBuffer.Length);

            if (!initResult)
            {
#if DEBUG
                Logger.Debug("Failed to initialize encoder");
#endif
                return false;
            }

#if DEBUG
            Logger.Debug("Encoder initialized successfully");
#endif
            return true;
        }

        // Compute the verify data for the TLS handshake and store it in the
        // provided output buffer
        public bool ComputeVerify(TlsBuffer outBuffer, int verifySize, int localOrRemote)
        {
            if (cipherIndex == -1)
            {
#if DEBUG
                Logger.Debug("tls_cipher_compute_verify: cipher_index is -1, cannot compute verify data");
#endif
                return false;
            }
            var hash = new byte[MAX_HASH_LEN];
            int hashLen = CIPHER_HASH_SIZE;
#if DEBUG
            Logger.Debug("tls_cipher_compute_verify: Getting handshake hash, hash_len = {0}", hashLen);
#endif

            GetHash(hash, 0, hashLen);

            var finishedKey = new byte[MAX_HASH_LEN];
            if (localOrRemote != 0)
            {
#if DEBUG
                Logger.Debug("tls_cipher_compute_verify: Using server finished key");
#endif
                TlsHkdf.ExpandLabel(finishedKey, 0, hashLen, mainSecret, 0, hashLen, FinishedLabel, null, 0, 0);
            }
            else
            {
#if DEBUG
                Logger.Debug("tls_cipher_compute_verify: Using client finished key");
#endif
                TlsHkdf.ExpandLabel(finishedKey, 0, hashLen, handshakeSecret, 0, hashLen, FinishedLabel, null, 0, 0);
            }
            // Set size and validate
            outBuffer.SetSize(verifySize);
#if DEBUG
            Logger.Debug("tls_cipher_compute_verify: Calculating HMAC for verify, verify_size={0}", verifySize);
#endif
            var hmac = new HmacSha256();

            // Initialize HMAC with the finished key and validate initialization and update with the handshake hash
            hmac.Init(finishedKey, 0, hashLen);
            hmac.Update(hash, 0, hashLen);

            hmac.Final(outBuffer.GetBuffer(), 0, outBuffer.GetSize());

            Array.Clear(hash, 0, hash.Length);
            Array.Clear(finishedKey, 0, finishedKey.Length);

#if DEBUG
            Logger.Debug("tls_cipher_compute_verify: Finished verify computation");
#endif
            return true;
        }

        // Encode a TLS record using the ChaCha20 encoder and append it to the
        // send buffer
        public void Encode(TlsBuffer sendbuf, byte[] packet, int packetOffset, int packetLength, bool keepOriginal)
        {
            if (!isEncoding || keepOriginal)
            {
#if DEBUG
                Logger.Debug("Encoding not enabled or encoder is null, appending packet directly to sendbuf");
#endif
                sendbuf.Append(packet, packetOffset, packetLength);
                return;
            }
#if DEBUG
            Logger.Debug("Encoding packet with size: {0} bytes", packetLength);
#endif

            var aad = new byte[13];

            aad[0] = CONTENT_APPLICATION_DATA;
            aad[1] = sendbuf.GetBuffer()[1];
            aad[2] = sendbuf.GetBuffer()[2];
            // PIA stores the byte-swapped size/seq with a little-endian memcpy,
            // which nets out to writing the raw values big-endian — do that directly.
            ushort encSize = ByteOrder.Swap16((ushort)Chacha20Encoder.ComputeSize(packetLength, CipherDirection.Encode));

            aad[3] = (byte)encSize;
            aad[4] = (byte)(encSize >> 8);

            ulong clientSeq = ByteOrder.Swap64(clientSeqNum++);

            for (int i = 0; i < 8; i++)
            {
                aad[5 + i] = (byte)(clientSeq >> (i * 8));
            }
            
            chacha20Context.Encode(sendbuf, packet, packetOffset, packetLength, aad);
        }

        // Decode a TLS record using the ChaCha20 encoder and store the result in
        // the provided buffer
        public bool Decode(TlsBuffer inout, int version)
        {
            if (!isEncoding)
            {
#if DEBUG
                Logger.Debug("Encoding not enabled or encoder is null, cannot Decode packet");
#endif
                return true;
            }
            // Initialize AAD with content type and version
            var aad = new byte[13];

            aad[0] = CONTENT_APPLICATION_DATA;
            ushort swappedVersion = ByteOrder.Swap16((ushort)version);
            aad[1] = (byte)(swappedVersion >> 8);
            aad[2] = (byte)(swappedVersion & 0xff);
            ushort decSize = ByteOrder.Swap16((ushort)inout.GetSize());
            aad[3] = (byte)(decSize & 0xff);
            aad[4] = (byte)(decSize >> 8);
            ulong serverSeq = serverSeqNum++;
            aad[5] = (byte)(serverSeq >> 56);
            aad[6] = (byte)(serverSeq >> 48);
            aad[7] = (byte)(serverSeq >> 40);
            aad[8] = (byte)(serverSeq >> 32);
            aad[9] = (byte)(serverSeq >> 24);
            aad[10] = (byte)(serverSeq >> 16);
            aad[11] = (byte)(serverSeq >> 8);
            aad[12] = (byte)serverSeq;

            if (!chacha20Context.Decode(inout, decodeBuffer, aad))
            {
#if DEBUG
                Logger.Error("Decoding failed, returning error");
#endif
                return false;
            }
            inout.SetSize(decodeBuffer.GetSize());
            Array.Copy(decodeBuffer.GetBuffer(), 0, inout.GetBuffer(), 0, decodeBuffer.GetSize());
            inout.ResetReadPos();

            return true;
        }

        public void SetEncoding(bool encoding)
        {
            isEncoding = encoding;
        }

        // Function to reset sequence numbers
        public void ResetSequenceNumber()
        {
            clientSeqNum = 0;
            serverSeqNum = 0;
        }

        // Accessor functions
        public bool GetEncoding() { return isEncoding; }
        public int GetCipherCount() { return cipherCount; }
        public void SetCipherCount(int count) { cipherCount = count; }
    }
}
