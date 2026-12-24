using System;

namespace CSharpAgent
{
    internal enum CipherDirection
    {
        Encode,
        Decode
    }

    internal sealed class Chacha20Encoder
    {
        private const int TLS_RECORD_HEADER_SIZE = 5; 

        private readonly ChaCha20Poly1305 remoteCipher = new ChaCha20Poly1305();
        private readonly ChaCha20Poly1305 localCipher = new ChaCha20Poly1305();
        private int ivLength;
        private readonly byte[] remoteNonce = new byte[ChaCha20Poly1305.IV_LENGTH];
        private readonly byte[] localNonce = new byte[ChaCha20Poly1305.IV_LENGTH];
        private bool initialized;

        internal Chacha20Encoder()
        {
            ivLength = ChaCha20Poly1305.IV_LENGTH;
            initialized = false;
        }

        internal bool Initialize(byte[] localKey, byte[] remoteKey, byte[] localIv, byte[] remoteIv)
        {
            var counter = new byte[4] { 1, 0, 0, 0 };
            ivLength = ChaCha20Poly1305.IV_LENGTH;
#if DEBUG
            Logger.Debug("Initializing ChaCha20 encoder with key length: {0} bits", localKey.Length * 8);
#endif
            if (!localCipher.KeySetup(localKey, 0, Poly1305.KEYLEN))
                return false;

            if (!remoteCipher.KeySetup(remoteKey, 0, Poly1305.KEYLEN))
                return false;

            localCipher.IVSetup96BitNonce(localIv, 0, counter, 0);
            Array.Copy(localIv, 0, localNonce, 0, localNonce.Length);
            remoteCipher.IVSetup96BitNonce(remoteIv, 0, counter, 0);
            Array.Copy(remoteIv, 0, remoteNonce, 0, remoteNonce.Length);

            initialized = true;
            return true;
        }

        internal void Encode(TlsBuffer outBuf, byte[] packet, int packetOffset, int packetLength, byte[] aad)
        {
            int sequenceOffset = TLS_RECORD_HEADER_SIZE;

            var counter = new byte[4] { 1, 0, 0, 0 };
            
            if (outBuf.AppendSize(packetLength + Poly1305.TAGLEN) < 0)
            {
#if DEBUG
                Logger.Error("ChaCha20 Encode: output buffer growth failed for {0}-byte packet", (ulong)packetLength);
#endif
                return;
            }
            var polyKey = new byte[Poly1305.KEYLEN];
            localCipher.IVUpdate(localNonce, 0, aad, sequenceOffset, counter, 0);
            localCipher.Poly1305Key(polyKey, 0);
            localCipher.Poly1305Aead(
                packet, packetOffset, packetLength,
                aad, 0, TLS_RECORD_HEADER_SIZE,
                polyKey, 0,
                outBuf.GetBuffer(), outBuf.GetSize() - Poly1305.TAGLEN - packetLength);
            Array.Clear(polyKey, 0, polyKey.Length);
        }

        internal bool Decode(TlsBuffer inBuf, TlsBuffer outBuf, byte[] aad)
        {
            if (!outBuf.CheckSize(inBuf.GetSize()))
                return false;

            int sequenceOffset = TLS_RECORD_HEADER_SIZE;

            var counter = new byte[4] { 1, 0, 0, 0 };

            remoteCipher.IVUpdate(remoteNonce, 0, aad, sequenceOffset, counter, 0);

            var polyKey = new byte[Poly1305.KEYLEN];
            remoteCipher.Poly1305Key(polyKey, 0);

            int size = remoteCipher.Poly1305Decode(
                inBuf.GetBuffer(), 0, inBuf.GetSize(),
                aad, 0, TLS_RECORD_HEADER_SIZE,
                polyKey, 0,
                outBuf.GetBuffer(), 0);
            Array.Clear(polyKey, 0, polyKey.Length);
            if (size < 0)
            {
#if DEBUG
                Logger.Error("ChaCha20 Decode failed");
#endif
                return false;
            }
            outBuf.SetSize(size);
            return true;
        }

        internal static int ComputeSize(int size, CipherDirection direction)
        {
            return direction == CipherDirection.Decode ? size - Poly1305.TAGLEN : size + Poly1305.TAGLEN;
        }

        internal int GetIvLength()
        {
            return ivLength;
        }
    }
}
