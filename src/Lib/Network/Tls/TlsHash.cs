using System;

namespace CSharpAgent
{
    public class TlsHash
    {
        private TlsBuffer cache = new TlsBuffer();

        // Reset the hash cache
        public void Reset()
        {
            cache.Clear();
        }

        public void Append(byte[] buffer, int offset, int count)
        {
            cache.Append(buffer, offset, count);
        }

        // Get the hash value from the cache
        public void GetHash(byte[] output, int offset, int count)
        {
            var ctx = new SHA256();
            if (cache.GetSize() > 0)
                ctx.Update(cache.GetBuffer(), 0, cache.GetSize());
            ctx.Final(output, offset);
        }
    }
}
