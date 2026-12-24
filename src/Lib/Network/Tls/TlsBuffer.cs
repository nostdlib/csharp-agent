using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    public class TlsBuffer
    {
        private byte[] buffer;
        private int capacity;
        private int size;
        private int readPos;
        private bool ownsMemory;
        private int startPos;

        public TlsBuffer()
        {
            this.buffer = null;
            this.capacity = 0;
            this.size = 0;
            this.readPos = 0;
            this.ownsMemory = true;
            this.startPos = 0;
        }

        public TlsBuffer(byte[] buffer)
        {
            this.buffer = buffer;
            this.capacity = buffer.Length;
            this.size = buffer.Length;
            this.readPos = 0;
            this.ownsMemory = false;
            this.startPos = 0;
        }

        public TlsBuffer(byte[] source, int offset, int count)
        {
            this.buffer = new byte[count];
            Array.Copy(source, offset, this.buffer, 0, count);
            this.capacity = count;
            this.size = count;
            this.readPos = 0;
            this.ownsMemory = false;
            this.startPos = 0;
        }

        public int Append(byte[] data)
        {
            return Append(data, 0, data.Length);
        }

        public int Append(byte[] data, int offset, int count)
        {
            if (!CheckSize(count))
                return -1;

            Array.Copy(data, offset, buffer, size, count);
            size += count;
            return size - count - startPos;
        }

        public int Append<T>(T value) where T : struct
        {
            int valueSize = Marshal.SizeOf(typeof(T));

            if (!CheckSize(valueSize))
                return -1;

            IntPtr mem = Marshal.AllocHGlobal(valueSize);
            try
            {
                Marshal.StructureToPtr(value, mem, false);
                Marshal.Copy(mem, buffer, size, valueSize);
            }
            finally
            {
                Marshal.FreeHGlobal(mem);
            }

            size += valueSize;

            return size - valueSize - startPos;
        }

        public int AppendSize(int count)
        {
            if (!CheckSize(count))
                return -1;

            size += count;

            return size - count - startPos;
        }

        public void SetSize(int newSize)
        {
            startPos = 0;
            readPos = 0;
            size = 0;
            if (!CheckSize(newSize))
            {
#if DEBUG
                Logger.Debug("Failed to set buffer size to {0}", newSize);
#endif
                return;
            }
            size = newSize;
        }

        public void Clear()
        {
            buffer = null;
            size = 0;
            capacity = 0;
            readPos = 0;
            startPos = 0;
        }

        public bool CheckSize(int appendSize)
        {
            if (size + appendSize <= capacity)
            {
#if DEBUG
                Logger.Debug("Buffer size is sufficient: {0} + {1} <= {2}", size, appendSize, capacity);
#endif
                return true;
            }

            if (!ownsMemory)
                return false;

            if ((size - startPos) + appendSize <= capacity)
            {
                if (startPos == 0)
                    return true;
                int dead = startPos;
                int live = size - dead;
                
                if (live > 0)
                    Array.Copy(buffer, dead, buffer, 0, live);
                size = live;
                startPos = 0;
                return true;
            }

            uint liveNeed = (uint)(size - startPos) + (uint)appendSize;
            uint newLen = liveNeed * 4;
            if (newLen < 256)
                newLen = 256;
            if (newLen < liveNeed)
                newLen = liveNeed; 

            byte[] grown = new byte[newLen];
            // A buffer that owns nothing yet (fresh, or cleared) carries no live bytes to carry
            // over; Array.Copy would throw on the null source.
            if (buffer != null)
                Array.Copy(buffer, startPos, grown, 0, size - startPos);

#if DEBUG
            Logger.Debug("Resizing buffer from {0} to {1} bytes", capacity, newLen);
#endif

            buffer = grown;
            capacity = (int)newLen;

            size -= startPos;
            startPos = 0;
            ownsMemory = true;
            return true;
        }

        public T Read<T>() where T : struct
        {
            int valueSize = Marshal.SizeOf(typeof(T));

            if (readPos + valueSize > size - startPos)
            {
                readPos = size - startPos;
                return default(T);
            }

            T value;
            IntPtr mem = Marshal.AllocHGlobal(valueSize);
            try
            {
                Marshal.Copy(buffer, startPos + readPos, mem, valueSize);
                value = (T)Marshal.PtrToStructure(mem, typeof(T));
            }
            finally
            {
                Marshal.FreeHGlobal(mem);
            }

            readPos += valueSize;
            return value;
        }

        public void Read(byte[] buf)
        {
            Read(buf, 0, buf.Length);
        }

        public void Read(byte[] buf, int offset, int count)
        {
            int available = (size - startPos) - readPos;

            if (count > available)
                count = available;
            if (count > 0)
                Array.Copy(buffer, startPos + readPos, buf, offset, count);
            readPos += count;
        }

        public uint ReadU24BE()
        {
            if (readPos + 3 > size - startPos)
            {
                readPos = size - startPos;
                return 0;
            }
            uint value = (uint)(buffer[startPos + readPos] << 16 |
                                buffer[startPos + readPos + 1] << 8 |
                                buffer[startPos + readPos + 2]);
            readPos += 3;
            return value;
        }

        public void Consume(int bytes)
        {
            if (bytes <= 0)
                return;

            if (bytes >= size - startPos)
            {
                size = 0;
                startPos = 0;
                readPos = 0;
                return;
            }
            startPos += bytes;

            readPos = 0;
            if (startPos > (capacity >> 1))
                Compact();
        }

        private void Compact()
        {
            if (startPos == 0)
                return;
            int dead = startPos;
            int live = size - dead;

            if (live > 0)
                Array.Copy(buffer, dead, buffer, 0, live);
            size = live;
            startPos = 0;
        }

        public int GetSize() { return size - startPos; }

        public byte[] GetBuffer() { return buffer; }
        public int GetStartPos() { return startPos; }
        public int GetReadPosition() { return readPos; }
        public void AdvanceReadPosition(int sz) { readPos += sz; }
        public void ResetReadPos() { readPos = 0; }
    }
}
