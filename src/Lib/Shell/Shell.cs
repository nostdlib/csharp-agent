using System;

namespace CSharpAgent
{
    internal sealed class Shell
    {
        private readonly ShellProcess _shellProcess;

        private Shell(ShellProcess shellProcess)
        {
            _shellProcess = shellProcess;
        }

        internal static Shell Create()
        {
            var shellProcess = ShellProcess.Create();
            if (shellProcess == null)
                return null;
            return new Shell(shellProcess);
        }

        internal int Write(byte[] data, int offset, int count)
        {
            return _shellProcess.Write(data, offset, count);
        }

        internal int Read(byte[] buffer, int capacity)
        {
            var totalRead = 0;
            var scratch = new byte[capacity];

            while (totalRead < capacity - 1)
            {
                if (_shellProcess.Poll(totalRead == 0 ? 5000 : 100) <= 0)
                    break;

                var read = _shellProcess.Read(scratch, (capacity - 1) - totalRead);
                if (read <= 0)
                    return -1;

                var promptFound = false;
                for (var i = 0; i < read; i++)
                {
                    if (scratch[i] == (byte)ShellProcess.EndOfLineChar)
                    {
                        promptFound = true;
                        break;
                    }
                }

                Array.Copy(scratch, 0, buffer, totalRead, read);
                totalRead += read;
                if (promptFound)
                    break;
            }

            return totalRead;
        }

        internal void Close()
        {
            _shellProcess.Close();
        }
    }

    internal sealed class ShellManager
    {
        internal const int MaxStreams = 256;

        internal static readonly ShellManager Default = new ShellManager();

        private readonly Shell[] _shells = new Shell[MaxStreams];

        internal Shell Get(ulong shellId)
        {
            if (shellId >= MaxStreams)
                return null;
            return _shells[(int)shellId];
        }

        internal bool Open(out ulong shellId)
        {
            for (var i = 0; i < MaxStreams; i++)
            {
                if (_shells[i] != null)
                    continue;

                var shell = Shell.Create();
                if (shell == null)
                {
                    shellId = 0;
                    return false;
                }
                _shells[i] = shell;
                shellId = (ulong)i;
                return true;
            }
            shellId = 0;
            return false;
        }

        internal void Close(ulong shellId)
        {
            if (shellId >= MaxStreams)
                return;
            if (_shells[(int)shellId] != null)
            {
                _shells[(int)shellId].Close();
                _shells[(int)shellId] = null;
            }
        }
    }
}
