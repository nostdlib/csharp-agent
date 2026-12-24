using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class Socket
    {
        internal const uint IoctlAfdBind = (0x00000012 << 12) | (0 << 2) | 3;
        internal const uint IoctlAfdConnect = (0x00000012 << 12) | (1 << 2) | 3;
        internal const uint IoctlAfdRecv = (0x00000012 << 12) | (5 << 2) | 3;
        internal const uint IoctlAfdSend = (0x00000012 << 12) | (7 << 2) | 3;

        private const uint AfdShareReuse = 0x1;
        private const uint ObjInherit = 0x00000002;
        private const uint TdiReceiveNormal = 0x20;
        private const uint EventAllAccess = 0x1F0003;
        private const int SynchronizationEvent = 1;

        private const int STATUS_PENDING = 0x00000103; 
        private const int STATUS_TIMEOUT = 0x00000102;  
        private const int STATUS_WAIT_0 = 0x00000000; 

        private const int SOCK_STREAM = 1;     
        private const int IPPROTO_TCP = 6;        

        private const long SendTimeout = -1 * 60 * 1000 * 10000L;

        /// <summary>The connect wait a caller passing 0 gets, in milliseconds.</summary>
        internal const int DefaultConnectMs = 5000;
        /// <summary>The receive wait a caller passing 0 gets, in milliseconds.</summary>
        internal const int DefaultReceiveMs = 5 * 60 * 1000;
        /// <summary>How long an abandoned request's caller waits for the kernel to finish
        /// with the buffers it still owns, in 100 ns units (one second, relative).</summary>
        private const long SettleTimeout = -1 * 1000 * 10000L;

        /// <summary>What <see cref="Open"/> and <see cref="Read"/> return when their wait ran
        /// out: the socket is abandoned (its handle closed), so no later call on it does
        /// anything. Every other failure is -1, success is 0 or a byte count.</summary>
        internal const int TimedOut = -2;

        private const int BindOutputSize = 40;

        private readonly IPAddress _ip; 
        private readonly ushort _port; 
        private IntPtr _handle;

        private Socket(IPAddress ipAddress, ushort port)
        {
            _ip = ipAddress;
            _port = port;
            _handle = IntPtr.Zero;
        }

        internal IntPtr GetFd()
        {
            return _handle;
        }

        internal static Socket Create(IPAddress ipAddress, ushort port)
        {
            if (ipAddress == null || !ipAddress.IsValid())
                return null;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return null;

#if DEBUG
            Logger.Debug("[socket] Create(ip: {0}, port: {1})", ipAddress.ToString(), (int)port);
#endif

            var sock = new Socket(ipAddress, port);

            var eaBuffer = new AfdSocketParams();
            eaBuffer.Reserved = 0;
            eaBuffer.EaNameLength = 0x0F1E;
            eaBuffer.EaValueLength = 0x001E;
            eaBuffer.AfdOperation = new byte[16];
            eaBuffer.Flags = 0;
            eaBuffer.GroupId = 0;
            eaBuffer.AddressFamily = SocketAddressHelper.GetAddressFamily(ipAddress);
            eaBuffer.SocketType = SOCK_STREAM;
            eaBuffer.Protocol = IPPROTO_TCP;
            eaBuffer.ProviderInfoLength = 0;
            eaBuffer.ProviderInfo = new ushort[8];

            const string afdOpSource = "AfdOpenPacketXX"; // 15 chars
            for (int i = 0; i < afdOpSource.Length; i++)
                eaBuffer.AfdOperation[i] = (byte)afdOpSource[i];
            eaBuffer.AfdOperation[15] = 0;

            const string afdNameSource = @"\Device\Afd\Endpoint";

            var afdName = new UNICODE_STRING();
            afdName.Buffer = Marshal.StringToHGlobalUni(afdNameSource);
            afdName.Length = (ushort)(afdNameSource.Length * 2);
            afdName.MaximumLength = (ushort)((afdNameSource.Length + 1) * 2);

            IntPtr eaPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdSocketParams)));
            IntPtr namePtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(UNICODE_STRING)));
            try
            {
                Marshal.StructureToPtr(eaBuffer, eaPtr, false);
                Marshal.StructureToPtr(afdName, namePtr, false);

                var objectAttributes = new OBJECT_ATTRIBUTES();
                objectAttributes.Length = (uint)Marshal.SizeOf(typeof(OBJECT_ATTRIBUTES));
                objectAttributes.RootDirectory = IntPtr.Zero;
                objectAttributes.Attributes = FileInformation.OBJ_CASE_INSENSITIVE | ObjInherit;
                objectAttributes.ObjectName = namePtr;
                objectAttributes.SecurityDescriptor = IntPtr.Zero;
                objectAttributes.SecurityQualityOfService = IntPtr.Zero;

                var iosb = new IO_STATUS_BLOCK();
                long allocationSize = Marshal.SizeOf(typeof(AfdSocketParams));

                int status = nt.ZwCreateFile(
                    out sock._handle,
                    FileInformation.GENERIC_READ | FileInformation.GENERIC_WRITE | FileInformation.SYNCHRONIZE,
                    ref objectAttributes,
                    ref iosb,
                    ref allocationSize,
                    0,
                    FileInformation.FILE_SHARE_READ | FileInformation.FILE_SHARE_WRITE,
                    FileInformation.FILE_OPEN_IF,
                    0,
                    eaPtr,
                    (uint)Marshal.SizeOf(typeof(AfdSocketParams)));

                if (status < 0)
                {
#if DEBUG
                    Logger.Debug("[socket] Create: ZwCreateFile failed: 0x{0:X8}", (uint)status);
#endif
                    return null;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(eaPtr);
                Marshal.FreeHGlobal(namePtr);
                Marshal.FreeHGlobal(afdName.Buffer);
            }

#if DEBUG
            Logger.Debug("[socket] Create: handle 0x{0:X}", (ulong)sock._handle.ToInt64());
#endif
            return sock;
        }

        internal bool IsValid()
        {
            return _handle != IntPtr.Zero;
        }

        /// <summary>Bind to the wildcard local address and connect to the peer, waiting at
        /// most <paramref name="connectMs"/> for the connect (0 = the default). Returns 0 when
        /// connected, <see cref="TimedOut"/> when the wait ran out (the socket is abandoned
        /// by then), -1 for every other failure.</summary>
        internal int Open(int connectMs)
        {
            if (!IsValid())
                return -1;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return -1;

#if DEBUG
            Logger.Debug("[socket] Open(handle: 0x{0:X}, port: {1})",
                (ulong)_handle.ToInt64(), (int)_port);
#endif

            bool bindResult = _ip.IsIPv6()
                ? Bind(nt, SocketAddressHelper.PrepareBindAddress6(0))
                : Bind(nt, SocketAddressHelper.PrepareBindAddress4(0));

            if (!bindResult)
                return -1;

            IntPtr sockEvent;
            int evtStatus = nt.ZwCreateEvent(
                out sockEvent,
                EventAllAccess,
                IntPtr.Zero,
                SynchronizationEvent,
                false);

            if (evtStatus != 0)
                return -1;

            IntPtr connectInfoPtr = _ip.IsIPv6()
                ? Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdConnectInfo6)))
                : Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdConnectInfo)));
            IntPtr timeoutPtr = Marshal.AllocHGlobal(8);
            IntPtr iosbPtr = AllocAndZero();
            try
            {
                if (_ip.IsIPv6())
                {
                    var connectInfo = new AfdConnectInfo6();
                    connectInfo.UseSAN = IntPtr.Zero;
                    connectInfo.Root = IntPtr.Zero;
                    connectInfo.Unknown = IntPtr.Zero;
                    connectInfo.Address = SocketAddressHelper.PrepareAddress6(_ip, _port);
                    Marshal.StructureToPtr(connectInfo, connectInfoPtr, false);
                }
                else
                {
                    var connectInfo = new AfdConnectInfo();
                    connectInfo.UseSAN = IntPtr.Zero;
                    connectInfo.Root = IntPtr.Zero;
                    connectInfo.Unknown = IntPtr.Zero;
                    connectInfo.Address = SocketAddressHelper.PrepareAddress4(_ip, _port);
                    Marshal.StructureToPtr(connectInfo, connectInfoPtr, false);
                }

                uint connectSize = (uint)(_ip.IsIPv6()
                    ? Marshal.SizeOf(typeof(AfdConnectInfo6))
                    : Marshal.SizeOf(typeof(AfdConnectInfo)));

                Marshal.WriteInt64(timeoutPtr, RelativeTimeout(connectMs != 0 ? connectMs : DefaultConnectMs));

                int status = nt.ZwDeviceIoControlFile(
                    _handle, sockEvent, IntPtr.Zero, IntPtr.Zero, iosbPtr, IoctlAfdConnect,
                    connectInfoPtr, connectSize, IntPtr.Zero, 0);

                if (status == STATUS_PENDING)
                {
                    int waitStatus = nt.ZwWaitForSingleObject(sockEvent, false, timeoutPtr);
                    if (waitStatus == STATUS_TIMEOUT)
                    {
#if DEBUG
                        Logger.Debug("[socket] Open: the connect wait of {0} ms ran out - socket abandoned", connectMs);
#endif
                        AbandonPending(nt, sockEvent, timeoutPtr);
                        return TimedOut;
                    }
                    if (waitStatus != STATUS_WAIT_0)
                    {
                        status = waitStatus;
#if DEBUG
                        Logger.Debug("[socket] Open: connect wait failed: 0x{0:X8}", (uint)status);
#endif
                        return -1;
                    }
                    status = Marshal.ReadInt32(iosbPtr, 0);
                }

                if (status < 0)
                {
#if DEBUG
                    Logger.Debug("[socket] Open: connect failed: 0x{0:X8}", (uint)status);
#endif
                    return -1;
                }

#if DEBUG
                Logger.Debug("[socket] Open: connected successfully");
#endif
                return 0;
            }
            finally
            {
                Marshal.FreeHGlobal(iosbPtr);
                Marshal.FreeHGlobal(connectInfoPtr);
                Marshal.FreeHGlobal(timeoutPtr);
                nt.ZwClose(sockEvent);
            }
        }
        private bool Bind(NtdllApi nt, object address)
        {
            object bindConfig;
            int inputSize;

            if (address is SockAddr)
            {
                AfdBindData config = new AfdBindData();
                config.ShareType = AfdShareReuse;
                config.Address = (SockAddr)address;

                bindConfig = config;
                inputSize = Marshal.SizeOf(typeof(AfdBindData));
            }
            else if (address is SockAddr6)
            {
                AfdBindData6 config = new AfdBindData6();
                config.ShareType = AfdShareReuse;
                config.Address = (SockAddr6)address;

                bindConfig = config;
                inputSize = Marshal.SizeOf(typeof(AfdBindData6));
            }
            else
            {
                return false;
            }

            IntPtr sockEvent;
            int evtStatus = nt.ZwCreateEvent(
                out sockEvent,
                EventAllAccess,
                IntPtr.Zero,
                SynchronizationEvent,
                false);

            if (evtStatus != 0)
                return false;

            IntPtr inputPtr = Marshal.AllocHGlobal(inputSize);
            IntPtr outputPtr = Marshal.AllocHGlobal(BindOutputSize);
            IntPtr iosbPtr = AllocAndZero();

            try
            {
                Marshal.StructureToPtr(bindConfig, inputPtr, false);

                int status = nt.ZwDeviceIoControlFile(
                    _handle,
                    sockEvent,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    iosbPtr,
                    IoctlAfdBind,
                    inputPtr,
                    (uint)inputSize,
                    outputPtr,
                    BindOutputSize);

                if (status == STATUS_PENDING)
                {
                    int waitStatus = nt.ZwWaitForSingleObject(
                        sockEvent, false, IntPtr.Zero);

                    if (waitStatus != STATUS_WAIT_0)
                        return false;

                    status = Marshal.ReadInt32(iosbPtr, 0);
                }

                if (status < 0)
                {
#if DEBUG
                    Logger.Debug("[socket] Bind failed: 0x{0:X8}", (uint)status);
#endif
                    return false;
                }

                return true;
            }
            finally
            {
                Marshal.FreeHGlobal(iosbPtr);
                Marshal.FreeHGlobal(inputPtr);
                Marshal.FreeHGlobal(outputPtr);
                nt.ZwClose(sockEvent);
            }
        }
        /// <summary>A relative wait for the NT timeout argument, in 100 ns units.</summary>
        private static long RelativeTimeout(int milliseconds)
        {
            return -(long)milliseconds * 10000L;
        }

        /// <summary>End a request whose wait ran out. The kernel completes a pending request
        /// when the socket's handle is closed, so the handle goes first; the short wait that
        /// follows keeps the request's buffers (owned by the calling method's frame) alive
        /// until the kernel is done with them.</summary>
        private void AbandonPending(NtdllApi nt, IntPtr sockEvent, IntPtr timeoutPtr)
        {
            Close();
            Marshal.WriteInt64(timeoutPtr, SettleTimeout);
            nt.ZwWaitForSingleObject(sockEvent, false, timeoutPtr);
        }

        /// <summary>Receive into the buffer, waiting at most <paramref name="timeoutMs"/> for
        /// data when none is queued (0 = the default). Returns the byte count, 0 when the peer
        /// ended the connection orderly, <see cref="TimedOut"/> when the wait ran out (the
        /// socket is abandoned by then), -1 for every other failure.</summary>
        internal int Read(byte[] buffer, int timeoutMs)
        {
            if (buffer == null || buffer.Length == 0)
                return -1;
            if (!IsValid())
                return -1;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return -1;

            IntPtr sockEvent;
            int evtStatus = nt.ZwCreateEvent(
                out sockEvent,
                EventAllAccess,
                IntPtr.Zero,
                SynchronizationEvent,
                false);

            if (evtStatus != 0)
                return -1;

            IntPtr bufferPtr = Marshal.AllocHGlobal(buffer.Length);
            IntPtr wsaPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdWsaBuf)));
            IntPtr infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdSendRecvInfo)));
            IntPtr timeoutPtr = Marshal.AllocHGlobal(8);
            IntPtr iosbPtr = AllocAndZero();
            try
            {
                var recvBuffer = new AfdWsaBuf();
                recvBuffer.Length = (uint)buffer.Length;
                recvBuffer.Buffer = bufferPtr;
                Marshal.StructureToPtr(recvBuffer, wsaPtr, false);

                var recvInfo = new AfdSendRecvInfo();
                recvInfo.BufferArray = wsaPtr;
                recvInfo.BufferCount = 1;
                recvInfo.AfdFlags = 0;
                recvInfo.TdiFlags = TdiReceiveNormal;
                Marshal.StructureToPtr(recvInfo, infoPtr, false);

                Marshal.WriteInt64(timeoutPtr, RelativeTimeout(timeoutMs != 0 ? timeoutMs : DefaultReceiveMs));

                int status = nt.ZwDeviceIoControlFile(
                    _handle,
                    sockEvent,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    iosbPtr,
                    IoctlAfdRecv,
                    infoPtr,
                    (uint)Marshal.SizeOf(typeof(AfdSendRecvInfo)),
                    IntPtr.Zero,
                    0);

                if (status == STATUS_PENDING)
                {
                    int waitStatus = nt.ZwWaitForSingleObject(sockEvent, false, timeoutPtr);
                    if (waitStatus == STATUS_TIMEOUT)
                    {
#if DEBUG
                        Logger.Debug("[socket] Read: the wait of {0} ms ran out - socket abandoned", timeoutMs);
#endif
                        AbandonPending(nt, sockEvent, timeoutPtr);
                        return TimedOut;
                    }
                    if (waitStatus != STATUS_WAIT_0)
                        status = waitStatus;
                    else
                        status = Marshal.ReadInt32(iosbPtr, 0);
                }

                if (status < 0)
                {
#if DEBUG
                    Logger.Debug("[socket] Read: failed: 0x{0:X8}", (uint)status);
#endif
                    return -1;
                }

                long received = Marshal.ReadIntPtr(iosbPtr, IntPtr.Size).ToInt64();
                if (received > 0)
                    Marshal.Copy(bufferPtr, buffer, 0, (int)received);
#if DEBUG
                Logger.Debug("[socket] Read: {0} bytes", (ulong)received);
#endif
                return (int)received;
            }
            finally
            {
                Marshal.FreeHGlobal(iosbPtr);
                Marshal.FreeHGlobal(timeoutPtr);
                Marshal.FreeHGlobal(infoPtr);
                Marshal.FreeHGlobal(wsaPtr);
                Marshal.FreeHGlobal(bufferPtr);
                nt.ZwClose(sockEvent);
            }
        }

        internal uint Write(byte[] buffer)
        {
            if (buffer == null || buffer.Length == 0)
                return 0;
            if (!IsValid())
                return 0;

            NtdllApi nt;
            if (!NtdllApi.TryCreateNtdll(out nt))
                return 0;

            IntPtr sockEvent;
            int evtStatus = nt.ZwCreateEvent(
                out sockEvent,
                EventAllAccess,
                IntPtr.Zero,
                SynchronizationEvent,
                false);

            if (evtStatus != 0)
                return 0;

            IntPtr bufferPtr = Marshal.AllocHGlobal(buffer.Length);
            IntPtr wsaPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdWsaBuf)));
            IntPtr infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(AfdSendRecvInfo)));
            IntPtr timeoutPtr = Marshal.AllocHGlobal(8);
            IntPtr iosbPtr = AllocAndZero();
            try
            {
                Marshal.Copy(buffer, 0, bufferPtr, buffer.Length);

                var sendInfo = new AfdSendRecvInfo();
                sendInfo.BufferCount = 1;
                sendInfo.AfdFlags = 0;
                sendInfo.TdiFlags = 0;

                uint totalSent = 0;

                do
                {
                    var sendBuffer = new AfdWsaBuf();
                    sendBuffer.Buffer = new IntPtr(bufferPtr.ToInt64() + totalSent);
                    sendBuffer.Length = (uint)buffer.Length - totalSent;
                    Marshal.StructureToPtr(sendBuffer, wsaPtr, false);

                    sendInfo.BufferArray = wsaPtr;
                    Marshal.StructureToPtr(sendInfo, infoPtr, false);

                    Marshal.WriteInt64(timeoutPtr, SendTimeout);

                    int status = nt.ZwDeviceIoControlFile(
                        _handle,
                        sockEvent,
                        IntPtr.Zero,
                        IntPtr.Zero,
                        iosbPtr,
                        IoctlAfdSend,
                        infoPtr,
                        (uint)Marshal.SizeOf(typeof(AfdSendRecvInfo)),
                        IntPtr.Zero,
                        0);

                    if (status == STATUS_PENDING)
                    {
                        int waitStatus = nt.ZwWaitForSingleObject(sockEvent, false, timeoutPtr);
                        if (waitStatus != STATUS_WAIT_0)
                            status = waitStatus;
                        else
                            status = Marshal.ReadInt32(iosbPtr, 0);
                    }

                    if (status < 0)
                        return 0;

                    uint bytesSent = (uint)Marshal.ReadIntPtr(iosbPtr, IntPtr.Size).ToInt64();
                    if (bytesSent == 0)
                        break; 

                    totalSent += bytesSent;

                } while (totalSent < (uint)buffer.Length);

#if DEBUG
                Logger.Debug("[socket] Write: sent {0} bytes", (uint)totalSent);
#endif
                return totalSent;
            }
            finally
            {
                Marshal.FreeHGlobal(iosbPtr);
                Marshal.FreeHGlobal(timeoutPtr);
                Marshal.FreeHGlobal(infoPtr);
                Marshal.FreeHGlobal(wsaPtr);
                Marshal.FreeHGlobal(bufferPtr);
                nt.ZwClose(sockEvent);
            }
        }

        internal void Close()
        {
            if (_handle == IntPtr.Zero)
                return;
#if DEBUG
            Logger.Debug("[socket] Close - handle 0x{0:X}", (ulong)_handle.ToInt64());
#endif
            NtdllApi nt;
            if (NtdllApi.TryCreateNtdll(out nt))
                nt.ZwClose(_handle);
            _handle = IntPtr.Zero;
        }

        // just a helper function to allocate and zero unmanaged memory for IO_STATUS_BLOCK
        private static IntPtr AllocAndZero()
        {
            int size = Marshal.SizeOf(typeof(IO_STATUS_BLOCK));
            IntPtr ptr = Marshal.AllocHGlobal(size);
            for (int off = 0; off < size; off += 8)
                Marshal.WriteInt64(ptr, off, 0);
            return ptr;
        }
    }
}
