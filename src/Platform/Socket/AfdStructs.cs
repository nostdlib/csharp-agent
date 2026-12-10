using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct SockAddr
    {
        public ushort SinFamily;
        public ushort SinPort;
        public uint SinAddr;    
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public byte[] SinZero;  
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct SockAddr6
    {
        public ushort Sin6Family; 
        public ushort Sin6Port;   
        public uint Sin6Flowinfo;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] Sin6Addr; 
        public uint Sin6ScopeId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdBindData
    {
        public uint ShareType;   
        public SockAddr Address; 
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdBindData6
    {
        public uint ShareType;
        public SockAddr6 Address;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdConnectInfo
    {
        public IntPtr UseSAN;   
        public IntPtr Root;    
        public IntPtr Unknown;  
        public SockAddr Address;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdConnectInfo6
    {
        public IntPtr UseSAN;
        public IntPtr Root;
        public IntPtr Unknown;
        public SockAddr6 Address;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdWsaBuf
    {
        public uint Length;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdSendRecvInfo
    {
        public IntPtr BufferArray;  
        public uint BufferCount;
        public uint AfdFlags;
        public uint TdiFlags; 
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct AfdSocketParams
    {
        public int Reserved; 
        public ushort EaNameLength;  
        public ushort EaValueLength; 
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] AfdOperation;   
        public uint Flags;        
        public int GroupId;         
        public int AddressFamily;     
        public int SocketType;       
        public int Protocol;        
        public uint ProviderInfoLength; 
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 8)]
        public ushort[] ProviderInfo;  
    }
}
