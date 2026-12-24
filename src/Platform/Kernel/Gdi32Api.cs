using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct BITMAPINFOHEADER
    {
        internal uint Size;         // biSize (40)
        internal int Width;         // biWidth
        internal int Height;        // biHeight (negative = top-down scanlines)
        internal ushort Planes;     // biPlanes
        internal ushort BitCount;   // biBitCount (16 or 32 here)
        internal uint Compression;  // biCompression (BI_RGB / BI_BITFIELDS)
        internal uint SizeImage;    // biSizeImage
        internal int XPelsPerMeter; // biXPelsPerMeter
        internal int YPelsPerMeter; // biYPelsPerMeter
        internal uint ClrUsed;      // biClrUsed
        internal uint ClrImportant; // biClrImportant
    }

    internal class Gdi32Api
    {
        internal const uint Srccopy = 0x00CC0020;
        internal const uint BiRgb = 0;
        internal const uint BiBitfields = 3;
        internal const uint DibRgbColors = 0;
        internal const int ColorOnColor = 3;
        internal const int HalfTone = 4;

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate IntPtr CreateCompatibleDCDelegate(IntPtr hdc);

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate IntPtr CreateDCWDelegate(string driver, string device, IntPtr output, IntPtr initData);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate IntPtr CreateCompatibleBitmapDelegate(IntPtr hdc, int width, int height);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate IntPtr CreateDIBSectionDelegate(IntPtr hdc, IntPtr bitmapInfo, uint usage,
            out IntPtr bits, IntPtr section, uint offset);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate IntPtr SelectObjectDelegate(IntPtr hdc, IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int BitBltDelegate(IntPtr destination, int x, int y, int width, int height,
            IntPtr source, int sourceX, int sourceY, uint rop);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int SetStretchBltModeDelegate(IntPtr hdc, int mode);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int StretchBltDelegate(IntPtr destination, int x, int y, int width, int height,
            IntPtr source, int sourceX, int sourceY, int sourceWidth, int sourceHeight, uint rop);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int GetDIBitsDelegate(IntPtr hdc, IntPtr bitmap, uint start, uint lines,
            IntPtr bits, IntPtr bitmapInfo, uint usage);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int DeleteDCDelegate(IntPtr hdc);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int DeleteObjectDelegate(IntPtr handle);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int GdiFlushDelegate();

        public CreateCompatibleDCDelegate CreateCompatibleDC;
        public CreateDCWDelegate CreateDCW;
        public CreateCompatibleBitmapDelegate CreateCompatibleBitmap;
        public CreateDIBSectionDelegate CreateDIBSection;
        public SelectObjectDelegate SelectObject;
        public BitBltDelegate BitBlt;
        public SetStretchBltModeDelegate SetStretchBltMode;
        public StretchBltDelegate StretchBlt;
        public GetDIBitsDelegate GetDIBits;
        public DeleteDCDelegate DeleteDC;
        public DeleteObjectDelegate DeleteObject;
        public GdiFlushDelegate GdiFlush;
        public IntPtr ModuleHandle;

        private static Gdi32Api _cachedInstance;

        private Gdi32Api(IntPtr moduleHandle, CreateCompatibleDCDelegate createCompatibleDC,
            CreateDCWDelegate createDCW, CreateCompatibleBitmapDelegate createCompatibleBitmap,
            CreateDIBSectionDelegate createDIBSection, SelectObjectDelegate selectObject,
            BitBltDelegate bitBlt, SetStretchBltModeDelegate setStretchBltMode,
            StretchBltDelegate stretchBlt, GetDIBitsDelegate getDIBits,
            DeleteDCDelegate deleteDC, DeleteObjectDelegate deleteObject, GdiFlushDelegate gdiFlush)
        {
            ModuleHandle = moduleHandle;
            CreateCompatibleDC = createCompatibleDC;
            CreateDCW = createDCW;
            CreateCompatibleBitmap = createCompatibleBitmap;
            CreateDIBSection = createDIBSection;
            SelectObject = selectObject;
            BitBlt = bitBlt;
            SetStretchBltMode = setStretchBltMode;
            StretchBlt = stretchBlt;
            GetDIBits = getDIBits;
            DeleteDC = deleteDC;
            DeleteObject = deleteObject;
            GdiFlush = gdiFlush;
        }

        public static bool TryCreateGdi32(out Gdi32Api instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            const string module = "gdi32.dll";
            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb(module);
            if (moduleHandle == IntPtr.Zero)
            {
                NtdllApi ntdll;
                if (NtdllApi.TryCreateNtdll(out ntdll) && ntdll != null)
                    moduleHandle = ntdll.LoadDll(module);
                if (moduleHandle == IntPtr.Zero)
                    return false;
            }

            var createCompatibleDC = PebWalker.ResolveDelegate<CreateCompatibleDCDelegate>(module, "CreateCompatibleDC");
            var createDCW = PebWalker.ResolveDelegate<CreateDCWDelegate>(module, "CreateDCW");
            var createCompatibleBitmap = PebWalker.ResolveDelegate<CreateCompatibleBitmapDelegate>(module, "CreateCompatibleBitmap");
            var createDIBSection = PebWalker.ResolveDelegate<CreateDIBSectionDelegate>(module, "CreateDIBSection");
            var selectObject = PebWalker.ResolveDelegate<SelectObjectDelegate>(module, "SelectObject");
            var bitBlt = PebWalker.ResolveDelegate<BitBltDelegate>(module, "BitBlt");
            var setStretchBltMode = PebWalker.ResolveDelegate<SetStretchBltModeDelegate>(module, "SetStretchBltMode");
            var stretchBlt = PebWalker.ResolveDelegate<StretchBltDelegate>(module, "StretchBlt");
            var getDIBits = PebWalker.ResolveDelegate<GetDIBitsDelegate>(module, "GetDIBits");
            var deleteDC = PebWalker.ResolveDelegate<DeleteDCDelegate>(module, "DeleteDC");
            var deleteObject = PebWalker.ResolveDelegate<DeleteObjectDelegate>(module, "DeleteObject");
            var gdiFlush = PebWalker.ResolveDelegate<GdiFlushDelegate>(module, "GdiFlush");
            if (createCompatibleDC == null || createDCW == null || createCompatibleBitmap == null ||
                createDIBSection == null || selectObject == null || bitBlt == null ||
                setStretchBltMode == null || stretchBlt == null || getDIBits == null ||
                deleteDC == null || deleteObject == null || gdiFlush == null)
                return false;

            _cachedInstance = new Gdi32Api(moduleHandle, createCompatibleDC, createDCW, createCompatibleBitmap,
                createDIBSection, selectObject, bitBlt, setStretchBltMode, stretchBlt, getDIBits,
                deleteDC, deleteObject, gdiFlush);
                
            instance = _cachedInstance;
            return true;
        }
    }
}
