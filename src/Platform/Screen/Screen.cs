using System;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal struct ScreenDevice
    {
        internal int Left;    // X position on the virtual desktop
        internal int Top;     // Y position on the virtual desktop
        internal uint Width;  // horizontal resolution in pixels
        internal uint Height; // vertical resolution in pixels
        internal int Primary; // 1 = the primary display
    }

    internal sealed class CaptureOptions
    {
        internal uint BitsPerPixel; // 0 or 32 = full 32bpp (default), 16 = RGB565 where the probe measured it worthwhile
        internal bool AllowSkip;    // true = the platform may report an unchanged frame instead of capturing
    }

    internal sealed class CaptureStatus
    {
        internal bool FrameUnchanged; // the change gate proved the screen identical; the buffer was NOT written
        internal bool DepthChanged;   // capture depth changed since the previous Capture through this state
        internal uint BitsPerPixel;   // the depth actually used (16 or 32)
    }

    internal sealed class WinCaptureState
    {
        internal IntPtr MemDC;
        internal IntPtr ScreenDC;      // cached source DC; re-acquired on staleness
        internal IntPtr Bitmap;        // DIB section (DIB mode) or compatible bitmap (DDB mode)
        internal IntPtr OldBitmap;
        internal IntPtr Bmi;           // unmanaged 40-byte header + 12-byte masks, contiguous
        internal IntPtr Bgra;          // DIB-section bits or heap readback buffer (see BgraIsDibSection)
        internal uint BgraSize;
        internal int Width;
        internal int Height;
        internal bool UseDib;          // DIB-section blt target; flipped off on driver rejection
        internal bool BgraIsDibSection; // Bgra freed by DeleteObject (true) or FreeHGlobal (false)
        internal bool ProbeRan;        // the probe executed; the classification fields below are valid
        internal bool Dib16Allowed;   // probe: 16bpp blt meaningfully cheaper than 32bpp
        internal bool GateAllowed;    // probe: the scaled change gate is viable on this driver
        internal int GateMode;        // gate stretch mode (COLORONCOLOR or HALFTONE)
        internal bool GateHalftoneOk; // SetStretchBltMode(HALFTONE) accepted by the driver
        internal string DeviceName;   // this display's \\.\DISPLAYN name for a private source DC
        internal bool DeviceNameValid;
        internal bool ScreenDcPrivate; // ScreenDC came from CreateDCW (DeleteDC) vs GetDC (ReleaseDC)
        internal int SrcX;            // blt source origin: (0,0) for a per-monitor DC, else virtual position
        internal int SrcY;
        internal int VirtualX;        // display position in the virtual screen (shared-DC blt origin)
        internal int VirtualY;
        internal ushort Bpp;          // current capture depth (32 or 16)
        internal IntPtr GateMemDC;    // change-gate DC (a bitmap selects into only one DC)
        internal IntPtr GateBitmap;   // quarter-resolution 32bpp gate DIB section
        internal IntPtr GateOldBitmap;
        internal IntPtr GateBits;     // gateBitmap's section bits
        internal byte[] GatePrev;     // managed copy of the previous gate frame
        internal uint GateWidth;      // gate dimensions in pixels (display / 4)
        internal uint GateHeight;
        internal bool GateValid;      // gatePrev holds a frame comparable to the next gate capture
        internal uint GateSkipStreak; // consecutive gate-only frames; bounds sub-block staleness
        internal byte[] Scratch;      // managed landing zone for the raw capture memory (one Marshal.Copy)

        internal void EnsureScratch(uint bytes)
        {
            if (Scratch == null || (uint)Scratch.Length < bytes)
                Scratch = new byte[bytes];
        }
    }

    internal static class Screen
    {
        private const uint MaxDevices = 16;
        private const uint GateResyncInterval = 15;

        internal static ScreenDevice[] GetDevices()
        {
            User32Api user32;
            if (!User32Api.TryCreateUser32(out user32))
                return null;

            var temp = new ScreenDevice[MaxDevices];
            uint deviceCount = 0;

            var dd = Marshal.AllocHGlobal(User32Api.DisplayDeviceSize);
            var dm = Marshal.AllocHGlobal(User32Api.DevModeSize);
            try
            {
                for (uint i = 0; i < MaxDevices; i++)
                {
                    ZeroMemory(dd, User32Api.DisplayDeviceSize);
                    Marshal.WriteInt32(dd, 0, User32Api.DisplayDeviceSize); // cb

                    if (user32.EnumDisplayDevicesW(IntPtr.Zero, i, dd, 0) == 0)
                        break;

                    var stateFlags = (uint)Marshal.ReadInt32(dd, User32Api.DisplayDeviceStateFlagsOffset);
                    if ((stateFlags & User32Api.DisplayDeviceActive) == 0)
                        continue;

                    var deviceName = Marshal.PtrToStringUni(new IntPtr(dd.ToInt64() + User32Api.DisplayDeviceNameOffset));

                    ZeroMemory(dm, User32Api.DevModeSize);
                    Marshal.WriteInt16(dm, User32Api.DevModeSizeOffset, User32Api.DevModeSize); // dmSize

                    if (user32.EnumDisplaySettingsW(deviceName, User32Api.EnumCurrentSettings, dm) == 0)
                        continue;

                    var width = Marshal.ReadInt32(dm, User32Api.DevModePelsWidthOffset);
                    var height = Marshal.ReadInt32(dm, User32Api.DevModePelsHeightOffset);

                    if (width == 0 || height == 0 || width > 32768 || height > 32768)
                    {
#if DEBUG
                        Logger.Warning("skipping display {0} with degenerate mode {1}x{2}", deviceName, width, height);
#endif
                        continue;
                    }

                    temp[deviceCount].Left = Marshal.ReadInt32(dm, User32Api.DevModePositionXOffset);
                    temp[deviceCount].Top = Marshal.ReadInt32(dm, User32Api.DevModePositionYOffset);
                    temp[deviceCount].Width = (uint)width;
                    temp[deviceCount].Height = (uint)height;
                    temp[deviceCount].Primary = (stateFlags & User32Api.DisplayDevicePrimaryDevice) != 0 ? 1 : 0;
                    deviceCount++;
                }
            }
            finally
            {
                Marshal.FreeHGlobal(dd);
                Marshal.FreeHGlobal(dm);
            }

            if (deviceCount == 0)
                return null;

            var devices = new ScreenDevice[deviceCount];
            Array.Copy(temp, devices, (int)deviceCount);
            return devices;
        }

        private static void ZeroMemory(IntPtr memory, int bytes)
        {
            for (var offset = 0; offset < bytes; offset += 8)
                Marshal.WriteInt64(memory, offset, 0);
            var tail = bytes & 7;
            if (tail != 0)
                for (var offset = bytes - tail; offset < bytes; offset++)
                    Marshal.WriteByte(memory, offset, 0);
        }

        private static void DestroyGateObjects(WinCaptureState state)
        {
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return;
            if (state.GateMemDC != IntPtr.Zero && state.GateOldBitmap != IntPtr.Zero)
                gdi.SelectObject(state.GateMemDC, state.GateOldBitmap);
            if (state.GateBitmap != IntPtr.Zero)
                gdi.DeleteObject(state.GateBitmap);
            if (state.GateMemDC != IntPtr.Zero)
                gdi.DeleteDC(state.GateMemDC);
            state.GateMemDC = IntPtr.Zero;
            state.GateBitmap = IntPtr.Zero;
            state.GateOldBitmap = IntPtr.Zero;
            state.GateBits = IntPtr.Zero;
            state.GatePrev = null;
            state.GateValid = false;
            state.GateSkipStreak = 0;
            state.GateWidth = 0;
            state.GateHeight = 0;
        }

        private static void ReleaseGdiObjects(WinCaptureState state)
        {
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return;
            DestroyGateObjects(state);

            if (state.MemDC != IntPtr.Zero && state.OldBitmap != IntPtr.Zero)
            {
                gdi.SelectObject(state.MemDC, state.OldBitmap);
                state.OldBitmap = IntPtr.Zero;
            }
            if (state.Bitmap != IntPtr.Zero)
            {
                gdi.DeleteObject(state.Bitmap);
                state.Bitmap = IntPtr.Zero;
            }
            if (state.Bgra != IntPtr.Zero && !state.BgraIsDibSection)
                Marshal.FreeHGlobal(state.Bgra);
            state.Bgra = IntPtr.Zero;
            state.BgraSize = 0;
            state.BgraIsDibSection = false;
            if (state.MemDC != IntPtr.Zero)
            {
                gdi.DeleteDC(state.MemDC);
                state.MemDC = IntPtr.Zero;
            }
        }

        private static void DropScreenDC(WinCaptureState state)
        {
            if (state.ScreenDC == IntPtr.Zero)
                return;
            Gdi32Api gdi;
            User32Api user32;
            if (state.ScreenDcPrivate)
            {
                if (Gdi32Api.TryCreateGdi32(out gdi))
                    gdi.DeleteDC(state.ScreenDC);
            }
            else if (User32Api.TryCreateUser32(out user32))
                user32.ReleaseDC(IntPtr.Zero, state.ScreenDC);
            state.ScreenDC = IntPtr.Zero;
        }

        private static IntPtr AcquireScreenDC(WinCaptureState state)
        {
            if (state.ScreenDC != IntPtr.Zero)
                return state.ScreenDC;

            Gdi32Api gdi;
            if (state.DeviceNameValid && Gdi32Api.TryCreateGdi32(out gdi))
            {
                state.ScreenDC = gdi.CreateDCW("DISPLAY", state.DeviceName, IntPtr.Zero, IntPtr.Zero);
                if (state.ScreenDC != IntPtr.Zero)
                {
                    state.ScreenDcPrivate = true;
                    state.SrcX = 0;
                    state.SrcY = 0;
                    return state.ScreenDC;
                }
#if DEBUG
                Logger.Warning("per-monitor dc creation failed, using the shared screen dc");
#endif
            }

            User32Api user32;
            if (!User32Api.TryCreateUser32(out user32))
                return IntPtr.Zero;
            state.ScreenDC = user32.GetDC(IntPtr.Zero);
            state.ScreenDcPrivate = false;
            state.SrcX = state.VirtualX;
            state.SrcY = state.VirtualY;
            return state.ScreenDC;
        }

        private static bool EnsureGateObjects(WinCaptureState state)
        {
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return false;

            uint wantW = (uint)(state.Width / 4);
            uint wantH = (uint)(state.Height / 4);
            if (wantW == 0) wantW = 1;
            if (wantH == 0) wantH = 1;
            if (state.GateBitmap != IntPtr.Zero && state.GatePrev != null &&
                state.GateWidth == wantW && state.GateHeight == wantH)
                return true;

            DestroyGateObjects(state);

            var screenDC = AcquireScreenDC(state);
            if (screenDC == IntPtr.Zero)
            {
                DropScreenDC(state);
                return false;
            }

            state.GateMemDC = gdi.CreateCompatibleDC(screenDC);
            if (state.GateMemDC == IntPtr.Zero)
            {
                DestroyGateObjects(state);
                return false;
            }

            var info = Marshal.AllocHGlobal(52);
            try
            {
                InitCaptureHeader(info, (int)wantW, (int)wantH, 32);
                IntPtr bits;
                state.GateBitmap = gdi.CreateDIBSection(screenDC, info, Gdi32Api.DibRgbColors, out bits,
                    IntPtr.Zero, 0);
                if (state.GateBitmap == IntPtr.Zero || bits == IntPtr.Zero)
                {
                    DestroyGateObjects(state);
                    return false;
                }
                state.GateBits = bits;
            }
            finally
            {
                Marshal.FreeHGlobal(info);
            }

            state.GateOldBitmap = gdi.SelectObject(state.GateMemDC, state.GateBitmap);
            if (state.GateOldBitmap == IntPtr.Zero)
            {
                DestroyGateObjects(state);
                return false;
            }

            state.GatePrev = new byte[wantW * wantH * 4];

            state.GateWidth = wantW;
            state.GateHeight = wantH;
            return true;
        }

        private static uint DibStrideBytes(int width, ushort bpp)
        {
            return (uint)((((long)width * bpp + 31) / 32) * 4);
        }

        private static void InitCaptureHeader(IntPtr bmi, int width, int height, ushort bpp)
        {
            var header = new BITMAPINFOHEADER();
            header.Size = (uint)Marshal.SizeOf(typeof(BITMAPINFOHEADER));
            header.Width = width;
            header.Height = -height; // negative = top-down scanlines
            header.Planes = 1;
            header.BitCount = bpp;
            if (bpp == 16)
            {
                header.Compression = Gdi32Api.BiBitfields;
                Marshal.WriteInt32(bmi, 40, unchecked((int)0xF800)); // red
                Marshal.WriteInt32(bmi, 44, unchecked((int)0x07E0)); // green
                Marshal.WriteInt32(bmi, 48, unchecked((int)0x001F)); // blue
            }
            else
            {
                header.Compression = Gdi32Api.BiRgb;
                Marshal.WriteInt32(bmi, 40, 0);
                Marshal.WriteInt32(bmi, 44, 0);
                Marshal.WriteInt32(bmi, 48, 0);
            }
            Marshal.StructureToPtr(header, bmi, false);
        }

        private static bool RebuildGdiObjects(WinCaptureState state, int width, int height, ushort bpp)
        {
            ReleaseGdiObjects(state);

            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
            {
#if DEBUG
                Logger.Error("gdi rebuild {0}x{1}: gdi32 unavailable", width, height);
#endif
                return false;
            }

            var screenDC = AcquireScreenDC(state);
            if (screenDC == IntPtr.Zero)
            {
#if DEBUG
                Logger.Error("gdi rebuild {0}x{1}: no source dc", width, height);
#endif
                return false;
            }

            state.MemDC = gdi.CreateCompatibleDC(screenDC);
#if DEBUG
            if (state.MemDC == IntPtr.Zero)
                Logger.Error("gdi rebuild {0}x{1}: CreateCompatibleDC failed", width, height);
#endif
            if (state.MemDC != IntPtr.Zero)
            {
                InitCaptureHeader(state.Bmi, width, height, bpp);

                if (state.UseDib)
                {
                    IntPtr bits;
                    state.Bitmap = gdi.CreateDIBSection(screenDC, state.Bmi, Gdi32Api.DibRgbColors, out bits,
                        IntPtr.Zero, 0);
                    if (state.Bitmap == IntPtr.Zero || bits == IntPtr.Zero)
                    {
#if DEBUG
                        Logger.Error("gdi rebuild {0}x{1}: CreateDIBSection failed", width, height);
#endif
                    }
                    else
                    {
                        state.Bgra = bits;
                        state.BgraSize = DibStrideBytes(width, bpp) * (uint)height;
                        state.BgraIsDibSection = true;
                        state.OldBitmap = gdi.SelectObject(state.MemDC, state.Bitmap);
#if DEBUG
                        if (state.OldBitmap == IntPtr.Zero)
                            Logger.Error("gdi rebuild {0}x{1}: SelectObject (dib) failed", width, height);
#endif
                    }
                }
                else
                {
                    state.Bitmap = gdi.CreateCompatibleBitmap(screenDC, width, height);
                    if (state.Bitmap == IntPtr.Zero)
                    {
#if DEBUG
                        Logger.Error("gdi rebuild {0}x{1}: CreateCompatibleBitmap failed", width, height);
#endif
                    }
                    else
                    {
                        state.OldBitmap = gdi.SelectObject(state.MemDC, state.Bitmap);
#if DEBUG
                        if (state.OldBitmap == IntPtr.Zero)
                            Logger.Error("gdi rebuild {0}x{1}: SelectObject failed", width, height);
#endif
                    }
                }
            }

            var ok = state.MemDC != IntPtr.Zero && state.Bitmap != IntPtr.Zero && state.OldBitmap != IntPtr.Zero &&
                     (!state.UseDib || state.Bgra != IntPtr.Zero);
            if (!ok)
            {
                ReleaseGdiObjects(state);
                return false;
            }

            state.Width = width;
            state.Height = height;
            state.Bpp = bpp;
            return true;
        }

        private static bool RebuildCaptureObjects(WinCaptureState state, int width, int height, ushort bpp)
        {
            if (RebuildGdiObjects(state, width, height, bpp))
                return true;
            if (state.UseDib)
            {
                state.UseDib = false;
#if DEBUG
                Logger.Warning("gdi rebuild failed, degrading to getdibits");
#endif
                return RebuildGdiObjects(state, width, height, bpp);
            }
            return false;
        }

        private static bool MatchDeviceName(ScreenDevice device, out string deviceName)
        {
            deviceName = null;
            User32Api user32;
            if (!User32Api.TryCreateUser32(out user32))
                return false;

            var dd = Marshal.AllocHGlobal(User32Api.DisplayDeviceSize);
            var dm = Marshal.AllocHGlobal(User32Api.DevModeSize);
            try
            {
                for (uint i = 0; i < MaxDevices; i++)
                {
                    ZeroMemory(dd, User32Api.DisplayDeviceSize);
                    Marshal.WriteInt32(dd, 0, User32Api.DisplayDeviceSize);

                    if (user32.EnumDisplayDevicesW(IntPtr.Zero, i, dd, 0) == 0)
                        break;

                    var stateFlags = (uint)Marshal.ReadInt32(dd, User32Api.DisplayDeviceStateFlagsOffset);
                    if ((stateFlags & User32Api.DisplayDeviceActive) == 0)
                        continue;

                    var name = Marshal.PtrToStringUni(new IntPtr(dd.ToInt64() + User32Api.DisplayDeviceNameOffset));

                    ZeroMemory(dm, User32Api.DevModeSize);
                    Marshal.WriteInt16(dm, User32Api.DevModeSizeOffset, User32Api.DevModeSize);

                    if (user32.EnumDisplaySettingsW(name, User32Api.EnumCurrentSettings, dm) == 0)
                        continue;

                    var width = Marshal.ReadInt32(dm, User32Api.DevModePelsWidthOffset);
                    var height = Marshal.ReadInt32(dm, User32Api.DevModePelsHeightOffset);
                    if (width == 0 || height == 0)
                        continue;

                    if (Marshal.ReadInt32(dm, User32Api.DevModePositionXOffset) == device.Left &&
                        Marshal.ReadInt32(dm, User32Api.DevModePositionYOffset) == device.Top &&
                        width == (int)device.Width && height == (int)device.Height)
                    {
                        deviceName = name;
                        return true;
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(dd);
                Marshal.FreeHGlobal(dm);
            }
            return false;
        }

        private struct ScratchDib
        {
            internal IntPtr Dc;
            internal IntPtr Bitmap;
            internal IntPtr OldBitmap;
            internal IntPtr Bits;
        }

        private static void DestroyScratchDib(ref ScratchDib dib)
        {
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return;
            if (dib.Dc != IntPtr.Zero && dib.OldBitmap != IntPtr.Zero)
                gdi.SelectObject(dib.Dc, dib.OldBitmap);
            if (dib.Bitmap != IntPtr.Zero)
                gdi.DeleteObject(dib.Bitmap);
            if (dib.Dc != IntPtr.Zero)
                gdi.DeleteDC(dib.Dc);
            dib.Dc = IntPtr.Zero;
            dib.Bitmap = IntPtr.Zero;
            dib.OldBitmap = IntPtr.Zero;
            dib.Bits = IntPtr.Zero;
        }

        private static bool CreateScratchDib(out ScratchDib dib, IntPtr screenDC, int width, int height, ushort bpp)
        {
            dib = new ScratchDib();
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return false;
            dib.Dc = gdi.CreateCompatibleDC(screenDC);
            if (dib.Dc == IntPtr.Zero)
                return false;

            var info = Marshal.AllocHGlobal(52);
            try
            {
                InitCaptureHeader(info, width, height, bpp);
                IntPtr bits;
                dib.Bitmap = gdi.CreateDIBSection(screenDC, info, Gdi32Api.DibRgbColors, out bits, IntPtr.Zero, 0);
                if (dib.Bitmap == IntPtr.Zero || bits == IntPtr.Zero)
                {
                    DestroyScratchDib(ref dib);
                    return false;
                }
                dib.Bits = bits;
            }
            finally
            {
                Marshal.FreeHGlobal(info);
            }
            dib.OldBitmap = gdi.SelectObject(dib.Dc, dib.Bitmap);
            if (dib.OldBitmap == IntPtr.Zero)
            {
                DestroyScratchDib(ref dib);
                return false;
            }
            return true;
        }

        private static ulong MonotonicNs()
        {
            return (ulong)(Stopwatch.GetTimestamp() * (1000000000.0 / Stopwatch.Frequency));
        }

        private static ulong TimeBltBest3(Gdi32Api gdi, IntPtr dstDC, int width, int height,
            IntPtr srcDC, int srcX, int srcY)
        {
            ulong best = ulong.MaxValue;
            for (var i = 0; i < 3; i++)
            {
                var start = MonotonicNs();
                var ok = gdi.BitBlt(dstDC, 0, 0, width, height, srcDC, srcX, srcY, Gdi32Api.Srccopy);
                var elapsed = MonotonicNs() - start;
                if (ok == 0)
                    return 0;
                if (elapsed < best)
                    best = elapsed;
            }
            return best;
        }

        private static ulong TimeStretchBest3(Gdi32Api gdi, IntPtr dstDC, int dstW, int dstH,
            IntPtr srcDC, int srcW, int srcH, int srcX, int srcY)
        {
            ulong best = ulong.MaxValue;
            for (var i = 0; i < 3; i++)
            {
                var start = MonotonicNs();
                var ok = gdi.StretchBlt(dstDC, 0, 0, dstW, dstH, srcDC, srcX, srcY, srcW, srcH, Gdi32Api.Srccopy);
                var elapsed = MonotonicNs() - start;
                if (ok == 0)
                    return 0;
                if (elapsed < best)
                    best = elapsed;
            }
            return best;
        }

        private static void RunCaptureProbe(WinCaptureState state)
        {
            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return;

            var width = state.Width;
            var height = state.Height;
            var screenDC = AcquireScreenDC(state);
            if (screenDC == IntPtr.Zero)
            {
                DropScreenDC(state);
                return;
            }

            gdi.BitBlt(state.MemDC, 0, 0, width, height, screenDC, state.SrcX, state.SrcY, Gdi32Api.Srccopy);

            var fullNs = TimeBltBest3(gdi, state.MemDC, width, height, screenDC, state.SrcX, state.SrcY);
            ulong crop50Ns = 0;
            ulong crop25Ns = 0;
            ulong stccNs = 0;
            ulong sthtNs = 0;
            ulong dib16Ns = 0;

            ScratchDib half;
            if (CreateScratchDib(out half, screenDC, width / 2, height / 2, 32))
            {
                crop50Ns = TimeBltBest3(gdi, half.Dc, width / 2, height / 2, screenDC, state.SrcX, state.SrcY);
                DestroyScratchDib(ref half);
            }

            ScratchDib quarter;
            if (CreateScratchDib(out quarter, screenDC, width / 4, height / 4, 32))
            {
                crop25Ns = TimeBltBest3(gdi, quarter.Dc, width / 4, height / 4, screenDC, state.SrcX, state.SrcY);

                gdi.SetStretchBltMode(quarter.Dc, Gdi32Api.ColorOnColor);
                stccNs = TimeStretchBest3(gdi, quarter.Dc, width / 4, height / 4, screenDC, width, height,
                    state.SrcX, state.SrcY);

                state.GateHalftoneOk = gdi.SetStretchBltMode(quarter.Dc, Gdi32Api.HalfTone) != 0;
                if (state.GateHalftoneOk)
                    sthtNs = TimeStretchBest3(gdi, quarter.Dc, width / 4, height / 4, screenDC, width, height,
                        state.SrcX, state.SrcY);

                DestroyScratchDib(ref quarter);
            }

            ScratchDib dib16;
            if (CreateScratchDib(out dib16, screenDC, width, height, 16))
            {
                dib16Ns = TimeBltBest3(gdi, dib16.Dc, width, height, screenDC, state.SrcX, state.SrcY);
                DestroyScratchDib(ref dib16);
            }

            var probeUsable = fullNs != 0 && crop25Ns != 0;
            var bytesBound = probeUsable && crop25Ns * 2 < fullNs;

            state.Dib16Allowed = bytesBound && dib16Ns != 0 && dib16Ns * 4 < fullNs * 3;
            var stretchNs = (sthtNs != 0 && sthtNs < stccNs) ? sthtNs : stccNs;
            state.GateAllowed = probeUsable && stretchNs != 0 && stretchNs * 2 < fullNs && width >= 4 && height >= 4;
            state.GateMode = (state.GateHalftoneOk && sthtNs != 0 && stccNs != 0 && sthtNs * 2 <= stccNs * 3)
                ? Gdi32Api.HalfTone
                : Gdi32Api.ColorOnColor;
            state.ProbeRan = true;

#if DEBUG
            Logger.Info("[probe] full={0} crop50={1} crop25={2} stcc={3} stht={4} dib16={5} ms; gate={6} mode={7} bpp16={8} ({9}x{10})",
                fullNs / 1000000, crop50Ns / 1000000, crop25Ns / 1000000, stccNs / 1000000, sthtNs / 1000000,
                dib16Ns / 1000000, state.GateAllowed ? 1 : 0, state.GateMode, state.Dib16Allowed ? 1 : 0,
                width, height);
#endif
        }

        internal static WinCaptureState CreateCaptureState(ScreenDevice device)
        {
            var state = new WinCaptureState();
            state.UseDib = true;
            state.Bpp = 32;
            state.VirtualX = device.Left;
            state.VirtualY = device.Top;
            state.SrcX = device.Left;
            state.SrcY = device.Top;
            state.DeviceNameValid = MatchDeviceName(device, out state.DeviceName);

            state.Bmi = Marshal.AllocHGlobal(52);

            if (!RebuildCaptureObjects(state, (int)device.Width, (int)device.Height, state.Bpp))
            {
                DropScreenDC(state);
                Marshal.FreeHGlobal(state.Bmi);
                return null;
            }

            RunCaptureProbe(state);

            return state;
        }

        internal static void DestroyCaptureState(WinCaptureState state)
        {
            if (state == null)
                return;

            ReleaseGdiObjects(state);
            DropScreenDC(state);
            if (state.Bmi != IntPtr.Zero)
            {
                Marshal.FreeHGlobal(state.Bmi);
                state.Bmi = IntPtr.Zero;
            }
        }

        private static void ConvertBgraToRgb(byte[] bgra, byte[] rgb, uint pixelCount)
        {
            uint src = 0;
            uint dst = 0;
            for (var i = 0u; i < pixelCount; i++)
            {
                rgb[dst] = bgra[src + 2];
                rgb[dst + 1] = bgra[src + 1];
                rgb[dst + 2] = bgra[src];
                src += 4;
                dst += 3;
            }
        }

        private static void ConvertBgr565ToRgb(byte[] bgr565, byte[] rgb, uint width, uint height, uint strideBytes)
        {
            for (var row = 0u; row < height; row++)
            {
                uint src = row * strideBytes;
                uint dst = row * width * 3;
                for (var i = 0u; i < width; i++)
                {
                    var px = (ushort)(bgr565[src] | (bgr565[src + 1] << 8));
                    src += 2;
                    var r5 = (uint)((px >> 11) & 0x1F);
                    var g6 = (uint)((px >> 5) & 0x3F);
                    var b5 = (uint)(px & 0x1F);
                    rgb[dst] = (byte)((r5 << 3) | (r5 >> 2));
                    rgb[dst + 1] = (byte)((g6 << 2) | (g6 >> 4));
                    rgb[dst + 2] = (byte)((b5 << 3) | (b5 >> 2));
                    dst += 3;
                }
            }
        }

        internal static bool Capture(ScreenDevice device, byte[] buffer, WinCaptureState captureState,
            CaptureOptions options, CaptureStatus status)
        {
            if (captureState == null)
            {
                var state = CreateCaptureState(device);
                if (state == null)
                    return false;
                var result = Capture(device, buffer, state, options, status);
                DestroyCaptureState(state);
                return result;
            }

            Gdi32Api gdi;
            if (!Gdi32Api.TryCreateGdi32(out gdi))
                return false;

            var width = (int)device.Width;
            var height = (int)device.Height;
            var state2 = captureState;

            // Display-mode change since the state was built: rebuild everything
            if (width != state2.Width || height != state2.Height)
            {
                if (!RebuildCaptureObjects(state2, width, height, state2.Bpp))
                    return false;
            }

            var wantBpp = (options != null && options.BitsPerPixel == 16 &&
                           state2.ProbeRan && state2.Dib16Allowed) ? (ushort)16 : (ushort)32;
            if (wantBpp != state2.Bpp)
            {
                if (!RebuildCaptureObjects(state2, width, height, wantBpp))
                    return false;
                if (status != null)
                    status.DepthChanged = true;
            }

            var gateSkipped = false;
            var gateEligible = options != null && options.AllowSkip && state2.ProbeRan &&
                               state2.GateAllowed && (status == null || !status.DepthChanged);
            if (gateEligible && EnsureGateObjects(state2))
            {
                var screenDC = AcquireScreenDC(state2);
                if (screenDC == IntPtr.Zero)
                {
                    DropScreenDC(state2);
                    return false;
                }

                var gateOk = gdi.SetStretchBltMode(state2.GateMemDC, state2.GateMode) != 0;
                if (gateOk)
                    gateOk = gdi.StretchBlt(state2.GateMemDC, 0, 0, (int)state2.GateWidth, (int)state2.GateHeight,
                        screenDC, state2.SrcX, state2.SrcY, width, height, Gdi32Api.Srccopy) != 0;

                if (gateOk)
                {
                    // gateBits is read as raw memory below - drain the GDI batch
                    gdi.GdiFlush();
                    var gateBytes = (int)(state2.GateWidth * state2.GateHeight * 4);
                    state2.EnsureScratch((uint)gateBytes);
                    Marshal.Copy(state2.GateBits, state2.Scratch, 0, gateBytes);
                    var resyncDue = state2.GateSkipStreak >= GateResyncInterval;
                    if (state2.GateValid && !resyncDue && BytesEqual(state2.Scratch, state2.GatePrev, gateBytes))
                    {
                        gateSkipped = true;
                        state2.GateSkipStreak++;
                        if (status != null)
                            status.FrameUnchanged = true;
                    }
                    else
                    {
                        Array.Copy(state2.Scratch, state2.GatePrev, gateBytes);
                        state2.GateValid = true;
                        state2.GateSkipStreak = 0;
                    }
                }
                else
                {
                    // The gate capture itself failed; its baseline is not trustworthy
                    state2.GateValid = false;
                }
            }
            else
            {
                state2.GateValid = false;
            }

            if (status != null)
                status.BitsPerPixel = state2.Bpp;

            if (gateSkipped)
                return true;

            for (var attempt = 0; ; attempt++)
            {
                var screenDC = AcquireScreenDC(state2);
                if (screenDC == IntPtr.Zero)
                {
                    DropScreenDC(state2);
                    return false;
                }

                var blit = gdi.BitBlt(state2.MemDC, 0, 0, width, height, screenDC, state2.SrcX, state2.SrcY,
                    Gdi32Api.Srccopy);

                if (blit == 0)
                {
                    if (attempt >= 1)
                        return false;

                    DropScreenDC(state2);
                    if (state2.UseDib)
                    {
                        state2.UseDib = false;
#if DEBUG
                        Logger.Warning("capture blt failed, degrading to getdibits");
#endif
                    }
                    if (!RebuildGdiObjects(state2, width, height, state2.Bpp))
                        return false;
                    continue;
                }

                if (state2.UseDib)
                {
                    // bgra is read as raw memory below - drain the GDI batch
                    gdi.GdiFlush();
                    break;
                }

                var bgraNeeded = DibStrideBytes(width, state2.Bpp) * (uint)height;
                if (state2.BgraSize < bgraNeeded || state2.Bgra == IntPtr.Zero)
                {
                    if (state2.Bgra != IntPtr.Zero && !state2.BgraIsDibSection)
                        Marshal.FreeHGlobal(state2.Bgra);
                    state2.Bgra = Marshal.AllocHGlobal((int)bgraNeeded);
                    state2.BgraSize = bgraNeeded;
                    state2.BgraIsDibSection = false;
                }

                gdi.SelectObject(state2.MemDC, state2.OldBitmap);
                var scanLines = gdi.GetDIBits(state2.MemDC, state2.Bitmap, 0, (uint)height, state2.Bgra,
                    state2.Bmi, Gdi32Api.DibRgbColors);
                gdi.SelectObject(state2.MemDC, state2.Bitmap);
                if (scanLines != 0)
                    break;

                if (attempt >= 1)
                    return false;

                DropScreenDC(state2);
                if (!RebuildGdiObjects(state2, width, height, state2.Bpp))
                    return false;
            }

            var captureBytes = DibStrideBytes(width, state2.Bpp) * (uint)height;
            state2.EnsureScratch(captureBytes);
            Marshal.Copy(state2.Bgra, state2.Scratch, 0, (int)captureBytes);
            var pixelCount = device.Width * device.Height;
            if (state2.Bpp == 16)
                ConvertBgr565ToRgb(state2.Scratch, buffer, device.Width, device.Height, DibStrideBytes(width, 16));
            else
                ConvertBgraToRgb(state2.Scratch, buffer, pixelCount);

            return true;
        }

        private static bool BytesEqual(byte[] a, byte[] b, int count)
        {
            for (var i = 0; i < count; i++)
                if (a[i] != b[i])
                    return false;
            return true;
        }
    }
}
