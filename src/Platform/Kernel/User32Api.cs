using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    internal class User32Api
    {
        internal const uint DisplayDeviceActive = 0x00000001;
        internal const uint DisplayDevicePrimaryDevice = 0x00000004;
        internal const uint EnumCurrentSettings = 0xFFFFFFFF;
        internal const int DisplayDeviceSize = 840;
        internal const int DisplayDeviceStateFlagsOffset = 324;
        internal const int DisplayDeviceNameOffset = 4; 
        internal const int DevModeSize = 220;
        internal const int DevModeSizeOffset = 68;
        internal const int DevModePositionXOffset = 76;
        internal const int DevModePositionYOffset = 80;
        internal const int DevModePelsWidthOffset = 172;
        internal const int DevModePelsHeightOffset = 176;

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int EnumDisplayDevicesDelegate(IntPtr device, uint index, IntPtr deviceInfo, uint flags);

        [UnmanagedFunctionPointer(CallingConvention.StdCall, CharSet = CharSet.Unicode)]
        public delegate int EnumDisplaySettingsDelegate(string deviceName, uint mode, IntPtr devMode);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate IntPtr GetDCDelegate(IntPtr hWnd);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate int ReleaseDCDelegate(IntPtr hWnd, IntPtr hDC);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void DisableProcessWindowsGhostingDelegate();

        public EnumDisplayDevicesDelegate EnumDisplayDevicesW;
        public EnumDisplaySettingsDelegate EnumDisplaySettingsW;
        public GetDCDelegate GetDC;
        public ReleaseDCDelegate ReleaseDC;
        // Not one of the screen's exports: the host window's switch (HostWindow) rides this
        // binder because it is the same module. Null when the export is missing - the switch's
        // caller checks, and the screen's four stay the ones this binder requires.
        public DisableProcessWindowsGhostingDelegate DisableProcessWindowsGhosting;
        public IntPtr ModuleHandle;

        private static User32Api _cachedInstance;

        private User32Api(IntPtr moduleHandle, EnumDisplayDevicesDelegate enumDisplayDevices,
            EnumDisplaySettingsDelegate enumDisplaySettings, GetDCDelegate getDC, ReleaseDCDelegate releaseDC,
            DisableProcessWindowsGhostingDelegate disableProcessWindowsGhosting)
        {
            ModuleHandle = moduleHandle;
            EnumDisplayDevicesW = enumDisplayDevices;
            EnumDisplaySettingsW = enumDisplaySettings;
            GetDC = getDC;
            ReleaseDC = releaseDC;
            DisableProcessWindowsGhosting = disableProcessWindowsGhosting;
        }

        public static bool TryCreateUser32(out User32Api instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            const string module = "user32.dll";
            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb(module);
            if (moduleHandle == IntPtr.Zero)
            {
                NtdllApi ntdll;
                if (NtdllApi.TryCreateNtdll(out ntdll) && ntdll != null)
                    moduleHandle = ntdll.LoadDll(module);
                if (moduleHandle == IntPtr.Zero)
                    return false;
            }

            var enumDisplayDevices = PebWalker.ResolveDelegate<EnumDisplayDevicesDelegate>(module, "EnumDisplayDevicesW");
            var enumDisplaySettings = PebWalker.ResolveDelegate<EnumDisplaySettingsDelegate>(module, "EnumDisplaySettingsW");
            var getDC = PebWalker.ResolveDelegate<GetDCDelegate>(module, "GetDC");
            var releaseDC = PebWalker.ResolveDelegate<ReleaseDCDelegate>(module, "ReleaseDC");
            if (enumDisplayDevices == null || enumDisplaySettings == null || getDC == null || releaseDC == null)
                return false;

            var disableProcessWindowsGhosting = PebWalker.ResolveDelegate<DisableProcessWindowsGhostingDelegate>(module, "DisableProcessWindowsGhosting");

            _cachedInstance = new User32Api(moduleHandle, enumDisplayDevices, enumDisplaySettings, getDC, releaseDC, disableProcessWindowsGhosting);
            instance = _cachedInstance;
            return true;
        }
    }
}
