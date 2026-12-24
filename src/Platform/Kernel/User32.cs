using System;
using System.Runtime.InteropServices;

namespace CSharpAgent
{
    // user32.dll's one export this agent calls, bound the way AdvApi binds its own: the module is
    // taken from the PEB when the process already carries it (a windowed script host always does)
    // and loaded through ntdll when it does not, so the image imports nothing.
    internal class User32
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        public delegate void DisableProcessWindowsGhostingDelegate();

        public DisableProcessWindowsGhostingDelegate DisableProcessWindowsGhosting;
        public IntPtr ModuleHandle;
        private static User32 _cachedInstance;

        private User32(IntPtr moduleHandle, DisableProcessWindowsGhostingDelegate disableProcessWindowsGhosting)
        {
            ModuleHandle = moduleHandle;
            DisableProcessWindowsGhosting = disableProcessWindowsGhosting;
        }

        public static bool TryCreateUser32(out User32 instance)
        {
            instance = null;
            if (_cachedInstance != null)
            {
                instance = _cachedInstance;
                return true;
            }

            IntPtr moduleHandle = PebWalker.ResolveModuleFromPeb("user32.dll");
            if (moduleHandle == IntPtr.Zero)
            {
                NtdllApi ntdll;
                if (NtdllApi.TryCreateNtdll(out ntdll) && ntdll != null)
                    moduleHandle = ntdll.LoadDll("user32.dll");
                if (moduleHandle == IntPtr.Zero)
                    return false;
            }

            var disableProcessWindowsGhosting = PebWalker.ResolveDelegate<DisableProcessWindowsGhostingDelegate>("user32.dll", "DisableProcessWindowsGhosting");
            if (disableProcessWindowsGhosting == null)
                return false;

            _cachedInstance = new User32(moduleHandle, disableProcessWindowsGhosting);
            instance = _cachedInstance;
            return true;
        }
    }
}
