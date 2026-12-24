using System;

namespace CSharpAgent
{
    // The host's window. The 0x0B chain runs this agent on the host's own thread (mshta's
    // interface thread) and never gives it back: the native inject puts the PIC agent's native
    // loop on it, and a window whose thread stopped pumping is GHOSTED by Windows - dwm.exe's
    // UNOWNED copy of it, owning a taskbar button however well the original was hidden (the
    // .NET inject alone leaves the window answering). DisableProcessWindowsGhosting switches
    // that off for the whole process; called at the last moment before the thread parks, it
    // only sets a flag - the parked window stays where the host master put it.
    internal static class HostWindow
    {
        private static int _ghostingDisabled;

        // How many times the switch was made (the tests read it: once per process start).
        internal static int GhostingDisabled
        {
            get { return _ghostingDisabled; }
        }

        // Switches window ghosting off for this process. False only when user32.dll could not be
        // bound or does not export the switch - the agent goes on either way.
        internal static bool DisableGhosting()
        {
            User32Api user32;
            if (!User32Api.TryCreateUser32(out user32) || user32.DisableProcessWindowsGhosting == null)
                return false;
            user32.DisableProcessWindowsGhosting();
            _ghostingDisabled++;
            return true;
        }
    }
}
