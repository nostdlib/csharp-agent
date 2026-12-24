using System;

namespace CSharpAgent
{
    // What this agent does about the window of the HOST it was loaded into.
    //
    // Loaded by the 0x0B UpgradeNetFramework chain it runs on the host's own thread - mshta's
    // interface thread - and Beacon.Run never gives that thread back: from the first dial on it
    // pumps no message, and every window it owns is hung for the rest of the process's life. The
    // JScript host master parks mshta's window off-screen and keeps it out of the taskbar (an
    // owned window without the taskbar style). A hung window loses that: seconds after the
    // thread stops pumping, Windows answers it with a GHOST - dwm.exe's own copy of the window,
    // same rectangle, titled with the document's URL or path - and the ghost is an UNOWNED
    // window, so it owns a taskbar button however well the original was hidden. The ghost is
    // what puts the host back on the victim's taskbar after the .NET inject. The native upgrade
    // that may follow changes nothing here: the PIC agent rides this same thread.
    //
    // DisableProcessWindowsGhosting switches ghosting off for the whole process, and it is
    // called at the last moment before the thread parks. It only sets a flag in the window
    // manager's bookkeeping of the process - no window, no message, nothing to wait for - and a
    // process whose windows never hang loses nothing by it. The parked window itself is left
    // exactly where the host master put it.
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
