using System;
using System.Runtime.CompilerServices;
using CSharpAgent;

namespace CSharpAgentTests
{
    // The host's window (HostWindow): the switch that keeps a hung host window from being
    // ghosted back onto the taskbar, and its place in the start path.
    internal static class HostWindowTests
    {
        // The export binds from the process's own user32.dll, and the call is safe to repeat:
        // it sets a flag, returns nothing and throws nothing.
        internal static void GhostingIsSwitchedOffForTheProcess()
        {
            int before = HostWindow.GhostingDisabled;
            TestProgram.Check(HostWindow.DisableGhosting(), "user32.dll answered DisableProcessWindowsGhosting");
            TestProgram.Check(HostWindow.DisableGhosting(), "a second call is harmless");
            TestProgram.Eq(before + 2, HostWindow.GhostingDisabled, "each call is counted once");

            // The same binder the screen rides (User32Api): its four exports are what it requires,
            // the switch rides along and is checked on its own.
            User32Api user32;
            TestProgram.Check(User32Api.TryCreateUser32(out user32) && user32.DisableProcessWindowsGhosting != null,
                "the binder resolves the export and keeps the instance");
        }

        // The start path makes the switch BEFORE the session loop parks the thread. Program is
        // entered once per process, through its type's initializer, so this test is the first
        // place anything touches the type: H_URL names a URL that is not a WebSocket one, which
        // makes the loop return at once without a socket, and the count says the switch came
        // first. Run after GhostingIsSwitchedOffForTheProcess: that one leaves the binder warm,
        // this one would still work with it cold.
        internal static void TheStartPathSwitchesGhostingOffBeforeTheLoop()
        {
            int before = HostWindow.GhostingDisabled;
            Environment.SetEnvironmentVariable("H_URL", "ftp://nowhere.invalid/");
            RuntimeHelpers.RunClassConstructor(typeof(Program).TypeHandle);
            TestProgram.Eq(before + 1, HostWindow.GhostingDisabled, "the start path switched ghosting off once, before the loop");
        }
    }
}
