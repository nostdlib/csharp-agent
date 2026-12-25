using System;
using System.Collections.Generic;

namespace CSharpAgentTests
{
    // The console runner of the agent's tests (the listing tests, the dial tests, the TLS
    // buffer tests): no framework, one line per check, one line per test, an exit code that
    // is 0 only when every check held. Its last line carries "CHECKS PASSED" exactly when
    // everything did - that is what CI looks for.
    internal delegate void Test();

    internal static class TestProgram
    {
        private static int _failed;
        private static int _checks;

        private static int Main(string[] args)
        {
            // The runtime the process really runs on: a v2.0 image on a machine without the
            // .NET Framework 2.0 runtime is hosted by CLR 4, and the log says so here.
            Version clr = Environment.Version;
            Console.Out.WriteLine("CLR " + clr + " (" + (IntPtr.Size == 8 ? "64" : "32") + "-bit test host)");

            Test[] tests =
            {
                ListingTests.RequestBlockParses,
                ListingTests.RequestBlockRefusesWhatItCannotRead,
                ListingTests.OpenEntryCountIsClamped,
                ListingTests.CauseCodes,
                ListingTests.EntryWireBytes,
                ListingTests.WholeDirectoryIsOneFrame,
                ListingTests.EntryFields,
                ListingTests.NamesSurviveTheWire,
                ListingTests.EmptyDirectoryIsAnEmptyWholeListing,
                ListingTests.RootsAreDrives,
                ListingTests.PagesWalkTheDirectory,
                ListingTests.FullLastPageEndsWithAnEmptyOne,
                ListingTests.NextForAnUnknownCursorIsRefused,
                ListingTests.CloseReleasesTheListing,
                ListingTests.MalformedRequestsAreRefused,
                ListingTests.UnlistablePathsCarryTheirCause,
                ListingTests.EveryReplyEchoesItsCorrelationId,
                ListingTests.FifthListingEvictsTheLeastRecentlyUsed,
                ListingTests.CloseAllReleasesEveryListing,
                ListingTests.PageStopsAtItsByteCeiling,
                ListingTests.PageStopsAtItsTimeBudget,
                ListingTests.WideDirectoryArrivesInBoundedPages,

                // The write-side file commands (FsWriteTests): the request shapes, the refused roots,
                // then against directories the tests build.
                FsWriteTests.WriteRequestRejections,
                FsWriteTests.WritePathLimits,
                FsWriteTests.PathRequestRejections,
                FsWriteTests.DeleteDirectoryRequest,
                FsWriteTests.DeleteDirectoryRefusesRoots,
                FsWriteTests.UnknownOpcodeStillAnswers2,
                FsWriteTests.WriteFileCreatesAndExtends,
                FsWriteTests.EmptyChunkMakesAnEmptyFile,
                FsWriteTests.FirstChunkTruncatesAppendExtends,
                FsWriteTests.WriteRefusalsCarryTheirCause,
                FsWriteTests.CreateDirectoryIsSingleLevel,
                FsWriteTests.DeleteDirectoryEmptyOnly,
                FsWriteTests.DeleteDirectoryWalksTheTree,
                FsWriteTests.DeleteDirectoryStopsAtTheDepthCap,
                FsWriteTests.DeleteDirectoryRemovesALinkAsTheLink,
                FsWriteTests.DeleteFileRemovesTheFile,

                // The dial sequence (DialPlanTests): recording stand-ins, no socket.
                DialPlanTests.EdgeAddressesAreTheSharedFive,
                DialPlanTests.TheWaitsAreTheAgreedOnes,
                DialPlanTests.LocalHostNamesTakeNeitherPath,
                DialPlanTests.ANameIsDialedThroughTheEdgesThenResolved,
                DialPlanTests.TheFirstEdgeThatAcceptsEndsTheDial,
                DialPlanTests.TheRememberedEdgeGoesFirst,
                DialPlanTests.AForgottenEdgeFallsBackToTheWholeList,
                DialPlanTests.ANameEveryEdgeAnsweredSkipsTheEdgesFromThenOn,
                DialPlanTests.AFailedEdgeAttemptIsNoAnswer,
                DialPlanTests.EveryEdgeFailingReportsTheLastFailures,
                DialPlanTests.AnUnresolvableNameReportsTheResolver,
                DialPlanTests.NoEdgesMeansTheResolverAlone,
                DialPlanTests.WithoutAMemoryNothingIsRemembered,
                DialPlanTests.WithoutATraceNothingIsRefused,
                DialPlanTests.TheClockEndsTheDialBetweenAttempts,
                DialPlanTests.TheClockCutsEachWaitToWhatIsLeft,
                DialPlanTests.AnAddressLiteralIsDialedDirectly,
                DialPlanTests.TheLoopbackNameIsDialedDirectly,
                DialPlanTests.ANameRidesEveryEdgeDial,
                DialPlanTests.TheEdgeThatTakesTheDialIsRemembered,
                DialPlanTests.ANameNoEdgeServesIsResolvedAfterTheEdges,
                DialPlanTests.TheIdentityHeadersRideEveryAttempt,
                DialPlanTests.TheClockBoundsTheWaitsOfEveryAttempt,
                DialPlanTests.AHandshakeHeaderOfTheCallerIsRefused,

                // The TLS layer's buffer (TlsBufferTests): the byte container alone, no socket.
                TlsBufferTests.AFreshBufferTakesItsFirstBytes,
                TlsBufferTests.AClearedBufferGrowsAgain,
                TlsBufferTests.GrowthCarriesTheLiveBytes,
                TlsBufferTests.GrowthLeavesTheConsumedBytesBehind,
                TlsBufferTests.AConsumePastTheHalfCompacts,
                TlsBufferTests.SetSizeOnAFreshBufferSizesIt,
                TlsBufferTests.ABorrowedBufferNeverGrows,
                TlsBufferTests.ReadsStopAtTheEnd,

                // The machine uuid's SMBIOS walk (IdentityTests): a raw table, no firmware.
                IdentityTests.TheUuidIsByteOrderedWhateverTheTableVersion,
                IdentityTests.ANotSetUuidFallsThroughToTheNextStructure,
                IdentityTests.ATableWithoutAUuidYieldsNone,
                IdentityNameTests.CyrillicNamesRideAsUtf8,

                // The host's window (HostWindowTests): ghosting is switched off before the
                // session loop parks the host's thread. Last on purpose - the start-path test
                // is the one place that enters Program, and it must be the first.
                HostWindowTests.GhostingIsSwitchedOffForTheProcess,
                HostWindowTests.TheStartPathSwitchesGhostingOffBeforeTheLoop,
            };

            foreach (Test test in tests)
            {
                string name = test.Method.Name;
                int before = _failed;
                try
                {
                    // Every listing the test before this one left open is gone: tests share the one table.
                    CSharpAgent.ListingCursors.Default.CloseAll();
                    test();
                }
                catch (Exception ex)
                {
                    _failed++;
                    Console.Out.WriteLine("FAIL " + name + " threw " + ex.GetType().Name + ": " + ex.Message);
                    Console.Out.WriteLine(ex.StackTrace);
                }
                Console.Out.WriteLine((_failed == before ? "ok   " : "FAIL ") + "test " + name);
            }

            string last = _failed == 0
                ? "ALL CHECKS PASSED (" + _checks + " checks, " + tests.Length + " tests)"
                : "FAILED: " + _failed + " check(s) of " + _checks + " failed";
            Console.Out.WriteLine(last);
            return _failed == 0 ? 0 : 1;
        }

        internal static void Check(bool condition, string what)
        {
            _checks++;
            if (condition)
            {
                Console.Out.WriteLine("ok   " + what);
                return;
            }
            _failed++;
            Console.Out.WriteLine("FAIL " + what);
        }

        internal static void Eq(object expected, object actual, string what)
        {
            Check(object.Equals(expected, actual), what + " (" + actual + ", expected " + expected + ")");
        }

        internal static void BytesEq(byte[] expected, byte[] actual, string what)
        {
            Check(Same(expected, actual), what + " (" + Hex(actual) + ", expected " + Hex(expected) + ")");
        }

        internal static bool Same(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length)
                return false;
            for (var i = 0; i < a.Length; i++)
                if (a[i] != b[i])
                    return false;
            return true;
        }

        internal static string Hex(byte[] bytes)
        {
            return BitConverter.ToString(bytes).Replace('-', ' ').ToLowerInvariant();
        }

        /// <summary>A directory built for a test, removed again when the test is done.</summary>
        internal sealed class Fixture : IDisposable
        {
            private Fixture()
            {
                Root = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
                    "c2-cs-tests-" + Guid.NewGuid().ToString("N"));
                System.IO.Directory.CreateDirectory(Root);
            }

            internal string Root;

            internal static Fixture Create()
            {
                return new Fixture();
            }

            internal string FileOf(string name, int size)
            {
                string path = System.IO.Path.Combine(Root, name);
                byte[] data = new byte[size];
                for (var i = 0; i < size; i++)
                    data[i] = (byte)(i * 7);
                System.IO.File.WriteAllBytes(path, data);
                return path;
            }

            internal string Dir(string name)
            {
                string path = System.IO.Path.Combine(Root, name);
                System.IO.Directory.CreateDirectory(path);
                return path;
            }

            /// <summary>The names the operating system lists, "." and ".." aside, in its own order.</summary>
            internal string[] TruthNames(string dir)
            {
                List<string> names = new List<string>();
                names.AddRange(System.IO.Directory.GetFileSystemEntries(dir));
                for (var i = 0; i < names.Count; i++)
                    names[i] = System.IO.Path.GetFileName(names[i]);
                return names.ToArray();
            }

            public void Dispose()
            {
                // a read-only file refuses to be deleted until the flag is gone
                foreach (string file in System.IO.Directory.GetFiles(Root))
                    System.IO.File.SetAttributes(file, System.IO.FileAttributes.Normal);
                try { System.IO.Directory.Delete(Root, true); }
                catch { }
            }
        }
    }
}
