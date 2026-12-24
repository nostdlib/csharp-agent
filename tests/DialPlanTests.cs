using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using CSharpAgent;

namespace CSharpAgentTests
{
    /// The dial sequence (<see cref="DialPlan"/>) and the WebSocket connect that runs it, each
    /// driven with recording stand-ins for the transports: no socket, no network. The stand-ins
    /// answer as the real ones would - an edge that does not serve the name gives a COMPLETE
    /// answer that is not the upgrade, a tarpit falls short of one - so what is tested is the
    /// order of attempts, what the process remembers, and the clock.

    internal static class DialPlanTests
    {
        private const string Name = "listener.example";
        private const string ResolvedText = "1.2.3.4";           // 0x01020304, what the fake resolver answers
        private const string ForbiddenHead = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
        private const string UpgradeHead = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";

        private static readonly IPAddress[] Edges = DialPlan.GetEdgeAddresses();

        private static string Edge(int index)
        {
            return "edge:" + Edges[index];
        }

        private static string Addr()
        {
            return "addr:" + ResolvedText;
        }

        private static string Joined(params string[] steps)
        {
            return string.Join(" > ", steps);
        }

        private static string Joined(List<string> steps)
        {
            return string.Join(" > ", steps.ToArray());
        }

        /// <summary>Counts the steps of one kind (their prefix) among those a recorder saw.</summary>
        private static int CountPrefix(List<string> steps, string prefix)
        {
            int count = 0;
            for (int i = 0; i < steps.Count; i++)
                if (steps[i].StartsWith(prefix, StringComparison.Ordinal)) count++;
            return count;
        }

        /// <summary>The stand-in for the transports of one test: every attempt in the order it
        /// was made, what each one answered, and whether the resolver was asked.</summary>
        private sealed class Recorder
        {
            internal List<string> Tried = new List<string>();
            /// <summary>The step name to what that attempt returned; a step without an entry
            /// answers <see cref="EdgeDefault"/> or <see cref="ResolvedDefault"/>.</summary>
            internal Dictionary<string, NetError> Outcomes = new Dictionary<string, NetError>(StringComparer.Ordinal);
            /// <summary>What an edge that is not served does: answers completely, without the upgrade.</summary>
            internal NetError EdgeDefault = NetError.Refused;
            /// <summary>What the name's own address does: takes the dial.</summary>
            internal NetError ResolvedDefault = NetError.Ok;
            internal bool ResolveOk = true;
            internal int ResolveCalls;
            internal int SleepMs;
            internal string LastHost;
            internal bool? LastIsEdge;

            internal DialAddressFn DialWith()
            {
                return delegate(string host, IPAddress address, bool isEdge)
                {
                    string step = (isEdge ? "edge:" : "addr:") + address;
                    Tried.Add(step);
                    LastHost = host;
                    LastIsEdge = isEdge;
                    if (SleepMs > 0) Thread.Sleep(SleepMs);
                    NetError outcome;
                    if (!Outcomes.TryGetValue(step, out outcome))
                        outcome = isEdge ? EdgeDefault : ResolvedDefault;
                    return outcome;
                };
            }

            internal ResolveFn ResolveWith()
            {
                return delegate(string host, out IPAddress address)
                {
                    Tried.Add("resolve");
                    ResolveCalls++;
                    LastHost = host;
                    address = IPAddress.FromIPv4(0x01020304);
                    return ResolveOk;
                };
            }
        }

        // ── the plan: what is baked and what the name decides ──────────────────────────

        internal static void EdgeAddressesAreTheSharedFive()
        {
            TestProgram.Eq(5, Edges.Length, "five edge addresses");
            TestProgram.Eq(DialPlan.EdgeAddressCount, Edges.Length, "the count the plan quotes");
            TestProgram.Eq("172.66.147.243", Edges[0].ToString(), "edge address 1, in dial order");
            TestProgram.Eq("104.16.6.189", Edges[1].ToString(), "edge address 2");
            TestProgram.Eq("162.159.137.1", Edges[2].ToString(), "edge address 3");
            TestProgram.Eq("188.114.96.1", Edges[3].ToString(), "edge address 4");
            TestProgram.Eq("108.162.192.1", Edges[4].ToString(), "edge address 5");
        }

        internal static void TheWaitsAreTheAgreedOnes()
        {
            TestProgram.Eq(90000, DialPlan.DialBudgetMs, "one clock for a whole dial");
            TestProgram.Eq(3000, DialPlan.EdgeConnectMs, "the connect wait of an edge address");
            TestProgram.Eq(10000, DialPlan.EdgeReadMs, "the answer wait of an edge address");
            TestProgram.Eq(5000, DialPlan.ResolvedConnectMs, "the connect wait of the resolved address");
            TestProgram.Eq(15000, DialPlan.ResolvedHandshakeMs, "the answer wait of the resolved address");
            TestProgram.Eq(5000, DialPlan.DnsConnectMs, "the connect wait of a resolver server");
            TestProgram.Eq(10000, DialPlan.DnsReadMs, "the answer wait of a resolver server");
        }

        internal static void LocalHostNamesTakeNeitherPath()
        {
            TestProgram.Check(DialPlan.IsLocalHostName("localhost"), "localhost never leaves the machine");
            TestProgram.Check(DialPlan.IsLocalHostName("LOCALHOST"), "any letter case");
            TestProgram.Check(DialPlan.IsLocalHostName("agent.localhost"), "a name under .localhost");
            TestProgram.Check(DialPlan.IsLocalHostName("x.y.localhost"), "any depth under .localhost");
            TestProgram.Check(!DialPlan.IsLocalHostName("localhost.example.net"), "a name that merely starts with localhost is a name");
            TestProgram.Check(!DialPlan.IsLocalHostName("notlocalhost"), "a name that merely ends with localhost is a name");
            TestProgram.Check(!DialPlan.IsLocalHostName("127.0.0.1"), "an address literal is no name");
            TestProgram.Check(!DialPlan.IsLocalHostName(null), "nothing is no name");
        }

        // ── the plan: the order of attempts ───────────────────────────────────────────

        internal static void ANameIsDialedThroughTheEdgesThenResolved()
        {
            Recorder r = new Recorder();
            DialMemory m = new DialMemory();
            DialTrace t = new DialTrace();

            NetError code = DialPlan.Run(Name, Edges, m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "a name every edge refuses is dialled at its resolved address");
            TestProgram.Eq(Joined(Edge(0), Edge(1), Edge(2), Edge(3), Edge(4), "resolve", Addr()), Joined(r.Tried),
                "every edge address in dial order, the resolver, then the resolved address");
            TestProgram.Eq(Name, r.LastHost, "the name rides the dial to the resolved address");
            TestProgram.Eq(false, r.LastIsEdge, "the resolved address is no edge");
            TestProgram.Eq(1, r.ResolveCalls, "the resolver was asked once");
            TestProgram.Eq(5, t.EdgeAttempts, "the trace counts the edge attempts");
            TestProgram.Eq(5, t.EdgeAnswers, "the trace counts the edge answers");
            TestProgram.Check(t.Resolved, "the trace names the resolver");
            TestProgram.Check(!m.HasGoodEdge, "a resolved address is no edge to remember");
            TestProgram.Check(m.EdgesRefused, "every edge answered: later dials skip them");
        }

        internal static void TheFirstEdgeThatAcceptsEndsTheDial()
        {
            Recorder r = new Recorder();
            r.Outcomes[Edge(2)] = NetError.Ok;
            DialMemory m = new DialMemory();
            DialTrace t = new DialTrace();

            NetError code = DialPlan.Run(Name, Edges, m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the third address took the dial");
            TestProgram.Eq(Joined(Edge(0), Edge(1), Edge(2)), Joined(r.Tried), "two refusals, then nothing more");
            TestProgram.Eq(0, r.ResolveCalls, "the resolver was never asked");
            TestProgram.Eq(3, t.EdgeAttempts, "three edge attempts");
            TestProgram.Eq(2, t.EdgeAnswers, "two of them answered");
            TestProgram.Check(!t.Resolved, "the trace names no resolver");
            TestProgram.Check(m.HasGoodEdge, "the edge that took the dial is remembered");
            TestProgram.Eq(Edges[2].ToString(), m.GoodEdge.ToString(), "that address, and no other");
            TestProgram.Check(!m.EdgesRefused, "not every edge answered");
        }

        internal static void TheRememberedEdgeGoesFirst()
        {
            Recorder r = new Recorder();
            r.Outcomes[Edge(1)] = NetError.Ok;
            DialMemory m = new DialMemory();
            DialPlan.Run(Name, Edges, m, null, null, r.DialWith(), r.ResolveWith());
            r.Tried.Clear();

            NetError code = DialPlan.Run(Name, Edges, m, null, null, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the remembered edge takes the next dial too");
            TestProgram.Eq(Joined(Edge(1)), Joined(r.Tried), "the remembered edge alone");
            TestProgram.Eq(0, r.ResolveCalls, "the resolver was never asked");
        }

        internal static void AForgottenEdgeFallsBackToTheWholeList()
        {
            Recorder r = new Recorder();
            r.Outcomes[Edge(1)] = NetError.Ok;
            DialMemory m = new DialMemory();
            DialPlan.Run(Name, Edges, m, null, null, r.DialWith(), r.ResolveWith());
            TestProgram.Check(m.HasGoodEdge, "the edge was remembered");
            // The remembered edge no longer answers: a wait that ran out is no answer.
            r.Outcomes[Edge(1)] = NetError.Timeout;
            r.Tried.Clear();

            NetError code = DialPlan.Run(Name, Edges, m, null, null, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the dial ends at the resolved address");
            TestProgram.Eq(Joined(Edge(1), Edge(0), Edge(1), Edge(2), Edge(3), Edge(4), "resolve", Addr()), Joined(r.Tried),
                "the remembered edge first, then every edge address in order, then the resolver");
            TestProgram.Check(!m.HasGoodEdge, "an edge that stopped answering is forgotten");
        }

        internal static void ANameEveryEdgeAnsweredSkipsTheEdgesFromThenOn()
        {
            Recorder r = new Recorder();
            DialMemory m = new DialMemory();
            DialPlan.Run(Name, Edges, m, null, new DialTrace(), r.DialWith(), r.ResolveWith());
            TestProgram.Check(m.EdgesRefused, "every edge answered the first dial");
            r.Tried.Clear();

            NetError code = DialPlan.Run(Name, Edges, m, null, new DialTrace(), r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the dial ends at the resolved address");
            TestProgram.Eq(Joined("resolve", Addr()), Joined(r.Tried), "no edge is tried for a name they all answered");
        }

        internal static void AFailedEdgeAttemptIsNoAnswer()
        {
            Recorder r = new Recorder();
            r.Outcomes[Edge(0)] = NetError.Timeout;
            r.Outcomes[Edge(2)] = NetError.TransportFailed;
            r.Outcomes[Addr()] = NetError.TransportFailed;
            DialMemory m = new DialMemory();
            DialTrace t = new DialTrace();

            NetError code = DialPlan.Run(Name, Edges, m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.TransportFailed, code, "the last dial's failure is the dial's");
            TestProgram.Eq(3, t.EdgeAnswers, "only the three complete answers count");
            TestProgram.Eq(5, t.EdgeAttempts, "every edge was tried");
            TestProgram.Check(!m.EdgesRefused, "two edges fell short of an answer: the edges stay in every later dial");
            r.Tried.Clear();

            DialPlan.Run(Name, Edges, m, null, new DialTrace(), r.DialWith(), r.ResolveWith());

            TestProgram.Eq(5, CountPrefix(r.Tried, "edge:"), "the next dial tries every edge again");
        }

        internal static void EveryEdgeFailingReportsTheLastFailures()
        {
            Recorder r = new Recorder();
            r.EdgeDefault = NetError.Timeout;
            r.Outcomes[Addr()] = NetError.Timeout;
            DialMemory m = new DialMemory();
            DialTrace t = new DialTrace();

            NetError code = DialPlan.Run(Name, Edges, m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Timeout, code, "the resolved dial's failure");
            TestProgram.Eq(0, t.EdgeAnswers, "no edge answered");
            TestProgram.Check(!m.EdgesRefused, "waits that ran out are no answer");

            r.Outcomes[Addr()] = NetError.TransportFailed;
            r.Tried.Clear();

            code = DialPlan.Run(Name, Edges, m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.TransportFailed, code, "the resolved dial's failure, again");
            TestProgram.Eq(6, CountPrefix(r.Tried, "edge:") + CountPrefix(r.Tried, "addr:"), "five edges, then the resolved address");
        }

        internal static void AnUnresolvableNameReportsTheResolver()
        {
            Recorder r = new Recorder();
            r.ResolveOk = false;
            DialMemory m = new DialMemory();

            NetError code = DialPlan.Run(Name, Edges, m, null, new DialTrace(), r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.ResolveFailed, code, "a name that cannot be resolved");
            TestProgram.Eq(Joined(Edge(0), Edge(1), Edge(2), Edge(3), Edge(4), "resolve"), Joined(r.Tried), "nothing is dialled after a failed resolver");
            TestProgram.Check(m.EdgesRefused, "the edges answered before the resolver failed");
        }

        internal static void NoEdgesMeansTheResolverAlone()
        {
            Recorder r = new Recorder();
            DialMemory m = new DialMemory();
            DialTrace t = new DialTrace();

            NetError code = DialPlan.Run(Name, new IPAddress[0], m, null, t, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the resolved address took the dial");
            TestProgram.Eq(Joined("resolve", Addr()), Joined(r.Tried), "no edge, no edge step");
            TestProgram.Eq(0, t.EdgeAttempts, "no edge attempt");
            TestProgram.Check(!m.EdgesRefused, "nothing was refused");
        }

        internal static void WithoutAMemoryNothingIsRemembered()
        {
            Recorder r = new Recorder();
            r.Outcomes[Edge(0)] = NetError.Ok;

            DialPlan.Run(Name, Edges, null, null, null, r.DialWith(), r.ResolveWith());
            r.Outcomes[Edge(0)] = NetError.Refused;
            r.Tried.Clear();
            DialPlan.Run(Name, Edges, null, null, null, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(5, CountPrefix(r.Tried, "edge:"), "with nothing to remember, every edge is tried again");
            TestProgram.Eq(Joined("resolve", Addr()), Joined(r.Tried.GetRange(r.Tried.Count - 2, 2)), "and the name is resolved");
        }

        internal static void WithoutATraceNothingIsRefused()
        {
            Recorder r = new Recorder();
            DialMemory m = new DialMemory();

            // Every edge answers, but no trace is there to tell it: the memory must not learn
            // a refusal it cannot prove.
            NetError code = DialPlan.Run(Name, Edges, m, null, null, r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Ok, code, "the dial ends at the resolved address");
            TestProgram.Check(!m.EdgesRefused, "without a trace the edges stay in every later dial");
        }

        // ── the plan: the clock ───────────────────────────────────────────────────────

        internal static void TheClockEndsTheDialBetweenAttempts()
        {
            Recorder r = new Recorder();
            r.SleepMs = 60;
            // 150 ms of clock against attempts of 60 ms: the third attempt is the last the
            // clock can begin, and it has run out by the time that attempt answered.
            Deadline budget = Deadline.FromNow(150);

            NetError code = DialPlan.Run(Name, Edges, new DialMemory(), budget, new DialTrace(), r.DialWith(), r.ResolveWith());

            TestProgram.Eq(NetError.Timeout, code, "the clock ran out");
            TestProgram.Eq(0, r.ResolveCalls, "the resolver was never reached");
            TestProgram.Check(r.Tried.Count >= 1 && r.Tried.Count <= 3, "between one and three attempts fit the clock (" + r.Tried.Count + ")");
        }

        internal static void TheClockCutsEachWaitToWhatIsLeft()
        {
            Deadline roomy = Deadline.FromNow(60000);
            TestProgram.Eq(DialPlan.EdgeConnectMs, roomy.Bound(DialPlan.EdgeConnectMs), "a roomy clock leaves the connect wait whole");
            TestProgram.Eq(DialPlan.ResolvedHandshakeMs, roomy.Bound(DialPlan.ResolvedHandshakeMs), "and the answer wait whole");
            TestProgram.Check(roomy.RemainingMs() != 0, "a roomy clock has not run out");

            Deadline shortClock = Deadline.FromNow(400);
            Thread.Sleep(250);
            int left = shortClock.RemainingMs();
            TestProgram.Check(left > 0 && left <= 150, "most of a short clock is spent (" + left + " ms left)");
            TestProgram.Eq(left, shortClock.Bound(DialPlan.EdgeConnectMs), "a wait never exceeds what the clock leaves");
            TestProgram.Eq(100, shortClock.Bound(100), "a shorter wait is left alone");
            Thread.Sleep(400);
            TestProgram.Check(shortClock.RemainingMs() == 0, "a spent clock has run out");
            TestProgram.Eq(0, shortClock.Bound(100), "a spent clock leaves nothing to wait");

            TestProgram.Eq(DialPlan.EdgeConnectMs, Deadline.Bound(DialPlan.EdgeConnectMs, null), "no clock: the wait itself");
            TestProgram.Eq(0, Deadline.Bound(DialPlan.EdgeConnectMs, shortClock), "with a spent clock: nothing");
        }

        // ── the connect that runs the plan ────────────────────────────────────────────

        /// <summary>A connector that opens no socket: every attempt's address, port, server
        /// name and two waits are recorded, and the channel it answers with plays a canned HTTP
        /// head and then stays silent.</summary>
        private sealed class FakeConnector : IConnector
        {
            internal List<string> Attempts = new List<string>();
            /// <summary>The head an address answers with; an address without an entry answers
            /// <see cref="DefaultHead"/>.</summary>
            internal Dictionary<string, string> Heads = new Dictionary<string, string>(StringComparer.Ordinal);
            internal string DefaultHead = ForbiddenHead;
            /// <summary>Everything every attempt wrote: its request head, verbatim.</summary>
            internal MemoryStream Sent = new MemoryStream();

            NetError IConnector.Connect(IPAddress address, int port, string tlsServerName, int connectMs, int readMs, out IByteChannel channel)
            {
                Attempts.Add(address + "|" + port + "|" + (tlsServerName ?? "(none)") + "|" + connectMs + "|" + readMs);
                string head;
                if (!Heads.TryGetValue(address.ToString(), out head)) head = DefaultHead;
                channel = new FakeChannel(head, Sent);
                return NetError.Ok;
            }

            internal string Written()
            {
                return Encoding.ASCII.GetString(Sent.ToArray());
            }
        }

        /// <summary>The peer's side of one attempt: what it says, then nothing.</summary>
        private sealed class FakeChannel : IByteChannel
        {
            private byte[] _incoming;
            private int _at;
            private MemoryStream _sent;
            internal bool Closed;

            internal FakeChannel(string head, MemoryStream sent)
            {
                _incoming = Encoding.ASCII.GetBytes(head);
                _sent = sent;
            }

            NetError IByteChannel.Read(byte[] buffer, int offset, int count, int timeoutMs, out int read)
            {
                read = 0;
                if (_at >= _incoming.Length) return NetError.Timeout; // the peer said all it had
                read = _incoming.Length - _at;
                if (read > count) read = count;
                Array.Copy(_incoming, _at, buffer, offset, read);
                _at += read;
                return NetError.Ok;
            }

            NetError IByteChannel.Write(byte[] buffer, int offset, int count, int timeoutMs)
            {
                _sent.Write(buffer, offset, count);
                return NetError.Ok;
            }

            void IByteChannel.Close()
            {
                Closed = true;
            }
        }

        /// <summary>The stand-in resolver: one address for every name.</summary>
        private sealed class FakeResolver : INameResolver
        {
            internal const string Answer = "203.0.113.9";
            internal int Calls;
            internal string LastName;
            internal bool Ok = true;

            bool INameResolver.TryResolve(string host, int timeoutMs, out IPAddress address)
            {
                Calls++;
                LastName = host;
                address = IPAddress.FromIPv4(0xCB007109);
                return Ok;
            }
        }

        private static string Attempt(string address, int port, string serverName, int connectMs, int readMs)
        {
            return address + "|" + port + "|" + serverName + "|" + connectMs + "|" + readMs;
        }

        private static string EdgeAttempt(int index)
        {
            return Attempt(Edges[index].ToString(), 443, Name, DialPlan.EdgeConnectMs, DialPlan.EdgeReadMs);
        }

        /// <summary>The request heads a connector saw, in order: one per attempt.</summary>
        private static List<string> Heads(FakeConnector connector)
        {
            List<string> heads = new List<string>();
            string all = connector.Written();
            int at = 0;
            while (true)
            {
                int end = all.IndexOf("\r\n\r\n", at, StringComparison.Ordinal);
                if (end < 0) break;
                heads.Add(all.Substring(at, end + 4 - at));
                at = end + 4;
            }
            return heads;
        }

        internal static void AnAddressLiteralIsDialedDirectly()
        {
            FakeConnector c = new FakeConnector();
            c.DefaultHead = UpgradeHead;
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("ws://127.0.0.1:5010/x", c, null, null, m, 0, out w);

            TestProgram.Eq(NetError.Ok, code, "the literal took the dial");
            TestProgram.Eq(Joined(Attempt("127.0.0.1", 5010, "(none)", DialPlan.ResolvedConnectMs, DialPlan.ResolvedHandshakeMs)), Joined(c.Attempts),
                "one attempt, the resolved waits: a literal is nobody's edge and needs no resolver");
            string request = c.Written();
            TestProgram.Check(request.StartsWith("GET /x HTTP/1.1\r\nHost: 127.0.0.1:5010\r\n", StringComparison.Ordinal), "the request carries the URL's path and authority");
            TestProgram.Check(request.Contains("Upgrade: websocket\r\n"), "the upgrade header");
            TestProgram.Check(request.Contains("Sec-WebSocket-Version: 13\r\n"), "the version header");
            TestProgram.Check(request.Contains("Sec-WebSocket-Key: "), "a key");
            TestProgram.Check(request.Contains("Connection: Upgrade\r\n\r\n"), "the connection header, then the end of the head");
            TestProgram.Check(!m.HasGoodEdge && !m.EdgesRefused, "a literal is remembered as nothing");
        }

        internal static void TheLoopbackNameIsDialedDirectly()
        {
            // The agent's own resolver answers a loopback name from its own local case - no
            // resolver server is asked, so this needs no network.
            FakeConnector c = new FakeConnector();
            c.DefaultHead = UpgradeHead;
            DohResolver resolver = new DohResolver(c);
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("ws://localhost/x", c, resolver, null, m, 0, out w);

            TestProgram.Eq(NetError.Ok, code, "the loopback address took the dial");
            TestProgram.Eq(Joined(Attempt("127.0.0.1", 80, "(none)", DialPlan.ResolvedConnectMs, DialPlan.ResolvedHandshakeMs)), Joined(c.Attempts),
                "one attempt on the loopback address with the resolved waits, no edge");
            TestProgram.Check(!m.HasGoodEdge && !m.EdgesRefused, "a loopback name is remembered as nothing");

            c.Attempts.Clear();
            TestProgram.Eq(NetError.ResolveFailed, WebSocketClient.Connect("ws://localhost/x", c, null, null, m, 0, out w),
                "no resolver: a loopback name cannot be dialled");
            TestProgram.Eq(0, c.Attempts.Count, "and nothing is tried for it");
        }

        internal static void ANameRidesEveryEdgeDial()
        {
            FakeConnector c = new FakeConnector();
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("wss://" + Name + "/x", c, null, null, m, 0, out w);

            TestProgram.Eq(NetError.ResolveFailed, code, "no resolver: a name no edge serves cannot be dialled");
            TestProgram.Eq(5, c.Attempts.Count, "every edge address was tried");
            for (int i = 0; i < Edges.Length; i++)
                TestProgram.Eq(EdgeAttempt(i), c.Attempts[i], "edge attempt " + (i + 1) + ": the address, the port, the name as server name, the edge waits");
            List<string> heads = Heads(c);
            TestProgram.Eq(5, heads.Count, "one request per attempt");
            for (int i = 0; i < heads.Count; i++)
            {
                TestProgram.Check(heads[i].StartsWith("GET /x HTTP/1.1\r\nHost: " + Name + "\r\n", StringComparison.Ordinal),
                    "attempt " + (i + 1) + ": the listener's name is the authority of a dial to an edge address");
                TestProgram.Check(heads[i].EndsWith("Connection: Upgrade\r\n\r\n", StringComparison.Ordinal), "attempt " + (i + 1) + ": the upgrade head is whole");
            }
            TestProgram.Check(m.EdgesRefused, "every edge answered: the name is remembered as not served there");
        }

        internal static void TheEdgeThatTakesTheDialIsRemembered()
        {
            FakeConnector c = new FakeConnector();
            c.Heads[Edges[3].ToString()] = UpgradeHead;
            DialMemory m = new DialMemory();
            WebSocketClient w;
            string url = "wss://" + Name;

            NetError code = WebSocketClient.Connect(url, c, null, null, m, 0, out w);

            TestProgram.Eq(NetError.Ok, code, "the fourth address took the dial");
            TestProgram.Eq(4, c.Attempts.Count, "three refusals before it");
            TestProgram.Eq(EdgeAttempt(3), c.Attempts[3], "the attempt that took it");
            TestProgram.Check(m.HasGoodEdge, "that edge is remembered");
            TestProgram.Eq(Edges[3].ToString(), m.GoodEdge.ToString(), "that address, and no other");

            c.Attempts.Clear();
            TestProgram.Eq(NetError.Ok, WebSocketClient.Connect(url, c, null, null, m, 0, out w), "the next dial");
            TestProgram.Eq(Joined(EdgeAttempt(3)), Joined(c.Attempts), "goes to the remembered edge alone");
        }

        internal static void ANameNoEdgeServesIsResolvedAfterTheEdges()
        {
            FakeConnector c = new FakeConnector();
            c.Heads[FakeResolver.Answer] = UpgradeHead;
            FakeResolver r = new FakeResolver();
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("wss://" + Name, c, r, null, m, 0, out w);

            TestProgram.Eq(NetError.Ok, code, "the resolved address took the dial");
            TestProgram.Eq(6, c.Attempts.Count, "five edges, then the resolved address");
            TestProgram.Eq(Attempt(FakeResolver.Answer, 443, Name, DialPlan.ResolvedConnectMs, DialPlan.ResolvedHandshakeMs), c.Attempts[5],
                "the resolved dial: the resolver's address, the name as server name and authority, the resolved waits");
            TestProgram.Eq(1, r.Calls, "the resolver was asked once");
            TestProgram.Eq(Name, r.LastName, "for the listener's name");
            List<string> heads = Heads(c);
            TestProgram.Eq(6, heads.Count, "one request per attempt");
            TestProgram.Check(heads[5].StartsWith("GET / HTTP/1.1\r\nHost: " + Name + "\r\n", StringComparison.Ordinal),
                "a URL without a path asks for the root, the name still the authority");
            TestProgram.Check(m.EdgesRefused, "every edge answered: remembered");
        }

        internal static void TheIdentityHeadersRideEveryAttempt()
        {
            FakeConnector c = new FakeConnector();
            c.Heads[FakeResolver.Answer] = UpgradeHead;
            HttpHeaders identity = new HttpHeaders();
            identity.Add("X-Device-Id", "a1b2c3d4-e5f6-7890-abcd-ef0123456789");
            identity.Add("X-Client-Id", "2");
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("wss://" + Name, c, new FakeResolver(), identity, m, 0, out w);

            TestProgram.Eq(NetError.Ok, code, "the dial ended at the resolved address");
            List<string> heads = Heads(c);
            TestProgram.Eq(6, heads.Count, "one request per attempt");
            for (int i = 0; i < heads.Count; i++)
            {
                TestProgram.Check(heads[i].Contains("X-Device-Id: a1b2c3d4-e5f6-7890-abcd-ef0123456789\r\n"), "attempt " + (i + 1) + " carries the device id");
                TestProgram.Check(heads[i].Contains("X-Client-Id: 2\r\n"), "attempt " + (i + 1) + " carries the breed");
            }
        }

        internal static void TheClockBoundsTheWaitsOfEveryAttempt()
        {
            FakeConnector c = new FakeConnector();
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("wss://" + Name, c, null, null, m, 40, out w);

            TestProgram.Check(code == NetError.Timeout || code == NetError.ResolveFailed, "a dial with almost no clock ends in a failure (" + code + ")");
            TestProgram.Check(c.Attempts.Count >= 1, "the first attempt was made");
            for (int i = 0; i < c.Attempts.Count; i++)
            {
                string[] parts = c.Attempts[i].Split('|');
                int connectMs = int.Parse(parts[3]);
                int readMs = int.Parse(parts[4]);
                TestProgram.Check(connectMs > 0 && connectMs <= 40, "attempt " + (i + 1) + ": the connect wait fits the clock (" + connectMs + " ms)");
                TestProgram.Check(readMs > 0 && readMs <= 40, "attempt " + (i + 1) + ": the answer wait fits the clock (" + readMs + " ms)");
            }
        }

        internal static void AHandshakeHeaderOfTheCallerIsRefused()
        {
            FakeConnector c = new FakeConnector();
            HttpHeaders headers = new HttpHeaders();
            headers.Add("Upgrade", "websocket");
            DialMemory m = new DialMemory();
            WebSocketClient w;

            NetError code = WebSocketClient.Connect("ws://127.0.0.1:1/", c, null, headers, m, 0, out w);

            TestProgram.Eq(NetError.Malformed, code, "the caller cannot bring the handshake's own headers");
            TestProgram.Eq(0, c.Attempts.Count, "and nothing is dialled");
        }
    }
}
