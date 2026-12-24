using System;

namespace CSharpAgent
{
    /// <summary>What one process remembers about one listener between its dials.</summary>
    internal sealed class DialMemory
    {
        /// <summary>An edge address carried a completed upgrade.</summary>
        internal bool HasGoodEdge;
        /// <summary>That address.</summary>
        internal IPAddress GoodEdge;
        /// <summary>Every edge ANSWERED this listener without an upgrade: later dials skip
        /// the edges.</summary>
        internal bool EdgesRefused;
    }

    /// <summary>What one dial did.</summary>
    internal sealed class DialTrace
    {
        /// <summary>Edge addresses tried, the remembered one included.</summary>
        internal int EdgeAttempts;
        /// <summary>Edge attempts that got a complete answer which was not an upgrade.</summary>
        internal int EdgeAnswers;
        /// <summary>The resolver was asked.</summary>
        internal bool Resolved;
    }

    /// <summary>One attempt to reach the listener through one address. Returns
    /// <see cref="NetError.Ok"/> when the channel is connected, <see cref="NetError.Refused"/>
    /// when the address gave a COMPLETE answer that was not the upgrade (so the address does
    /// not serve the name), and any other code when the attempt fell short of an answer (the
    /// network may simply not be up yet).</summary>
    internal delegate NetError DialAddressFn(string host, IPAddress address, bool isEdge);

    /// <summary>The address of a name, or false when it cannot be resolved.</summary>
    internal delegate bool ResolveFn(string host, out IPAddress address);

    /// <summary>
    /// How a listener NAME becomes a connection: the baked edge addresses first (a content
    /// network's edge serves every hostname it fronts — the name travels in the request), the
    /// resolver (DNS over HTTPS) only after every edge failed. An address literal or a loopback
    /// name takes neither path (the caller dials those directly). An edge that carried a
    /// connection is the first address of the next dial; a name every edge ANSWERED without an
    /// upgrade skips the edges from then on (a failed attempt is no answer — the network may
    /// not be up yet). ONE pass per dial under one clock; nothing here repeats it.
    /// One method over two callables, so the same code runs in the agent and its tests.
    /// </summary>
    internal static class DialPlan
    {
        /// <summary>One clock for a whole dial: the edges, the resolver, the final connect.</summary>
        internal const int DialBudgetMs = 90000;
        /// <summary>TCP connect to one edge address.</summary>
        internal const int EdgeConnectMs = 3000;
        /// <summary>Handshake and upgrade answer on one edge address.</summary>
        internal const int EdgeReadMs = 10000;
        /// <summary>TCP connect to the resolved address.</summary>
        internal const int ResolvedConnectMs = 5000;
        /// <summary>Handshake and upgrade answer on the resolved address.</summary>
        internal const int ResolvedHandshakeMs = 15000;
        /// <summary>TCP connect to one resolver server.</summary>
        internal const int DnsConnectMs = 5000;
        /// <summary>Handshake and answer on one resolver server.</summary>
        internal const int DnsReadMs = 10000;

        /// <summary>The baked edge addresses, in dial order: Cloudflare anycast, one from each
        /// of five ranges so that a block aimed at one range leaves the others. The dial_plan.h
        /// of the PIC agent is the one source of this list; written as text because this
        /// agent's <see cref="IPAddress"/> takes the numeric address (first octet first).</summary>
        internal const int EdgeAddressCount = 5;

        private static readonly string[] EdgeAddressText =
        {
            "172.66.147.243", "104.16.6.189", "162.159.137.1", "188.114.96.1", "108.162.192.1"
        };

        internal static IPAddress[] GetEdgeAddresses()
        {
            IPAddress[] edges = new IPAddress[EdgeAddressText.Length];
            for (int i = 0; i < EdgeAddressText.Length; i++)
                edges[i] = IPAddress.FromString(EdgeAddressText[i]);
            return edges;
        }

        /// <summary>"localhost" and any name ending ".localhost", any letter case: these never
        /// leave the machine, so no edge is tried for them.</summary>
        internal static bool IsLocalHostName(string host)
        {
            if (host == null) return false;
            return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Dials a listener by name: the edge addresses first, the resolver after.
        /// Returns the connected result of the first address that accepted, else an error:
        /// <see cref="NetError.Timeout"/> when the clock ran out, the resolver's
        /// <see cref="NetError.ResolveFailed"/> when it failed, otherwise the last dial's
        /// failure.</summary>
        /// <param name="budget">The dial's clock (optional).</param>
        /// <param name="trace">Filled with what the dial did (optional; without it nothing is
        /// remembered as refused, since only its answers can tell a refusal from a
        /// failure).</param>
        internal static NetError Run(string host, IPAddress[] edges, DialMemory memory, Deadline? budget,
            DialTrace trace, DialAddressFn dialAddress, ResolveFn resolve)
        {
            if (trace != null)
            {
                trace.EdgeAttempts = 0;
                trace.EdgeAnswers = 0;
                trace.Resolved = false;
            }
            NetError last = NetError.TransportFailed;

            // An edge that carried a completed upgrade is the first address of every later dial.
            if (memory != null && memory.HasGoodEdge)
            {
                if (Expired(budget, host)) return NetError.Timeout;
                if (trace != null) trace.EdgeAttempts++;
                last = Attempt(host, memory.GoodEdge, true, dialAddress);
                if (last == NetError.Ok) return last;
                memory.HasGoodEdge = false;
                // The remembered edge's own answer is not one of "every edge answered": the
                // count the loop below is judged by is the loop's alone.
                if (trace != null) trace.EdgeAnswers = 0;
            }

            if (!(memory != null && memory.EdgesRefused))
            {
                int count = edges == null ? 0 : edges.Length;
                for (int i = 0; i < count; i++)
                {
                    if (Expired(budget, host)) return NetError.Timeout;
                    if (trace != null) trace.EdgeAttempts++;
                    last = Attempt(host, edges[i], true, dialAddress);
                    if (last == NetError.Ok)
                    {
                        if (memory != null)
                        {
                            memory.HasGoodEdge = true;
                            memory.GoodEdge = edges[i];
                        }
                        return last;
                    }
                    if (last == NetError.Refused && trace != null) trace.EdgeAnswers++;
                }
                // Only a complete answer from every edge, none of them an upgrade, takes the
                // edges out of this listener's later dials.
                if (memory != null && count > 0)
                    memory.EdgesRefused = trace != null && trace.EdgeAnswers == count;
#if DEBUG
                if (count > 0) Logger.Info("[dial] no edge address served {0} - resolving it", host);
#endif
            }

            if (Expired(budget, host)) return NetError.Timeout;
            IPAddress resolved = null;
            if (trace != null) trace.Resolved = true;
            if (resolve == null || !resolve(host, out resolved) || resolved == null)
                return NetError.ResolveFailed;
            if (Expired(budget, host)) return NetError.Timeout;
            return Attempt(host, resolved, false, dialAddress);
        }

        private static bool Expired(Deadline? budget, string host)
        {
            if (budget == null || budget.Value.RemainingMs() != 0) return false;
#if DEBUG
            Logger.Info("[dial] the clock of the dial to {0} ran out", host);
#endif
            return true;
        }

        private static NetError Attempt(string host, IPAddress address, bool isEdge, DialAddressFn dialAddress)
        {
            NetError code = dialAddress(host, address, isEdge);
#if DEBUG
            // One line per attempt, for a dial followed by hand: which address took it, which
            // one answered without the upgrade, which one fell short of an answer.
            if (code == NetError.Ok) Logger.Info("[dial] {0} took the dial", address.ToString());
            else if (code == NetError.Refused) Logger.Info("[dial] {0} answered without the upgrade - not served here", address.ToString());
            else Logger.Info("[dial] {0} fell short of an answer ({1})", address.ToString(), code.ToString());
#endif
            return code;
        }
    }
}
