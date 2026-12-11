using System;

namespace CSharpAgent
{
    // The listings the C2 is reading page by page. Every page of a directory too big for one
    // reply is one round trip: the C2 asks for the next page by the CURSOR the page before it
    // carried, and a cursor is this table's random 64-bit id of one open DirectoryIterator.
    // The table is small on purpose - a directory handle left open would keep a removable
    // volume from ejecting - and the C2 owns every listing's end: it sends CLOSE for a listing
    // it stops reading, a listing ends with its last page, a page fails, it is the one read
    // longest ago when a fifth listing opens, or the beacon loop ends. There is no idle timer:
    // a listing nobody closes stays open, by contract it is the C2 that closes it.
    //
    // One thread runs the beacon loop, so nothing here is synchronized.
    internal sealed class ListingCursors
    {
        // Listings open at once; a further OPEN evicts the one read longest ago.
        internal const int Capacity = 4;

        // The one table the beacon loop uses.
        internal static readonly ListingCursors Default = new ListingCursors();

        // An open listing, as its next page needs it.
        internal sealed class Listing
        {
            internal DirectoryIterator Iterator;  // positioned after the entry the last page ended with
            internal ulong Cursor;                 // its id - every page carries it, the next request names it
            internal uint MaxEntries;              // the page size its OPEN asked for
        }

        private sealed class Slot
        {
            internal DirectoryIterator Iterator;
            internal ulong Id;
            internal uint MaxEntries;
            internal ulong LastUsed;  // order of last use - decides which listing an eviction takes
            internal bool InUse;
        }

        private readonly Slot[] _slots = new Slot[Capacity];
        private readonly byte[] _idBytes = new byte[8];
        private ulong _useSerial;

        private ListingCursors()
        {
            for (var i = 0; i < Capacity; i++)
                _slots[i] = new Slot();
        }

        // The NTSTATUS behind an Open that returned null (0 = the failure carried none).
        internal uint LastOpenStatus;

        // Start reading a directory. Null, with LastOpenStatus, when it cannot be opened.
        // Opened before anything is evicted: a failed OPEN costs no other listing.
        internal Listing Open(string path, uint maxEntries)
        {
            LastOpenStatus = 0;
            DirectoryIterator created = DirectoryIterator.Create(path);
            if (created == null)
            {
                LastOpenStatus = DirectoryIterator.LastCreateStatus;
                return null;
            }
            Slot slot = FreeOrOldest();
            Release(slot);
            slot.Iterator = created;
            slot.Id = MintId();
            slot.MaxEntries = maxEntries;
            slot.LastUsed = ++_useSerial;
            slot.InUse = true;
            return View(slot);
        }

        // An open listing, for its next page. Null when no open listing has this id (closed,
        // evicted - or never issued by this process). Asking for a page counts as using it.
        internal Listing Find(ulong cursor)
        {
            Slot slot = At(cursor);
            if (slot == null)
                return null;
            slot.LastUsed = ++_useSerial;
            return View(slot);
        }

        // Close one listing (the C2's CLOSE, a page that ended or failed it). An unknown id is ignored.
        internal void Close(ulong cursor)
        {
            Slot slot = At(cursor);
            if (slot != null)
                Release(slot);
        }

        // Close every listing - the beacon loop ended; the C2's cursors die with it.
        internal void CloseAll()
        {
            for (var i = 0; i < Capacity; i++)
                Release(_slots[i]);
        }

        internal int OpenCount
        {
            get
            {
                var count = 0;
                for (var i = 0; i < Capacity; i++)
                    if (_slots[i].InUse)
                        count++;
                return count;
            }
        }

        private static Listing View(Slot slot)
        {
            var listing = new Listing();
            listing.Iterator = slot.Iterator;
            listing.Cursor = slot.Id;
            listing.MaxEntries = slot.MaxEntries;
            return listing;
        }

        private Slot At(ulong cursor)
        {
            for (var i = 0; i < Capacity; i++)
            {
                Slot slot = _slots[i];
                if (slot.InUse && slot.Id == cursor)
                    return slot;
            }
            return null;
        }

        // Close the listing in this slot, if any; the slot is free for the next one.
        private void Release(Slot slot)
        {
            if (!slot.InUse)
                return;
            try { slot.Iterator.Close(); }
            catch { }
            slot.Iterator = null;
            slot.InUse = false;
            slot.Id = 0;
        }

        private Slot FreeOrOldest()
        {
            Slot oldest = _slots[0];
            for (var i = 0; i < Capacity; i++)
            {
                if (!_slots[i].InUse)
                    return _slots[i];
                if (_slots[i].LastUsed < oldest.LastUsed)
                    oldest = _slots[i];
            }
            return oldest;
        }

        // A cursor is unguessable and never one an open listing already holds. The same
        // source the session key comes from: the operating system's generator.
        private ulong MintId()
        {
            ulong id;
            do
            {
                Buffer.BlockCopy(Guid.NewGuid().ToByteArray(), 0, _idBytes, 0, 8);
                id = BitConverter.ToUInt64(_idBytes, 0);
            } while (id == 0 || At(id) != null);
            return id;
        }
    }
}
