using System;
using System.Collections.Generic;

namespace CSharpAgent
{
    // The remove behind DeleteDirectory (0x0F): the whole tree when the command asks for it,
    // an empty directory otherwise. Every link is removed as the link (its target is never
    // entered), a directory whose parent sits at MaxDepth is only removed when empty, and the
    // root goes last. The counts are the entries beneath the root; the root itself is not one
    // (a root that is a link is the one entry taken).
    internal static class TreeDelete
    {
        internal const byte Recursive = 0x01;
        internal const int MaxDepth = 16;

        // The root of a recursive remove is refused whole: a filesystem root (`\`, `C:\`, `C:`,
        // `\\server\share`, `\\?\C:\`, `\\?\UNC\server\share`, `\\?\Volume{..}\`), a drive-relative
        // path (`C:dir`), or any path carrying a `.` or `..` component. Nothing is touched then.
        internal static bool IsRefusedRoot(string path)
        {
            if (path == null || path.Length == 0)
                return true;

            var components = path.Split('\\');
            for (var i = 0; i < components.Length; i++)
                if (components[i] == "." || components[i] == "..")
                    return true;

            var target = path;
            while (target.Length > 1 && target[target.Length - 1] == '\\')
                target = target.Substring(0, target.Length - 1);
            if (target == "\\" || target.Length == 0)
                return true;

            if (target.Length > 2 && target[1] == ':' && target[2] != '\\')
                return true;                              // C:dir, relative to the drive's cwd
            if (IsDriveForm(target))
                return true;

            // the NT spellings name the same roots: skip the prefix and judge the rest alike
            if (target.StartsWith(@"\\?\") || target.StartsWith(@"\\.\"))
            {
                var bare = target.Substring(4);
                if (bare == "\\" || IsDriveForm(bare))
                    return true;
                if (bare.StartsWith("Volume{") && bare.IndexOf('\\') < 0)
                    return true;
                if (bare.StartsWith(@"UNC\"))
                    return IsShareRoot(bare.Substring(4));
                return false;
            }

            if (target.StartsWith(@"\\"))
                return IsShareRoot(target.Substring(2));

            return false;
        }

        // `server\share` and nothing after the share name; `server` alone is no share.
        private static bool IsShareRoot(string share)
        {
            var parts = share.Split('\\');
            return parts.Length == 2 && parts[0].Length > 0 && parts[1].Length > 0;
        }

        private static bool IsDriveForm(string path)
        {
            if (path.Length < 2 || path[1] != ':')
                return false;
            if (path.Length == 2)
                return true;                               // C:
            return path.Length == 3 && path[2] == '\\';    // C:\
        }

        // Removes the directory at path. Returns the cause of a refusal (0 once the root is
        // gone); deleted and failed count the entries beneath it - taken, and left behind.
        internal static uint Remove(string path, bool recursive, out uint deleted, out uint failed)
        {
            deleted = 0;
            failed = 0;
            if (IsRefusedRoot(path))
                return FsErrorCode.MalformedCommand;

            var target = path;
            while (target.Length > 1 && target[target.Length - 1] == '\\')
                target = target.Substring(0, target.Length - 1);

            if (Directory.IsLink(target))
            {
                // the link is the one entry: its target is never entered
                uint status;
                if (Directory.Delete(target, out status))
                {
                    deleted = 1;
                    return 0;
                }
                return FsErrorCode.CauseOf(status, FsErrorCode.DeleteDirFailed);
            }

            if (recursive)
            {
                if (!Walk(target, 0, ref deleted, ref failed))
                    return FsErrorCode.CauseOf(DirectoryIterator.LastCreateStatus, FsErrorCode.DeleteDirFailed);
            }

            // whatever the walk could not remove is still here: the root stays with it
            uint removeStatus;
            if (Directory.Delete(target, out removeStatus))
                return 0;
            return FsErrorCode.CauseOf(removeStatus, FsErrorCode.DeleteDirFailed);
        }

        // Empties the directory at dir, whose own level is depth (the root's is 0), through
        // its entries. False, with the listing's NTSTATUS in DirectoryIterator.LastCreateStatus,
        // when the directory could not be listed to its end - nothing inside is touched then.
        private static bool Walk(string dir, int depth, ref uint deleted, ref uint failed)
        {
            string[] names;
            bool[] directories;
            bool[] links;
            if (!List(dir, out names, out directories, out links))
                return false;
            for (var i = 0; i < names.Length; i++)
                Take(dir, names[i], directories[i], links[i], depth, ref deleted, ref failed);
            return true;
        }

        // One entry of a directory at $depth: a link goes as the link, a file is deleted, a
        // directory is walked when its parent is inside the depth cap and removed after, and
        // past the cap only removed when empty. A directory that cannot be listed is left
        // whole and counted failed.
        private static void Take(string parent, string name, bool isDirectory, bool isLink, int depth,
            ref uint deleted, ref uint failed)
        {
            // a name the DOS path rules cannot carry (a trailing dot or space) names another
            // entry once resolved: left alone rather than removed in its neighbour's place
            if (name.Length == 0 || name[name.Length - 1] == '.' || name[name.Length - 1] == ' ')
            {
                failed++;
                return;
            }

            var child = parent + "\\" + name;
            uint status;
            if (isLink)
            {
                Count(isDirectory ? Directory.Delete(child, out status) : File.Delete(child, out status),
                    ref deleted, ref failed);
                return;
            }
            if (!isDirectory)
            {
                Count(File.Delete(child, out status), ref deleted, ref failed);
                return;
            }

            if (depth < MaxDepth)
            {
                if (!Walk(child, depth + 1, ref deleted, ref failed))
                {
                    failed++;
                    return;
                }
            }
            Count(Directory.Delete(child, out status), ref deleted, ref failed);
        }

        // Every entry of dir, its handle closed before anything inside is removed. False, with
        // the NTSTATUS in DirectoryIterator.LastCreateStatus, when the listing failed.
        private static bool List(string dir, out string[] names, out bool[] directories, out bool[] links)
        {
            names = new string[0];
            directories = new bool[0];
            links = new bool[0];
            var nameList = new List<string>();
            var dirList = new List<bool>();
            var linkList = new List<bool>();

            var iterator = DirectoryIterator.Create(dir);
            if (iterator == null)
                return false;
            try
            {
                while (iterator.Next())
                {
                    var entry = iterator.Get();
                    if (entry.Name == "." || entry.Name == "..")
                        continue;
                    nameList.Add(entry.Name);
                    dirList.Add(entry.IsDirectory);
                    linkList.Add(entry.IsLink);
                }
                if (iterator.HasError)
                {
                    DirectoryIterator.LastCreateStatus = iterator.LastStatus;
                    return false;
                }
            }
            finally { iterator.Close(); }
            names = nameList.ToArray();
            directories = dirList.ToArray();
            links = linkList.ToArray();
            return true;
        }

        private static void Count(bool taken, ref uint deleted, ref uint failed)
        {
            if (taken)
                deleted++;
            else
                failed++;
        }
    }
}
