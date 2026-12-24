using System;
using System.Runtime.InteropServices;
using System.Diagnostics;

namespace CSharpAgent
{
    internal class PebWalker
    {
        private static IntPtr cachedNtdllBase;        
        private static IntPtr cachedExecutableMemory; 

        public static IntPtr IntPtrAdd(IntPtr p0, int p1)
        {
            return new IntPtr((IntPtr.Size == 8 ? p0.ToInt64() : p0.ToInt32()) + p1);
        }

        public static TDelegate ResolveDelegate<TDelegate>(string moduleName, string exportName) where TDelegate : class
        {
            IntPtr moduleHandle = ResolveModuleFromPeb(moduleName);

            if (moduleHandle == IntPtr.Zero)
                return null;

            IntPtr ptrExport = ResolveExportByHash(moduleHandle, HashString(exportName));
            if (ptrExport == IntPtr.Zero)
                return null;

            return Marshal.GetDelegateForFunctionPointer(ptrExport, typeof(TDelegate)) as TDelegate;
        }

        private static IntPtr ResolveFromProcessModules(string moduleName)
        {
            try
            {
                foreach (ProcessModule module in Process.GetCurrentProcess().Modules)
                {
                    if (string.Equals(module.ModuleName, moduleName, StringComparison.OrdinalIgnoreCase))
                        return module.BaseAddress;
                }
            }
            catch { }
            return IntPtr.Zero;
        }

        private static NtQueryVirtualMemoryDelegate Query()
        {
            if (cachedNtdllBase == IntPtr.Zero)
                cachedNtdllBase = ResolveFromProcessModules("ntdll.dll");
            if (cachedNtdllBase == IntPtr.Zero)
                return null;

            IntPtr ptrExport = ResolveExportByHash(cachedNtdllBase, HashString("NtQueryVirtualMemory"));
            if (ptrExport == IntPtr.Zero)
                return null;

            return Marshal.GetDelegateForFunctionPointer(ptrExport, typeof(NtQueryVirtualMemoryDelegate)) as NtQueryVirtualMemoryDelegate;
        }

        private static IntPtr FindExecutableMemory()
        {
            var query = Query();
            if (query == null)
                return IntPtr.Zero;
            
            if (cachedExecutableMemory != IntPtr.Zero && IsRwx(query, cachedExecutableMemory))
                return cachedExecutableMemory;

            cachedExecutableMemory = IntPtr.Zero;

            IntPtr found = ScanForRwx(query);
            if (found != IntPtr.Zero)
                cachedExecutableMemory = found;

            return cachedExecutableMemory;
        }

        private static bool IsRwx(NtQueryVirtualMemoryDelegate query, IntPtr address)
        {
            var info = new MEMORY_BASIC_INFORMATION();
            uint returned;
            if (query(new IntPtr(-1), address, 0, ref info,
                (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION)), out returned) != 0)
                return false;
            return IsRwxRegion(ref info);
        }

        private static bool IsRwxRegion(ref MEMORY_BASIC_INFORMATION info)
        {
            return info.State == 0x1000 &&           // MEM_COMMIT
                   (info.Protect & 0xFF) == 0x40 &&  // PAGE_EXECUTE_READWRITE
                   (info.Protect & 0x100) == 0;      // no PAGE_GUARD
        }

        private static IntPtr ScanForRwx(NtQueryVirtualMemoryDelegate query)
        {
            long userSpaceMax = IntPtr.Size == 8 ? 0x7FFFFFFFFFFF : 0x7FFFFFFF;
            long addr = 0x10000; // lowest possible user-mode allocation

            while (addr < userSpaceMax)
            {
                var info = new MEMORY_BASIC_INFORMATION();
                uint returned;
                var status = query(new IntPtr(-1), new IntPtr(addr), 0, ref info,
                    (uint)Marshal.SizeOf(typeof(MEMORY_BASIC_INFORMATION)), out returned);
                if (status != 0)
                    break; // walked past the highest mapped region

                if (IsRwxRegion(ref info) && info.Type != 0x1000000) // skip MEM_IMAGE
                {
                    return info.BaseAddress;
                }

                long next = info.BaseAddress.ToInt64() + info.RegionSize.ToInt64();
                if (next <= addr)
                    next = addr + 0x1000; 
                addr = next;
            }
            return IntPtr.Zero;
        }


        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate IntPtr GetTebDelegate();

        // for the TEB access, we need to execute code in this RWX memory
        // rwx memory is found by the runtime scanner
        public static IntPtr GetTebAddress()
        {
            IntPtr executableMemory = FindExecutableMemory();
            if (executableMemory == IntPtr.Zero)
                return IntPtr.Zero;

            // passing the executable memory to the GetTeb function
            return GetTeb(executableMemory);
        }

        public static IntPtr GetTeb(IntPtr executableMemory)
        {
            var processorArch = Environment.GetEnvironmentVariable("PROCESSOR_ARCHITECTURE");
            byte[] asm;
            if (processorArch == "ARM64")
                // mov x0, x18; ret
                asm = new byte[] { 0xE0, 0x03, 0x12, 0xAA, 0xC0, 0x03, 0x5F, 0xD6 };
            else if (IntPtr.Size == 8)
                // mov rax, qword ptr gs:[0x30]; ret
                asm = new byte[] { 0x65, 0x48, 0xA1, 0x30, 0, 0, 0, 0, 0, 0, 0, 0xC3 };
            else
                // mov eax, dword ptr fs:[0x18]; ret
                asm = new byte[] { 0x64, 0xA1, 0x18, 0, 0, 0, 0xC3 };

            var getTeb = (GetTebDelegate)Marshal.GetDelegateForFunctionPointer(
                executableMemory, typeof(GetTebDelegate));

            byte[] saved = new byte[asm.Length];
            Marshal.Copy(executableMemory, saved, 0, asm.Length);
            
            IntPtr teb;
            
            try
            {
                Marshal.Copy(asm, 0, executableMemory, asm.Length);
                teb = getTeb();
            }
            finally
            {
                Marshal.Copy(saved, 0, executableMemory, asm.Length);
            }

            return teb;
        }

        public static IntPtr GetPebAddress()
        {
            IntPtr tebAddress = GetTebAddress();
            if (tebAddress == IntPtr.Zero)
                return IntPtr.Zero;

            IntPtr pebAddress = Marshal.ReadIntPtr(IntPtrAdd(tebAddress, IntPtr.Size == 8 ? 0x60 : 0x30));
            return pebAddress;
        }

        public static IntPtr ResolveModuleFromPeb(string moduleName)
        {
            IntPtr pebAddress = GetPebAddress();
            if (pebAddress == IntPtr.Zero)
                return IntPtr.Zero;
            int ldrOffset = IntPtr.Size == 8 ? 0x18 : 0x0C;
            IntPtr ldrPtr = Marshal.ReadIntPtr(IntPtrAdd(pebAddress, ldrOffset));
            if (ldrPtr == IntPtr.Zero) return IntPtr.Zero;

            int memOrderOffset = IntPtr.Size == 8 ? 0x20 : 0x14;
            IntPtr listHead = IntPtrAdd(ldrPtr, memOrderOffset);
            IntPtr listCurrent = Marshal.ReadIntPtr(listHead);

            while (listCurrent != listHead && listCurrent != IntPtr.Zero)
            {
                int inMemoryOrderLinksOffset = IntPtr.Size == 8 ? 0x10 : 0x08;
                IntPtr entryBase = IntPtrAdd(listCurrent, -inMemoryOrderLinksOffset);

                int dllBaseOffset = IntPtr.Size == 8 ? 0x30 : 0x18;
                IntPtr dllBase = Marshal.ReadIntPtr(IntPtrAdd(entryBase, dllBaseOffset));
                int lengthOffset = IntPtr.Size == 8 ? 0x58 : 0x2C;
                ushort nameLen = (ushort)Marshal.ReadInt16(IntPtrAdd(entryBase, lengthOffset));

                int bufferOffset = IntPtr.Size == 8 ? 0x60 : 0x30;
                IntPtr pwszBuffer = Marshal.ReadIntPtr(IntPtrAdd(entryBase, bufferOffset));

                if (pwszBuffer != IntPtr.Zero)
                {
                    string curModuleName = Marshal.PtrToStringUni(pwszBuffer, nameLen / 2);
                    if (!string.IsNullOrEmpty(curModuleName) && curModuleName.Equals(moduleName, StringComparison.OrdinalIgnoreCase))
                    {
                        return dllBase;
                    }
                }
                listCurrent = Marshal.ReadIntPtr(listCurrent);
            }

            return IntPtr.Zero;
        }

        public static IntPtr ResolveExportByHash(IntPtr moduleBase, ulong targetHash)
        {
            if (moduleBase == IntPtr.Zero)
                return IntPtr.Zero;

            ushort e_magic = (ushort)Marshal.ReadInt16(moduleBase);
            if (e_magic != 0x5A4D)
                return IntPtr.Zero;

            int e_lfanew = Marshal.ReadInt32(IntPtrAdd(moduleBase, 0x3C));
            IntPtr ntHeaders = IntPtrAdd(moduleBase, e_lfanew);

            uint ntSignature = (uint)Marshal.ReadInt32(ntHeaders);
            if (ntSignature != 0x00004550) // IMAGE_NT_SIGNATURE
                return IntPtr.Zero;

            IntPtr optionalHeader = IntPtrAdd(ntHeaders, 24);
            ushort optionalMagic = (ushort)Marshal.ReadInt16(optionalHeader);

            uint exportRva = 0;
            uint exportSize = 0;

            if (optionalMagic == 0x10b) // IMAGE_NT_OPTIONAL_HDR32_MAGIC
            {
                int exportDirEntryOffset = 0x60;
                exportRva = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset));
                exportSize = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset + 4));
            }
            else if (optionalMagic == 0x20b) // IMAGE_NT_OPTIONAL_HDR64_MAGIC
            {
                int exportDirEntryOffset = 0x70;
                exportRva = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset));
                exportSize = (uint)Marshal.ReadInt32(IntPtrAdd(optionalHeader, exportDirEntryOffset + 4));
            }
            else
            {
                return IntPtr.Zero;
            }

            if (exportRva == 0)
                return IntPtr.Zero;

            IntPtr exportDir = IntPtrAdd(moduleBase, (int)exportRva);

            uint numberOfFunctions = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x14));
            uint numberOfNames = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x18));
            uint addressOfFunctionsRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x1C));
            uint addressOfNamesRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x20));
            uint addressOfOrdinalsRva = (uint)Marshal.ReadInt32(IntPtrAdd(exportDir, 0x24));

            IntPtr functions = IntPtrAdd(moduleBase, (int)addressOfFunctionsRva);
            IntPtr names = IntPtrAdd(moduleBase, (int)addressOfNamesRva);
            IntPtr ordinals = IntPtrAdd(moduleBase, (int)addressOfOrdinalsRva);

            for (uint i = 0; i < numberOfNames; i++)
            {
                uint nameRva = (uint)Marshal.ReadInt32(IntPtrAdd(names, (int)(i * 4)));
                string funcName = Marshal.PtrToStringAnsi(IntPtrAdd(moduleBase, (int)nameRva));

                if (!string.IsNullOrEmpty(funcName) && HashString(funcName) == targetHash)
                {
                    ushort ordinal = (ushort)Marshal.ReadInt16(IntPtrAdd(ordinals, (int)(i * 2)));
                    if (ordinal >= numberOfFunctions)
                        return IntPtr.Zero;

                    uint functionRva = (uint)Marshal.ReadInt32(IntPtrAdd(functions, ordinal * 4));

                    if (functionRva >= exportRva && functionRva < exportRva + exportSize)
                        return IntPtr.Zero;

                    return IntPtrAdd(moduleBase, (int)functionRva);
                }
            }

            return IntPtr.Zero;
        }

        public static uint HashString(string str)
        {
            uint hash = 77777;
            foreach (char c in str)
            {
                char uc = (c >= 'a' && c <= 'z') ? (char)(c - 32) : c;
                hash = ((hash << 5) + hash) + uc;
            }
            return hash;
        }
    }
}