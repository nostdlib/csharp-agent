using System;
using System.Text;

namespace CSharpAgentTests
{
    // The SMBIOS walk over a raw table, no firmware involved. The bytes are a Hyper-V guest's
    // (SMBIOS 2.3): Windows prints its type-1 UUID as 06aba422-d18f-48a9-9a20-42621cdc3b2f.
    internal static class IdentityTests
    {
        private static byte[] Hex(string s)
        {
            byte[] b = new byte[s.Length / 2];
            for (var i = 0; i < b.Length; i++) b[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return b;
        }

        /// <summary>A RAW_SMBIOS_DATA blob: head (method, major, minor, dmi rev, length), the structures.</summary>
        private static byte[] Table(byte major, byte minor, params byte[][] structures)
        {
            var body = 0;
            foreach (byte[] s in structures) body += s.Length;
            byte[] raw = new byte[8 + body];
            raw[1] = major;
            raw[2] = minor;
            raw[4] = (byte)body;
            raw[5] = (byte)(body >> 8);
            raw[6] = (byte)(body >> 16);
            raw[7] = (byte)(body >> 24);
            var pos = 8;
            foreach (byte[] s in structures)
            {
                Array.Copy(s, 0, raw, pos, s.Length);
                pos += s.Length;
            }
            return raw;
        }

        /// <summary>A type-1 structure of length 0x19 with the uuid at offset 8, its string set closed.</summary>
        private static byte[] Type1(byte[] uuid)
        {
            byte[] s = new byte[27];
            s[0] = 1;
            s[1] = 0x19;
            Array.Copy(uuid, 0, s, 8, 16);
            return s;
        }

        /// <summary>The type-0 structure ahead of it, with a real string set the walk has to skip.</summary>
        private static byte[] Bios()
        {
            byte[] strings = Encoding.ASCII.GetBytes("Microsoft Corporation\0Virtual Machine\0\0");
            byte[] s = new byte[20 + strings.Length];
            s[0] = 0;
            s[1] = 20;
            Array.Copy(strings, 0, s, 20, strings.Length);
            return s;
        }

        private static readonly byte[] FirmwareUuid = Hex("22a4ab068fd1a9489a2042621cdc3b2f");
        private const string WindowsUuid = "06aba422-d18f-48a9-9a20-42621cdc3b2f";

        internal static void TheUuidIsByteOrderedWhateverTheTableVersion()
        {
            // SMBIOS 2.3 - the Hyper-V table: the swap must not depend on the version.
            TestProgram.Eq(WindowsUuid, CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, Bios(), Type1(FirmwareUuid))), "a 2.3 table's uuid prints the way Windows does");
            TestProgram.Eq(WindowsUuid, CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 7, Bios(), Type1(FirmwareUuid))), "a 2.7 table's uuid prints the same");
            TestProgram.Eq(WindowsUuid, CSharpAgent.Identity.SmbiosUuidFromTable(Table(3, 3, Bios(), Type1(FirmwareUuid))), "a 3.3 table's uuid prints the same");
        }

        internal static void ANotSetUuidFallsThroughToTheNextStructure()
        {
            byte[] allFF = Hex("ffffffffffffffffffffffffffffffff");
            byte[] all00 = Hex("00000000000000000000000000000000");
            TestProgram.Eq(WindowsUuid, CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, Type1(allFF), Type1(FirmwareUuid))), "a not-set type-1 is skipped for the first valid one");
            TestProgram.Eq(WindowsUuid, CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, Type1(all00), Type1(FirmwareUuid))), "a not-present type-1 is skipped for the first valid one");
            TestProgram.Eq("", CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, Bios(), Type1(allFF))), "only a not-set uuid yields none");
        }

        internal static void ATableWithoutAUuidYieldsNone()
        {
            TestProgram.Eq("", CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, Bios())), "no type-1 structure yields none");
            TestProgram.Eq("", CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3)), "an empty table yields none");
            byte[] short1 = Hex("01080200000000000000");
            TestProgram.Eq("", CSharpAgent.Identity.SmbiosUuidFromTable(Table(2, 3, short1)), "a type-1 without the uuid field yields none");
        }
    }
}
