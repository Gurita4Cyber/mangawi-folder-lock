using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using MangAwiFolderLock;

internal static class Program
{
    private static int _failures;

    private static void Check(string name, bool condition)
    {
        Console.WriteLine((condition ? "PASS" : "FAIL") + "  " + name);
        if (!condition) _failures++;
    }

    private static Dictionary<string, byte[]> Snapshot(string root)
    {
        var map = new Dictionary<string, byte[]>();
        foreach (var file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            map[Path.GetRelativePath(root, file)] = File.ReadAllBytes(file);
        return map;
    }

    private static int Main()
    {
        string work = Path.Combine(Path.GetTempPath(), "mawlock-test-" + Guid.NewGuid().ToString("N"));
        string secret = Path.Combine(work, "Folder Rahasia");
        Directory.CreateDirectory(Path.Combine(secret, "sub folder"));
        Directory.CreateDirectory(Path.Combine(secret, "folder kosong"));
        File.WriteAllText(Path.Combine(secret, "catatan.txt"), "Ini rahasia Mang Awi.\nBaris kedua.");
        File.WriteAllText(Path.Combine(secret, "sub folder", "dokumen penting.txt"), "isi dokumen");
        File.WriteAllBytes(Path.Combine(secret, "biner.dat"),
            Enumerable.Range(0, 300_000).Select(i => (byte)(i * 31 % 251)).ToArray());
        File.WriteAllText(Path.Combine(secret, "nama ünicode é.txt"), "unicode name ok");
        var before = Snapshot(secret);

        string vault = secret + ".mawlock";
        const string password = "KopiHitam-123!";

        // LOCK
        VaultCore.LockFolder(secret, vault, password);
        Check("vault file created", File.Exists(vault));
        Check("original folder untouched by core lock", Directory.Exists(secret));
        byte[] vaultBytes = File.ReadAllBytes(vault);
        Check("vault has MAWLOCK1 magic",
            System.Text.Encoding.ASCII.GetString(vaultBytes, 0, 8) == "MAWLOCK1");
        Check("plaintext not visible in vault",
            !System.Text.Encoding.Latin1.GetString(vaultBytes).Contains("Ini rahasia"));

        // UNLOCK with wrong password must fail
        string outDir = Path.Combine(work, "hasil");
        Directory.CreateDirectory(outDir);
        bool wrongRejected = false;
        try { VaultCore.UnlockVault(vault, outDir, "password-salah"); }
        catch (WrongPasswordException) { wrongRejected = true; }
        Check("wrong password rejected", wrongRejected);
        Check("no folder extracted on wrong password",
            Directory.GetDirectories(outDir).Length == 0);

        // UNLOCK with correct password
        string restored = VaultCore.UnlockVault(vault, outDir, password);
        Check("restored folder name", Path.GetFileName(restored) == "Folder Rahasia");
        var after = Snapshot(restored);
        Check("same file count", before.Count == after.Count);
        bool identical = before.All(kv =>
            after.TryGetValue(kv.Key, out var bytes) && bytes.SequenceEqual(kv.Value));
        Check("all files byte-identical", identical);
        Check("empty folder preserved",
            Directory.Exists(Path.Combine(restored, "folder kosong")));
        Check("unicode filename preserved",
            File.Exists(Path.Combine(restored, "nama ünicode é.txt")));

        // Collision: unlock again into same dir -> " (2)" suffix
        string restored2 = VaultCore.UnlockVault(vault, outDir, password);
        Check("collision gets suffix", Path.GetFileName(restored2) == "Folder Rahasia (2)");

        // Tamper detection: flip a byte in the ciphertext
        byte[] tampered = (byte[])vaultBytes.Clone();
        tampered[tampered.Length - 5] ^= 0xFF;
        string tamperedPath = Path.Combine(work, "tampered.mawlock");
        File.WriteAllBytes(tamperedPath, tampered);
        bool tamperRejected = false;
        try { VaultCore.UnlockVault(tamperedPath, outDir, password); }
        catch (WrongPasswordException) { tamperRejected = true; }
        Check("tampered vault rejected (GCM tag)", tamperRejected);

        // Hide-mode password hashing
        var hash = PasswordHasher.Hash("sembunyi-456");
        Check("hash verify correct password", PasswordHasher.Verify("sembunyi-456", hash));
        Check("hash verify wrong password fails", !PasswordHasher.Verify("sembunyi-457", hash));
        Check("hash record contains no plaintext",
            !hash.Hash.Contains("sembunyi") && !hash.Salt.Contains("sembunyi"));

        // Hidden record: original name encrypted, recoverable only with password
        var record = HiddenStore.CreateRecord(secret, "label samaran", "sembunyi-456");
        Check("record label stored", record.Label == "label samaran");
        Check("original name recovered with correct password",
            HiddenStore.TryGetOriginalName(record, "sembunyi-456") == "Folder Rahasia");
        Check("original name blocked with wrong password",
            HiddenStore.TryGetOriginalName(record, "salah") == null);
        string storePath = Path.Combine(work, "hidden.json");
        HiddenStore.Save(storePath, new List<HiddenRecord> { record });
        string json = File.ReadAllText(storePath);
        Check("hidden.json does not contain original folder name",
            !json.Contains("Folder Rahasia"));
        Check("hidden.json does not contain plaintext password",
            !json.Contains("sembunyi-456"));
        var loaded = HiddenStore.Load(storePath);
        Check("hidden.json round-trips", loaded.Count == 1 && loaded[0].Id == record.Id);
        Check("hidden path uses CLSID suffix",
            HiddenStore.HiddenPathFor(record, "Folder Rahasia")
                .EndsWith(".{21EC2020-3AEA-1069-A2DD-08002B30309D}"));

        try { Directory.Delete(work, true); } catch { }
        Console.WriteLine(_failures == 0 ? "ALL TESTS PASSED" : _failures + " TEST(S) FAILED");
        return _failures == 0 ? 0 : 1;
    }
}
