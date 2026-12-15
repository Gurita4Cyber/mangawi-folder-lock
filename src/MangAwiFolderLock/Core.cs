// Mang Awi Folder Lock — core logic (crypto, zip, password hashing, hidden-folder store).
// Shared between the WinForms app and the Linux console test. No Windows-only APIs here.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MangAwiFolderLock
{
    public sealed class WrongPasswordException : Exception
    {
        public WrongPasswordException()
            : base("Password salah, atau file .mawlock rusak / sudah diubah.") { }
    }

    public static class VaultCore
    {
        // File format (.mawlock):
        //   Header: magic "MAWLOCK1" (8) | iterations int32 LE (4) | salt (16) | base nonce (12)
        //   Then a sequence of chunks, each: cipher length int32 LE (4) | GCM tag (16) | ciphertext
        //   Plaintext stream = ZIP archive whose entries live under "<FolderName>/...".
        //   Chunk i uses nonce = base nonce with last 4 bytes XORed with i (big-endian counter),
        //   so every chunk gets a unique nonce under the same key. AesGcm verifies each tag.
        private static readonly byte[] Magic = Encoding.ASCII.GetBytes("MAWLOCK1");
        public const int Pbkdf2Iterations = 600_000;
        private const int SaltSize = 16;
        private const int NonceSize = 12;
        private const int TagSize = 16;
        private const int KeySize = 32; // AES-256
        private const int ChunkSize = 1024 * 1024; // 1 MiB plaintext per chunk

        private static byte[] DeriveKey(string password, byte[] salt, int iterations)
        {
            return Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password), salt, iterations,
                HashAlgorithmName.SHA256, KeySize);
        }

        private static byte[] ChunkNonce(byte[] baseNonce, uint counter)
        {
            var nonce = (byte[])baseNonce.Clone();
            nonce[8] ^= (byte)(counter >> 24);
            nonce[9] ^= (byte)(counter >> 16);
            nonce[10] ^= (byte)(counter >> 8);
            nonce[11] ^= (byte)counter;
            return nonce;
        }

        /// <summary>Zip <paramref name="folderPath"/> and encrypt it into <paramref name="vaultPath"/>.</summary>
        public static void LockFolder(string folderPath, string vaultPath, string password,
                                      IProgress<int>? progress = null)
        {
            if (!Directory.Exists(folderPath))
                throw new DirectoryNotFoundException("Folder tidak ditemukan: " + folderPath);
            if (string.IsNullOrEmpty(password))
                throw new ArgumentException("Password tidak boleh kosong.");

            string folderName = new DirectoryInfo(folderPath.TrimEnd(
                Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)).Name;
            if (string.IsNullOrEmpty(folderName))
                throw new ArgumentException("Tidak bisa mengunci folder root drive.");

            string tempZip = Path.Combine(Path.GetTempPath(),
                "mawlock-" + Guid.NewGuid().ToString("N") + ".zip");
            string tempVault = vaultPath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                // Phase 1 (0-50%): zip.
                var files = new List<string>();
                var dirs = new List<string>();
                Collect(folderPath, files, dirs);
                long totalBytes = 0;
                foreach (var f in files) { try { totalBytes += new FileInfo(f).Length; } catch { } }
                long doneBytes = 0;

                using (var zipStream = new FileStream(tempZip, FileMode.CreateNew, FileAccess.Write))
                using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Create))
                {
                    foreach (var dir in dirs)
                    {
                        string rel = Path.GetRelativePath(folderPath, dir).Replace('\\', '/');
                        archive.CreateEntry(folderName + "/" + rel + "/");
                    }
                    foreach (var file in files)
                    {
                        string rel = Path.GetRelativePath(folderPath, file).Replace('\\', '/');
                        var entry = archive.CreateEntry(folderName + "/" + rel,
                            CompressionLevel.Optimal);
                        try { entry.LastWriteTime = File.GetLastWriteTime(file); } catch { }
                        using (var input = new FileStream(file, FileMode.Open, FileAccess.Read,
                                   FileShare.ReadWrite))
                        using (var output = entry.Open())
                        {
                            var buffer = new byte[81920];
                            int read;
                            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                            {
                                output.Write(buffer, 0, read);
                                doneBytes += read;
                                if (totalBytes > 0)
                                    progress?.Report((int)(doneBytes * 50 / totalBytes));
                            }
                        }
                    }
                }
                progress?.Report(50);

                // Phase 2 (50-100%): encrypt chunked AES-256-GCM.
                byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
                byte[] baseNonce = RandomNumberGenerator.GetBytes(NonceSize);
                byte[] key = DeriveKey(password, salt, Pbkdf2Iterations);
                try
                {
                    using var aes = new AesGcm(key, TagSize);
                    using var input = new FileStream(tempZip, FileMode.Open, FileAccess.Read);
                    using var output = new FileStream(tempVault, FileMode.CreateNew, FileAccess.Write);
                    output.Write(Magic, 0, Magic.Length);
                    output.Write(BitConverter.GetBytes(Pbkdf2Iterations), 0, 4);
                    output.Write(salt, 0, salt.Length);
                    output.Write(baseNonce, 0, baseNonce.Length);

                    long zipLength = input.Length;
                    long encrypted = 0;
                    uint counter = 0;
                    var plain = new byte[ChunkSize];
                    int read;
                    while ((read = ReadFull(input, plain)) > 0)
                    {
                        var cipher = new byte[read];
                        var tag = new byte[TagSize];
                        aes.Encrypt(ChunkNonce(baseNonce, counter++),
                            new ReadOnlySpan<byte>(plain, 0, read), cipher, tag);
                        output.Write(BitConverter.GetBytes(read), 0, 4);
                        output.Write(tag, 0, tag.Length);
                        output.Write(cipher, 0, cipher.Length);
                        encrypted += read;
                        if (zipLength > 0)
                            progress?.Report(50 + (int)(encrypted * 50 / zipLength));
                    }
                    output.Flush();
                }
                finally { CryptographicOperations.ZeroMemory(key); }

                // Only replace the destination once everything succeeded.
                if (File.Exists(vaultPath)) File.Delete(vaultPath);
                File.Move(tempVault, vaultPath);
                progress?.Report(100);
            }
            finally
            {
                TryDelete(tempZip);
                TryDelete(tempVault);
            }
        }

        /// <summary>
        /// Decrypt <paramref name="vaultPath"/> and extract the folder into
        /// <paramref name="destinationDirectory"/>. Returns the extracted folder path.
        /// If a folder with the same name already exists, a " (2)", " (3)", ... suffix is used.
        /// </summary>
        public static string UnlockVault(string vaultPath, string destinationDirectory,
                                         string password, IProgress<int>? progress = null)
        {
            if (!File.Exists(vaultPath))
                throw new FileNotFoundException("File tidak ditemukan: " + vaultPath);
            Directory.CreateDirectory(destinationDirectory);

            string tempZip = Path.Combine(Path.GetTempPath(),
                "mawlock-" + Guid.NewGuid().ToString("N") + ".zip");
            try
            {
                // Phase 1 (0-50%): decrypt + verify tags.
                using (var input = new FileStream(vaultPath, FileMode.Open, FileAccess.Read))
                {
                    var header = new byte[Magic.Length + 4 + SaltSize + NonceSize];
                    if (ReadFull(input, header) < header.Length)
                        throw new InvalidDataException("File .mawlock tidak valid (terlalu kecil).");
                    for (int i = 0; i < Magic.Length; i++)
                        if (header[i] != Magic[i])
                            throw new InvalidDataException(
                                "File ini bukan file .mawlock Mang Awi Folder Lock.");
                    int iterations = BitConverter.ToInt32(header, Magic.Length);
                    if (iterations < 1 || iterations > 10_000_000)
                        throw new InvalidDataException("File .mawlock tidak valid (header rusak).");
                    var salt = new byte[SaltSize];
                    var baseNonce = new byte[NonceSize];
                    Array.Copy(header, Magic.Length + 4, salt, 0, SaltSize);
                    Array.Copy(header, Magic.Length + 4 + SaltSize, baseNonce, 0, NonceSize);

                    byte[] key = DeriveKey(password, salt, iterations);
                    try
                    {
                        using var aes = new AesGcm(key, TagSize);
                        using var output = new FileStream(tempZip, FileMode.CreateNew,
                            FileAccess.Write);
                        long total = Math.Max(1, input.Length - header.Length);
                        long consumed = 0;
                        uint counter = 0;
                        var lenBuf = new byte[4];
                        while (true)
                        {
                            int got = ReadFull(input, lenBuf);
                            if (got == 0) break;
                            if (got < 4) throw new InvalidDataException("File .mawlock terpotong.");
                            int len = BitConverter.ToInt32(lenBuf, 0);
                            if (len <= 0 || len > ChunkSize)
                                throw new InvalidDataException("File .mawlock rusak.");
                            var tag = new byte[TagSize];
                            var cipher = new byte[len];
                            if (ReadFull(input, tag) < TagSize || ReadFull(input, cipher) < len)
                                throw new InvalidDataException("File .mawlock terpotong.");
                            var plain = new byte[len];
                            try
                            {
                                aes.Decrypt(ChunkNonce(baseNonce, counter++),
                                    cipher, tag, plain);
                            }
                            catch (CryptographicException)
                            {
                                throw new WrongPasswordException();
                            }
                            output.Write(plain, 0, plain.Length);
                            consumed += 4 + TagSize + len;
                            progress?.Report((int)(consumed * 50 / total));
                        }
                        if (counter == 0)
                            throw new InvalidDataException("File .mawlock kosong / rusak.");
                    }
                    finally { CryptographicOperations.ZeroMemory(key); }
                }
                progress?.Report(50);

                // Phase 2 (50-100%): extract, with zip-slip protection and collision suffix.
                string? rootName = null;
                using (var zipStream = new FileStream(tempZip, FileMode.Open, FileAccess.Read))
                using (var archive = new ZipArchive(zipStream, ZipArchiveMode.Read))
                {
                    foreach (var entry in archive.Entries)
                    {
                        string first = entry.FullName.Split('/')[0];
                        if (!string.IsNullOrEmpty(first)) { rootName = first; break; }
                    }
                    if (rootName == null)
                        throw new InvalidDataException("Isi file .mawlock kosong.");

                    string finalRoot = Path.Combine(destinationDirectory, rootName);
                    if (Directory.Exists(finalRoot) || File.Exists(finalRoot))
                    {
                        int n = 2;
                        while (Directory.Exists(finalRoot + " (" + n + ")") ||
                               File.Exists(finalRoot + " (" + n + ")")) n++;
                        finalRoot = finalRoot + " (" + n + ")";
                    }
                    string actualRootName = Path.GetFileName(finalRoot);
                    string destFull = Path.GetFullPath(destinationDirectory)
                        .TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

                    int totalEntries = Math.Max(1, archive.Entries.Count);
                    int doneEntries = 0;
                    foreach (var entry in archive.Entries)
                    {
                        // Remap the stored root folder name to the (possibly suffixed) name.
                        string rel = entry.FullName;
                        if (rel.StartsWith(rootName + "/", StringComparison.Ordinal))
                            rel = actualRootName + rel.Substring(rootName.Length);
                        else if (rel == rootName)
                            rel = actualRootName;

                        string target = Path.GetFullPath(Path.Combine(
                            destinationDirectory, rel.Replace('/', Path.DirectorySeparatorChar)));
                        if (!target.StartsWith(destFull, StringComparison.OrdinalIgnoreCase))
                            throw new InvalidDataException("Isi file .mawlock tidak aman.");

                        if (entry.FullName.EndsWith("/", StringComparison.Ordinal))
                        {
                            Directory.CreateDirectory(target);
                        }
                        else
                        {
                            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                            using var entryStream = entry.Open();
                            using var fileStream = new FileStream(target, FileMode.Create,
                                FileAccess.Write);
                            entryStream.CopyTo(fileStream);
                            try
                            {
                                File.SetLastWriteTime(target, entry.LastWriteTime.DateTime);
                            }
                            catch { }
                        }
                        doneEntries++;
                        progress?.Report(50 + doneEntries * 50 / totalEntries);
                    }
                    progress?.Report(100);
                    return finalRoot;
                }
            }
            finally { TryDelete(tempZip); }
        }

        private static void Collect(string root, List<string> files, List<string> dirs)
        {
            foreach (var dir in Directory.GetDirectories(root))
            {
                dirs.Add(dir);
                Collect(dir, files, dirs);
            }
            files.AddRange(Directory.GetFiles(root));
        }

        private static int ReadFull(Stream stream, byte[] buffer)
        {
            int total = 0;
            while (total < buffer.Length)
            {
                int read = stream.Read(buffer, total, buffer.Length - total);
                if (read == 0) break;
                total += read;
            }
            return total;
        }

        private static void TryDelete(string path)
        {
            try { if (File.Exists(path)) File.Delete(path); } catch { }
        }
    }

    /// <summary>Salted PBKDF2 password hashing for the hide mode. Never stores plaintext.</summary>
    public static class PasswordHasher
    {
        public sealed class Record
        {
            public string Salt { get; set; } = "";       // base64, 16 bytes
            public string Hash { get; set; } = "";       // base64, 32 bytes
            public int Iterations { get; set; }
        }

        public static Record Hash(string password)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password), salt,
                VaultCore.Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
            return new Record
            {
                Salt = Convert.ToBase64String(salt),
                Hash = Convert.ToBase64String(hash),
                Iterations = VaultCore.Pbkdf2Iterations
            };
        }

        public static bool Verify(string password, Record record)
        {
            try
            {
                byte[] salt = Convert.FromBase64String(record.Salt);
                byte[] expected = Convert.FromBase64String(record.Hash);
                byte[] actual = Rfc2898DeriveBytes.Pbkdf2(
                    Encoding.UTF8.GetBytes(password), salt,
                    record.Iterations, HashAlgorithmName.SHA256, expected.Length);
                return CryptographicOperations.FixedTimeEquals(actual, expected);
            }
            catch { return false; }
        }
    }

    /// <summary>
    /// One hidden folder. The original folder NAME is stored encrypted with a key derived
    /// from that folder's own password (AES-256-GCM), so hidden.json does not reveal it.
    /// Only the parent directory, a user-chosen label, and the creation date are plaintext,
    /// so the app can list entries and detect a moved/deleted folder.
    /// </summary>
    public sealed class HiddenRecord
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Label { get; set; } = "Folder tersembunyi";
        public string ParentPath { get; set; } = "";
        public DateTime CreatedUtc { get; set; } = DateTime.UtcNow;
        public PasswordHasher.Record Password { get; set; } = new PasswordHasher.Record();
        // Encrypted original folder name (base64 fields).
        public string NameSalt { get; set; } = "";
        public string NameNonce { get; set; } = "";
        public string NameTag { get; set; } = "";
        public string NameCipher { get; set; } = "";
    }

    public static class HiddenStore
    {
        public const string ClsidSuffix = ".{21EC2020-3AEA-1069-A2DD-08002B30309D}";

        public static HiddenRecord CreateRecord(string folderPath, string label, string password)
        {
            string full = Path.GetFullPath(folderPath.TrimEnd(
                Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            string parent = Path.GetDirectoryName(full) ?? "";
            string name = Path.GetFileName(full);
            if (string.IsNullOrEmpty(parent) || string.IsNullOrEmpty(name))
                throw new ArgumentException("Tidak bisa menyembunyikan folder root drive.");

            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] key = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password), salt,
                VaultCore.Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
            byte[] plain = Encoding.UTF8.GetBytes(name);
            var cipher = new byte[plain.Length];
            var tag = new byte[16];
            try
            {
                using var aes = new AesGcm(key, 16);
                aes.Encrypt(nonce, plain, cipher, tag);
            }
            finally { CryptographicOperations.ZeroMemory(key); }

            return new HiddenRecord
            {
                Label = string.IsNullOrWhiteSpace(label) ? "Folder tersembunyi" : label.Trim(),
                ParentPath = parent,
                CreatedUtc = DateTime.UtcNow,
                Password = PasswordHasher.Hash(password),
                NameSalt = Convert.ToBase64String(salt),
                NameNonce = Convert.ToBase64String(nonce),
                NameTag = Convert.ToBase64String(tag),
                NameCipher = Convert.ToBase64String(cipher)
            };
        }

        /// <summary>Returns the original folder name, or null if the password is wrong.</summary>
        public static string? TryGetOriginalName(HiddenRecord record, string password)
        {
            if (!PasswordHasher.Verify(password, record.Password)) return null;
            try
            {
                byte[] salt = Convert.FromBase64String(record.NameSalt);
                byte[] nonce = Convert.FromBase64String(record.NameNonce);
                byte[] tag = Convert.FromBase64String(record.NameTag);
                byte[] cipher = Convert.FromBase64String(record.NameCipher);
                byte[] key = Rfc2898DeriveBytes.Pbkdf2(
                    Encoding.UTF8.GetBytes(password), salt,
                    VaultCore.Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
                var plain = new byte[cipher.Length];
                try
                {
                    using var aes = new AesGcm(key, 16);
                    aes.Decrypt(nonce, cipher, tag, plain);
                }
                finally { CryptographicOperations.ZeroMemory(key); }
                return Encoding.UTF8.GetString(plain);
            }
            catch { return null; }
        }

        public static string HiddenPathFor(HiddenRecord record, string originalName)
            => Path.Combine(record.ParentPath, originalName + ClsidSuffix);

        public static List<HiddenRecord> Load(string storePath)
        {
            try
            {
                if (!File.Exists(storePath)) return new List<HiddenRecord>();
                string json = File.ReadAllText(storePath);
                return JsonSerializer.Deserialize<List<HiddenRecord>>(json)
                       ?? new List<HiddenRecord>();
            }
            catch { return new List<HiddenRecord>(); }
        }

        public static void Save(string storePath, List<HiddenRecord> records)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(storePath)!);
            string json = JsonSerializer.Serialize(records,
                new JsonSerializerOptions { WriteIndented = true });
            string tmp = storePath + ".tmp";
            File.WriteAllText(tmp, json);
            if (File.Exists(storePath)) File.Delete(storePath);
            File.Move(tmp, storePath);
        }
    }
}
