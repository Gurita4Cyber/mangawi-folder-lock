// Mang Awi Folder Lock — WinForms UI (Bahasa Indonesia). by Mang Awi AI
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MangAwiFolderLock
{
    internal static class Program
    {
        [STAThread]
        private static void Main()
        {
            ApplicationConfiguration.Initialize();
            Application.Run(new MainForm());
        }
    }

    internal sealed class MainForm : Form
    {
        private readonly TabControl _tabs = new TabControl();
        private TabPage _tabLock = null!;
        private TabPage _tabHide = null!;
        private TabPage _tabHidden = null!;

        // Lock tab controls
        private readonly TextBox _lockPath = new TextBox();
        private readonly TextBox _lockPassword = new TextBox();
        private readonly TextBox _lockConfirm = new TextBox();
        private readonly CheckBox _deleteOriginal = new CheckBox();
        private readonly CheckBox _deleteVault = new CheckBox();
        private readonly Button _lockButton = new Button();
        private readonly ProgressBar _progress = new ProgressBar();
        private readonly Label _status = new Label();

        // Hide tab controls
        private readonly TextBox _hidePath = new TextBox();
        private readonly TextBox _hideLabel = new TextBox();
        private readonly TextBox _hidePassword = new TextBox();
        private readonly TextBox _hideConfirm = new TextBox();

        // Hidden list tab controls
        private readonly ListView _hiddenList = new ListView();

        private bool _busy;

        private static string StorePath => Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "MangAwiFolderLock", "hidden.json");

        public MainForm()
        {
            Text = "Mang Awi Folder Lock — by Mang Awi AI";
            Width = 680;
            Height = 560;
            MinimumSize = new Size(620, 500);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 10f);
            AllowDrop = true;
            KeyPreview = true;
            DragEnter += OnDragEnter;
            DragDrop += OnDragDrop;
            KeyDown += OnKeyDown;

            var header = new Label
            {
                Text = "🔐 Mang Awi Folder Lock",
                Font = new Font("Segoe UI", 16f, FontStyle.Bold),
                AutoSize = true,
                Location = new Point(16, 10)
            };
            var sub = new Label
            {
                Text = "Kunci folder pakai enkripsi beneran, atau sembunyikan dari Explorer.  •  by Mang Awi AI",
                AutoSize = true,
                Location = new Point(18, 42),
                ForeColor = Color.DimGray
            };
            Controls.Add(header);
            Controls.Add(sub);

            _tabs.Location = new Point(12, 72);
            _tabs.Size = new Size(640, 392);
            _tabs.Anchor = AnchorStyles.Top | AnchorStyles.Bottom |
                           AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(_tabs);

            BuildLockTab();
            BuildHideTab();
            BuildHiddenTab();

            _progress.Location = new Point(16, 472);
            _progress.Size = new Size(640, 18);
            _progress.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _progress.Minimum = 0;
            _progress.Maximum = 100;
            Controls.Add(_progress);

            _status.Location = new Point(16, 494);
            _status.Size = new Size(640, 22);
            _status.Anchor = AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right;
            _status.Text = "Siap. Seret folder / file .mawlock ke jendela ini juga bisa.";
            Controls.Add(_status);
        }

        // ---------- helpers ----------
        private static Label MakeLabel(string text, int x, int y, int width = 600)
            => new Label { Text = text, Location = new Point(x, y), Size = new Size(width, 22) };

        private static TextBox MakeTextBox(int x, int y, int width, bool password = false)
        {
            var box = new TextBox { Location = new Point(x, y), Size = new Size(width, 28) };
            if (password) box.UseSystemPasswordChar = true;
            return box;
        }

        private static Button MakeButton(string text, int x, int y, int width = 150, int height = 34)
            => new Button { Text = text, Location = new Point(x, y), Size = new Size(width, height) };

        private void SetBusy(bool busy, string status)
        {
            _busy = busy;
            _status.Text = status;
            _tabs.Enabled = !busy;
            if (!busy) _progress.Value = 0;
        }

        private void OnKeyDown(object? sender, KeyEventArgs e)
        {
            // Trik: Ctrl+Shift+H langsung lompat ke daftar folder tersembunyi.
            if (e.Control && e.Shift && e.KeyCode == Keys.H)
            {
                _tabs.SelectedTab = _tabHidden;
                RefreshHiddenList();
                e.Handled = true;
            }
        }

        private void OnDragEnter(object? sender, DragEventArgs e)
        {
            if (e.Data != null && e.Data.GetDataPresent(DataFormats.FileDrop))
                e.Effect = DragDropEffects.Copy;
        }

        private void OnDragDrop(object? sender, DragEventArgs e)
        {
            if (_busy || e.Data == null) return;
            if (e.Data.GetData(DataFormats.FileDrop) is string[] paths && paths.Length > 0)
            {
                string path = paths[0];
                if (Directory.Exists(path))
                {
                    _lockPath.Text = path;
                    _hidePath.Text = path;
                    _tabs.SelectedTab = _tabLock;
                    UpdateLockMode();
                    _status.Text = "Folder dipilih: " + path;
                }
                else if (File.Exists(path) &&
                         path.EndsWith(".mawlock", StringComparison.OrdinalIgnoreCase))
                {
                    _lockPath.Text = path;
                    _tabs.SelectedTab = _tabLock;
                    UpdateLockMode();
                    _status.Text = "File vault dipilih: " + path;
                }
                else
                {
                    MessageBox.Show("Seret folder, atau file .mawlock, ya.",
                        "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
        }

        // ---------- TAB 1: LOCK / UNLOCK ----------
        private void BuildLockTab()
        {
            _tabLock = new TabPage("🔒 Kunci / Buka (Enkripsi)");
            var page = _tabLock;

            page.Controls.Add(MakeLabel(
                "MODE LOCK = enkripsi AES-256 beneran. Ini yang paling aman buat data rahasia.", 16, 12));
            page.Controls.Add(MakeLabel("Folder yang mau dikunci, atau file .mawlock yang mau dibuka:", 16, 42));

            _lockPath.Location = new Point(16, 68);
            _lockPath.Size = new Size(408, 28);
            _lockPath.TextChanged += (_, _) => UpdateLockMode();
            page.Controls.Add(_lockPath);

            var pickFolder = MakeButton("Pilih Folder…", 432, 66, 118, 30);
            pickFolder.Click += (_, _) =>
            {
                using var dialog = new FolderBrowserDialog
                { Description = "Pilih folder yang mau dikunci" };
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    _lockPath.Text = dialog.SelectedPath;
                    UpdateLockMode();
                }
            };
            page.Controls.Add(pickFolder);

            var pickVault = MakeButton("Pilih .mawlock…", 556, 66, 118, 30);
            pickVault.Click += (_, _) =>
            {
                using var dialog = new OpenFileDialog
                {
                    Title = "Pilih file .mawlock yang mau dibuka",
                    Filter = "File vault Mang Awi (*.mawlock)|*.mawlock|Semua file (*.*)|*.*"
                };
                if (dialog.ShowDialog(this) == DialogResult.OK)
                {
                    _lockPath.Text = dialog.FileName;
                    UpdateLockMode();
                }
            };
            page.Controls.Add(pickVault);

            page.Controls.Add(MakeLabel("Password:", 16, 110));
            _lockPassword.Location = new Point(16, 136);
            _lockPassword.Size = new Size(300, 28);
            _lockPassword.UseSystemPasswordChar = true;
            page.Controls.Add(_lockPassword);

            page.Controls.Add(MakeLabel("Ulangi password (buat mengunci):", 332, 110));
            _lockConfirm.Location = new Point(332, 136);
            _lockConfirm.Size = new Size(300, 28);
            _lockConfirm.UseSystemPasswordChar = true;
            page.Controls.Add(_lockConfirm);

            _deleteOriginal.Text = "Setelah terkunci, hapus folder asli ke Recycle Bin (ditanya lagi sebelum menghapus)";
            _deleteOriginal.Location = new Point(16, 176);
            _deleteOriginal.Size = new Size(620, 24);
            page.Controls.Add(_deleteOriginal);

            _deleteVault.Text = "Setelah berhasil dibuka, hapus file .mawlock";
            _deleteVault.Location = new Point(16, 204);
            _deleteVault.Size = new Size(620, 24);
            _deleteVault.Visible = false;
            page.Controls.Add(_deleteVault);

            _lockButton.Text = "🔒 KUNCI FOLDER";
            _lockButton.Location = new Point(16, 238);
            _lockButton.Size = new Size(300, 44);
            _lockButton.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            _lockButton.Click += async (_, _) => await OnLockButton();
            page.Controls.Add(_lockButton);

            var warn = new Label
            {
                Text = "⚠️ PERINGATAN: kalau lupa password, data TIDAK BISA dibuka lagi. " +
                       "Tidak ada password cadangan, tidak ada jalan belakang. " +
                       "Catat password di tempat aman, dan backup file .mawlock-nya.",
                Location = new Point(16, 296),
                Size = new Size(620, 48),
                ForeColor = Color.DarkRed
            };
            page.Controls.Add(warn);

            _tabs.TabPages.Add(page);
        }

        private bool IsUnlockMode()
            => _lockPath.Text.Trim().EndsWith(".mawlock", StringComparison.OrdinalIgnoreCase)
               && File.Exists(_lockPath.Text.Trim());

        private void UpdateLockMode()
        {
            bool unlock = IsUnlockMode();
            _lockButton.Text = unlock ? "🔓 BUKA KUNCI" : "🔒 KUNCI FOLDER";
            _lockConfirm.Enabled = !unlock;
            _deleteOriginal.Visible = !unlock;
            _deleteVault.Visible = unlock;
        }

        private async Task OnLockButton()
        {
            if (_busy) return;
            string path = _lockPath.Text.Trim();
            string password = _lockPassword.Text;
            if (string.IsNullOrEmpty(path))
            {
                MessageBox.Show("Pilih folder atau file .mawlock dulu ya.", "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (string.IsNullOrEmpty(password))
            {
                MessageBox.Show("Isi password dulu ya.", "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }

            var progress = new Progress<int>(value =>
            {
                _progress.Value = Math.Max(0, Math.Min(100, value));
            });

            try
            {
                if (IsUnlockMode())
                {
                    string destination = Path.GetDirectoryName(Path.GetFullPath(path)) ?? ".";
                    SetBusy(true, "Membuka kunci… jangan tutup aplikasi ini.");
                    string restored = await Task.Run(() =>
                        VaultCore.UnlockVault(path, destination, password, progress));
                    SetBusy(false, "Berhasil dibuka: " + restored);
                    _lockPassword.Clear();
                    _lockConfirm.Clear();
                    if (_deleteVault.Checked)
                    {
                        try { File.Delete(path); }
                        catch (Exception ex)
                        {
                            MessageBox.Show("Folder sudah dibuka, tapi file .mawlock gagal dihapus: " +
                                ex.Message, "Mang Awi Folder Lock",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        }
                    }
                    MessageBox.Show("Berhasil! Folder dibuka di:\n" + restored,
                        "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                else
                {
                    if (!Directory.Exists(path))
                    {
                        MessageBox.Show("Folder tidak ditemukan:\n" + path, "Mang Awi Folder Lock",
                            MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    if (password != _lockConfirm.Text)
                    {
                        MessageBox.Show("Password dan ulangannya tidak sama. Cek lagi ya.",
                            "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        return;
                    }
                    if (password.Length < 8)
                    {
                        var answer = MessageBox.Show(
                            "Password kurang dari 8 karakter, gampang ditebak. Tetap lanjut?",
                            "Mang Awi Folder Lock", MessageBoxButtons.YesNo,
                            MessageBoxIcon.Warning);
                        if (answer != DialogResult.Yes) return;
                    }

                    string full = Path.GetFullPath(path.TrimEnd(
                        Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                    string vaultPath = full + ".mawlock";
                    if (File.Exists(vaultPath))
                    {
                        var answer = MessageBox.Show(
                            "File vault sudah ada:\n" + vaultPath + "\n\nTimpa file itu?",
                            "Mang Awi Folder Lock", MessageBoxButtons.YesNo,
                            MessageBoxIcon.Warning);
                        if (answer != DialogResult.Yes) return;
                    }

                    SetBusy(true, "Mengunci folder… folder besar butuh waktu, jangan tutup aplikasi ini.");
                    await Task.Run(() => VaultCore.LockFolder(full, vaultPath, password, progress));
                    SetBusy(false, "Terkunci: " + vaultPath);
                    _lockPassword.Clear();
                    _lockConfirm.Clear();

                    bool deleted = false;
                    if (_deleteOriginal.Checked)
                    {
                        var answer = MessageBox.Show(
                            "Folder berhasil dikunci ke:\n" + vaultPath +
                            "\n\nSekarang hapus folder aslinya ke Recycle Bin?\n" + full,
                            "Konfirmasi hapus folder asli", MessageBoxButtons.YesNo,
                            MessageBoxIcon.Question);
                        if (answer == DialogResult.Yes)
                        {
                            deleted = SendToRecycleBin(full);
                            if (!deleted)
                                MessageBox.Show(
                                    "Gagal menghapus folder asli ke Recycle Bin. " +
                                    "Folder aslinya masih ada, hapus manual kalau mau.",
                                    "Mang Awi Folder Lock", MessageBoxButtons.OK,
                                    MessageBoxIcon.Warning);
                        }
                    }
                    MessageBox.Show(
                        "Berhasil terkunci!\n\nFile vault:\n" + vaultPath +
                        (deleted ? "\n\nFolder asli sudah dipindah ke Recycle Bin." :
                                   "\n\nFolder asli masih ada (belum dihapus).") +
                        "\n\nIngat: lupa password = data tidak bisa dibuka lagi.",
                        "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
            }
            catch (WrongPasswordException)
            {
                SetBusy(false, "Password salah.");
                MessageBox.Show("Password salah. Coba ingat-ingat lagi, huruf besar/kecil berpengaruh.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            catch (Exception ex)
            {
                SetBusy(false, "Gagal: " + ex.Message);
                MessageBox.Show("Gagal:\n" + ex.Message +
                    "\n\nTidak ada yang dihapus. Folder/file aslimu aman.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
        }

        // ---------- TAB 2: HIDE ----------
        private void BuildHideTab()
        {
            _tabHide = new TabPage("🙈 Sembunyikan Folder");
            var page = _tabHide;

            page.Controls.Add(MakeLabel(
                "MODE SEMBUNYI = folder hilang dari Explorer, tapi BUKAN enkripsi.", 16, 12));
            var warn = new Label
            {
                Text = "Orang yang paham komputer masih bisa menemukannya. " +
                       "Buat data paling rahasia, pakai tab Kunci (Enkripsi).",
                Location = new Point(16, 36),
                Size = new Size(620, 22),
                ForeColor = Color.DarkRed
            };
            page.Controls.Add(warn);

            page.Controls.Add(MakeLabel("Folder yang mau disembunyikan:", 16, 70));
            _hidePath.Location = new Point(16, 96);
            _hidePath.Size = new Size(520, 28);
            page.Controls.Add(_hidePath);
            var pick = MakeButton("Pilih Folder…", 544, 94, 130, 30);
            pick.Click += (_, _) =>
            {
                using var dialog = new FolderBrowserDialog
                { Description = "Pilih folder yang mau disembunyikan" };
                if (dialog.ShowDialog(this) == DialogResult.OK)
                    _hidePath.Text = dialog.SelectedPath;
            };
            page.Controls.Add(pick);

            page.Controls.Add(MakeLabel(
                "Nama samaran / label (bebas, buat kamu mengenali di daftar; jangan pakai nama aslinya):",
                16, 138));
            _hideLabel.Location = new Point(16, 164);
            _hideLabel.Size = new Size(620, 28);
            _hideLabel.Text = "Folder tersembunyi";
            page.Controls.Add(_hideLabel);

            page.Controls.Add(MakeLabel("Password folder ini:", 16, 206));
            _hidePassword.Location = new Point(16, 232);
            _hidePassword.Size = new Size(300, 28);
            _hidePassword.UseSystemPasswordChar = true;
            page.Controls.Add(_hidePassword);

            page.Controls.Add(MakeLabel("Ulangi password:", 332, 206));
            _hideConfirm.Location = new Point(332, 232);
            _hideConfirm.Size = new Size(300, 28);
            _hideConfirm.UseSystemPasswordChar = true;
            page.Controls.Add(_hideConfirm);

            var hideButton = MakeButton("🙈 SEMBUNYIKAN", 16, 278, 300, 44);
            hideButton.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
            hideButton.Click += (_, _) => OnHideButton();
            page.Controls.Add(hideButton);

            page.Controls.Add(MakeLabel(
                "Cara membuka lagi: tab \"Folder Tersembunyi\" (atau tekan Ctrl+Shift+H), pilih, masukkan password.",
                16, 336));
            _tabs.TabPages.Add(page);
        }

        private void OnHideButton()
        {
            if (_busy) return;
            string path = _hidePath.Text.Trim();
            string password = _hidePassword.Text;
            if (!Directory.Exists(path))
            {
                MessageBox.Show("Pilih folder yang ada dulu ya.", "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string full = Path.GetFullPath(path.TrimEnd(
                Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
            if (full.EndsWith(HiddenStore.ClsidSuffix, StringComparison.OrdinalIgnoreCase))
            {
                MessageBox.Show("Folder ini sudah dalam keadaan tersembunyi.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            if (string.IsNullOrEmpty(password) || password != _hideConfirm.Text)
            {
                MessageBox.Show("Password kosong atau ulangannya tidak sama.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var records = HiddenStore.Load(StorePath);
            HiddenRecord record;
            try
            {
                record = HiddenStore.CreateRecord(full, _hideLabel.Text, password);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Gagal: " + ex.Message, "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }
            string hiddenPath = full + HiddenStore.ClsidSuffix;
            if (Directory.Exists(hiddenPath) || File.Exists(hiddenPath))
            {
                MessageBox.Show("Sudah ada folder tersembunyi dengan nama yang sama di lokasi itu.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            try
            {
                Directory.Move(full, hiddenPath);
                var attrs = File.GetAttributes(hiddenPath);
                File.SetAttributes(hiddenPath,
                    attrs | FileAttributes.Hidden | FileAttributes.System);
                records.Add(record);
                HiddenStore.Save(StorePath, records);
            }
            catch (Exception ex)
            {
                // Roll back the rename if saving the record failed.
                try
                {
                    if (Directory.Exists(hiddenPath) && !Directory.Exists(full))
                    {
                        File.SetAttributes(hiddenPath, FileAttributes.Directory);
                        Directory.Move(hiddenPath, full);
                    }
                }
                catch { }
                MessageBox.Show("Gagal menyembunyikan: " + ex.Message +
                    "\nFolder dikembalikan seperti semula.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            _hidePassword.Clear();
            _hideConfirm.Clear();
            _hidePath.Clear();
            _status.Text = "Folder disembunyikan. Buka lagi lewat tab Folder Tersembunyi.";
            MessageBox.Show(
                "Folder sudah disembunyikan dan hilang dari Explorer.\n\n" +
                "Cara membuka lagi: buka aplikasi ini → tab \"Folder Tersembunyi\" " +
                "(trik cepat: Ctrl+Shift+H) → pilih → masukkan password.\n\n" +
                "Ingat: ini sembunyi, bukan enkripsi.",
                "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
            RefreshHiddenList();
        }

        // ---------- TAB 3: HIDDEN LIST ----------
        private void BuildHiddenTab()
        {
            _tabHidden = new TabPage("Folder Tersembunyi");
            var page = _tabHidden;

            page.Controls.Add(MakeLabel(
                "Daftar folder yang disembunyikan aplikasi ini. Nama aslinya tidak ditampilkan.", 16, 12));

            _hiddenList.Location = new Point(16, 44);
            _hiddenList.Size = new Size(620, 220);
            _hiddenList.View = View.Details;
            _hiddenList.FullRowSelect = true;
            _hiddenList.MultiSelect = false;
            _hiddenList.Columns.Add("Label", 200);
            _hiddenList.Columns.Add("Lokasi induk", 240);
            _hiddenList.Columns.Add("Disembunyikan", 110);
            _hiddenList.Columns.Add("Status", 70);
            page.Controls.Add(_hiddenList);

            var showButton = MakeButton("👁 Tampilkan Lagi", 16, 278, 190, 40);
            showButton.Click += (_, _) => OnUnhide(openAfter: false);
            page.Controls.Add(showButton);

            var openButton = MakeButton("📂 Tampilkan & Buka", 216, 278, 190, 40);
            openButton.Click += (_, _) => OnUnhide(openAfter: true);
            page.Controls.Add(openButton);

            var removeButton = MakeButton("Hapus dari Daftar", 416, 278, 190, 40);
            removeButton.Click += (_, _) => OnRemoveRecord();
            page.Controls.Add(removeButton);

            page.Controls.Add(MakeLabel(
                "\"Hapus dari Daftar\" hanya menghapus catatan di aplikasi (buat folder yang sudah dipindah/dihapus manual).",
                16, 330));
            _tabs.TabPages.Add(page);
            _tabs.SelectedIndexChanged += (_, _) =>
            {
                if (_tabs.SelectedTab == _tabHidden) RefreshHiddenList();
            };
            RefreshHiddenList();
        }

        private void RefreshHiddenList()
        {
            _hiddenList.Items.Clear();
            foreach (var record in HiddenStore.Load(StorePath))
            {
                // Status check without the password: is there any CLSID-suffixed
                // folder left in the parent directory? We cannot know which one is
                // ours without decrypting the name, so this is a best-effort hint.
                string status = "ada";
                try
                {
                    if (!Directory.Exists(record.ParentPath)) status = "tidak ditemukan";
                    else
                    {
                        bool any = false;
                        foreach (var dir in Directory.GetDirectories(record.ParentPath))
                            if (dir.EndsWith(HiddenStore.ClsidSuffix,
                                    StringComparison.OrdinalIgnoreCase)) { any = true; break; }
                        if (!any) status = "tidak ditemukan";
                    }
                }
                catch { status = "?"; }

                var item = new ListViewItem(record.Label);
                item.SubItems.Add(record.ParentPath);
                item.SubItems.Add(record.CreatedUtc.ToLocalTime().ToString("dd/MM/yyyy HH:mm"));
                item.SubItems.Add(status);
                item.Tag = record.Id;
                _hiddenList.Items.Add(item);
            }
            if (_hiddenList.Items.Count == 0)
                _hiddenList.Items.Add(new ListViewItem("(belum ada folder tersembunyi)"));
        }

        private HiddenRecord? SelectedRecord()
        {
            if (_hiddenList.SelectedItems.Count == 0) return null;
            string? id = _hiddenList.SelectedItems[0].Tag as string;
            if (id == null) return null;
            foreach (var record in HiddenStore.Load(StorePath))
                if (record.Id == id) return record;
            return null;
        }

        private void OnUnhide(bool openAfter)
        {
            if (_busy) return;
            var record = SelectedRecord();
            if (record == null)
            {
                MessageBox.Show("Pilih dulu foldernya di daftar.", "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            string? password = AskPassword("Masukkan password untuk \"" + record.Label + "\":");
            if (password == null) return;

            string? originalName = HiddenStore.TryGetOriginalName(record, password);
            if (originalName == null)
            {
                MessageBox.Show("Password salah. Folder tetap tersembunyi.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            string hiddenPath = HiddenStore.HiddenPathFor(record, originalName);
            if (!Directory.Exists(hiddenPath))
            {
                MessageBox.Show(
                    "Folder tersembunyinya tidak ditemukan di:\n" + record.ParentPath +
                    "\n\nMungkin sudah dipindah atau dihapus manual. " +
                    "Kamu bisa \"Hapus dari Daftar\" untuk membersihkan catatan ini.",
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                RefreshHiddenList();
                return;
            }

            string target = Path.Combine(record.ParentPath, originalName);
            if (Directory.Exists(target) || File.Exists(target))
            {
                int n = 2;
                while (Directory.Exists(target + " (" + n + ")") ||
                       File.Exists(target + " (" + n + ")")) n++;
                string renamed = target + " (" + n + ")";
                var answer = MessageBox.Show(
                    "Sudah ada folder/file bernama \"" + originalName + "\" di lokasi itu.\n\n" +
                    "Tampilkan dengan nama \"" + Path.GetFileName(renamed) + "\"?",
                    "Mang Awi Folder Lock", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
                if (answer != DialogResult.Yes) return;
                target = renamed;
            }

            try
            {
                File.SetAttributes(hiddenPath, FileAttributes.Directory);
                Directory.Move(hiddenPath, target);
                var records = HiddenStore.Load(StorePath);
                records.RemoveAll(r => r.Id == record.Id);
                HiddenStore.Save(StorePath, records);
            }
            catch (Exception ex)
            {
                MessageBox.Show("Gagal menampilkan folder: " + ex.Message,
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            _status.Text = "Folder ditampilkan lagi: " + target;
            RefreshHiddenList();
            if (openAfter)
            {
                try { Process.Start(new ProcessStartInfo("explorer.exe", "\"" + target + "\"")); }
                catch { }
            }
            else
            {
                MessageBox.Show("Folder sudah ditampilkan lagi:\n" + target,
                    "Mang Awi Folder Lock", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void OnRemoveRecord()
        {
            var record = SelectedRecord();
            if (record == null)
            {
                MessageBox.Show("Pilih dulu catatannya di daftar.", "Mang Awi Folder Lock",
                    MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var answer = MessageBox.Show(
                "Hapus catatan \"" + record.Label + "\" dari daftar?\n\n" +
                "Ini TIDAK menghapus foldernya. Kalau foldernya masih tersembunyi, " +
                "kamu harus menampilkannya manual (tampilkan file tersembunyi di Explorer, " +
                "lalu ganti namanya).",
                "Mang Awi Folder Lock", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (answer != DialogResult.Yes) return;
            var records = HiddenStore.Load(StorePath);
            records.RemoveAll(r => r.Id == record.Id);
            HiddenStore.Save(StorePath, records);
            RefreshHiddenList();
        }

        private string? AskPassword(string prompt)
        {
            using var form = new Form
            {
                Text = "Password",
                Width = 380,
                Height = 170,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                StartPosition = FormStartPosition.CenterParent,
                MaximizeBox = false,
                MinimizeBox = false
            };
            var label = new Label { Text = prompt, Location = new Point(16, 14), Size = new Size(340, 36) };
            var box = new TextBox
            {
                Location = new Point(16, 54),
                Size = new Size(340, 28),
                UseSystemPasswordChar = true
            };
            var ok = new Button { Text = "OK", Location = new Point(186, 94), Size = new Size(80, 32),
                DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "Batal", Location = new Point(276, 94),
                Size = new Size(80, 32), DialogResult = DialogResult.Cancel };
            form.Controls.Add(label);
            form.Controls.Add(box);
            form.Controls.Add(ok);
            form.Controls.Add(cancel);
            form.AcceptButton = ok;
            form.CancelButton = cancel;
            return form.ShowDialog(this) == DialogResult.OK ? box.Text : null;
        }

        // ---------- Recycle Bin via shell32 ----------
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct SHFILEOPSTRUCT
        {
            public IntPtr hwnd;
            public uint wFunc;
            [MarshalAs(UnmanagedType.LPWStr)] public string pFrom;
            [MarshalAs(UnmanagedType.LPWStr)] public string? pTo;
            public ushort fFlags;
            public bool fAnyOperationsAborted;
            public IntPtr hNameMappings;
            [MarshalAs(UnmanagedType.LPWStr)] public string? lpszProgressTitle;
        }

        [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
        private static extern int SHFileOperation(ref SHFILEOPSTRUCT fileOp);

        private static bool SendToRecycleBin(string path)
        {
            const uint FO_DELETE = 0x0003;
            const ushort FOF_ALLOWUNDO = 0x0040;
            const ushort FOF_NOCONFIRMATION = 0x0010;
            const ushort FOF_SILENT = 0x0004;
            var op = new SHFILEOPSTRUCT
            {
                wFunc = FO_DELETE,
                pFrom = path + "\0\0",
                fFlags = FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT
            };
            return SHFileOperation(ref op) == 0 && !op.fAnyOperationsAborted;
        }
    }
}
