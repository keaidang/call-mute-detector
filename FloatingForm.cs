using System.Drawing.Drawing2D;
using System.Media;
using System.Runtime.InteropServices;

namespace QQMuteDetector;

public sealed class FloatingForm : Form
{
    private const int CompactWidth = 450;
    private const int CompactHeight = 92;
    private const int ExpandedHeight = 270;

    private readonly CallMonitor _monitor;
    private readonly System.Windows.Forms.Timer _uiTimer;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _traySoundItem;
    private readonly ListBox _logBox;

    private MonitorSnapshot _snapshot;
    private CallState _lastAlertedState = CallState.Waiting;
    private bool _soundEnabled = true;
    private bool _expanded;
    private bool _pulseOn;
    private DateTime _copiedToastUntilUtc = DateTime.MinValue;

    private Rectangle _btnSoundRect;
    private Rectangle _btnLogRect;
    private Rectangle _btnMinRect;
    private Rectangle _btnCloseRect;
    private Rectangle _ipRowRect;

    private bool _dragging;
    private Point _dragStartCursor;
    private Point _dragStartForm;

    public FloatingForm()
    {
        Text = "QQ 通话闭麦 & 模式检测";
        FormBorderStyle = FormBorderStyle.None;
        TopMost = true;
        ShowInTaskbar = true;
        StartPosition = FormStartPosition.Manual;
        ClientSize = new Size(CompactWidth, CompactHeight);
        BackColor = Color.FromArgb(20, 22, 28);
        DoubleBuffered = true;
        Font = new Font("Microsoft YaHei UI", 9F, FontStyle.Regular);

        var area = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1920, 1080);
        Location = new Point(area.Right - CompactWidth - 24, area.Top + 24);

        _logBox = new ListBox
        {
            Visible = false,
            BorderStyle = BorderStyle.None,
            BackColor = Color.FromArgb(14, 16, 21),
            ForeColor = Color.FromArgb(200, 208, 220),
            Font = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Regular),
            Location = new Point(12, CompactHeight + 4),
            Size = new Size(CompactWidth - 24, ExpandedHeight - CompactHeight - 14),
            IntegralHeight = false
        };
        Controls.Add(_logBox);

        _traySoundItem = new ToolStripMenuItem("闭麦声音提醒") { Checked = _soundEnabled, CheckOnClick = true };
        _traySoundItem.CheckedChanged += (_, _) =>
        {
            _soundEnabled = _traySoundItem.Checked;
            Invalidate();
        };

        var trayMenu = new ContextMenuStrip();
        trayMenu.Items.Add("显示悬浮窗", null, (_, _) => RestoreFromTray());
        trayMenu.Items.Add("复制对端/中转 IP", null, (_, _) => CopyIpToClipboard());
        trayMenu.Items.Add(_traySoundItem);
        trayMenu.Items.Add(new ToolStripSeparator());
        trayMenu.Items.Add("退出", null, (_, _) => Close());

        _trayIcon = new NotifyIcon
        {
            Text = "QQ 通话闭麦检测",
            Icon = SystemIcons.Information,
            ContextMenuStrip = trayMenu,
            Visible = true
        };
        _trayIcon.DoubleClick += (_, _) => RestoreFromTray();

        _monitor = new CallMonitor(startLiveCapture: true);
        _snapshot = _monitor.GetSnapshot();
        _monitor.SnapshotUpdated += snap =>
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(() => ApplySnapshot(snap));
            }
            catch
            {
                // Ignore during shutdown.
            }
        };
        _monitor.LogEmitted += entry =>
        {
            if (IsDisposed || !IsHandleCreated) return;
            try
            {
                BeginInvoke(() => AppendLog(entry));
            }
            catch
            {
                // Ignore during shutdown.
            }
        };

        _uiTimer = new System.Windows.Forms.Timer { Interval = 500 };
        _uiTimer.Tick += (_, _) =>
        {
            _pulseOn = !_pulseOn;
            _snapshot = _monitor.GetSnapshot();
            Invalidate();
        };
        _uiTimer.Start();

        UpdateButtonRects();
        ApplyRoundedRegion();
    }

    private void ApplySnapshot(MonitorSnapshot snap)
    {
        _snapshot = snap;
        if (snap.State == CallState.Muted && _lastAlertedState != CallState.Muted && _soundEnabled)
        {
            try
            {
                SystemSounds.Exclamation.Play();
            }
            catch
            {
                // Ignore audio playback errors.
            }
        }
        _lastAlertedState = snap.State;
        Invalidate();
    }

    private void AppendLog(LogEntry entry)
    {
        string line = $"[{entry.TimestampLocal:HH:mm:ss}] {entry.Message}";
        _logBox.Items.Insert(0, line);
        while (_logBox.Items.Count > 100)
        {
            _logBox.Items.RemoveAt(_logBox.Items.Count - 1);
        }
    }

    private void UpdateButtonRects()
    {
        int y = 10;
        int h = 22;
        _btnCloseRect = new Rectangle(CompactWidth - 30, y, 20, h);
        _btnMinRect = new Rectangle(CompactWidth - 52, y, 20, h);
        _btnLogRect = new Rectangle(CompactWidth - 94, y, 38, h);
        _btnSoundRect = new Rectangle(CompactWidth - 136, y, 38, h);
        _ipRowRect = new Rectangle(12, 38, CompactWidth - 24, 22);
    }

    private void ApplyRoundedRegion()
    {
        using var path = CreateRoundRect(new Rectangle(0, 0, Width, Height), 12);
        var old = Region;
        Region = new Region(path);
        old?.Dispose();
    }

    private void RestoreFromTray()
    {
        Show();
        WindowState = FormWindowState.Normal;
        Activate();
    }

    private void ToggleLog()
    {
        _expanded = !_expanded;
        _logBox.Visible = _expanded;
        ClientSize = new Size(CompactWidth, _expanded ? ExpandedHeight : CompactHeight);
        ApplyRoundedRegion();
        Invalidate();
    }

    private void CopyIpToClipboard()
    {
        string text = FormatIpClipboardText(_snapshot);
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
            _copiedToastUntilUtc = DateTime.UtcNow.AddSeconds(1.8);
            Invalidate();
        }
        catch
        {
            // Ignore clipboard contention.
        }
    }

    private static string FormatIpClipboardText(MonitorSnapshot snap)
    {
        bool hasPeer = !string.IsNullOrEmpty(snap.PeerIp);
        bool hasRelay = !string.IsNullOrEmpty(snap.RelayEndpoint);
        if (hasPeer && hasRelay) return $"对端IP: {snap.PeerIp} | 中转: {snap.RelayEndpoint}";
        if (hasPeer) return snap.PeerIp;
        if (hasRelay) return snap.RelayEndpoint;
        return string.Empty;
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.ClearTypeGridFit;

        // Outer border
        Color borderColor = _snapshot.State switch
        {
            CallState.Muted => Color.FromArgb(220, 68, 68),
            CallState.Unmuted => Color.FromArgb(46, 160, 95),
            CallState.NetworkLost or CallState.Error => Color.FromArgb(215, 145, 45),
            _ => Color.FromArgb(56, 62, 78)
        };
        using (var borderPath = CreateRoundRect(new Rectangle(0, 0, Width - 1, Height - 1), 12))
        using (var pen = new Pen(borderColor, 1.4f))
        {
            g.DrawPath(pen, borderPath);
        }

        // Row 1: Status dot + Status text + Mode badge
        (Color dotColor, string statusText) = GetStatusDisplay(_snapshot);
        bool dimPulse = _snapshot.State == CallState.Muted && !_pulseOn;
        Color activeDot = dimPulse ? Color.FromArgb(140, dotColor) : dotColor;

        using (var glowBrush = new SolidBrush(Color.FromArgb(55, dotColor)))
        using (var dotBrush = new SolidBrush(activeDot))
        {
            g.FillEllipse(glowBrush, 11, 13, 16, 16);
            g.FillEllipse(dotBrush, 14, 16, 10, 10);
        }

        using var statusFont = new Font("Microsoft YaHei UI", 10F, FontStyle.Bold);
        using var textBrush = new SolidBrush(Color.FromArgb(242, 245, 250));
        var statusSize = g.MeasureString(statusText, statusFont);
        g.DrawString(statusText, statusFont, textBrush, 30, 11);

        // Mode pill badge
        (string modeText, Color badgeBg, Color badgeFg) = GetModeBadge(_snapshot.Mode);
        if (!string.IsNullOrEmpty(modeText))
        {
            using var badgeFont = new Font("Microsoft YaHei UI", 7.8F, FontStyle.Bold);
            var badgeSize = g.MeasureString(modeText, badgeFont);
            int bx = (int)Math.Min(30 + statusSize.Width + 4, _btnSoundRect.Left - badgeSize.Width - 14);
            if (bx > 30 + statusSize.Width - 2)
            {
                var badgeRect = new Rectangle(bx, 12, (int)badgeSize.Width + 10, 19);
                using var badgePath = CreateRoundRect(badgeRect, 6);
                using var bgBrush = new SolidBrush(badgeBg);
                using var fgBrush = new SolidBrush(badgeFg);
                g.FillPath(bgBrush, badgePath);
                g.DrawString(modeText, badgeFont, fgBrush, bx + 5, 14);
            }
        }

        // Control buttons
        DrawPillButton(g, _btnSoundRect, _soundEnabled ? "声音" : "静音", _soundEnabled ? Color.FromArgb(40, 95, 70) : Color.FromArgb(45, 49, 60));
        DrawPillButton(g, _btnLogRect, "日志", _expanded ? Color.FromArgb(52, 85, 135) : Color.FromArgb(45, 49, 60));
        DrawPillButton(g, _btnMinRect, "—", Color.FromArgb(45, 49, 60));
        DrawPillButton(g, _btnCloseRect, "×", Color.FromArgb(95, 42, 46));

        // Row 2: IP info pill
        using (var ipBgPath = CreateRoundRect(_ipRowRect, 6))
        using (var ipBgBrush = new SolidBrush(Color.FromArgb(28, 32, 42)))
        {
            g.FillPath(ipBgBrush, ipBgPath);
        }

        string ipLine = DateTime.UtcNow < _copiedToastUntilUtc
            ? "✓ 已复制到剪贴板"
            : FormatIpLine(_snapshot);
        Color ipColor = DateTime.UtcNow < _copiedToastUntilUtc
            ? Color.FromArgb(110, 231, 183)
            : Color.FromArgb(182, 208, 245);
        using var ipFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Regular);
        using var ipBrush = new SolidBrush(ipColor);
        g.DrawString(ipLine, ipFont, ipBrush, _ipRowRect.X + 8, _ipRowRect.Y + 4);

        // Row 3: Telemetry
        string subText = _snapshot.State == CallState.Error
            ? _snapshot.ErrorMessage
            : _snapshot.ActivePort > 0
                ? $"音频 {_snapshot.DownAudioPps:F0}/s · 心跳 {_snapshot.DownCtrlPps:F0}/s · 上行 {_snapshot.UpPps:F0}/s · 本地端口 {_snapshot.ActivePort}"
                : "正在监听 QQ / QQEX UDP 流量（点击 IP 行可复制）";
        using var subFont = new Font("Microsoft YaHei UI", 8F, FontStyle.Regular);
        using var subBrush = new SolidBrush(_snapshot.State == CallState.Error ? Color.FromArgb(245, 165, 90) : Color.FromArgb(148, 158, 176));
        g.DrawString(subText, subFont, subBrush, 14, 66);

        if (_expanded)
        {
            using var sepPen = new Pen(Color.FromArgb(42, 47, 60), 1);
            g.DrawLine(sepPen, 12, CompactHeight - 1, CompactWidth - 12, CompactHeight - 1);
        }
    }

    private static (Color Dot, string Text) GetStatusDisplay(MonitorSnapshot snap)
    {
        if (snap.State == CallState.Muted)
        {
            var elapsed = DateTime.UtcNow - snap.StateSinceUtc;
            if (elapsed.TotalSeconds < 0) elapsed = TimeSpan.Zero;
            return (Color.FromArgb(240, 75, 75), $"对方已闭麦 · {(int)elapsed.TotalMinutes:D2}:{elapsed.Seconds:D2}");
        }

        return snap.State switch
        {
            CallState.Unmuted => (Color.FromArgb(52, 211, 153), "对方开麦中"),
            CallState.NetworkLost => (Color.FromArgb(245, 158, 11), "下行中断 / 异常"),
            CallState.Error => (Color.FromArgb(245, 158, 11), "监听启动失败"),
            _ => (Color.FromArgb(148, 163, 184), "等待 QQ 通话...")
        };
    }

    private static (string Text, Color Bg, Color Fg) GetModeBadge(ConnectionMode mode) => mode switch
    {
        ConnectionMode.P2pDirect => ("P2P直连", Color.FromArgb(22, 101, 68), Color.FromArgb(167, 243, 208)),
        ConnectionMode.Relay => ("服务器中转", Color.FromArgb(30, 64, 125), Color.FromArgb(191, 219, 254)),
        ConnectionMode.RelayWithPunching => ("中转·打洞中", Color.FromArgb(120, 68, 20), Color.FromArgb(253, 230, 138)),
        ConnectionMode.RelayWithP2pAlive => ("中转·P2P已通", Color.FromArgb(20, 88, 108), Color.FromArgb(165, 243, 252)),
        ConnectionMode.P2pPunching => ("P2P打洞中", Color.FromArgb(120, 68, 20), Color.FromArgb(253, 230, 138)),
        _ => (string.Empty, Color.Empty, Color.Empty)
    };

    private static string FormatIpLine(MonitorSnapshot snap)
    {
        bool hasPeer = !string.IsNullOrEmpty(snap.PeerIp);
        bool hasRelay = !string.IsNullOrEmpty(snap.RelayEndpoint);

        return snap.Mode switch
        {
            ConnectionMode.P2pDirect => $"对端 IP: {snap.PeerIp}",
            ConnectionMode.RelayWithPunching or ConnectionMode.RelayWithP2pAlive or ConnectionMode.Relay => hasPeer
                ? $"对端:{snap.PeerIp} | 中转:{snap.RelayEndpoint}"
                : $"中转:{snap.RelayEndpoint} | 对端:未触发打洞",
            ConnectionMode.P2pPunching => $"打洞探测对端 IP: {snap.PeerIp}",
            _ => hasPeer
                ? $"上次对端 IP: {snap.PeerIp}"
                : "对端 IP: 等待通话或打洞包..."
        };
    }

    private static void DrawPillButton(Graphics g, Rectangle rect, string text, Color bg)
    {
        using var path = CreateRoundRect(rect, 5);
        using var brush = new SolidBrush(bg);
        using var fg = new SolidBrush(Color.FromArgb(226, 232, 240));
        using var font = new Font("Microsoft YaHei UI", 7.8F, FontStyle.Regular);
        g.FillPath(brush, path);
        var sf = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
        g.DrawString(text, font, fg, rect, sf);
    }

    private static GraphicsPath CreateRoundRect(Rectangle r, int radius)
    {
        var path = new GraphicsPath();
        int d = radius * 2;
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    protected override void OnMouseDown(MouseEventArgs e)
    {
        base.OnMouseDown(e);
        if (e.Button != MouseButtons.Left) return;

        if (_btnCloseRect.Contains(e.Location))
        {
            Close();
            return;
        }
        if (_btnMinRect.Contains(e.Location))
        {
            Hide();
            return;
        }
        if (_btnLogRect.Contains(e.Location))
        {
            ToggleLog();
            return;
        }
        if (_btnSoundRect.Contains(e.Location))
        {
            _soundEnabled = !_soundEnabled;
            _traySoundItem.Checked = _soundEnabled;
            Invalidate();
            return;
        }
        if (_ipRowRect.Contains(e.Location))
        {
            CopyIpToClipboard();
            return;
        }

        _dragging = true;
        _dragStartCursor = Cursor.Position;
        _dragStartForm = Location;
    }

    protected override void OnMouseMove(MouseEventArgs e)
    {
        base.OnMouseMove(e);
        if (_dragging)
        {
            var cur = Cursor.Position;
            Location = new Point(
                _dragStartForm.X + (cur.X - _dragStartCursor.X),
                _dragStartForm.Y + (cur.Y - _dragStartCursor.Y));
        }
        else
        {
            bool overAction = _btnCloseRect.Contains(e.Location)
                || _btnMinRect.Contains(e.Location)
                || _btnLogRect.Contains(e.Location)
                || _btnSoundRect.Contains(e.Location)
                || _ipRowRect.Contains(e.Location);
            Cursor = overAction ? Cursors.Hand : Cursors.SizeAll;
        }
    }

    protected override void OnMouseUp(MouseEventArgs e)
    {
        base.OnMouseUp(e);
        _dragging = false;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        _uiTimer.Stop();
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _monitor.Dispose();
        base.OnFormClosing(e);
    }
}
