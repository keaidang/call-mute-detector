using System.Drawing.Drawing2D;
using System.Media;

namespace CallMuteDetector;

public sealed class FloatingForm : Form
{
    private const int CompactWidth = 480;
    private const int CompactHeight = 94;
    private const int ExpandedHeight = 276;
    private const int LogLineHeight = 19;
    private const int MaxLogs = 150;

    private readonly CallMonitor _monitor;
    private readonly System.Windows.Forms.Timer _uiTimer;
    private readonly NotifyIcon _trayIcon;
    private readonly ToolStripMenuItem _traySoundItem;
    private readonly List<LogEntry> _logs = new();

    private MonitorSnapshot _snapshot;
    private AppKind? _selectedApp;
    private CallState _lastQqState = CallState.Waiting;
    private CallState _lastWxState = CallState.Waiting;
    private bool _soundEnabled = true;
    private bool _expanded;
    private bool _pulseOn;
    private int _logScrollOffset;
    private DateTime _copiedToastUntilUtc = DateTime.MinValue;

    private Rectangle _btnSoundRect;
    private Rectangle _btnLogRect;
    private Rectangle _btnMinRect;
    private Rectangle _btnCloseRect;
    private Rectangle _ipRowRect;
    private Rectangle _logPanelRect;
    private Rectangle _qqSwitchRect;
    private Rectangle _wxSwitchRect;

    private bool _dragging;
    private Point _dragStartCursor;
    private Point _dragStartForm;

    public FloatingForm()
    {
        Text = "CallMuteDetector · QQ / 微信通话检测";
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
            Text = "CallMuteDetector (QQ / 微信闭麦检测)",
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
        bool newlyMuted = (snap.Qq.State == CallState.Muted && _lastQqState != CallState.Muted)
                       || (snap.WeChat.State == CallState.Muted && _lastWxState != CallState.Muted);

        if (newlyMuted && _soundEnabled)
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

        _lastQqState = snap.Qq.State;
        _lastWxState = snap.WeChat.State;

        if (_selectedApp == AppKind.QQ && snap.Qq.State == CallState.Waiting)
        {
            _selectedApp = null;
        }
        else if (_selectedApp == AppKind.WeChat && snap.WeChat.State == CallState.Waiting)
        {
            _selectedApp = null;
        }

        Invalidate();
    }

    private void AppendLog(LogEntry entry)
    {
        _logs.Insert(0, entry);
        while (_logs.Count > MaxLogs)
        {
            _logs.RemoveAt(_logs.Count - 1);
        }

        if (_logScrollOffset > 0)
        {
            _logScrollOffset = Math.Min(_logScrollOffset + 1, Math.Max(0, _logs.Count - GetVisibleLogLines()));
        }

        if (_expanded)
        {
            Invalidate(_logPanelRect);
        }
    }

    private int GetVisibleLogLines()
    {
        int innerH = _logPanelRect.Height - 12;
        return Math.Max(1, innerH / LogLineHeight);
    }

    private void UpdateButtonRects()
    {
        int y = 11;
        int h = 22;
        _btnCloseRect = new Rectangle(CompactWidth - 30, y, 20, h);
        _btnMinRect = new Rectangle(CompactWidth - 52, y, 20, h);
        _btnLogRect = new Rectangle(CompactWidth - 94, y, 38, h);
        _btnSoundRect = new Rectangle(CompactWidth - 136, y, 38, h);
        _ipRowRect = new Rectangle(12, 40, CompactWidth - 24, 22);
        _logPanelRect = new Rectangle(12, CompactHeight + 6, CompactWidth - 24, ExpandedHeight - CompactHeight - 16);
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
        ClientSize = new Size(CompactWidth, _expanded ? ExpandedHeight : CompactHeight);
        ApplyRoundedRegion();
        Invalidate();
    }

    private void CopyIpToClipboard()
    {
        var active = _snapshot.GetSelected(_selectedApp);
        string text = FormatIpClipboardText(active);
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

    private static string FormatIpClipboardText(SessionSnapshot snap)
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

        bool hasGlobalError = _snapshot.GlobalErrorState == CallState.Error;
        var active = _snapshot.GetSelected(_selectedApp);
        CallState displayState = hasGlobalError ? CallState.Error : active.State;

        // Outer border
        Color borderColor = displayState switch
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

        // Row 1: Status dot + App pill(s) + Status text + Mode badge
        (Color dotColor, string statusText) = hasGlobalError
            ? (Color.FromArgb(245, 158, 11), "监听启动失败")
            : GetStatusDisplay(active);

        bool dimPulse = displayState == CallState.Muted && !_pulseOn;
        Color activeDot = dimPulse ? Color.FromArgb(140, dotColor) : dotColor;

        using (var glowBrush = new SolidBrush(Color.FromArgb(55, dotColor)))
        using (var dotBrush = new SolidBrush(activeDot))
        {
            g.FillEllipse(glowBrush, 11, 14, 16, 16);
            g.FillEllipse(dotBrush, 14, 17, 10, 10);
        }

        int cursorX = 31;
        _qqSwitchRect = Rectangle.Empty;
        _wxSwitchRect = Rectangle.Empty;

        if (!hasGlobalError && _snapshot.BothActive)
        {
            // Dual-call switcher pills so both QQ and WeChat statuses are visible simultaneously
            _qqSwitchRect = DrawAppSwitchPill(g, cursorX, 12, "QQ", _snapshot.Qq.State, active.App == AppKind.QQ);
            cursorX = _qqSwitchRect.Right + 5;
            _wxSwitchRect = DrawAppSwitchPill(g, cursorX, 12, "微信", _snapshot.WeChat.State, active.App == AppKind.WeChat);
            cursorX = _wxSwitchRect.Right + 7;
        }
        else if (!hasGlobalError && active.State != CallState.Waiting)
        {
            string appLabel = active.App == AppKind.WeChat ? "微信" : "QQ";
            Color appBg = active.App == AppKind.WeChat ? Color.FromArgb(18, 96, 66) : Color.FromArgb(25, 86, 145);
            Color appFg = active.App == AppKind.WeChat ? Color.FromArgb(167, 243, 208) : Color.FromArgb(186, 230, 253);
            var appRect = DrawTagPill(g, cursorX, 12, appLabel, appBg, appFg);
            cursorX = appRect.Right + 7;
        }
        else if (!hasGlobalError)
        {
            var idleRect = DrawTagPill(g, cursorX, 12, "QQ·微信", Color.FromArgb(40, 45, 58), Color.FromArgb(148, 163, 184));
            cursorX = idleRect.Right + 7;
        }

        using var statusFont = new Font("Microsoft YaHei UI", 9.6F, FontStyle.Bold);
        using var textBrush = new SolidBrush(Color.FromArgb(242, 245, 250));
        var statusSize = g.MeasureString(statusText, statusFont);
        g.DrawString(statusText, statusFont, textBrush, cursorX, 12);
        cursorX += (int)Math.Ceiling(statusSize.Width) + 2;

        // Mode pill badge
        if (!hasGlobalError)
        {
            (string modeText, Color badgeBg, Color badgeFg) = GetModeBadge(active.Mode);
            if (!string.IsNullOrEmpty(modeText))
            {
                using var badgeFont = new Font("Microsoft YaHei UI", 7.6F, FontStyle.Bold);
                var badgeSize = g.MeasureString(modeText, badgeFont);
                int badgeW = (int)Math.Ceiling(badgeSize.Width) + 10;
                if (cursorX + badgeW <= _btnSoundRect.Left - 6)
                {
                    DrawTagPill(g, cursorX, 13, modeText, badgeBg, badgeFg);
                }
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
            : FormatIpLine(active);
        Color ipColor = DateTime.UtcNow < _copiedToastUntilUtc
            ? Color.FromArgb(110, 231, 183)
            : Color.FromArgb(182, 208, 245);
        using var ipFont = new Font("Microsoft YaHei UI", 8.5F, FontStyle.Regular);
        using var ipBrush = new SolidBrush(ipColor);
        using var ellipsisSf = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };
        g.DrawString(ipLine, ipFont, ipBrush, new RectangleF(_ipRowRect.X + 8, _ipRowRect.Y + 3, _ipRowRect.Width - 16, _ipRowRect.Height - 4), ellipsisSf);

        // Row 3: Telemetry
        string appPrefix = active.App switch
        {
            AppKind.WeChat => "[微信] ",
            AppKind.QQ => "[QQ] ",
            _ => string.Empty
        };
        string dualHint = _snapshot.BothActive ? " · 双通话中(可点顶部标签切换)" : string.Empty;
        string subText = hasGlobalError
            ? _snapshot.ErrorMessage
            : active.ActivePort > 0
                ? $"{appPrefix}有效音频 {active.DownAudioPps:F0}/s · 信令 {active.DownCtrlPps:F0}/s · 上行 {active.UpPps:F0}/s · 端口 {active.ActivePort}{dualHint}"
                : "正在监听 QQ / 微信 UDP 流量（点击上方 IP 行可复制）";

        using var subFont = new Font("Microsoft YaHei UI", 8F, FontStyle.Regular);
        using var subBrush = new SolidBrush(hasGlobalError ? Color.FromArgb(245, 165, 90) : Color.FromArgb(148, 158, 176));
        g.DrawString(subText, subFont, subBrush, new RectangleF(14, 67, CompactWidth - 28, 20), ellipsisSf);

        if (_expanded)
        {
            PaintDarkLogPanel(g);
        }
    }

    private void PaintDarkLogPanel(Graphics g)
    {
        using var sepPen = new Pen(Color.FromArgb(40, 46, 60), 1);
        g.DrawLine(sepPen, 12, CompactHeight - 1, CompactWidth - 12, CompactHeight - 1);

        using (var bgPath = CreateRoundRect(_logPanelRect, 8))
        using (var bgBrush = new SolidBrush(Color.FromArgb(13, 15, 20)))
        using (var borderPen = new Pen(Color.FromArgb(34, 40, 52), 1))
        {
            g.FillPath(bgBrush, bgPath);
            g.DrawPath(borderPen, bgPath);
        }

        if (_logs.Count == 0)
        {
            using var emptyFont = new Font("Microsoft YaHei UI", 8.2F, FontStyle.Regular);
            using var emptyBrush = new SolidBrush(Color.FromArgb(110, 120, 138));
            g.DrawString("暂无事件日志...", emptyFont, emptyBrush, _logPanelRect.X + 10, _logPanelRect.Y + 10);
            return;
        }

        int visible = GetVisibleLogLines();
        int maxScroll = Math.Max(0, _logs.Count - visible);
        if (_logScrollOffset > maxScroll)
        {
            _logScrollOffset = maxScroll;
        }

        using var logFont = new Font("Microsoft YaHei UI", 8.2F, FontStyle.Regular);
        using var timeBrush = new SolidBrush(Color.FromArgb(108, 120, 142));
        using var sf = new StringFormat { Trimming = StringTrimming.EllipsisCharacter, FormatFlags = StringFormatFlags.NoWrap };

        int y = _logPanelRect.Y + 6;
        int textMaxW = _logPanelRect.Width - 24;
        for (int i = 0; i < visible && (_logScrollOffset + i) < _logs.Count; i++)
        {
            var entry = _logs[_logScrollOffset + i];
            string timeStr = $"[{entry.TimestampLocal:HH:mm:ss}] ";
            var timeSize = g.MeasureString(timeStr, logFont);
            g.DrawString(timeStr, logFont, timeBrush, _logPanelRect.X + 8, y);

            Color msgColor = entry.Message.Contains("闭麦") || entry.Message.Contains("中断")
                ? Color.FromArgb(248, 113, 113)
                : entry.Message.Contains("开麦")
                    ? Color.FromArgb(110, 231, 183)
                    : entry.Message.Contains("P2P")
                        ? Color.FromArgb(125, 211, 252)
                        : Color.FromArgb(203, 213, 225);

            using var msgBrush = new SolidBrush(msgColor);
            float msgX = _logPanelRect.X + 8 + timeSize.Width - 2;
            var msgRect = new RectangleF(msgX, y, Math.Max(40, textMaxW - timeSize.Width), LogLineHeight);
            g.DrawString(entry.Message, logFont, msgBrush, msgRect, sf);
            y += LogLineHeight;
        }

        // Subtle dark scrollbar thumb when overflowing (zero white bar!)
        if (_logs.Count > visible)
        {
            int trackX = _logPanelRect.Right - 8;
            int trackY = _logPanelRect.Y + 6;
            int trackH = _logPanelRect.Height - 12;
            float ratio = (float)visible / _logs.Count;
            int thumbH = Math.Max(22, (int)(trackH * ratio));
            float scrollFrac = maxScroll > 0 ? (float)_logScrollOffset / maxScroll : 0f;
            int thumbY = trackY + (int)((trackH - thumbH) * scrollFrac);

            using var thumbPath = CreateRoundRect(new Rectangle(trackX, thumbY, 4, thumbH), 2);
            using var thumbBrush = new SolidBrush(Color.FromArgb(72, 82, 102));
            g.FillPath(thumbBrush, thumbPath);
        }
    }

    private static Rectangle DrawAppSwitchPill(Graphics g, int x, int y, string label, CallState state, bool selected)
    {
        using var font = new Font("Microsoft YaHei UI", 7.8F, FontStyle.Bold);
        var textSize = g.MeasureString(label, font);
        int w = (int)Math.Ceiling(textSize.Width) + 20;
        var rect = new Rectangle(x, y, w, 20);

        Color bg = selected ? Color.FromArgb(42, 68, 105) : Color.FromArgb(32, 36, 48);
        Color border = selected ? Color.FromArgb(96, 165, 250) : Color.FromArgb(56, 62, 78);
        Color dot = state switch
        {
            CallState.Muted => Color.FromArgb(248, 113, 113),
            CallState.Unmuted => Color.FromArgb(52, 211, 153),
            _ => Color.FromArgb(245, 158, 11)
        };

        using (var path = CreateRoundRect(rect, 6))
        using (var bgBrush = new SolidBrush(bg))
        using (var pen = new Pen(border, 1f))
        {
            g.FillPath(bgBrush, path);
            g.DrawPath(pen, path);
        }

        using (var dotBrush = new SolidBrush(dot))
        {
            g.FillEllipse(dotBrush, x + 6, y + 7, 6, 6);
        }

        using var fg = new SolidBrush(Color.FromArgb(235, 242, 252));
        g.DrawString(label, font, fg, x + 14, y + 2);
        return rect;
    }

    private static Rectangle DrawTagPill(Graphics g, int x, int y, string text, Color bg, Color fg)
    {
        using var font = new Font("Microsoft YaHei UI", 7.6F, FontStyle.Bold);
        var size = g.MeasureString(text, font);
        var rect = new Rectangle(x, y, (int)Math.Ceiling(size.Width) + 10, 19);
        using var path = CreateRoundRect(rect, 6);
        using var bgBrush = new SolidBrush(bg);
        using var fgBrush = new SolidBrush(fg);
        g.FillPath(bgBrush, path);
        g.DrawString(text, font, fgBrush, x + 5, y + 2);
        return rect;
    }

    private static (Color Dot, string Text) GetStatusDisplay(SessionSnapshot snap)
    {
        if (snap.State == CallState.Muted)
        {
            var elapsed = DateTime.UtcNow - snap.StateSinceUtc;
            if (elapsed.TotalSeconds < 0) elapsed = TimeSpan.Zero;
            return (Color.FromArgb(240, 75, 75), $"已闭麦 · {(int)elapsed.TotalMinutes:D2}:{elapsed.Seconds:D2}");
        }

        return snap.State switch
        {
            CallState.Unmuted => (Color.FromArgb(52, 211, 153), "开麦中"),
            CallState.NetworkLost => (Color.FromArgb(245, 158, 11), "下行异常"),
            _ => (Color.FromArgb(148, 163, 184), "等待通话...")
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

    private static string FormatIpLine(SessionSnapshot snap)
    {
        bool hasPeer = !string.IsNullOrEmpty(snap.PeerIp);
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

    protected override void OnMouseWheel(MouseEventArgs e)
    {
        base.OnMouseWheel(e);
        if (!_expanded || _logs.Count == 0) return;

        int maxScroll = Math.Max(0, _logs.Count - GetVisibleLogLines());
        int delta = e.Delta > 0 ? -1 : 1;
        _logScrollOffset = Math.Clamp(_logScrollOffset + delta, 0, maxScroll);
        Invalidate(_logPanelRect);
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
        if (!_qqSwitchRect.IsEmpty && _qqSwitchRect.Contains(e.Location))
        {
            _selectedApp = AppKind.QQ;
            Invalidate();
            return;
        }
        if (!_wxSwitchRect.IsEmpty && _wxSwitchRect.Contains(e.Location))
        {
            _selectedApp = AppKind.WeChat;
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
                || _ipRowRect.Contains(e.Location)
                || (!_qqSwitchRect.IsEmpty && _qqSwitchRect.Contains(e.Location))
                || (!_wxSwitchRect.IsEmpty && _wxSwitchRect.Contains(e.Location));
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
