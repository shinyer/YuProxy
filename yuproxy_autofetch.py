# -*- coding: utf-8 -*-
#
# YuProxy Switcher (Jython for Burp Suite)
# - Stable Swing listeners for Jython (ActionListener / ChangeListener)
# - Proxy file parsing: host:port / user:pass@host:port / http://...
# - Round-robin / Random
# - Requests-per-proxy rotation
# - Proxy auth (Basic) via Proxy-Authorization header
# - TCP connectivity test for selected proxy
# - Persistent settings (Burp extension settings)
#
# NOTE (important):
# This extension works by overriding HttpService so Burp connects to the proxy host:port,
# and rewriting the request line to absolute-form for HTTP proxy forwarding.
# It DOES NOT fully implement HTTPS CONNECT tunneling per request (Burp API limitation).

from burp import IBurpExtender, IHttpListener, ITab

from javax.swing import (
    JPanel, JLabel, JTextField, JButton, JCheckBox,
    JTextArea, JScrollPane, JTable, JSplitPane,
    JComboBox, JOptionPane, JFileChooser, JSpinner,
    SpinnerNumberModel, SwingUtilities
)
from javax.swing.table import DefaultTableModel
from javax.swing.event import ChangeListener
from java.awt import BorderLayout, GridBagLayout, GridBagConstraints, Insets
from java.awt.event import ActionListener
from java.net import Socket, InetSocketAddress, URL
from java.io import BufferedReader, InputStreamReader, PrintWriter
from java.lang import Thread, Runnable

import io
import json
import random
import time
import base64
import re


# ----------------------------
# Helpers / Models
# ----------------------------

class ProxyEntry(object):
    def __init__(self, host, port, scheme="http", username=None, password=None, raw=None):
        self.scheme = (scheme or "http").lower()
        self.host = host
        self.port = int(port)
        self.username = username
        self.password = password
        self.raw = raw or self.to_display()

    def has_auth(self):
        return bool(self.username) and (self.password is not None)

    def auth_header_value(self):
        token = ("%s:%s" % (self.username, self.password)).encode("utf-8")
        b64 = base64.b64encode(token)
        if isinstance(b64, bytes):
            b64 = b64.decode("ascii")
        return "Basic " + b64

    def to_display(self):
        if self.has_auth():
            return "%s://%s:***@%s:%d" % (self.scheme, self.username, self.host, self.port)
        return "%s://%s:%d" % (self.scheme, self.host, self.port)


class ProxyPool(object):
    STRATEGY_RR = "Round-robin"
    STRATEGY_RANDOM = "Random"

    def __init__(self):
        self.proxies = []
        self.strategy = ProxyPool.STRATEGY_RR
        self.requests_per_proxy = 1
        self._rr_index = 0
        self._current = None
        self._current_count = 0

    def reset(self):
        self._rr_index = 0
        self._current = None
        self._current_count = 0

    def set_proxies(self, proxies):
        self.proxies = proxies or []
        self.reset()

    def next_proxy(self):
        if not self.proxies:
            return None

        limit = max(1, int(self.requests_per_proxy))

        if self._current is not None and self._current_count < limit:
            self._current_count += 1
            return self._current

        # switch
        if self.strategy == ProxyPool.STRATEGY_RANDOM:
            self._current = random.choice(self.proxies)
        else:
            if self._rr_index >= len(self.proxies):
                self._rr_index = 0
            self._current = self.proxies[self._rr_index]
            self._rr_index += 1

        self._current_count = 1
        return self._current


def now_ts():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def parse_proxy_line(line):
    """
    Supported formats:
      - host:port
      - user:pass@host:port
      - http://host:port
      - http://user:pass@host:port

    Ignore:
      - empty lines
      - lines starting with # or //
      - inline comments after #
    """
    if not line:
        return None

    s = line.strip()
    if not s:
        return None
    if s.startswith("#") or s.startswith("//"):
        return None

    # strip inline comment
    if "#" in s:
        s = s.split("#", 1)[0].strip()
        if not s:
            return None

    scheme = "http"
    rest = s

    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+\-.]*)://(.+)$", s)
    if m:
        scheme = m.group(1).lower()
        rest = m.group(2)

    username = None
    password = None
    hostport = rest

    if "@" in rest:
        cred, hostport = rest.split("@", 1)
        if ":" in cred:
            username, password = cred.split(":", 1)
        else:
            username = cred
            password = ""

    if ":" not in hostport:
        return None

    host, port = hostport.rsplit(":", 1)
    host = host.strip()
    port = port.strip()

    if (not host) or (not port.isdigit()):
        return None

    # NOTE: scheme is kept for display; actual transport uses http to proxy.
    return ProxyEntry(host=host, port=int(port), scheme=scheme, username=username, password=password, raw=s)



# ----------------------------
# Auto Fetch (online proxy lists)
# ----------------------------

# NOTE:
# This extension forwards traffic via HTTP proxy semantics (absolute-form + Proxy-Authorization).
# SOCKS proxies will be INCLUDED if fetched, but may not work as upstream proxies in Burp.

GITHUB_FALLBACK_URL = "https://github.com/proxifly/free-proxy-list/blob/main/proxies/all/data.txt"
GITHUB_RAW_URL = "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt"

AUTO_FETCH_SOURCES = [
    # (name, url, default_protocol)
    ("proxifly/free-proxy-list(all)", GITHUB_RAW_URL, "http"),

    # A subset of the sources used in hq.py (text/line-based)
    ("TheSpeedX/PROXY-List (socks5)", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt", "socks5"),
    ("hookzof/socks5_list (socks5)", "https://raw.githubusercontent.com/hookzof/socks5_list/master/proxy.txt", "socks5"),
    ("ProxyScraper/ProxyScraper (socks5)", "https://raw.githubusercontent.com/ProxyScraper/ProxyScraper/main/socks5.txt", "socks5"),
    ("proxifly/free-proxy-list (http)", "https://cdn.jsdelivr.net/gh/proxifly/free-proxy-list@main/proxies/protocols/http/data.txt", "http"),
    ("zloi-user/hideip.me (socks5)", "https://raw.githubusercontent.com/zloi-user/hideip.me/master/socks5.txt", "socks5"),
    ("gfpcom/free-proxy-list (socks5)", "https://raw.githubusercontent.com/gfpcom/free-proxy-list/main/list/socks5.txt", "socks5"),
]

def _normalize_github_url(url):
    # Convert GitHub blob URL to raw URL when possible.
    if not url:
        return url
    u = url.strip()
    if "github.com/" in u and "/blob/" in u:
        # https://github.com/<org>/<repo>/blob/<branch>/<path>
        # -> https://raw.githubusercontent.com/<org>/<repo>/<branch>/<path>
        try:
            parts = u.split("github.com/", 1)[1].split("/")
            org = parts[0]
            repo = parts[1]
            # parts[2] == "blob"
            branch = parts[3]
            path = "/".join(parts[4:])
            return "https://raw.githubusercontent.com/%s/%s/%s/%s" % (org, repo, branch, path)
        except:
            return u
    return u

def _deduce_protocol(original_line, default_protocol):
    s = (original_line or "").lower()
    if s.startswith("https://"):
        return "https"
    if s.startswith("http://"):
        return "http"
    if "socks5" in s or "socks" in s:
        return "socks5"
    if "socks4" in s:
        return "socks4"
    if "http" in s:
        return "http"
    return default_protocol or "http"

def _extract_hostport(line):
    """
    Extract host:port from a messy line.
    Accepts:
      - scheme://user:pass@host:port
      - host:port
      - host:port extra fields...
    Returns "host:port" or None.
    """
    if not line:
        return None
    s = line.strip()
    if not s or s.startswith("#") or s.startswith("//"):
        return None
    # strip inline comment
    if "#" in s:
        s = s.split("#", 1)[0].strip()
    # remove scheme
    if "://" in s:
        s = s.split("://", 1)[1]
    # remove auth
    if "@" in s:
        s = s.split("@", 1)[1]
    # find first host:port
    m = re.search(r'([A-Za-z0-9\.-]+):(\d{2,5})', s)
    if not m:
        return None
    host = m.group(1).strip()
    port = m.group(2).strip()
    if not host or not port.isdigit():
        return None
    return "%s:%s" % (host, port)


# ----------------------------
# Burp Extension
# ----------------------------

class BurpExtender(IBurpExtender, IHttpListener, ITab):

    # Settings keys
    KEY_ENABLED = "psp.enabled"
    KEY_PATH = "psp.path"
    KEY_STRATEGY = "psp.strategy"
    KEY_RPP = "psp.requests_per_proxy"
    KEY_TOOL_INTRUDER = "psp.tool.intruder"
    KEY_TOOL_REPEATER = "psp.tool.repeater"
    KEY_ONLY_INSCOPE = "psp.only_inscope"

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()

        # Stdout/Stderr for Burp Extender output tab
        self._stdout = PrintWriter(callbacks.getStdout(), True)
        self._stderr = PrintWriter(callbacks.getStderr(), True)
        self._stdout.println("[YuProxy Switcher] Loading extension...")

        self._callbacks.setExtensionName("YuProxy Switcher")
        self._callbacks.registerHttpListener(self)

        self.pool = ProxyPool()
        self.enabled = False

        self.use_intruder = True
        self.use_repeater = True
        self.only_in_scope = False

        self._build_ui()
        self._stdout.println("[YuProxy Switcher] UI initialized.")
        self._callbacks.addSuiteTab(self)
        self._stdout.println("[YuProxy Switcher] Tab added to Burp.")

        self._load_settings()
        self._stdout.println("[YuProxy Switcher] Settings loaded. Ready.")

        self._log("Loaded YuProxy Switcher.")
        self._set_status("Ready")

    # ---------------- ITab ----------------

    def getTabCaption(self):
        return "YuProxy Switcher"

    def getUiComponent(self):
        return self.main_panel

    # ---------------- UI ----------------

    class _Action(ActionListener):
        def __init__(self, fn):
            self.fn = fn
        def actionPerformed(self, e):
            try:
                self.fn(e)
            except:
                pass

    class _Change(ChangeListener):
        def __init__(self, fn):
            self.fn = fn
        def stateChanged(self, e):
            try:
                self.fn(e)
            except:
                pass

    def _gbc(self, x, y, weightx=0.0, gridwidth=1):
        gbc = GridBagConstraints()
        gbc.gridx = x
        gbc.gridy = y
        gbc.gridwidth = gridwidth
        gbc.insets = Insets(4, 4, 4, 4)
        gbc.fill = GridBagConstraints.HORIZONTAL
        gbc.weightx = weightx
        return gbc

    def _build_ui(self):
        self.main_panel = JPanel(BorderLayout())

        cfg = JPanel(GridBagLayout())
        row = 0

        self.chk_enabled = JCheckBox("Enable")
        self.chk_enabled.addActionListener(self._Action(self._on_toggle))
        cfg.add(self.chk_enabled, self._gbc(0, row))

        self.chk_inscope = JCheckBox("Only in-scope")
        self.chk_inscope.addActionListener(self._Action(self._on_inscope_toggle))
        cfg.add(self.chk_inscope, self._gbc(1, row))

        cfg.add(JLabel("Strategy:"), self._gbc(2, row))
        self.cmb_strategy = JComboBox([ProxyPool.STRATEGY_RR, ProxyPool.STRATEGY_RANDOM])
        self.cmb_strategy.addActionListener(self._Action(self._on_strategy_change))
        cfg.add(self.cmb_strategy, self._gbc(3, row))

        cfg.add(JLabel("Requests / Proxy:"), self._gbc(4, row))
        self.spn_rpp = JSpinner(SpinnerNumberModel(1, 1, 100000, 1))
        # Most compatible: attach to model
        self.spn_rpp.getModel().addChangeListener(self._Change(self._on_rpp_change))
        cfg.add(self.spn_rpp, self._gbc(5, row))

        self.chk_intruder = JCheckBox("Intruder")
        self.chk_intruder.addActionListener(self._Action(self._on_tool_toggle))
        cfg.add(self.chk_intruder, self._gbc(6, row))

        self.chk_repeater = JCheckBox("Repeater")
        self.chk_repeater.addActionListener(self._Action(self._on_tool_toggle))
        cfg.add(self.chk_repeater, self._gbc(7, row))

        row += 1

        cfg.add(JLabel("proxy.txt:"), self._gbc(0, row))
        self.txt_path = JTextField(40)
        cfg.add(self.txt_path, self._gbc(1, row, weightx=1.0, gridwidth=4))

        self.btn_browse = JButton("Browse")
        self.btn_browse.addActionListener(self._Action(self._on_browse))
        cfg.add(self.btn_browse, self._gbc(5, row))

        self.btn_load = JButton("Load")
        self.btn_load.addActionListener(self._Action(self._on_load))
        cfg.add(self.btn_load, self._gbc(6, row))

        self.btn_clear = JButton("Clear Log")
        self.btn_clear.addActionListener(self._Action(self._on_clear_log))
        cfg.add(self.btn_clear, self._gbc(7, row))

        row += 1

        cfg.add(JLabel("Auto fetch:"), self._gbc(0, row))
        self.cmb_fetch_source = JComboBox(["GitHub(all/data.txt)", "hq.py sources", "Both"])
        cfg.add(self.cmb_fetch_source, self._gbc(1, row, weightx=1.0, gridwidth=4))

        self.btn_autofetch = JButton("Auto Fetch Proxies")
        self.btn_autofetch.addActionListener(self._Action(self._on_auto_fetch))
        cfg.add(self.btn_autofetch, self._gbc(5, row, gridwidth=3))

        # Table
        self.table_model = DefaultTableModel(["#", "Proxy", "Auth", "Raw"], 0)
        self.tbl = JTable(self.table_model)
        self.tbl.setAutoCreateRowSorter(True)
        tbl_scroll = JScrollPane(self.tbl)

        # Log
        self.log_area = JTextArea(14, 90)
        self.log_area.setEditable(False)
        log_scroll = JScrollPane(self.log_area)

        split = JSplitPane(JSplitPane.VERTICAL_SPLIT, tbl_scroll, log_scroll)
        split.setResizeWeight(0.45)

        # Buttons under table
        btn_panel = JPanel()
        self.btn_test = JButton("Test Selected")
        self.btn_test.addActionListener(self._Action(self._on_test_selected))
        btn_panel.add(self.btn_test)

        self.btn_remove = JButton("Remove Selected")
        self.btn_remove.addActionListener(self._Action(self._on_remove_selected))
        btn_panel.add(self.btn_remove)

        self.btn_reset = JButton("Reset Rotation")
        self.btn_reset.addActionListener(self._Action(self._on_reset_rotation))
        btn_panel.add(self.btn_reset)

        top = JPanel(BorderLayout())
        top.add(cfg, BorderLayout.NORTH)
        top.add(btn_panel, BorderLayout.SOUTH)

        self.status = JLabel("")

        self.main_panel.add(top, BorderLayout.NORTH)
        self.main_panel.add(split, BorderLayout.CENTER)
        self.main_panel.add(self.status, BorderLayout.SOUTH)

    # ---------------- Settings ----------------

    def _load_settings(self):
        try:
            en = self._callbacks.loadExtensionSetting(self.KEY_ENABLED)
            self.enabled = (en == "1")
            self.chk_enabled.setSelected(self.enabled)

            path = self._callbacks.loadExtensionSetting(self.KEY_PATH) or ""
            self.txt_path.setText(path)

            strategy = self._callbacks.loadExtensionSetting(self.KEY_STRATEGY) or ProxyPool.STRATEGY_RR
            self.cmb_strategy.setSelectedItem(strategy)
            self.pool.strategy = strategy

            rpp = self._callbacks.loadExtensionSetting(self.KEY_RPP) or "1"
            try:
                rpp_i = int(rpp)
                if rpp_i < 1:
                    rpp_i = 1
            except:
                rpp_i = 1
            self.spn_rpp.setValue(rpp_i)
            self.pool.requests_per_proxy = rpp_i

            intr = self._callbacks.loadExtensionSetting(self.KEY_TOOL_INTRUDER)
            rep = self._callbacks.loadExtensionSetting(self.KEY_TOOL_REPEATER)
            ins = self._callbacks.loadExtensionSetting(self.KEY_ONLY_INSCOPE)

            self.use_intruder = (intr != "0")
            self.use_repeater = (rep != "0")
            self.only_in_scope = (ins == "1")

            self.chk_intruder.setSelected(self.use_intruder)
            self.chk_repeater.setSelected(self.use_repeater)
            self.chk_inscope.setSelected(self.only_in_scope)

            # Print loaded settings to stdout (Burp Extender output)
            try:
                if hasattr(self, '_stdout') and self._stdout:
                    self._stdout.println("[YuProxy Switcher] Config: enabled=%s, strategy=%s, rpp=%s, intruder=%s, repeater=%s, only_in_scope=%s" % (
                        str(self.enabled), str(self.pool.strategy), str(self.pool.requests_per_proxy),
                        str(self.use_intruder), str(self.use_repeater), str(self.only_in_scope)
                    ))
            except:
                pass

        except Exception as e:
            self._log("Settings load error: %s" % str(e))

    def _save_settings(self):
        try:
            self._callbacks.saveExtensionSetting(self.KEY_ENABLED, "1" if self.enabled else "0")
            self._callbacks.saveExtensionSetting(self.KEY_PATH, self.txt_path.getText() or "")
            self._callbacks.saveExtensionSetting(self.KEY_STRATEGY, str(self.pool.strategy))
            self._callbacks.saveExtensionSetting(self.KEY_RPP, str(int(self.pool.requests_per_proxy)))
            self._callbacks.saveExtensionSetting(self.KEY_TOOL_INTRUDER, "1" if self.use_intruder else "0")
            self._callbacks.saveExtensionSetting(self.KEY_TOOL_REPEATER, "1" if self.use_repeater else "0")
            self._callbacks.saveExtensionSetting(self.KEY_ONLY_INSCOPE, "1" if self.only_in_scope else "0")
        except Exception as e:
            self._log("Settings save error: %s" % str(e))

    # ---------------- Logging ----------------

    def _log(self, msg):
        def _append():
            self.log_area.append("[%s] %s\n" % (now_ts(), msg))
            self.log_area.setCaretPosition(self.log_area.getDocument().getLength())
        SwingUtilities.invokeLater(_append)

    def _set_status(self, msg):
        def _s():
            self.status.setText("Status: " + msg)
        SwingUtilities.invokeLater(_s)

    # ---------------- UI callbacks ----------------

    def _on_toggle(self, event=None):
        self.enabled = self.chk_enabled.isSelected()
        self._save_settings()
        self._set_status("Enabled" if self.enabled else "Disabled")
        self._log("Enabled = %s" % self.enabled)

    def _on_inscope_toggle(self, event=None):
        self.only_in_scope = self.chk_inscope.isSelected()
        self._save_settings()
        self._log("Only in-scope = %s" % self.only_in_scope)

    def _on_strategy_change(self, event=None):
        self.pool.strategy = self.cmb_strategy.getSelectedItem()
        self.pool.reset()
        self._save_settings()
        self._log("Strategy = %s (rotation reset)" % self.pool.strategy)

    def _on_rpp_change(self, event=None):
        try:
            v = int(self.spn_rpp.getValue())
            if v < 1:
                v = 1
        except:
            v = 1
        self.pool.requests_per_proxy = v
        self.pool.reset()
        self._save_settings()
        self._log("Requests per proxy = %d (rotation reset)" % v)

    def _on_tool_toggle(self, event=None):
        self.use_intruder = self.chk_intruder.isSelected()
        self.use_repeater = self.chk_repeater.isSelected()
        self._save_settings()
        self._log("Tools: Intruder=%s, Repeater=%s" % (self.use_intruder, self.use_repeater))

    def _on_browse(self, event=None):
        fc = JFileChooser()
        ret = fc.showOpenDialog(self.main_panel)
        if ret == JFileChooser.APPROVE_OPTION:
            self.txt_path.setText(fc.getSelectedFile().getAbsolutePath())
            self._save_settings()

    def _on_clear_log(self, event=None):
        self.log_area.setText("")
        self._set_status("Log cleared")

    def _on_reset_rotation(self, event=None):
        self.pool.reset()
        self._log("Rotation reset")
        self._set_status("Rotation reset")

    def _on_remove_selected(self, event=None):
        row = self.tbl.getSelectedRow()
        if row < 0:
            return
        model_row = self.tbl.convertRowIndexToModel(row)
        if 0 <= model_row < self.table_model.getRowCount():
            raw = self.table_model.getValueAt(model_row, 3)
            self.table_model.removeRow(model_row)
            proxies = self._proxies_from_table()
            self.pool.set_proxies(proxies)
            self._log("Removed: %s" % raw)
            self._set_status("Proxy removed")

    def _on_test_selected(self, event=None):
        row = self.tbl.getSelectedRow()
        if row < 0:
            JOptionPane.showMessageDialog(self.main_panel, "Select one proxy row first.")
            return
        model_row = self.tbl.convertRowIndexToModel(row)
        raw = self.table_model.getValueAt(model_row, 3)
        pe = parse_proxy_line(str(raw))
        if not pe:
            JOptionPane.showMessageDialog(self.main_panel, "Invalid proxy format.")
            return

        ok, ms = self._tcp_test(pe.host, pe.port, timeout_ms=2500)
        if ok:
            self._log("TEST OK: %s (%d ms)" % (pe.to_display(), ms))
            self._set_status("Test OK (%d ms)" % ms)
        else:
            self._log("TEST FAIL: %s" % pe.to_display())
            self._set_status("Test FAIL")

    def _tcp_test(self, host, port, timeout_ms=2000):
        t0 = time.time()
        s = None
        try:
            s = Socket()
            s.connect(InetSocketAddress(host, int(port)), int(timeout_ms))
            ms = int((time.time() - t0) * 1000.0)
            return True, ms
        except:
            return False, -1
        finally:
            try:
                if s:
                    s.close()
            except:
                pass

    def _on_load(self, event=None):
        if not self.enabled:
            self._log("Load ignored: extension disabled")
            self._set_status("Disabled - cannot load")
            return

        path = self.txt_path.getText().strip()
        if not path:
            JOptionPane.showMessageDialog(self.main_panel, "Please choose proxy.txt path.")
            return

        proxies = []
        bad = 0

        try:
            with io.open(path, "r", encoding="utf-8") as f:
                for line in f:
                    pe = parse_proxy_line(line)
                    if pe:
                        proxies.append(pe)
                    else:
                        s = line.strip()
                        if s and (not s.startswith("#")) and (not s.startswith("//")):
                            bad += 1
        except Exception as e:
            self._log("Failed to load proxies: %s" % str(e))
            self._set_status("Load failed")
            return

        self._fill_table(proxies)
        self.pool.set_proxies(proxies)

        self._save_settings()
        self._log("Loaded %d proxies from %s (bad lines=%d)" % (len(proxies), path, bad))
        self._set_status("Loaded %d proxies" % len(proxies))


    def _on_auto_fetch(self, event=None):
        if not self.enabled:
            self._log("Auto fetch ignored: extension disabled")
            self._set_status("Disabled - cannot fetch")
            return

        try:
            choice = self.cmb_fetch_source.getSelectedItem()
        except:
            choice = "Both"

        self._set_status("Fetching proxies...")
        self._log("Auto fetch started (%s)" % str(choice))

        class _Run(Runnable):
            def __init__(self, outer):
                self.outer = outer
            def run(self):
                self.outer._auto_fetch_worker(str(choice))

        Thread(_Run(self)).start()

    def _auto_fetch_worker(self, choice):
        try:
            sources = []
            if choice == "GitHub(all/data.txt)":
                sources = [AUTO_FETCH_SOURCES[0]]
            elif choice == "hq.py sources":
                sources = AUTO_FETCH_SOURCES[1:]
            else:
                sources = AUTO_FETCH_SOURCES

            raw_lines = []
            socks_included = 0
            downloaded = 0

            for (name, url, default_proto) in sources:
                try:
                    u = _normalize_github_url(url)
                    txt = self._http_get_text(u, timeout_ms=15000)
                    if not txt:
                        continue
                    downloaded += 1
                    for line in txt.split("\n"):
                        if not line or not line.strip():
                            continue
                        proto = _deduce_protocol(line, default_proto)
                        hp = _extract_hostport(line)
                        if not hp:
                            continue
                        # Include all protocols (including socks4/socks5). Note: SOCKS may not work as Burp upstream proxies.
                        if proto and proto.startswith("socks"):
                            socks_included += 1
                            raw_lines.append("%s://%s" % (proto, hp))
                        elif proto == "https":
                            raw_lines.append("https://%s" % hp)
                        elif proto == "http":
                            raw_lines.append("http://%s" % hp)
                        else:
                            # Fallback: keep whatever proto we inferred, otherwise treat as http
                            if proto:
                                raw_lines.append("%s://%s" % (proto, hp))
                            else:
                                raw_lines.append("http://%s" % hp)
                except Exception as e:
                    self._log("Auto fetch failed for %s: %s" % (name, str(e)))

            # de-dup by host:port
            seen = set()
            proxies = []
            for s in raw_lines:
                pe = parse_proxy_line(s)
                if not pe:
                    continue
                key = "%s:%d" % (pe.host, pe.port)
                if key in seen:
                    continue
                seen.add(key)
                proxies.append(pe)

            def _apply():
                self._fill_table(proxies)
                self.pool.set_proxies(proxies)
                self._set_status("Fetched %d proxies" % len(proxies))
            SwingUtilities.invokeLater(_apply)

            self._log("Auto fetch done: sources=%d/%d, proxies=%d, socks_included=%d" %
                      (downloaded, len(sources), len(proxies), socks_included))

        except Exception as e:
            self._log("Auto fetch error: %s" % str(e))
            self._set_status("Fetch failed")

    def _http_get_text(self, url_str, timeout_ms=15000):
        """
        Simple HTTP GET using Java URLConnection (works in Jython).
        """
        if not url_str:
            return None
        conn = None
        reader = None
        try:
            u = URL(url_str)
            conn = u.openConnection()
            try:
                conn.setConnectTimeout(int(timeout_ms))
                conn.setReadTimeout(int(timeout_ms))
            except:
                pass
            # some servers block default Java UA
            try:
                conn.setRequestProperty("User-Agent", "Mozilla/5.0 (Burp/Jython YuProxy Switcher)")
                conn.setRequestProperty("Accept", "text/plain,*/*;q=0.9")
            except:
                pass

            stream = conn.getInputStream()
            reader = BufferedReader(InputStreamReader(stream, "UTF-8"))
            sb = []
            line = reader.readLine()
            while line is not None:
                sb.append(line)
                line = reader.readLine()
            return "\n".join(sb)
        finally:
            try:
                if reader:
                    reader.close()
            except:
                pass

    def _fill_table(self, proxies):
        def _do():
            self.table_model.setRowCount(0)
            i = 1
            for p in proxies:
                auth = "Yes" if p.has_auth() else "No"
                self.table_model.addRow([i, p.to_display(), auth, p.raw])
                i += 1
        SwingUtilities.invokeLater(_do)

    def _proxies_from_table(self):
        proxies = []
        for i in range(self.table_model.getRowCount()):
            raw = self.table_model.getValueAt(i, 3)
            pe = parse_proxy_line(str(raw))
            if pe:
                proxies.append(pe)
        return proxies

    # ---------------- IHttpListener ----------------

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if (not self.enabled) or (not messageIsRequest):
            return

        # tool filter
        if toolFlag == self._callbacks.TOOL_INTRUDER and (not self.use_intruder):
            return
        if toolFlag == self._callbacks.TOOL_REPEATER and (not self.use_repeater):
            return
        if toolFlag not in (self._callbacks.TOOL_INTRUDER, self._callbacks.TOOL_REPEATER):
            return

        if not self.pool.proxies:
            return

        # scope filter
        if self.only_in_scope:
            try:
                url = self._helpers.analyzeRequest(messageInfo).getUrl()
                if url is None or (not self._callbacks.isInScope(url)):
                    return
            except:
                return

        try:
            proxy = self.pool.next_proxy()
            if proxy is None:
                return

            # connect to proxy (http)
            service = self._helpers.buildHttpService(proxy.host, proxy.port, "http")
            if service:
                messageInfo.setHttpService(service)

            # rewrite request line + add Proxy-Authorization if needed
            new_req = self._rewrite_request_for_http_proxy(messageInfo, proxy)
            if new_req is not None:
                messageInfo.setRequest(new_req)

            self._set_status("%s via %s" % (self._callbacks.getToolName(toolFlag), proxy.to_display()))
        except Exception as e:
            self._log("Error processing request: %s" % str(e))

    def _rewrite_request_for_http_proxy(self, messageInfo, proxy):
        """
        Convert:
          GET /path HTTP/1.1
        to absolute-form:
          GET http(s)://original-host[:port]/path HTTP/1.1

        Add:
          Proxy-Authorization: Basic ...
        """
        try:
            req_bytes = messageInfo.getRequest()
            ri = self._helpers.analyzeRequest(messageInfo)

            headers = list(ri.getHeaders())
            if not headers:
                return None

            body_offset = ri.getBodyOffset()
            body = req_bytes[body_offset:]

            # find Host header
            host_header = None
            for h in headers:
                if h.lower().startswith("host:"):
                    host_header = h.split(":", 1)[1].strip()
                    break

            first = headers[0]
            parts = first.split(" ")
            if len(parts) < 3:
                return None

            method = parts[0].strip()
            path = parts[1].strip()
            version = parts[2].strip()

            # already absolute-form?
            if path.startswith("http://") or path.startswith("https://"):
                absolute = path
            else:
                scheme = "http"
                try:
                    url = ri.getUrl()
                    if url is not None:
                        scheme = url.getProtocol().lower()
                except:
                    pass

                hostport = host_header or "example.com"
                absolute = "%s://%s%s" % (scheme, hostport, path)

            headers[0] = "%s %s %s" % (method, absolute, version)

            # Proxy auth
            if proxy.has_auth():
                has_pa = False
                for h in headers:
                    if h.lower().startswith("proxy-authorization:"):
                        has_pa = True
                        break
                if not has_pa:
                    headers.append("Proxy-Authorization: " + proxy.auth_header_value())

            # keep-alive hint (optional)
            has_pc = False
            for h in headers:
                if h.lower().startswith("proxy-connection:"):
                    has_pc = True
                    break
            if not has_pc:
                headers.append("Proxy-Connection: keep-alive")

            return self._helpers.buildHttpMessage(headers, body)
        except Exception as e:
            self._log("Rewrite error: %s" % str(e))
            return None
