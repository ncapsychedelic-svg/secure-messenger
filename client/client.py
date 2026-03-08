"""
client/client.py
SecureMessenger — Instagram-style PyQt5 GUI Client with E2E encryption.
Run: python client/client.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket
import ssl
import threading
import time
import json
import base64
import queue
from datetime import datetime

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QListWidget, QListWidgetItem,
    QScrollArea, QMessageBox, QDialog, QDialogButtonBox,
    QStatusBar, QFrame, QSizePolicy, QSpacerItem
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal, QTimer, QSize
from PyQt5.QtGui import QFont, QColor, QPalette, QPixmap, QPainter, QBrush, QPen

from client.crypto_utils import (
    aes_encrypt, aes_decrypt, rsa_encrypt, rsa_decrypt,
    rsa_sign, rsa_verify, generate_aes_key,
    deserialize_public_key, serialize_public_key, public_key_fingerprint
)
from client.key_manager import (
    has_keys, generate_and_save_keys, load_private_key,
    load_public_key_pem, get_fingerprint
)
from shared.data_structures import CertificateStore
from shared.protocol import make_command, parse_command

HOST     = "127.0.0.1"
PORT     = 9999
CERTFILE = os.path.join(os.path.dirname(__file__), "../certs/server.crt")

cert_store = CertificateStore()


# ═══════════════════════════════════════════════════════
#  Network Thread
# ═══════════════════════════════════════════════════════
class NetworkThread(QThread):
    message_received = pyqtSignal(dict)
    disconnected     = pyqtSignal(str)

    def __init__(self, conn):
        super().__init__()
        self.conn = conn
        self._running = True

    def run(self):
        while self._running:
            try:
                data = self.conn.recv(65536)
                if not data:
                    self.disconnected.emit("Server closed connection.")
                    break
                pkt = parse_command(data)
                self.message_received.emit(pkt)
            except (ssl.SSLError, OSError):
                break

    def stop(self):
        self._running = False


# ═══════════════════════════════════════════════════════
#  Message Bubble Widget
# ═══════════════════════════════════════════════════════
class MessageBubble(QWidget):
    def __init__(self, text, timestamp, is_sent, parent=None):
        super().__init__(parent)
        self.is_sent = is_sent
        self._build(text, timestamp, is_sent)

    def _build(self, text, timestamp, is_sent):
        outer = QHBoxLayout(self)
        outer.setContentsMargins(12, 3, 12, 3)
        outer.setSpacing(0)

        # Bubble container
        bubble = QWidget()
        bubble.setMaximumWidth(420)
        b_layout = QVBoxLayout(bubble)
        b_layout.setContentsMargins(12, 8, 12, 6)
        b_layout.setSpacing(3)

        # Message text
        msg_label = QLabel(text)
        msg_label.setWordWrap(True)
        msg_label.setFont(QFont("Segoe UI", 11))
        msg_label.setTextInteractionFlags(Qt.TextSelectableByMouse)

        # Timestamp + status
        ts_str = datetime.fromtimestamp(time.time()).strftime("%H:%M")
        if is_sent:
            ts_label = QLabel(f"{ts_str}  ✓✓")
            ts_label.setStyleSheet("color: rgba(255,255,255,0.6); font-size: 10px;")
            ts_label.setAlignment(Qt.AlignRight)
        else:
            ts_label = QLabel(ts_str)
            ts_label.setStyleSheet("color: rgba(255,255,255,0.5); font-size: 10px;")
            ts_label.setAlignment(Qt.AlignLeft)

        b_layout.addWidget(msg_label)
        b_layout.addWidget(ts_label)

        if is_sent:
            # Sent: right side, gradient blue-purple (Instagram style)
            bubble.setStyleSheet("""
                QWidget {
                    background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                        stop:0 #405de6, stop:0.3 #5851db,
                        stop:0.6 #833ab4, stop:1 #c13584);
                    border-radius: 18px;
                    border-bottom-right-radius: 4px;
                }
            """)
            msg_label.setStyleSheet("color: white; background: transparent;")
            outer.addStretch()
            outer.addWidget(bubble)
        else:
            # Received: left side, dark grey
            bubble.setStyleSheet("""
                QWidget {
                    background: #262626;
                    border-radius: 18px;
                    border-bottom-left-radius: 4px;
                }
            """)
            msg_label.setStyleSheet("color: #f0f0f0; background: transparent;")
            outer.addWidget(bubble)
            outer.addStretch()


# ═══════════════════════════════════════════════════════
#  Contact Item Widget (sidebar)
# ═══════════════════════════════════════════════════════
class ContactItem(QWidget):
    def __init__(self, username, is_online=True, parent=None):
        super().__init__(parent)
        layout = QHBoxLayout(self)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)

        # Avatar circle
        avatar = QLabel(username[0].upper())
        avatar.setFixedSize(42, 42)
        avatar.setAlignment(Qt.AlignCenter)
        avatar.setFont(QFont("Segoe UI", 16, QFont.Bold))
        hue = sum(ord(c) for c in username) % 360
        avatar.setStyleSheet(f"""
            background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 hsl({hue},70%,50%), stop:1 hsl({(hue+40)%360},70%,40%));
            border-radius: 21px;
            color: white;
        """)

        # Name + status
        info = QVBoxLayout()
        info.setSpacing(1)
        name_label = QLabel(username)
        name_label.setFont(QFont("Segoe UI", 12, QFont.Bold))
        name_label.setStyleSheet("color: #f0f0f0; background: transparent;")
        status_label = QLabel("🟢 Online" if is_online else "⚪ Offline")
        status_label.setStyleSheet("color: #8e8e8e; font-size: 10px; background: transparent;")
        info.addWidget(name_label)
        info.addWidget(status_label)

        layout.addWidget(avatar)
        layout.addLayout(info)
        layout.addStretch()


# ═══════════════════════════════════════════════════════
#  Auth Dialog
# ═══════════════════════════════════════════════════════
class AuthDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("SecureMessenger")
        self.setFixedSize(380, 480)
        self.setStyleSheet("background: #0a0a0a; color: white;")
        self.result_data = {}
        self._build()

    def _build(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(40, 40, 40, 40)
        layout.setSpacing(16)

        # Logo area
        logo = QLabel("📱")
        logo.setAlignment(Qt.AlignCenter)
        logo.setFont(QFont("Segoe UI", 48))
        layout.addWidget(logo)

        title = QLabel("SecureMessenger")
        title.setAlignment(Qt.AlignCenter)
        title.setFont(QFont("Segoe UI", 20, QFont.Bold))
        title.setStyleSheet("color: white; background: transparent;")
        layout.addWidget(title)

        sub = QLabel("End-to-End Encrypted")
        sub.setAlignment(Qt.AlignCenter)
        sub.setStyleSheet("color: #8e8e8e; font-size: 12px; background: transparent;")
        layout.addWidget(sub)
        layout.addSpacing(10)

        field_style = """
            QLineEdit {
                background: #1a1a1a;
                border: 1px solid #333;
                border-radius: 10px;
                padding: 12px 16px;
                color: white;
                font-size: 14px;
            }
            QLineEdit:focus { border: 1px solid #c13584; }
        """

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Username")
        self.username_input.setStyleSheet(field_style)
        layout.addWidget(self.username_input)

        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Password")
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setStyleSheet(field_style)
        layout.addWidget(self.password_input)

        self.strength_label = QLabel("")
        self.strength_label.setStyleSheet("font-size: 11px; background: transparent;")
        self.password_input.textChanged.connect(self._update_strength)
        layout.addWidget(self.strength_label)

        login_btn = QPushButton("Log In")
        login_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:0,
                    stop:0 #405de6, stop:0.5 #833ab4, stop:1 #c13584);
                color: white; font-weight: bold; font-size: 14px;
                border: none; border-radius: 10px; padding: 12px;
            }
            QPushButton:hover { opacity: 0.9; }
        """)
        login_btn.clicked.connect(self._login)
        layout.addWidget(login_btn)

        register_btn = QPushButton("Create Account")
        register_btn.setStyleSheet("""
            QPushButton {
                background: transparent;
                color: #c13584; font-size: 13px; font-weight: bold;
                border: 1px solid #c13584; border-radius: 10px; padding: 11px;
            }
        """)
        register_btn.clicked.connect(self._register)
        layout.addWidget(register_btn)

        self.status_label = QLabel("")
        self.status_label.setAlignment(Qt.AlignCenter)
        self.status_label.setStyleSheet("color: #ff4444; font-size: 11px; background: transparent;")
        layout.addWidget(self.status_label)

    def _update_strength(self, text):
        if not text:
            self.strength_label.setText("")
        elif len(text) < 6:
            self.strength_label.setText("Strength: Weak ❌")
            self.strength_label.setStyleSheet("color: #ff4444; font-size: 11px; background: transparent;")
        elif len(text) < 10:
            self.strength_label.setText("Strength: Medium ⚠️")
            self.strength_label.setStyleSheet("color: #ffa500; font-size: 11px; background: transparent;")
        else:
            self.strength_label.setText("Strength: Strong ✅")
            self.strength_label.setStyleSheet("color: #44ff88; font-size: 11px; background: transparent;")

    def _login(self):
        self.result_data = {"action": "login",
                            "username": self.username_input.text().strip(),
                            "password": self.password_input.text()}
        self.accept()

    def _register(self):
        self.result_data = {"action": "register",
                            "username": self.username_input.text().strip(),
                            "password": self.password_input.text()}
        self.accept()


# ═══════════════════════════════════════════════════════
#  Fingerprint Dialog
# ═══════════════════════════════════════════════════════
class FingerprintDialog(QDialog):
    def __init__(self, target_user, fingerprint, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Verify Identity")
        self.setFixedWidth(420)
        self.setStyleSheet("background: #0a0a0a; color: white;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 24, 24, 24)
        layout.setSpacing(12)

        layout.addWidget(QLabel(f"<b style='font-size:15px'>Verify {target_user}</b>"))
        layout.addWidget(QLabel("Ask them to confirm their security fingerprint:"))

        fp = QLabel(fingerprint)
        fp.setFont(QFont("Courier New", 13, QFont.Bold))
        fp.setStyleSheet("background: #111; color: #44ff88; padding: 14px; border-radius: 8px;")
        fp.setAlignment(Qt.AlignCenter)
        layout.addWidget(fp)

        layout.addWidget(QLabel("⚠️ If it doesn't match, abort — possible MITM attack!"))

        btns = QDialogButtonBox(QDialogButtonBox.Yes | QDialogButtonBox.No)
        btns.button(QDialogButtonBox.Yes).setText("✅ Matches — Trust & Chat")
        btns.button(QDialogButtonBox.No).setText("❌ Abort")
        btns.button(QDialogButtonBox.Yes).setStyleSheet(
            "background:#44ff88; color:#000; font-weight:bold; padding:8px 16px; border-radius:6px;")
        btns.button(QDialogButtonBox.No).setStyleSheet(
            "background:#ff4444; color:#fff; font-weight:bold; padding:8px 16px; border-radius:6px;")
        btns.accepted.connect(self.accept)
        btns.rejected.connect(self.reject)
        layout.addWidget(btns)


# ═══════════════════════════════════════════════════════
#  Main Window
# ═══════════════════════════════════════════════════════
class MainWindow(QMainWindow):
    def __init__(self, conn, token, username, private_key, public_key_pem):
        super().__init__()
        self.conn           = conn
        self.token          = token
        self.username       = username
        self.private_key    = private_key
        self.public_key_pem = public_key_pem
        self.current_chat   = None
        self.peer_keys      = {}
        self.session_keys   = {}
        self.trusted_peers  = set()

        self.setWindowTitle(f"SecureMessenger")
        self.setMinimumSize(960, 640)
        self.setStyleSheet("background: #0a0a0a;")
        self._build_ui()
        self._start_network()
        self._refresh_users()

        self.timer = QTimer()
        self.timer.timeout.connect(self._fetch_pending)
        self.timer.start(5000)

    # ── Build UI ──────────────────────────────────────
    def _build_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        root = QHBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # ── LEFT SIDEBAR ──────────────────────────────
        sidebar = QWidget()
        sidebar.setFixedWidth(300)
        sidebar.setStyleSheet("background: #0a0a0a; border-right: 1px solid #1a1a1a;")
        sb = QVBoxLayout(sidebar)
        sb.setContentsMargins(0, 0, 0, 0)
        sb.setSpacing(0)

        # Header
        header = QWidget()
        header.setStyleSheet("background: #0a0a0a; border-bottom: 1px solid #1a1a1a;")
        h_layout = QHBoxLayout(header)
        h_layout.setContentsMargins(16, 14, 16, 14)

        avatar_label = QLabel(self.username[0].upper())
        avatar_label.setFixedSize(36, 36)
        avatar_label.setAlignment(Qt.AlignCenter)
        avatar_label.setFont(QFont("Segoe UI", 14, QFont.Bold))
        hue = sum(ord(c) for c in self.username) % 360
        avatar_label.setStyleSheet(f"""
            background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 hsl({hue},70%,50%), stop:1 hsl({(hue+40)%360},70%,40%));
            border-radius: 18px; color: white;
        """)

        name = QLabel(self.username)
        name.setFont(QFont("Segoe UI", 14, QFont.Bold))
        name.setStyleSheet("color: white; background: transparent;")

        fp_short = get_fingerprint(self.username)[:11] + "…"
        fp_lbl = QLabel(f"🔑 {fp_short}")
        fp_lbl.setStyleSheet("color: #555; font-size: 9px; font-family: monospace; background: transparent;")

        info_col = QVBoxLayout()
        info_col.setSpacing(1)
        info_col.addWidget(name)
        info_col.addWidget(fp_lbl)

        h_layout.addWidget(avatar_label)
        h_layout.addLayout(info_col)
        h_layout.addStretch()
        sb.addWidget(header)

        # Search bar
        search = QLineEdit()
        search.setPlaceholderText("🔍  Search contacts")
        search.setStyleSheet("""
            QLineEdit {
                background: #1a1a1a; border: none; border-radius: 10px;
                margin: 10px 12px; padding: 8px 14px;
                color: white; font-size: 13px;
            }
        """)
        sb.addWidget(search)

        # Contacts label
        contacts_lbl = QLabel("  CONTACTS")
        contacts_lbl.setStyleSheet("color: #555; font-size: 10px; font-weight: bold; padding: 6px 12px 2px; background: transparent;")
        sb.addWidget(contacts_lbl)

        # User list
        self.user_list = QListWidget()
        self.user_list.setStyleSheet("""
            QListWidget {
                background: transparent; border: none;
                outline: none;
            }
            QListWidget::item { padding: 0px; border: none; }
            QListWidget::item:selected { background: #1a1a1a; border-radius: 8px; }
            QListWidget::item:hover { background: #111; border-radius: 8px; }
        """)
        self.user_list.setSpacing(2)
        self.user_list.itemClicked.connect(self._on_user_selected)
        sb.addWidget(self.user_list)

        self.no_contacts_label = QLabel(
            "👥 No contacts yet.\n\nOpen a 2nd terminal:\npython client/client.py\nRegister another user,\nthen click Refresh."
        )
        self.no_contacts_label.setAlignment(Qt.AlignCenter)
        self.no_contacts_label.setStyleSheet("color: #333; font-size: 11px; padding: 20px; background: transparent;")
        self.no_contacts_label.setWordWrap(True)
        sb.addWidget(self.no_contacts_label)
        sb.addStretch()

        refresh_btn = QPushButton("↻  Refresh Contacts")
        refresh_btn.setStyleSheet("""
            QPushButton {
                background: #1a1a1a; color: #8e8e8e;
                border: none; padding: 12px; font-size: 13px;
                border-top: 1px solid #1a1a1a;
            }
            QPushButton:hover { background: #222; color: white; }
        """)
        refresh_btn.clicked.connect(self._refresh_users)
        sb.addWidget(refresh_btn)

        # ── RIGHT CHAT PANEL ──────────────────────────
        chat_panel = QWidget()
        chat_panel.setStyleSheet("background: #0a0a0a;")
        chat_col = QVBoxLayout(chat_panel)
        chat_col.setContentsMargins(0, 0, 0, 0)
        chat_col.setSpacing(0)

        # Chat header bar
        self.chat_header_bar = QWidget()
        self.chat_header_bar.setFixedHeight(62)
        self.chat_header_bar.setStyleSheet("background: #0a0a0a; border-bottom: 1px solid #1a1a1a;")
        ch_layout = QHBoxLayout(self.chat_header_bar)
        ch_layout.setContentsMargins(16, 10, 16, 10)

        self.chat_avatar = QLabel("")
        self.chat_avatar.setFixedSize(38, 38)
        self.chat_avatar.setAlignment(Qt.AlignCenter)
        self.chat_avatar.setFont(QFont("Segoe UI", 15, QFont.Bold))
        self.chat_avatar.setStyleSheet("background: #262626; border-radius: 19px; color: white;")

        header_info = QVBoxLayout()
        header_info.setSpacing(1)
        self.chat_name_label = QLabel("Select a contact")
        self.chat_name_label.setFont(QFont("Segoe UI", 13, QFont.Bold))
        self.chat_name_label.setStyleSheet("color: white; background: transparent;")
        self.chat_enc_label = QLabel("")
        self.chat_enc_label.setStyleSheet("color: #44ff88; font-size: 10px; background: transparent;")
        header_info.addWidget(self.chat_name_label)
        header_info.addWidget(self.chat_enc_label)

        ch_layout.addWidget(self.chat_avatar)
        ch_layout.addLayout(header_info)
        ch_layout.addStretch()

        enc_badge = QLabel("🔒 E2E Encrypted")
        enc_badge.setStyleSheet("color: #555; font-size: 10px; background: transparent;")
        ch_layout.addWidget(enc_badge)

        chat_col.addWidget(self.chat_header_bar)

        # Messages scroll area
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setStyleSheet("QScrollArea { border: none; background: #0a0a0a; } QScrollBar:vertical { width: 4px; background: #0a0a0a; } QScrollBar::handle:vertical { background: #333; border-radius: 2px; }")
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        self.messages_widget = QWidget()
        self.messages_widget.setStyleSheet("background: #0a0a0a;")
        self.messages_layout = QVBoxLayout(self.messages_widget)
        self.messages_layout.setContentsMargins(0, 16, 0, 8)
        self.messages_layout.setSpacing(2)
        self.messages_layout.addStretch()   # pushes messages to bottom

        self.scroll_area.setWidget(self.messages_widget)
        chat_col.addWidget(self.scroll_area)

        # Empty state
        self.empty_label = QLabel("🔐\n\nSelect a contact\nto start a secure conversation")
        self.empty_label.setAlignment(Qt.AlignCenter)
        self.empty_label.setStyleSheet("color: #333; font-size: 15px; background: transparent;")
        self.messages_layout.insertWidget(0, self.empty_label)

        # Input bar
        input_bar = QWidget()
        input_bar.setFixedHeight(64)
        input_bar.setStyleSheet("background: #0a0a0a; border-top: 1px solid #1a1a1a;")
        in_layout = QHBoxLayout(input_bar)
        in_layout.setContentsMargins(16, 10, 16, 10)
        in_layout.setSpacing(10)

        self.msg_input = QLineEdit()
        self.msg_input.setPlaceholderText("Message...")
        self.msg_input.setStyleSheet("""
            QLineEdit {
                background: #1a1a1a;
                border: none; border-radius: 22px;
                padding: 10px 18px; color: white; font-size: 14px;
            }
            QLineEdit:focus { background: #222; }
        """)
        self.msg_input.returnPressed.connect(self._send_message)

        self.send_btn = QPushButton("➤")
        self.send_btn.setFixedSize(42, 42)
        self.send_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                    stop:0 #405de6, stop:1 #c13584);
                color: white; font-size: 18px; font-weight: bold;
                border: none; border-radius: 21px;
            }
            QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:1,y2:1, stop:0 #5570f5, stop:1 #d14595); }
            QPushButton:pressed { background: #333; }
        """)
        self.send_btn.clicked.connect(self._send_message)

        in_layout.addWidget(self.msg_input)
        in_layout.addWidget(self.send_btn)
        chat_col.addWidget(input_bar)

        root.addWidget(sidebar)
        root.addWidget(chat_panel)

        # Status bar (minimal)
        self.status = QStatusBar()
        self.status.setStyleSheet("background: #0a0a0a; color: #555; font-size: 10px; border-top: 1px solid #1a1a1a;")
        self.setStatusBar(self.status)
        self.status.showMessage(f"🔒 TLS  |  Logged in as {self.username}")

    # ── Add message bubble ────────────────────────────
    def _add_bubble(self, text, is_sent):
        self.empty_label.hide()
        bubble = MessageBubble(text, time.time(), is_sent)
        # Insert before the bottom stretch (last item)
        count = self.messages_layout.count()
        self.messages_layout.insertWidget(count - 1, bubble)
        # Scroll to bottom
        QTimer.singleShot(50, lambda: self.scroll_area.verticalScrollBar().setValue(
            self.scroll_area.verticalScrollBar().maximum()
        ))

    # ── Network ───────────────────────────────────────
    def _start_network(self):
        self.net_thread = NetworkThread(self.conn)
        self.net_thread.message_received.connect(self._on_packet)
        self.net_thread.disconnected.connect(self._on_disconnect)
        self.net_thread.start()

    def _send_raw(self, pkt_bytes):
        try:
            self.conn.sendall(pkt_bytes)
        except Exception as e:
            self.status.showMessage(f"❌ Send error: {e}")

    # ── Users ─────────────────────────────────────────
    def _refresh_users(self):
        self._send_raw(make_command("list_users", token=self.token))

    def _on_user_selected(self, item):
        username = item.data(Qt.UserRole)
        if not username or username == self.username:
            return
        self.current_chat = username
        # Update header
        hue = sum(ord(c) for c in username) % 360
        self.chat_avatar.setText(username[0].upper())
        self.chat_avatar.setStyleSheet(f"""
            background: qlineargradient(x1:0,y1:0,x2:1,y2:1,
                stop:0 hsl({hue},70%,50%), stop:1 hsl({(hue+40)%360},70%,40%));
            border-radius: 19px; color: white;
        """)
        self.chat_name_label.setText(username)
        self.chat_enc_label.setText("🟢 Active now")
        # Clear messages
        for i in reversed(range(self.messages_layout.count())):
            w = self.messages_layout.itemAt(i).widget()
            if w and w != self.empty_label:
                w.deleteLater()
        self.empty_label.show()
        # Fetch key if needed
        if username not in self.peer_keys:
            self._send_raw(make_command("get_pubkey", token=self.token, target=username))

    # ── Send ──────────────────────────────────────────
    def _send_message(self):
        if not self.current_chat:
            QMessageBox.warning(self, "No chat", "Select a contact first."); return
        text = self.msg_input.text().strip()
        if not text:
            return
        if self.current_chat not in self.peer_keys:
            self.status.showMessage("⏳ Fetching recipient key, please wait...")
            self._send_raw(make_command("get_pubkey", token=self.token, target=self.current_chat))
            return

        peer_pub = self.peer_keys[self.current_chat]

        # Fingerprint verification on first message
        if self.current_chat not in self.trusted_peers:
            fp = public_key_fingerprint(peer_pub)
            dlg = FingerprintDialog(self.current_chat, fp, self)
            if dlg.exec_() != QDialog.Accepted:
                return
            self.trusted_peers.add(self.current_chat)

        # AES session key
        if self.current_chat not in self.session_keys:
            self.session_keys[self.current_chat] = generate_aes_key()
        aes_key = self.session_keys[self.current_chat]

        ciphertext, nonce, tag = aes_encrypt(aes_key, text.encode())
        sig_data  = ciphertext + nonce + str(time.time()).encode()
        signature = rsa_sign(self.private_key, sig_data)
        enc_aes   = rsa_encrypt(peer_pub, aes_key)
        ts        = time.time()

        pkt = make_command(
            "send_message",
            token       = self.token,
            sender      = self.username,
            recipient   = self.current_chat,
            ciphertext  = base64.b64encode(ciphertext).decode(),
            nonce_bytes = base64.b64encode(nonce).decode(),
            tag         = base64.b64encode(tag).decode(),
            signature   = base64.b64encode(signature).decode(),
            enc_aes_key = base64.b64encode(enc_aes).decode(),
            nonce       = nonce.hex(),
            timestamp   = ts
        )
        self._send_raw(pkt)
        self._add_bubble(text, is_sent=True)
        self.msg_input.clear()

    # ── Packets ───────────────────────────────────────
    def _on_packet(self, pkt):
        cmd = pkt.get("cmd")

        if cmd == "users_ok":
            self.user_list.clear()
            others = [u for u in pkt.get("users", []) if u != self.username]
            for u in others:
                item = QListWidgetItem()
                item.setData(Qt.UserRole, u)
                item.setSizeHint(QSize(280, 62))
                self.user_list.addItem(item)
                self.user_list.setItemWidget(item, ContactItem(u))
            self.no_contacts_label.setVisible(len(others) == 0)

        elif cmd == "pubkey_ok":
            target = pkt["target"]
            self.peer_keys[target] = deserialize_public_key(pkt["public_key"].encode())
            self.status.showMessage(f"🔑 Key received for {target}")

        elif cmd == "message_sent":
            self.status.showMessage("✅ Delivered")

        elif cmd == "incoming_message":
            # Only show if someone else sent it — never our own messages
            if pkt.get("sender") != self.username:
                self._decrypt_and_display(pkt)

        elif cmd == "messages_ok":
            for msg in pkt.get("messages", []):
                # Skip our own sent messages coming back from server
                if msg.get("sender") != self.username:
                    self._decrypt_and_display(msg)

        elif cmd == "error":
            reason = pkt.get("reason", "unknown")
            self.status.showMessage(f"❌ {reason}")
            if reason == "replay_detected":
                QMessageBox.warning(self, "Security Alert", "⚠️ Replay attack detected!")
            elif reason == "rate_limited":
                QMessageBox.warning(self, "Slow down", "⚠️ Too many messages.")

    def _decrypt_and_display(self, pkt):
        try:
            sender      = pkt["sender"]
            enc_aes_key = base64.b64decode(pkt.get("enc_aes_key", ""))
            ciphertext  = base64.b64decode(pkt["ciphertext"])
            nonce       = base64.b64decode(pkt["nonce_bytes"])
            tag         = base64.b64decode(pkt["tag"])
            aes_key     = rsa_decrypt(self.private_key, enc_aes_key)
            plaintext   = aes_decrypt(aes_key, ciphertext, nonce, tag)
            text        = plaintext.decode()

            # Only show in UI if this is the active chat
            if sender == self.current_chat:
                self._add_bubble(text, is_sent=False)
            self.status.showMessage(f"📩 Message from {sender}")
        except Exception as e:
            self.status.showMessage(f"⚠️ Decrypt error from {pkt.get('sender','?')}: {e}")

    def _fetch_pending(self):
        if self.token:
            self._send_raw(make_command("fetch_messages", token=self.token))

    def _on_disconnect(self, reason):
        self.status.showMessage(f"❌ {reason}")
        QMessageBox.critical(self, "Disconnected", reason)

    def closeEvent(self, event):
        try:
            self._send_raw(make_command("logout", token=self.token))
            self.conn.close()
        except Exception:
            pass
        event.accept()


# ═══════════════════════════════════════════════════════
#  Entry Point
# ═══════════════════════════════════════════════════════
def connect_to_server():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if os.path.exists(CERTFILE):
        ctx.load_verify_locations(CERTFILE)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls = ctx.wrap_socket(raw, server_hostname=HOST)
    tls.connect((HOST, PORT))
    return tls


def main():
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 11))

    palette = QPalette()
    palette.setColor(QPalette.Window,      QColor("#0a0a0a"))
    palette.setColor(QPalette.WindowText,  QColor("#ffffff"))
    palette.setColor(QPalette.Base,        QColor("#1a1a1a"))
    palette.setColor(QPalette.Text,        QColor("#ffffff"))
    palette.setColor(QPalette.Button,      QColor("#1a1a1a"))
    palette.setColor(QPalette.ButtonText,  QColor("#ffffff"))
    app.setPalette(palette)

    auth = AuthDialog()
    if auth.exec_() != QDialog.Accepted:
        sys.exit(0)

    data     = auth.result_data
    username = data["username"]
    password = data["password"]

    if not username or not password:
        QMessageBox.critical(None, "Error", "Username and password required.")
        sys.exit(1)

    try:
        conn = connect_to_server()
    except Exception as e:
        QMessageBox.critical(None, "Connection Failed",
            f"Cannot connect to server:\n{e}\n\nMake sure server is running:\npython server/server.py")
        sys.exit(1)

    if data["action"] == "register":
        pub_pem = generate_and_save_keys(username, password)
        conn.sendall(make_command("register", username=username, password=password, public_key=pub_pem))
        resp = parse_command(conn.recv(4096))
        if resp.get("cmd") != "register_ok":
            QMessageBox.critical(None, "Register Failed", resp.get("reason", "Unknown error"))
            sys.exit(1)
        QMessageBox.information(None, "✅ Account Created", f"Welcome, {username}!\nLogging you in...")

    conn.sendall(make_command("login", username=username, password=password))
    resp = parse_command(conn.recv(4096))
    if resp.get("cmd") != "login_ok":
        QMessageBox.critical(None, "Login Failed", resp.get("reason", "Invalid credentials"))
        sys.exit(1)

    token = resp["token"]

    if not has_keys(username):
        QMessageBox.warning(None, "Keys Missing", "No local keys found. Please register first.")
        sys.exit(1)

    private_key = load_private_key(username, password)
    pub_pem     = load_public_key_pem(username)

    win = MainWindow(conn, token, username, private_key, pub_pem)
    win.show()
    sys.exit(app.exec_())


if __name__ == "__main__":
    main()
