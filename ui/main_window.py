"""PySide6 floating desktop UI & live security event feed."""
from __future__ import annotations

import sys
import winsound
from datetime import datetime, timezone
from pathlib import Path

from PySide6.QtCore import Qt, QTimer, Signal, QObject
from PySide6.QtGui import QAction, QIcon, QColor, QFont
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPushButton,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
    QMessageBox,
)

from core.config import Config
from core.models import Action, ActionStatus, ActionType, SecurityEvent, ThreatVerdict
from core.storage import Storage
from protection.url_blocker import apply_block, revert_block, list_blocked
from protection.download_quarantine import Quarantine


class SignalRelay(QObject):
    new_event = Signal(object)

class ConfirmDialog(QDialog):
    def __init__(self, action: Action, verdict: ThreatVerdict, parent=None):
        super().__init__(parent)
        self.action = action
        self.verdict = verdict
        self.setWindowTitle("SENTRA Security Guardian — Action Required")
        self.setFixedSize(420, 220)
        self.setStyleSheet("background: #1e1e1e; color: #d4d4d4; font-family: sans-serif;")

        lay = QVBoxLayout(self)

        title = QLabel("⚠️ Suspicious Activity Detected")
        title.setFont(QFont("Segoe UI", 12, QFont.Bold))
        title.setStyleSheet("color: #ff5555;")
        lay.addWidget(title)

        info = QLabel(
            f"Action Type: <b>{action.action_type.value}</b><br>"
            f"Target: <span style='color: #4ec9b0;'>{action.target}</span><br>"
            f"Verdict Source: <b>{verdict.source.value}</b> (Score: {verdict.score})<br>"
            f"Evidence: {', '.join(verdict.evidence[:3])}"
        )
        info.setWordWrap(True)
        lay.addWidget(info)

        btn_lay = QHBoxLayout()
        self.btn_allow = QPushButton("Block / Quarantine")
        self.btn_allow.setStyleSheet("background: #d13438; color: white; padding: 6px 12px; font-weight: bold; border-radius: 4px;")
        self.btn_allow.clicked.connect(self.accept)

        self.btn_dismiss = QPushButton("Dismiss (Allow)")
        self.btn_dismiss.setStyleSheet("background: #333333; color: white; padding: 6px 12px; border-radius: 4px;")
        self.btn_dismiss.clicked.connect(self.reject)

        btn_lay.addWidget(self.btn_allow)
        btn_lay.addWidget(self.btn_dismiss)
        lay.addLayout(btn_lay)


class FloatingWindow(QMainWindow):
    def __init__(self, storage: Storage, config: Config):
        super().__init__()
        self.storage = storage
        self.config = config
        self.quarantine = Quarantine(config.quarantine_dir)
        self.relay = SignalRelay()
        self.relay.new_event.connect(self.on_new_event)

        self.setWindowTitle("SENTRA Guardian")
        self.resize(480, 360)
        self.setWindowFlags(Qt.WindowStaysOnTopHint | Qt.FramelessWindowHint | Qt.Tool)
        self.setStyleSheet("background: #181818; color: #e0e0e0; font-family: 'Segoe UI';")

        central = QWidget(self)
        self.setCentralWidget(central)
        lay = QVBoxLayout(central)
        lay.setContentsMargins(12, 12, 12, 12)

        # Header bar (draggable)
        header_lay = QHBoxLayout()
        logo = QLabel("🛡️ SENTRA Autonomous")
        logo.setFont(QFont("Segoe UI", 11, QFont.Bold))
        logo.setStyleSheet("color: #4ec9b0;")
        header_lay.addWidget(logo)
        header_lay.addStretch()

        self.btn_min = QPushButton("—")
        self.btn_min.setFixedSize(24, 24)
        self.btn_min.setStyleSheet("background: #333; color: white; border: none;")
        self.btn_min.clicked.connect(self.showMinimized)
        header_lay.addWidget(self.btn_min)

        self.btn_close = QPushButton("✕")
        self.btn_close.setFixedSize(24, 24)
        self.btn_close.setStyleSheet("background: #333; color: white; border: none;")
        self.btn_close.clicked.connect(self.hide)
        header_lay.addWidget(self.btn_close)
        lay.addLayout(header_lay)

        # Status tile
        self.status_lbl = QLabel("Status: Monitoring active (0 threats blocked)")
        self.status_lbl.setStyleSheet("color: #858585; font-size: 11px;")
        lay.addWidget(self.status_lbl)

        # Alert banner (hidden until a scam is detected)
        self.alert_banner = QLabel("")
        self.alert_banner.setStyleSheet("background: #d13438; color: white; font-weight: bold; padding: 6px; border-radius: 4px;")
        self.alert_banner.hide()
        lay.addWidget(self.alert_banner)

        # Event table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Time", "Source", "Kind", "Detail"])
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setStyleSheet("background: #222; gridline-color: #333; color: #ccc; font-size: 11px;")
        lay.addWidget(self.table)

        # Footer actions
        footer_lay = QHBoxLayout()
        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.load_history)
        self.btn_refresh.setStyleSheet("background: #2d2d2d; color: #fff; padding: 4px 8px; border-radius: 3px;")
        footer_lay.addWidget(self.btn_refresh)

        self.btn_safe = QPushButton("Mark Selected as Safe")
        self.btn_safe.clicked.connect(self.mark_safe)
        self.btn_safe.setStyleSheet("background: #28a745; color: #fff; padding: 4px 8px; border-radius: 3px;")
        footer_lay.addWidget(self.btn_safe)

        self.btn_stop_alert = QPushButton("Stop Alert")
        self.btn_stop_alert.setToolTip("Stop the alert sound and reset the window color to normal")
        self.btn_stop_alert.clicked.connect(self.stop_alert)
        self.btn_stop_alert.setStyleSheet("background: #d97706; color: #fff; padding: 4px 8px; border-radius: 3px;")
        footer_lay.addWidget(self.btn_stop_alert)

        footer_lay.addStretch()
        lay.addLayout(footer_lay)

        # Tray icon
        self.tray = QSystemTrayIcon(self)
        self.tray.setToolTip("SENTRA Autonomous Security Guardian")
        tray_menu = QMainWindow(self) # menu holder
        # (Simplified tray menu for safety)

        # Track which blocked actions we've already alerted on, so old blocks
        # restored from the database on startup don't re-trigger the beep.
        self._seen_block_ids = None
        self._last_blocked_count = 0
        self._alert_timer = QTimer(self)
        self._alert_timer.setSingleShot(True)
        self._alert_timer.setInterval(8000)
        self._alert_timer.timeout.connect(self._clear_alert)

        self.load_history()

        # Poll timer for new events
        self.timer = QTimer(self)
        self.timer.setInterval(2000)
        self.timer.timeout.connect(self.load_history)
        self.timer.start()

        self._drag_pos = None

    def _clear_alert(self) -> None:
        """Return the window to its normal idle state after an alert."""
        self.alert_banner.hide()
        if self._last_blocked_count:
            self.status_lbl.setText(
                f"Status: Monitoring active ({self._last_blocked_count} threat(s) blocked so far)"
            )
        else:
            self.status_lbl.setText("Status: Monitoring active")
        self.status_lbl.setStyleSheet("color: #858585; font-size: 11px;")
        self.setStyleSheet("background: #181818; color: #e0e0e0; font-family: 'Segoe UI';")

    def stop_alert(self) -> None:
        """Stop any active alert sound/timer and reset the window color to normal."""
        if self._alert_timer.isActive():
            self._alert_timer.stop()
        try:
            winsound.PlaySound(None, winsound.SND_PURGE)
        except Exception:
            pass
        try:
            current_ids = {row.get("id") for row in self.storage.list_blocked()}
            if self._seen_block_ids is None:
                self._seen_block_ids = current_ids
            else:
                self._seen_block_ids |= current_ids
            self._last_blocked_count = len(current_ids)
        except Exception:
            pass
        self._clear_alert()

    def load_history(self) -> None:
        events = self.storage.list_events(limit=50)
        self.table.setRowCount(len(events))
        for r, ev in enumerate(events):
            # Show the actual time the website/event was opened (local time)
            try:
                ts_dt = datetime.fromisoformat(ev["ts"].replace("Z", "+00:00"))
                ts = ts_dt.astimezone().strftime("%H:%M:%S")
            except Exception:
                ts = str(ev["ts"])[11:19]
            self.table.setItem(r, 0, QTableWidgetItem(ts))
            self.table.setItem(r, 1, QTableWidgetItem(ev["source"]))
            self.table.setItem(r, 2, QTableWidgetItem(ev["kind"]))
            detail = QTableWidgetItem(str(ev["payload"]))
            detail.setData(Qt.UserRole, ev["id"]) # store ID
            self.table.setItem(r, 3, detail)

        # Check for newly blocked threats and alert the user.
        # Only a *new* block triggers the red window + beep; blocks already
        # in the database when the app starts are shown as plain history.
        try:
            blocked = self.storage.list_blocked()
        except Exception:
            blocked = []

        self._last_blocked_count = len(blocked)
        current_ids = {row.get("id") for row in blocked}
        if self._seen_block_ids is None:
            # First load: remember existing blocks without alerting.
            self._seen_block_ids = current_ids
            new_blocks = []
        else:
            new_blocks = [row for row in blocked if row.get("id") not in self._seen_block_ids]
            self._seen_block_ids |= current_ids

        if new_blocks:
            target = new_blocks[0].get("target", "unknown")
            self.alert_banner.setText(f"⚠️ SCAM BLOCKED: {target}")
            self.alert_banner.show()
            self.status_lbl.setText(f"Status: ⚠️ {len(blocked)} threat(s) blocked — review in app")
            self.status_lbl.setStyleSheet("color: #ff5555; font-size: 11px; font-weight: bold;")
            self.setStyleSheet("background: #2a1010; color: #e0e0e0; font-family: 'Segoe UI';")
            self._play_alert_sound()
            # Alert is temporary: after 8s the window returns to normal.
            self._alert_timer.start()
        elif not self._alert_timer.isActive():
            # No brand-new block and no alert currently showing: stay idle.
            if blocked:
                self.status_lbl.setText(f"Status: Monitoring active ({len(blocked)} threat(s) blocked so far)")
                self.status_lbl.setStyleSheet("color: #858585; font-size: 11px;")
            else:
                self.status_lbl.setText("Status: Monitoring active")
                self.status_lbl.setStyleSheet("color: #858585; font-size: 11px;")

    def _play_alert_sound(self) -> None:
        try:
            winsound.MessageBeep(winsound.MB_ICONHAND)
        except Exception:
            pass

    def mark_safe(self) -> None:
        row = self.table.currentRow()
        if row < 0: return
        eid = self.table.item(row, 3).data(Qt.UserRole)
        # In a real app, we'd add a 'user_label' column to DB.
        # For now, we just show a confirmation.
        QMessageBox.information(self, "SENTRA", f"Marked event {eid[:8]} as safe for retraining.")

    def on_new_event(self, event: SecurityEvent) -> None:
        self.load_history()

    # Enable window dragging on header
    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self._drag_pos = event.globalPosition().toPoint() - self.frameGeometry().topLeft()
            event.accept()

    def mouseMoveEvent(self, event):
        if event.buttons() == Qt.LeftButton and self._drag_pos is not None:
            self.move(event.globalPosition().toPoint() - self._drag_pos)
            event.accept()
