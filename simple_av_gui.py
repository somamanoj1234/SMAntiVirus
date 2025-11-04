import sys
import os
import hashlib
import shutil
from PyQt5.QtWidgets import (
    QApplication, QWidget, QVBoxLayout, QPushButton,
    QTextEdit, QFileDialog, QLabel, QMessageBox
)
from PyQt5.QtCore import Qt, QThread, pyqtSignal

# -------- Worker Thread to Avoid UI Freeze --------
class ScannerThread(QThread):
    update_log = pyqtSignal(str)
    scan_done = pyqtSignal()

    def __init__(self, folder, quarantine_folder):
        super().__init__()
        self.folder = folder
        self.quarantine_folder = quarantine_folder

    def calculate_sha256(self, file_path):
        sha256_hash = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256_hash.update(chunk)
            return sha256_hash.hexdigest()
        except Exception as e:
            return None

    def run(self):
        # Example malicious hashes (you can expand this list)
        known_hashes = {
            "44d88612fea8a8f36de82e1278abb02f": "EICAR-Test-File"
        }

        for root, dirs, files in os.walk(self.folder):
            for file in files:
                file_path = os.path.join(root, file)
                file_hash = self.calculate_sha256(file_path)
                if file_hash:
                    if file_hash in known_hashes:
                        self.update_log.emit(f"⚠️ Virus found: {file} ({file_hash})")
                        try:
                            shutil.move(file_path, os.path.join(self.quarantine_folder, file))
                            self.update_log.emit(f"   → Moved to quarantine\n")
                        except Exception as e:
                            self.update_log.emit(f"   ❌ Could not quarantine: {e}\n")
                    else:
                        self.update_log.emit(f"✅ Clean: {file}")
        self.scan_done.emit()

# -------- Main GUI Window --------
class AntivirusApp(QWidget):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("DefenX - Simple Antivirus Prototype")
        self.setGeometry(400, 200, 600, 400)

        layout = QVBoxLayout()

        self.label = QLabel("Select a folder to scan for viruses:")
        self.label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.label)

        self.btn_select = QPushButton("📁 Select Folder")
        self.btn_select.clicked.connect(self.select_folder)
        layout.addWidget(self.btn_select)

        self.btn_scan = QPushButton("🧠 Start Scan")
        self.btn_scan.clicked.connect(self.start_scan)
        self.btn_scan.setEnabled(False)
        layout.addWidget(self.btn_scan)

        self.text_log = QTextEdit()
        self.text_log.setReadOnly(True)
        layout.addWidget(self.text_log)

        self.btn_delete_quarantine = QPushButton("🗑️ Delete Quarantined Files")
        self.btn_delete_quarantine.clicked.connect(self.delete_quarantine)
        layout.addWidget(self.btn_delete_quarantine)

        self.setLayout(layout)
        self.folder_path = None
        self.quarantine_folder = "quarantine"

        if not os.path.exists(self.quarantine_folder):
            os.makedirs(self.quarantine_folder)

    def select_folder(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan")
        if folder:
            self.folder_path = folder
            self.text_log.append(f"📂 Selected folder: {folder}")
            self.btn_scan.setEnabled(True)

    def start_scan(self):
        if not self.folder_path:
            QMessageBox.warning(self, "Warning", "Please select a folder first.")
            return
        self.text_log.append("\n🔍 Starting scan...\n")
        self.btn_scan.setEnabled(False)
        self.scanner = ScannerThread(self.folder_path, self.quarantine_folder)
        self.scanner.update_log.connect(self.update_log)
        self.scanner.scan_done.connect(self.scan_complete)
        self.scanner.start()

    def update_log(self, message):
        self.text_log.append(message)

    def scan_complete(self):
        self.text_log.append("\n✅ Scan complete!\n")
        self.btn_scan.setEnabled(True)

    def delete_quarantine(self):
        if os.path.exists(self.quarantine_folder):
            for file in os.listdir(self.quarantine_folder):
                try:
                    os.remove(os.path.join(self.quarantine_folder, file))
                except:
                    pass
            self.text_log.append("🗑️ All quarantined files deleted.")
        else:
            QMessageBox.information(self, "Info", "No quarantine folder found.")

# -------- Run the App --------
if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = AntivirusApp()
    window.show()
    sys.exit(app.exec_())
