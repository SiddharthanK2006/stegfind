# StegFind - Enterprise Digital Forensics & Steganography Triage

StegFind is a powerful, locally-hosted digital forensics and steganography triage web dashboard. It acts as a unified GUI for executing industry-standard Linux command-line forensic tools (`steghide`, `stegseek`, `binwalk`, `exiftool`, `zsteg`, etc.) directly on your local system without any browser memory crashes.

---

## ⚡ Why StegFind is Efficient

1. **Direct Path Ingestion**: Unlike traditional web-based file scanners, StegFind doesn't upload your files to any remote server or cache huge memory dumps in your browser's RAM. It uses your system's native File Picker to securely read local file paths and run tools directly on disk.
2. **Lightning-Fast Parallel Processing**: The backend spawns parallel subprocesses to run multiple analysis commands concurrently, populating all tools in real-time.
3. **Smart zsteg Filtering**: Optimizes CPU usage and avoids Gem errors by only running LSB zsteg analysis on valid PNG files.
4. **On-the-Fly Byte Patching**: Instantly writes a patched copy with updated magic signatures and automatically renames the extension to match, eliminating manual hex editor conversion steps.

---

## 🛠️ System Requirements & Installation

StegFind runs in a **Linux environment** as it relies on native command-line forensic utilities.

### 1. Install System Dependencies
Open your terminal and run:
```bash
sudo apt update
sudo apt install -y steghide binwalk libimage-exiftool-perl foremost xxd python3-tk python3-venv
```
*(Note: `stegseek` must be installed from its [official GitHub repository releases](https://github.com/RickdeJager/StegSeek/releases).)*

### 2. Download and Run
Clone this repository and set up the Python environment:
```bash
# Clone the repository
git clone https://github.com/SiddharthanK2006/stegfind.git
cd stegfind

# Set up virtual environment
python3 -m venv venv
source venv/bin/activate

# Install python requirements
pip install -r requirements.txt

# Start the dashboard
python app.py
```

Now open your browser and navigate to: **[http://localhost:8089/](http://localhost:8089/)**

---

## 💻 Features & Uses

- **Target Ingestion**: Use **"Browse Files"** to choose any local file.
- **Vibrant SaaS Terminal UI**: Individual color-coded output panes for every utility (`file`, `exiftool`, `strings`, `zsteg`, `binwalk`, `foremost`, `xxd`).
- **Interactive Multi-Byte Hex Editor**: Edit single bytes by double-clicking the grid, or use the **Multi-Edit Modal** to write a block of up to 16 bytes. You can also apply instant signature presets (PNG, JPG, ZIP).
- **Steghide Info & Stegseek Decryption**: Run dictionary attacks using customizable wordlists like `/usr/share/wordlists/rockyou.txt` or perform manual passphrase extraction.
- **Embedded File Carver**: Click **"Download"** next to files carved by `binwalk` or `foremost` to instantly download extracted payloads directly from `/tmp/`.
