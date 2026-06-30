# StegFind - Digital Forensics & Steganography Triage

StegFind is a powerful, locally-hosted digital forensics and steganography triage web dashboard. It is designed to act as a unified GUI for executing industry-standard Linux command-line forensic tools (`steghide`, `stegseek`, `binwalk`, `exiftool`, `zsteg`, etc.) directly on your local system without the risk of browser memory crashes.

Unlike traditional web tools, StegFind uses **Direct Local File Ingestion**, meaning it never uploads or hoards massive memory dumps in your browser's RAM. It uses your system's native File Picker to securely read local files and execute forensic tests directly on your hard drive. It also includes an **Interactive Hexadecimal Editor** to automatically repair corrupted magic byte signatures on the fly!

---

## 🛠️ System Requirements

Before downloading, ensure you are running a **Linux environment** (Ubuntu, Pop-OS, Kali Linux, etc.) as the backend relies heavily on native Linux CLI forensics tools. 

You must have the following system dependencies installed on your machine:

```bash
sudo apt update
sudo apt install steghide binwalk libimage-exiftool-perl foremost xxd python3-tk python3-venv
```
*(Note: `zsteg` is a ruby gem and can usually be installed via `sudo gem install zsteg`. `stegseek` must be installed from its [official GitHub repository releases](https://github.com/RickdeJager/StegSeek/releases).)*

---

## 🚀 How to Download and Run

Follow these step-by-step instructions to set up the tool on your machine:

### 1. Download (Clone) the Repository
Open your terminal and clone this repository to your local machine:
```bash
git clone https://github.com/YOUR_USERNAME/stegfind.git
cd stegfind
```

### 2. Create a Virtual Environment
It is highly recommended to isolate the Python packages in a virtual environment:
```bash
# Create the environment
python3 -m venv venv

# Activate the environment
source venv/bin/activate
```

### 3. Install Python Dependencies
The backend requires the Flask framework to host the dashboard:
```bash
pip install Flask
```

### 4. Start the Engine
Run the Python backend server:
```bash
python app.py
```
Leave the terminal window running.

### 5. Access the Dashboard
Open your favorite web browser and navigate to:
**[http://localhost:8089/](http://localhost:8089/)**

---

## 💻 Features & Usage

1. **Local Target Ingestion:** Click **"Browse Local"** to open a native secure file picker on your OS. Select any file (image, binary, memory dump) to analyze it.
2. **Automated Triage:** Once selected, the backend will automatically fire `file`, `exiftool`, `strings`, `zsteg`, `binwalk`, `foremost`, and `xxd` simultaneously and display the outputs in real-time.
3. **Steghide / Stegseek Crack:** If password protection is detected, you can either manually enter a passphrase to decrypt it, or click **"Run stegseek crack"** to launch a dictionary brute-force attack using the `rockyou.txt` wordlist.
4. **Interactive Hex Editor:** If the file signature is corrupted, use the dropdown to auto-repair the headers (e.g. `Repair as PNG`), or double-click any hex byte in the grid to manually inject custom bytes directly onto your hard drive.

---
*Created for Forensic Engineers and CTF Players.*
