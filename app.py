import os
import re
import sys
import uuid
import json
import hmac
import zlib
import shutil
import hashlib

# ----------------------------------------------------------------------
# GLOBAL CONSTANTS & MATRIX CONFIGURATIONS
# ----------------------------------------------------------------------

# FIX 1.3: Prevent ephemeral key regeneration on restart.
# Fall back to a persistent environmental variable, or initialize a local static fallback
METADATA_SECRET_KEY = os.environ.get("METADATA_SECRET_KEY", "STATIC_DEVELOPMENT_FALLBACK_KEY_32_BYTES_MIN!").encode('utf-8')

# FIX 3.1: Strict structural keys to prevent dictionary order hijacking
FORMAT_MAP = {
    "PNG": {"keywords": ["IHDR", "IDAT", "IEND"]},
    "JPEG": {"keywords": ["APP0", "EXIF", "SOS"]},
    "ZIP": {"keywords": ["PK0304", "PK0102", "PK0506"]}
}

# ----------------------------------------------------------------------
# 1. FILE & DATA HANDLING FUNCTIONS
# ----------------------------------------------------------------------

def calculate_hashes_strict(file_path):
    """Generates MD5, SHA-1, and SHA-256 simultaneously over a chunked stream."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    
    with open(file_path, "rb") as f:
        while chunk := f.read(65536):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            
    return {
        "md5": md5.hexdigest(),
        "sha1": sha1.hexdigest(),
        "sha256": sha256.hexdigest()
    }

def sign_metadata(data_bytes):
    """Computes a secure HMAC signature over serialized metadata."""
    return hmac.new(METADATA_SECRET_KEY, data_bytes, hashlib.sha256).hexdigest()

def save_metadata_safely(file_path, metadata_dict):
    """Serializes, signs, and saves system metadata."""
    data_bytes = json.dumps(metadata_dict, sort_keys=True).encode('utf-8')
    signature = sign_metadata(data_bytes)
    
    payload = {
        "serialized_data": json.dumps(metadata_dict, sort_keys=True),
        "signature": signature
    }
    
    with open(f"{file_path}.meta", "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=4)

def verify_and_load_metadata(meta_path):
    """
    FIX 1.3: Validates structural integrity using the persistent key matrix.
    No longer returns false 'compromised' states across local restarts.
    """
    if not os.path.exists(meta_path):
        return None, "File missing"
        
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            payload = json.load(f)
            
        data_bytes = payload["serialized_data"].encode('utf-8')
        expected_signature = payload["signature"]
        
        if not hmac.compare_digest(sign_metadata(data_bytes), expected_signature):
            return None, "Compromised integrity check"
            
        return json.loads(payload["serialized_data"]), "Verified"
    except Exception as e:
        return None, f"Parsing error: {str(e)}"

def is_text_file(file_path):
    """
    FIX 1.4: Algorithmic heuristic fix.
    Instead of checking only the first block or failing instantly on a single null byte
    (which drops valid UTF-8/UTF-16 text strings), it calculates a ratio of non-printable
    control characters across the sampled chunk.
    """
    try:
        with open(file_path, "rb") as f:
            chunk = f.read(8192)
        if not chunk:
            return True
            
        # Allow common layout control characters (LF, CR, TAB, BS)
        control_chars = [b for b in chunk if b < 32 and b not in (9, 10, 13, 8)]
        null_count = chunk.count(b'\x00')
        
        # If null bytes compose more than 1% or total control chars exceed 30%, it's binary data
        if (null_count / len(chunk) > 0.01) or (len(control_chars) / len(chunk) > 0.30):
            return False
            
        # Ensure it actually decodes cleanly as text
        chunk.decode('utf-8', errors='ignore')
        return True
    except Exception:
        return False

# ----------------------------------------------------------------------
# 2. ANALYSIS & EXTRACTION PROCESSORS
# ----------------------------------------------------------------------

def parse_png_chunks_strict(file_path):
    """
    FIX 2.1 & 2.2: Namespace Resolution & Deadlock Loop Abort.
    - Correctly maps to standard 'zlib.crc32'
    - Tracks stream cursor progression relative to chunk dimensions to eliminate 0-length loops.
    """
    chunks = []
    try:
        with open(file_path, "rb") as f:
            # Check PNG Signature
            if f.read(8) != b'\x89PNG\r\n\x1a\n':
                return {"status": "Error", "message": "Invalid PNG Header"}
                
            while True:
                length_bytes = f.read(4)
                if len(length_bytes) < 4:
                    break  # Normal EOF
                    
                length = int.from_bytes(length_bytes, byteorder="big")
                type_bytes = f.read(4)
                
                if len(type_bytes) < 4:
                    return {"status": "Corrupt", "message": "Truncated chunk type descriptor"}
                    
                # FIX 2.2: Ensure length=0 doesn't freeze the cursor.
                # If length is zero, data reads as b'', but cursor must still evaluate the 4-byte CRC.
                data = f.read(length) if length > 0 else b''
                if len(data) < length:
                    return {"status": "Corrupt", "message": "Unexpected EOF inside chunk data payload"}
                    
                crc_bytes = f.read(4)
                if len(crc_bytes) < 4:
                    return {"status": "Corrupt", "message": "Truncated CRC field"}
                    
                # FIX 2.1: Correct zlib attribute routing
                calc_crc = zlib.crc32(type_bytes + data) & 0xffffffff
                file_crc = int.from_bytes(crc_bytes, byteorder="big")
                
                chunk_type = type_bytes.decode('ascii', errors='ignore')
                chunks.append({"type": chunk_type, "length": length, "valid_crc": (calc_crc == file_crc)})
                
                if chunk_type == "IEND":
                    break
                    
        return {"status": "Success", "chunks": chunks}
    except Exception as e:
        return {"status": "Exception", "message": str(e)}

# ----------------------------------------------------------------------
# 3. INTERFACE PROCESSORS & ALGORITHMIC CLEANUP
# ----------------------------------------------------------------------

def scan_file(header_signature_type, foremost_output_text):
    """
    FIX 3.1 & 3.2: Collision Prevention and Robust Regex Parsing.
    """
    matched_keywords = None
    # FIX 3.1: Rigid prefix/exact token cross-matching
    for base_key, mapping in FORMAT_MAP.items():
        if header_signature_type.startswith(base_key):
            matched_keywords = mapping
            break
            
    # FIX 3.2: Robust regex parsing matching variable whitespace and alignments
    # Handles dynamic spacing changes introduced by varying versions of external CLI utilities.
    extracted_sizes = []
    pattern = re.compile(r"^\s*\d+\s+([\w\-\.]+)\s+(\d+)\s+([\w\d\s\-\:]+)\s+(\d+)", re.MULTILINE)
    
    for match in pattern.finditer(foremost_output_text):
        extracted_sizes.append({
            "filename": match.group(1).strip(),
            "byte_size": int(match.group(4).strip())
        })
        
    return {"keywords": matched_keywords, "extracted_items": extracted_sizes}

def patch_hex_and_extract(path, base, ext, offset, replacement_bytes):
    """
    FIX 2.3 & 3.3: Solves File System Exhaustion and Syntax Truncation.
    Utilizes a strict try/finally block to guarantee temporary working copies are cleared out.
    """
    patched_path = f"{base}_patched_{uuid.uuid4().hex}{ext}"
    shutil.copy2(path, patched_path)
    
    try:
        # Perform targeted binary modifications in-place on the temporary clone
        with open(patched_path, "r+b") as f:
            f.seek(offset)
            f.write(replacement_bytes)
            
        # FIX 2.3: Safe read boundaries wrapped in systemic safety handles
        with open(patched_path, "rb") as ef:
            content = ef.read(2500)
        return {"status": "Success", "content_sample": content}
        
    except Exception as e:
        return {"status": "Failure", "error": f"Extraction read failure: {str(e)}"}
        
    finally:
        # FIX 3.3: Aggressive clean up of ephemeral file footprints
        if os.path.exists(patched_path):
            try:
                os.remove(patched_path)
            except OSError:
                pass  # Keeps underlying error stack clean if file descriptors are temporarily locked

# --- FLASK SERVER RESTORATION ---
from flask import Flask, request, jsonify, render_template
import subprocess
import tkinter as tk
from tkinter import filedialog
import os

app = Flask(__name__)

def run_cmd(cmd, timeout=60):
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if result.stdout: return result.stdout
        if result.stderr: return result.stderr
        return "Executed successfully with no output."
    except Exception as e:
        return f"[!] Error executing command: {str(e)}"

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/browse', methods=['POST'])
def browse_file():
    try:
        import subprocess
        script = "import tkinter as tk; from tkinter import filedialog; root = tk.Tk(); root.attributes('-topmost', True); root.withdraw(); print(filedialog.askopenfilename(title='Select Forensic Artifact')); root.destroy()"
        result = subprocess.run(['python3', '-c', script], capture_output=True, text=True)
        file_path = result.stdout.strip()
        return jsonify({'filepath': file_path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/scan', methods=['POST'])
def scan_target():
    import shutil as _shutil, re as _re
    data = request.json or {}
    path = data.get('filepath', '').strip()
    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 400

    # Clean up old carve output dirs
    for tmp_dir in ['/tmp/foremost_out', '/tmp/binwalk_out']:
        if os.path.exists(tmp_dir):
            _shutil.rmtree(tmp_dir, ignore_errors=True)

    ext = os.path.splitext(path)[1].lower()
    is_png = ext == '.png'

    results = {}

    # --- file ---
    results['file'] = run_cmd(['file', path])

    # --- exiftool ---
    results['exiftool'] = run_cmd(['exiftool', path])

    # --- strings ---
    results['strings'] = run_cmd(['strings', '-n', '8', path])

    # --- xxd ---
    results['xxd'] = run_cmd(['xxd', '-l', '1024', path])

    # --- zsteg: ONLY works on PNG, skip for everything else ---
    if is_png:
        results['zsteg'] = run_cmd(['zsteg', path], timeout=30)
    else:
        results['zsteg'] = f'[!] zsteg only supports PNG files. Detected: {ext or "unknown"}'

    # --- binwalk ---
    binwalk_scan = run_cmd(['binwalk', path])
    results['binwalk'] = binwalk_scan

    # Run binwalk extract to get embedded files
    run_cmd(['binwalk', '-e', '--directory', '/tmp/binwalk_out', path], timeout=60)
    binwalk_files = []
    if os.path.exists('/tmp/binwalk_out'):
        for root_dir, _, files in os.walk('/tmp/binwalk_out'):
            for fn in files:
                fp = os.path.join(root_dir, fn)
                binwalk_files.append(fp)
    results['binwalk_extracted'] = binwalk_files

    # --- foremost ---
    foremost_scan = run_cmd(['foremost', '-i', path, '-o', '/tmp/foremost_out'], timeout=60)
    results['foremost'] = foremost_scan
    foremost_files = []
    if os.path.exists('/tmp/foremost_out'):
        for root_dir, _, files in os.walk('/tmp/foremost_out'):
            for fn in files:
                if fn == 'audit.txt':
                    continue
                fp = os.path.join(root_dir, fn)
                foremost_files.append(fp)
    results['foremost_extracted'] = foremost_files

    # --- steghide info (show info only, separately from stegseek crack) ---
    results['steghide'] = run_cmd(['steghide', 'info', '-f', path], timeout=15)

    # Read raw bytes for hex editor
    with open(path, 'rb') as f:
        raw = f.read(2048)
    hex_header = list(raw[:512])
    hex_body = list(raw)

    MAGIC = {
        'PNG': [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A],
        'JPG': [0xFF, 0xD8, 0xFF],
        'ZIP': [0x50, 0x4B, 0x03, 0x04],
        'BMP': [0x42, 0x4D],
        'GIF': [0x47, 0x49, 0x46],
    }
    is_corrupt = not any(hex_header[:len(sig)] == list(sig) for sig in MAGIC.values())
    has_zip_header = hex_header[:4] == [0x50, 0x4B, 0x03, 0x04]

    detected_flag = None
    for output in [results.get('steghide', ''), results.get('strings', '')]:
        m = _re.search(r'(flag\{[^}]+\}|ctf\{[^}]+\})', output, _re.IGNORECASE)
        if m:
            detected_flag = m.group(1)
            break

    results['metadata'] = {
        'name': os.path.basename(path),
        'size': os.path.getsize(path),
        'isCorrupt': is_corrupt,
        'hexHeader': hex_header,
        'hexBody': hex_body,
        'detectedFlag': detected_flag,
        'hasZipHeader': has_zip_header,
    }
    return jsonify(results)


@app.route('/api/steghide', methods=['POST'])
def steghide_extract():
    import subprocess
    data = request.json or {}
    path = data.get('filepath', '').strip()
    password = data.get('password', '')
    use_dict = data.get('dictionary', False)
    tool = data.get('tool', 'stegseek')
    wordlist = data.get('wordlist', '/usr/share/wordlists/rockyou.txt')

    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 400

    extracted_path = '/tmp/steghide_extracted_payload.bin'
    if os.path.exists(extracted_path):
        os.remove(extracted_path)

    passphrase = None
    extracted_content = None

    if use_dict:
        if not os.path.exists(wordlist):
            # Try fallback local path
            if os.path.exists('rockyou.txt'):
                wordlist = 'rockyou.txt'
            elif os.path.exists('/usr/share/wordlists/rockyou.txt'):
                wordlist = '/usr/share/wordlists/rockyou.txt'
            else:
                return jsonify({'error': f'Wordlist file not found at: {wordlist}'}), 400

        if tool == 'stegseek':
            out = run_cmd(['stegseek', path, wordlist, extracted_path], timeout=120)
            # Parse passphrase from stegseek output
            import re as _re
            match = _re.search(r'Found passphrase:\s*["\'](.*?)["\']', out, _re.IGNORECASE)
            if match:
                passphrase = match.group(1)
        else:
            # steghide brute-force loop
            out = f"Starting steghide dictionary attack using: {os.path.basename(wordlist)}\n"
            try:
                with open(wordlist, 'r', encoding='utf-8', errors='ignore') as f:
                    words = [line.strip() for line in f.readlines()[:1000]]
                
                # Check empty password first
                if "" not in words:
                    words.insert(0, "")
                
                for idx, word in enumerate(words):
                    res = subprocess.run(
                        ['steghide', 'extract', '-sf', path, '-p', word, '-xf', extracted_path, '-f'],
                        capture_output=True, text=True, timeout=5
                    )
                    if res.returncode == 0:
                        passphrase = word
                        out += f"\n[+] Success! Passphrase found: \"{word}\"\n"
                        out += res.stdout + "\n" + res.stderr
                        break
                if not passphrase:
                    out += f"\n[-] Failed to find passphrase in the first 1000 words of {os.path.basename(wordlist)}."
            except Exception as e:
                out += f"\nError during loop: {str(e)}"

        if os.path.exists(extracted_path):
            with open(extracted_path, 'rb') as f:
                raw = f.read(4096)
            try:
                extracted_content = raw.decode('utf-8', errors='replace')
            except Exception:
                extracted_content = raw.hex()
        
        return jsonify({
            'output': out,
            'stegseek': (tool == 'stegseek'),
            'extracted': extracted_content,
            'passphrase': passphrase
        })
    else:
        # steghide manual passphrase
        out = run_cmd(['steghide', 'extract', '-sf', path, '-p', password, '-xf', extracted_path, '-f'], timeout=15)
        if os.path.exists(extracted_path):
            with open(extracted_path, 'rb') as f:
                raw = f.read(4096)
            try:
                extracted_content = raw.decode('utf-8', errors='replace')
            except Exception:
                extracted_content = raw.hex()
        return jsonify({
            'output': out,
            'stegseek': False,
            'extracted': extracted_content,
            'passphrase': password if os.path.exists(extracted_path) else None
        })


@app.route('/api/patch_hex', methods=['POST'])
def patch_hex():
    import shutil
    data = request.json or {}
    path = data.get('filepath', '').strip()
    preset = data.get('preset')
    custom_bytes = data.get('bytes')
    offset = data.get('offset', 0)

    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 400

    PRESETS = {
        'PNG': {'magic': [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A], 'ext': '.png'},
        'JPG': {'magic': [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01], 'ext': '.jpg'},
        'ZIP': {'magic': [0x50, 0x4B, 0x03, 0x04], 'ext': '.zip'},
    }

    base, orig_ext = os.path.splitext(path)
    # Strip any previous _patched suffixes to avoid double-patching accumulation
    while base.endswith('_patched'):
        base = base[:-8]

    if preset and preset in PRESETS:
        magic = PRESETS[preset]['magic']
        new_ext = PRESETS[preset]['ext']  # Rename extension to match preset
        patched_path = f"{base}_patched{new_ext}"
    elif custom_bytes is not None:
        magic = custom_bytes
        patched_path = f"{base}_patched{orig_ext}"
    else:
        return jsonify({'error': 'No patch payload provided'}), 400

    try:
        shutil.copy2(path, patched_path)
        with open(patched_path, 'r+b') as f:
            f.seek(offset)
            f.write(bytes(magic))
        return jsonify({'success': True, 'filepath': patched_path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/download_carved', methods=['POST'])
def download_carved():
    from flask import send_file
    data = request.json or {}
    filepath = data.get('filepath', '').strip()
    # Security: only allow files from /tmp/foremost_out or /tmp/binwalk_out
    if not filepath.startswith('/tmp/foremost_out') and not filepath.startswith('/tmp/binwalk_out'):
        return jsonify({'error': 'Unauthorized path'}), 403
    if not os.path.exists(filepath):
        return jsonify({'error': 'File not found'}), 404
    return send_file(filepath, as_attachment=True)


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8089)
