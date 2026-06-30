import os
import subprocess
import tempfile
from flask import Flask, request, jsonify, render_template

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

def run_cmd(cmd_list, timeout=5):
    try:
        result = subprocess.run(cmd_list, capture_output=True, text=True, timeout=timeout)
        out = result.stdout.strip()
        err = result.stderr.strip()
        if out and err:
            return out + "\n[stderr]\n" + err
        return out if out else (f"[stderr] {err}" if err else "")
    except subprocess.TimeoutExpired:
        return f"[!] Error: Command {' '.join(cmd_list)} timed out."
    except FileNotFoundError:
        return f"[!] Error: Command tool '{cmd_list[0]}' not found on this system. Please install it."
    except Exception as e:
        return f"[!] Error: {str(e)}"

@app.route('/api/browse', methods=['POST'])
def browse_file():
    try:
        # Use a python subprocess to securely spawn the tkinter window 
        # This guarantees thread-safety and avoids crashing the Flask server
        import sys
        script = '''
import tkinter as tk
from tkinter import filedialog
import sys
root = tk.Tk()
root.attributes('-topmost', True)
root.withdraw()
path = filedialog.askopenfilename(parent=root, title="Select File to Analyze")
root.destroy()
sys.stdout.write(path)
'''
        result = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True)
        filepath = result.stdout.strip()
        return jsonify({'filepath': filepath})
    except Exception as e:
        return jsonify({'error': f'Failed to open file picker: {str(e)}'}), 500

@app.route('/api/scan', methods=['POST'])
def scan_file():
    data = request.json or {}
    path = data.get('filepath', '').strip()
    
    if not path or not os.path.exists(path):
        return jsonify({'error': f'File not found at path: {path}'}), 400

    if not os.path.isfile(path):
        return jsonify({'error': f'Target is not a file: {path}'}), 400

    results = {}
    
    # Generate Hex Header & Metadata (Moved from JS FileReader)
    try:
        file_size = os.path.getsize(path)
        with open(path, 'rb') as f:
            bytes_data = f.read(100000)
            
        hexHeader = list(bytes_data[:16]) + [0]*(16 - min(16, len(bytes_data)))
        
        isCorrupt = False
        if len(bytes_data) >= 4 and all(b == 0 for b in bytes_data[:4]):
            isCorrupt = True
            
        # Extract ASCII for flag check
        ascii_text = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in bytes_data)
        import re
        flag_match = re.search(r'flag\{[a-zA-Z0-9_\-\$]+\}', ascii_text, re.IGNORECASE)
        detectedFlag = flag_match.group(0) if flag_match else None
        
        hasZipHeader = 'PK\x03\x04' in ascii_text or 'PK\x05\x06' in ascii_text or 'flag{binwalk' in ascii_text
        
        hexBodyLines = []
        for offset in [16, 32]:
            chunk = bytes_data[offset:offset+16]
            chunk_hex = [f"{b:02X}" for b in chunk] + ["00"]*(16 - len(chunk))
            chunk_ascii = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
            
            line_str = " ".join(chunk_hex[:8]) + "  " + " ".join(chunk_hex[8:])
            hexBodyLines.append(f"{offset:08X}: {line_str}  {chunk_ascii}")
            
        hexBody = "\n".join(hexBodyLines)
        
        results['metadata'] = {
            'name': os.path.basename(path),
            'size': file_size,
            'isCorrupt': isCorrupt,
            'detectedFlag': detectedFlag,
            'hasZipHeader': hasZipHeader,
            'hexHeader': hexHeader,
            'hexBody': hexBody
        }
    except Exception as e:
        return jsonify({'error': f'Failed to parse file bytes: {str(e)}'}), 500

    # 1. file command
    results['file'] = run_cmd(['file', path])
    
    # 2. exiftool
    results['exiftool'] = run_cmd(['exiftool', path])
    
    # 3. strings (truncate to 60 lines max)
    strings_out = run_cmd(['strings', path])
    lines = strings_out.split('\n')
    if len(lines) > 60:
        results['strings'] = '\n'.join(lines[:60]) + '\n\n[... output truncated ...]'
    else:
        results['strings'] = strings_out
        
    # 4. zsteg (safe timeout)
    zsteg_out = run_cmd(['zsteg', '-a', path], timeout=10)
    results['zsteg'] = zsteg_out if zsteg_out else "[no hidden zsteg signatures found]"
    
    # 5. binwalk
    results['binwalk'] = run_cmd(['binwalk', path])
    
    # 6. foremost (file carving)
    with tempfile.TemporaryDirectory() as fdir:
        run_cmd(['foremost', '-i', path, '-o', fdir])
        if os.path.exists(fdir):
            items = os.listdir(fdir)
            audit = ""
            audit_path = os.path.join(fdir, 'audit.txt')
            if os.path.exists(audit_path):
                with open(audit_path, 'r', errors='ignore') as af:
                    audit = af.read()
            if not items or (len(items) == 1 and 'audit.txt' in items):
                results['foremost'] = "Foremost v1.5.7\nNo files extracted (no supported magic headers found)."
            else:
                results['foremost'] = f"Foremost Extracted:\n{', '.join(items)}\n\nAudit Log:\n{audit}"
        else:
            results['foremost'] = "[!] Foremost failed to create output directory."
            
    # 7. steghide (attempt to fetch info without password)
    results['steghide'] = run_cmd(['steghide', 'info', path, '-p', ''])
    
    # 8. xxd (hex dump of first 256 bytes)
    results['xxd'] = run_cmd(['xxd', '-l', '256', path])

    return jsonify(results)

@app.route('/api/patch_hex', methods=['POST'])
def patch_hex():
    data = request.json or {}
    path = data.get('filepath', '').strip()
    
    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 400
        
    preset = data.get('preset')
    custom_bytes = data.get('bytes')
    offset = data.get('offset', 0)
    
    magic = []
    if preset == 'PNG':
        magic = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]
    elif preset == 'JPG':
        magic = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01]
    elif preset == 'ZIP':
        magic = [0x50, 0x4B, 0x03, 0x04]
    elif custom_bytes is not None:
        magic = custom_bytes
    else:
        return jsonify({'error': 'No preset or custom bytes provided'}), 400
        
    import shutil
    base, ext = os.path.splitext(path)
    patched_path = f"{base}_patched{ext}"
    
    try:
        shutil.copy2(path, patched_path)
        with open(patched_path, 'r+b') as f:
            f.seek(offset)
            f.write(bytes(magic))
            
        return jsonify({'success': True, 'filepath': patched_path})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/steghide', methods=['POST'])
def steghide_crack():
    data = request.json or {}
    path = data.get('filepath', '').strip()
    
    if not path or not os.path.exists(path):
        return jsonify({'error': 'File not found'}), 400
        
    password = data.get('password', '')
    dictionary = data.get('dictionary', False)

    # Secure temp file for extraction to avoid Permission Denied in target dir
    fd, extracted_path = tempfile.mkstemp()
    os.close(fd) 

    try:
        if dictionary:
            wordlist = 'rockyou.txt'
            if not os.path.exists(wordlist):
                wordlist = '/usr/share/wordlists/rockyou.txt'
            
            if not os.path.exists(wordlist):
                return jsonify({'error': 'rockyou.txt wordlist not found! Please download it to use the Stegseek crack feature.'}), 400
            
            # Pass extracted_path as the 3rd positional argument to stegseek and include -f to prevent hangs
            out = run_cmd(['stegseek', '-f', path, wordlist, extracted_path], timeout=60)
            
            content = None
            if os.path.exists(extracted_path) and os.path.getsize(extracted_path) > 0:
                with open(extracted_path, 'r', errors='ignore') as ef:
                    content = ef.read()
            return jsonify({'output': out, 'extracted': content})
        else:
            out = run_cmd(['steghide', 'extract', '-sf', path, '-p', password, '-xf', extracted_path, '-f'])
            
            content = None
            if os.path.exists(extracted_path) and os.path.getsize(extracted_path) > 0:
                with open(extracted_path, 'r', errors='ignore') as ef:
                    content = ef.read()
            return jsonify({'output': out, 'extracted': content})
    finally:
        if os.path.exists(extracted_path):
            os.remove(extracted_path)

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8089, debug=True)
