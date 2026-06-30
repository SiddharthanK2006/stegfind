// Virtual File System State
let fileSystem = {};

// Global State
let selectedFile = 'hidden_flag.jpg';
let wordlist = ['password', 'admin', '123456', 'stego', 'stegfind', 'shadow', 'hunter', 'rockyou', 'security', 'password123'];
let runningAnimation = false;
let animationFrameId = null;

// DOM Elements
const fileListContainer = document.getElementById('file-list');
const sysTimeEl = document.getElementById('system-time');
const toastContainer = document.getElementById('toast-container');

// Preview details
const detailName = document.getElementById('detail-name');
const detailSize = document.getElementById('detail-size');
const detailMime = document.getElementById('detail-mime');
const detailStatus = document.getElementById('detail-status');
const detailDiagnostics = document.getElementById('detail-diagnostics');
const hexEditorControls = document.getElementById('hex-editor-controls');
const hexPresetSelect = document.getElementById('hex-preset-select');
const hexPatchBtn = document.getElementById('hex-patch-btn');
const hexGridOutput = document.getElementById('hex-grid-output');

// Canvas Setup
const previewCanvas = document.getElementById('preview-canvas');
const ctx = previewCanvas.getContext('2d');

// Upload zones
const pathInput = document.getElementById('file-path-input');
const browseBtn = document.getElementById('browse-local-btn');
const ingestBtn = document.getElementById('ingest-path-btn');

// Tool Box Output Buffers
const toolOutputs = {
    file: document.getElementById('tool-file-output'),
    exiftool: document.getElementById('tool-exiftool-output'),
    strings: document.getElementById('tool-strings-output'),
    zsteg: document.getElementById('tool-zsteg-output'),
    binwalk: document.getElementById('tool-binwalk-output'),
    foremost: document.getElementById('tool-foremost-output'),
    steghide: document.getElementById('tool-steghide-output'),
    xxd: document.getElementById('tool-xxd-output')
};

// Tool Box Command Headers
const toolCmds = {
    file: document.getElementById('tool-file-cmd'),
    exiftool: document.getElementById('tool-exiftool-cmd'),
    strings: document.getElementById('tool-strings-cmd'),
    zsteg: document.getElementById('tool-zsteg-cmd'),
    binwalk: document.getElementById('tool-binwalk-cmd'),
    foremost: document.getElementById('tool-foremost-cmd'),
    steghide: document.getElementById('tool-steghide-cmd'),
    xxd: document.getElementById('tool-xxd-cmd')
};

// Steghide Password recovery DOM
const steghideUnlockContainer = document.getElementById('steghide-unlock-container');
const steghidePassphraseInput = document.getElementById('steghide-passphrase-input');
const steghideSubmitPassphrase = document.getElementById('steghide-submit-passphrase');
const steghideCrackBtn = document.getElementById('steghide-crack-btn');
const steghideCrackProgress = document.getElementById('steghide-crack-progress-container');
const crackBar = document.getElementById('crack-bar');
const crackMetrics = document.getElementById('crack-metrics');
const crackTitle = document.getElementById('crack-title');

// Clock Updater
function updateSystemTime() {
    if (!sysTimeEl) return;
    const now = new Date();
    sysTimeEl.textContent = now.toISOString().replace('T', ' ').substring(0, 19) + ' UTC';
}
setInterval(updateSystemTime, 1000);
updateSystemTime();

// Toast Alerts
function showToast(title, desc, type = 'success') {
    const toast = document.createElement('div');
    toast.className = `toast toast-${type}`;
    toast.innerHTML = `
        <div class="toast-content">
            <div class="toast-title">${title}</div>
            <div class="toast-desc">${desc}</div>
        </div>
        <div class="toast-close">&times;</div>
    `;
    toastContainer.appendChild(toast);
    
    toast.querySelector('.toast-close').addEventListener('click', () => {
        toast.style.animation = 'toast-out 0.2s forwards';
        setTimeout(() => toast.remove(), 200);
    });

    setTimeout(() => {
        if (toast.parentNode) {
            toast.style.animation = 'toast-out 0.3s forwards';
            setTimeout(() => toast.remove(), 300);
        }
    }, 5000);
}

// Render Workspace File List
function renderFileList() {
    fileListContainer.innerHTML = '';
    
    Object.keys(fileSystem).forEach(filename => {
        const file = fileSystem[filename];
        const item = document.createElement('li');
        item.className = `file-item ${filename === selectedFile ? 'active' : ''}`;
        
        let icon = '📄';
        if (file.name.endsWith('.zip')) icon = '📦';
        else if (file.name.endsWith('.txt')) icon = '📝';
        else if (file.type && file.type.startsWith('image/')) icon = '🖼️';

        item.innerHTML = `
            <div class="flex items-center gap-2 font-mono text-xs">
                <span>${icon}</span>
                <span class="font-bold text-slate-200">${file.name}</span>
            </div>
            <span class="text-[10px] text-gray-500 font-mono">${(file.size / 1024).toFixed(1)} KB</span>
        `;

        item.addEventListener('click', () => {
            selectFile(filename);
        });

        fileListContainer.appendChild(item);
    });
}

// Selection Manager
function selectFile(filename) {
    if (!fileSystem[filename]) return;
    selectedFile = filename;
    
    // Reset active list class
    document.querySelectorAll('.file-item').forEach(el => el.classList.remove('active'));
    renderFileList();

    // Update Detail Panel
    const file = fileSystem[filename];
    detailName.textContent = file.name;
    detailSize.textContent = `${(file.size / 1024).toFixed(2)} KiB (${file.size} bytes)`;
    detailMime.textContent = file.type;
    
    let statusHTML = '';
    if (file.isCorrupt) {
        statusHTML = '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-500/10 border border-rose-500/30 text-rose-400">CORRUPT SIGNATURE</span>';
        hexEditorControls.style.display = 'flex';
    } else if (file.status === 'Ready' || file.status === 'Scannable') {
        statusHTML = '<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-500/10 border border-emerald-500/30 text-emerald-400">CLEAN / SCANNABLE</span>';
        hexEditorControls.style.display = 'flex';
    } else {
        statusHTML = `<span class="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-500/10 border border-cyan-500/30 text-cyan-400">${file.status.toUpperCase()}</span>`;
        hexEditorControls.style.display = 'flex';
    }
    detailStatus.innerHTML = statusHTML;
    detailDiagnostics.textContent = file.diagnostics;

    // Redraw Canvas
    drawFileVisual(file);

    // Redraw Hex View
    renderHexEditor(filename);

    // Run Suite
    runAutomatedAnalysis(filename);
}

// Automated Analysis Sequencer
function runAutomatedAnalysis(filename) {
    const file = fileSystem[filename];
    if (!file) return;

    // Reset password control view
    steghideUnlockContainer.classList.add('hidden');
    steghideCrackProgress.classList.add('hidden');

    const tools = ['file', 'exiftool', 'strings', 'zsteg', 'binwalk', 'foremost', 'steghide', 'xxd'];
    
    tools.forEach(key => {
        if (key === 'steghide' && file.name === 'hidden_flag.jpg') {
            toolCmds[key].textContent = `steghide info ${file.name}`;
        } else {
            toolCmds[key].textContent = `${key} ${file.name}`;
        }
        toolOutputs[key].innerHTML = '<span class="text-gray-500 animate-pulse">// AWAITING BACKEND SERVER PROCESSING...</span>';
    });

    if (file.backendScan) {
        renderRealToolOutput(file);
    }
}

function renderRealToolOutput(file) {
    if (!file.backendScan) return;
    const tools = ['file', 'exiftool', 'strings', 'zsteg', 'binwalk', 'foremost', 'steghide', 'xxd'];
    tools.forEach(key => {
        const out = file.backendScan[key];
        if (out) {
            toolOutputs[key].innerHTML = escapeHtml(out).replace(/\n/g, '<br>');
        } else {
            toolOutputs[key].innerHTML = `<span class="text-gray-600">No output returned.</span>`;
        }
    });

    // Handle Steghide password prompt unlock
    if (file.backendScan.steghide && file.backendScan.steghide.includes('passphrase')) {
        steghideUnlockContainer.classList.remove('hidden');
    } else {
        steghideUnlockContainer.classList.add('hidden');
    }
}

// Generate interactive Hex Grid representation
function renderHexEditor(filename) {
    const file = fileSystem[filename];
    hexGridOutput.innerHTML = '';
    if (!file) return;

    let hexText = '';
    const headerHex = file.hexHeader;
    let offsetStr = '00000000: ';
    let hexBytesStr = '';
    let asciiStr = '';
    
    for (let i = 0; i < 16; i++) {
        const val = headerHex[i];
        const hexVal = val.toString(16).toUpperCase().padStart(2, '0');
        
        let cellClass = 'hex-byte';
        if (file.isCorrupt && i < 4) {
            cellClass += ' hex-bad';
        } else if (file.name === 'corrupt_header.png' && !file.isCorrupt && i < 4) {
            cellClass += ' hex-patched';
        }
        
        hexBytesStr += `<span class="${cellClass}" data-index="${i}">${hexVal}</span> `;
        if (i === 7) hexBytesStr += ' ';
        
        if (val >= 32 && val <= 126) {
            asciiStr += String.fromCharCode(val);
        } else {
            asciiStr += '.';
        }
    }
    
    hexText += `<span class="hex-offset">${offsetStr}</span>${hexBytesStr} <span class="hex-ascii-cell">${escapeHtml(asciiStr)}</span>\n`;
    hexText += `00000010: ${file.hexBody}`;
    
    hexGridOutput.innerHTML = hexText;

    // Bind click handlers to bytes
    const byteCells = hexGridOutput.querySelectorAll('.hex-byte');
    byteCells.forEach(cell => {
        cell.addEventListener('click', (e) => {
            const index = parseInt(cell.getAttribute('data-index'));
            if (file.isCorrupt && index < 4) {
                openInlinePatchInput(cell, index);
            }
        });
    });
}

function escapeHtml(text) {
    return text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Inline cell inputs for patching
function openInlinePatchInput(cell, index) {
    if (cell.querySelector('input')) return;

    const origVal = cell.textContent;
    cell.innerHTML = `<input type="text" class="hex-input" maxlength="2" value="${origVal}">`;
    const input = cell.querySelector('input');
    input.focus();
    input.select();
    
    function commitPatch() {
        const patchVal = input.value.trim().toUpperCase();
        const validHexPattern = /^[0-9A-F]{2}$/i;
        
        if (validHexPattern.test(patchVal)) {
            const byteValue = parseInt(patchVal, 16);
            fileSystem['corrupt_header.png'].hexHeader[index] = byteValue;
            
            // Check if patched bytes match standard PNG header magic: 89 50 4E 47
            const h = fileSystem['corrupt_header.png'].hexHeader;
            if (h[0] === 0x89 && h[1] === 0x50 && h[2] === 0x4E && h[3] === 0x47) {
                // Fixed corrupt signature!
                fileSystem['corrupt_header.png'].isCorrupt = false;
                fileSystem['corrupt_header.png'].type = 'image/png';
                fileSystem['corrupt_header.png'].status = 'Ready';
                fileSystem['corrupt_header.png'].diagnostics = 'PNG Header repaired. File structure reads OK. flag{header_fixed_hero} unlocked.';
                fileSystem['corrupt_header.png'].hexHeader = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44, 0x52];
                
                showToast('SIGNATURE VALIDATED', 'Magic bytes repaired to 89 50 4E 47 successfully!', 'success');
                selectFile('corrupt_header.png');
            } else {
                renderHexEditor('corrupt_header.png');
            }
        } else {
            renderHexEditor('corrupt_header.png');
            showToast('INVALID HEX', 'Input must be 2 characters (0-9, A-F)', 'error');
        }
    }

    input.addEventListener('blur', commitPatch);
    input.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
            commitPatch();
        } else if (e.key === 'Escape') {
            renderHexEditor('corrupt_header.png');
        }
    });
}

// Auto patch button binding
hexPatchBtn.addEventListener('click', () => {
    const currentFilePath = fileSystem[selectedFile] ? fileSystem[selectedFile].localPath : null;
    if (!currentFilePath) {
        showToast('ERROR', 'No local file selected for patching.', 'danger');
        return;
    }
    
    const preset = hexPresetSelect.value;
    hexPatchBtn.classList.add('animate-pulse');
    
    fetch('/api/patch_hex', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: currentFilePath, preset: preset })
    })
    .then(r => r.json())
    .then(data => {
        hexPatchBtn.classList.remove('animate-pulse');
        if (data.error) throw new Error(data.error);
        
        showToast('PATCH APPLIED', `File patched securely. Reloading ${data.filepath}...`, 'success');
        // Auto-ingest the patched copy to refresh the UI
        handleLocalFile(data.filepath);
    })
    .catch(err => {
        hexPatchBtn.classList.remove('animate-pulse');
        showToast('PATCH ERROR', err.message, 'danger');
    });
});

// Interactive Double-Click Byte Editing
hexGridOutput.addEventListener('dblclick', (e) => {
    if (e.target.classList.contains('hex-byte')) {
        const idx = parseInt(e.target.getAttribute('data-index'));
        const oldVal = e.target.textContent;
        const newVal = prompt(`Enter new hex byte for offset 0x${idx.toString(16).toUpperCase().padStart(2, '0')} (currently ${oldVal}):`);
        
        if (newVal !== null && /^[0-9A-Fa-f]{1,2}$/.test(newVal)) {
            const byteInt = parseInt(newVal, 16);
            const currentFilePath = fileSystem[selectedFile] ? fileSystem[selectedFile].localPath : null;
            if (!currentFilePath) return;
            
            showToast('PROCESSING NODE', 'Writing custom byte to disk...', 'info');
            
            fetch('/api/patch_hex', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ filepath: currentFilePath, offset: idx, bytes: [byteInt] })
            })
            .then(r => r.json())
            .then(data => {
                if (data.error) throw new Error(data.error);
                showToast('BYTE PATCHED', `Written 0x${byteInt.toString(16).toUpperCase().padStart(2, '0')} safely to disk.`, 'success');
                handleLocalFile(data.filepath);
            })
            .catch(err => {
                showToast('PATCH ERROR', err.message, 'danger');
            });
        } else if (newVal !== null) {
            showToast('INVALID INPUT', 'Please enter a valid 1 or 2 character hex code (e.g. FF).', 'warning');
        }
    }
});

// Option A: Manual Passphrase verification
steghideSubmitPassphrase.addEventListener('click', () => {
    const input = steghidePassphraseInput.value.trim();
    steghidePassphraseInput.value = '';
    
    const currentFilePath = fileSystem[selectedFile] ? fileSystem[selectedFile].localPath : null;
    if (!currentFilePath) {
        showToast('ERROR', 'No local file path available to process.', 'danger');
        return;
    }
    
    toolOutputs.steghide.innerHTML += `\n<span class="text-gray-500 animate-pulse">// SENDING PASSPHRASE TO BACKEND DECRYPTOR...</span>`;

    const formData = JSON.stringify({ filepath: currentFilePath, password: input, dictionary: false });

    fetch('/api/steghide', { 
        method: 'POST', 
        headers: { 'Content-Type': 'application/json' },
        body: formData 
    })
        .then(r => r.json())
        .then(data => {
            if (data.error) throw new Error(data.error);
            if (data.extracted) {
                showToast('STEGHIDE DECRYPTED', 'Passphrase accepted. Payload carved.', 'success');
                toolOutputs.steghide.innerHTML = escapeHtml(data.output).replace(/\n/g, '<br>') + `<br><br><span class="text-cyber-primary font-bold">EXTRACTED PAYLOAD:</span><br>${escapeHtml(data.extracted)}`;
            } else {
                showToast('DECRYPTION FAILED', 'Incorrect password passphrase.', 'error');
                toolOutputs.steghide.innerHTML = escapeHtml(data.output).replace(/\n/g, '<br>');
            }
        }).catch(err => {
            showToast('BACKEND ERROR', err.message, 'danger');
        });
});

// Option B: Cracker Dictionary Search (stegseek)
steghideCrackBtn.addEventListener('click', () => {
    steghideUnlockContainer.classList.add('hidden');
    steghideCrackProgress.classList.remove('hidden');

    const currentFilePath = fileSystem[selectedFile] ? fileSystem[selectedFile].localPath : null;
    if (!currentFilePath) {
        showToast('ERROR', 'No local file path available to process.', 'danger');
        return;
    }

    let percent = 0;
    const searchRate = 43500;
    
    // Fake progress bar while the backend actually works
    const interval = setInterval(() => {
        percent += 2;
        if (percent > 95) percent = 95;
        crackBar.style.width = `${percent}%`;
        crackMetrics.innerHTML = `<span>Rate: ${searchRate.toLocaleString()} p/s</span><span>Processing Backend Crack...</span>`;
    }, 150);

    const formData = JSON.stringify({ filepath: currentFilePath, dictionary: true });

    fetch('/api/steghide', { 
        method: 'POST', 
        headers: { 'Content-Type': 'application/json' },
        body: formData 
    })
        .then(r => r.json())
        .then(data => {
            clearInterval(interval);
            crackBar.style.width = `100%`;
            setTimeout(() => {
                steghideCrackProgress.classList.add('hidden');
                if (data.error) {
                    showToast('CRACK FAILED', data.error, 'danger');
                } else {
                    showToast('STEGSEEK FINISHED', 'Dictionary attack complete.', 'success');
                    toolOutputs.steghide.innerHTML = escapeHtml(data.output).replace(/\n/g, '<br>');
                }
            }, 500);
        }).catch(err => {
            clearInterval(interval);
            steghideCrackProgress.classList.add('hidden');
            showToast('BACKEND ERROR', err.message, 'danger');
        });
});

// Canvas renderer loop
function drawFileVisual(file) {
    if (animationFrameId) {
        cancelAnimationFrame(animationFrameId);
    }

    previewCanvas.width = previewCanvas.parentElement.clientWidth || 300;
    previewCanvas.height = previewCanvas.parentElement.clientHeight || 160;
    const w = previewCanvas.width;
    const h = previewCanvas.height;

    let frameCount = 0;

    // Load virtual URL if it exists
    let imgObj = null;
    if (file.url) {
        imgObj = new Image();
        imgObj.src = file.url;
    }

    function animate() {
        ctx.clearRect(0, 0, w, h);
        
        if (file.url && imgObj && imgObj.complete && imgObj.naturalWidth > 0) {
            const scale = Math.min(w / imgObj.width, h / imgObj.height);
            const x = (w - imgObj.width * scale) / 2;
            const y = (h - imgObj.height * scale) / 2;
            ctx.drawImage(imgObj, x, y, imgObj.width * scale, imgObj.height * scale);
            
            ctx.strokeStyle = 'rgba(16, 185, 129, 0.4)';
            ctx.lineWidth = 1;
            ctx.strokeRect(x, y, imgObj.width * scale, imgObj.height * scale);
            
            ctx.strokeStyle = 'rgba(16, 185, 129, 0.6)';
            ctx.beginPath();
            ctx.arc(w / 2, h / 2, 22, 0, Math.PI * 2);
            ctx.moveTo(w / 2 - 30, h / 2);
            ctx.lineTo(w / 2 + 30, h / 2);
            ctx.moveTo(w / 2, h / 2 - 30);
            ctx.lineTo(w / 2, h / 2 + 30);
            ctx.stroke();
            
            ctx.fillStyle = '#10b981';
            ctx.font = '9px "Fira Code"';
            ctx.textAlign = 'left';
            ctx.fillText(`TARGET: ${file.name.toUpperCase()}`, x + 10, y + 18);
            ctx.fillText(`RESOLUTION: ${imgObj.width}x${imgObj.height}`, x + 10, y + 30);
            
            if (file.detectedFlag) {
                ctx.fillStyle = '#f59e0b';
                ctx.font = '10px "Fira Code"';
                ctx.fillText(`[!] EMBEDDED FLAG DETECTED`, x + 10, y + imgObj.height * scale - 12);
            }
        }
        else if (file.isCorrupt) {
            ctx.fillStyle = 'rgba(239, 68, 68, 0.05)';
            ctx.fillRect(0, 0, w, h);
            
            for (let i = 0; i < 15; i++) {
                const y = Math.random() * h;
                const weight = Math.random() * 2 + 1;
                ctx.fillStyle = `rgba(239, 68, 68, ${Math.random() * 0.3})`;
                ctx.fillRect(0, y, w, weight);
            }
            
            ctx.fillStyle = '#ef4444';
            ctx.font = '13px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('CRITICAL HEADER ERROR', w / 2, h / 2 - 10);
            ctx.font = '10px "Fira Code"';
            ctx.fillStyle = '#f59e0b';
            ctx.fillText('MAGIC BYTES: 00 00 00 00', w / 2, h / 2 + 12);
            
            ctx.strokeStyle = '#ef4444';
            ctx.lineWidth = 1;
            ctx.strokeRect(15, 15, w - 30, h - 30);
        }
        else if (file.name === 'corrupt_header.png' && !file.isCorrupt) {
            ctx.fillStyle = '#061612';
            ctx.fillRect(0, 0, w, h);
            
            ctx.fillStyle = 'rgba(16, 185, 129, ' + (0.15 + Math.sin(frameCount * 0.1) * 0.05) + ')';
            ctx.font = '12px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('HEADER INTEGRITY SECURED', w / 2, h / 2 - 12);
            
            ctx.fillStyle = '#10b981';
            ctx.font = '11px "Fira Code"';
            ctx.fillText('flag{header_fixed_hero}', w / 2, h / 2 + 12);
            
            ctx.strokeStyle = '#10b981';
            ctx.lineWidth = 1.5;
            ctx.strokeRect(20, 20, w - 40, h - 40);
        }
        else if (file.name === 'hidden_flag.jpg') {
            ctx.fillStyle = '#070a0f';
            ctx.fillRect(0, 0, w, h);
            
            ctx.strokeStyle = 'rgba(6, 182, 212, 0.1)';
            ctx.lineWidth = 1;
            for (let i = 0; i < w; i += 20) {
                ctx.beginPath();
                ctx.moveTo(i, 0);
                ctx.lineTo(i, h);
                ctx.stroke();
            }
            for (let j = 0; j < h; j += 20) {
                ctx.beginPath();
                ctx.moveTo(0, j);
                ctx.lineTo(w, j);
                ctx.stroke();
            }

            const scanY = (frameCount * 1.5) % h;
            ctx.fillStyle = 'rgba(6, 182, 212, 0.15)';
            ctx.fillRect(0, scanY - 5, w, 10);
            
            ctx.fillStyle = '#06b6d4';
            ctx.font = '12px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('METADATA PAYLOAD SCANNER', w / 2, h / 2 - 8);
            ctx.font = '9px "Fira Code"';
            ctx.fillStyle = 'rgba(6, 182, 212, 0.6)';
            ctx.fillText('STEGHIDE PAYLOAD LOADED', w / 2, h / 2 + 14);
        }
        else if (file.name === 'secret_pixel.png') {
            const gridSize = 12;
            const cols = Math.floor(w / gridSize);
            const rows = Math.floor(h / gridSize);
            
            ctx.strokeStyle = '#0f172a';
            ctx.lineWidth = 0.5;
            
            for (let c = 0; c < cols; c++) {
                for (let r = 0; r < rows; r++) {
                    if (c === 8 && r === 6) {
                        ctx.fillStyle = `rgba(16, 185, 129, ${0.4 + Math.sin(frameCount * 0.15) * 0.3})`;
                    } else {
                        const seed = Math.sin(c * 12.3 + r * 8.9) * 1000;
                        const rand = Math.abs(seed - Math.floor(seed));
                        ctx.fillStyle = `rgba(16, 185, 129, ${rand * 0.05})`;
                    }
                    ctx.fillRect(c * gridSize, r * gridSize, gridSize - 1, gridSize - 1);
                    ctx.strokeRect(c * gridSize, r * gridSize, gridSize, gridSize);
                }
            }
            
            ctx.fillStyle = '#10b981';
            ctx.font = '11px "Fira Code"';
            ctx.textAlign = 'left';
            ctx.fillText('LSB PIXEL MATRIX', 12, h - 22);
            ctx.fillStyle = 'rgba(255, 255, 255, 0.4)';
            ctx.font = '9px "Fira Code"';
            ctx.fillText('Target LSB Pixel at 8,6', 12, h - 10);
        }
        else if (file.name === 'nested_archive.bmp') {
            ctx.fillStyle = '#080c14';
            ctx.fillRect(0, 0, w, h);
            
            const barW = w - 40;
            const barH = 20;
            const barY = h / 2 - 10;
            
            ctx.fillStyle = '#064e3b';
            ctx.fillRect(20, barY, barW * 0.65, barH);
            
            ctx.fillStyle = `rgba(245, 158, 11, ${0.6 + Math.sin(frameCount * 0.08) * 0.2})`;
            ctx.fillRect(20 + barW * 0.65, barY, barW * 0.35, barH);
            
            ctx.strokeStyle = '#1e293b';
            ctx.lineWidth = 1;
            ctx.strokeRect(20, barY, barW, barH);
            
            ctx.fillStyle = '#e2e8f0';
            ctx.font = '9px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('BMP IMAGE DATA BLOCK', 20 + (barW * 0.65) / 2, barY - 6);
            ctx.fillStyle = '#f59e0b';
            ctx.fillText('ZIP CARVE ZONE', 20 + (barW * 0.65) + (barW * 0.35) / 2, barY + barH + 12);
        }
        else if (file.name.endsWith('.txt')) {
            ctx.fillStyle = '#050a06';
            ctx.fillRect(0, 0, w, h);
            ctx.fillStyle = '#10b981';
            ctx.font = '10px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('[EXTRACTED PLAINTEXT RECORD]', w / 2, h / 2 - 12);
            ctx.fillStyle = '#94a3b8';
            ctx.fillText(`Virtual file unlocked.`, w / 2, h / 2 + 12);
        }
        else if (file.name.endsWith('.zip')) {
            ctx.fillStyle = '#1e1102';
            ctx.fillRect(0, 0, w, h);
            ctx.fillStyle = '#f59e0b';
            ctx.font = '10px "Fira Code"';
            ctx.textAlign = 'center';
            ctx.fillText('[CARVED ZIP ARCHIVE]', w / 2, h / 2 - 12);
            ctx.fillStyle = '#94a3b8';
            ctx.fillText(`Raw ZIP boundaries sliced.`, w / 2, h / 2 + 12);
        }

        frameCount++;
        animationFrameId = requestAnimationFrame(animate);
    }
    
    animate();
}

// Mouse LSB grid matrix target overlay
previewCanvas.addEventListener('mousemove', (e) => {
    if (selectedFile !== 'secret_pixel.png') return;
    
    const rect = previewCanvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    
    const gridSize = 12;
    const c = Math.floor(x / gridSize);
    const r = Math.floor(y / gridSize);
    
    if (c === 8 && r === 6) {
        drawFileVisual(fileSystem[selectedFile]);
        setTimeout(() => {
            ctx.fillStyle = 'rgba(8, 11, 17, 0.9)';
            ctx.strokeStyle = '#10b981';
            ctx.lineWidth = 1;
            ctx.fillRect(x + 8, y - 40, 160, 36);
            ctx.strokeRect(x + 8, y - 40, 160, 36);
            
            ctx.fillStyle = '#fff';
            ctx.font = '9px "Fira Code"';
            ctx.fillText(`Pixel Target: 8, 6`, x + 14, y - 28);
            ctx.fillStyle = '#f59e0b';
            ctx.fillText(`LSB: flag{lsb_pixel_hunting...}`, x + 14, y - 16);
        }, 1);
    }
});

// File type resolver helper
function detectFileType(file) {
    if (file.type && file.type !== 'application/octet-stream') {
        return file.type;
    }
    const ext = file.name.split('.').pop().toLowerCase();
    switch (ext) {
        case 'png': return 'image/png';
        case 'jpg':
        case 'jpeg': return 'image/jpeg';
        case 'bmp': return 'image/x-ms-bmp';
        case 'gif': return 'image/gif';
        case 'webp': return 'image/webp';
        case 'zip': return 'application/zip';
        case 'txt': return 'text/plain';
        default: return 'application/octet-stream';
    }
}

// Local File Ingestion Handler
function handleLocalFile(filepath) {
    if (!filepath || filepath.trim() === '') return;
    
    showToast('PROCESSING NODE', `Ingesting path ${filepath}...`, 'info');
    
    fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: filepath.trim() })
    })
    .then(res => res.json())
    .then(data => {
        if (data.error) throw new Error(data.error);
        
        const meta = data.metadata;
        const newFile = {
            name: meta.name,
            size: meta.size,
            type: 'Local File',
            status: meta.isCorrupt ? 'Corrupted Magic Bytes' : 'Local Target',
            isCorrupt: meta.isCorrupt,
            diagnostics: 'Ingested local file directly via Python backend.',
            detectedFlag: meta.detectedFlag,
            hasZipHeader: meta.hasZipHeader,
            hexHeader: meta.hexHeader,
            url: null,
            hexBody: meta.hexBody,
            rawFileObj: null,
            backendScan: data,
            localPath: filepath.trim()
        };

        // Inject file into filesystem
        fileSystem[meta.name] = newFile;
        selectFile(meta.name);
        showToast('ANALYSIS COMPLETE', `Backend tools finished scanning ${meta.name}.`, 'success');
    })
    .catch(err => {
        showToast('BACKEND ERROR', `Failed to execute Linux CLI tools: ${err.message}`, 'danger');
        console.error("Ingestion error:", err);
    });
}

// UI Event Bindings
browseBtn.addEventListener('click', () => {
    browseBtn.classList.add('animate-pulse');
    fetch('/api/browse', { method: 'POST' })
        .then(r => r.json())
        .then(data => {
            browseBtn.classList.remove('animate-pulse');
            if (data.error) throw new Error(data.error);
            if (data.filepath) {
                pathInput.value = data.filepath;
                handleLocalFile(data.filepath);
            }
        })
        .catch(err => {
            browseBtn.classList.remove('animate-pulse');
            showToast('BROWSE ERROR', err.message, 'danger');
        });
});

ingestBtn.addEventListener('click', () => {
    handleLocalFile(pathInput.value);
});

pathInput.addEventListener('keypress', (e) => {
    if (e.key === 'Enter') {
        handleLocalFile(pathInput.value);
    }
});

// Boot Application
function init() {
    renderFileList();
    selectFile('hidden_flag.jpg');
}

init();
