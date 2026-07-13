// ===== GLOBAL STATE =====
let fileSystem = {};
let selectedFile = null;
let animationFrameId = null;

// ===== DOM REFS =====
const fileListContainer  = document.getElementById('file-list');
const toastContainer     = document.getElementById('toast-container');
const detailName         = document.getElementById('detail-name');
const detailSize         = document.getElementById('detail-size');
const detailMime         = document.getElementById('detail-mime');
const detailStatus       = document.getElementById('detail-status');
const detailDiagnostics  = document.getElementById('detail-diagnostics');
const hexEditorControls  = document.getElementById('hex-editor-controls');
const hexPresetSelect    = document.getElementById('hex-preset-select');
const hexPatchBtn        = document.getElementById('hex-patch-btn');
const hexGridOutput      = document.getElementById('hex-grid-output');
const previewCanvas      = document.getElementById('preview-canvas');
const ctx                = previewCanvas.getContext('2d');
const pathInput          = document.getElementById('file-path-input');
const browseBtn          = document.getElementById('browse-local-btn');
const ingestBtn          = document.getElementById('ingest-path-btn');

const toolOutputs = {
    file:     document.getElementById('tool-file-output'),
    exiftool: document.getElementById('tool-exiftool-output'),
    strings:  document.getElementById('tool-strings-output'),
    zsteg:    document.getElementById('tool-zsteg-output'),
    binwalk:  document.getElementById('tool-binwalk-output'),
    foremost: document.getElementById('tool-foremost-output'),
    steghide: document.getElementById('tool-steghide-output'),
    xxd:      document.getElementById('tool-xxd-output')
};

const toolCmds = {
    file:     document.getElementById('tool-file-cmd'),
    exiftool: document.getElementById('tool-exiftool-cmd'),
    strings:  document.getElementById('tool-strings-cmd'),
    zsteg:    document.getElementById('tool-zsteg-cmd'),
    binwalk:  document.getElementById('tool-binwalk-cmd'),
    foremost: document.getElementById('tool-foremost-cmd'),
    steghide: document.getElementById('tool-steghide-cmd'),
    xxd:      document.getElementById('tool-xxd-cmd')
};

const stegseekOutput         = document.getElementById('tool-stegseek-output');
const stegseekToolSelect     = document.getElementById('stegseek-tool-select');
const stegseekWordlistSelect = document.getElementById('stegseek-wordlist-select');
const steghideUnlockContainer= document.getElementById('steghide-unlock-container');
const steghidePassInput      = document.getElementById('steghide-passphrase-input');
const steghideSubmitBtn      = document.getElementById('steghide-submit-passphrase');
const steghideCrackBtn       = document.getElementById('steghide-crack-btn');
const steghideCrackProgress  = document.getElementById('steghide-crack-progress-container');
const crackBar               = document.getElementById('crack-bar');
const crackMetrics           = document.getElementById('crack-metrics');
const crackTitle             = document.getElementById('crack-title');
const binwalkDownloads       = document.getElementById('binwalk-download-list');
const foremostDownloads      = document.getElementById('foremost-download-list');

// Hex modal
const hexModalOverlay  = document.getElementById('hex-modal-overlay');
const hexModalOpenBtn  = document.getElementById('hex-modal-open-btn');
const hexModalClose    = document.getElementById('hex-modal-close');
const hexModalCancel   = document.getElementById('modal-cancel-btn');
const hexModalApply    = document.getElementById('modal-apply-btn');
const modalOffset      = document.getElementById('modal-offset');
const modalHexValues   = document.getElementById('modal-hex-values');
const modalByteGrid    = document.getElementById('modal-byte-grid');

// ===== TOAST =====
function showToast(title, desc, type = 'success') {
    const t = document.createElement('div');
    t.className = `toast toast-${type}`;
    t.innerHTML = `<div class="toast-content"><div class="toast-title">${title}</div><div class="toast-desc">${desc}</div></div><div class="toast-close">&times;</div>`;
    toastContainer.appendChild(t);
    t.querySelector('.toast-close').addEventListener('click', () => { t.style.animation = 'toast-out 0.2s forwards'; setTimeout(() => t.remove(), 200); });
    setTimeout(() => { if (t.parentNode) { t.style.animation = 'toast-out 0.3s forwards'; setTimeout(() => t.remove(), 300); } }, 6000);
}

function escapeHtml(s) {
    if (!s) return '';
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ===== FILE LIST =====
function renderFileList() {
    if (!fileListContainer) return;
    fileListContainer.innerHTML = '';
    Object.keys(fileSystem).forEach(fn => {
        const li = document.createElement('li');
        li.className = 'file-item' + (fn === selectedFile ? ' active' : '');
        li.textContent = fn;
        li.addEventListener('click', () => selectFile(fn));
        fileListContainer.appendChild(li);
    });
}

// ===== SELECT FILE =====
function selectFile(filename) {
    if (!fileSystem[filename]) return;
    selectedFile = filename;
    renderFileList();

    const file = fileSystem[filename];
    detailName.textContent = file.name;
    detailSize.textContent = `${(file.size / 1024).toFixed(2)} KiB (${file.size} bytes)`;
    detailMime.textContent = file.type || 'application/octet-stream';

    if (file.isCorrupt) {
        detailStatus.innerHTML = '<span class="badge-corrupt">CORRUPT SIGNATURE</span>';
    } else {
        detailStatus.innerHTML = '<span class="badge-ok">CLEAN</span>';
    }
    detailDiagnostics.textContent = file.diagnostics || 'Ingested from local path.';

    hexEditorControls.style.display = 'flex';
    drawFileVisual(file);
    renderHexEditor(filename);
    populateToolOutputs(file);
}

// ===== POPULATE TOOL OUTPUTS =====
function populateToolOutputs(file) {
    const s = file.backendScan;
    if (!s) return;

    steghideUnlockContainer.classList.add('hidden');
    steghideCrackProgress.classList.add('hidden');

    const plain = ['file','exiftool','strings','zsteg','binwalk','foremost','xxd'];
    plain.forEach(key => {
        const el = toolOutputs[key];
        if (!el) return;
        const txt = s[key] || '';
        if (txt) {
            el.textContent = txt;
        } else {
            el.innerHTML = '<span class="placeholder-text">No output.</span>';
        }
        if (toolCmds[key]) toolCmds[key].textContent = `${key} ${file.name}`;
    });

    // Steghide info
    const shTxt = s.steghide || '';
    toolOutputs.steghide.textContent = shTxt;
    if (toolCmds.steghide) toolCmds.steghide.textContent = `steghide info -f ${file.name}`;

    // Show unlock panel if passphrase is required
    if (shTxt.toLowerCase().includes('passphrase') || shTxt.toLowerCase().includes('encrypted')) {
        steghideUnlockContainer.classList.remove('hidden');
    }

    // Stegseek box — show prompt
    if (stegseekOutput) {
        stegseekOutput.innerHTML = '<span class="placeholder-text">Click "Launch Attack" to start dictionary crack with stegseek…</span>';
    }

    // Binwalk download buttons
    renderDownloadList(binwalkDownloads, s.binwalk_extracted || []);
    // Foremost download buttons
    renderDownloadList(foremostDownloads, s.foremost_extracted || []);
}

function renderDownloadList(container, files) {
    if (!container) return;
    if (!files || files.length === 0) {
        container.classList.add('hidden');
        return;
    }
    container.classList.remove('hidden');
    container.innerHTML = `<div class="download-list-title">📦 ${files.length} carved file(s) found — click to download</div>`;
    files.forEach(fp => {
        const name = fp.split('/').pop();
        const row = document.createElement('div');
        row.className = 'download-item';
        row.innerHTML = `<span class="download-item-name">${escapeHtml(name)}</span><button class="btn-download">↓ Download</button>`;
        row.querySelector('button').addEventListener('click', () => downloadCarvedFile(fp));
        container.appendChild(row);
    });
}

function downloadCarvedFile(fp) {
    fetch('/api/download_carved', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: fp })
    }).then(r => {
        if (!r.ok) throw new Error('Download failed');
        return r.blob();
    }).then(blob => {
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = fp.split('/').pop();
        a.click();
        URL.revokeObjectURL(url);
    }).catch(err => showToast('DOWNLOAD ERROR', err.message, 'danger'));
}

// ===== HEX EDITOR =====
function renderHexEditor(filename) {
    const file = fileSystem[filename];
    if (!file || !file.hexHeader) { hexGridOutput.innerHTML = '<span class="hex-placeholder">No hex data.</span>'; return; }

    const bytes = file.hexBody || file.hexHeader;
    let html = '';
    const rowLen = 16;
    const maxRows = 16; // show 256 bytes max
    const total = Math.min(bytes.length, rowLen * maxRows);

    for (let row = 0; row < total; row += rowLen) {
        const offset = row.toString(16).toUpperCase().padStart(8, '0');
        let hexPart = '';
        let ascPart = '';

        for (let col = 0; col < rowLen; col++) {
            const idx = row + col;
            if (idx >= total) { hexPart += '   '; ascPart += ' '; continue; }
            const val = bytes[idx];
            const hex = val.toString(16).toUpperCase().padStart(2, '0');
            let cls = 'hex-byte';
            if (file.isCorrupt && row === 0 && col < 4) cls += ' hex-bad';
            hexPart += `<span class="${cls}" data-index="${idx}">${hex}</span> `;
            if (col === 7) hexPart += ' ';
            ascPart += (val >= 32 && val <= 126) ? escapeHtml(String.fromCharCode(val)) : '.';
        }

        html += `<span class="hex-offset">${offset}: </span>${hexPart} <span class="hex-ascii-cell">${ascPart}</span>\n`;
    }

    hexGridOutput.innerHTML = html;

    // Single double-click → open modal pre-filled at that offset
    hexGridOutput.querySelectorAll('.hex-byte').forEach(cell => {
        cell.addEventListener('dblclick', () => {
            const idx = parseInt(cell.getAttribute('data-index'));
            modalOffset.value = idx;
            modalHexValues.value = cell.textContent.trim();
            buildModalByteGrid(modalHexValues.value);
            hexModalOverlay.classList.remove('hidden');
        });
    });
}

// ===== HEX MODAL =====
function buildModalByteGrid(valStr) {
    const parts = valStr.trim().split(/\s+/).filter(Boolean).slice(0, 16);
    modalByteGrid.innerHTML = '';
    parts.forEach((v, i) => {
        const inp = document.createElement('input');
        inp.type = 'text';
        inp.maxLength = 2;
        inp.className = 'modal-byte-cell';
        inp.value = v.toUpperCase();
        inp.dataset.pos = i;
        validateByte(inp);
        inp.addEventListener('input', () => {
            validateByte(inp);
            // Auto-advance to next cell
            if (inp.value.length === 2) {
                const next = modalByteGrid.children[i + 1];
                if (next) next.focus();
            }
        });
        modalByteGrid.appendChild(inp);
    });
}

function validateByte(inp) {
    const ok = /^[0-9A-Fa-f]{1,2}$/.test(inp.value);
    inp.classList.toggle('byte-valid', ok && inp.value.length === 2);
    inp.classList.toggle('byte-invalid', !ok && inp.value.length > 0);
}

modalHexValues.addEventListener('input', () => buildModalByteGrid(modalHexValues.value));

function openModal() {
    if (!selectedFile || !fileSystem[selectedFile]) { showToast('ERROR', 'Ingest a file first.', 'danger'); return; }
    modalOffset.value = 0;
    modalHexValues.value = '';
    modalByteGrid.innerHTML = '';
    hexModalOverlay.classList.remove('hidden');
}

function closeModal() { hexModalOverlay.classList.add('hidden'); }

hexModalOpenBtn.addEventListener('click', openModal);
hexModalClose.addEventListener('click', closeModal);
hexModalCancel.addEventListener('click', closeModal);
hexModalOverlay.addEventListener('click', e => { if (e.target === hexModalOverlay) closeModal(); });

hexModalApply.addEventListener('click', () => {
    const cells = [...modalByteGrid.querySelectorAll('.modal-byte-cell')];
    const byteVals = cells.map(c => c.value.trim().toUpperCase()).filter(v => /^[0-9A-Fa-f]{2}$/.test(v));
    if (byteVals.length === 0) { showToast('INVALID', 'Enter at least one valid hex byte (e.g. FF).', 'warning'); return; }

    const offset = parseInt(modalOffset.value) || 0;
    const filePath = fileSystem[selectedFile]?.localPath;
    if (!filePath) { showToast('ERROR', 'No local file path.', 'danger'); return; }

    closeModal();
    showToast('PATCHING', `Writing ${byteVals.length} bytes at offset ${offset}…`, 'info');

    fetch('/api/patch_hex', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: filePath, offset, bytes: byteVals.map(v => parseInt(v, 16)) })
    }).then(r => r.json()).then(data => {
        if (data.error) throw new Error(data.error);
        showToast('PATCHED', `Saved as: ${data.filepath.split('/').pop()}`, 'success');
        handleLocalFile(data.filepath);
    }).catch(err => showToast('PATCH ERROR', err.message, 'danger'));
});

// ===== PRESET PATCH BUTTON =====
hexPatchBtn.addEventListener('click', () => {
    const fp = fileSystem[selectedFile]?.localPath;
    if (!fp) { showToast('ERROR', 'No file loaded.', 'danger'); return; }
    const preset = hexPresetSelect.value;
    hexPatchBtn.disabled = true;
    fetch('/api/patch_hex', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: fp, preset })
    }).then(r => r.json()).then(data => {
        hexPatchBtn.disabled = false;
        if (data.error) throw new Error(data.error);
        showToast('PATCH APPLIED', `Extension renamed → ${data.filepath.split('/').pop()}`, 'success');
        handleLocalFile(data.filepath);
    }).catch(err => { hexPatchBtn.disabled = false; showToast('PATCH ERROR', err.message, 'danger'); });
});

// ===== STEGHIDE MANUAL DECRYPT =====
steghideSubmitBtn.addEventListener('click', () => {
    const pass = steghidePassInput.value.trim();
    steghidePassInput.value = '';
    const fp = fileSystem[selectedFile]?.localPath;
    if (!fp) { showToast('ERROR', 'No file loaded.', 'danger'); return; }

    toolOutputs.steghide.textContent = '// Sending passphrase to backend…';
    fetch('/api/steghide', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: fp, password: pass, dictionary: false })
    }).then(r => r.json()).then(data => {
        if (data.error) throw new Error(data.error);
        let out = data.output || '';
        if (data.extracted) {
            out += '\n\n── EXTRACTED PAYLOAD ──\n' + data.extracted;
            showToast('DECRYPTED ✓', 'Steghide payload extracted!', 'success');
        } else {
            showToast('FAILED', 'Incorrect passphrase.', 'error');
        }
        toolOutputs.steghide.textContent = out;
    }).catch(err => { toolOutputs.steghide.textContent = err.message; showToast('ERROR', err.message, 'danger'); });
});

// ===== STEGSEEK DICTIONARY ATTACK =====
steghideCrackBtn.addEventListener('click', () => {
    const fp = fileSystem[selectedFile]?.localPath;
    if (!fp) { showToast('ERROR', 'No file loaded.', 'danger'); return; }

    const tool = stegseekToolSelect ? stegseekToolSelect.value : 'stegseek';
    const wordlist = stegseekWordlistSelect ? stegseekWordlistSelect.value : '/usr/share/wordlists/rockyou.txt';

    steghideCrackProgress.classList.remove('hidden');
    if (stegseekOutput) stegseekOutput.textContent = `// ${tool} dictionary attack running using ${wordlist.split('/').pop()}…`;
    crackBar.style.width = '0%';

    let pct = 0;
    const iv = setInterval(() => {
        pct = Math.min(pct + 1.5, 94);
        crackBar.style.width = pct + '%';
        const rateStr = tool === 'stegseek' ? '~43,500 p/s' : '~120 p/s';
        crackMetrics.textContent = `Rate: ${rateStr} · Progress: ${pct.toFixed(0)}%`;
    }, 150);

    fetch('/api/steghide', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: fp, dictionary: true, tool: tool, wordlist: wordlist })
    }).then(r => r.json()).then(data => {
        clearInterval(iv);
        crackBar.style.width = '100%';
        setTimeout(() => steghideCrackProgress.classList.add('hidden'), 800);

        if (data.error) {
            showToast('CRACK ERROR', data.error, 'danger');
            if (stegseekOutput) stegseekOutput.textContent = data.error;
            return;
        }

        let out = data.output || '';
        if (data.passphrase) {
            out = `🔑 FOUND PASSPHRASE: "${data.passphrase}"\n\n` + out;
            if (data.extracted) {
                out += '\n\n── EXTRACTED PAYLOAD ──\n' + data.extracted;
            }
            showToast('CRACKED ✓', `Passphrase found: "${data.passphrase}"`, 'success');
        } else {
            showToast('NO MATCH', 'Attack finished: no password found.', 'warning');
        }
        if (stegseekOutput) stegseekOutput.textContent = out;
    }).catch(err => {
        clearInterval(iv);
        steghideCrackProgress.classList.add('hidden');
        showToast('ERROR', err.message, 'danger');
    });
});

// ===== CANVAS PREVIEW =====
function drawFileVisual(file) {
    if (animationFrameId) { cancelAnimationFrame(animationFrameId); animationFrameId = null; }
    const w = previewCanvas.width  = previewCanvas.parentElement.clientWidth  || 360;
    const h = previewCanvas.height = previewCanvas.parentElement.clientHeight || 200;
    ctx.clearRect(0, 0, w, h);

    if (file.isCorrupt) {
        ctx.fillStyle = '#FFF1F2'; ctx.fillRect(0, 0, w, h);
        ctx.fillStyle = '#B91C1C'; ctx.font = 'bold 14px Inter'; ctx.textAlign = 'center';
        ctx.fillText('⚠ CORRUPT MAGIC BYTES', w/2, h/2 - 12);
        ctx.fillStyle = '#6B7280'; ctx.font = '12px JetBrains Mono';
        const header = (file.hexHeader || []).slice(0, 4).map(b => b.toString(16).toUpperCase().padStart(2,'0')).join(' ');
        ctx.fillText(`Header: ${header}`, w/2, h/2 + 14);
    } else {
        ctx.fillStyle = '#F0FDF4'; ctx.fillRect(0, 0, w, h);
        ctx.fillStyle = '#166534'; ctx.font = 'bold 13px Inter'; ctx.textAlign = 'center';
        ctx.fillText('✓ Valid File Signature', w/2, h/2 - 10);
        ctx.fillStyle = '#6B7280'; ctx.font = '11px JetBrains Mono';
        const header = (file.hexHeader || []).slice(0, 8).map(b => b.toString(16).toUpperCase().padStart(2,'0')).join(' ');
        ctx.fillText(header, w/2, h/2 + 14);
        if (file.detectedFlag) { ctx.fillStyle = '#B45309'; ctx.fillText(`🚩 ${file.detectedFlag}`, w/2, h/2 + 34); }
    }
}

// ===== INGEST / BROWSE =====
function handleLocalFile(filepath) {
    if (!filepath || !filepath.trim()) return;
    showToast('INGESTING', `Scanning: ${filepath.split('/').pop()}`, 'info');

    // Reset outputs
    Object.values(toolOutputs).forEach(el => { if (el) el.innerHTML = '<span class="placeholder-text">// Scanning…</span>'; });
    if (stegseekOutput) stegseekOutput.innerHTML = '<span class="placeholder-text">// Waiting…</span>';
    binwalkDownloads?.classList.add('hidden');
    foremostDownloads?.classList.add('hidden');

    fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ filepath: filepath.trim() })
    }).then(r => r.json()).then(data => {
        if (data.error) throw new Error(data.error);
        const meta = data.metadata;
        const key = meta.name;
        fileSystem[key] = {
            name: meta.name, size: meta.size,
            type: 'Local File', status: meta.isCorrupt ? 'Corrupt' : 'Clean',
            isCorrupt: meta.isCorrupt, diagnostics: 'Ingested via Python backend.',
            detectedFlag: meta.detectedFlag, hasZipHeader: meta.hasZipHeader,
            hexHeader: meta.hexHeader, hexBody: meta.hexBody,
            url: null, rawFileObj: null, backendScan: data, localPath: filepath.trim()
        };
        renderFileList();
        selectFile(key);
        showToast('SCAN COMPLETE', `${meta.name} analysed successfully.`, 'success');
    }).catch(err => { showToast('BACKEND ERROR', err.message, 'danger'); console.error(err); });
}

browseBtn.addEventListener('click', () => {
    browseBtn.disabled = true;
    fetch('/api/browse', { method: 'POST' })
        .then(r => r.json())
        .then(data => { browseBtn.disabled = false; if (data.error) throw new Error(data.error); if (data.filepath) { pathInput.value = data.filepath; handleLocalFile(data.filepath); } })
        .catch(err => { browseBtn.disabled = false; showToast('BROWSE ERROR', err.message, 'danger'); });
});

ingestBtn.addEventListener('click', () => handleLocalFile(pathInput.value));
pathInput.addEventListener('keypress', e => { if (e.key === 'Enter') handleLocalFile(pathInput.value); });
