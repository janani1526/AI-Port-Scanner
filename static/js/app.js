// --- THEME MANAGEMENT (Run independently) ---
const initTheme = () => {
    const savedTheme = localStorage.getItem('theme') || 'dark';
    if (savedTheme === 'light') {
        document.body.classList.add('light-mode');
        updateToggleIcon('light');
    }
};

const toggleTheme = () => {
    const isLight = document.body.classList.toggle('light-mode');
    const theme = isLight ? 'light' : 'dark';
    localStorage.setItem('theme', theme);
    updateToggleIcon(theme);
};

const updateToggleIcon = (theme) => {
    const icon = document.querySelector('.theme-toggle i');
    if (icon) {
        icon.className = theme === 'light' ? 'fas fa-sun' : 'fas fa-moon';
    }
};

// Initialize theme immediately to prevent flashing
initTheme();

// --- PAGE EVENT LISTENERS ---
document.addEventListener('DOMContentLoaded', () => {
    // 0. Handle Splash Screen
    const splashScreen = document.getElementById('splash-screen');
    if (splashScreen) {
        setTimeout(() => {
            splashScreen.classList.add('fade-out');
        }, 2500); // 2.5 seconds match the loading bar animation
    }

    // 1. Setup Theme Toggle Click
    const themeBtn = document.querySelector('.theme-toggle');
    if (themeBtn) {
        themeBtn.onclick = toggleTheme;
    }

    // 2. Setup Scanner Logic (Only if elements exist)
    const scanBtn = document.getElementById('scanBtn');
    const scanType = document.getElementById('scanType');
    const portRangeGroup = document.getElementById('portRangeGroup');
    const feedList = document.getElementById('feedList');
    const loadingPanel = document.getElementById('loading');
    const currentScanningIP = document.getElementById('currentScanningIP');

    if (scanType && portRangeGroup) {
        scanType.addEventListener('change', () => {
            if (scanType.value === 'deep') {
                portRangeGroup.classList.remove('hidden');
            } else {
                portRangeGroup.classList.add('hidden');
            }
        });
    }

    // Initialize Socket.IO only if 'io' is defined and we are on a page with a feedList
    if (typeof io !== 'undefined' && feedList) {
        try {
            const socket = io();
            socket.on('port_found', (data) => {
                const placeholder = feedList.querySelector('.placeholder-feed');
                if (placeholder) placeholder.remove();

                const p = document.createElement('p');
                p.innerHTML = `<i class="fas fa-check-circle" style="color: var(--accent-green);"></i> [DISCOVERED] Port ${data.port}: ${data.service}`;
                feedList.appendChild(p);
                feedList.scrollTop = feedList.scrollHeight;
            });
        } catch (e) {
            console.warn("Socket.IO connection skipped or failed.");
        }
    }

    // Handle Scan Submission
    if (scanBtn) {
        scanBtn.addEventListener('click', async () => {
            const ip = document.getElementById('targetIP').value;
            const startPort = document.getElementById('startPort') ? document.getElementById('startPort').value : 1;
            const endPort = document.getElementById('endPort') ? document.getElementById('endPort').value : 1024;
            const type = scanType ? scanType.value : 'quick';

            if (!ip) {
                alert("Please enter a target IP address.");
                return;
            }

            // UI State for loading
            if (loadingPanel) loadingPanel.classList.remove('hidden');
            if (currentScanningIP) currentScanningIP.innerText = ip;
            if (feedList) feedList.innerHTML = '<p class="placeholder-feed"><i class="fas fa-spinner fa-spin"></i> INITIALIZING AI ENGINE...</p>';
            scanBtn.disabled = true;

            try {
                const response = await fetch('/scan', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ 
                        ip, 
                        scan_type: type,
                        start_port: startPort, 
                        end_port: endPort 
                    })
                });

                const data = await response.json();

                if (data.status === 'success') {
                    window.location.href = '/results';
                } else {
                    alert(data.message || "Scan failed.");
                    if (loadingPanel) loadingPanel.classList.add('hidden');
                }
            } catch (error) {
                console.error("Scan Error:", error);
                alert("An error occurred during scanning. Check the console for details.");
                if (loadingPanel) loadingPanel.classList.add('hidden');
            } finally {
                scanBtn.disabled = false;
            }
        });
    }
});
