let authToken = null;
let currentRole = null;
let latestData = null;
let pollTimer = null;

// --- 1. AUTHENTICATION & API REQUESTS ---

document.getElementById('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const email = document.getElementById('loginEmail').value.trim();
    const password = document.getElementById('loginPassword').value;
    const errorBox = document.getElementById('loginError');

    const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ email, password })
    });

    if (!res.ok) {
        errorBox.classList.remove('hidden');
        return;
    }

    const session = await res.json();
    authToken = session.token;
    currentRole = session.role;
    errorBox.classList.add('hidden');
    enterDashboard();
});

document.getElementById('logoutBtn').addEventListener('click', async () => {
    await fetch('/api/auth/logout', { method: 'POST', headers: { 'x-auth-token': authToken } });
    clearInterval(pollTimer);
    authToken = null;
    currentRole = null;
    document.getElementById('loginPassword').value = '';
    document.getElementById('appView').classList.add('hidden');
    document.getElementById('loginView').classList.remove('hidden');
});

function enterDashboard() {
    document.getElementById('loginView').classList.add('hidden');
    document.getElementById('appView').classList.remove('hidden');
    document.getElementById('roleBadge').textContent = currentRole === 'admin' ? 'ADMIN // FULL ACCESS' : 'USER // READ-ONLY LOGS';

    const isAdmin = currentRole === 'admin';
    document.querySelectorAll('.admin-only').forEach((el) => el.classList.toggle('hidden', !isAdmin));

    if (isAdmin) {
        switchTab('sec-analytics');
    } else {
        document.querySelectorAll('.view-panel').forEach((p) => p.classList.add('hidden'));
        document.getElementById('sec-logs').classList.remove('hidden');
    }

    fetchTelemetry();
    pollTimer = setInterval(fetchTelemetry, 2000);
}

async function fetchTelemetry() {
    if (!authToken) return;
    const res = await fetch(`/api/siem/telemetry?t=${Date.now()}`, {
        headers: { 'x-auth-token': authToken }
    });
    latestData = await res.json();
    renderDashboard();
}

async function postAction(url, body = {}) {
    await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-auth-token': authToken },
        body: JSON.stringify(body)
    });
    fetchTelemetry();
}

const blockIP = (ip, reason = 'Blocked via SOC') => postAction('/api/soar/block-ip', { ip, reason });
const allowIP = (ip) => postAction('/api/soar/allow-ip', { ip });
const quarantineHost = (ip) => postAction('/api/soar/quarantine-host', { ip });
const releaseHost = (ip) => postAction('/api/soar/release-host', { ip });

// --- 2. NAVIGATION, KEYBOARD ACCESSIBILITY & FILTERS ---

const tabButtons = Array.from(document.querySelectorAll('.tab-btn'));

function switchTab(targetId, focusTab = false) {
    tabButtons.forEach((btn) => {
        const isActive = btn.dataset.target === targetId;
        btn.classList.toggle('active', isActive);
        btn.setAttribute('aria-selected', String(isActive));
        btn.setAttribute('tabindex', isActive ? '0' : '-1');
        if (isActive && focusTab) btn.focus();
    });
    document.querySelectorAll('.view-panel').forEach((p) => p.classList.toggle('hidden', p.id !== targetId));
}

function trackIPInLogs(ip) {
    document.getElementById('logIpFilter').value = ip;
    document.getElementById('logIpDirection').value = 'BOTH';
    switchTab('sec-logs', true);
    renderDashboard();
}

tabButtons.forEach((btn, idx) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.target));
    btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
            e.preventDefault();
            switchTab(tabButtons[(idx + 1) % tabButtons.length].dataset.target, true);
        } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
            e.preventDefault();
            switchTab(tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length].dataset.target, true);
        }
    });
});

document.getElementById('searchInput').addEventListener('input', renderDashboard);
document.getElementById('severityFilter').addEventListener('change', renderDashboard);
document.getElementById('logIpFilter').addEventListener('input', renderDashboard);
document.getElementById('logIpDirection').addEventListener('change', renderDashboard);
document.getElementById('resetBaselineBtn').addEventListener('click', () => postAction('/api/soar/reset-baseline'));

document.getElementById('clearLogIpBtn').addEventListener('click', () => {
    document.getElementById('logIpFilter').value = '';
    document.getElementById('logIpDirection').value = 'BOTH';
    renderDashboard();
});

document.getElementById('manualBlockBtn').addEventListener('click', () => {
    const ip = document.getElementById('manualIpInput').value.trim();
    const reason = document.getElementById('manualReasonInput').value.trim() || 'Manual firewall block';
    blockIP(ip, reason);
    document.getElementById('manualIpInput').value = '';
    document.getElementById('manualReasonInput').value = '';
});

document.getElementById('quarantineBtn').addEventListener('click', () => {
    const ip = document.getElementById('quarantineIpInput').value.trim();
    quarantineHost(ip);
    document.getElementById('quarantineIpInput').value = '';
});

// --- 3. GUI RENDERING FUNCTIONS ---

function renderDashboard() {
    if (!latestData) return;

    const { integrity } = latestData;
    const banner = document.getElementById('tamperBanner');
    if (integrity && integrity.tampered) {
        document.getElementById('tamperText').textContent =
            `INTEGRITY BREACH (${integrity.tamperTime.split('T')[1].slice(0, 8)} UTC): traffic.csv modified! Baseline: ${integrity.baselineHash.slice(0, 14)}... | Current: ${integrity.currentHash.slice(0, 14)}...`;
        banner.classList.remove('hidden');
    } else {
        banner.classList.add('hidden');
    }

    document.getElementById('kpiCursor').textContent = `Dataset: ${latestData.datasetSize.toLocaleString()} flows`;
    renderEventsTable(latestData.events);

    if (currentRole !== 'admin') return;

    const { stats, topAttackers, blockedIPs, quarantinedHosts, soarAuditLog, alerts } = latestData;
    document.getElementById('kpiEvents').textContent = stats.totalEvents.toLocaleString();
    document.getElementById('kpiDropped').textContent = stats.droppedEvents.toLocaleString();
    document.getElementById('kpiCritical').textContent = stats.criticalCount.toLocaleString();
    document.getElementById('kpiHigh').textContent = stats.highCount.toLocaleString();
    document.getElementById('kpiMedium').textContent = stats.mediumCount.toLocaleString();
    document.getElementById('tabAlertBadge').textContent = stats.totalAlerts.toLocaleString();
    document.getElementById('tabBlockBadge').textContent = blockedIPs.length;

    renderCategories(stats.attackCategories, stats.totalEvents);
    renderTopSources(topAttackers);
    renderProtocols(stats.protocols);
    renderAlertsTable(alerts);
    renderBlockedTable(blockedIPs);
    renderQuarantineAndAudit(quarantinedHosts, soarAuditLog);
}

function renderCategories(categories, total) {
    const sorted = Object.entries(categories).sort((a, b) => b[1] - a[1]).slice(0, 6);
    document.getElementById('categoryBars').innerHTML = sorted.map(([name, count]) => {
        const pct = ((count / total) * 100).toFixed(1);
        return `
            <div>
                <div class="bar-meta"><span>${name}</span><span>${count.toLocaleString()} (${pct}%)</span></div>
                <div class="bar-track"><div class="bar-fill ${name !== 'Normal' ? 'attack' : ''}" style="width: ${pct}%"></div></div>
            </div>`;
    }).join('');
}

function renderTopSources(sources) {
    document.getElementById('topSourcesList').innerHTML = sources.map((s) => `
        <div class="source-item">
            <div><strong>${s.ip}</strong> <span class="tag-attack" style="margin-left:8px;">${s.count} pkts</span></div>
            <div>
                <button class="btn-track btn-mini" aria-label="Track IP ${s.ip}" onclick="trackIPInLogs('${s.ip}')">Track</button>
                ${s.isBlocked
                    ? `<button class="btn-allow btn-mini" aria-label="Unblock IP ${s.ip}" onclick="allowIP('${s.ip}')">Unblock</button>`
                    : `<button class="btn-danger btn-mini" aria-label="Block IP ${s.ip}" onclick="blockIP('${s.ip}', 'Top malicious external talker')">Block IP</button>`}
            </div>
        </div>`).join('');
}

function renderProtocols(protocols) {
    const sorted = Object.entries(protocols).sort((a, b) => b[1] - a[1]).slice(0, 6);
    document.getElementById('protocolList').innerHTML = sorted.map(([proto, count]) => `
        <div class="proto-box"><strong>${proto}</strong><span>${count.toLocaleString()}</span></div>`).join('');
}

function renderAlertsTable(alerts) {
    const query = document.getElementById('searchInput').value.toLowerCase();
    const sevFilter = document.getElementById('severityFilter').value;

    const filtered = alerts.filter((a) =>
        (sevFilter === 'ALL' || a.severity === sevFilter) &&
        (a.srcIp.toLowerCase().includes(query) || a.dstIp.toLowerCase().includes(query) || a.ruleName.toLowerCase().includes(query) || a.service.toLowerCase().includes(query))
    );

    document.getElementById('alertsTableBody').innerHTML = filtered.map((a) => `
        <tr>
            <td>${a.timestamp.split('T')[1].slice(0, 8)}</td>
            <td><span class="sev-badge sev-${a.severity}">${a.severity}</span></td>
            <td>${a.ruleId}</td>
            <td>${a.mitre}</td>
            <td>${a.ruleName}</td>
            <td>${a.srcIp}</td>
            <td>${a.dstIp}:${a.dstPort}</td>
            <td>${a.service}</td>
            <td>${a.status}</td>
            <td>
                <button class="btn-track btn-mini" aria-label="Track ${a.srcIp}" onclick="trackIPInLogs('${a.srcIp}')">Track</button>
                <button class="btn-danger btn-mini" aria-label="Block ${a.srcIp}" onclick="blockIP('${a.srcIp}', '${a.ruleName}')">Block IP</button>
                <button class="btn-warn btn-mini" aria-label="Isolate host ${a.dstIp}" onclick="quarantineHost('${a.dstIp}')">Isolate</button>
            </td>
        </tr>`).join('');
}

function renderEventsTable(events) {
    const ipQuery = document.getElementById('logIpFilter').value.trim().toLowerCase();
    const dir = document.getElementById('logIpDirection').value;

    const filtered = events.filter((e) => {
        if (!ipQuery) return true;
        if (dir === 'SRC') return e.srcIp.toLowerCase().includes(ipQuery);
        if (dir === 'DST') return e.dstIp.toLowerCase().includes(ipQuery);
        return e.srcIp.toLowerCase().includes(ipQuery) || e.dstIp.toLowerCase().includes(ipQuery);
    });

    document.getElementById('eventsTableBody').innerHTML = filtered.slice(0, 50).map((e) => {
        const isDropped = e.firewallAction !== 'ALLOWED';
        return `
            <tr class="${isDropped ? 'row-dropped' : ''}">
                <td>${e.id}</td>
                <td>${e.timestamp.split('T')[1].slice(0, 8)}</td>
                <td>${e.srcIp}</td>
                <td>${e.dstIp}:${e.dstPort}</td>
                <td>${e.proto} / ${e.service}</td>
                <td>${e.sbytes} / ${e.dbytes}</td>
                <td>${e.rate}</td>
                <td class="${e.isAttack ? 'tag-attack' : 'tag-normal'}">${e.category}</td>
                <td class="${isDropped ? 'fw-dropped' : 'fw-allowed'}">${e.firewallAction}</td>
            </tr>`;
    }).join('');
}

function renderBlockedTable(blockedIPs) {
    document.getElementById('blockedTableBody').innerHTML = blockedIPs.map((b) => `
        <tr>
            <td class="tag-attack">${b.ip}</td>
            <td><strong>${b.droppedPackets}</strong></td>
            <td>${b.reason}</td>
            <td><button class="btn-allow btn-mini" aria-label="Allow ${b.ip}" onclick="allowIP('${b.ip}')">Allow</button></td>
        </tr>`).join('');
}

function renderQuarantineAndAudit(hosts, logs) {
    document.getElementById('quarantineChips').innerHTML = hosts.map((h) => `
        <span class="quarantine-chip">ISOLATED: ${h.ip} <button class="btn-mini" aria-label="Release ${h.ip}" onclick="releaseHost('${h.ip}')">Release</button></span>`).join('');

    document.getElementById('auditLogList').innerHTML = logs.map((l) => `
        <div class="audit-item"><strong>[${l.timestamp.split('T')[1].slice(0, 8)}] ${l.action}</strong> &rarr; ${l.target} (${l.details})</div>`).join('');
}