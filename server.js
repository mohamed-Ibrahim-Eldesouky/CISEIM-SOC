const express = require('express');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const csv = require('csv-parser');

const app = express();
const PORT = 3000;
const CSV_PATH = path.join(__dirname, 'traffic.csv');

app.use(express.json());
app.use(express.static(path.join(__dirname, 'public'), { etag: false, maxAge: 0 }));

const sha256 = (data) => crypto.createHash('sha256').update
(data).digest('hex');
async function getCsvHash() {
    for (let attempt = 0; ; attempt++) {
        try {
            return sha256(await fs.promises.readFile(CSV_PATH));
        } catch (error) {
            if (error.code !== 'EBUSY' || attempt >= 2) throw error;
            await new Promise((resolve) => setTimeout(resolve, 50 * (attempt + 1)));
        }
    }
}

// 1. البصمة الأصلية للملف وقت التشغيل
let baselineHash;
let currentHash;
let tampered = false;
let tamperTime = null;

// 2. مراقبة الملف كل ثانيتين تلقائياً
function startFileIntegrityMonitor() {
    let checkInProgress = false;
    fs.watchFile(CSV_PATH, { interval: 2000 }, async () => {
        if (checkInProgress) return;
        checkInProgress = true;
        try {
            const latestHash = await getCsvHash();
            if (latestHash === currentHash) return;

            currentHash = latestHash;
            if (latestHash === baselineHash) return;

            tampered = true;
            tamperTime = new Date().toISOString();
            alerts.unshift({
                alertId: `FIM-${Date.now()}`,
                timestamp: tamperTime,
                ruleId: 'FIM-999',
                ruleName: 'CSV DATA TAMPERING DETECTED (SHA-256 Hash Mismatch)',
                severity: 'CRITICAL',
                mitre: 'T1565',
                srcIp: 'LOCAL-FILE',
                dstIp: 'traffic.csv',
                dstPort: 0,
                service: 'INTEGRITY',
                status: 'OPEN'
            });
            stats.totalAlerts++;
            stats.criticalCount++;
            logSoarAction('FILE_TAMPER', 'traffic.csv', `${baselineHash.slice(0, 12)}... -> ${latestHash.slice(0, 12)}...`);
        } catch (error) {
            console.error('[CISEIM SOC] Failed to read traffic.csv during integrity check:', error);
        } finally {
            checkInProgress = false;
        }
    });
}

const USERS = {
    user: {
        email: 'user',
        passwordHash: '04f8996da763b7a969b1028ee3007569eaf3a635486ddab211d512c85b9df8fb',
        role: 'user'
    },
    admin: {
        email: 'admin',
        passwordHash: '8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918',
        role: 'admin'
    }
};

const activeSessions = new Map();

let attackFlows = [];
let normalFlows = [];
let eventStream = [];
let alerts = [];
let soarAuditLog = [];
let attackCursor = 0;
let normalCursor = 0;
let eventCounter = 100000;

const blockedIPs = new Map();
const quarantinedHosts = new Map();

const stats = {
    totalEvents: 0,
    droppedEvents: 0,
    totalAlerts: 0,
    criticalCount: 0,
    highCount: 0,
    mediumCount: 0,
    protocols: {},
    attackCategories: {},
    topSources: {}
};

const EXTERNAL_IPS = [
    '185.220.101.4', '185.220.102.88', '45.155.205.91', '91.240.118.172',
    '193.32.162.15', '89.248.165.44', '194.26.135.72', '103.75.201.19',
    '178.128.83.165', '212.70.149.68', '45.95.147.22', '185.156.73.54',
    '92.63.197.48', '141.98.11.90', '5.188.206.14', '195.54.160.149'
];

const INTERNAL_IPS = [
    '10.10.1.10', '10.10.1.15', '10.10.1.22', '10.10.1.50',
    '10.10.2.8', '10.10.2.19', '10.10.2.44', '10.10.3.12'
];

function logSoarAction(action, target, details) {
    soarAuditLog.unshift({ timestamp: new Date().
        toISOString(), action, target, details });
    if (soarAuditLog.length > 80) 
        soarAuditLog.pop();
}

function cleanKeys(raw) {
    const row = {};
    for (const [k, v] of Object.entries(raw)) row[k.trim().toLowerCase()] = String(v).trim();
    return row;
}

function normalizeRecord(raw, index) {
    const row = cleanKeys(raw);
    const proto = (row.proto || 'tcp').toUpperCase();
    const service = row.service && row.service !== '-' ? row.service.toUpperCase() : 'HTTP';
    const state = (row.state || 'FIN').toUpperCase();
    const sbytes = parseInt(row.sbytes, 10) || 0;
    const dbytes = parseInt(row.dbytes, 10) || 0;
    const spkts = parseInt(row.spkts, 10) || 1;
    const rate = parseFloat(row.rate) || 0;

    let category = row.attack_cat && row.attack_cat !== '-' ? row.attack_cat : '';
    if (!category || category.toLowerCase() === 'normal') {
        if (row.label !== '1') category = 'Normal';
        else if (rate > 55000 || spkts > 50) category = 'DoS';
        else if (sbytes > 60000 && dbytes < 2000) category = 'Exploits';
        else if (state === 'REQ' || dbytes === 0) category = 'Reconnaissance';
        else category = 'Generic';
    }

    const isAttack = category !== 'Normal';
    const isExternal = isAttack || (index % 100 < 40);
    const ports = { HTTP: 80, DNS: 53, SSH: 22, SMTP: 25, FTP: 21 };

    return {
        id: `EVT-${eventCounter++}`,
        timestamp: new Date().toISOString(),
        srcIp: row.srcip || (isExternal ? EXTERNAL_IPS[(index + sbytes) % EXTERNAL_IPS.length] : INTERNAL_IPS[index % INTERNAL_IPS.length]),
        dstIp: row.dstip || INTERNAL_IPS[(index + dbytes) % INTERNAL_IPS.length],
        dstPort: row.dsport || ports[service] || ((index % 1024) + 1),
        proto,
        service,
        sbytes,
        dbytes,
        spkts,
        rate: Number(rate.toFixed(2)),
        category,
        isAttack,
        isExternal,
        firewallAction: 'ALLOWED'
    };
}

function evaluateCorrelationRules(event) {
    if (!event.isAttack) return;

    const cat = event.category.toLowerCase();
    let rule = { ruleId: 'SIEM-600', ruleName: `Anomalous Signature (${event.category})`, severity: 'MEDIUM', mitre: 'T1071' };

    if (cat.includes('shellcode') || cat.includes('backdoor') || cat.includes('worm') || (cat.includes('exploit') && event.sbytes > 25000)) {
        rule = { ruleId: 'SIEM-101', ruleName: `Critical Intrusion (${event.category})`, severity: 'CRITICAL', mitre: 'T1190' };
    } else if (cat.includes('exploit')) {
        rule = { ruleId: 'SIEM-102', ruleName: `Exploit Attempt (${event.category})`, severity: 'HIGH', mitre: 'T1190' };
    } else if (cat.includes('dos') || (event.rate > 25000 && event.spkts > 15)) {
        rule = { ruleId: 'SIEM-204', ruleName: 'Volumetric DoS Flood', severity: 'HIGH', mitre: 'T1498' };
    } else if (cat.includes('recon') || cat.includes('analysis')) {
        rule = { ruleId: 'SIEM-309', ruleName: 'External IP Reconnaissance', severity: 'MEDIUM', mitre: 'T1046' };
    } else if (cat.includes('fuzzer') || cat.includes('generic')) {
        rule = { ruleId: 'SIEM-412', ruleName: `Protocol Fuzzing (${event.category})`, severity: 'MEDIUM', mitre: 'T1499' };
    }

    alerts.unshift({
        alertId: `ALT-${Date.now()}-${Math.floor(Math.random() * 9000 + 1000)}`,
        timestamp: event.timestamp,
        ...rule,
        srcIp: event.srcIp,
        dstIp: event.dstIp,
        dstPort: event.dstPort,
        service: event.service,
        status: 'OPEN'
    });
    if (alerts.length > 350) alerts.pop();

    stats.totalAlerts++;
    if (rule.severity === 'CRITICAL') stats.criticalCount++;
    else if (rule.severity === 'HIGH') stats.highCount++;
    else stats.mediumCount++;
}

function processEvent(event) {
    stats.totalEvents++;
    stats.protocols[event.proto] = (stats.protocols[event.proto] || 0) + 1;

    if (blockedIPs.has(event.srcIp)) {
        event.firewallAction = 'DROPPED (BLOCKED)';
        stats.droppedEvents++;
        blockedIPs.get(event.srcIp).droppedPackets++;
    } else if (quarantinedHosts.has(event.dstIp) || quarantinedHosts.has(event.srcIp)) {
        event.firewallAction = 'ISOLATED (QUARANTINED)';
        stats.droppedEvents++;
    } else {
        stats.attackCategories[event.category] = (stats.attackCategories[event.category] || 0) + 1;
        if (event.isAttack || event.isExternal) stats.topSources[event.srcIp] = (stats.topSources[event.srcIp] || 0) + 1;
        evaluateCorrelationRules(event);
    }

    eventStream.unshift(event);
    if (eventStream.length > 400) eventStream.pop();
}

function ingestBatch(size = 10) {
    for (let i = 0; i < size; i++) {
        const useAttack = Math.random() < 0.45 && attackFlows.length > 0;
        const row = useAttack
            ? attackFlows[attackCursor++ % attackFlows.length]
            : normalFlows[normalCursor++ % normalFlows.length];
        processEvent(normalizeRecord(row, eventCounter));
    }
}

fs.createReadStream(CSV_PATH)
    .pipe(csv())
    .on('data', (raw) => {
        const row = cleanKeys(raw);
        const isAtk = row.label === '1' || (row.attack_cat && row.attack_cat !== '-' && row.attack_cat.toLowerCase() !== 'normal');
        if (isAtk && attackFlows.length < 15000) attackFlows.push(raw);
        else if (!isAtk && normalFlows.length < 15000) normalFlows.push(raw);
    })
    .on('end', () => {
        ingestBatch(35);
        setInterval(() => ingestBatch(10), 2000);
    });

function requireAuth(req, res, next) {
    const session = activeSessions.get(req.headers['x-auth-token']);
    if (!session) return res.status(401).json({ error: 'Unauthorized' });
    req.user = session;
    next();
}

function requireAdmin(req, res, next) {
    if (req.user.role !== 'admin') return res.status(403).json({ error: 'Admin only' });
    next();
}

app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    const account = USERS[String(email).trim().toLowerCase()];
    const enteredHash = sha256(password || '');

    if (!account || account.passwordHash !== enteredHash) {
        return res.status(401).json({ error: 'Invalid email or password' });
    }

    const token = crypto.randomBytes(24).toString('hex');
    activeSessions.set(token, { email: account.email, role: account.role });
    res.json({ token, email: account.email, role: account.role });
});

app.post('/api/auth/logout', requireAuth, (req, res) => {
    activeSessions.delete(req.headers['x-auth-token']);
    res.json({ success: true });
});

// 3. إرسال حالة التلاعب (tampered, baselineHash, currentHash) مع التحديث التلقائي
app.get('/api/siem/telemetry', requireAuth, (req, res) => {
    const integrity = { tampered, baselineHash, currentHash, tamperTime };

    if (req.user.role === 'user') {
        return res.json({
            role: 'user',
            integrity,
            datasetSize: attackFlows.length + normalFlows.length,
            events: eventStream.slice(0, 200)
        });
    }

    const topAttackers = Object.entries(stats.topSources)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 7)
        .map(([ip, count]) => ({ ip, count, isBlocked: blockedIPs.has(ip) }));

    res.json({
        role: 'admin',
        integrity,
        datasetSize: attackFlows.length + normalFlows.length,
        stats,
        topAttackers,
        blockedIPs: Array.from(blockedIPs.entries()).map(([ip, info]) => ({ ip, ...info })),
        quarantinedHosts: Array.from(quarantinedHosts.keys()).map((ip) => ({ ip })),
        soarAuditLog: soarAuditLog.slice(0, 30),
        alerts: alerts.slice(0, 70),
        events: eventStream.slice(0, 200)
    });
});

app.post('/api/soar/block-ip', requireAuth, requireAdmin, (req, res) => {
    const { ip, reason } = req.body;
    blockedIPs.set(ip, { reason: reason || 'Blocked by SOC', droppedPackets: 0 });
    alerts.forEach((a) => { if (a.srcIp === ip && a.status === 'OPEN') a.status = 'MITIGATED'; });
    logSoarAction('BLOCK_IP', ip, reason || 'Perimeter DROP rule added');
    res.json({ success: true });
});

app.post('/api/soar/allow-ip', requireAuth, requireAdmin, (req, res) => {
    blockedIPs.delete(req.body.ip);
    logSoarAction('ALLOW_IP', req.body.ip, 'Firewall DROP rule removed');
    res.json({ success: true });
});

app.post('/api/soar/quarantine-host', requireAuth, requireAdmin, (req, res) => {
    quarantinedHosts.set(req.body.ip, true);
    logSoarAction('QUARANTINE_HOST', req.body.ip, 'Endpoint isolated');
    res.json({ success: true });
});

app.post('/api/soar/release-host', requireAuth, requireAdmin, (req, res) => {
    quarantinedHosts.delete(req.body.ip);
    logSoarAction('RELEASE_HOST', req.body.ip, 'Endpoint restored');
    res.json({ success: true });
});

app.post('/api/soar/reset-baseline', requireAuth, requireAdmin, async (req, res) => {
    try {
        baselineHash = await getCsvHash();
    } catch (error) {
        console.error('[CISEIM SOC] Failed to read traffic.csv while resetting baseline:', error);
        return res.status(500).json({ error: 'Unable to read traffic.csv' });
    }
    currentHash = baselineHash;
    tampered = false;
    tamperTime = null;
    logSoarAction('RESET_BASELINE', 'traffic.csv', `Accepted new SHA-256 baseline (${baselineHash.slice(0, 12)}...)`);
    res.json({ success: true });
});

app.post('/api/siem/ingest', requireAuth, requireAdmin, (req, res) => {
    const event = normalizeRecord(req.body, eventCounter);
    processEvent(event);
    res.status(201).json(event);
});

async function startServer() {
    try {
        baselineHash = await getCsvHash();
        currentHash = baselineHash;
        startFileIntegrityMonitor();
        app.listen(PORT, () => console.log(`[CISEIM SOC] Active | Baseline SHA-256: ${baselineHash}`));
    } catch (error) {
        console.error('[CISEIM SOC] Failed to read traffic.csv during startup:', error);
        process.exitCode = 1;
    }
}

startServer();