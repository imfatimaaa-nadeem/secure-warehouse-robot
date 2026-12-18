// SENTINEL - Attack Console (lab test page for the untrusted ESP32)
// Laptop must be connected to the SENTINEL-ATTACKER Wi-Fi.

const ATTACKER_URL = "http://192.168.20.1";

const elements = {
    attackerStatus: document.getElementById("attackerStatus"),
    attackerDetail: document.getElementById("attackerDetail"),
    robotWifiStatus: document.getElementById("robotWifiStatus"),
    robotWifiDetail: document.getElementById("robotWifiDetail"),
    verdict: document.getElementById("httpStatus"),
    testResult: document.getElementById("testResult"),
    lastTest: document.getElementById("lastTarget"),
    responseOutput: document.getElementById("responseOutput"),
    logContainer: document.getElementById("logContainer"),
    capturedFrame: document.getElementById("capturedFrame")
};

const SCENARIO_NAMES = {
    unsigned: "T1 Unsigned command",
    wrong_key: "T2 Wrong key",
    forged_mac: "T3 Forged MAC",
    tampered: "T4 Tampered frame",
    replay: "T5 Replayed frame"
};

function setStatus(element, state) {
    element.textContent = state;
    element.className = "status " + (
        state === "ONLINE" || state === "CONNECTED" ? "online" :
        state === "OFFLINE" || state === "NOT CONNECTED" ? "offline" : "unknown"
    );
}

function addLog(event, result) {
    const empty = elements.logContainer.querySelector(".empty-log");
    if (empty) empty.remove();

    const entry = document.createElement("div");
    entry.className = "log-entry";

    const timeCell = document.createElement("span");
    timeCell.className = "log-time";
    timeCell.textContent = new Date().toLocaleTimeString();

    const eventCell = document.createElement("span");
    eventCell.textContent = event;

    const resultCell = document.createElement("span");
    resultCell.className = "log-result";
    resultCell.textContent = result;

    entry.append(timeCell, eventCell, resultCell);
    elements.logContainer.prepend(entry);
}

async function request(url, options = {}, timeoutMs = 6000) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const response = await fetch(url, { ...options, signal: controller.signal });
        const text = await response.text();
        let data;
        try { data = JSON.parse(text); } catch { data = text; }
        return { ok: response.ok, status: response.status, data };
    } finally {
        clearTimeout(timer);
    }
}

async function checkDevice() {
    try {
        const result = await request(`${ATTACKER_URL}/status?t=${Date.now()}`, {}, 4000);
        if (!result.ok) throw new Error(`HTTP ${result.status}`);

        setStatus(elements.attackerStatus, "ONLINE");
        elements.attackerDetail.textContent = "has_key: " + result.data.has_key;

        const onRobot = result.data.robot_wifi === true;
        setStatus(elements.robotWifiStatus, onRobot ? "CONNECTED" : "NOT CONNECTED");
        elements.robotWifiDetail.textContent = onRobot
            ? `${result.data.robot_ssid} · ${result.data.station_ip} · ${result.data.rssi} dBm`
            : "Robot Wi-Fi not joined yet";
    } catch (error) {
        setStatus(elements.attackerStatus, "OFFLINE");
        elements.attackerDetail.textContent =
            "Connect this laptop to the SENTINEL-ATTACKER Wi-Fi";
        setStatus(elements.robotWifiStatus, "UNKNOWN");
        elements.robotWifiDetail.textContent = "-";
    }
}

async function runTest(scenario) {
    const name = SCENARIO_NAMES[scenario] || scenario;
    elements.lastTest.textContent = name;
    elements.verdict.textContent = "...";
    elements.testResult.textContent = "RUNNING";
    elements.responseOutput.textContent = "Sending test message to the robot...";

    try {
        const result = await request(`${ATTACKER_URL}/test`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                scenario,
                frame: elements.capturedFrame.value.trim()
            })
        });

        const d = result.data;
        if (!result.ok) throw new Error(d.error || `HTTP ${result.status}`);

        const rejected = String(d.verdict).startsWith("REJECTED");
        elements.verdict.textContent = d.verdict;
        elements.testResult.textContent = rejected ? "BLOCKED ✓" : "CHECK ROBOT";
        elements.responseOutput.textContent =
            `${d.description}\n\nSent:\n${d.sent}\nGateway reply:\n${d.reply || "(none)"}`;
        addLog(name, d.verdict);

    } catch (error) {
        elements.verdict.textContent = "---";
        elements.testResult.textContent = "NOT RUN";
        elements.responseOutput.textContent = error.message;
        addLog(name, "NOT RUN: " + error.message);
    }
}

document.querySelectorAll("[data-scenario]").forEach(button => {
    button.addEventListener("click", () => runTest(button.dataset.scenario));
});

document.getElementById("refreshAll").addEventListener("click", checkDevice);

document.getElementById("clearLogs").addEventListener("click", () => {
    elements.logContainer.innerHTML =
        '<p class="empty-log">No activity recorded yet.</p>';
});

checkDevice();
setInterval(checkDevice, 5000);
