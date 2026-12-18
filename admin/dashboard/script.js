
/*
 * SENTINEL ADMIN DASHBOARD
 *
 * Live hardware status + camera proxy + robot commands via Admin ESP32.
 * The dashboard never holds the secret key - the Admin ESP32 signs every command.
 */

// ==========================================
// CONFIGURATION
// ==========================================

// Set to true to use the interface without hardware.
const DEMO_MODE = false;

// Movement is hold-to-drive: while a button is held the command is
// re-sent at this interval. The Admin ESP32 stops the robot if the
// refresh stops for more than 1 second (e.g. laptop disconnects).
const MOTION_REFRESH_INTERVAL = 300;

const CAMERA_STREAM_URL = "http://192.168.10.1:8081/camera";

const ADMIN_API_URL = "http://192.168.10.1";

const STATUS_REFRESH_INTERVAL = 3000;

// ==========================================
// ELEMENTS
// ==========================================

const robotStatus = document.getElementById("robotStatus");
const modeDetail = document.getElementById("modeDetail");

const adminStatus = document.getElementById("adminStatus");
const gatewayStatus = document.getElementById("gatewayStatus");

const adminDetail = document.getElementById("adminDetail");
const gatewayDetail = document.getElementById("gatewayDetail");

const securityAdmin = document.getElementById("securityAdmin");
const securityGateway = document.getElementById("securityGateway");

const directionText = document.getElementById("directionText");

const logContainer = document.getElementById("logContainer");
const speedSlider = document.getElementById("speedSlider");
const speedValue = document.getElementById("speedValue");

const alertCount = document.getElementById("alertCount");

const robotCamera = document.getElementById("robotCamera");
const cameraPlaceholder = document.getElementById("cameraPlaceholder");
const cameraStatus = document.getElementById("cameraStatus");

// ==========================================
// DASHBOARD STATE
// ==========================================

let currentMode = "STANDBY";
let currentDirection = "IDLE";
let lineFollowing = false;
let securityAlerts = 0;

let adminOnline = false;
let gatewayOnline = false;

// ==========================================
// TIME AND LOGGING
// ==========================================

function getTime() {
    return new Date().toLocaleTimeString();
}

function addLog(event, status = "LOCAL", warning = false) {

    const row = document.createElement("div");
    row.className = "log-entry";

    const time = document.createElement("span");
    time.className = "time";
    time.textContent = getTime();

    const description = document.createElement("span");
    description.textContent = event;

    const result = document.createElement("span");
    result.className = warning ? "warning" : "result";
    result.textContent = status;

    row.append(time, description, result);

    logContainer.prepend(row);
}

function addSecurityAlert(description) {

    securityAlerts++;

    alertCount.textContent =
        String(securityAlerts).padStart(2, "0");

    addLog(description, "SECURITY", true);
}

// ==========================================
// CONNECTION STATUS
// ==========================================

function updateConnectionStatus(adminConnected, gatewayConnected) {

    const previousAdminStatus = adminOnline;
    const previousGatewayStatus = gatewayOnline;

    adminOnline = adminConnected;
    gatewayOnline = gatewayConnected;

    // Admin ESP32 status
    adminStatus.textContent =
        adminConnected ? "ONLINE" : "OFFLINE";

    adminStatus.className =
        adminConnected ? "green" : "yellow";

    adminDetail.textContent =
        adminConnected
            ? "Admin ESP32 reachable"
            : "Cannot reach Admin ESP32";

    // Robot gateway status
    gatewayStatus.textContent =
        gatewayConnected ? "ONLINE" : "OFFLINE";

    gatewayStatus.className =
        gatewayConnected ? "green" : "yellow";

    gatewayDetail.textContent =
        gatewayConnected
            ? "Robot camera gateway connected"
            : adminConnected
                ? "Robot gateway disconnected"
                : "Waiting for Admin ESP32";

    // Security monitor status
    securityAdmin.textContent =
        adminConnected ? "CONNECTED" : "NOT CONNECTED";

    securityGateway.textContent =
        gatewayConnected ? "CONNECTED" : "NOT CONNECTED";

    securityAdmin.className =
        adminConnected ? "green" : "yellow";

    securityGateway.className =
        gatewayConnected ? "green" : "yellow";

    // Log connection changes only
    if (adminConnected && !previousAdminStatus) {
        addLog("Admin ESP32 connection established", "ONLINE");
    }

    if (!adminConnected && previousAdminStatus) {
        addLog("Admin ESP32 connection lost", "OFFLINE", true);
    }

    if (gatewayConnected && !previousGatewayStatus) {
        addLog("Robot gateway connection established", "ONLINE");
    }

    if (!gatewayConnected && previousGatewayStatus) {
        addLog("Robot gateway connection lost", "OFFLINE", true);
    }
}

// ==========================================
// ROBOT COMMAND LINK STATUS (TCP port 100)
// ==========================================

let commandLinkUp = false;
let hmacFailLogged = false;

// ==========================================
// GATEWAY SECURITY (alarms from the robot)
// ==========================================

let knownGatewayAlarms = null;    // null = first status not seen yet
let knownAdminRejected = null;

const REASON_TEXT = {
    UNSIGNED: "unsigned command (no HMAC)",
    BAD_SIGNATURE: "invalid HMAC signature",
    REPLAY: "replayed / old sequence number",
    MALFORMED: "malformed message",
    BAD_PAYLOAD: "invalid payload",
    OVERSIZE: "oversized message"
};

function setSecurityField(id, text, cls) {
    const el = document.getElementById(id);
    el.textContent = text;
    el.className = cls;
}

// Short two-tone alarm beep (Web Audio, no sound files needed).
// Browsers only allow audio after the user has clicked the page once.
let audioCtx = null;

function playAlarmSound() {
    try {
        audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
        const now = audioCtx.currentTime;
        [0, 0.25, 0.5].forEach((offset, i) => {
            const osc = audioCtx.createOscillator();
            const gain = audioCtx.createGain();
            osc.type = "square";
            osc.frequency.value = i % 2 ? 660 : 880;
            gain.gain.setValueAtTime(0.08, now + offset);
            gain.gain.exponentialRampToValueAtTime(0.001, now + offset + 0.2);
            osc.connect(gain).connect(audioCtx.destination);
            osc.start(now + offset);
            osc.stop(now + offset + 0.22);
        });
    } catch (e) {
        console.warn("Alarm sound unavailable", e);
    }
}

// Unlock audio on the first click anywhere on the page
document.addEventListener("click", () => {
    try {
        audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
        if (audioCtx.state === "suspended") audioCtx.resume();
    } catch (e) { /* ignore */ }
}, { once: true });

function updateGatewaySecurity(data) {

    const verifying = data.gateway_verifying === true;

    setSecurityField("securityHmac",
        verifying ? "ENFORCED BY GATEWAY" : (data.hmac_selftest ? "ADMIN SIGNS ONLY" : "UNKNOWN"),
        verifying ? "green" : "yellow");

    setSecurityField("securityReplay",
        verifying ? "ENFORCED (SEQUENCE)" : "NOT ENFORCED",
        verifying ? "green" : "yellow");

    const alarms = Number(data.gateway_alarms || 0);
    setSecurityField("securityAlarms", String(alarms), alarms > 0 ? "red" : "green");

    document.getElementById("securitySummary").textContent = verifying
        ? "Robot accepts only HMAC-signed, fresh commands from this Admin"
        : "Robot gateway not detected — robot is NOT protected";

    // New gateway alarms -> security alert (last_alarm = reason|ip|seq)
    if (knownGatewayAlarms !== null && alarms > knownGatewayAlarms) {
        const [reason, ip, seq] = String(data.last_alarm || "").split("|");
        const extra = alarms - knownGatewayAlarms > 1
            ? ` (+${alarms - knownGatewayAlarms - 1} more)` : "";
        addSecurityAlert(
            `REJECTED ${REASON_TEXT[reason] || reason} from ${ip || "?"}` +
            `${seq && seq !== "0" ? ` seq ${seq}` : ""}${extra}`
        );
        playAlarmSound();
    }
    knownGatewayAlarms = alarms;

    const rejected = Number(data.admin_rejected || 0);
    if (knownAdminRejected !== null && rejected > knownAdminRejected) {
        addLog("Gateway rejected an Admin command (sequence out of sync?)",
               "REJECTED", true);
    }
    knownAdminRejected = rejected;
}

function updateCommandLink(linkUp) {

    if (linkUp && !commandLinkUp) {
        addLog("Robot command link established (TCP 100)", "ONLINE");
    }

    if (!linkUp && commandLinkUp) {
        addLog("Robot command link lost", "OFFLINE", true);
    }

    commandLinkUp = linkUp;

    if (gatewayOnline) {
        gatewayDetail.textContent = linkUp
            ? "Camera + command link connected"
            : "Camera connected, command link down";
    }
}

// ==========================================
// LIVE HARDWARE STATUS CHECK
// ==========================================

async function checkHardwareStatus() {

    try {

        const response = await fetch(
            `${ADMIN_API_URL}/status?t=${Date.now()}`,
            {
                method: "GET",
                cache: "no-store"
            }
        );

        if (!response.ok) {
            throw new Error("Admin ESP32 API unavailable");
        }

        const data = await response.json();

        updateConnectionStatus(
            data.admin_online === true,
            data.robot_connected === true
        );

        updateCommandLink(data.command_link === true);

        if (data.hmac_selftest === false && !hmacFailLogged) {
            hmacFailLogged = true;
            addSecurityAlert("Admin HMAC self-test FAILED - commands disabled");
        }

        updateGatewaySecurity(data);

        console.log("[SENTINEL STATUS]", data);

    } catch (error) {

        updateConnectionStatus(false, false);

        updateCommandLink(false);

        console.error(
            "[SENTINEL STATUS ERROR]",
            error
        );
    }
}

// ==========================================
// CAMERA
// ==========================================

let cameraOn = true;

const toggleCameraBtn = document.getElementById("toggleCamera");

// Turning the camera off closes the MJPEG stream, so the robot's
// camera ESP32 is not busy sending video (useful for testing whether
// video streaming starves the command link).
function setCamera(on) {

    cameraOn = on;

    toggleCameraBtn.textContent = on ? "Camera Off" : "Camera On";

    if (on) {
        refreshCamera();
        return;
    }

    robotCamera.removeAttribute("src");
    robotCamera.src = "data:,";   // aborts the stream connection

    cameraPlaceholder.style.display = "flex";
    cameraStatus.textContent = "CAMERA OFF";

    addLog("Camera stream stopped", "CAMERA");
}

toggleCameraBtn.addEventListener("click", () => setCamera(!cameraOn));

function refreshCamera() {

    if (!cameraOn) {
        setCamera(true);
        return;
    }

    cameraStatus.textContent = "CONNECTING";

    cameraPlaceholder.style.display = "flex";

    robotCamera.src =
        `${CAMERA_STREAM_URL}?t=${Date.now()}`;

    addLog("Camera stream connection requested", "LOCAL");
}

robotCamera.addEventListener("load", () => {

    if (!cameraOn) return;

    cameraPlaceholder.style.display = "none";

    cameraStatus.textContent = "STREAM ACTIVE";

    addLog("Robot camera stream loaded", "CAMERA");
});

robotCamera.addEventListener("error", () => {

    if (!cameraOn) return;

    cameraPlaceholder.style.display = "flex";

    cameraStatus.textContent = "UNAVAILABLE";

    addLog(
        "Camera stream unavailable — check robot Wi-Fi connection",
        "CAMERA",
        true
    );
});

document.getElementById("refreshCamera")
    .addEventListener("click", refreshCamera);

// ==========================================
// ROBOT MODE
// ==========================================

function updateRobotMode(mode, detail) {

    currentMode = mode;

    robotStatus.textContent = mode;

    modeDetail.textContent = detail;

    directionText.textContent =
        mode === "STANDBY"
            ? "Robot Idle"
            : mode.replaceAll("_", " ");

    document.getElementById("lineFollowBtn").textContent =
        mode === "LINE_FOLLOWING" ? "STOP" : "START";

    document.getElementById("lineFollowBtn").classList.toggle(
        "active",
        mode === "LINE_FOLLOWING"
    );
}

// ==========================================
// COMMAND HANDLING
// ==========================================

async function sendAdminCommand(command, options = {}) {

    // options.silent: don't log (used for hold-to-drive refreshes)
    const silent = options.silent === true;

    if (DEMO_MODE) {

        if (silent) return;

        if (command === "LINE_FOLLOW_START" || command === "LINE_FOLLOW_STOP") {
            command = "LINE_FOLLOW";
        }

        addLog(
            `Demo command selected: ${command}`,
            "DEMO"
        );

        console.log("[SENTINEL DEMO]", command);

        if (command === "STOP" || command === "EMERGENCY_STOP") {

            lineFollowing = false;

            currentDirection = "IDLE";

            updateRobotMode(
                "STANDBY",
                "Robot stopped in demo interface"
            );

            directionText.textContent = "Robot Idle";

            addLog("Stop action previewed", "DEMO");

            return;
        }

        if (command === "LINE_FOLLOW") {

            lineFollowing = !lineFollowing;

            if (lineFollowing) {

                updateRobotMode(
                    "LINE_FOLLOWING",
                    "Autonomous mode preview"
                );

                addLog("Line following selected", "DEMO");

            } else {

                updateRobotMode(
                    "STANDBY",
                    "Autonomous mode stopped in demo"
                );

                addLog("Line following stopped", "DEMO");
            }

            return;
        }

        lineFollowing = false;

        currentDirection = command;

        updateRobotMode(
            "MANUAL",
            "Manual movement preview"
        );

        directionText.textContent =
            command.replaceAll("_", " ");

        return;
    }

    // Hardware path: laptop -> Admin ESP32 -> robot (TCP 100)
    try {

        const response = await fetch(
            `${ADMIN_API_URL}/command`,
            {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    command: command,
                    speed: Number(speedSlider.value)
                })
            }
        );

        let data = {};
        try { data = await response.json(); } catch (e) { /* no body */ }

        if (!response.ok) {
            throw new Error(data.reason || `HTTP ${response.status}`);
        }

        if (silent) return true;

        addLog(
            data.authenticated
                ? `${command} signed (${data.scheme}) -> ${data.robot_json || ""}`
                : `${command} -> robot ${data.robot_json || ""}`,
            data.authenticated ? "SIGNED" : "SENT"
        );

        // Reflect the new state in the UI
        if (command === "STOP" || command === "EMERGENCY_STOP" ||
            command === "LINE_FOLLOW_STOP") {

            lineFollowing = false;
            currentDirection = "IDLE";
            updateRobotMode("STANDBY", "Robot stopped");

        } else if (command === "LINE_FOLLOW_START") {

            lineFollowing = true;
            updateRobotMode("LINE_FOLLOWING", "Line tracking active");

        } else {

            lineFollowing = false;
            currentDirection = command;
            updateRobotMode("MANUAL", "Hold button to drive");
            directionText.textContent = command;
        }

        return true;

    } catch (error) {

        addLog(
            `Command ${command} failed: ${error.message}`,
            "FAILED",
            true
        );

        return false;
    }
}

// ==========================================
// LINE FOLLOWING
// ==========================================

document.getElementById("lineFollowBtn")
    .addEventListener("click", () => {

        sendAdminCommand(
            lineFollowing ? "LINE_FOLLOW_STOP" : "LINE_FOLLOW_START"
        );
    });

// ==========================================
// MANUAL DIRECTION CONTROLS (HOLD TO DRIVE)
// ==========================================

let holdTimer = null;
let heldCommand = null;

function startHold(command) {

    if (heldCommand === command) return;

    stopHold(false);

    heldCommand = command;

    sendAdminCommand(command);

    holdTimer = setInterval(() => {
        sendAdminCommand(command, { silent: true });
    }, MOTION_REFRESH_INTERVAL);
}

function stopHold(sendStop = true) {

    if (holdTimer) {
        clearInterval(holdTimer);
        holdTimer = null;
    }

    if (heldCommand && sendStop) {
        sendAdminCommand("STOP");
    }

    heldCommand = null;
}

document.querySelectorAll("[data-command]")
    .forEach(button => {

        button.addEventListener("pointerdown", event => {
            event.preventDefault();
            button.setPointerCapture(event.pointerId);
            startHold(button.dataset.command);
        });

        button.addEventListener("pointerup", () => stopHold());
        button.addEventListener("pointercancel", () => stopHold());
        button.addEventListener("lostpointercapture", () => stopHold());
    });

// Keyboard: arrow keys / WASD hold-to-drive, space = stop
const KEY_COMMANDS = {
    ArrowUp: "FORWARD", w: "FORWARD",
    ArrowDown: "BACKWARD", s: "BACKWARD",
    ArrowLeft: "LEFT", a: "LEFT",
    ArrowRight: "RIGHT", d: "RIGHT"
};

document.addEventListener("keydown", event => {

    if (event.target.tagName === "INPUT") return;

    if (event.key === " ") {
        event.preventDefault();
        stopHold(false);
        sendAdminCommand("STOP");
        return;
    }

    const command = KEY_COMMANDS[event.key];
    if (command && !event.repeat) {
        event.preventDefault();
        startHold(command);
    }
});

document.addEventListener("keyup", event => {
    if (KEY_COMMANDS[event.key] === heldCommand) stopHold();
});

// Losing focus while driving -> stop
window.addEventListener("blur", () => stopHold());

// ==========================================
// STOP CONTROLS
// ==========================================

document.getElementById("stopBtn")
    .addEventListener("click", () => {

        stopHold(false);
        sendAdminCommand("STOP");
    });

document.getElementById("emergencyStop")
    .addEventListener("click", () => {

        stopHold(false);
        sendAdminCommand("EMERGENCY_STOP");
    });

// ==========================================
// SPEED CONTROL
// ==========================================

speedSlider.addEventListener("input", () => {

    speedValue.textContent =
        speedSlider.value + "%";
});

speedSlider.addEventListener("change", () => {

    addLog(
        `Speed setting selected: ${speedSlider.value}%`,
        "LOCAL"
    );
});

// ==========================================
// RESET
// ==========================================

document.getElementById("resetBtn")
    .addEventListener("click", () => {

        lineFollowing = false;

        currentDirection = "IDLE";

        speedSlider.value = 50;

        speedValue.textContent = "50%";

        updateRobotMode(
            "STANDBY",
            "No active operation"
        );

        addLog("Dashboard controls reset", "LOCAL");
    });

// ==========================================
// CLEAR LOGS
// ==========================================

document.getElementById("clearLogs")
    .addEventListener("click", () => {

        logContainer.replaceChildren();

        addLog("Activity logs cleared", "LOCAL");
    });

// ==========================================
// CAMERA CLOCK
// ==========================================

function updateCameraClock() {

    document.getElementById("cameraTime").textContent =
        new Date().toLocaleTimeString();
}

setInterval(updateCameraClock, 1000);

updateCameraClock();

// ==========================================
// INITIALIZE DASHBOARD
// ==========================================

function initializeDashboard() {

    updateRobotMode(
        "STANDBY",
        "No active operation"
    );

    addLog(
        "Sentinel Admin dashboard initialized",
        "READY"
    );

    addLog(
        "Live hardware status monitoring enabled",
        "SYSTEM"
    );

    document.getElementById("controlModeLabel").textContent =
        DEMO_MODE
            ? "DEMO MODE — COMMANDS NOT TRANSMITTED"
            : "LIVE — COMMANDS SIGNED WITH HMAC-SHA256 + SEQUENCE";

    console.log("Sentinel Admin Dashboard initialized.");

    // Start checking real hardware
    checkHardwareStatus();

    setInterval(
        checkHardwareStatus,
        STATUS_REFRESH_INTERVAL
    );
}

initializeDashboard();
