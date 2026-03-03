from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse
import time
import random

app = FastAPI()

request_store = {}
block_store = {}
attack_logs = []
traffic_history = []

BLOCK_THRESHOLD = 20
BLOCK_DURATION = 300


def calculate_risk(request_count, accessed_honeypot=False):
    risk = 0

    if request_count > 20:
        risk += 50

    if request_count > 40:
        risk += 30

    if accessed_honeypot:
        risk += 70

    risk += random.randint(0, 10)
    return risk


@app.middleware("http")
async def monitor_requests(request: Request, call_next):
    ip = request.client.host
    current_time = time.time()

    # Check if IP is blocked
    if ip in block_store:
        if current_time < block_store[ip]:
            raise HTTPException(status_code=403, detail="IP Blocked")
        else:
            del block_store[ip]

    # Track request timestamps
    if ip not in request_store:
        request_store[ip] = []

    request_store[ip] = [
        t for t in request_store[ip]
        if current_time - t < 10
    ]

    request_store[ip].append(current_time)
    request_count = len(request_store[ip])

    # Store traffic history (last 20 points)
    traffic_history.append({
        "time": time.strftime("%H:%M:%S"),
        "count": request_count
    })
    traffic_history[:] = traffic_history[-20:]

    accessed_honeypot = request.url.path == "/admin-secret"

    risk_score = calculate_risk(request_count, accessed_honeypot)

    print(f"IP: {ip} | Requests: {request_count} | Risk: {risk_score}")

    # Block if risk high
    if risk_score > BLOCK_THRESHOLD:
        block_store[ip] = current_time + BLOCK_DURATION

        attack_logs.append({
            "ip": ip,
            "risk": risk_score,
            "time": time.strftime("%H:%M:%S")
        })

        raise HTTPException(status_code=403, detail="Blocked by Defense Agent")

    response = await call_next(request)
    return response


@app.get("/")
def home():
    return {"message": "API Defense Agent Running"}


@app.get("/login")
def login():
    return {"message": "Login successful"}


@app.get("/admin-secret")
def honeypot():
    return {"message": "Honeypot triggered"}


@app.get("/graph-data")
def graph_data():
    return traffic_history


@app.get("/dashboard", response_class=HTMLResponse)
def dashboard():
    active_ips = list(request_store.keys())
    blocked_ips = list(block_store.keys())

    attack_banner = ""
    if len(attack_logs) > 0:
        attack_banner = """
        <div style='background:red;color:white;padding:15px;
        font-size:20px;border-radius:10px;margin-bottom:20px;text-align:center;'>
        🚨 ATTACK DETECTED 🚨
        </div>
        """

    attack_table = ""
    for log in attack_logs[-5:]:
        attack_table += f"""
        <tr>
            <td>{log['time']}</td>
            <td>{log['ip']}</td>
            <td>{log['risk']}</td>
        </tr>
        """

    return f"""
    <html>
    <head>
        <title>API Defense Dashboard</title>
        <meta http-equiv="refresh" content="3">
        <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
        <style>
            body {{
                font-family: Arial;
                background: #f4f6f9;
                padding: 30px;
            }}
            .card {{
                background: white;
                padding: 20px;
                margin: 15px 0;
                border-radius: 10px;
                box-shadow: 0 4px 8px rgba(0,0,0,0.1);
            }}
            .danger {{ color: red; }}
            .safe {{ color: green; }}
            table {{
                width:100%;
                border-collapse: collapse;
            }}
            td, th {{
                border:1px solid #ddd;
                padding:8px;
            }}
            th {{
                background:#333;
                color:white;
            }}
        </style>
    </head>
    <body>

        {attack_banner}

        <h1>🛡 API Defense Agent Dashboard</h1>

        <div class="card">
            <h3>Active IPs: <span class="safe">{len(active_ips)}</span></h3>
        </div>

        <div class="card">
            <h3>Blocked IPs: <span class="danger">{len(blocked_ips)}</span></h3>
        </div>

        <div class="card">
            <h3>Recent Attacks</h3>
            <table>
                <tr>
                    <th>Time</th>
                    <th>IP</th>
                    <th>Risk Score</th>
                </tr>
                {attack_table}
            </table>
        </div>

        <div class="card">
            <h3>Real-Time Traffic Monitoring</h3>
            <canvas id="trafficChart"></canvas>
        </div>

        <script>
        async function fetchData() {{
            const response = await fetch('/graph-data');
            const data = await response.json();

            const labels = data.map(item => item.time);
            const counts = data.map(item => item.count);

            trafficChart.data.labels = labels;
            trafficChart.data.datasets[0].data = counts;
            trafficChart.update();
        }}

        const ctx = document.getElementById('trafficChart').getContext('2d');
        const trafficChart = new Chart(ctx, {{
            type: 'line',
            data: {{
                labels: [],
                datasets: [{{
                    label: 'Requests (10 sec window)',
                    data: []
                }}]
            }}
        }});

        setInterval(fetchData, 2000);
        </script>

    </body>
    </html>
    """