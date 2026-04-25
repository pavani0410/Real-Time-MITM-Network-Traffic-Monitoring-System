import json
import queue
import os
import threading
from flask import Flask, Response, request

# -------------------- APP --------------------
app = Flask(__name__)

# -------------------- CLIENTS --------------------
clients      = []
clients_lock = threading.Lock()

# -------------------- STATE --------------------
stats = {
    "arp":        0,
    "packets":    0,
    "domains":    0,
    "ips":        0,
    "elapsed":    0,
    "status":     "waiting",
    "victim_ip":  "—",
    "router_ip":  "—",
    "victim_mac": "—",
    "router_mac": "—",
}
stats_lock = threading.Lock()

# -------------------- BROADCAST --------------------
def broadcast(event):
    msg = f"data: {json.dumps(event)}\n\n"

    with clients_lock:
        dead = []
        for q in clients:
            try:
                q.put_nowait(msg)
            except queue.Full:          # FIX: catch only Full, not everything
                dead.append(q)

        for d in dead:
            if d in clients:
                clients.remove(d)

# -------------------- STREAM --------------------
@app.route("/stream")
def stream():
    q = queue.Queue(maxsize=500)

    with clients_lock:
        clients.append(q)

    # send current state immediately so a fresh browser tab is up to date
    with stats_lock:
        q.put_nowait(f"data: {json.dumps({'kind': 'stats', **stats})}\n\n")

    def generator():
        try:
            while True:
                try:
                    yield q.get(timeout=20)
                except queue.Empty:
                    yield f"data: {json.dumps({'kind': 'ping'})}\n\n"
        finally:
            with clients_lock:
                if q in clients:
                    clients.remove(q)

    return Response(
        generator(),
        mimetype="text/event-stream",
        headers={
            "Cache-Control":  "no-cache",
            "Connection":     "keep-alive",
            "X-Accel-Buffering": "no",          # FIX: prevents nginx from buffering SSE
            "Access-Control-Allow-Origin": "*",  # FIX: avoids CORS blocking SSE
        },
    )

# -------------------- UPDATE --------------------
@app.route("/update", methods=["POST"])
def update():
    data = request.get_json(silent=True) or {}
    kind = data.get("kind")

    # READY
    if kind == "ready":
        with stats_lock:
            stats.update({
                "victim_ip":  data.get("victim_ip",  "—"),
                "router_ip":  data.get("router_ip",  "—"),
                "victim_mac": data.get("victim_mac", "—"),
                "router_mac": data.get("router_mac", "—"),
                "status":     "active",
            })

        broadcast({"kind": "ready", **data})

    # TRAFFIC
    elif kind == "traffic":
        broadcast(data)

    # STATS
    elif kind == "stats":
        with stats_lock:
            for k in ("arp", "packets", "domains", "ips", "elapsed"):
                if k in data:
                    stats[k] = data[k]

            current = dict(stats)

        broadcast({"kind": "stats", **current})

    return "", 204

# -------------------- INDEX --------------------
@app.route("/")
def index():
    # FIX: abspath handles the case where __file__ is a bare filename
    base = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(base, "index.html")

    if not os.path.exists(path):
        return "<h2>❌ index.html not found — keep it in the same folder as server.py</h2>", 404

    with open(path, encoding="utf-8") as f:
        return f.read()

# -------------------- MAIN --------------------
if __name__ == "__main__":
    print("\n🚀 MITM Dashboard Server Running")
    print("----------------------------------------")
    print("👉 Open: http://localhost:5000")
    print("👉 Then run: python arp_spoof_web.py")
    print("----------------------------------------\n")

    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)