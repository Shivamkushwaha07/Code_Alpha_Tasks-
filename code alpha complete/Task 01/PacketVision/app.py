from flask import Flask, render_template, request, jsonify, send_file, url_for
from scapy.all import sniff, IP, TCP, UDP, ICMP, ARP, wrpcap
import threading, time, os

app = Flask(__name__)

# In-memory stores
packet_rows = []   # list of dicts for UI / JSON
packet_raw  = []   # list of raw scapy Packet objects for export
capture_on = False
lock = threading.Lock()
MAX_PACKETS = 1200

def proto_name(pkt):
    if pkt.haslayer(TCP):  return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(ARP):  return "ARP"
    if pkt.haslayer(IP):   return "IP"
    return "OTHER"

def pkt_to_row(pkt):
    proto = proto_name(pkt)
    src = pkt[IP].src if pkt.haslayer(IP) else getattr(pkt, "src", "-")
    dst = pkt[IP].dst if pkt.haslayer(IP) else getattr(pkt, "dst", "-")
    sport = getattr(pkt.getlayer(TCP), "sport", None) or getattr(pkt.getlayer(UDP), "sport", None) or "-"
    dport = getattr(pkt.getlayer(TCP), "dport", None) or getattr(pkt.getlayer(UDP), "dport", None) or "-"
    suspicious = ""
    try:
        if proto == "TCP" and (str(dport) in ("23","2323")):
            suspicious = "Telnet port"
        elif proto == "ICMP":
            suspicious = "ICMP"
    except Exception:
        pass
    return {
        "time": time.strftime("%H:%M:%S"),
        "src": src,
        "sport": sport,
        "dst": dst,
        "dport": dport,
        "proto": proto,
        "size": len(pkt),
        "suspicious": suspicious,
        "info": pkt.summary()
    }

def sniff_loop():
    global capture_on
    def cb(pkt):
        row = pkt_to_row(pkt)
        with lock:
            packet_rows.insert(0, row)
            packet_raw.insert(0, pkt)
            if len(packet_rows) > MAX_PACKETS:
                packet_rows.pop()
                packet_raw.pop()
    sniff(prn=cb, store=False, stop_filter=lambda _: not capture_on)

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/start", methods=["POST"])
def start_capture():
    global capture_on
    if not capture_on:
        capture_on = True
        threading.Thread(target=sniff_loop, daemon=True).start()
    return jsonify({"status": "started"})

@app.route("/stop", methods=["POST"])
def stop_capture():
    global capture_on
    capture_on = False
    return jsonify({"status": "stopped"})

@app.route("/packets")
def get_packets():
    proto = request.args.get("proto", "ALL")
    search = request.args.get("q", "").lower().strip()
    src = request.args.get("src", "").strip()
    dst = request.args.get("dst", "").strip()
    limit = int(request.args.get("limit", "300"))
    with lock:
        data = list(packet_rows)
    def ok(p):
        if proto and proto != "ALL" and p["proto"] != proto: return False
        if src and p["src"] != src: return False
        if dst and p["dst"] != dst: return False
        if search and (search not in p["info"].lower() and search not in p["src"].lower() and search not in p["dst"].lower()): return False
        return True
    out = [p for p in data if ok(p)]
    return jsonify(out[:limit])

@app.route("/export", methods=["GET"])
def export_pcap():
    ts = time.strftime("%Y%m%d-%H%M%S")
    fname = f"capture-{ts}.pcap"
    fullpath = os.path.join("captures", fname)
    with lock:
        if not packet_raw:
            return jsonify({"error": "no packets"}), 400
        # write oldest->newest
        wrpcap(fullpath, list(reversed(packet_raw)))
    return jsonify({"ok": True, "file": url_for("download_file", name=fname)})

@app.route("/download/<name>")
def download_file(name):
    fullpath = os.path.join("captures", name)
    if not os.path.exists(fullpath):
        return "Not found", 404
    return send_file(fullpath, as_attachment=True)

if __name__ == "__main__":
    # Run as admin/root for live sniffing
    app.run(host="0.0.0.0", port=5000, debug=True)
