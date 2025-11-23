import threading
import time
from flask import Flask, render_template, jsonify
import pyshark

app = Flask(__name__)

# In-memory store for alerts
alerts = []
stats = {
    'total_packets': 0,
    'total_alerts': 0,
}

# Replace with your interface (Windows examples: "Wi-Fi" or "Ethernet")
INTERFACE_NAME = "Wi-Fi"

# Simple rule-based detection
def extract_features(packet):
    f = {}
    try:
        f['length'] = len(packet)
    except Exception:
        f['length'] = 0
    try:
        f['protocol'] = packet.highest_layer
    except Exception:
        f['protocol'] = 'Unknown'
    if 'IP' in packet:
        f['src_ip'] = packet.ip.src
        f['dst_ip'] = packet.ip.dst
    else:
        f['src_ip'] = 'N/A'
        f['dst_ip'] = 'N/A'
    if 'TCP' in packet:
        try:
            f['tcp_flags'] = packet.tcp.flags
        except Exception:
            f['tcp_flags'] = 'N/A'
    else:
        f['tcp_flags'] = 'N/A'
    return f

def detect_attack(f):
    local_alerts = []
    if f['length'] > 2000:
        local_alerts.append('Large packet detected (possible DoS)')
    if f['protocol'] == 'TCP' and f.get('tcp_flags') == '0x0002':
        local_alerts.append('Possible SYN flood (TCP SYN packet)')
    if f['protocol'] == 'Unknown':
        local_alerts.append('Unknown protocol')
    return local_alerts

def packet_worker():
    global alerts, stats
    try:
        capture = pyshark.LiveCapture(interface=INTERFACE_NAME)
        for packet in capture.sniff_continuously():
            stats['total_packets'] += 1
            f = extract_features(packet)
            local = detect_attack(f)
            if local:
                stats['total_alerts'] += 1
                record = {
                    'time': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'src': f['src_ip'],
                    'dst': f['dst_ip'],
                    'protocol': f['protocol'],
                    'length': f['length'],
                    'reason': '; '.join(local),
                    'raw': str(packet)
                }
                alerts.insert(0, record)
                if len(alerts) > 2000:
                    alerts.pop()
    except Exception as e:
        print('Packet worker stopped or error occurred:', e)

capture_thread = threading.Thread(target=packet_worker, daemon=True)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/alerts')
def get_alerts():
    return jsonify(alerts[:200])

@app.route('/stats')
def get_stats():
    return jsonify(stats)

if __name__ == '__main__':
    capture_thread.start()
    app.run(host='0.0.0.0', port=5000, debug=True)
