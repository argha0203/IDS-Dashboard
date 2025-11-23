import pyshark

# -----------------------------
# SIMPLE IDS (rule-based) - standalone script
# -----------------------------
# Configure your capture interface name here (Windows examples: "Wi-Fi" or "Ethernet")
INTERFACE_NAME = "Wi-Fi"

def extract_features(packet):
    features = {}
    try:
        features['length'] = len(packet)
    except:
        features['length'] = 0
    try:
        features['protocol'] = packet.highest_layer
    except:
        features['protocol'] = "Unknown"
    if 'IP' in packet:
        features['src_ip'] = packet.ip.src
        features['dst_ip'] = packet.ip.dst
    else:
        features['src_ip'] = "N/A"
        features['dst_ip'] = "N/A"
    if 'TCP' in packet:
        try:
            features['tcp_flags'] = packet.tcp.flags
        except:
            features['tcp_flags'] = "N/A"
    else:
        features['tcp_flags'] = "N/A"
    return features

def detect_attack(features):
    alerts = []
    # Rule 1: Very large packets (possible anomaly)
    if features['length'] > 2000:
        alerts.append("Large packet detected (possible DoS attempt)")
    # Rule 2: SYN flood detection
    if features['protocol'] == "TCP":
        if features['tcp_flags'] == "0x0002":  # SYN flag hex
            alerts.append("Possible SYN flood (TCP SYN packet)")
    # Rule 3: Unknown protocol
    if features['protocol'] == "Unknown":
        alerts.append("Unknown protocol")
    return alerts

def process_packet(packet):
    try:
        features = extract_features(packet)
        alerts = detect_attack(features)
        print("\n---------------------------")
        print("PACKET CAPTURED")
        print(f"Source IP      : {features['src_ip']}")
        print(f"Destination IP : {features['dst_ip']}")
        print(f"Protocol       : {features['protocol']}")
        print(f"Length         : {features['length']}")
        print("---------------------------")
        if alerts:
            for alert in alerts:
                print("ALERT:", alert)
        else:
            print("No threats detected.")
    except Exception as e:
        print(f"Error processing packet: {e}")

def start_ids():
    print("Starting standalone IDS...")
    print(f"Listening on interface: {INTERFACE_NAME}")
    print("Press CTRL + C to stop\n")
    try:
        capture = pyshark.LiveCapture(interface=INTERFACE_NAME)
        for packet in capture.sniff_continuously():
            process_packet(packet)
    except KeyboardInterrupt:
        print("Stopping capture (keyboard interrupt).")
    except Exception as e:
        print(f"Capture error: {e}\nTry changing INTERFACE_NAME in the script or ensure tshark is in PATH.")

if __name__ == "__main__":
    start_ids()
