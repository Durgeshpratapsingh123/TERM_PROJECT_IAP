"""
Real-Time Network Anomaly Detection using MLP
==============================================
Group Members:
  - Durgesh Pratap Singh  (25CS60R78)
  - Shivansh Maurya       (25CS60R57)
  - Shivam Rana           (25CS60R76)

Usage:
  # Live interface capture (requires root):
  python realtime_detector.py --mode live --interface eth0

  # PCAP file replay:
  python realtime_detector.py --mode pcap --file capture.pcap

  # Simulation mode (no root required):
  python realtime_detector.py --mode simulate
"""

import os
import time
import argparse
import pickle
import warnings
import numpy as np
import pandas as pd
from datetime import datetime

warnings.filterwarnings('ignore')

# ── Optional imports (graceful degradation) ────────────────────────────────
try:
    import tensorflow as tf
    from tensorflow import keras
    TF_AVAILABLE = True
except ImportError:
    TF_AVAILABLE = False
    print('[WARN] TensorFlow not found. Install with: pip install tensorflow')

try:
    from scapy.all import sniff, rdpcap, IP, TCP, UDP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    print('[WARN] Scapy not found. Install with: pip install scapy')


# ── ANSI colors ─────────────────────────────────────────────────────────────
class Color:
    RED    = '\033[91m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'


# ── Feature extraction from raw packets (flow-based) ───────────────────────
class FlowFeatureExtractor:
    """
    Extracts flow-based features from raw Scapy packets.
    Mimics CICFlowMeter feature output (simplified).
    """
    def __init__(self):
        self.flow_buffer = {}

    def extract_features(self, pkt) -> np.ndarray | None:
        """Extract 20 flow-based features from a packet."""
        try:
            if not pkt.haslayer(IP):
                return None

            ip = pkt[IP]
            src_ip   = ip.src
            dst_ip   = ip.dst
            proto    = ip.proto
            pkt_len  = len(pkt)
            ttl      = ip.ttl
            ihl      = ip.ihl

            tcp_flags = 0
            src_port = dst_port = 0
            window = 0

            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                src_port  = tcp.sport
                dst_port  = tcp.dport
                tcp_flags = int(tcp.flags)
                window    = tcp.window
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                src_port = udp.sport
                dst_port = udp.dport

            flow_key = f'{src_ip}:{src_port}-{dst_ip}:{dst_port}-{proto}'

            if flow_key not in self.flow_buffer:
                self.flow_buffer[flow_key] = {
                    'start_time': time.time(),
                    'pkt_count': 0,
                    'total_bytes': 0,
                    'fwd_bytes': 0,
                    'flags': []
                }

            flow = self.flow_buffer[flow_key]
            flow['pkt_count'] += 1
            flow['total_bytes'] += pkt_len
            flow['fwd_bytes'] += pkt_len
            flow['flags'].append(tcp_flags)

            duration = time.time() - flow['start_time']
            avg_pkt_size = flow['total_bytes'] / max(flow['pkt_count'], 1)
            flag_sum = sum(flow['flags'])

            features = np.array([
                duration,                              # Flow duration
                pkt_len,                               # Packet length
                ttl,                                   # Time to Live
                ihl,                                   # IP Header Length
                proto,                                 # Protocol
                src_port,                              # Source port
                dst_port,                              # Destination port
                tcp_flags,                             # TCP flags
                window,                                # TCP window size
                flow['pkt_count'],                     # Packet count
                flow['total_bytes'],                   # Total bytes
                flow['fwd_bytes'],                     # Forward bytes
                avg_pkt_size,                          # Avg packet size
                flag_sum,                              # Cumulative flags
                duration / max(flow['pkt_count'], 1), # Inter-arrival time
                float(src_port > 1024),                # Ephemeral src port
                float(dst_port < 1024),                # Well-known dst port
                float(proto == 6),                     # Is TCP
                float(proto == 17),                    # Is UDP
                float(tcp_flags & 0x02 > 0),           # SYN flag
            ], dtype=np.float32)

            return features

        except Exception as e:
            return None


# ── Detector class ───────────────────────────────────────────────────────────
class NetworkAnomalyDetector:
    """
    MLP-based real-time network anomaly detector.
    """
    def __init__(self, model_path='mlp_binary_model.h5',
                 scaler_path='scaler_binary.pkl',
                 threshold=0.5):
        self.threshold  = threshold
        self.model      = None
        self.scaler     = None
        self.extractor  = FlowFeatureExtractor()
        self.stats      = {'total': 0, 'attacks': 0, 'start': time.time()}

        self._load_model(model_path, scaler_path)

    def _load_model(self, model_path, scaler_path):
        if TF_AVAILABLE and os.path.exists(model_path):
            self.model = keras.models.load_model(model_path)
            print(f'{Color.GREEN}[OK]{Color.RESET} Model loaded: {model_path}')
        else:
            print(f'{Color.YELLOW}[WARN]{Color.RESET} Model not found, using random predictions for demo.')

        if os.path.exists(scaler_path):
            with open(scaler_path, 'rb') as f:
                self.scaler = pickle.load(f)
            print(f'{Color.GREEN}[OK]{Color.RESET} Scaler loaded: {scaler_path}')
        else:
            print(f'{Color.YELLOW}[WARN]{Color.RESET} Scaler not found, skipping normalization.')

    def predict(self, features: np.ndarray) -> tuple[float, bool]:
        """Returns (confidence, is_attack)."""
        if features.ndim == 1:
            features = features.reshape(1, -1)

        # Pad/trim to 20 features
        if features.shape[1] < 20:
            features = np.pad(features, ((0,0),(0, 20 - features.shape[1])))
        elif features.shape[1] > 20:
            features = features[:, :20]

        if self.scaler is not None:
            try:
                features = self.scaler.transform(features)
            except Exception:
                pass

        if self.model is not None:
            confidence = float(self.model.predict(features, verbose=0)[0][0])
        else:
            confidence = float(np.random.beta(1.5, 5))  # Biased toward normal

        is_attack = confidence >= self.threshold
        return confidence, is_attack

    def display_result(self, flow_num, confidence, is_attack, src_ip='?', dst_ip='?'):
        self.stats['total'] += 1
        if is_attack:
            self.stats['attacks'] += 1

        ts = datetime.now().strftime('%H:%M:%S.%f')[:-3]

        if is_attack:
            status  = f'{Color.RED}⚠  ATTACK DETECTED{Color.RESET}'
            alert   = f'{Color.RED}{Color.BOLD} 🚨{Color.RESET}' if confidence > 0.85 else ''
        else:
            status  = f'{Color.GREEN}✓  Normal{Color.RESET}'
            alert   = ''

        conf_str = f'{Color.RED}{confidence:.4f}{Color.RESET}' if is_attack else f'{Color.GREEN}{confidence:.4f}{Color.RESET}'
        print(f'[{ts}] Flow #{flow_num:<5} conf={conf_str}  {status}{alert}')

    def print_summary(self):
        elapsed = time.time() - self.stats['start']
        print(f'\n{Color.CYAN}{"="*55}{Color.RESET}')
        print(f'{Color.BOLD}  DETECTION SUMMARY{Color.RESET}')
        print(f'{Color.CYAN}{"="*55}{Color.RESET}')
        print(f'  Total flows    : {self.stats["total"]}')
        print(f'  Attacks found  : {Color.RED}{self.stats["attacks"]}{Color.RESET}')
        print(f'  Normal flows   : {Color.GREEN}{self.stats["total"] - self.stats["attacks"]}{Color.RESET}')
        dr = self.stats["attacks"] / max(self.stats["total"], 1) * 100
        print(f'  Detection rate : {dr:.1f}%')
        print(f'  Elapsed time   : {elapsed:.2f}s')
        print(f'{Color.CYAN}{"="*55}{Color.RESET}')


# ── Modes ────────────────────────────────────────────────────────────────────
def run_simulation(detector, n_flows=30):
    """Simulate a stream of network flows."""
    print(f'\n{Color.CYAN}{"="*55}{Color.RESET}')
    print(f'{Color.BOLD}  SIMULATION MODE — {n_flows} synthetic flows{Color.RESET}')
    print(f'{Color.CYAN}{"="*55}{Color.RESET}\n')

    for i in range(1, n_flows + 1):
        features = np.random.randn(20).astype(np.float32)
        confidence, is_attack = detector.predict(features)
        src_ip = f'192.168.{np.random.randint(0,255)}.{np.random.randint(1,255)}'
        dst_ip = f'10.0.0.{np.random.randint(1,50)}'
        detector.display_result(i, confidence, is_attack, src_ip, dst_ip)
        time.sleep(0.1)

    detector.print_summary()


def run_pcap(detector, pcap_file):
    """Replay a PCAP file and detect anomalies."""
    if not SCAPY_AVAILABLE:
        print('[ERR] Scapy required for PCAP mode. pip install scapy')
        return

    print(f'\n📂 Reading PCAP: {pcap_file}')
    pkts = rdpcap(pcap_file)
    print(f'Loaded {len(pkts)} packets\n')

    flow_num = 0
    for pkt in pkts:
        features = detector.extractor.extract_features(pkt)
        if features is None:
            continue
        flow_num += 1
        confidence, is_attack = detector.predict(features)
        detector.display_result(flow_num, confidence, is_attack)
        time.sleep(0.02)

    detector.print_summary()


def run_live(detector, interface='eth0'):
    """Capture live traffic and detect anomalies."""
    if not SCAPY_AVAILABLE:
        print('[ERR] Scapy required for live mode. pip install scapy')
        return

    flow_num = [0]

    def packet_callback(pkt):
        features = detector.extractor.extract_features(pkt)
        if features is None:
            return
        flow_num[0] += 1
        confidence, is_attack = detector.predict(features)
        detector.display_result(flow_num[0], confidence, is_attack)

    print(f'\n🔴 Live capture on interface: {interface}')
    print('   Press Ctrl+C to stop\n')
    try:
        sniff(iface=interface, prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print('\n[INFO] Capture stopped.')
        detector.print_summary()


# ── Entry point ──────────────────────────────────────────────────────────────
def main():
    banner = f"""
{Color.CYAN}{'='*55}
  ML-Based Network Anomaly Detector
  IIT Kharagpur — CS Term Project 2025-26
  Group: Durgesh | Shivansh | Shivam
{'='*55}{Color.RESET}"""
    print(banner)

    parser = argparse.ArgumentParser(description='Network Anomaly Detector')
    parser.add_argument('--mode',      choices=['simulate', 'pcap', 'live'], default='simulate')
    parser.add_argument('--file',      default='capture.pcap', help='PCAP file path')
    parser.add_argument('--interface', default='eth0',          help='Network interface')
    parser.add_argument('--model',     default='mlp_binary_model.h5')
    parser.add_argument('--scaler',    default='scaler_binary.pkl')
    parser.add_argument('--threshold', type=float, default=0.5)
    parser.add_argument('--flows',     type=int,   default=30, help='Flows in simulate mode')
    args = parser.parse_args()

    detector = NetworkAnomalyDetector(
        model_path=args.model,
        scaler_path=args.scaler,
        threshold=args.threshold
    )

    if args.mode == 'simulate':
        run_simulation(detector, n_flows=args.flows)
    elif args.mode == 'pcap':
        run_pcap(detector, args.file)
    elif args.mode == 'live':
        run_live(detector, args.interface)


if __name__ == '__main__':
    main()
