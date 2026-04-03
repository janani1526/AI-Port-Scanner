import eventlet
eventlet.monkey_patch()

from flask import Flask, request, jsonify, send_file, render_template
from flask_cors import CORS
from flask_socketio import SocketIO, emit
import requests
import os
import json
import datetime
import scanner
from ai_model import RiskModel
import report_gen

HISTORY_FILE = "scan_history.json"

def save_to_history(target_ip, os_type, ports_count, score):
    history = []
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                history = json.load(f)
        except:
            history = []
    
    new_entry = {
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "target_ip": target_ip,
        "os": os_type,
        "ports_count": ports_count,
        "score": score
    }
    history.insert(0, new_entry) # Add to top
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=4)

app = Flask(__name__)
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*", async_mode='eventlet')

def get_ip_details(ip):
    try:
        if ip in ['127.0.0.1', 'localhost', '::1']:
             return {"city": "Localhost", "country": "Core Interface", "isp": "System Bus", "region": "Kernel"}
        
        # Check if it is a private IP range
        if ip.startswith(('192.168.', '10.', '172.16.')):
             return {"city": "Private Network", "country": "LAN", "isp": "Local Router", "region": "Internal"}

        response = requests.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,isp", timeout=3)
        data = response.json()
        if data['status'] == 'success':
            return data
    except:
        pass
    return {"city": "Unknown", "country": "Internet", "isp": "Unknown Provider", "region": "External"}

# Store last scan results in memory
last_scan_results = []
last_target_ip = ""
last_os = ""
last_score = 100
last_ip_info = {}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/results')
def results():
    return render_template('results.html')

@app.route('/settings')
def settings():
    return render_template('settings.html')

@app.route('/vulnerabilities')
def vulnerabilities():
    # Pass the training data to show common risks
    from ai_model import training_data
    return render_template('vulnerabilities.html', vulnerabilities=training_data)

@app.route('/history')
def history():
    history_data = []
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                history_data = json.load(f)
        except:
             history_data = []
    return render_template('history.html', history_data=history_data)

@app.route('/get_last_result')
def get_last_result():
    if not last_scan_results and not last_target_ip:
        return jsonify({"status": "error", "message": "No scan results available"}), 404
    return jsonify({
        "status": "success",
        "results": last_scan_results,
        "os": last_os,
        "ip": last_target_ip,
        "ip_info": last_ip_info,
        "total_open": len(last_scan_results),
        "score": last_score
    })

# Initialize AI model
risk_predictor = RiskModel()
risk_predictor.load()

@app.route('/scan', methods=['POST'])
def run_scan():
    global last_scan_results, last_target_ip, last_os, last_score, last_ip_info
    
    # 0. RESET PREVIOUS RESULTS
    last_scan_results = []
    last_target_ip = ""
    last_os = ""
    last_ip_info = {}
    last_score = 100

    data = request.json
    target_ip = data.get('ip', '127.0.0.1').strip()
    if not target_ip: target_ip = '127.0.0.1'
    
    scan_type = data.get('scan_type', 'quick') # 'quick' or 'deep'
    
    # Get Geolocation & Environment
    last_ip_info = get_ip_details(target_ip)
    
    # Check if host is online
    if not scanner.check_host(target_ip):
         # If ping fails, we still try to scan but warn the user in the logs
         print(f"Warning: {target_ip} did not respond to ping, but proceeding with scan.")
         # return jsonify({"status": "error", "message": "Host is offline or ICMP is blocked."}), 400

    if scan_type == 'quick':
        start_port, end_port = 1, 1024
    else:
        start_port = int(data.get('start_port', 1))
        end_port = int(data.get('end_port', 65535))
    
    # 1. Start Port Scan
    def port_callback(p):
        socketio.emit('port_found', p)

    open_ports = scanner.start_scan(target_ip, start_port, end_port, callback=port_callback)
    
    # 2. Predict Risks with AI
    analyzed_results = []
    score_deduction = 0
    for p in open_ports:
        analysis = risk_predictor.predict(p['port'], p['service'])
        risk_level = analysis['risk_level']
        
        # Add CVE Lookup link placeholder
        p['cve_link'] = f"https://nvd.nist.gov/vuln/search/results?form_type=Basic&results_type=overview&query={p['service']}&search_type=all"
        
        if risk_level == 'High': score_deduction += 20
        elif risk_level == 'Medium': score_deduction += 10
        else: score_deduction += 2

        p.update(analysis)
        analyzed_results.append(p)
        
    # 3. Detect OS
    os_detected = scanner.detect_os(target_ip)
    sec_score = max(0, 100 - score_deduction)
    
    last_scan_results = analyzed_results
    last_target_ip = target_ip
    last_os = os_detected
    last_score = sec_score
    
    # Save to persistent history
    save_to_history(target_ip, os_detected, len(analyzed_results), sec_score)
    
    return jsonify({
        "status": "success",
        "results": analyzed_results,
        "os": os_detected,
        "ip_info": last_ip_info,
        "score": sec_score
    })

@app.route('/download_report', methods=['GET'])
def download_report():
    if not last_scan_results and not last_target_ip:
        return jsonify({"error": "No scan results available"}), 400
        
    filename = f"scan_report_{last_target_ip.replace('.', '_')}.pdf"
    report_gen.generate_pdf_report(filename, last_scan_results, last_target_ip, last_os)
    
    return send_file(filename, as_attachment=True)

if __name__ == '__main__':
    socketio.run(app, debug=True, port=5000)

