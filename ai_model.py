import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import pickle
import os

# Sample training data for AI Risk Level Prediction
training_data = [
    {"port": 21, "service": "FTP", "risk_level": "High", "mitigation": "Use SFTP or disable if not needed.", "description": "File Transfer Protocol is inherently insecure as it sends credentials in plaintext.", "impact": "Data theft, unauthorized access, credential sniffing."},
    {"port": 22, "service": "SSH", "risk_level": "Low", "mitigation": "Ensure key-based authentication is used.", "description": "Secure Shell provides encrypted remote access.", "impact": "Brute-force attempts if password-based authentication is enabled."},
    {"port": 23, "service": "TELNET", "risk_level": "High", "mitigation": "Unencrypted. Use SSH instead.", "description": "Telnet is an old protocol that sends all traffic, including passwords, in the clear.", "impact": "Total system compromise via credential interception."},
    {"port": 25, "service": "SMTP", "risk_level": "Medium", "mitigation": "Configure mail server safely.", "description": "Simple Mail Transfer Protocol for sending emails.", "impact": "Email spoofing, spam relaying, or sensitive data leakage."},
    {"port": 53, "service": "DNS", "risk_level": "Low", "mitigation": "Keep DNS software patched.", "description": "Domain Name System resolution.", "impact": "DNS cache poisoning, DoS attacks (if misconfigured)."},
    {"port": 80, "service": "HTTP", "risk_level": "Medium", "mitigation": "Enforce HTTPS redirect.", "description": "Unencrypted web traffic.", "impact": "Man-in-the-middle (MITM) attacks, cookie theft."},
    {"port": 135, "service": "EPMAP", "risk_level": "Medium", "mitigation": "Restrict access to trusted IPs only.", "description": "Windows RPC Endpoint Mapper.", "impact": "Remote code execution vulnerabilities, information gathering."},
    {"port": 443, "service": "HTTPS", "risk_level": "Low", "mitigation": "Keep system and certificates updated.", "description": "Encrypted web traffic using SSL/TLS.", "impact": "Vulnerable to outdated TLS versions (e.g., TLS 1.0)."},
    {"port": 445, "service": "SMB", "risk_level": "High", "mitigation": "Block if not used internally; potential Ransomware entry.", "description": "Server Message Block, used for file sharing on Windows.", "impact": "WannaCry/NotPetya style ransomware, unauthorized file access."},
    {"port": 445, "service": "MICROSOFT-DS", "risk_level": "High", "mitigation": "Block if not used internally; potential Ransomware entry.", "description": "Server Message Block (SMB) on port 445.", "impact": "High-risk ransomware target, data theft."},
    {"port": 1433, "service": "MSSQL", "risk_level": "High", "mitigation": "Restrict IP access; use strong auth.", "description": "Microsoft SQL Server database access.", "impact": "SQL injection, data breach, administrative access gain."},
    {"port": 3306, "service": "MYSQL", "risk_level": "High", "mitigation": "Disable remote access; use strong password.", "description": "MySQL database access.", "impact": "Sensitive data exposure, brute-force attacks."},
    {"port": 3389, "service": "RDP", "risk_level": "High", "mitigation": "Use VPN or gateway for remote access.", "description": "Remote Desktop Protocol.", "impact": "BlueKeep vulnerability, brute-force, unauthorized access."},
    {"port": 5432, "service": "POSTGRESQL", "risk_level": "High", "mitigation": "Configure pg_hba.conf for strict access.", "description": "PostgreSQL database access.", "impact": "Database exploitation, data leak."},
    {"port": 8080, "service": "HTTP-PROXY", "risk_level": "Medium", "mitigation": "Verify proxy configurations.", "description": "Alternative HTTP port, often for proxies or dev servers.", "impact": "Vulnerable web apps, open proxy abuse."},
]

class RiskModel:
    def __init__(self):
        self.model = RandomForestClassifier()
        self.le_service = LabelEncoder()
        self.le_risk = LabelEncoder()
        
    def train(self):
        df = pd.DataFrame(training_data)
        X = df[['port', 'service']]
        y = df['risk_level']
        
        X['service_enc'] = self.le_service.fit_transform(X['service'])
        y_enc = self.le_risk.fit_transform(y)
        
        self.model.fit(X[['port', 'service_enc']], y_enc)
        
        # Save model and encoders
        with open('risk_model.pkl', 'wb') as f:
            pickle.dump((self.model, self.le_service, self.le_risk), f)
            
    def load(self):
        if os.path.exists('risk_model.pkl'):
            with open('risk_model.pkl', 'rb') as f:
                self.model, self.le_service, self.le_risk = pickle.load(f)
        else:
            self.train()
            
    def predict(self, port, service_name):
        try:
            # Normalize service name for matching
            service_norm = service_name.upper() if service_name else "UNKNOWN"
            
            # 1. Direct match by port (highly reliable for common ports)
            for item in training_data:
                if item['port'] == port:
                    return {
                        "risk_level": item['risk_level'],
                        "mitigation": item['mitigation'],
                        "description": item['description'],
                        "impact": item['impact']
                    }

            # 2. Check if the normalized service name exists in training data
            if service_norm in [s.upper() for s in self.le_service.classes_]:
                actual_label = next(s for s in self.le_service.classes_ if s.upper() == service_norm)
                service_enc = self.le_service.transform([actual_label])[0]
                
                prediction = self.model.predict([[port, service_enc]])
                risk_label = self.le_risk.inverse_transform(prediction)[0]
                
                # Find detailed info from data by service name match
                for item in training_data:
                    if item['service'].upper() == service_norm:
                        return {
                            "risk_level": risk_label,
                            "mitigation": item['mitigation'],
                            "description": item['description'],
                            "impact": item['impact']
                        }

            # Fallback for truly unknown services
            return {
                "risk_level": "Unknown",
                "mitigation": "Manual security review of the service is advised.",
                "description": f"The service identified as '{service_name}' on port {port} is not recognized by the current AI model.",
                "impact": "Unassessed security risk area."
            }
        except Exception as e:
            return {
                "risk_level": "Medium",
                "mitigation": "Manual review needed.",
                "description": f"Error during AI analysis: {str(e)}",
                "impact": "Unknown security risk."
            }


# Initialize the model on script load
risk_predictor = RiskModel()
risk_predictor.load()
