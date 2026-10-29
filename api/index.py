from http.server import BaseHTTPRequestHandler
import json

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        
        payload = {
            "status": "healthy",
            "service": "PegBit Witness™ Cryptographic Evidence & Non-Repudiation Engine",
            "version": "1.0.0",
            "standards": [
                "ISO/IEC 42001:2023",
                "Federal Rules of Evidence FRE 902(13)",
                "EU AI Act Article 12 (Traceability)",
                "NIST AI RMF 1.0 (Measure 2.5)"
            ],
            "runtime": "production-sovereign",
            "verification_engine": "Web Crypto / FIPS SHA-256 + RFC 3161 Merkle Tree"
        }
        
        self.wfile.write(json.dumps(payload, indent=2).encode("utf-8"))
        return
