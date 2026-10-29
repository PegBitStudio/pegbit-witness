from http.server import BaseHTTPRequestHandler
import json

class handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        
        response = {
            "status": "online",
            "service": "PegBit Witness™ Cryptographic Engine",
            "version": "1.0.0",
            "standards": [
                "ISO/IEC 42001:2023",
                "Federal Rules of Evidence FRE 902(13)",
                "EU AI Act Article 12",
                "NIST AI RMF 1.0"
            ],
            "endpoints": {
                "dashboard": "/",
                "verifier": "/verifier",
                "brief": "/brief",
                "proposal": "/proposal"
            }
        }
        self.wfile.write(json.dumps(response, indent=2).encode("utf-8"))
        return

app = handler
