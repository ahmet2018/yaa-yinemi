import subprocess
import requests
import dns.resolver
import ssl
import socket
from datetime import datetime

class WebScanner:
    def __init__(self, target_url):
        # URL temizleme
        self.raw_target = target_url.replace("http://", "").replace("https://", "").split('/')[0].split(':')[0]
        self.results = {
            "target": self.raw_target,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "open_ports": [],
            "http_headers": {},
            "ssl_info": {},
            "dns_records": {},
            "vulnerabilities": []
        }

    def scan_ports_nmap(self):
        """Nmap kullanarak hızlı port taraması yapar"""
        try:
            # Nmap komutu: -F (hızlı tarama), -T4 (hız seviyesi)
            # Not: Render'da nmap kurulu olmayabilir, bu yüzden hata kontrolü ekliyoruz.
            process = subprocess.Popen(['nmap', '-F', self.raw_target], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout, stderr = process.communicate()
            
            if "open" in stdout:
                lines = stdout.split('\n')
                for line in lines:
                    if "/tcp" in line and "open" in line:
                        port = line.split('/')[0].strip()
                        self.results["open_ports"].append(port)
        except FileNotFoundError:
            # Nmap kurulu değilse eski yönteme dön
            common_ports = [21, 22, 23, 25, 53, 80, 443, 3306, 8080]
            for port in common_ports:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.5)
                if sock.connect_ex((self.raw_target, port)) == 0:
                    self.results["open_ports"].append(str(port))
                sock.close()

    def check_headers(self):
        try:
            response = requests.get(f"http://{self.raw_target}", timeout=5, verify=False)
            self.results["http_headers"] = dict(response.headers)
            security_headers = ["Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Strict-Transport-Security"]
            for header in security_headers:
                if header not in response.headers:
                    self.results["vulnerabilities"].append(f"Eksik Güvenlik Başlığı: {header}")
        except:
            pass

    def check_ssl(self):
        try:
            context = ssl.create_default_context()
            with socket.create_connection((self.raw_target, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=self.raw_target) as ssock:
                    cert = ssock.getpeercert()
                    self.results["ssl_info"] = {"version": ssock.version(), "expires": cert['notAfter']}
        except:
            pass

    def run_all(self):
        self.scan_ports_nmap()
        self.check_headers()
        self.check_ssl()
        return self.results
