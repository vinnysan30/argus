#!/usr/bin/env python3
import datetime
import ipaddress
import os
import re
import shlex
import socket
import subprocess
import sys

BANNER = r"""
    ___    ____  ______  ____  _____
   /   |  / __ \/ ____/ / / / / ___/
  / /| | / /_/ / / __  / / /  \__ \ 
 / ___ |/ _, _/ /_/ / / /_/  ___/ / 
/_/  |_/_/ |_|\____/  \____/ /____/  
  [ ARGUS CLI - Scanner de Rede ]
"""

LOG_DIR = os.path.join(os.path.expanduser("~" + os.environ.get("SUDO_USER", "")) if os.environ.get("SUDO_USER") else os.path.expanduser("~"), "Downloads")
HOSTS = {}
LAST_SCAN_META = {}


def rodar(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def detectar_rede_local():
    rc, out, _ = rodar(["ip", "-4", "-o", "route", "get", "1.1.1.1"])
    if rc == 0:
        m_dev = re.search(r"\bdev\s+(\S+)", out)
        m_src = re.search(r"\bsrc\s+(\d+\.\d+\.\d+\.\d+)", out)
        iface = m_dev.group(1) if m_dev else None
        src_ip = m_src.group(1) if m_src else None
        if iface and src_ip:
            rc2, out2, _ = rodar(["ip", "-4", "-o", "addr", "show", "dev", iface])
            if rc2 == 0:
                m_cidr = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", out2)
                if m_cidr:
                    net = ipaddress.ip_network(m_cidr.group(1), strict=False)
                    return str(net), iface, src_ip
    return "192.168.1.0/24", "desconhecida", "0.0.0.0"


def classificar_aparelho(vendor, ports, os_hint):
    v = (vendor or "").lower()
    o = (os_hint or "").lower()
    p = set(ports)
    p_nums = {int(str(x).split()[0]) for x in p}

    if any(k in v for k in ["apple", "iphone", "ipad"]):
        return "Dispositivo Apple (iPhone/iPad/Mac)"
    if any(k in v for k in ["samsung", "xiaomi", "motorola", "realme", "oppo", "vivo", "huawei"]):
        return "Smartphone / Dispositivo Móvel"
    if "windows" in o or ({135, 139, 445, 5357} & p_nums):
        return "Computador Windows"
    if any(k in v for k in ["tp-link", "intelbras", "mikrotik", "ubiquiti", "huawei", "arris", "zte", "netgear", "asus"]):
        return "Roteador / Equipamento de Rede"
    if any(k in v for k in ["lg electronics", "sony", "roku", "chromecast", "tcl", "hisense"]):
        return "Smart TV / Mídia"
    if any(k in v for k in ["espressif", "tuya", "sonoff", "shelly"]):
        return "Dispositivo IoT / Casa Inteligente"
    if "linux" in o or 22 in p_nums:
        return "Computador / Servidor Linux"
    if 9100 in p_nums or 631 in p_nums:
        return "Impressora de Rede"
    if 62078 in p_nums:
        return "iPhone / iPad"
    return "Aparelho Genérico / Não Identificado"

def varrer_rede():
    global HOSTS, LAST_SCAN_META
    cidr, iface, src_ip = detectar_rede_local()
    print(f"[*] Interface: {iface} | Seu IP: {src_ip} | Rede: {cidr}")
    print("[*] Varrendo rede (aguarde)...")

    rc, out, err = rodar(["nmap", "-sn", cidr])
    if rc != 0:
        print(f"[!] Erro no nmap: {err.strip() or 'falha desconhecida'}")
        return

    HOSTS = {}
    atual = None
    for linha in out.splitlines():
        m_ip = re.match(r"^Nmap scan report for (.+)$", linha.strip())
        if m_ip:
            alvo = m_ip.group(1)
            m_paren = re.search(r"\(([\d.]+)\)", alvo)
            ip = m_paren.group(1) if m_paren else alvo
            hostname = alvo.split(" ")[0] if m_paren else ""
            atual = {
                "ip": ip,
                "hostname": hostname,
                "mac": "N/D",
                "vendor": "Desconhecido",
                "ports": [],
                "os_hint": "",
                "raw_nmap": "",
            }
            HOSTS[ip] = atual
            continue

        if atual:
            m_mac = re.search(r"MAC Address:\s+([0-9A-F:]{17})\s*(?:\((.+)\))?", linha, re.I)
            if m_mac:
                atual["mac"] = m_mac.group(1).upper()
                atual["vendor"] = (m_mac.group(2) or "Desconhecido").strip()

    LAST_SCAN_META = {
        "cidr": cidr,
        "iface": iface,
        "src_ip": src_ip,
        "timestamp": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

    if not HOSTS:
        print("[!] Nenhum aparelho respondeu.")
        return

    print(f"\n[+] {len(HOSTS)} aparelho(s) encontrado(s):")
    print(f"{'IP':<16} {'MAC':<18} {'FABRICANTE'}")
    print("-" * 64)
    for ip in sorted(HOSTS.keys(), key=lambda x: tuple(map(int, x.split(".")))):
        h = HOSTS[ip]
        print(f"{h['ip']:<16} {h['mac']:<18} {h['vendor']}")



def raio_x_porta(ip, porta, timeout=1.5):
    info = {"port": porta, "banner": "", "http_title": ""}
    porta_int = int(porta)
    http_ports = {80, 8080, 8000, 8888, 18080}
    try:
        with socket.create_connection((ip, porta_int), timeout=timeout) as sock:
            sock.settimeout(timeout)
            if porta_int in http_ports:
                req = f"HEAD / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode()
                sock.sendall(req)
                data = sock.recv(2048).decode("latin-1", errors="ignore")
                if data:
                    server = re.search(r"(?im)^server:\s*(.+)$", data)
                    if server:
                        info["banner"] = re.sub(r"[^\x20-\x7e]", "", server.group(1).strip())[:80]
                    else:
                        primeira = data.splitlines()[0].strip()[:80]
                        info["banner"] = re.sub(r"[^\x20-\x7e]", "", primeira)
                with socket.create_connection((ip, porta_int), timeout=timeout) as gs:
                    gs.settimeout(timeout)
                    gs.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
                    chunks = []
                    total = 0
                    while total < 32768:
                        part = gs.recv(4096)
                        if not part:
                            break
                        chunks.append(part)
                        total += len(part)
                        if b"</title>" in b"".join(chunks).lower():
                            break
                    body = b"".join(chunks).decode("latin-1", errors="ignore")
                    title = re.search(r"(?is)<title[^>]*>(.*?)</title>", body)
                    if title:
                        info["http_title"] = re.sub(r"\s+", " ", title.group(1)).strip()[:80]
            else:
                data = sock.recv(512).decode("latin-1", errors="ignore")
                if data:
                    linha = data.splitlines()[0].strip()[:80]
                    info["banner"] = re.sub(r"[^\x20-\x7e]", "", linha)
    except Exception:
        pass
    return info
def inspecionar_ip(ip):
    if ip not in HOSTS:
        HOSTS[ip] = {
            "ip": ip,
            "hostname": "",
            "mac": "N/D",
            "vendor": "Desconhecido",
            "ports": [],
            "os_hint": "",
            "raw_nmap": "",
        }

    print(f"[*] Coletando detalhes de {ip}...")
    rc, out, err = rodar(["nmap", "-sS", "-T4", "--top-ports", "1000", "-O", "--osscan-guess", ip])
    if rc != 0:
        rc, out, err = rodar(["nmap", "-sT", "-T4", "--top-ports", "1000", ip])

    h = HOSTS[ip]
    h["raw_nmap"] = out if rc == 0 else (err or "Falha ao executar nmap")

    ports = []
    os_hint = ""
    for linha in out.splitlines():
        m_p = re.match(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)", linha.strip())
        if m_p:
            ports.append(f"{m_p.group(1)} ({m_p.group(3)})")
        m_mac = re.search(r"MAC Address:\s+([0-9A-F:]{17})\s*(?:\((.+)\))?", linha, re.I)
        if m_mac:
            h["mac"] = m_mac.group(1).upper()
            if m_mac.group(2):
                h["vendor"] = m_mac.group(2).strip()
        if "OS details:" in linha or "Aggressive OS guesses:" in linha:
            os_hint = linha.split(":", 1)[1].strip()

    h["ports"] = sorted(set(ports))
    raio_x = []
    for item in ports[:10]:
        m_num = re.match(r"^(\d+)", str(item))
        if m_num:
            rx = raio_x_porta(ip, m_num.group(1))
            if rx["banner"] or rx["http_title"]:
                raio_x.append(rx)
    h["raio_x"] = raio_x
    h["os_hint"] = os_hint
    tipo = classificar_aparelho(h["vendor"], h["ports"], h["os_hint"])
    h["tipo"] = tipo

    print("\n" + "=" * 60)
    print(f"RELATORIO ARGUS - {ip}")
    print("=" * 60)
    print(f"Tipo provavel : {tipo}")
    print(f"Fabricante    : {h['vendor']}")
    print(f"MAC           : {h['mac']}")
    print(f"Hostname      : {h['hostname'] or 'N/D'}")
    print(f"Portas abertas: {', '.join(map(str, h['ports'])) if h['ports'] else 'Nenhuma nas top 1000'}")
    if h.get("raio_x"):
        print("Raio-X:")
        for rx in h["raio_x"]:
            partes = [f"porta {rx['port']}"]
            if rx["banner"]:
                partes.append(f"banner={rx['banner']}")
            if rx["http_title"]:
                partes.append(f"titulo={rx['http_title']}")
            print("  - " + " | ".join(partes))
    elif h.get("ports"):
        print("Raio-X: Nenhum banner/titulo detectado")
    print(f"Dica de SO    : {h['os_hint'] or 'N/D'}")
    print("=" * 60)


def salvar_log_ip(ip):
    h = HOSTS.get(ip)
    if not h:
        print(f"[!] IP {ip} ainda nao foi consultado. Rode 'infor {ip}' antes.")
        return

    os.makedirs(LOG_DIR, exist_ok=True)
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_ip = ip.replace(".", "_")
    rel_path = os.path.join(LOG_DIR, f"relatorio_{safe_ip}_{stamp}.txt")
    log_path = os.path.join(LOG_DIR, f"log_{safe_ip}_{stamp}.log")

    tipo = h.get("tipo") or classificar_aparelho(h["vendor"], h["ports"], h["os_hint"])
    rel_texto = (
        f"ARGUS - RELATORIO DE DISPOSITIVO\n"
        f"Data/Hora     : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"IP            : {ip}\n"
        f"Tipo provavel : {tipo}\n"
        f"Fabricante    : {h['vendor']}\n"
        f"MAC           : {h['mac']}\n"
        f"Hostname      : {h['hostname'] or 'N/D'}\n"
        f"Portas abertas: {', '.join(map(str, h['ports'])) if h['ports'] else 'Nenhuma nas top 1000'}\n"
        f"Dica de SO    : {h['os_hint'] or 'N/D'}\n"
    )
    with open(rel_path, "w", encoding="utf-8") as f:
        f.write(rel_texto)

    with open(log_path, "w", encoding="utf-8") as f:
        f.write(f"SCAN META: {LAST_SCAN_META}\n")
        f.write(rel_texto + "\n--- SAIDA NMAP ---\n")
        f.write(h.get("raw_nmap", ""))

    print(f"[+] Relatorio salvo em: {rel_path}")
    print(f"[+] Log salvo em      : {log_path}")


def ajuda():
    print("Comandos disponiveis:")
    print("  scan             -> varre a rede e lista os IPs")
    print("  infor <ip>       -> mostra tipo do aparelho e detalhes na tela")
    print("  salvar log <ip>  -> salva o relatorio e o log desse IP")
    print("  ajuda            -> mostra esta ajuda")
    print("  sair             -> encerra o ARGUS")


def main():
    if os.geteuid() != 0:
        os.execvp("sudo", ["sudo", "python3", os.path.abspath(__file__), *os.sys.argv[1:]])
    print(BANNER)
    ajuda()
    print()
    varrer_rede()

    while True:
        try:
            entrada = input("\nargus> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nSaindo...")
            break

        if not entrada:
            continue

        partes = shlex.split(entrada)
        cmd = partes[0].lower()

        if cmd in ("sair", "exit", "quit"):
            break
        elif cmd in ("ajuda", "help"):
            ajuda()
        elif cmd in ("scan", "varrer"):
            varrer_rede()
        elif cmd in ("infor", "info") and len(partes) == 2:
            inspecionar_ip(partes[1])
        elif cmd == "salvar" and len(partes) == 3 and partes[1].lower() == "log":
            salvar_log_ip(partes[2])
        else:
            print("[!] Comando invalido. Use: scan | infor <ip> | salvar log <ip> | ajuda | sair")


if __name__ == "__main__":
    main()
