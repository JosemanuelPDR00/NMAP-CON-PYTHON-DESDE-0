#!/usr/bin/env python3
"""
nmap_auto.py
Mini-app para automatizar Nmap desde Python:
- Lanza escaneos
- Extrae puertos abiertos y servicios
- Genera reportes TXT/CSV/JSON

USO: python nmap_auto.py --target 192.168.1.10 --profile quick --ports 1-1024 --output report.json
"""

import argparse
import os
import json
import csv
import shutil
import subprocess
import sys
from datetime import datetime

# Intentamos usar python-nmap (más cómodo). Si no existe, caeremos a subprocess.
try:
    import nmap  # python-nmap
    HAVE_PY_NMAP = True
except ImportError:
    HAVE_PY_NMAP = False

REPORTS_DIR = "reports"
os.makedirs(REPORTS_DIR, exist_ok=True)

def run_nmap_with_pynmap(target, ports, profile):
    """
    Ejecuta nmap usando python-nmap (PortScanner).
    profile: 'quick' -> -sS -T4, 'service' -> -sV, 'udp' -> -sU, 'full' -> -p ports
    """
    scanner = nmap.PortScanner()
    args = ""
    if profile == "quick":
        args = "-sS -T4"
    elif profile == "service":
        args = "-sV -sS -T4"
    elif profile == "udp":
        args = "-sU -T4"
    elif profile == "full":
        args = "-sS -T4"
    # Si se especifican puertos, los pasamos
    port_arg = ports if ports else None

    # Launch scan
    if port_arg:
        scanner.scan(targets=target, ports=port_arg, arguments=args)
    else:
        scanner.scan(targets=target, arguments=args)

    return scanner

def run_nmap_subprocess(target, ports, profile):
    """
    Ejecuta nmap por subprocess y genera XML (-oX -) para parsear.
    Devuelve xml string.
    """
    args = ["nmap", "-oX", "-", target]
    if ports:
        args = ["nmap", "-p", ports, "-oX", "-", target]

    if profile == "quick":
        args = ["nmap", "-sS", "-T4", "-oX", "-", "-p", ports, target] if ports else ["nmap", "-sS", "-T4", "-oX", "-", target]
    elif profile == "service":
        args = ["nmap", "-sV", "-sS", "-T4", "-oX", "-", "-p", ports, target] if ports else ["nmap", "-sV", "-sS", "-T4", "-oX", "-", target]
    elif profile == "udp":
        args = ["nmap", "-sU", "-T4", "-oX", "-", "-p", ports, target] if ports else ["nmap", "-sU", "-T4", "-oX", "-", target]
    # Ejecutar
    try:
        xml = subprocess.check_output(args, stderr=subprocess.DEVNULL)
        return xml.decode()
    except subprocess.CalledProcessError as e:
        print("Error ejecutando nmap:", e)
        return None

def parse_pynmap(scanner):
    """
    Extrae resultados desde objeto PortScanner de python-nmap.
    Retorna lista de dicts: [{'port':..., 'protocol':..., 'state':..., 'service':...}, ...]
    """
    results = []
    for host in scanner.all_hosts():
        for proto in scanner[host].all_protocols():
            for port in sorted(scanner[host][proto].keys()):
                entry = scanner[host][proto][port]
                results.append({
                    "host": host,
                    "protocol": proto,
                    "port": port,
                    "state": entry.get("state"),
                    "service": entry.get("name"),
                    "product": entry.get("product"),
                    "version": entry.get("version"),
                })
    return results

def parse_nmap_xml(xml_string):
    """
    Parser ligero del XML de nmap usando ElementTree.
    Extrae puertos abiertos y servicios.
    """
    import xml.etree.ElementTree as ET
    results = []
    root = ET.fromstring(xml_string)
    for host in root.findall("host"):
        addr = host.find("address")
        host_ip = addr.get("addr") if addr is not None else "unknown"
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            portid = p.get("portid")
            proto = p.get("protocol")
            state_el = p.find("state")
            state = state_el.get("state") if state_el is not None else None
            service_el = p.find("service")
            service_name = service_el.get("name") if service_el is not None else None
            product = service_el.get("product") if service_el is not None else None
            version = service_el.get("version") if service_el is not None else None
            results.append({
                "host": host_ip,
                "protocol": proto,
                "port": int(portid),
                "state": state,
                "service": service_name,
                "product": product,
                "version": version,
            })
    return results

def save_report(results, target, profile, out_path, fmt="json"):
    """
    Guarda resultados en JSON/CSV/TXT
    """
    meta = {
        "target": target,
        "profile": profile,
        "timestamp": datetime.utcnow().isoformat()
    }
    if fmt == "json":
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump({"meta": meta, "results": results}, f, indent=2)
    elif fmt == "csv":
        keys = ["host", "protocol", "port", "state", "service", "product", "version"]
        with open(out_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=keys)
            w.writeheader()
            for r in results:
                w.writerow({k: r.get(k, "") for k in keys})
    else:  # txt
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(f"Report for {target} profile={profile}\nGenerated: {meta['timestamp']}\n\n")
            for r in results:
                f.write(f"{r['host']}:{r['port']}/{r['protocol']} -> {r['state']} - {r.get('service')} {r.get('product','')} {r.get('version','')}\n")
    print(f"Reporte guardado en {out_path}")

def main():
    parser = argparse.ArgumentParser(description="Mini Nmap automator")
    parser.add_argument("--target", required=True, help="IP o dominio a escanear")
    parser.add_argument("--ports", default="1-1024", help="Rango de puertos (ej: 1-1024 or 22,80,443)")
    parser.add_argument("--profile", choices=["quick","service","udp","full"], default="quick", help="Tipo de escaneo")
    parser.add_argument("--output", help="Nombre de archivo de salida (ext .json/.csv/.txt)")
    args = parser.parse_args()

    target = args.target
    ports = args.ports
    profile = args.profile

    print(f"[*] Escaneando {target} profile={profile} ports={ports}")
    start = datetime.now()

    # Ejecutar con python-nmap si está disponible
    if HAVE_PY_NMAP:
        scanner = run_nmap_with_pynmap(target, ports, profile)
        results = parse_pynmap(scanner)
    else:
        print("[i] python-nmap no disponible: usando subprocess + XML parsing")
        xml = run_nmap_subprocess(target, ports, profile)
        if not xml:
            print("Error al ejecutar nmap")
            sys.exit(1)
        results = parse_nmap_xml(xml)

    duration = datetime.now() - start
    print(f"[i] Escaneo finalizado en {duration}. Puertos encontrados: {len(results)}")

    # Preparar salida
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    out_basename = args.output if args.output else f"{target}_{profile}_{timestamp}.json"
    out_path = os.path.join(REPORTS_DIR, out_basename)
    fmt = "json"
    if out_path.endswith(".csv"):
        fmt = "csv"
    elif out_path.endswith(".txt"):
        fmt = "txt"

    save_report(results, target, profile, out_path, fmt=fmt)

if __name__ == "__main__":
    main()