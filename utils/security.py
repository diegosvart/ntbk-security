"""Utilidades para verificaciones de seguridad en Windows."""
import subprocess
import json
import psutil
from typing import Dict, List, Any, Optional


def run_powershell(command: str) -> Optional[str]:
    """
    Ejecuta un comando de PowerShell y retorna la salida.
    
    Args:
        command: Comando de PowerShell a ejecutar
        
    Returns:
        Salida del comando o None si hay error
    """
    try:
        result = subprocess.run(
            ['powershell', '-Command', command],
            capture_output=True,
            text=True,
            timeout=30
        )
        return result.stdout.strip() if result.returncode == 0 else None
    except Exception as e:
        print(f"Error ejecutando PowerShell: {e}")
        return None


def get_defender_status() -> Dict[str, Any]:
    """
    Obtiene el estado de Windows Defender.
    
    Returns:
        Diccionario con estado de Defender
    """
    command = "Get-MpComputerStatus | ConvertTo-Json"
    output = run_powershell(command)
    
    if not output:
        return {
            "status": "UNKNOWN",
            "updated": False,
            "last_scan": "N/A",
            "error": "No se pudo obtener estado de Defender"
        }
    
    try:
        data = json.loads(output)
        return {
            "status": "ACTIVE" if data.get("AntivirusEnabled") else "INACTIVE",
            "updated": data.get("AntivirusSignatureAge", 999) < 7,  # Actualizado en últimos 7 días
            "last_scan": str(data.get("QuickScanEndTime", "N/A"))[:10],
            "realtime_protection": data.get("RealTimeProtectionEnabled", False),
            "signature_age_days": data.get("AntivirusSignatureAge", "N/A")
        }
    except json.JSONDecodeError:
        return {
            "status": "ERROR",
            "updated": False,
            "last_scan": "N/A",
            "error": "Error parseando respuesta de Defender"
        }


def get_firewall_status() -> Dict[str, str]:
    """
    Obtiene el estado del Firewall de Windows para los 3 perfiles.
    
    Returns:
        Diccionario con estado de cada perfil
    """
    command = "Get-NetFirewallProfile | Select-Object Name, Enabled | ConvertTo-Json"
    output = run_powershell(command)
    
    if not output:
        return {
            "domain": "UNKNOWN",
            "private": "UNKNOWN",
            "public": "UNKNOWN",
            "error": "No se pudo obtener estado del Firewall"
        }
    
    try:
        data = json.loads(output)
        # Manejar tanto lista como objeto único
        profiles = data if isinstance(data, list) else [data]
        
        result = {}
        for profile in profiles:
            name = profile.get("Name", "").lower()
            enabled = profile.get("Enabled", False)
            result[name] = "ON" if enabled else "OFF"
        
        return {
            "domain": result.get("domain", "UNKNOWN"),
            "private": result.get("private", "UNKNOWN"),
            "public": result.get("public", "UNKNOWN")
        }
    except json.JSONDecodeError:
        return {
            "domain": "ERROR",
            "private": "ERROR",
            "public": "ERROR",
            "error": "Error parseando respuesta del Firewall"
        }


def get_open_ports(suspicious_ports: List[int]) -> List[Dict[str, Any]]:
    """
    Obtiene lista de puertos abiertos y los clasifica por riesgo.
    
    Args:
        suspicious_ports: Lista de puertos considerados sospechosos
        
    Returns:
        Lista de puertos abiertos con información
    """
    open_ports = []
    seen_ports = set()
    
    try:
        for conn in psutil.net_connections(kind='inet'):
            if conn.status == 'LISTEN' and conn.laddr:
                port = conn.laddr.port
                
                # Evitar duplicados
                if port in seen_ports:
                    continue
                seen_ports.add(port)
                
                # Obtener información del proceso
                process_name = "UNKNOWN"
                try:
                    if conn.pid:
                        proc = psutil.Process(conn.pid)
                        process_name = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
                
                # Clasificar riesgo
                risk = "HIGH" if port in suspicious_ports else "LOW"
                if port < 1024 and port not in [80, 443, 22, 21, 25]:
                    risk = "MEDIUM"
                
                open_ports.append({
                    "port": port,
                    "process": process_name,
                    "risk": risk
                })
        
        return sorted(open_ports, key=lambda x: x['port'])
    except Exception as e:
        print(f"Error obteniendo puertos abiertos: {e}")
        return []


def get_suspicious_processes(cpu_threshold: int, network_threshold: int) -> List[Dict[str, Any]]:
    """
    Detecta procesos sospechosos por alto uso de CPU o red.
    
    Args:
        cpu_threshold: Umbral de CPU (%)
        network_threshold: Umbral de red (bytes/s)
        
    Returns:
        Lista de procesos sospechosos
    """
    suspicious = []
    
    try:
        for proc in psutil.process_iter(['pid', 'name', 'cpu_percent', 'connections']):
            try:
                info = proc.info
                cpu = info.get('cpu_percent', 0)
                
                # Verificar alto uso de CPU
                if cpu > cpu_threshold:
                    suspicious.append({
                        "pid": info['pid'],
                        "name": info['name'],
                        "cpu_percent": cpu,
                        "reason": "Alto uso de CPU"
                    })
                
                # Verificar alto tráfico de red (simplificado)
                connections = info.get('connections', [])
                if connections and len(connections) > 50:
                    suspicious.append({
                        "pid": info['pid'],
                        "name": info['name'],
                        "connections": len(connections),
                        "reason": "Muchas conexiones de red"
                    })
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        return suspicious
    except Exception as e:
        print(f"Error detectando procesos sospechosos: {e}")
        return []


def get_active_connections() -> List[Dict[str, Any]]:
    """
    Obtiene lista de conexiones activas a IPs externas.
    
    Returns:
        Lista de conexiones activas
    """
    connections = []
    
    try:
        for conn in psutil.net_connections(kind='inet'):
            if conn.status == 'ESTABLISHED' and conn.raddr:
                # Obtener nombre del proceso
                process_name = "UNKNOWN"
                try:
                    if conn.pid:
                        proc = psutil.Process(conn.pid)
                        process_name = proc.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
                
                connections.append({
                    "remote_ip": conn.raddr.ip,
                    "remote_port": conn.raddr.port,
                    "local_port": conn.laddr.port if conn.laddr else 0,
                    "process": process_name,
                    "pid": conn.pid
                })
        
        return connections
    except Exception as e:
        print(f"Error obteniendo conexiones activas: {e}")
        return []


def check_admin_privileges() -> bool:
    """
    Verifica si el script se está ejecutando con privilegios de administrador.
    
    Returns:
        True si tiene privilegios de administrador
    """
    try:
        import ctypes
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except:
        return False
