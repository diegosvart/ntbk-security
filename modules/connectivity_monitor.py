"""Módulo de monitoreo de conectividad básica."""
import socket
import subprocess
import platform
from typing import Dict, List, Any


def check_internet_connection(test_hosts: List[str]) -> Dict[str, Any]:
    """
    Verifica conexión a Internet probando múltiples hosts DNS.
    
    Args:
        test_hosts: Lista de IPs para probar (ej: ["8.8.8.8", "1.1.1.1"])
        
    Returns:
        Diccionario con estado de conexión
    """
    successful_hosts = []
    
    for host in test_hosts:
        try:
            socket.create_connection((host, 53), timeout=3)
            successful_hosts.append(host)
        except (socket.timeout, socket.error):
            continue
    
    if successful_hosts:
        return {
            "status": "OK",
            "reachable_hosts": successful_hosts,
            "total_tested": len(test_hosts)
        }
    else:
        return {
            "status": "FAILED",
            "reachable_hosts": [],
            "total_tested": len(test_hosts)
        }


def measure_latency(host: str = "8.8.8.8") -> Dict[str, Any]:
    """
    Mide latencia a un host específico usando ping.
    
    Args:
        host: IP o dominio para medir latencia
        
    Returns:
        Diccionario con latencia en ms
    """
    try:
        # Comando ping según el sistema operativo
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        command = ['ping', param, '1', host]
        
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            # Parsear latencia de la salida
            output = result.stdout
            if 'tiempo=' in output or 'time=' in output:
                # Buscar el valor de tiempo
                for line in output.split('\n'):
                    if 'tiempo=' in line or 'time=' in line:
                        # Extraer número de ms
                        parts = line.split('=')
                        for part in parts:
                            if 'ms' in part:
                                latency_str = part.split('ms')[0].strip()
                                try:
                                    latency = int(float(latency_str))
                                    return {
                                        "status": "OK",
                                        "latency_ms": latency,
                                        "host": host
                                    }
                                except ValueError:
                                    continue
            
            # Si no se pudo parsear pero el ping fue exitoso
            return {
                "status": "OK",
                "latency_ms": 0,
                "host": host,
                "note": "Ping exitoso pero no se pudo medir latencia exacta"
            }
        else:
            return {
                "status": "FAILED",
                "latency_ms": 9999,
                "host": host,
                "error": "Ping falló"
            }
            
    except subprocess.TimeoutExpired:
        return {
            "status": "TIMEOUT",
            "latency_ms": 9999,
            "host": host,
            "error": "Timeout en ping"
        }
    except Exception as e:
        return {
            "status": "ERROR",
            "latency_ms": 9999,
            "host": host,
            "error": str(e)
        }


def check_gateway() -> Dict[str, Any]:
    """
    Verifica conexión al gateway/router local.
    
    Returns:
        Diccionario con estado del gateway
    """
    try:
        # Obtener gateway en Windows
        result = subprocess.run(
            ['ipconfig'],
            capture_output=True,
            text=True,
            timeout=5
        )
        
        if result.returncode == 0:
            output = result.stdout
            gateway_ip = None
            
            # Buscar "Puerta de enlace predeterminada" o "Default Gateway"
            for line in output.split('\n'):
                if 'puerta de enlace' in line.lower() or 'default gateway' in line.lower():
                    parts = line.split(':')
                    if len(parts) > 1:
                        ip = parts[1].strip()
                        if ip and ip != '':
                            gateway_ip = ip
                            break
            
            if gateway_ip:
                # Intentar hacer ping al gateway
                try:
                    socket.create_connection((gateway_ip, 80), timeout=2)
                    reachable = True
                except:
                    reachable = False
                
                return {
                    "status": "OK" if reachable else "UNREACHABLE",
                    "gateway_ip": gateway_ip,
                    "reachable": reachable
                }
            else:
                return {
                    "status": "NOT_FOUND",
                    "gateway_ip": None,
                    "reachable": False,
                    "error": "No se encontró gateway"
                }
        else:
            return {
                "status": "ERROR",
                "gateway_ip": None,
                "reachable": False,
                "error": "Error ejecutando ipconfig"
            }
            
    except Exception as e:
        return {
            "status": "ERROR",
            "gateway_ip": None,
            "reachable": False,
            "error": str(e)
        }


def run_connectivity_checks(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ejecuta todas las verificaciones de conectividad.
    
    Args:
        config: Configuración con hosts y umbrales
        
    Returns:
        Diccionario con resultados de conectividad y alertas
    """
    connectivity_config = config.get('connectivity', {})
    
    # Ejecutar verificaciones
    internet = check_internet_connection(
        connectivity_config.get('test_hosts', ['8.8.8.8', '1.1.1.1'])
    )
    latency = measure_latency(connectivity_config.get('test_hosts', ['8.8.8.8'])[0])
    gateway = check_gateway()
    
    # Generar alertas
    alerts = []
    
    if internet['status'] == 'FAILED':
        alerts.append({
            "level": "CRITICAL",
            "category": "connectivity",
            "message": "Sin conexión a Internet"
        })
    
    max_latency = connectivity_config.get('max_latency_ms', 100)
    if latency['status'] == 'OK' and latency['latency_ms'] > max_latency:
        alerts.append({
            "level": "MEDIUM",
            "category": "connectivity",
            "message": f"Latencia alta: {latency['latency_ms']}ms (umbral: {max_latency}ms)"
        })
    elif latency['status'] in ['FAILED', 'TIMEOUT']:
        alerts.append({
            "level": "HIGH",
            "category": "connectivity",
            "message": f"Problemas de latencia: {latency.get('error', 'Error desconocido')}"
        })
    
    if not gateway.get('reachable', False):
        alerts.append({
            "level": "HIGH",
            "category": "connectivity",
            "message": "Gateway local no alcanzable"
        })
    
    return {
        "internet": internet,
        "latency": latency,
        "gateway": gateway,
        "alerts": alerts
    }
