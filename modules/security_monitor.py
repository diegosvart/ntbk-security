"""Módulo de monitoreo de seguridad crítica."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.security import (
    get_defender_status,
    get_firewall_status,
    get_open_ports,
    get_suspicious_processes,
    get_active_connections
)
from typing import Dict, List, Any


def run_security_checks(config: Dict[str, Any]) -> Dict[str, Any]:
    """
    Ejecuta todas las verificaciones de seguridad críticas.
    
    Args:
        config: Configuración con umbrales y parámetros
        
    Returns:
        Diccionario con resultados de seguridad y alertas
    """
    security_config = config.get('security', {})
    
    # Obtener datos de seguridad
    defender = get_defender_status()
    firewall = get_firewall_status()
    open_ports = get_open_ports(security_config.get('suspicious_ports', []))
    suspicious_procs = get_suspicious_processes(
        security_config.get('high_cpu_threshold', 80),
        security_config.get('high_network_threshold', 10485760)
    )
    active_conns = get_active_connections()
    
    # Generar alertas
    alerts = []
    
    # Alertas de Defender
    if defender.get('status') == 'INACTIVE':
        alerts.append({
            "level": "CRITICAL",
            "category": "security",
            "message": "Windows Defender está DESACTIVADO"
        })
    elif not defender.get('updated', False):
        alerts.append({
            "level": "HIGH",
            "category": "security",
            "message": f"Definiciones de Defender desactualizadas ({defender.get('signature_age_days', 'N/A')} días)"
        })
    
    if not defender.get('realtime_protection', False):
        alerts.append({
            "level": "CRITICAL",
            "category": "security",
            "message": "Protección en tiempo real de Defender DESACTIVADA"
        })
    
    # Alertas de Firewall
    for profile, status in firewall.items():
        if profile != 'error' and status == 'OFF':
            alerts.append({
                "level": "CRITICAL",
                "category": "security",
                "message": f"Firewall perfil '{profile.upper()}' está DESACTIVADO"
            })
    
    # Alertas de puertos sospechosos
    high_risk_ports = [p for p in open_ports if p['risk'] == 'HIGH']
    for port_info in high_risk_ports:
        alerts.append({
            "level": "HIGH",
            "category": "security",
            "message": f"Puerto sospechoso {port_info['port']} abierto (proceso: {port_info['process']})"
        })
    
    # Alertas de procesos sospechosos
    for proc in suspicious_procs[:5]:  # Limitar a top 5
        if 'cpu_percent' in proc:
            alerts.append({
                "level": "MEDIUM",
                "category": "security",
                "message": f"Proceso '{proc['name']}' con alto uso de CPU ({proc['cpu_percent']}%)"
            })
        elif 'connections' in proc:
            alerts.append({
                "level": "MEDIUM",
                "category": "security",
                "message": f"Proceso '{proc['name']}' con muchas conexiones ({proc['connections']})"
            })
    
    # Alertas de conexiones inusuales (puertos no comunes)
    unusual_ports = [443, 80, 22, 53, 123]
    unusual_conns = [c for c in active_conns if c['remote_port'] not in unusual_ports]
    if len(unusual_conns) > 10:
        alerts.append({
            "level": "MEDIUM",
            "category": "security",
            "message": f"{len(unusual_conns)} conexiones a puertos no estándar detectadas"
        })
    
    return {
        "defender": defender,
        "firewall": firewall,
        "open_ports": open_ports,
        "suspicious_processes": suspicious_procs,
        "active_connections": active_conns[:20],  # Limitar a 20 conexiones
        "alerts": alerts
    }
