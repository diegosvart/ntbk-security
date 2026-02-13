"""Módulo de generación de reportes HTML."""
import os
from datetime import datetime
from typing import Dict, Any
from jinja2 import Template
import socket


def generate_html_report(data: Dict[str, Any], output_path: str) -> str:
    """
    Genera un reporte HTML con los resultados del monitoreo.
    
    Args:
        data: Diccionario con todos los datos del monitoreo
        output_path: Ruta donde guardar el reporte HTML
        
    Returns:
        Ruta del archivo generado
    """
    # Template HTML inline (compatible con email)
    html_template = """
<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Reporte de Seguridad - {{ hostname }} - {{ timestamp }}</title>
    <style>
        * {
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            padding: 20px;
            color: #333;
        }
        .container {
            max-width: 1200px;
            margin: 0 auto;
            background: white;
            border-radius: 12px;
            box-shadow: 0 10px 40px rgba(0,0,0,0.2);
            overflow: hidden;
        }
        .header {
            background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
            color: white;
            padding: 30px;
            text-align: center;
        }
        .header h1 {
            font-size: 2em;
            margin-bottom: 10px;
        }
        .header p {
            opacity: 0.9;
            font-size: 1.1em;
        }
        .content {
            padding: 30px;
        }
        .alert-section {
            margin-bottom: 30px;
        }
        .alert {
            padding: 15px 20px;
            margin: 10px 0;
            border-radius: 8px;
            border-left: 5px solid;
            display: flex;
            align-items: center;
            gap: 15px;
        }
        .alert-critical {
            background: #fee;
            border-color: #dc3545;
            color: #721c24;
        }
        .alert-high {
            background: #fff3cd;
            border-color: #ffc107;
            color: #856404;
        }
        .alert-medium {
            background: #d1ecf1;
            border-color: #17a2b8;
            color: #0c5460;
        }
        .alert-icon {
            font-size: 1.5em;
        }
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 20px;
            margin: 30px 0;
        }
        .summary-card {
            background: #f8f9fa;
            padding: 20px;
            border-radius: 8px;
            border-left: 4px solid;
        }
        .summary-card.ok {
            border-color: #28a745;
        }
        .summary-card.warning {
            border-color: #ffc107;
        }
        .summary-card.error {
            border-color: #dc3545;
        }
        .summary-card h3 {
            font-size: 0.9em;
            color: #666;
            margin-bottom: 10px;
            text-transform: uppercase;
        }
        .summary-card .value {
            font-size: 1.8em;
            font-weight: bold;
            margin-bottom: 5px;
        }
        .summary-card .detail {
            font-size: 0.9em;
            color: #666;
        }
        .section {
            margin: 30px 0;
        }
        .section h2 {
            color: #667eea;
            margin-bottom: 20px;
            padding-bottom: 10px;
            border-bottom: 2px solid #e9ecef;
        }
        table {
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
            background: white;
            border-radius: 8px;
            overflow: hidden;
        }
        th {
            background: #667eea;
            color: white;
            padding: 12px;
            text-align: left;
            font-weight: 600;
        }
        td {
            padding: 12px;
            border-bottom: 1px solid #e9ecef;
        }
        tr:hover {
            background: #f8f9fa;
        }
        .badge {
            display: inline-block;
            padding: 4px 12px;
            border-radius: 12px;
            font-size: 0.85em;
            font-weight: 600;
        }
        .badge-success {
            background: #d4edda;
            color: #155724;
        }
        .badge-warning {
            background: #fff3cd;
            color: #856404;
        }
        .badge-danger {
            background: #f8d7da;
            color: #721c24;
        }
        .badge-info {
            background: #d1ecf1;
            color: #0c5460;
        }
        .footer {
            background: #f8f9fa;
            padding: 20px;
            text-align: center;
            color: #666;
            font-size: 0.9em;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🛡️ Reporte de Seguridad</h1>
            <p>{{ hostname }} - {{ timestamp }}</p>
        </div>
        
        <div class="content">
            {% if critical_alerts or high_alerts %}
            <div class="alert-section">
                <h2>🚨 Alertas Críticas</h2>
                {% for alert in critical_alerts %}
                <div class="alert alert-critical">
                    <span class="alert-icon">❌</span>
                    <div>
                        <strong>CRÍTICO:</strong> {{ alert.message }}
                    </div>
                </div>
                {% endfor %}
                {% for alert in high_alerts %}
                <div class="alert alert-high">
                    <span class="alert-icon">⚠️</span>
                    <div>
                        <strong>ALTO:</strong> {{ alert.message }}
                    </div>
                </div>
                {% endfor %}
            </div>
            {% endif %}
            
            <div class="summary-grid">
                <div class="summary-card {{ 'ok' if security.defender.status == 'ACTIVE' else 'error' }}">
                    <h3>Windows Defender</h3>
                    <div class="value">{{ '✅' if security.defender.status == 'ACTIVE' else '❌' }} {{ security.defender.status }}</div>
                    <div class="detail">Actualizado: {{ '✅ Sí' if security.defender.updated else '❌ No' }}</div>
                </div>
                
                <div class="summary-card {{ 'ok' if firewall_ok else 'error' }}">
                    <h3>Firewall</h3>
                    <div class="value">{{ '✅' if firewall_ok else '❌' }} {{ firewall_status }}</div>
                    <div class="detail">{{ firewall_detail }}</div>
                </div>
                
                {% if has_connectivity %}
                <div class="summary-card {{ 'ok' if connectivity.internet.status == 'OK' else 'error' }}">
                    <h3>Conectividad</h3>
                    <div class="value">{{ '✅' if connectivity.internet.status == 'OK' else '❌' }} {{ connectivity.internet.status }}</div>
                    <div class="detail">Latencia: {{ connectivity.latency.latency_ms }}ms</div>
                </div>
                {% endif %}
                
                <div class="summary-card {{ 'warning' if high_risk_ports > 0 else 'ok' }}">
                    <h3>Puertos Abiertos</h3>
                    <div class="value">{{ total_ports }}</div>
                    <div class="detail">{{ high_risk_ports }} de alto riesgo</div>
                </div>
            </div>
            
            <div class="section">
                <h2>🔒 Detalles de Seguridad</h2>
                
                <h3>Windows Defender</h3>
                <table>
                    <tr>
                        <th>Estado</th>
                        <th>Protección en Tiempo Real</th>
                        <th>Último Escaneo</th>
                        <th>Edad de Firmas</th>
                    </tr>
                    <tr>
                        <td><span class="badge {{ 'badge-success' if security.defender.status == 'ACTIVE' else 'badge-danger' }}">{{ security.defender.status }}</span></td>
                        <td><span class="badge {{ 'badge-success' if security.defender.realtime_protection else 'badge-danger' }}">{{ '✅ Activa' if security.defender.realtime_protection else '❌ Inactiva' }}</span></td>
                        <td>{{ security.defender.last_scan }}</td>
                        <td>{{ security.defender.signature_age_days }} días</td>
                    </tr>
                </table>
                
                <h3>Firewall</h3>
                <table>
                    <tr>
                        <th>Perfil</th>
                        <th>Estado</th>
                    </tr>
                    <tr>
                        <td>Dominio</td>
                        <td><span class="badge {{ 'badge-success' if security.firewall.domain == 'ON' else 'badge-danger' }}">{{ security.firewall.domain }}</span></td>
                    </tr>
                    <tr>
                        <td>Privado</td>
                        <td><span class="badge {{ 'badge-success' if security.firewall.private == 'ON' else 'badge-danger' }}">{{ security.firewall.private }}</span></td>
                    </tr>
                    <tr>
                        <td>Público</td>
                        <td><span class="badge {{ 'badge-success' if security.firewall.public == 'ON' else 'badge-danger' }}">{{ security.firewall.public }}</span></td>
                    </tr>
                </table>
                
                {% if security.open_ports %}
                <h3>Puertos Abiertos (Top 20)</h3>
                <table>
                    <tr>
                        <th>Puerto</th>
                        <th>Proceso</th>
                        <th>Riesgo</th>
                    </tr>
                    {% for port in security.open_ports[:20] %}
                    <tr>
                        <td>{{ port.port }}</td>
                        <td>{{ port.process }}</td>
                        <td><span class="badge {{ 'badge-danger' if port.risk == 'HIGH' else ('badge-warning' if port.risk == 'MEDIUM' else 'badge-info') }}">{{ port.risk }}</span></td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
                
                {% if security.suspicious_processes %}
                <h3>Procesos Sospechosos</h3>
                <table>
                    <tr>
                        <th>PID</th>
                        <th>Nombre</th>
                        <th>Razón</th>
                    </tr>
                    {% for proc in security.suspicious_processes[:10] %}
                    <tr>
                        <td>{{ proc.pid }}</td>
                        <td>{{ proc.name }}</td>
                        <td>{{ proc.reason }}</td>
                    </tr>
                    {% endfor %}
                </table>
                {% endif %}
            </div>
            
            {% if has_connectivity %}
            <div class="section">
                <h2>🌐 Conectividad</h2>
                <table>
                    <tr>
                        <th>Verificación</th>
                        <th>Estado</th>
                        <th>Detalles</th>
                    </tr>
                    <tr>
                        <td>Internet</td>
                        <td><span class="badge {{ 'badge-success' if connectivity.internet.status == 'OK' else 'badge-danger' }}">{{ connectivity.internet.status }}</span></td>
                        <td>{{ connectivity.internet.reachable_hosts|length }}/{{ connectivity.internet.total_tested }} hosts alcanzables</td>
                    </tr>
                    <tr>
                        <td>Latencia</td>
                        <td><span class="badge {{ 'badge-success' if connectivity.latency.latency_ms < 100 else 'badge-warning' }}">{{ connectivity.latency.latency_ms }}ms</span></td>
                        <td>Host: {{ connectivity.latency.host }}</td>
                    </tr>
                    <tr>
                        <td>Gateway</td>
                        <td><span class="badge {{ 'badge-success' if connectivity.gateway.reachable else 'badge-danger' }}">{{ connectivity.gateway.status }}</span></td>
                        <td>{{ connectivity.gateway.gateway_ip or 'N/A' }}</td>
                    </tr>
                </table>
            </div>
            {% endif %}
            
            {% if medium_alerts %}
            <div class="section">
                <h2>ℹ️ Alertas Adicionales</h2>
                {% for alert in medium_alerts %}
                <div class="alert alert-medium">
                    <span class="alert-icon">ℹ️</span>
                    <div>{{ alert.message }}</div>
                </div>
                {% endfor %}
            </div>
            {% endif %}
        </div>
        
        <div class="footer">
            <p>Reporte generado automáticamente por Sistema de Monitoreo de Seguridad</p>
            <p>{{ timestamp }}</p>
        </div>
    </div>
</body>
</html>
    """
    
    # Preparar datos para el template
    all_alerts = data.get('alerts', [])
    critical_alerts = [a for a in all_alerts if a['level'] == 'CRITICAL']
    high_alerts = [a for a in all_alerts if a['level'] == 'HIGH']
    medium_alerts = [a for a in all_alerts if a['level'] == 'MEDIUM']
    
    security = data.get('security', {})
    connectivity = data.get('connectivity', {})
    
    # Calcular estado del firewall
    firewall = security.get('firewall', {})
    firewall_profiles_on = sum(1 for v in [firewall.get('domain'), firewall.get('private'), firewall.get('public')] if v == 'ON')
    firewall_ok = firewall_profiles_on == 3
    firewall_status = f"{firewall_profiles_on}/3 activos"
    firewall_detail = "Todos los perfiles activos" if firewall_ok else f"{3 - firewall_profiles_on} perfil(es) desactivado(s)"
    
    # Contar puertos de riesgo
    open_ports = security.get('open_ports', [])
    high_risk_ports = sum(1 for p in open_ports if p.get('risk') == 'HIGH')
    
    # Verificar si hay datos de conectividad
    has_connectivity = bool(connectivity and connectivity.get('internet'))
    
    # Renderizar template
    template = Template(html_template)
    html_content = template.render(
        hostname=socket.gethostname(),
        timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        critical_alerts=critical_alerts,
        high_alerts=high_alerts,
        medium_alerts=medium_alerts,
        security=security,
        connectivity=connectivity,
        has_connectivity=has_connectivity,
        firewall_ok=firewall_ok,
        firewall_status=firewall_status,
        firewall_detail=firewall_detail,
        total_ports=len(open_ports),
        high_risk_ports=high_risk_ports
    )
    
    # Guardar archivo
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(html_content)
    
    return output_path
