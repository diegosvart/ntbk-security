#!/usr/bin/env python3
"""
Sistema de Monitoreo de Seguridad - CLI Principal
Monitorea el estado de seguridad y conectividad del equipo Windows.
"""
import sys
import os
import argparse
import yaml
import webbrowser
from datetime import datetime
from pathlib import Path

# Agregar el directorio actual al path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from modules.security_monitor import run_security_checks
from modules.connectivity_monitor import run_connectivity_checks
from modules.report_generator import generate_html_report
from utils.security import check_admin_privileges


def load_config(config_path: str = "config.yaml") -> dict:
    """Carga la configuración desde el archivo YAML."""
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        print(f"⚠️  Archivo de configuración '{config_path}' no encontrado. Usando valores por defecto.")
        return {
            'connectivity': {
                'test_hosts': ['8.8.8.8', '1.1.1.1'],
                'max_latency_ms': 100
            },
            'security': {
                'suspicious_ports': [4444, 5555, 6666, 31337],
                'high_cpu_threshold': 80,
                'high_network_threshold': 10485760
            },
            'report': {
                'output_dir': 'reports',
                'auto_open': True
            }
        }
    except Exception as e:
        print(f"❌ Error cargando configuración: {e}")
        sys.exit(1)


def print_banner():
    """Imprime el banner del programa."""
    banner = """
╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║     🛡️  SISTEMA DE MONITOREO DE SEGURIDAD 🛡️             ║
║                                                           ║
║     Análisis de Seguridad y Conectividad para Windows    ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝
    """
    print(banner)


def check_privileges():
    """Verifica y advierte sobre privilegios de administrador."""
    if not check_admin_privileges():
        print("\n⚠️  ADVERTENCIA: No se detectaron privilegios de administrador.")
        print("   Algunas verificaciones de seguridad pueden estar limitadas.")
        print("   Para resultados completos, ejecuta como administrador.\n")
        
        response = input("¿Deseas continuar de todos modos? (s/n): ")
        if response.lower() not in ['s', 'si', 'sí', 'y', 'yes']:
            print("\n❌ Ejecución cancelada por el usuario.")
            sys.exit(0)
        print()


def run_checks(config: dict, security_only: bool = False) -> dict:
    """
    Ejecuta los chequeos de seguridad y conectividad.
    
    Args:
        config: Configuración del sistema
        security_only: Si es True, solo ejecuta chequeos de seguridad
        
    Returns:
        Diccionario con todos los resultados
    """
    print("🔍 Iniciando análisis...\n")
    
    # Ejecutar chequeos de seguridad
    print("🔒 Verificando seguridad del sistema...")
    security_results = run_security_checks(config)
    print(f"   ✓ Defender: {security_results['defender']['status']}")
    print(f"   ✓ Firewall: Verificado")
    print(f"   ✓ Puertos abiertos: {len(security_results['open_ports'])} detectados")
    print(f"   ✓ Procesos sospechosos: {len(security_results['suspicious_processes'])} detectados")
    print(f"   ✓ Conexiones activas: {len(security_results['active_connections'])} detectadas")
    
    connectivity_results = {}
    if not security_only:
        # Ejecutar chequeos de conectividad
        print("\n🌐 Verificando conectividad...")
        connectivity_results = run_connectivity_checks(config)
        print(f"   ✓ Internet: {connectivity_results['internet']['status']}")
        print(f"   ✓ Latencia: {connectivity_results['latency']['latency_ms']}ms")
        print(f"   ✓ Gateway: {connectivity_results['gateway']['status']}")
    
    # Combinar alertas
    all_alerts = security_results.get('alerts', [])
    if connectivity_results:
        all_alerts.extend(connectivity_results.get('alerts', []))
    
    # Mostrar resumen de alertas
    critical_count = sum(1 for a in all_alerts if a['level'] == 'CRITICAL')
    high_count = sum(1 for a in all_alerts if a['level'] == 'HIGH')
    medium_count = sum(1 for a in all_alerts if a['level'] == 'MEDIUM')
    
    print(f"\n📊 Resumen de alertas:")
    if critical_count > 0:
        print(f"   ❌ CRÍTICAS: {critical_count}")
    if high_count > 0:
        print(f"   ⚠️  ALTAS: {high_count}")
    if medium_count > 0:
        print(f"   ℹ️  MEDIAS: {medium_count}")
    if critical_count == 0 and high_count == 0 and medium_count == 0:
        print(f"   ✅ No se detectaron problemas críticos")
    
    return {
        'security': security_results,
        'connectivity': connectivity_results if connectivity_results else {},
        'alerts': all_alerts,
        'timestamp': datetime.now().isoformat()
    }


def main():
    """Función principal del programa."""
    # Configurar argumentos de línea de comandos
    parser = argparse.ArgumentParser(
        description='Sistema de Monitoreo de Seguridad para Windows',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:
  python main.py                          # Chequeo completo con reporte HTML
  python main.py --security               # Solo chequeos de seguridad
  python main.py --output mi_reporte.html # Especificar archivo de salida
  python main.py --no-open                # No abrir reporte automáticamente
        """
    )
    
    parser.add_argument(
        '--security',
        action='store_true',
        help='Ejecutar solo chequeos de seguridad (omite conectividad)'
    )
    
    parser.add_argument(
        '--output', '-o',
        type=str,
        help='Ruta del archivo HTML de salida (por defecto: reports/security_report_TIMESTAMP.html)'
    )
    
    parser.add_argument(
        '--no-open',
        action='store_true',
        help='No abrir el reporte HTML automáticamente en el navegador'
    )
    
    parser.add_argument(
        '--config', '-c',
        type=str,
        default='config.yaml',
        help='Ruta del archivo de configuración (por defecto: config.yaml)'
    )
    
    args = parser.parse_args()
    
    # Mostrar banner
    print_banner()
    
    # Verificar privilegios
    check_privileges()
    
    # Cargar configuración
    config = load_config(args.config)
    
    # Ejecutar chequeos
    try:
        results = run_checks(config, security_only=args.security)
    except KeyboardInterrupt:
        print("\n\n❌ Ejecución interrumpida por el usuario.")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error durante la ejecución: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)
    
    # Generar reporte HTML
    print("\n📄 Generando reporte HTML...")
    
    # Determinar ruta de salida
    if args.output:
        output_path = args.output
    else:
        output_dir = config.get('report', {}).get('output_dir', 'reports')
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join(output_dir, f"security_report_{timestamp}.html")
    
    try:
        report_path = generate_html_report(results, output_path)
        print(f"   ✓ Reporte generado: {os.path.abspath(report_path)}")
        
        # Abrir reporte en navegador
        auto_open = config.get('report', {}).get('auto_open', True)
        if auto_open and not args.no_open:
            print(f"\n🌐 Abriendo reporte en navegador...")
            webbrowser.open(f'file://{os.path.abspath(report_path)}')
        
        print("\n✅ Análisis completado exitosamente!")
        
    except Exception as e:
        print(f"\n❌ Error generando reporte: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
