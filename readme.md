# Sistema de Monitoreo de Seguridad

Sistema de scripts en Python para identificar **riesgos de seguridad críticos** y estado de conectividad del equipo Windows, con reportes HTML listos para envío por email.

## 🎯 Características

### Seguridad Crítica
- ✅ Estado de Windows Defender (activo, actualizado, último escaneo)
- ✅ Estado del Firewall (3 perfiles: Dominio, Privado, Público)
- ✅ Puertos abiertos sospechosos (comparación con lista de riesgos)
- ✅ Procesos sospechosos (alto CPU/red, sin firma digital)
- ✅ Conexiones activas no autorizadas

### Conectividad Básica
- ✅ Verificación de conexión a Internet
- ✅ Prueba de latencia crítica
- ✅ Estado del gateway

### Reportes HTML
- ✅ Diseño profesional optimizado para email
- ✅ Alertas críticas destacadas
- ✅ Compatible con clientes de email

## 📦 Instalación

```bash
# Clonar o descargar el repositorio
cd ntbk-security

# Instalar dependencias
pip install -r requirements.txt
```

## 🚀 Uso

```bash
# Ejecutar chequeo completo (genera HTML automáticamente)
python main.py

# Ejecutar solo chequeos de seguridad
python main.py --security

# Especificar ruta de salida del reporte
python main.py --output reports/mi_reporte.html
```

> **⚠️ Importante**: Ejecutar como administrador para obtener todos los datos de seguridad.

## 📊 Estructura del Proyecto

```
ntbk-security/
├── main.py                      # CLI principal
├── config.yaml                  # Configuración
├── requirements.txt             # Dependencias
├── modules/
│   ├── connectivity_monitor.py # Conectividad básica
│   ├── security_monitor.py     # Seguridad crítica
│   └── report_generator.py     # Generación de HTML
├── utils/
│   └── security.py             # Utilidades de seguridad
├── templates/
│   └── report.html             # Template HTML
└── reports/                    # Reportes generados
```

## 🔧 Configuración

Edita `config.yaml` para personalizar:
- Hosts de prueba de conectividad
- Umbrales de latencia
- Puertos sospechosos
- Umbrales de CPU y red
- Directorio de reportes

## 📋 Backlog

Funcionalidades planificadas para futuras versiones:

### 🔥 Próxima Versión (v1.1)
- **Recomendaciones de Seguridad**: Sistema de recomendaciones automáticas para reparar problemas detectados
  - Comandos PowerShell para activar Defender/Firewall
  - Guías paso a paso para cerrar puertos sospechosos
  - Instrucciones para eliminar procesos maliciosos
  - Links a documentación oficial de Microsoft

### 🚀 Futuras Versiones
- Notificaciones por email automáticas
- Dashboard web interactivo
- Logs históricos y análisis de tendencias
- Modo daemon para monitoreo continuo
- Network Scanner avanzado
- Vulnerability Checker (RDP, SMB, carpetas compartidas)

## 📄 Licencia

Este proyecto es de uso personal.
